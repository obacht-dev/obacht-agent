package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/obacht-dev/obacht-agent/internal/selfupdate"
	"github.com/obacht-dev/obacht-agent/internal/trust"
)

// Exit codes of `obacht-agent verify-release-index` (contract C2). The
// self-update wrapper keys its decision on these; only 0 lets an update
// through.
const (
	indexExitOK            = 0 // valid, newer (or same with --allow-same), matches --expect-version
	indexExitRejected      = 1 // bad signature, invalid index, version mismatch, missing asset
	indexExitCannotVerify  = 2 // no trusted keys (also: bad usage, unreadable files)
	indexExitNotNewer      = 3 // valid but lower, or equal without --allow-same
	indexExitNotComparable = 4 // installed version is not plain X.Y.Z (e.g. "dev")
)

// maxSigFileSize caps the .minisig read. Real signatures are a few
// hundred bytes.
const maxSigFileSize = 16 << 10

// runVersion implements `obacht-agent version`: the compiled version
// without a leading "v" on stdout.
func runVersion(stdout io.Writer) int {
	fmt.Fprintln(stdout, strings.TrimPrefix(agentVersion, "v"))
	return 0
}

type verifyIndexOpts struct {
	ExpectVersion string
	AllowSame     bool
	Asset         string
	PrintVersion  bool
}

// runVerifyReleaseIndex implements `obacht-agent verify-release-index
// --file F --sig S [--expect-version X.Y.Z] [--allow-same] [--asset NAME]`.
// It runs on the CURRENTLY installed binary: the version it compares
// against is its own compiled version, never anything passed in.
func runVerifyReleaseIndex(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-release-index", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "path to release.json")
	sig := fs.String("sig", "", "path to release.json.minisig")
	expect := fs.String("expect-version", "", "require the index to be exactly this version (X.Y.Z)")
	allowSame := fs.Bool("allow-same", false, "accept the installed version (repair)")
	asset := fs.String("asset", "", "print this asset's sha256 hex on success")
	printVersion := fs.Bool("print-version", false, "print the verified index version as the first stdout line (exit 0, 3 and 4)")
	if err := fs.Parse(args); err != nil {
		return indexExitCannotVerify
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "verify-release-index: unexpected arguments: %v\n", fs.Args())
		return indexExitCannotVerify
	}
	if *file == "" || *sig == "" {
		fmt.Fprintln(stderr, "verify-release-index: --file and --sig are required")
		return indexExitCannotVerify
	}
	content, err := readCapped(*file, selfupdate.MaxIndexSize)
	if err != nil {
		fmt.Fprintf(stderr, "verify-release-index: read file: %v\n", err)
		if errors.Is(err, errTooLarge) {
			return indexExitRejected
		}
		return indexExitCannotVerify
	}
	sigBytes, err := readCapped(*sig, maxSigFileSize)
	if err != nil {
		fmt.Fprintf(stderr, "verify-release-index: read sig: %v\n", err)
		if errors.Is(err, errTooLarge) {
			return indexExitRejected
		}
		return indexExitCannotVerify
	}
	keys, err := selfupdate.LoadReleaseKeys()
	if err != nil {
		fmt.Fprintf(stderr, "verify-release-index: load keys: %v\n", err)
		return indexExitCannotVerify
	}
	opts := verifyIndexOpts{ExpectVersion: *expect, AllowSame: *allowSame, Asset: *asset, PrintVersion: *printVersion}
	return verifyReleaseIndex(strings.TrimPrefix(agentVersion, "v"), keys, content, sigBytes, opts, stdout, stderr)
}

// verifyReleaseIndex is the testable decision core. Check order: signature
// and index validity first, then everything that makes the index wrong for
// this request (exit 1), then the installed version (exit 4), then
// "newer?" (exit 3). Stdout carries the asset hash only on success. With
// PrintVersion, the version of the verified index comes first on its own
// line whenever the index is genuine and fits the request (exit 0, 3, 4):
// the self-update wrapper resolves `latest` from it instead of reading the
// JSON with grep, which a forward-compatible nested "version" key would
// break.
func verifyReleaseIndex(installed string, keys []trust.KeyEntry, content, sig []byte, opts verifyIndexOpts, stdout, stderr io.Writer) int {
	idx, err := selfupdate.VerifyIndexWithKeys(keys, content, sig)
	switch {
	case errors.Is(err, selfupdate.ErrNoKeys):
		fmt.Fprintln(stderr, "verify-release-index: no release keys trusted, cannot verify")
		return indexExitCannotVerify
	case err != nil:
		fmt.Fprintf(stderr, "verify-release-index: REJECTED: %v\n", err)
		return indexExitRejected
	}

	if opts.ExpectVersion != "" {
		c, ok := selfupdate.CompareVersions(idx.Version, opts.ExpectVersion)
		if !ok || c != 0 {
			fmt.Fprintf(stderr, "verify-release-index: REJECTED: index is %s, expected %s\n", idx.Version, opts.ExpectVersion)
			return indexExitRejected
		}
	}
	var assetHash string
	if opts.Asset != "" {
		h, ok := idx.AssetSHA256(opts.Asset)
		if !ok {
			fmt.Fprintf(stderr, "verify-release-index: REJECTED: asset %q not in index %s\n", opts.Asset, idx.Version)
			return indexExitRejected
		}
		assetHash = h
	}
	if opts.PrintVersion {
		fmt.Fprintln(stdout, idx.Version)
	}

	c, ok := selfupdate.CompareVersions(idx.Version, installed)
	if !ok {
		fmt.Fprintf(stderr, "verify-release-index: installed version %q is not comparable\n", installed)
		return indexExitNotComparable
	}
	if c < 0 || (c == 0 && !opts.AllowSame) {
		fmt.Fprintf(stderr, "verify-release-index: %s is not newer than installed %s\n", idx.Version, installed)
		return indexExitNotNewer
	}

	if assetHash != "" {
		fmt.Fprintln(stdout, assetHash)
	}
	fmt.Fprintf(stderr, "verify-release-index: OK (%s, installed %s)\n", idx.Version, installed)
	return indexExitOK
}

var errTooLarge = errors.New("file too large")

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: %w (max %d bytes)", path, errTooLarge, max)
	}
	return b, nil
}
