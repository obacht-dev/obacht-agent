package autoupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/selfupdate"
)

// DefaultJournalDir is where the self-update wrapper drops its result
// files (contract C3 step 10). install.sh creates it obacht:obacht 0750.
const DefaultJournalDir = "/var/lib/obacht/update-journal"

const (
	// maxJournalFiles caps how many journal files one pass handles; the
	// rest waits for the next pass.
	maxJournalFiles = 50
	// maxJournalSize caps one journal file. A real one is ~300 bytes.
	maxJournalSize = 4 << 10
)

// Journal outcomes.
const (
	OutcomeInstalled      = "installed"
	OutcomeUpToDate       = "up_to_date"
	OutcomeRolledBack     = "rolled_back"
	OutcomeRollbackFailed = "rollback_failed"
	OutcomeFailed         = "failed"
)

// ErrorNoResult is set by the daemon when an attempt produced no journal
// within noResultTimeout.
const ErrorNoResult = "no_result"

var validOutcomes = map[string]bool{
	OutcomeInstalled: true, OutcomeUpToDate: true, OutcomeRolledBack: true,
	OutcomeRollbackFailed: true, OutcomeFailed: true,
}

// validErrorCodes is the fixed wrapper list (C3) plus the daemon's own
// no_result.
var validErrorCodes = map[string]bool{
	"": true, "invalid_version": true, "busy": true, "download_failed": true,
	"index_missing": true, "signature_rejected": true, "not_newer": true,
	"hash_mismatch": true, "install_failed": true, "health_failed": true,
	"rollback_failed": true, ErrorNoResult: true,
}

var journalIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// journalFromRe is the charset the wrapper's clean() keeps (at most 32
// characters): enough for "dev", "0.8.0-rc1" or "mac-abc123".
var journalFromRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,32}$`)

// JournalEntry is one wrapper result file.
type JournalEntry struct {
	Schema     int    `json:"schema"`
	ID         string `json:"id"`
	Component  string `json:"component"`
	Trigger    string `json:"trigger"`
	From       string `json:"from"`
	To         string `json:"to"`
	Outcome    string `json:"outcome"`
	ErrorCode  string `json:"error_code"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
}

// isFailure reports whether the outcome locks the target version.
func (j JournalEntry) isFailure() bool {
	switch j.Outcome {
	case OutcomeRolledBack, OutcomeRollbackFailed, OutcomeFailed:
		return true
	}
	return false
}

// locksVersion reports whether this result means the release itself is bad,
// so the device must not try the same version again unattended. Transient
// trouble (network, a missing index, a concurrent run) only backs off for
// attemptBackoff; the same version is retried after that.
func (j JournalEntry) locksVersion() bool {
	switch j.Outcome {
	case OutcomeRolledBack, OutcomeRollbackFailed:
		return true
	case OutcomeFailed:
		switch j.ErrorCode {
		case "signature_rejected", "hash_mismatch", "install_failed", "health_failed", "rollback_failed":
			return true
		}
	}
	return false
}

// parseJournal strictly validates one journal file. Everything it returns
// is safe to report (fixed vocabularies, versions, RFC3339 times).
func parseJournal(b []byte) (JournalEntry, error) {
	var j JournalEntry
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&j); err != nil {
		return j, errors.New("invalid json")
	}
	if dec.More() {
		return j, errors.New("trailing data")
	}
	if j.Schema != 1 {
		return j, fmt.Errorf("unsupported schema %d", j.Schema)
	}
	if !journalIDRe.MatchString(j.ID) {
		return j, errors.New("invalid id")
	}
	if j.Component != "agent" {
		return j, errors.New("unknown component")
	}
	if j.Trigger != "auto" && j.Trigger != "manual" {
		return j, errors.New("invalid trigger")
	}
	if !validOutcomes[j.Outcome] {
		return j, errors.New("invalid outcome")
	}
	if !validErrorCodes[j.ErrorCode] {
		return j, errors.New("invalid error_code")
	}
	// `to` feeds failed_version, so it must be a strict X.Y.Z. `from` is
	// whatever the installed binary reports, which on a non-comparable
	// build is "dev" or a suffixed version; such a result must still be
	// reported (contract: non-comparable builds still report status). It
	// only gets the wrapper's own safe charset check.
	if j.To != "" {
		if _, ok := selfupdate.ParseVersion(j.To); !ok {
			return j, errors.New("invalid version")
		}
	}
	if j.From != "" && !journalFromRe.MatchString(j.From) {
		return j, errors.New("invalid from version")
	}
	j.From = strings.TrimPrefix(j.From, "v")
	j.To = strings.TrimPrefix(j.To, "v")
	for _, ts := range []*string{&j.StartedAt, &j.FinishedAt} {
		if *ts == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, *ts)
		if err != nil {
			return j, errors.New("invalid timestamp")
		}
		*ts = t.UTC().Format(time.RFC3339)
	}
	return j, nil
}

// journalFile is one candidate in the journal dir.
type journalFile struct {
	name string
	path string
}

// listJournal returns up to maxJournalFiles "*.json" files in name order.
// Hidden files (the wrapper's tmp files) and anything else are skipped and
// left alone.
func listJournal(dir string) ([]journalFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, ".") || !strings.HasSuffix(n, ".json") {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > maxJournalFiles {
		names = names[:maxJournalFiles]
	}
	out := make([]journalFile, 0, len(names))
	for _, n := range names {
		out = append(out, journalFile{name: n, path: filepath.Join(dir, n)})
	}
	return out, nil
}

// readJournalFile reads one file without following symlinks and with a
// size cap. A non-regular file is reported as malformed.
func readJournalFile(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxJournalSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxJournalSize {
		return nil, errors.New("too large")
	}
	return b, nil
}
