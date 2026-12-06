package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aead.dev/minisign"
	"github.com/obacht-dev/obacht-agent/internal/trust"
)

const (
	tHexInstall = "1111111111111111111111111111111111111111111111111111111111111111"
	tHexArm64   = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
)

func indexJSON(version string) []byte {
	return []byte(fmt.Sprintf(`{
  "schema": 1,
  "version": %q,
  "released_at": "2026-12-06T12:00:00Z",
  "assets": {
    "install.sh": "sha256:%s",
    "obacht-agent_v%s_linux_arm64.tar.gz": "sha256:%s"
  },
  "update": {"mode": "auto", "min_from": "", "security": false, "notes": ""}
}`, version, tHexInstall, version, tHexArm64))
}

type signer struct {
	keys []trust.KeyEntry
	priv minisign.PrivateKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	text, err := pub.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	return signer{keys: []trust.KeyEntry{{Label: "test", PubKey: string(text)}}, priv: priv}
}

func (s signer) sign(content []byte, version string) []byte {
	return minisign.SignWithComments(s.priv, content, "obacht-agent release-index v"+version, "test")
}

func TestVerifyReleaseIndexExitCodes(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	arm := "obacht-agent_v0.8.1_linux_arm64.tar.gz"

	type tc struct {
		name      string
		installed string
		keys      []trust.KeyEntry
		content   []byte
		sig       []byte
		opts      verifyIndexOpts
		want      int
		stdout    string
	}
	idx081 := indexJSON("0.8.1")
	sig081 := s.sign(idx081, "0.8.1")
	idx080 := indexJSON("0.8.0")
	sig080 := s.sign(idx080, "0.8.0")
	invalid := []byte(`{"schema":1,"version":"0.8.1","assets":{}}`)
	// A forward-compatible unknown top-level key with a nested "version".
	nested := []byte(strings.Replace(string(idx081), `"schema": 1,`, `"schema": 1, "compat": {"version": "0.9.0"},`, 1))

	cases := []tc{
		{name: "newer ok", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081, want: 0},
		{name: "newer ok with asset", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{Asset: arm}, want: 0, stdout: tHexArm64 + "\n"},
		{name: "install.sh asset", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{Asset: "install.sh"}, want: 0, stdout: tHexInstall + "\n"},
		{name: "expect matches", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{ExpectVersion: "0.8.1"}, want: 0},
		{name: "expect with v matches", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{ExpectVersion: "v0.8.1"}, want: 0},
		{name: "same with allow-same", installed: "0.8.1", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{AllowSame: true}, want: 0},
		{name: "major jump", installed: "0.9.9", keys: s.keys, content: indexJSON("1.0.0"), sig: s.sign(indexJSON("1.0.0"), "1.0.0"), want: 0},

		{name: "no keys", installed: "0.8.0", keys: nil, content: idx081, sig: sig081, want: 2},
		{name: "no keys beats not comparable", installed: "dev", keys: nil, content: idx081, sig: sig081, want: 2},

		{name: "wrong key", installed: "0.8.0", keys: other.keys, content: idx081, sig: sig081, want: 1},
		{name: "tampered", installed: "0.8.0", keys: s.keys, content: indexJSON("0.9.0"), sig: sig081, want: 1},
		{name: "garbage sig", installed: "0.8.0", keys: s.keys, content: idx081, sig: []byte("nope"), want: 1},
		{name: "empty sig", installed: "0.8.0", keys: s.keys, content: idx081, sig: nil, want: 1},
		{name: "signed but invalid", installed: "0.8.0", keys: s.keys, content: invalid, sig: s.sign(invalid, "0.8.1"), want: 1},
		{name: "expect mismatch", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{ExpectVersion: "0.8.2"}, want: 1},
		{name: "expect not a version", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{ExpectVersion: "latest"}, want: 1},
		{name: "missing asset", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{Asset: "obacht-agent_v0.8.1_linux_amd64.tar.gz"}, want: 1},
		{name: "replayed old index with expect", installed: "0.8.0", keys: s.keys, content: idx080, sig: sig080,
			opts: verifyIndexOpts{ExpectVersion: "0.8.1"}, want: 1},

		{name: "same without allow-same", installed: "0.8.1", keys: s.keys, content: idx081, sig: sig081, want: 3},
		{name: "lower", installed: "0.9.0", keys: s.keys, content: idx081, sig: sig081, want: 3},
		{name: "lower even with allow-same", installed: "0.9.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{AllowSame: true}, want: 3},
		{name: "lower with asset prints nothing", installed: "0.9.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{Asset: arm}, want: 3},
		{name: "minor vs patch ordering", installed: "0.10.0", keys: s.keys, content: idx081, sig: sig081, want: 3},

		{name: "installed dev", installed: "dev", keys: s.keys, content: idx081, sig: sig081, want: 4},
		{name: "installed mac build", installed: "mac-abc123", keys: s.keys, content: idx081, sig: sig081, want: 4},
		{name: "installed prerelease", installed: "0.8.0-rc1", keys: s.keys, content: idx081, sig: sig081, want: 4},
		{name: "installed empty", installed: "", keys: s.keys, content: idx081, sig: sig081, want: 4},
		{name: "installed dev allow-same", installed: "dev", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{AllowSame: true}, want: 4},

		// --print-version: version first, asset hash only on success.
		{name: "print-version with asset", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{Asset: "install.sh", PrintVersion: true}, want: 0, stdout: "0.8.1\n" + tHexInstall + "\n"},
		{name: "print-version not newer", installed: "0.8.1", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{Asset: "install.sh", PrintVersion: true}, want: 3, stdout: "0.8.1\n"},
		{name: "print-version not comparable", installed: "dev", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{Asset: "install.sh", PrintVersion: true}, want: 4, stdout: "0.8.1\n"},
		{name: "print-version rejected prints nothing", installed: "0.8.0", keys: other.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{PrintVersion: true}, want: 1},
		{name: "print-version missing asset prints nothing", installed: "0.8.0", keys: s.keys, content: idx081, sig: sig081,
			opts: verifyIndexOpts{Asset: "nope.tar.gz", PrintVersion: true}, want: 1},
		{name: "print-version nested version key ignored", installed: "0.8.0", keys: s.keys, content: nested, sig: s.sign(nested, "0.8.1"),
			opts: verifyIndexOpts{Asset: "install.sh", PrintVersion: true}, want: 0, stdout: "0.8.1\n" + tHexInstall + "\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := verifyReleaseIndex(c.installed, c.keys, c.content, c.sig, c.opts, &stdout, &stderr)
			if got != c.want {
				t.Fatalf("exit = %d, want %d (stderr %q)", got, c.want, stderr.String())
			}
			if stdout.String() != c.stdout {
				t.Fatalf("stdout = %q, want %q", stdout.String(), c.stdout)
			}
			if stderr.Len() == 0 {
				t.Fatal("expected a human message on stderr")
			}
		})
	}
}

func TestRunVerifyReleaseIndexUsage(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "release.json")
	if err := os.WriteFile(f, indexJSON("0.8.1"), 0o644); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, bytes.Repeat([]byte(" "), 64<<10+1), 0o644); err != nil {
		t.Fatal(err)
	}
	sig := filepath.Join(dir, "release.json.minisig")
	if err := os.WriteFile(sig, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"no args", nil, 2},
		{"missing sig", []string{"--file", f}, 2},
		{"missing file", []string{"--sig", sig}, 2},
		{"unknown flag", []string{"--file", f, "--sig", sig, "--yolo"}, 2},
		{"extra arg", []string{"--file", f, "--sig", sig, "extra"}, 2},
		{"unreadable file", []string{"--file", filepath.Join(dir, "nope"), "--sig", sig}, 2},
		{"unreadable sig", []string{"--file", f, "--sig", filepath.Join(dir, "nope")}, 2},
		{"oversize index", []string{"--file", big, "--sig", sig}, 1},
		// Embedded production key is loaded, the garbage sig is rejected.
		{"garbage sig rejected", []string{"--file", f, "--sig", sig}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := runVerifyReleaseIndex(c.args, &stdout, &stderr); got != c.want {
				t.Fatalf("exit = %d, want %d (stderr %q)", got, c.want, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout must stay empty on failure, got %q", stdout.String())
			}
		})
	}
}

func TestRunVersion(t *testing.T) {
	old := agentVersion
	t.Cleanup(func() { agentVersion = old })
	for in, want := range map[string]string{"v0.8.0": "0.8.0", "0.8.0": "0.8.0", "dev": "dev"} {
		agentVersion = in
		var out bytes.Buffer
		if code := runVersion(&out); code != 0 {
			t.Fatalf("exit %d", code)
		}
		if got := strings.TrimSpace(out.String()); got != want {
			t.Fatalf("version(%q) printed %q, want %q", in, got, want)
		}
	}
}
