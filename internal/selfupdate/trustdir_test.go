package selfupdate

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aead.dev/minisign"
)

// withTrustDir points LoadReleaseKeys at dir, trusting the current user as
// "root" (tests don't run as root), and captures warnings.
func withTrustDir(t *testing.T, dir string) *bytes.Buffer {
	t.Helper()
	oldDir, oldUID, oldWarn := releaseTrustDir, releaseTrustOwnerUID, releaseTrustWarn
	var warn bytes.Buffer
	releaseTrustDir = dir
	releaseTrustOwnerUID = uint32(os.Getuid())
	releaseTrustWarn = &warn
	t.Cleanup(func() {
		releaseTrustDir, releaseTrustOwnerUID, releaseTrustWarn = oldDir, oldUID, oldWarn
	})
	return &warn
}

func TestReleaseTrustDirProductionDefaults(t *testing.T) {
	if releaseTrustDir != ReleaseTrustDir {
		t.Fatalf("release trust dir changed: %q", releaseTrustDir)
	}
	if releaseTrustOwnerUID != 0 {
		t.Fatalf("release trust owner uid must be root, got %d", releaseTrustOwnerUID)
	}
}

func newPubFile(t *testing.T, dir, name string, mode os.FileMode) {
	t.Helper()
	pub, _, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := pub.MarshalText()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, text, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func secureDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "release-trust.d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func loadCount(t *testing.T) int {
	t.Helper()
	keys, err := LoadReleaseKeys()
	if err != nil {
		t.Fatalf("LoadReleaseKeys error: %v", err)
	}
	return len(keys) - len(EmbeddedReleaseKeys)
}

func TestLoadReleaseKeysMissingDir(t *testing.T) {
	warn := withTrustDir(t, filepath.Join(t.TempDir(), "nope"))
	if n := loadCount(t); n != 0 {
		t.Fatalf("extra keys from missing dir: %d", n)
	}
	if warn.Len() != 0 {
		t.Fatalf("missing dir should not warn: %q", warn.String())
	}
}

func TestLoadReleaseKeysSecureDir(t *testing.T) {
	dir := secureDir(t)
	newPubFile(t, dir, "a.pub", 0o644)
	newPubFile(t, dir, "b.pub", 0o600)
	// Non-.pub files and sub-directories are not keys and not checked.
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "old.pub"), 0o755); err != nil {
		t.Fatal(err)
	}
	warn := withTrustDir(t, dir)
	keys, _ := LoadReleaseKeys()
	if n := len(keys) - len(EmbeddedReleaseKeys); n != 2 {
		t.Fatalf("extra keys = %d, want 2 (warn %q)", n, warn.String())
	}
	if keys[0].Label != EmbeddedReleaseKeys[0].Label {
		t.Fatal("embedded key must come first")
	}
	if warn.Len() != 0 {
		t.Fatalf("unexpected warning: %q", warn.String())
	}
}

func TestLoadReleaseKeysIgnoresInsecureDir(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T) string // returns the dir path to configure
	}{
		{"dir group-writable", func(t *testing.T) string {
			d := secureDir(t)
			newPubFile(t, d, "a.pub", 0o644)
			os.Chmod(d, 0o775)
			return d
		}},
		{"dir world-writable", func(t *testing.T) string {
			d := secureDir(t)
			newPubFile(t, d, "a.pub", 0o644)
			os.Chmod(d, 0o757)
			return d
		}},
		{"dir sticky world-writable", func(t *testing.T) string {
			d := secureDir(t)
			newPubFile(t, d, "a.pub", 0o644)
			os.Chmod(d, os.ModeSticky|0o777)
			return d
		}},
		{"dir is symlink", func(t *testing.T) string {
			d := secureDir(t)
			newPubFile(t, d, "a.pub", 0o644)
			link := filepath.Join(t.TempDir(), "link.d")
			if err := os.Symlink(d, link); err != nil {
				t.Fatal(err)
			}
			return link
		}},
		{"dir is a file", func(t *testing.T) string {
			p := filepath.Join(t.TempDir(), "release-trust.d")
			os.WriteFile(p, []byte("x"), 0o644)
			return p
		}},
		{"key group-writable", func(t *testing.T) string {
			d := secureDir(t)
			newPubFile(t, d, "a.pub", 0o644)
			newPubFile(t, d, "b.pub", 0o664)
			return d
		}},
		{"key world-writable", func(t *testing.T) string {
			d := secureDir(t)
			newPubFile(t, d, "a.pub", 0o646)
			return d
		}},
		{"key is symlink", func(t *testing.T) string {
			d := secureDir(t)
			other := t.TempDir()
			newPubFile(t, other, "real.pub", 0o644)
			if err := os.Symlink(filepath.Join(other, "real.pub"), filepath.Join(d, "a.pub")); err != nil {
				t.Fatal(err)
			}
			return d
		}},
		{"key dangling symlink", func(t *testing.T) string {
			d := secureDir(t)
			newPubFile(t, d, "a.pub", 0o644)
			os.Symlink("/nonexistent/x.pub", filepath.Join(d, "b.pub"))
			return d
		}},
		{"key invalid", func(t *testing.T) string {
			d := secureDir(t)
			newPubFile(t, d, "a.pub", 0o644)
			os.WriteFile(filepath.Join(d, "b.pub"), []byte("not a key"), 0o644)
			return d
		}},
		{"key too large", func(t *testing.T) string {
			d := secureDir(t)
			os.WriteFile(filepath.Join(d, "a.pub"), bytes.Repeat([]byte("A"), 8<<10), 0o644)
			return d
		}},
		{"key unreadable", func(t *testing.T) string {
			if os.Getuid() == 0 {
				t.Skip("root reads mode 000 files")
			}
			d := secureDir(t)
			newPubFile(t, d, "a.pub", 0o000)
			return d
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.setup(t)
			warn := withTrustDir(t, dir)
			keys, err := LoadReleaseKeys()
			if err != nil {
				t.Fatalf("LoadReleaseKeys must not fail: %v", err)
			}
			if len(keys) != len(EmbeddedReleaseKeys) {
				t.Fatalf("insecure dir contributed %d keys", len(keys)-len(EmbeddedReleaseKeys))
			}
			if !strings.Contains(warn.String(), "ignoring") {
				t.Fatalf("expected a warning, got %q", warn.String())
			}
		})
	}
}

func TestLoadReleaseKeysWrongOwner(t *testing.T) {
	dir := secureDir(t)
	newPubFile(t, dir, "a.pub", 0o644)
	warn := withTrustDir(t, dir)
	// Pretend "root" is some other uid: the dir (owned by us) must be
	// ignored.
	releaseTrustOwnerUID = uint32(os.Getuid()) + 1
	keys, _ := LoadReleaseKeys()
	if len(keys) != len(EmbeddedReleaseKeys) {
		t.Fatal("dir with foreign owner contributed keys")
	}
	if !strings.Contains(warn.String(), "owned by uid") {
		t.Fatalf("warning = %q", warn.String())
	}
}

func TestLoadReleaseKeysDropInVerifies(t *testing.T) {
	// A key from a secure drop-in actually verifies a release index.
	dir := secureDir(t)
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := pub.MarshalText()
	if err := os.WriteFile(filepath.Join(dir, "op.pub"), text, 0o644); err != nil {
		t.Fatal(err)
	}
	withTrustDir(t, dir)
	content := []byte(validIndex)
	if _, err := VerifyIndex(content, minisign.Sign(priv, content)); err != nil {
		t.Fatalf("drop-in key not honoured: %v", err)
	}
	// Same dir made group-writable: the key is ignored and the signature
	// is rejected (embedded key only).
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyIndex(content, minisign.Sign(priv, content)); err == nil {
		t.Fatal("key from insecure drop-in still trusted")
	}
}
