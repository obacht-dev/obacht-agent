package selfupdate

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"aead.dev/minisign"
	"github.com/obacht-dev/obacht-agent/internal/trust"
)

const (
	hexA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hexB = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

const validIndex = `{
  "schema": 1,
  "version": "0.8.0",
  "released_at": "2026-12-06T12:00:00Z",
  "assets": {
    "install.sh": "sha256:` + hexA + `",
    "obacht-agent_v0.8.0_linux_arm64.tar.gz": "sha256:` + hexB + `"
  },
  "update": {
    "mode": "manual",
    "min_from": "0.7.0",
    "security": true,
    "notes": "fixes things"
  }
}`

func TestParseIndexValid(t *testing.T) {
	idx, err := ParseIndex([]byte(validIndex))
	if err != nil {
		t.Fatalf("valid index rejected: %v", err)
	}
	if idx.Schema != 1 || idx.Version != "0.8.0" {
		t.Fatalf("schema/version: %+v", idx)
	}
	if !idx.ReleasedAt.Equal(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("released_at: %v", idx.ReleasedAt)
	}
	if idx.Update.Mode != "manual" || idx.Update.MinFrom != "0.7.0" || !idx.Update.Security || idx.Update.Notes != "fixes things" {
		t.Fatalf("update: %+v", idx.Update)
	}
	if h, ok := idx.AssetSHA256("install.sh"); !ok || h != hexA {
		t.Fatalf("AssetSHA256(install.sh) = %q, %v", h, ok)
	}
	if h, ok := idx.AssetSHA256("obacht-agent_v0.8.0_linux_arm64.tar.gz"); !ok || h != hexB {
		t.Fatalf("AssetSHA256(tarball) = %q, %v", h, ok)
	}
	if _, ok := idx.AssetSHA256("obacht-agent_v0.8.0_linux_amd64.tar.gz"); ok {
		t.Fatal("missing asset reported present")
	}
	var nilIdx *Index
	if _, ok := nilIdx.AssetSHA256("install.sh"); ok {
		t.Fatal("nil index reported an asset")
	}
}

func TestParseIndexModeDefaultsToAuto(t *testing.T) {
	cases := map[string]string{
		"no update object": `{"schema":1,"version":"1.2.3","assets":{"install.sh":"sha256:` + hexA + `"}}`,
		"empty mode":       `{"schema":1,"version":"1.2.3","assets":{"install.sh":"sha256:` + hexA + `"},"update":{"mode":""}}`,
		"mode omitted":     `{"schema":1,"version":"1.2.3","assets":{"install.sh":"sha256:` + hexA + `"},"update":{"security":true}}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			idx, err := ParseIndex([]byte(in))
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if idx.Update.Mode != IndexModeAuto {
				t.Fatalf("mode = %q, want auto", idx.Update.Mode)
			}
		})
	}
}

func TestParseIndexUnknownKeysIgnored(t *testing.T) {
	in := `{"schema":1,"version":"1.2.3","future":{"x":[1,2]},"channel":"beta",
	  "assets":{"install.sh":"sha256:` + hexA + `"},
	  "update":{"mode":"auto","rollout_percent":10}}`
	if _, err := ParseIndex([]byte(in)); err != nil {
		t.Fatalf("unknown keys should be ignored: %v", err)
	}
}

func TestParseIndexRejects(t *testing.T) {
	inst := `"install.sh":"sha256:` + hexA + `"`
	mk := func(schema, version, assets, update string) string {
		s := `{"schema":` + schema + `,"version":` + version + `,"assets":{` + assets + `}`
		if update != "" {
			s += `,"update":` + update
		}
		return s + `}`
	}
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ``},
		{"whitespace", "  \n "},
		{"not json", `schema: 1`},
		{"json array", `[]`},
		{"truncated", `{"schema":1,"version":"1.2.3"`},
		{"schema missing", `{"version":"1.2.3","assets":{` + inst + `}}`},
		{"schema 0", mk(`0`, `"1.2.3"`, inst, ``)},
		{"schema 2", mk(`2`, `"1.2.3"`, inst, ``)},
		{"schema string", mk(`"1"`, `"1.2.3"`, inst, ``)},
		{"version missing", `{"schema":1,"assets":{` + inst + `}}`},
		{"version empty", mk(`1`, `""`, inst, ``)},
		{"version dev", mk(`1`, `"dev"`, inst, ``)},
		{"version leading v", mk(`1`, `"v1.2.3"`, inst, ``)},
		{"version two parts", mk(`1`, `"1.2"`, inst, ``)},
		{"version four parts", mk(`1`, `"1.2.3.4"`, inst, ``)},
		{"version prerelease", mk(`1`, `"1.2.3-rc1"`, inst, ``)},
		{"version build", mk(`1`, `"1.2.3+abc"`, inst, ``)},
		{"version leading zero", mk(`1`, `"1.02.3"`, inst, ``)},
		{"version number", mk(`1`, `1.2`, inst, ``)},
		{"assets missing", `{"schema":1,"version":"1.2.3"}`},
		{"assets empty", mk(`1`, `"1.2.3"`, ``, ``)},
		{"install.sh missing", mk(`1`, `"1.2.3"`, `"obacht-agent_v1.2.3_linux_arm64.tar.gz":"sha256:`+hexA+`"`, ``)},
		{"hash no prefix", mk(`1`, `"1.2.3"`, `"install.sh":"`+hexA+`"`, ``)},
		{"hash other algo", mk(`1`, `"1.2.3"`, `"install.sh":"sha512:`+hexA+`"`, ``)},
		{"hash uppercase", mk(`1`, `"1.2.3"`, `"install.sh":"sha256:`+strings.ToUpper(hexA)+`"`, ``)},
		{"hash uppercase prefix", mk(`1`, `"1.2.3"`, `"install.sh":"SHA256:`+hexA+`"`, ``)},
		{"hash short", mk(`1`, `"1.2.3"`, `"install.sh":"sha256:`+hexA[:63]+`"`, ``)},
		{"hash long", mk(`1`, `"1.2.3"`, `"install.sh":"sha256:`+hexA+`a"`, ``)},
		{"hash non hex", mk(`1`, `"1.2.3"`, `"install.sh":"sha256:`+hexA[:63]+`g"`, ``)},
		{"hash with space", mk(`1`, `"1.2.3"`, `"install.sh":"sha256: `+hexA[:63]+`"`, ``)},
		{"bad hash on tarball", mk(`1`, `"1.2.3"`, inst+`,"x.tar.gz":"sha256:nope"`, ``)},
		{"asset path", mk(`1`, `"1.2.3"`, inst+`,"../evil.tar.gz":"sha256:`+hexA+`"`, ``)},
		{"asset dotdot", mk(`1`, `"1.2.3"`, inst+`,"..":"sha256:`+hexA+`"`, ``)},
		{"asset empty name", mk(`1`, `"1.2.3"`, inst+`,"":"sha256:`+hexA+`"`, ``)},
		{"hash not string", mk(`1`, `"1.2.3"`, `"install.sh":42`, ``)},
		{"mode bogus", mk(`1`, `"1.2.3"`, inst, `{"mode":"yolo"}`)},
		{"mode uppercase", mk(`1`, `"1.2.3"`, inst, `{"mode":"AUTO"}`)},
		{"min_from bad", mk(`1`, `"1.2.3"`, inst, `{"min_from":"latest"}`)},
		{"min_from leading v", mk(`1`, `"1.2.3"`, inst, `{"min_from":"v1.0.0"}`)},
		{"security string", mk(`1`, `"1.2.3"`, inst, `{"security":"yes"}`)},
		{"notes too long", mk(`1`, `"1.2.3"`, inst, `{"notes":"`+strings.Repeat("x", 501)+`"}`)},
		{"released_at bad", `{"schema":1,"version":"1.2.3","released_at":"yesterday","assets":{` + inst + `}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if idx, err := ParseIndex([]byte(tc.in)); err == nil {
				t.Fatalf("accepted invalid index: %+v", idx)
			}
		})
	}
}

func TestParseIndexNotesLimitCountsCharacters(t *testing.T) {
	// 500 multi-byte characters are fine (limit is characters, not bytes).
	notes := strings.Repeat("ü", 500)
	in := `{"schema":1,"version":"1.2.3","assets":{"install.sh":"sha256:` + hexA + `"},"update":{"notes":"` + notes + `"}}`
	if _, err := ParseIndex([]byte(in)); err != nil {
		t.Fatalf("500 chars rejected: %v", err)
	}
}

func TestParseIndexOversize(t *testing.T) {
	// Valid JSON, padded with whitespace beyond 64 KiB.
	in := validIndex + strings.Repeat(" ", MaxIndexSize)
	if _, err := ParseIndex([]byte(in)); err == nil {
		t.Fatal("oversize index accepted")
	}
	// Exactly at the limit is fine.
	in = validIndex + strings.Repeat(" ", MaxIndexSize-len(validIndex))
	if len(in) != MaxIndexSize {
		t.Fatalf("test setup: len %d", len(in))
	}
	if _, err := ParseIndex([]byte(in)); err != nil {
		t.Fatalf("index at the size limit rejected: %v", err)
	}
}

func TestParseVersion(t *testing.T) {
	good := map[string][3]int{
		"0.8.0":         {0, 8, 0},
		"v0.8.0":        {0, 8, 0},
		"1.22.333":      {1, 22, 333},
		"10.0.0":        {10, 0, 0},
		"0.0.0":         {0, 0, 0},
		"999999999.1.2": {999999999, 1, 2},
	}
	for in, want := range good {
		got, ok := ParseVersion(in)
		if !ok || got != want {
			t.Errorf("ParseVersion(%q) = %v, %v; want %v", in, got, ok, want)
		}
	}
	bad := []string{
		"", "v", "dev", "mac-abc123", "1", "1.2", "1.2.3.4", "1.2.3-rc1", "1.2.3+b",
		"vv1.2.3", "V1.2.3", " 1.2.3", "1.2.3 ", "1..3", ".1.2", "1.2.", "01.2.3",
		"1.02.3", "1.2.03", "-1.2.3", "+1.2.3", "1.2.x", "1.2.3\n", "1234567890.0.0",
		"１.2.3",
	}
	for _, in := range bad {
		if got, ok := ParseVersion(in); ok {
			t.Errorf("ParseVersion(%q) = %v, accepted", in, got)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"0.8.0", "0.8.0", 0, true},
		{"v0.8.0", "0.8.0", 0, true},
		{"0.8.1", "0.8.0", 1, true},
		{"0.8.0", "0.8.1", -1, true},
		{"0.10.0", "0.9.9", 1, true},
		{"1.0.0", "0.99.99", 1, true},
		{"0.9.9", "1.0.0", -1, true},
		{"2.0.0", "10.0.0", -1, true},
		{"dev", "0.8.0", 0, false},
		{"0.8.0", "dev", 0, false},
		{"0.8.0-rc1", "0.8.0", 0, false},
		{"", "", 0, false},
	}
	for _, tc := range cases {
		got, ok := CompareVersions(tc.a, tc.b)
		if got != tc.want || ok != tc.ok {
			t.Errorf("CompareVersions(%q, %q) = %d, %v; want %d, %v", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
}

func testKeyEntry(t *testing.T, pub minisign.PublicKey) trust.KeyEntry {
	t.Helper()
	text, err := pub.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	return trust.KeyEntry{Label: "test", PubKey: string(text)}
}

func TestVerifyIndexWithKeys(t *testing.T) {
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := []trust.KeyEntry{testKeyEntry(t, pub)}
	content := []byte(validIndex)
	sig := minisign.SignWithComments(priv, content, "obacht-agent release-index v0.8.0", "test")

	idx, err := VerifyIndexWithKeys(keys, content, sig)
	if err != nil {
		t.Fatalf("valid signed index rejected: %v", err)
	}
	if idx.Version != "0.8.0" {
		t.Fatalf("version = %q", idx.Version)
	}

	// No keys -> ErrNoKeys, unchanged.
	if _, err := VerifyIndexWithKeys(nil, content, sig); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("no keys: got %v, want ErrNoKeys", err)
	}
	// Tampered content.
	tampered := []byte(strings.Replace(validIndex, "0.8.0", "0.9.0", 1))
	if _, err := VerifyIndexWithKeys(keys, tampered, sig); err == nil || errors.Is(err, ErrNoKeys) {
		t.Fatalf("tampered index: got %v, want rejection", err)
	}
	// Wrong key.
	otherPub, _, _ := minisign.GenerateKey(rand.Reader)
	if _, err := VerifyIndexWithKeys([]trust.KeyEntry{testKeyEntry(t, otherPub)}, content, sig); err == nil {
		t.Fatal("index verified under the wrong key")
	}
	// Garbage signature.
	if _, err := VerifyIndexWithKeys(keys, content, []byte("nope")); err == nil {
		t.Fatal("garbage signature accepted")
	}
	// Valid signature over an invalid index -> parse error.
	bad := []byte(`{"schema":2}`)
	if _, err := VerifyIndexWithKeys(keys, bad, minisign.Sign(priv, bad)); err == nil {
		t.Fatal("signed but invalid index accepted")
	}
}

func TestVerifyIndexUsesEmbeddedKey(t *testing.T) {
	withTrustDir(t, t.TempDir()+"/missing")
	_, err := VerifyIndex([]byte(validIndex), []byte("not a sig"))
	if err == nil {
		t.Fatal("garbage signature accepted")
	}
	if errors.Is(err, ErrNoKeys) {
		t.Fatal("embedded release key did not load (got ErrNoKeys)")
	}
}
