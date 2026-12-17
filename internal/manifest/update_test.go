package manifest

// TestUnmarshalUpdateBlock, TestUpdateValidate, TestAutoUpdateAllowed and
// TestCompareSpecVersions are copied verbatim from obacht-template-spec
// go/manifest/manifest_test.go (origin/main 4b08332). Only the decode in
// TestUnmarshalUpdateBlock goes through ExtractUpdate (the agent has no
// Manifest type) and SupportedSpecVersion is the agent's internal/spec one.

import (
	"errors"
	"strings"
	"testing"

	"github.com/obacht-dev/obacht-agent/internal/spec"
)

func TestUnmarshalUpdateBlock(t *testing.T) {
	const y = `
apiVersion: obacht.dev/v2
kind: Template
metadata: { name: demo, displayName: Demo, version: "2.1.0" }
spec:
  minSpecVersion: "v2.1"
  compatibility: { architectures: ["linux/arm64"] }
  runtime: { type: container, container: { image: "x/y:1@sha256:0000000000000000000000000000000000000000000000000000000000000000" } }
  update:
    mode: manual
    minFrom: "2.0.3"
    security: true
    notes: "Back up first, the database is migrated on start."
`
	u, err := ExtractUpdate([]byte(y))
	if err != nil {
		t.Fatalf("valid block rejected: %v", err)
	}
	if u == nil || u.Mode != UpdateModeManual || u.MinFrom != "2.0.3" || !u.Security || u.Notes == "" {
		t.Fatalf("update block not decoded: %+v", u)
	}
}

func TestUpdateValidate(t *testing.T) {
	var nilU *Update
	if err := nilU.Validate("1.0.0"); err != nil {
		t.Fatalf("nil block must be valid: %v", err)
	}
	if nilU.EffectiveMode() != UpdateModeAuto || (&Update{}).EffectiveMode() != UpdateModeAuto {
		t.Fatal("default mode must be auto")
	}
	bad := []Update{
		{Mode: "automatic"},
		{MinFrom: "1.2"},
		{MinFrom: "v1.2.3"},
		{MinFrom: "1.2.3-rc1"},
		{MinFrom: "1.3.0"}, // higher than the manifest version below
		{Notes: strings.Repeat("x", UpdateNotesMaxLen+1)},
	}
	for i, u := range bad {
		u := u
		if err := u.Validate("1.2.5"); err == nil {
			t.Errorf("case %d: %+v must be rejected", i, u)
		}
	}
	ok := Update{Mode: UpdateModeAuto, MinFrom: "1.2.5", Notes: strings.Repeat("ä", UpdateNotesMaxLen)}
	if err := ok.Validate("1.2.5"); err != nil {
		t.Errorf("valid block rejected: %v", err)
	}
}

func TestAutoUpdateAllowed(t *testing.T) {
	cases := []struct {
		installed, candidate string
		u                    *Update
		want                 bool
		reason               string
	}{
		{"1.2.3", "1.2.4", nil, true, ""},
		{"1.2.3", "1.3.0", &Update{}, true, ""},
		{"1.2.3", "1.10.0", &Update{Mode: UpdateModeAuto}, true, ""},
		{"1.9.0", "1.10.0", nil, true, ""}, // numeric, not lexical
		{"1.2.3", "1.2.3", nil, false, UpdateBlockedNotNewer},
		{"1.2.3", "1.2.2", nil, false, UpdateBlockedNotNewer},
		{"1.2.3", "2.0.0", nil, false, UpdateBlockedMajor},
		{"1.2.3", "2.0.0", &Update{Mode: UpdateModeAuto}, false, UpdateBlockedMajor},
		{"0.9.0", "1.0.0", nil, false, UpdateBlockedMajor},
		{"1.2.3", "1.2.4", &Update{Mode: UpdateModeManual}, false, UpdateBlockedManual},
		{"1.2.3", "1.4.0", &Update{MinFrom: "1.3.0"}, false, UpdateBlockedMinFrom},
		{"1.3.0", "1.4.0", &Update{MinFrom: "1.3.0"}, true, ""},
		{"1.2.3", "1.2.4-rc1", nil, false, UpdateBlockedBadVersion},
		{"unknown", "1.2.4", nil, false, UpdateBlockedBadVersion},
		{"", "1.2.4", nil, false, UpdateBlockedBadVersion},
		{"1.2.3", "1.2.4", &Update{MinFrom: "nope"}, false, UpdateBlockedBadVersion},
	}
	for _, c := range cases {
		got, reason := AutoUpdateAllowed(c.installed, c.candidate, c.u)
		if got != c.want || reason != c.reason {
			t.Errorf("AutoUpdateAllowed(%q, %q, %+v) = %v, %q; want %v, %q",
				c.installed, c.candidate, c.u, got, reason, c.want, c.reason)
		}
	}
}

func TestCompareSpecVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"v2.9", "v2.10", -1, true},
		{"v2.10", "v2.9", 1, true},
		{"v2.10", "v2.10", 0, true},
		{"v2.4", spec.SupportedSpecVersion, -1, true},
		{"v3.0", "v2.10", 1, true},
		{"2.9", "v2.10", 0, false},
		{"v2", "v2.10", 0, false},
		{"v2.9.1", "v2.10", 0, false},
	}
	for _, c := range cases {
		got, ok := CompareSpecVersions(c.a, c.b)
		if got != c.want || ok != c.ok {
			t.Errorf("CompareSpecVersions(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}

// --- agent-only tests ---

func TestExtractUpdateAbsentAndInvalid(t *testing.T) {
	u, err := ExtractUpdate([]byte("metadata: {name: a, version: \"1.0.0\"}\nspec: {}\n"))
	if err != nil || u != nil {
		t.Fatalf("absent block = %+v, %v; want nil, nil", u, err)
	}
	if u.EffectiveMode() != UpdateModeAuto {
		t.Fatal("absent block must behave like auto")
	}
	// minFrom above metadata.version is invalid in a signed manifest too.
	_, err = ExtractUpdate([]byte("metadata: {name: a, version: \"1.0.0\"}\nspec: {update: {minFrom: \"1.1.0\"}}\n"))
	if err == nil {
		t.Fatal("minFrom > version must be rejected")
	}
	if _, err := ExtractUpdate([]byte("spec: [")); err == nil {
		t.Fatal("unparseable manifest must be an error")
	}
}

func TestCheckBinding(t *testing.T) {
	m := []byte("metadata:\n  name: vaultwarden\n  version: \"1.2.3\"\n")
	if err := CheckBinding(m, "vaultwarden"); err != nil {
		t.Fatalf("matching name rejected: %v", err)
	}
	for _, id := range []string{"", "vaultwarden2", "Vaultwarden", "whoami"} {
		if err := CheckBinding(m, id); !errors.Is(err, ErrBinding) {
			t.Errorf("template id %q accepted (err %v)", id, err)
		}
	}
	if err := CheckBinding([]byte("metadata: {version: \"1.0.0\"}\n"), ""); !errors.Is(err, ErrBinding) {
		t.Error("missing name must not match an empty template id")
	}
	if err := CheckBinding([]byte("metadata: {name: x}\n"), "x"); !errors.Is(err, ErrBinding) {
		t.Error("missing metadata.version must be rejected")
	}
	if err := CheckBinding([]byte("metadata: ["), "x"); !errors.Is(err, ErrBinding) {
		t.Error("unparseable manifest must be rejected")
	}
}

func TestCheckRequirements(t *testing.T) {
	mk := func(minSpec, minAgent string) []byte {
		s := "metadata: {name: x, version: \"1.0.0\"}\nspec:\n"
		if minSpec != "" {
			s += "  minSpecVersion: \"" + minSpec + "\"\n"
		}
		if minAgent != "" {
			s += "  minAgentVersion: \"" + minAgent + "\"\n"
		}
		return []byte(s)
	}
	cases := []struct {
		minSpec, minAgent, agent, supported string
		wantField                           string // "" = ok
	}{
		{"", "", "0.9.0", "v2.10", ""},
		{"v2.9", "", "0.9.0", "v2.10", ""},
		{"v2.10", "", "0.9.0", "v2.10", ""},
		{"v2.11", "", "0.9.0", "v2.10", "minSpecVersion"},
		{"v3.0", "", "0.9.0", "v2.10", "minSpecVersion"},
		{"v2.10", "", "0.9.0", "v2.9", "minSpecVersion"}, // numeric: v2.10 > v2.9
		{"2.2", "", "0.9.0", "v2.10", "minSpecVersion"},  // unparseable fails closed
		{"", "0.9.0", "0.9.0", "v2.10", ""},
		{"", "0.9.0", "v0.9.0", "v2.10", ""},
		{"", "0.9.0", "0.10.0", "v2.10", ""},
		{"", "0.10.0", "0.9.0", "v2.10", "minAgentVersion"},
		{"", "0.9.1", "0.9.0", "v2.10", "minAgentVersion"},
		{"", "9.0.0", "dev", "v2.10", ""},
		{"", "9.0.0", "mac-abc1234", "v2.10", ""},
		{"", "9.0.0", "", "v2.10", ""},
		{"", "0.9", "0.9.0", "v2.10", "minAgentVersion"}, // unparseable fails closed
	}
	for _, c := range cases {
		err := checkRequirements(mk(c.minSpec, c.minAgent), c.agent, c.supported)
		var re *RequirementError
		switch {
		case c.wantField == "" && err != nil:
			t.Errorf("%+v: unexpected %v", c, err)
		case c.wantField != "" && (!errors.As(err, &re) || re.Field != c.wantField):
			t.Errorf("%+v: err = %v, want RequirementError on %s", c, err, c.wantField)
		}
	}
	// The exported wrapper uses the agent's SupportedSpecVersion.
	if err := CheckRequirements(mk(spec.SupportedSpecVersion, ""), "dev"); err != nil {
		t.Fatalf("own spec revision rejected: %v", err)
	}
}
