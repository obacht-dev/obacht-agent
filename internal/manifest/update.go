package manifest

// The v2.10 update classification and the version helpers below are copied
// from obacht-template-spec go/manifest/manifest.go (origin/main 4b08332,
// "spec v2.10: spec.update, the signed update classification"), together
// with their test tables (update_test.go). The agent does not import that
// module. Keep both copies in sync: AutoUpdateAllowed is the single
// definition of the unattended-update rule.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Update modes (v2.10).
const (
	UpdateModeAuto   = "auto"
	UpdateModeManual = "manual"
)

// Update is the v2.10 signed update classification. A nil *Update is valid
// and behaves like mode "auto" with no minFrom.
type Update struct {
	// Mode is "auto" (default) or "manual". Manual means the user has to
	// trigger this update: one-way migration, changed required config,
	// manual steps.
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`
	// MinFrom is the lowest installed version that may take this update
	// unattended. Empty means any older version with the same major.
	MinFrom string `yaml:"minFrom,omitempty" json:"minFrom,omitempty"`
	// Security marks a version that fixes a security issue.
	Security bool `yaml:"security,omitempty" json:"security,omitempty"`
	// Notes is a short plain-text note for the user (max 500 characters).
	Notes string `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// UpdateNotesMaxLen bounds Update.Notes.
const UpdateNotesMaxLen = 500

// Validate checks the block on its own. manifestVersion is metadata.version
// of the manifest carrying it; pass "" to skip the minFrom <= version check.
func (u *Update) Validate(manifestVersion string) error {
	if u == nil {
		return nil
	}
	if u.Mode != "" && u.Mode != UpdateModeAuto && u.Mode != UpdateModeManual {
		return fmt.Errorf("update.mode must be %q or %q", UpdateModeAuto, UpdateModeManual)
	}
	if len([]rune(u.Notes)) > UpdateNotesMaxLen {
		return fmt.Errorf("update.notes must be at most %d characters", UpdateNotesMaxLen)
	}
	if u.MinFrom != "" {
		mf, ok := parseCoreVersion(u.MinFrom)
		if !ok {
			return errors.New("update.minFrom must be a plain MAJOR.MINOR.PATCH version")
		}
		if manifestVersion != "" {
			mv, ok := parseCoreVersion(manifestVersion)
			if ok && compareCore(mf, mv) > 0 {
				return errors.New("update.minFrom must not be higher than metadata.version")
			}
		}
	}
	return nil
}

// EffectiveMode returns the mode with the default applied. Safe on nil.
func (u *Update) EffectiveMode() string {
	if u == nil || u.Mode == "" {
		return UpdateModeAuto
	}
	return u.Mode
}

// Reasons returned by AutoUpdateAllowed when the answer is no. They are
// stable identifiers, meant for events and UI lookups.
const (
	UpdateBlockedNotNewer   = "not_newer"
	UpdateBlockedBadVersion = "bad_version"
	UpdateBlockedMajor      = "major"
	UpdateBlockedManual     = "manual"
	UpdateBlockedMinFrom    = "min_from"
)

// AutoUpdateAllowed is the single definition of "may an agent apply this
// version without the user". installed is the version running on the device,
// candidate is metadata.version of the verified new manifest, u its
// spec.update block (may be nil). It returns false with one of the
// UpdateBlocked* reasons unless ALL of these hold:
//
//   - both versions are plain MAJOR.MINOR.PATCH (pre-release or build
//     suffixes are never applied unattended),
//   - candidate is strictly newer than installed,
//   - the major version is unchanged,
//   - the mode is not "manual",
//   - installed is >= minFrom when minFrom is set.
//
// It only answers the manifest side. Device policy, wait time, health and
// config compatibility are the agent's business.
func AutoUpdateAllowed(installed, candidate string, u *Update) (bool, string) {
	iv, ok1 := parseCoreVersion(installed)
	cv, ok2 := parseCoreVersion(candidate)
	if !ok1 || !ok2 {
		return false, UpdateBlockedBadVersion
	}
	if compareCore(cv, iv) <= 0 {
		return false, UpdateBlockedNotNewer
	}
	if cv[0] != iv[0] {
		return false, UpdateBlockedMajor
	}
	if u.EffectiveMode() == UpdateModeManual {
		return false, UpdateBlockedManual
	}
	if u != nil && u.MinFrom != "" {
		mf, ok := parseCoreVersion(u.MinFrom)
		if !ok {
			return false, UpdateBlockedBadVersion
		}
		if compareCore(iv, mf) < 0 {
			return false, UpdateBlockedMinFrom
		}
	}
	return true, ""
}

// CompareSpecVersions compares two spec revisions numerically ("v2.9" <
// "v2.10"; as plain strings they sort the other way round). It returns -1, 0
// or 1, and ok=false when either side is not of the form v<major>.<minor>.
func CompareSpecVersions(a, b string) (cmp int, ok bool) {
	pa, oka := parseSpecVersion(a)
	pb, okb := parseSpecVersion(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < 2; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func parseSpecVersion(s string) ([2]int, bool) {
	var out [2]int
	if !strings.HasPrefix(s, "v") {
		return out, false
	}
	v, ok := parseCoreVersion(s[1:] + ".0")
	if !ok {
		return out, false
	}
	out[0], out[1] = v[0], v[1]
	return out, true
}

// parseCoreVersion parses a strict MAJOR.MINOR.PATCH version (no "v" prefix,
// no pre-release or build suffix, no leading "+"/"-" signs).
func parseCoreVersion(s string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		if p == "" || len(p) > 9 {
			return out, false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return out, false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func compareCore(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// --- agent-only below (not part of the copied spec code) ---

// ExtractUpdate returns the manifest's spec.update block, nil when the
// manifest has none (which means mode auto, no minFrom). A block that does
// not parse or fails Update.Validate against metadata.version is an error:
// callers must then treat the version as not auto-updatable. Call it on
// verified bytes only.
func ExtractUpdate(manifestBytes []byte) (*Update, error) {
	var probe struct {
		Metadata struct {
			Version string `yaml:"version"`
		} `yaml:"metadata"`
		Spec struct {
			Update *Update `yaml:"update"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(manifestBytes, &probe); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if err := probe.Spec.Update.Validate(probe.Metadata.Version); err != nil {
		return nil, err
	}
	return probe.Spec.Update, nil
}
