package selfupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/obacht-dev/obacht-agent/internal/trust"
)

// Release index (release.json), contract C1.
//
// Every agent release carries a release.json plus release.json.minisig,
// signed with the offline release key (trusted comment
// "obacht-agent release-index v<version>"). The index tells the device
// which version a release is, the sha256 of every asset, and how the
// release wants to be rolled out (auto/manual, min_from, security, notes).
// The device decides on its own whether to install it; the index only
// describes the release.

// IndexSchema is the only release.json schema this agent understands.
const IndexSchema = 1

// MaxIndexSize caps release.json. Anything larger is rejected before
// parsing.
const MaxIndexSize = 64 << 10

// MaxIndexNotes caps update.notes (in characters).
const MaxIndexNotes = 500

// IndexInstallAsset must always be present in Index.Assets.
const IndexInstallAsset = "install.sh"

// Update modes.
const (
	IndexModeAuto   = "auto"
	IndexModeManual = "manual"
)

// Index is a parsed, validated release.json.
type Index struct {
	Schema     int               `json:"schema"`
	Version    string            `json:"version"`
	ReleasedAt time.Time         `json:"released_at"`
	Assets     map[string]string `json:"assets"`
	Update     IndexUpdate       `json:"update"`
}

// IndexUpdate is the rollout hint of a release.
type IndexUpdate struct {
	// Mode is "auto" or "manual" ("auto" when absent).
	Mode string `json:"mode"`
	// MinFrom is empty or a strict X.Y.Z: installs below it must update
	// manually first.
	MinFrom  string `json:"min_from"`
	Security bool   `json:"security"`
	Notes    string `json:"notes"`
}

// ParseIndex decodes and strictly validates a release.json. Unknown keys
// are ignored (forward compatible); everything the agent relies on is
// checked.
func ParseIndex(b []byte) (*Index, error) {
	if len(b) > MaxIndexSize {
		return nil, fmt.Errorf("release index too large (%d bytes, max %d)", len(b), MaxIndexSize)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, errors.New("release index is empty")
	}
	var idx Index
	if err := json.Unmarshal(b, &idx); err != nil {
		return nil, fmt.Errorf("release index: invalid json: %w", err)
	}
	if idx.Schema != IndexSchema {
		return nil, fmt.Errorf("release index: unsupported schema %d (want %d)", idx.Schema, IndexSchema)
	}
	if !isStrictVersion(idx.Version) {
		return nil, fmt.Errorf("release index: invalid version %q (want X.Y.Z)", idx.Version)
	}
	if len(idx.Assets) == 0 {
		return nil, errors.New("release index: no assets")
	}
	for name, sum := range idx.Assets {
		if !validAssetName(name) {
			return nil, fmt.Errorf("release index: invalid asset name %q", name)
		}
		if _, ok := parseSHA256(sum); !ok {
			return nil, fmt.Errorf("release index: asset %q: invalid hash %q (want sha256:<64 lowercase hex>)", name, sum)
		}
	}
	if _, ok := idx.Assets[IndexInstallAsset]; !ok {
		return nil, fmt.Errorf("release index: asset %q missing", IndexInstallAsset)
	}
	switch idx.Update.Mode {
	case "":
		idx.Update.Mode = IndexModeAuto
	case IndexModeAuto, IndexModeManual:
	default:
		return nil, fmt.Errorf("release index: invalid update.mode %q", idx.Update.Mode)
	}
	if idx.Update.MinFrom != "" && !isStrictVersion(idx.Update.MinFrom) {
		return nil, fmt.Errorf("release index: invalid update.min_from %q (want X.Y.Z)", idx.Update.MinFrom)
	}
	if n := utf8.RuneCountInString(idx.Update.Notes); n > MaxIndexNotes {
		return nil, fmt.Errorf("release index: update.notes too long (%d chars, max %d)", n, MaxIndexNotes)
	}
	return &idx, nil
}

// VerifyIndex checks the minisign signature of a release.json under the
// trusted release keys and then parses it. ErrNoKeys is returned unchanged
// so callers can tell "cannot verify" from "rejected".
func VerifyIndex(content, sig []byte) (*Index, error) {
	keys, err := LoadReleaseKeys()
	if err != nil {
		return nil, err
	}
	return VerifyIndexWithKeys(keys, content, sig)
}

// VerifyIndexWithKeys is VerifyIndex over an explicit key set (tests, and
// callers that already loaded the keys).
func VerifyIndexWithKeys(keys []trust.KeyEntry, content, sig []byte) (*Index, error) {
	if err := verifyWithKeys(keys, content, sig); err != nil {
		return nil, err
	}
	return ParseIndex(content)
}

// AssetSHA256 returns the lowercase sha256 hex (without the "sha256:"
// prefix) of the named asset.
func (i *Index) AssetSHA256(name string) (string, bool) {
	if i == nil {
		return "", false
	}
	sum, ok := i.Assets[name]
	if !ok {
		return "", false
	}
	return parseSHA256(sum)
}

// ParseVersion parses a strict MAJOR.MINOR.PATCH version (digits only, no
// leading zeros, no pre-release or build suffix). A single leading "v" is
// accepted. Anything else ("dev", "mac-abc123", "0.8.0-rc1") is not
// comparable and returns false.
func ParseVersion(s string) ([3]int, bool) {
	var out [3]int
	s = strings.TrimPrefix(s, "v")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		if p == "" || len(p) > 9 {
			return out, false
		}
		if len(p) > 1 && p[0] == '0' {
			return out, false
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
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

// CompareVersions compares two strict versions: -1 if a < b, 0 if equal,
// 1 if a > b. ok is false when either side is not comparable.
func CompareVersions(a, b string) (int, bool) {
	va, ok := ParseVersion(a)
	if !ok {
		return 0, false
	}
	vb, ok := ParseVersion(b)
	if !ok {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		switch {
		case va[i] < vb[i]:
			return -1, true
		case va[i] > vb[i]:
			return 1, true
		}
	}
	return 0, true
}

// isStrictVersion is ParseVersion without the "v" allowance: the index
// carries bare versions only.
func isStrictVersion(s string) bool {
	if strings.HasPrefix(s, "v") {
		return false
	}
	_, ok := ParseVersion(s)
	return ok
}

// parseSHA256 accepts exactly "sha256:" + 64 lowercase hex chars and
// returns the hex part.
func parseSHA256(s string) (string, bool) {
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) {
		return "", false
	}
	h := s[len(prefix):]
	if len(h) != 64 {
		return "", false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return h, true
}

// validAssetName rejects names that could be abused as paths. Release
// asset names are plain file names.
func validAssetName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 255 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '/' || c == '\\' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}
