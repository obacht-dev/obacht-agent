package selfupdate

import (
	"errors"
	"fmt"
	"io"

	"github.com/obacht-dev/obacht-agent/internal/trust"
)

// ErrNoKeys is returned by VerifyFile when no release keys are trusted
// (empty embedded set and empty release-trust.d). Callers distinguish it
// from a genuine signature failure: "cannot verify" is a migration-phase
// skip, a real failure is fatal.
var ErrNoKeys = errors.New("no release signing keys trusted")

// LoadReleaseKeys returns the embedded release keys plus any operator keys
// dropped under ReleaseTrustDir. A missing dir is not an error. The dir is
// only honoured when it and every key file in it are root-owned, not
// symlinks and not group/world-writable; otherwise it is ignored with a
// warning on stderr and only the embedded keys are returned (fail closed:
// a bad drop-in never adds trust). The error return is kept for API
// stability and is currently always nil.
func LoadReleaseKeys() ([]trust.KeyEntry, error) {
	return loadReleaseKeysFrom(releaseTrustDir, releaseTrustOwnerUID, releaseTrustWarn), nil
}

func loadReleaseKeysFrom(dir string, ownerUID uint32, warn io.Writer) []trust.KeyEntry {
	keys := make([]trust.KeyEntry, 0, len(EmbeddedReleaseKeys))
	keys = append(keys, EmbeddedReleaseKeys...)
	extra, err := loadReleaseTrustDir(dir, ownerUID)
	if err != nil {
		if warn != nil {
			fmt.Fprintf(warn, "warning: ignoring %s: %v\n", dir, err)
		}
		return keys
	}
	return append(keys, extra...)
}

// VerifyFile checks that sig is a valid minisign signature over content
// under a trusted release key. Returns ErrNoKeys when nothing is trusted
// (so the caller can choose to skip during the signing-migration window),
// nil on success, and a non-nil, non-ErrNoKeys error on a real signature
// rejection (which must be fatal).
func VerifyFile(content, sig []byte) error {
	keys, err := LoadReleaseKeys()
	if err != nil {
		return err
	}
	return verifyWithKeys(keys, content, sig)
}

// verifyWithKeys is the testable core of VerifyFile: it keeps the
// ErrNoKeys-vs-rejection contract independent of the (now populated)
// embedded key set.
func verifyWithKeys(keys []trust.KeyEntry, content, sig []byte) error {
	if len(keys) == 0 {
		return ErrNoKeys
	}
	bundle, err := trust.New(keys)
	if err != nil {
		return err
	}
	return bundle.Verify(content, sig)
}
