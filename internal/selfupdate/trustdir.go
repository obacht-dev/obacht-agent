package selfupdate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"aead.dev/minisign"
	"github.com/obacht-dev/obacht-agent/internal/trust"
)

// release-trust.d hardening (contract C2).
//
// Keys under ReleaseTrustDir decide which agent code a device runs, so the
// drop-in is only honoured when nobody but root could have put a key
// there: the directory and every *.pub in it must be owned by root, must
// not be symlinks and must not be group- or world-writable. If anything is
// off, the whole directory is ignored with a warning on stderr and only
// the embedded keys count. That never widens trust (fail closed).

// Test seams. Production values: the fixed system path, root, stderr.
var (
	releaseTrustDir                     = ReleaseTrustDir
	releaseTrustOwnerUID                = uint32(0)
	releaseTrustWarn          io.Writer = os.Stderr
	maxReleaseTrustKeyFileLen int64     = 4 << 10
)

// loadReleaseTrustDir returns the operator keys under dir, or an error
// describing why the dir must be ignored. A missing dir yields no keys and
// no error.
func loadReleaseTrustDir(dir string, ownerUID uint32) ([]trust.KeyEntry, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("directory is a symlink")
	}
	if !fi.IsDir() {
		return nil, errors.New("not a directory")
	}
	if err := checkTrustOwnerPerm(fi, ownerUID); err != nil {
		return nil, fmt.Errorf("directory: %w", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".pub") {
			names = append(names, ent.Name())
		}
	}
	sort.Strings(names)

	var out []trust.KeyEntry
	for _, name := range names {
		p := filepath.Join(dir, name)
		lfi, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is a symlink", name)
		}
		if lfi.IsDir() {
			// Same as trust.LoadFromDir: a sub-directory is not a key.
			continue
		}
		data, err := readTrustKeyFile(p, ownerUID)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		var pk minisign.PublicKey
		if err := pk.UnmarshalText([]byte(strings.TrimSpace(string(data)))); err != nil {
			return nil, fmt.Errorf("%s: invalid minisign public key: %w", name, err)
		}
		out = append(out, trust.KeyEntry{Label: name, PubKey: string(data)})
	}
	return out, nil
}

// readTrustKeyFile opens a key file without following symlinks and checks
// owner and mode on the opened descriptor, so a swap between the check and
// the read cannot slip a different file in.
func readTrustKeyFile(p string, ownerUID uint32) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if err := checkTrustOwnerPerm(fi, ownerUID); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxReleaseTrustKeyFileLen+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxReleaseTrustKeyFileLen {
		return nil, errors.New("key file too large")
	}
	return data, nil
}

func checkTrustOwnerPerm(fi os.FileInfo, ownerUID uint32) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot determine owner")
	}
	if uint32(st.Uid) != ownerUID {
		return fmt.Errorf("owned by uid %d, want %d", st.Uid, ownerUID)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("group- or world-writable (mode %04o)", fi.Mode().Perm())
	}
	return nil
}
