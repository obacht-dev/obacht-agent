package container

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/obacht-dev/obacht-agent/internal/diskcheck"
)

// fakeDocker is a tiny docker engine API on a unix socket that records the
// order of calls. It holds one existing container "obacht-<id>" running
// image sha256:old with a stale config hash; the new image is missing until
// pulled.
type fakeDocker struct {
	mu       sync.Mutex
	calls    []string
	pullFail bool
	pulled   bool
}

func (f *fakeDocker) record(s string) {
	f.mu.Lock()
	f.calls = append(f.calls, s)
	f.mu.Unlock()
}

func (f *fakeDocker) index(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func (f *fakeDocker) handler(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/v1.43")
	f.record(r.Method + " " + p)
	switch {
	case r.Method == http.MethodGet && p == "/containers/json":
		_ = json.NewEncoder(w).Encode([]map[string]any{{
			"Id": "cid-old", "Names": []string{"/obacht-app-1"}, "State": "running",
			"Labels": map[string]string{"obacht.config.hash": "stale"}, "ImageID": "sha256:old",
		}})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json"):
		f.mu.Lock()
		pulled := f.pulled
		f.mu.Unlock()
		if !pulled {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"RepoDigests": []string{"example/app@sha256:" + strings.Repeat("b", 64)}, "Config": map[string]any{"User": ""}})
	case r.Method == http.MethodPost && p == "/images/create":
		f.mu.Lock()
		fail := f.pullFail
		if !fail {
			f.pulled = true
		}
		f.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"manifest unknown"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"Download complete","id":"l1"}`))
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && p == "/containers/create":
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"cid-new"}`))
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/images/"):
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func newFakeDockerDriver(t *testing.T) (*Driver, *fakeDocker) {
	t.Helper()
	// Short path: unix socket paths are limited to ~100 bytes on macOS.
	dir, err := os.MkdirTemp("", "fd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fd := &fakeDocker{}
	srv := &http.Server{Handler: http.HandlerFunc(fd.handler)}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	t.Setenv(diskcheck.MinFreeBytesEnv, "1")
	return New(sock), fd
}

var updateSpec = Spec{Image: "example/app@sha256:" + strings.Repeat("b", 64)}

// An update pulls the new image while the old container still runs; the
// old container is removed only after the pull succeeded.
func TestApplyPullsBeforeRemovingOldContainer(t *testing.T) {
	d, fd := newFakeDockerDriver(t)
	applied, err := d.Apply(context.Background(), "app-1", "app", updateSpec)
	if err != nil || !applied {
		t.Fatalf("apply = %v, %v", applied, err)
	}
	pull, remove := fd.index("POST /images/create"), fd.index("DELETE /containers/cid-old")
	if pull < 0 || remove < 0 || pull > remove {
		t.Fatalf("pull at %d, remove at %d: the old container went first: %v", pull, remove, fd.calls)
	}
	if fd.index("DELETE /images/sha256:old") < 0 {
		t.Error("old image not reclaimed on a normal update")
	}
}

func TestApplyPullFailureKeepsOldContainer(t *testing.T) {
	d, fd := newFakeDockerDriver(t)
	fd.pullFail = true
	if _, err := d.Apply(context.Background(), "app-1", "app", updateSpec); err == nil {
		t.Fatal("pull failure not reported")
	}
	if fd.index("DELETE /containers/") >= 0 {
		t.Errorf("old container removed although the pull failed: %v", fd.calls)
	}
}

func TestApplyImageKeeperHoldsOldImage(t *testing.T) {
	d, fd := newFakeDockerDriver(t)
	var kept []string
	d.SetImageKeeper(func(instanceID, imageID string) bool {
		kept = append(kept, instanceID+"="+imageID)
		return true
	})
	if _, err := d.Apply(context.Background(), "app-1", "app", updateSpec); err != nil {
		t.Fatal(err)
	}
	if fd.index("DELETE /images/") >= 0 {
		t.Errorf("held image deleted: %v", fd.calls)
	}
	if len(kept) != 1 || kept[0] != "app-1=sha256:old" {
		t.Errorf("keeper saw %v", kept)
	}
	d.RemoveImage(context.Background(), "sha256:old")
	if fd.index("DELETE /images/sha256:old") < 0 {
		t.Error("RemoveImage did not delete")
	}
}
