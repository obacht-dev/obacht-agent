package compose

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/obacht-dev/obacht-agent/internal/diskcheck"
)

// imageStore fakes the docker CLI's local image store: `image inspect`
// answers from present, a pull adds the ref (unless it is in failPull),
// `image rm` records the id.
type imageStore struct {
	mu       sync.Mutex
	present  map[string]string // ref -> image id
	failPull map[string]bool
	calls    []string
	removed  []string
}

func (s *imageStore) run(_ context.Context, _ bool, args ...string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	joined := strings.Join(args, " ")
	s.calls = append(s.calls, joined)
	switch {
	case len(args) == 5 && args[0] == "image" && args[1] == "inspect":
		if id, ok := s.present[args[4]]; ok {
			return []byte(id + "\n"), nil
		}
		return []byte("Error: No such image"), errors.New("exit status 1")
	case len(args) == 2 && args[0] == "pull":
		if s.failPull[args[1]] {
			return []byte("manifest unknown"), errors.New("exit status 1")
		}
		s.present[args[1]] = "sha256:id-" + strings.SplitN(args[1], ":", 2)[0]
	case len(args) == 3 && args[0] == "image" && args[1] == "rm":
		s.removed = append(s.removed, args[2])
	}
	return nil, nil
}

func (s *imageStore) ran(sub string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

var (
	webRef = "web:1@sha256:" + strings.Repeat("a", 64)
	dbRef  = "db:2@sha256:" + strings.Repeat("b", 64)
)

func twoImageSpec(env string) Spec {
	return Spec{
		ComposeBody:    "services:\n  web:\n    image: web:1\n    environment:\n      " + env + ": x\n  db:\n    image: db:2\n",
		PrimaryService: "web",
		PrimaryPort:    80,
		ImageDigests: map[string]string{
			"web:1": "sha256:" + strings.Repeat("a", 64),
			"db:2":  "sha256:" + strings.Repeat("b", 64),
		},
	}
}

func newImageStoreDriver(t *testing.T) (*Driver, *imageStore) {
	t.Helper()
	d := New(t.TempDir(), fakeSecrets{}, DockerCLI{}, nil)
	s := &imageStore{present: map[string]string{}, failPull: map[string]bool{}}
	d.SetCommandRunner(s.run)
	return d, s
}

// A changed body whose images are all on disk pulls nothing, so a low disk
// must not fail it: the template auto-update pre-pulls the new images after
// its own disk check, and its apply and its rollback both land here.
func TestApplySkipsDiskCheckWhenImagesPresent(t *testing.T) {
	t.Setenv(diskcheck.MinFreeBytesEnv, "18446744073709551615") // "disk full"
	ctx := context.Background()
	d, s := newImageStoreDriver(t)
	s.present[webRef] = "sha256:web"
	s.present[dbRef] = "sha256:db"

	changed, err := d.Apply(ctx, "demo-1", "demo", twoImageSpec("A"))
	if err != nil || !changed {
		t.Fatalf("Apply = %v, %v; want changed, no error", changed, err)
	}
	if !s.ran(" up -d") {
		t.Fatalf("compose up did not run: %v", s.calls)
	}

	// One image missing: `up` would pull, so the disk check applies.
	delete(s.present, dbRef)
	s.calls = nil
	_, err = d.Apply(ctx, "demo-1", "demo", twoImageSpec("B"))
	if !errors.Is(err, diskcheck.ErrInsufficientSpace) {
		t.Fatalf("Apply with a missing image on a full disk = %v, want insufficient space", err)
	}
	if s.ran(" up -d") {
		t.Fatalf("compose up ran on a full disk: %v", s.calls)
	}
}

// A body that builds an image always gets the disk check.
func TestApplyDiskCheckWithBuild(t *testing.T) {
	t.Setenv(diskcheck.MinFreeBytesEnv, "18446744073709551615")
	d, s := newImageStoreDriver(t)
	s.present[webRef] = "sha256:web"
	s.present[dbRef] = "sha256:db"
	spec := twoImageSpec("A")
	spec.ComposeBody += "  worker:\n    build: ./worker\n"
	if _, err := d.Apply(context.Background(), "demo-1", "demo", spec); !errors.Is(err, diskcheck.ErrInsufficientSpace) {
		t.Fatalf("Apply = %v, want insufficient space", err)
	}
}

// PrePull pulls only what is missing, and a failed pull removes the images
// this call pulled before it, so a failed attempt leaves nothing behind.
func TestPrePullCleansUpOnFailure(t *testing.T) {
	t.Setenv(diskcheck.MinFreeBytesEnv, "1")
	ctx := context.Background()
	d, s := newImageStoreDriver(t)
	s.failPull[dbRef] = true
	if err := d.PrePull(ctx, "demo-1", twoImageSpec("A")); err == nil {
		t.Fatal("pull failure swallowed")
	}
	if len(s.removed) != 1 || s.removed[0] != "sha256:id-web" {
		t.Fatalf("removed = %v, want the web image pulled by this call", s.removed)
	}

	// Already present images are neither pulled again nor removed.
	s.removed = nil
	s.calls = nil
	s.present[webRef] = "sha256:web-old"
	if err := d.PrePull(ctx, "demo-1", twoImageSpec("A")); err == nil {
		t.Fatal("pull failure swallowed")
	}
	if s.ran("pull "+webRef) || len(s.removed) != 0 {
		t.Fatalf("touched a present image: calls %v removed %v", s.calls, s.removed)
	}

	// Success keeps everything.
	delete(s.failPull, dbRef)
	s.removed = nil
	if err := d.PrePull(ctx, "demo-1", twoImageSpec("A")); err != nil {
		t.Fatal(err)
	}
	if len(s.removed) != 0 {
		t.Fatalf("successful pre-pull removed %v", s.removed)
	}
}
