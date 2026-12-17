package reconciler

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/obacht-dev/obacht-agent/internal/diskcheck"
	"github.com/obacht-dev/obacht-agent/internal/runtime/compose"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

// imageRunner fakes the docker CLI for a compose project whose single
// container runs image `image`.
type imageRunner struct {
	mu    sync.Mutex
	calls []string
	image string
}

func (c *imageRunner) run(_ context.Context, _ bool, args ...string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	joined := strings.Join(args, " ")
	c.calls = append(c.calls, joined)
	switch {
	case strings.HasPrefix(joined, "ps -aq "):
		return []byte("c1\n"), nil
	case strings.HasPrefix(joined, "inspect --format"):
		return []byte(c.image + "\n"), nil
	case strings.HasPrefix(joined, "image inspect "):
		// No image is on disk: pre-pulls pull, Apply runs its disk check.
		return nil, errors.New("No such image")
	case strings.HasPrefix(joined, "compose ") && strings.Contains(joined, " up -d"):
		c.image = "sha256:new"
	}
	return nil, nil
}

func (c *imageRunner) seen(sub string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, call := range c.calls {
		if strings.Contains(call, sub) {
			return true
		}
	}
	return false
}

func composeWithRunner(t *testing.T, r *Reconciler, st *store.Store) *imageRunner {
	t.Helper()
	t.Setenv(diskcheck.MinFreeBytesEnv, "1")
	runner := &imageRunner{image: "sha256:old"}
	drv := compose.New(t.TempDir(), st, compose.DockerCLI{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	drv.SetCommandRunner(runner.run)
	r.SetCompose(drv)
	return runner
}

// specVariant changes the rendered compose body (an env var name), as an
// update with a new body would.
func specVariant(name string) string {
	return strings.Replace(stopTestSpec, "DB_PASS:", name+":", 1)
}

// During an auto-update attempt the compose driver keeps the previous
// version's images until the hold is released; a normal update reclaims
// them at once.
func TestComposeImageHoldAndRelease(t *testing.T) {
	r, st := testReconciler(t)
	ctx := context.Background()
	runner := composeWithRunner(t, r, st)
	inst := store.Instance{ID: "ghost-1", TemplateID: "ghost", Runtime: store.RuntimeCompose, Version: "1.0.0",
		DesiredState: store.DesiredInstalled, ConfigJSON: stopTestSpec}
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	r.applyCompose(ctx, inst)

	// Held update: the old image stays.
	r.HoldImages(inst.ID)
	inst.Version = "1.1.0"
	inst.ConfigJSON = specVariant("DB_PASS_V2")
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	runner.image = "sha256:old"
	runner.calls = nil
	r.applyCompose(ctx, inst)
	if runner.seen("image rm") {
		t.Fatalf("held image removed during the attempt: %v", runner.calls)
	}
	if n := r.ReleaseImages(ctx, inst.ID, true); n != 1 {
		t.Fatalf("held %d images, want 1", n)
	}
	if !runner.seen("image rm sha256:old") {
		t.Fatalf("released image not reclaimed: %v", runner.calls)
	}

	// No hold (user-triggered update): reclaimed during Apply as before.
	runner.calls = nil
	runner.image = "sha256:old2"
	inst.ConfigJSON = stopTestSpec
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	r.applyCompose(ctx, inst)
	if !runner.seen("image rm sha256:old2") {
		t.Fatalf("unheld update did not reclaim the old image: %v", runner.calls)
	}
	// Release without reclaim, and of an unheld instance: no removal.
	r.HoldImages(inst.ID)
	runner.calls = nil
	runner.image = "sha256:old3"
	inst.ConfigJSON = specVariant("DB_PASS_V3")
	_ = st.UpsertInstance(ctx, inst)
	r.applyCompose(ctx, inst)
	r.ReleaseImages(ctx, inst.ID, false)
	r.ReleaseImages(ctx, "other", true)
	if runner.seen("image rm") {
		t.Fatalf("release without reclaim removed images: %v", runner.calls)
	}
}

func TestApplyStateTracksCurrentRow(t *testing.T) {
	r, st := testReconciler(t)
	ctx := context.Background()
	composeWithRunner(t, r, st)
	inst := store.Instance{ID: "ghost-1", TemplateID: "ghost", Runtime: store.RuntimeCompose, Version: "1.0.0",
		DesiredState: store.DesiredInstalled, ConfigJSON: stopTestSpec}
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		t.Helper()
		s, err := r.ApplyState(ctx, inst.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := state(); s != ApplyPending {
		t.Fatalf("before apply: %q", s)
	}
	r.applyCompose(ctx, inst)
	if s := state(); s != ApplyOK {
		t.Fatalf("after apply: %q", s)
	}
	// The row changes (an update is written): pending until applied.
	inst.Version = "1.1.0"
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	if s := state(); s != ApplyPending {
		t.Fatalf("after row change: %q", s)
	}
	// A failing apply of the current row.
	inst.ConfigJSON = `{"compose_body":"services: {}","primary_service":"","primary_port":0}`
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	r.applyCompose(ctx, inst)
	if s := state(); s != ApplyFailed {
		t.Fatalf("after failed apply: %q", s)
	}
	r.ForgetApply(inst.ID)
	if s := state(); s != ApplyPending {
		t.Fatalf("after ForgetApply: %q", s)
	}
	if _, err := r.ApplyState(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing instance: %v", err)
	}
}

func TestInstanceHealthWithoutDocker(t *testing.T) {
	r, st := testReconciler(t)
	ctx := context.Background()
	inst := store.Instance{ID: "c1", TemplateID: "x", Runtime: store.RuntimeContainer, Version: "1.0.0",
		DesiredState: store.DesiredInstalled,
		ConfigJSON:   `{"image":"x","services":[{"name":"web","targetPort":80}]}`}
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	_ = st.SetObservedState(ctx, "c1", "installed", "")
	h, err := r.InstanceHealth(ctx, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if h.Observed != "installed" || !h.Probed || h.Running {
		t.Errorf("health = %+v (no docker: not running)", h)
	}
}

func TestPrePullCompose(t *testing.T) {
	r, st := testReconciler(t)
	ctx := context.Background()
	runner := composeWithRunner(t, r, st)
	var pulled []string
	r.compose.SetImagePuller(func(_ context.Context, id, ref string) error {
		pulled = append(pulled, id+"="+ref)
		return nil
	})
	inst := store.Instance{ID: "ghost-1", TemplateID: "ghost", Runtime: store.RuntimeCompose, Version: "1.1.0",
		DesiredState: store.DesiredInstalled, ConfigJSON: stopTestSpec}
	if err := r.PrePull(ctx, inst); err != nil {
		t.Fatal(err)
	}
	if len(pulled) != 1 || !strings.HasPrefix(pulled[0], "ghost-1=ghost:5@sha256:") {
		t.Errorf("pulled = %v", pulled)
	}
	if runner.seen("up -d") || runner.seen("stop") {
		t.Errorf("pre-pull touched the project: %v", runner.calls)
	}
	// Failures are returned (not best-effort like Apply's pre-pull).
	r.compose.SetImagePuller(func(context.Context, string, string) error { return errors.New("manifest unknown") })
	if err := r.PrePull(ctx, inst); err == nil {
		t.Error("pull error swallowed")
	}
	// A full disk is recognisable.
	t.Setenv(diskcheck.MinFreeBytesEnv, "18446744073709551615")
	if err := r.PrePull(ctx, inst); !errors.Is(err, diskcheck.ErrInsufficientSpace) {
		t.Errorf("disk error = %v", err)
	}
	if err := r.PrePull(ctx, store.Instance{ID: "s", Runtime: store.RuntimeSystem}); err == nil {
		t.Error("system runtime pre-pull accepted")
	}
}
