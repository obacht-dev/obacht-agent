package reconciler

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/obacht-dev/obacht-agent/internal/diskcheck"
	"github.com/obacht-dev/obacht-agent/internal/runtime/compose"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

// composeRunner fakes the docker CLI for the compose driver: it tracks
// whether the project's containers run, so stop and up behave like docker.
type composeRunner struct {
	mu      sync.Mutex
	calls   []string
	running bool
}

func (c *composeRunner) run(_ context.Context, _ bool, args ...string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	joined := strings.Join(args, " ")
	c.calls = append(c.calls, joined)
	switch {
	case strings.HasPrefix(joined, "ps -q ") && strings.Contains(joined, "status=running"):
		if c.running {
			return []byte("c1\n"), nil
		}
		return nil, nil
	case strings.HasPrefix(joined, "compose ") && strings.HasSuffix(joined, " stop"):
		c.running = false
	case strings.HasPrefix(joined, "compose ") && strings.Contains(joined, " up -d"):
		c.running = true
	case strings.HasPrefix(joined, "compose ") && strings.Contains(joined, " down"):
		c.running = false
	}
	return nil, nil
}

func (c *composeRunner) seen(sub string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, call := range c.calls {
		if strings.Contains(call, sub) {
			return true
		}
	}
	return false
}

func (c *composeRunner) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = nil
}

const stopTestSpec = `{"compose_body":"services:\n  web:\n    image: ghost:5\n    environment:\n      DB_PASS: ${secret.db_password}\n",
	"primary_service":"web","primary_port":2368,
	"image_digests":{"ghost:5":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	"secrets_schema":[{"key":"db_password","length":24,"charset":"alphanumeric"}],
	"services":[{"name":"web","targetService":"web","targetPort":2368}]}`

// Stopping a compose instance keeps its workspace, secrets and volumes, and
// a resume brings back the same instance: same rendered compose file, same
// generated secret, no `down -v` anywhere.
func TestComposeStopThenResumeKeepsData(t *testing.T) {
	t.Setenv(diskcheck.MinFreeBytesEnv, "1")
	r, st := testReconciler(t)
	ctx := context.Background()
	root := t.TempDir()
	runner := &composeRunner{}
	drv := compose.New(root, st, compose.DockerCLI{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	drv.SetCommandRunner(runner.run)
	r.SetCompose(drv)

	inst := store.Instance{ID: "ghost-1", TemplateID: "ghost", Runtime: store.RuntimeCompose, Version: "1.0.0",
		DesiredState: store.DesiredInstalled, ConfigJSON: stopTestSpec}
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	cur := func() store.Instance {
		t.Helper()
		got, err := st.GetInstance(ctx, inst.ID)
		if err != nil {
			t.Fatal(err)
		}
		return *got
	}

	// Install.
	if !r.applyCompose(ctx, cur()) {
		t.Fatal("first apply reported no change")
	}
	composePath := filepath.Join(root, inst.ID, "docker-compose.yml")
	before, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("compose file after install: %v", err)
	}
	secretBefore, err := st.EnsureTemplateSecret(ctx, inst.ID, "db_password", "alphanumeric", 24)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(before), secretBefore) {
		t.Fatal("rendered compose file lacks the generated secret")
	}
	// A bind dir with app data inside the workspace.
	dataFile := filepath.Join(root, inst.ID, "data", "db.sqlite")
	if err := os.MkdirAll(filepath.Dir(dataFile), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataFile, []byte("precious"), 0o640); err != nil {
		t.Fatal(err)
	}

	// Stop.
	runner.reset()
	inst.DesiredState = store.DesiredStopped
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	if !r.reconcileComposeDown(ctx, cur()) {
		t.Fatal("stop reported no change")
	}
	if !runner.seen("compose --project-name obacht-ghost-1 stop") {
		t.Fatalf("stop did not stop the project: %v", runner.calls)
	}
	for _, bad := range []string{"down", "image rm", "volume rm"} {
		if runner.seen(bad) {
			t.Fatalf("stop ran %q: %v", bad, runner.calls)
		}
	}
	if got := cur(); got.ObservedState != "stopped" {
		t.Fatalf("observed after stop = %q, want stopped", got.ObservedState)
	}
	if b, err := os.ReadFile(dataFile); err != nil || string(b) != "precious" {
		t.Fatalf("bind dir data lost on stop: %q %v", b, err)
	}
	if keys, _ := st.ListTemplateSecretKeys(ctx, inst.ID); len(keys) != 1 {
		t.Fatalf("secrets dropped on stop: %v", keys)
	}

	// A second pass while stopped is a quiet no-op (no state churn, no stop).
	runner.reset()
	if r.reconcileComposeDown(ctx, cur()) {
		t.Fatal("steady stopped pass reported a change")
	}
	if runner.seen(" stop") {
		t.Fatalf("steady pass re-ran stop: %v", runner.calls)
	}
	// The project survives the orphan GC (the row still exists).
	if ids, _ := drv.List(ctx); len(ids) != 1 {
		t.Fatalf("workspace not listed after stop: %v", ids)
	}

	// Resume.
	runner.reset()
	inst.DesiredState = store.DesiredInstalled
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	if !r.applyCompose(ctx, cur()) {
		t.Fatal("resume reported no change")
	}
	if !runner.seen("up -d") || runner.seen("down") {
		t.Fatalf("resume must `up -d` without teardown: %v", runner.calls)
	}
	if got := cur(); got.ObservedState != "installed" {
		t.Fatalf("observed after resume = %q, want installed", got.ObservedState)
	}
	after, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("resume rendered a different compose file (secret regenerated?)")
	}
	if b, err := os.ReadFile(dataFile); err != nil || string(b) != "precious" {
		t.Fatalf("bind dir data lost on resume: %q %v", b, err)
	}
}

// Remove keeps today's behaviour: `down -v`, row, workspace and secrets gone.
func TestComposeRemoveStillWipes(t *testing.T) {
	r, st := testReconciler(t)
	ctx := context.Background()
	root := t.TempDir()
	runner := &composeRunner{}
	drv := compose.New(root, st, compose.DockerCLI{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	drv.SetCommandRunner(runner.run)
	r.SetCompose(drv)

	inst := store.Instance{ID: "ghost-2", TemplateID: "ghost", Runtime: store.RuntimeCompose,
		DesiredState: store.DesiredRemoved, ConfigJSON: stopTestSpec}
	if err := st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EnsureTemplateSecret(ctx, inst.ID, "db_password", "alphanumeric", 24); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, inst.ID), 0o750); err != nil {
		t.Fatal(err)
	}
	if !r.reconcileComposeDown(ctx, inst) {
		t.Fatal("remove reported no change")
	}
	if !runner.seen("down -v") {
		t.Fatalf("remove did not run down -v: %v", runner.calls)
	}
	if _, err := st.GetInstance(ctx, inst.ID); err == nil {
		t.Fatal("instance row survived remove")
	}
	if keys, _ := st.ListTemplateSecretKeys(ctx, inst.ID); len(keys) != 0 {
		t.Fatalf("secrets survived remove: %v", keys)
	}
	if _, err := os.Stat(filepath.Join(root, inst.ID)); !os.IsNotExist(err) {
		t.Fatal("workspace survived remove")
	}
}
