package compose

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeRunner records every docker invocation and answers from a table keyed
// by a prefix of the joined args.
type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	reply map[string]string // args prefix -> stdout
	fail  map[string]bool   // args prefix -> return an error
}

func (f *fakeRunner) run(_ context.Context, _ bool, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	joined := strings.Join(args, " ")
	f.calls = append(f.calls, joined)
	for p := range f.fail {
		if strings.HasPrefix(joined, p) {
			return []byte("boom"), errors.New("exit status 1")
		}
	}
	for p, out := range f.reply {
		if strings.HasPrefix(joined, p) {
			return []byte(out), nil
		}
	}
	return nil, nil
}

func (f *fakeRunner) has(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

type recordingSecrets struct {
	fakeSecrets
	dropped int
}

func (r *recordingSecrets) DropTemplateSecrets(context.Context, string) error {
	r.dropped++
	return nil
}

func newStopDriver(t *testing.T) (*Driver, *fakeRunner, *recordingSecrets, string) {
	t.Helper()
	root := t.TempDir()
	sec := &recordingSecrets{}
	d := New(root, sec, DockerCLI{}, nil)
	fr := &fakeRunner{reply: map[string]string{}, fail: map[string]bool{}}
	d.SetCommandRunner(fr.run)
	ws := filepath.Join(root, "demo-1")
	if err := os.MkdirAll(filepath.Join(ws, "data"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "docker-compose.yml"), []byte("services: {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	return d, fr, sec, ws
}

const runningPS = "ps -q --filter label=com.docker.compose.project=obacht-demo-1 --filter status=running --filter status=restarting"

// Stop stops the project by name and keeps volumes, workspace, secrets and
// images: no `down`, no `-v`, no `rm`, no image removal, no secret drop.
func TestStopKeepsEverything(t *testing.T) {
	d, fr, sec, ws := newStopDriver(t)
	fr.reply[runningPS] = "c1\nc2\n"

	stopped, err := d.Stop(context.Background(), "demo-1")
	if err != nil || !stopped {
		t.Fatalf("Stop = %v, %v; want true, nil", stopped, err)
	}
	if !fr.has("compose --project-name obacht-demo-1 stop") {
		t.Fatalf("expected `compose --project-name obacht-demo-1 stop`, calls: %v", fr.calls)
	}
	for _, bad := range []string{"down", " -v", "image rm", "volume rm", "rm -f", "network rm"} {
		if fr.has(bad) {
			t.Fatalf("stop ran a destructive command %q: %v", bad, fr.calls)
		}
	}
	if sec.dropped != 0 {
		t.Fatal("stop dropped the generated secrets")
	}
	for _, p := range []string{"docker-compose.yml", "data"} {
		if _, err := os.Stat(filepath.Join(ws, p)); err != nil {
			t.Fatalf("stop removed workspace entry %s: %v", p, err)
		}
	}
}

// A project with nothing running is a no-op: only the cheap ps, no stop.
func TestStopAlreadyStopped(t *testing.T) {
	d, fr, _, _ := newStopDriver(t)
	stopped, err := d.Stop(context.Background(), "demo-1")
	if err != nil || stopped {
		t.Fatalf("Stop = %v, %v; want false, nil", stopped, err)
	}
	if len(fr.calls) != 1 || fr.calls[0] != runningPS {
		t.Fatalf("expected only the running-containers ps, got %v", fr.calls)
	}
}

// When `compose stop` fails, the labelled containers are stopped directly.
func TestStopFallsBackToDockerStop(t *testing.T) {
	d, fr, _, _ := newStopDriver(t)
	fr.reply[runningPS] = "c1\nc2\n"
	fr.fail["compose --project-name obacht-demo-1 stop"] = true

	stopped, err := d.Stop(context.Background(), "demo-1")
	if err != nil || !stopped {
		t.Fatalf("Stop = %v, %v; want true, nil", stopped, err)
	}
	if !fr.has("stop c1 c2") {
		t.Fatalf("expected `docker stop c1 c2` fallback, calls: %v", fr.calls)
	}
	if fr.has("down") {
		t.Fatalf("fallback must not tear down: %v", fr.calls)
	}
}

// A ps failure is an error, not a silent "nothing to stop".
func TestStopPSFailure(t *testing.T) {
	d, fr, _, _ := newStopDriver(t)
	fr.fail["ps -q"] = true
	if _, err := d.Stop(context.Background(), "demo-1"); err == nil {
		t.Fatal("expected error when docker ps fails")
	}
}

func TestStopRejectsBadID(t *testing.T) {
	d, fr, _, _ := newStopDriver(t)
	if _, err := d.Stop(context.Background(), "../etc"); err == nil {
		t.Fatal("expected invalid id error")
	}
	if len(fr.calls) != 0 {
		t.Fatalf("no docker call for a bad id, got %v", fr.calls)
	}
}

// Remove keeps today's behaviour: `down -v` by project, workspace and
// secrets gone.
func TestRemoveStillTearsDown(t *testing.T) {
	d, fr, sec, ws := newStopDriver(t)
	if _, err := d.Remove(context.Background(), "demo-1"); err != nil {
		t.Fatal(err)
	}
	if !fr.has("compose --project-name obacht-demo-1 down -v --remove-orphans") {
		t.Fatalf("expected down -v, calls: %v", fr.calls)
	}
	if sec.dropped != 1 {
		t.Fatalf("remove must drop secrets once, got %d", sec.dropped)
	}
	if _, err := os.Stat(ws); !os.IsNotExist(err) {
		t.Fatal("remove must delete the workspace")
	}
}
