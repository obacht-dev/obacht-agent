package reconciler

import (
	"testing"

	"github.com/obacht-dev/obacht-agent/internal/store"
)

// drain runs the worker's bookkeeping for every queued job (no docker).
func drain(r *Reconciler) {
	for {
		job, ok := r.takeJob()
		if !ok {
			return
		}
		r.finishJob(job)
	}
}

// HasPendingWork is the auto-update busy gate: it must see upgrades and
// config changes of installed instances (which ActiveWork, built for the
// UI, hides), but not the steady-state no-op re-checks.
func TestHasPendingWork(t *testing.T) {
	r, _ := testReconciler(t)
	inst := store.Instance{
		ID: "i1", TemplateID: "web", Runtime: store.RuntimeContainer, Version: "1.0.0",
		DesiredState: store.DesiredInstalled, ConfigJSON: `{"image":"web:1"}`, ObservedState: "installed",
	}

	if r.HasPendingWork() {
		t.Fatal("idle reconciler reports work")
	}

	// First pass after start: not handled yet, so real work.
	r.enqueueApply(inst, nil)
	if !r.HasPendingWork() {
		t.Fatal("first convergence after start not reported")
	}
	job, _ := r.takeJob()
	if !r.HasPendingWork() {
		t.Fatal("active real job not reported")
	}
	r.finishJob(job)
	if r.HasPendingWork() {
		t.Fatal("work reported after the job finished")
	}

	// Steady state: the same instance again is a no-op check.
	r.enqueueApply(inst, nil)
	if r.HasPendingWork() {
		t.Fatal("no-op re-check counted as work")
	}
	if a, q := r.ActiveWork(); a != "" || len(q) != 0 {
		t.Fatalf("ActiveWork changed semantics: %q %v", a, q)
	}
	drain(r)

	// Template upgrade of an installed instance: real work, invisible to
	// ActiveWork.
	up := inst
	up.Version = "1.1.0"
	up.ConfigJSON = `{"image":"web:1.1"}`
	r.enqueueApply(up, nil)
	if !r.HasPendingWork() {
		t.Fatal("upgrade of an installed instance not reported")
	}
	if a, q := r.ActiveWork(); a != "" || len(q) != 0 {
		t.Fatalf("ActiveWork should still hide non-first installs: %q %v", a, q)
	}
	job, _ = r.takeJob()
	if !r.HasPendingWork() {
		t.Fatal("upgrade in flight not reported")
	}
	r.finishJob(job)
	if r.HasPendingWork() {
		t.Fatal("work reported after the upgrade finished")
	}

	// A config change while a no-op job for the same instance is already
	// queued (deduped enqueue): the queued job becomes real.
	r.enqueueApply(up, nil)
	if r.HasPendingWork() {
		t.Fatal("no-op re-check counted as work")
	}
	cfg := up
	cfg.ConfigJSON = `{"image":"web:1.1","env":{"A":"b"}}`
	r.enqueueApply(cfg, nil)
	if !r.HasPendingWork() {
		t.Fatal("config change behind a queued no-op job not reported")
	}
	drain(r)

	// The same while the no-op job is in flight.
	r.enqueueApply(cfg, nil)
	job, _ = r.takeJob()
	if r.HasPendingWork() {
		t.Fatal("no-op job in flight counted as work")
	}
	cfg2 := cfg
	cfg2.ConfigJSON = `{"image":"web:1.2"}`
	r.enqueueApply(cfg2, nil)
	if !r.HasPendingWork() {
		t.Fatal("config change during an in-flight job not reported")
	}
	r.finishJob(job)
	// The in-flight job may have applied the old row: the next pass queues
	// the new one as real work.
	r.enqueueApply(cfg2, nil)
	if !r.HasPendingWork() {
		t.Fatal("changed instance not re-queued as real work")
	}
	drain(r)

	// Inline stop: real while it runs, then handled.
	stop := cfg2
	stop.DesiredState = store.DesiredStopped
	sig, real := r.beginInline(stop)
	if !real || !r.HasPendingWork() {
		t.Fatal("stop not reported as work")
	}
	r.endInline(stop.ID, sig, real)
	if r.HasPendingWork() {
		t.Fatal("work reported after the stop finished")
	}
	sig, real = r.beginInline(stop)
	if real || r.HasPendingWork() {
		t.Fatal("repeated no-op stop counted as work")
	}
	r.endInline(stop.ID, sig, real)

	// Gone instances are forgotten.
	r.pruneHandled(map[string]struct{}{})
	if len(r.handled) != 0 {
		t.Fatalf("handled not pruned: %v", r.handled)
	}
}
