package reconciler

// Hooks for the template auto-update (internal/autoupdate, contract T4).
// The auto-update applies a new version through the same store + reconciler
// path a signed instance.upsert uses; these methods only let it observe that
// path (did the reconciler apply the row? is the instance healthy?), pull the
// new images ahead of time, and keep the previous version's images on disk
// until its health gate passed. Nothing here changes how an instance is
// applied.

import (
	"context"
	"errors"
	"fmt"

	"github.com/obacht-dev/obacht-agent/internal/runtime/compose"
	"github.com/obacht-dev/obacht-agent/internal/runtime/container"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

// Apply states reported by ApplyState.
const (
	// ApplyPending: the reconciler has not applied the instance's current
	// row yet (queued, running, or only transient docker errors so far).
	ApplyPending = "pending"
	// ApplyOK: the driver applied the current row without error.
	ApplyOK = "ok"
	// ApplyFailed: applying the current row failed (observed state error).
	ApplyFailed = "failed"
)

// applyOutcome is the last apply result of an instance and the workSig of
// the row it was for.
type applyOutcome struct {
	sig string
	ok  bool
}

// heldImage is one image a driver wanted to reclaim while the instance was
// held.
type heldImage struct {
	runtime store.Runtime
	id      string
}

// Health is the instance state the auto-update's health gate looks at.
type Health struct {
	// Observed is instances.observed_state.
	Observed string
	// Ready is instances.service_ready ("" / starting / ready / unhealthy).
	Ready string
	// Probed: the instance has a routable service the readiness prober
	// checks. Without one, Running is the only health signal.
	Probed bool
	// Running: the instance's (primary) container runs and nothing of it is
	// restarting.
	Running bool
}

// recordApply notes the outcome of applying inst (by its workSig).
func (r *Reconciler) recordApply(inst store.Instance, ok bool) {
	r.workMu.Lock()
	defer r.workMu.Unlock()
	if r.applyResult == nil {
		r.applyResult = map[string]applyOutcome{}
	}
	r.applyResult[inst.ID] = applyOutcome{sig: workSig(inst), ok: ok}
}

// ForgetApply drops the recorded apply outcome of an instance. The
// auto-update calls it right before it writes a new row, so an outcome
// recorded for an earlier row can never be read as the new one's.
func (r *Reconciler) ForgetApply(instanceID string) {
	r.workMu.Lock()
	defer r.workMu.Unlock()
	delete(r.applyResult, instanceID)
}

// ApplyState reports whether the reconciler applied the instance's CURRENT
// row: ApplyOK, ApplyFailed or ApplyPending. A row that changed after the
// last apply is pending again.
func (r *Reconciler) ApplyState(ctx context.Context, instanceID string) (string, error) {
	inst, err := r.store.GetInstance(ctx, instanceID)
	if err != nil {
		return "", err
	}
	sig := workSig(*inst)
	r.workMu.Lock()
	defer r.workMu.Unlock()
	res, ok := r.applyResult[instanceID]
	if !ok || res.sig != sig {
		return ApplyPending, nil
	}
	if res.ok {
		return ApplyOK, nil
	}
	return ApplyFailed, nil
}

// InstanceHealth reads the health signals of a container or compose
// instance. Running needs docker; with no docker driver wired it is false.
func (r *Reconciler) InstanceHealth(ctx context.Context, instanceID string) (Health, error) {
	inst, err := r.store.GetInstance(ctx, instanceID)
	if err != nil {
		return Health{}, err
	}
	h := Health{Observed: inst.ObservedState, Ready: inst.ServiceReady}
	// Probed only when a prober runs: without one service_ready never
	// becomes ready and Running is all there is.
	if r.ready != nil {
		_, h.Probed = r.readinessTarget(*inst, r.boundServices(ctx))
	}
	switch inst.Runtime {
	case store.RuntimeContainer:
		h.Running = r.containerRunning(ctx, "obacht-"+inst.ID)
	case store.RuntimeCompose:
		spec, err := compose.ParseSpec(inst.ConfigJSON)
		if err != nil || spec.PrimaryService == "" {
			return h, nil
		}
		h.Running = r.containerRunning(ctx, compose.PrimaryContainerName(inst.ID, spec.PrimaryService))
		if h.Running && r.compose != nil {
			// A crash-looping side service (database, worker) counts too.
			// One-shot services that exited are fine.
			sts, err := r.compose.Status(ctx, inst.ID)
			if err != nil {
				h.Running = false
			}
			for _, s := range sts {
				if s.State == "restarting" || s.State == "dead" {
					h.Running = false
				}
			}
		}
	}
	return h, nil
}

// containerRunning inspects one container: running and not restarting.
func (r *Reconciler) containerRunning(ctx context.Context, name string) bool {
	if r.docker == nil {
		return false
	}
	insp, err := r.docker.Inspect(ctx, name)
	if err != nil || insp == nil {
		return false
	}
	state, _ := insp["State"].(map[string]any)
	running, _ := state["Running"].(bool)
	restarting, _ := state["Restarting"].(bool)
	return running && !restarting
}

// PrePull pulls the images of inst's runtime config (the NEW config, not
// yet stored) without touching the running instance. Disk preflight and
// digest verification are the drivers' usual ones; a low disk matches
// diskcheck.ErrInsufficientSpace.
func (r *Reconciler) PrePull(ctx context.Context, inst store.Instance) error {
	switch inst.Runtime {
	case store.RuntimeContainer:
		if r.docker == nil {
			return errors.New("pre-pull: no docker driver")
		}
		spec, err := container.ParseSpec(inst.ConfigJSON)
		if err != nil {
			return fmt.Errorf("pre-pull: %w", err)
		}
		return r.docker.PullImageMin(ctx, inst.ID, spec.Image, spec.MinDiskMb)
	case store.RuntimeCompose:
		if r.compose == nil {
			return errors.New("pre-pull: no compose driver")
		}
		spec, err := compose.ParseSpec(inst.ConfigJSON)
		if err != nil {
			return fmt.Errorf("pre-pull: %w", err)
		}
		return r.compose.PrePull(ctx, inst.ID, spec)
	}
	return fmt.Errorf("pre-pull: unsupported runtime %q", inst.Runtime)
}

// HoldImages makes the drivers keep (instead of reclaim) the images an
// apply of this instance orphans, until ReleaseImages. Only the template
// auto-update holds; a user-triggered update reclaims at once as before.
// The hold lives in memory: after an agent restart the held images are
// plain leftovers on disk (harmless; a later prune or update reclaims them).
func (r *Reconciler) HoldImages(instanceID string) {
	r.holdMu.Lock()
	defer r.holdMu.Unlock()
	if r.held == nil {
		r.held = map[string][]heldImage{}
	}
	if _, ok := r.held[instanceID]; !ok {
		r.held[instanceID] = []heldImage{}
	}
}

// ReleaseImages ends the hold. With reclaim, every held image is deleted
// best-effort and unforced, so an image a container (again) uses stays.
// Returns how many images were held.
func (r *Reconciler) ReleaseImages(ctx context.Context, instanceID string, reclaim bool) int {
	r.holdMu.Lock()
	imgs, ok := r.held[instanceID]
	delete(r.held, instanceID)
	r.holdMu.Unlock()
	if !ok || !reclaim {
		return len(imgs)
	}
	for _, img := range imgs {
		switch img.runtime {
		case store.RuntimeContainer:
			if r.docker != nil {
				r.docker.RemoveImage(ctx, img.id)
			}
		case store.RuntimeCompose:
			if r.compose != nil {
				r.compose.RemoveImage(ctx, img.id)
			}
		}
	}
	return len(imgs)
}

// keepImageFor returns the driver hook (SetImageKeeper) for one runtime.
func (r *Reconciler) keepImageFor(rt store.Runtime) func(instanceID, imageID string) bool {
	return func(instanceID, imageID string) bool {
		r.holdMu.Lock()
		defer r.holdMu.Unlock()
		list, ok := r.held[instanceID]
		if !ok {
			return false
		}
		for _, h := range list {
			if h.id == imageID {
				return true
			}
		}
		r.held[instanceID] = append(list, heldImage{runtime: rt, id: imageID})
		return true
	}
}
