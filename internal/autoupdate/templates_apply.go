package autoupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/audit"
	"github.com/obacht-dev/obacht-agent/internal/diskcheck"
	"github.com/obacht-dev/obacht-agent/internal/readiness"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

// Template update error codes (contract T4.9). Fixed list: raw docker or
// compose output never reaches a result, an event or a log line.
const (
	TplErrPullFailed     = "pull_failed"
	TplErrApplyFailed    = "apply_failed"
	TplErrHealthTimeout  = "health_timeout"
	TplErrDiskLow        = "disk_low"
	TplErrRollbackFailed = "rollback_failed"
	TplErrInterrupted    = "interrupted"
)

// TemplateResult is instance_update.last_result_json and the params of the
// audit entry template.update.result (contract T4.9).
type TemplateResult struct {
	ID         string `json:"id"`
	InstanceID string `json:"instance_id"`
	TemplateID string `json:"template_id"`
	Trigger    string `json:"trigger"`
	From       string `json:"from"`
	To         string `json:"to"`
	Outcome    string `json:"outcome"`
	ErrorCode  string `json:"error_code"`
	FinishedAt string `json:"finished_at"`
}

// ParseTemplateResult decodes a stored last_result_json (nil when empty or
// invalid).
func ParseTemplateResult(s string) *TemplateResult {
	if s == "" {
		return nil
	}
	var r TemplateResult
	if err := json.Unmarshal([]byte(s), &r); err != nil || r.ID == "" {
		return nil
	}
	return &r
}

// templateLocks reports whether a result means "this release is bad" and
// locks the version (T4.11). Transient trouble only backs off.
func templateLocks(outcome, code string) bool {
	switch outcome {
	case OutcomeRolledBack, OutcomeRollbackFailed:
		return true
	case OutcomeFailed:
		return code == TplErrHealthTimeout || code == TplErrApplyFailed
	}
	return false
}

// gateTimings are the health gate's clocks (tests shorten nothing: they
// drive a fake clock through sleep).
type gateTimings struct {
	poll         time.Duration // how often the gate looks
	applyTimeout time.Duration // reconciler must have applied the row by then
	stable       time.Duration // healthy this long after becoming ready
	runningFor   time.Duration // no routable service: running this long = ready
}

var defaultGateTimings = gateTimings{
	poll:         5 * time.Second,
	applyTimeout: 20 * time.Minute,
	stable:       30 * time.Second,
	runningFor:   60 * time.Second,
}

// attempt is one unattended update (or the recovery of one) in flight.
type attempt struct {
	instanceID string
	templateID string
	recovery   bool
	cancel     context.CancelFunc
	done       chan struct{}
	// abandoned is set by InstanceChangedByUser (or when the instance row
	// changed under the attempt); guarded by rowMu.
	abandoned bool
}

// start launches an attempt in its own goroutine. Exactly one attempt runs
// at a time; it never blocks the caller. gen is the instance's user-change
// generation when the install was picked: when the user changed the
// instance since, the pick is stale and nothing starts. Holding rowMu while
// t.active is set means a user change either lands before (and is seen
// here) or after (and abandons the attempt).
func (t *templateUpdater) start(ctx context.Context, instanceID, version string, recovery bool, gen uint64) {
	actx, cancel := context.WithCancel(ctx)
	a := &attempt{instanceID: instanceID, recovery: recovery, cancel: cancel, done: make(chan struct{})}
	t.rowMu.Lock()
	if t.gen[instanceID] != gen {
		t.rowMu.Unlock()
		cancel()
		t.m.log.Info("template auto-update: not started, the user changed the instance", "instance", instanceID)
		return
	}
	t.mu.Lock()
	if t.active != nil {
		t.mu.Unlock()
		t.rowMu.Unlock()
		cancel()
		return
	}
	t.active = a
	t.mu.Unlock()
	t.rowMu.Unlock()
	t.m.log.Info("template auto-update: attempt", "instance", instanceID, "to", version, "recovery", recovery)
	go func() {
		defer close(a.done)
		defer cancel()
		defer t.endAttempt(a)
		if recovery {
			t.recoverAttempt(actx, a)
		} else {
			t.runAttempt(actx, a)
		}
	}()
}

func (t *templateUpdater) endAttempt(a *attempt) {
	t.mu.Lock()
	if t.active == a {
		t.active = nil
	}
	t.lastEnd = t.m.now().UTC()
	t.mu.Unlock()
	t.m.notify()
}

// isAbandoned reads the abandon flag.
func (t *templateUpdater) isAbandoned(a *attempt) bool {
	t.rowMu.Lock()
	defer t.rowMu.Unlock()
	return a.abandoned
}

// genOf reads an instance's user-change generation.
func (t *templateUpdater) genOf(instanceID string) uint64 {
	t.rowMu.Lock()
	defer t.rowMu.Unlock()
	return t.gen[instanceID]
}

// sameUserRow reports whether two reads of an instance row carry the same
// user-controlled fields (what UpsertInstance writes). Observed state and
// readiness, which the reconciler writes, are ignored.
func sameUserRow(a, b store.Instance) bool {
	return a.TemplateID == b.TemplateID && a.Runtime == b.Runtime && a.Version == b.Version &&
		a.DesiredState == b.DesiredState && a.ConfigJSON == b.ConfigJSON
}

// runAttempt is T4 steps 1 to 7 for one instance.
func (t *templateUpdater) runAttempt(ctx context.Context, a *attempt) {
	id := a.instanceID
	inst, err := t.m.st.GetInstance(ctx, id)
	if err != nil {
		return
	}
	a.templateID = inst.TemplateID

	// Apply only bytes verified NOW: the stored candidate is a hint.
	vm, code := t.fetchManifest(ctx, inst.TemplateID)
	if code != "" {
		t.mu.Lock()
		t.retryAfter[id] = t.m.now().UTC().Add(applyFetchRetry)
		t.mu.Unlock()
		t.m.log.Info("template auto-update: fetch before apply failed", "instance", id, "code", code)
		return
	}

	// Re-run the whole decision on the fresh manifest and live state, and
	// persist prev + attempting before touching anything (T4.1).
	now := t.m.now().UTC()
	pol := ReadPolicies(ctx, t.m.st)
	live := t.liveState(ctx)
	var c classified
	install := false
	stale := false
	_, err = t.mutateRow(ctx, id, a, func(u *store.InstanceUpdate) bool {
		// Everything below builds on inst: it must still be the stored row.
		// Later changes are caught by the abandon flag and by
		// writeInstance's compare-and-swap.
		if cur, err := t.m.st.GetInstance(ctx, id); err != nil || !sameUserRow(*cur, *inst) {
			stale = true
			return false
		}
		before := *u
		if !newer(vm.version, inst.Version) {
			clearInstanceAvailable(u)
			return *u != before
		}
		c = classify(*inst, vm.bytes, t.m.version)
		t.foldCandidate(u, *inst, c, pol, now)
		install = t.evaluateRow(u, *inst, pol, live, now)
		if install {
			u.PrevVersion = inst.Version
			u.PrevConfigJSON = inst.ConfigJSON
			u.AttemptingVersion = c.Version
			u.LastAttemptAt = now
			u.BlockedReason = ""
		}
		return install || *u != before
	})
	if stale {
		t.m.log.Info("template auto-update: instance changed before the attempt, not started", "instance", id)
		return
	}
	if err != nil || !install {
		return
	}
	from, to := inst.Version, c.Version
	t.auditAttempt(ctx, *inst, from, to)
	t.m.notify()

	prev := *inst
	next := *inst
	next.Version = c.Version
	next.ConfigJSON = c.ConfigJSON
	next.Runtime = c.Runtime

	reclaim := false
	if t.images != nil {
		t.images.HoldImages(id)
		defer func() { t.images.ReleaseImages(context.Background(), id, reclaim) }()
	}

	// T4.2: pull while the old version keeps running.
	if err := t.rec.PrePull(ctx, next); err != nil {
		if t.interrupted(ctx, a, &reclaim) {
			return
		}
		code := TplErrPullFailed
		if errors.Is(err, diskcheck.ErrInsufficientSpace) {
			code = TplErrDiskLow
		}
		t.m.log.Warn("template auto-update: pre-pull failed", "instance", id, "code", code)
		t.finish(ctx, a, from, to, OutcomeFailed, code)
		return
	}

	// T4.3: the same store + reconciler path a signed upsert takes.
	if err := t.writeInstance(ctx, a, prev, next, nil); err != nil {
		if !t.interrupted(ctx, a, &reclaim) {
			// A local store error says nothing about the release: nothing
			// changed, back off like an interrupted attempt (no lock).
			t.m.log.Warn("template auto-update: write instance", "instance", id, "err", err)
			t.finish(ctx, a, from, to, OutcomeFailed, TplErrInterrupted)
		}
		return
	}

	ok, cause := t.gate(ctx, id, c.Budget)
	if t.interrupted(ctx, a, &reclaim) {
		return
	}
	if ok {
		reclaim = true
		t.finish(ctx, a, from, to, OutcomeInstalled, "")
		return
	}
	t.m.log.Warn("template auto-update: health gate failed, rolling back", "instance", id, "code", cause)
	reclaim = t.rollback(ctx, a, next, prev, from, to, cause, c.Budget)
}

// rollback re-applies the previous row (its images are still on disk) and
// runs the same gate (T4.6). cur is the row the attempt expects to be
// stored now. It returns whether the held images may go.
func (t *templateUpdater) rollback(ctx context.Context, a *attempt, cur, prev store.Instance, from, to, cause string, budget time.Duration) bool {
	reclaim := false
	// Writing the previous row and clearing prev_config_json happen under
	// one lock: a row with attempting_version set and no prev config marks
	// "rolling back" for the restart recovery.
	err := t.writeInstance(ctx, a, cur, prev, func(u *store.InstanceUpdate) { u.PrevConfigJSON = "" })
	if err != nil {
		if !t.interrupted(ctx, a, &reclaim) {
			t.finish(ctx, a, from, to, OutcomeRollbackFailed, TplErrRollbackFailed)
		}
		return reclaim
	}
	ok, _ := t.gate(ctx, a.instanceID, budget)
	if t.interrupted(ctx, a, &reclaim) {
		return reclaim
	}
	if ok {
		t.finish(ctx, a, from, to, OutcomeRolledBack, cause)
		return true
	}
	t.finish(ctx, a, from, to, OutcomeRollbackFailed, TplErrRollbackFailed)
	return false
}

// interrupted reports whether the attempt must stop without a result: the
// user changed the instance (abandon: the held images may go) or the agent
// is shutting down (the restart recovery takes over).
func (t *templateUpdater) interrupted(ctx context.Context, a *attempt, reclaim *bool) bool {
	if t.isAbandoned(a) {
		*reclaim = true
		return true
	}
	return ctx.Err() != nil
}

// writeInstance stores an instance row for the attempt (and optionally
// edits its instance_update row under the same lock), then triggers the
// reconciler. It is a compare-and-swap: the stored row must still carry the
// user fields of expect (the row the attempt read or last wrote). Nothing
// is written once the user abandoned the attempt or the row changed under
// it; a changed row abandons the attempt (the other writer wins).
func (t *templateUpdater) writeInstance(ctx context.Context, a *attempt, expect, inst store.Instance, edit func(u *store.InstanceUpdate)) error {
	t.rowMu.Lock()
	if a.abandoned {
		t.rowMu.Unlock()
		return errAbandoned
	}
	cur, err := t.m.st.GetInstance(ctx, inst.ID)
	if err != nil {
		t.rowMu.Unlock()
		return err
	}
	if !sameUserRow(*cur, expect) {
		t.abandonLocked(ctx, a)
		t.rowMu.Unlock()
		t.m.log.Info("template auto-update: instance changed under the attempt, abandoned", "instance", inst.ID)
		t.m.notify()
		return errAbandoned
	}
	t.rec.ForgetApply(inst.ID)
	err = t.m.st.UpsertInstance(ctx, inst)
	if err == nil && edit != nil {
		var u *store.InstanceUpdate
		if u, err = t.m.st.GetInstanceUpdate(ctx, inst.ID); err == nil {
			edit(u)
			err = t.m.st.PutInstanceUpdate(ctx, *u)
		}
	}
	t.rowMu.Unlock()
	if err != nil {
		return err
	}
	t.rec.Trigger()
	return nil
}

// gate is the health gate (T4.4): the reconciler applied the current row,
// then the instance is installed and ready (no routable service: running
// for runningFor), within budget, and stays so for stable.
func (t *templateUpdater) gate(ctx context.Context, id string, budget time.Duration) (bool, string) {
	tm := t.timings
	if code := t.waitApplied(ctx, id); code != "" {
		return false, code
	}
	deadline := t.m.now().Add(budget + tm.runningFor + tm.stable)
	var since time.Time
	for {
		now := t.m.now()
		h, err := t.health.InstanceHealth(ctx, id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return false, TplErrApplyFailed
		case err != nil:
			since = time.Time{}
		case h.Observed == "error":
			return false, TplErrApplyFailed
		case h.Probed && h.Ready == readiness.StateUnhealthy:
			return false, TplErrHealthTimeout
		default:
			good := h.Observed == "installed" && h.Running && (!h.Probed || h.Ready == readiness.StateReady)
			if !good {
				since = time.Time{}
				break
			}
			if since.IsZero() {
				since = now
			}
			need := tm.stable
			if !h.Probed {
				need += tm.runningFor
			}
			if now.Sub(since) >= need {
				return true, ""
			}
		}
		if !now.Before(deadline) {
			return false, TplErrHealthTimeout
		}
		if t.sleep(ctx, tm.poll) != nil {
			return false, TplErrInterrupted
		}
	}
}

// waitApplied waits until the reconciler applied the instance's current
// row. Returns "" when it did, else the error code.
func (t *templateUpdater) waitApplied(ctx context.Context, id string) string {
	start := t.m.now()
	for {
		st, err := t.rec.ApplyState(ctx, id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return TplErrApplyFailed
		case err != nil:
			// store hiccup: look again
		case st == ApplyFailed:
			return TplErrApplyFailed
		case st == ApplyOK:
			return ""
		}
		if t.m.now().Sub(start) >= t.timings.applyTimeout {
			return TplErrHealthTimeout
		}
		if t.sleep(ctx, t.timings.poll) != nil {
			return TplErrInterrupted
		}
	}
}

// finish records the result (T4.5/T4.6/T4.9): last_result, failed_versions,
// cleared attempt state, and the audit entry template.update.result.
func (t *templateUpdater) finish(ctx context.Context, a *attempt, from, to, outcome, code string) {
	now := t.m.now().UTC()
	r := TemplateResult{
		ID:         now.Format("20060102T150405Z") + "-" + a.instanceID,
		InstanceID: a.instanceID,
		TemplateID: a.templateID,
		Trigger:    "auto",
		From:       from,
		To:         to,
		Outcome:    outcome,
		ErrorCode:  code,
		FinishedAt: rfc3339(now),
	}
	b, _ := json.Marshal(r)
	_, err := t.mutateRow(ctx, a.instanceID, a, func(u *store.InstanceUpdate) bool {
		u.LastResultJSON = string(b)
		u.AttemptingVersion = ""
		u.PrevVersion = ""
		u.PrevConfigJSON = ""
		switch {
		case outcome == OutcomeInstalled:
			u.FailedVersions = failedRemove(u.FailedVersions, to)
			if u.AvailableVersion == to || !newer(u.AvailableVersion, to) {
				clearInstanceAvailable(u)
			}
		case templateLocks(outcome, code):
			u.FailedVersions = failedAdd(u.FailedVersions, to)
			u.BlockedReason = BlockedFailedBefore
		default:
			u.BlockedReason = BlockedBackoff
		}
		return true
	})
	if err != nil {
		t.m.log.Warn("template auto-update: record result", "instance", a.instanceID, "err", err)
		return
	}
	res := audit.ResultOK
	if outcome != OutcomeInstalled {
		res = audit.ResultError
	}
	_ = t.m.audit.Append(ctx, audit.Entry{
		Op:            "template.update.result",
		Actor:         "agent",
		Target:        a.instanceID,
		Result:        res,
		ParamsSummary: fmt.Sprintf("outcome=%s error_code=%s trigger=auto template=%s from=%s to=%s", outcome, code, a.templateID, from, to),
		Params: map[string]any{
			"id": r.ID, "instance_id": r.InstanceID, "template_id": r.TemplateID,
			"trigger": r.Trigger, "from": from, "to": to, "outcome": outcome,
			"error_code": code, "finished_at": r.FinishedAt,
		},
		ErrorMessage: code,
	})
	t.m.log.Info("template auto-update: result", "instance", a.instanceID, "from", from, "to", to, "outcome", outcome, "error_code", code)
}

func (t *templateUpdater) auditAttempt(ctx context.Context, inst store.Instance, from, to string) {
	_ = t.m.audit.Append(ctx, audit.Entry{
		Op:            "template.update.attempt",
		Actor:         "agent",
		Target:        inst.ID,
		Result:        audit.ResultOK,
		ParamsSummary: fmt.Sprintf("template=%s from=%s to=%s trigger=auto", inst.TemplateID, from, to),
		Params:        map[string]any{"instance_id": inst.ID, "template_id": inst.TemplateID, "from": from, "to": to, "trigger": "auto"},
	})
}

// recoverAttempt resolves an attempt the agent restarted in the middle of
// (T4.8), by looking at what the instance row says now.
func (t *templateUpdater) recoverAttempt(ctx context.Context, a *attempt) {
	id := a.instanceID
	inst, err := t.m.st.GetInstance(ctx, id)
	if err != nil {
		return // gone: its instance_update row went with it
	}
	u, err := t.m.st.GetInstanceUpdate(ctx, id)
	if err != nil || u.AttemptingVersion == "" {
		return
	}
	a.templateID = inst.TemplateID
	from, to := u.PrevVersion, u.AttemptingVersion
	budget := defaultHealthBudget
	if inst.ConfigJSON != "" {
		_, budget = configHints([]byte(inst.ConfigJSON))
	}
	reclaim := false
	if t.images != nil {
		t.images.HoldImages(id)
		defer func() { t.images.ReleaseImages(context.Background(), id, reclaim) }()
	}
	switch {
	case inst.Version == to:
		// The new version was applied: it gets its health gate.
		ok, cause := t.gate(ctx, id, budget)
		if t.interrupted(ctx, a, &reclaim) {
			return
		}
		if ok {
			reclaim = true
			t.finish(ctx, a, from, to, OutcomeInstalled, "")
			return
		}
		if u.PrevConfigJSON == "" || from == "" {
			t.finish(ctx, a, from, to, OutcomeRollbackFailed, TplErrRollbackFailed)
			return
		}
		prev := *inst
		prev.Version = from
		prev.ConfigJSON = u.PrevConfigJSON
		_, prevBudget := configHints([]byte(u.PrevConfigJSON))
		reclaim = t.rollback(ctx, a, *inst, prev, from, to, cause, prevBudget)
	case inst.Version == from && u.PrevConfigJSON == "":
		// It was rolling back: check the previous version came back.
		ok, _ := t.gate(ctx, id, budget)
		if t.interrupted(ctx, a, &reclaim) {
			return
		}
		if ok {
			reclaim = true
			t.finish(ctx, a, from, to, OutcomeRolledBack, TplErrInterrupted)
			return
		}
		t.finish(ctx, a, from, to, OutcomeRollbackFailed, TplErrRollbackFailed)
	case inst.Version == from:
		// Interrupted before the new row was written: nothing changed.
		t.finish(ctx, a, from, to, OutcomeFailed, TplErrInterrupted)
	default:
		// The user changed the instance meanwhile: drop the attempt.
		_, _ = t.mutateRow(ctx, id, a, func(u *store.InstanceUpdate) bool {
			u.AttemptingVersion = ""
			u.PrevVersion = ""
			u.PrevConfigJSON = ""
			return true
		})
	}
}

// userChanged implements Manager.InstanceChangedByUser (T4.10).
func (t *templateUpdater) userChanged(ctx context.Context, instanceID string) {
	abandoned := false
	t.rowMu.Lock()
	// A pick made before this change is stale (see start).
	t.gen[instanceID]++
	t.mu.Lock()
	a := t.active
	t.mu.Unlock()
	if a != nil && a.instanceID == instanceID && !a.abandoned {
		a.abandoned = true
		a.cancel()
		abandoned = true
	}
	changed := t.clearPendingLocked(ctx, instanceID)
	t.rowMu.Unlock()
	if abandoned {
		t.m.log.Info("template auto-update: attempt abandoned, the user changed the instance", "instance", instanceID)
		t.auditAbandoned(ctx, instanceID, "user change wins")
	}
	if changed || abandoned {
		t.m.notify()
	}
}

// abandonLocked drops an attempt whose instance row another writer changed
// (the other writer wins, as in userChanged). rowMu must be held.
func (t *templateUpdater) abandonLocked(ctx context.Context, a *attempt) {
	// ctx is usually the attempt's own context, which a.cancel ends.
	ctx = context.WithoutCancel(ctx)
	if !a.abandoned {
		a.abandoned = true
		a.cancel()
		t.auditAbandoned(ctx, a.instanceID, "instance changed under the attempt")
	}
	t.clearPendingLocked(ctx, a.instanceID)
}

// clearPendingLocked clears the pending auto state (available candidate,
// attempt, prev) of an instance's row. rowMu must be held. Reports whether
// it wrote.
func (t *templateUpdater) clearPendingLocked(ctx context.Context, instanceID string) bool {
	if _, err := t.m.st.GetInstance(ctx, instanceID); err != nil {
		return false
	}
	u, err := t.m.st.GetInstanceUpdate(ctx, instanceID)
	if err != nil {
		return false
	}
	before := *u
	clearInstanceAvailable(u)
	u.AttemptingVersion = ""
	u.PrevVersion = ""
	u.PrevConfigJSON = ""
	if *u == before {
		return false
	}
	return t.m.st.PutInstanceUpdate(ctx, *u) == nil
}

func (t *templateUpdater) auditAbandoned(ctx context.Context, instanceID, why string) {
	_ = t.m.audit.Append(ctx, audit.Entry{
		Op:            "template.update.abandoned",
		Actor:         "agent",
		Target:        instanceID,
		Result:        audit.ResultOK,
		ParamsSummary: why,
		Params:        map[string]any{"instance_id": instanceID},
	})
}
