package autoupdate

// Template auto-update (contract T3/T4): the daily check against the
// template registry, the per-instance install decision, and one unattended
// update per scheduler tick through the normal store + reconciler path.
//
// SECURITY: the device decides. The registry index is an unsigned hint that
// only picks which manifests to fetch; a manifest is used only after its
// minisign signature verified against the manifest trust bundle and it is
// bound to the instance's template id. Nothing from the backend is read.

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/diskcheck"
	"github.com/obacht-dev/obacht-agent/internal/manifest"
	"github.com/obacht-dev/obacht-agent/internal/selfupdate"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

const (
	// templatesComponent is the update_state row for the template check.
	templatesComponent = "templates"
	// maxManifestFetches caps signed-manifest fetches per check run.
	maxManifestFetches = 50
	// indexCacheMetaKey holds the last index ETag and versions (agent_meta)
	// so a 304 can reuse them.
	indexCacheMetaKey = "template_index_cache"
	// diskRoot is the filesystem images land on (Pi).
	diskRoot = "/var/lib/obacht"
	// applyFetchRetry: after the apply-time manifest fetch failed, the
	// instance is not tried again for this long (in memory only).
	applyFetchRetry = time.Hour
)

// Apply states of TemplateReconciler.ApplyState (same strings as the
// reconciler's ApplyPending/ApplyOK/ApplyFailed).
const (
	ApplyPending = "pending"
	ApplyOK      = "ok"
	ApplyFailed  = "failed"
)

// TemplateReconciler is the slice of the reconciler the template update
// drives: the same Trigger a signed upsert uses, the busy gate, the apply
// outcome of the current row, and the image pre-pull. *reconciler.Reconciler
// implements it.
type TemplateReconciler interface {
	Trigger()
	HasPendingWork() bool
	// ForgetApply drops a recorded apply outcome before the row changes.
	ForgetApply(instanceID string)
	// ApplyState reports ApplyPending, ApplyOK or ApplyFailed for the
	// instance's current row.
	ApplyState(ctx context.Context, instanceID string) (string, error)
	// PrePull pulls the images of inst's (new, not yet stored) config.
	PrePull(ctx context.Context, inst store.Instance) error
}

// InstanceHealth is what the health gate reads for one instance.
type InstanceHealth struct {
	Observed string // observed_state
	Ready    string // service_ready
	Probed   bool   // has a routable service the prober checks
	Running  bool   // (primary) container runs, nothing restarting
}

// TemplateHealth reads InstanceHealth (readiness facade).
type TemplateHealth interface {
	InstanceHealth(ctx context.Context, instanceID string) (InstanceHealth, error)
}

// ImageGC holds the previous version's images during an attempt
// (reconciler.HoldImages/ReleaseImages).
type ImageGC interface {
	HoldImages(instanceID string)
	ReleaseImages(ctx context.Context, instanceID string, reclaim bool) int
}

// TemplateOptions enables the template auto-update on a Manager. Without it
// (nil in Options) the Manager only does the agent update, as in part 1.
type TemplateOptions struct {
	// RegistryURL is registry.url from the agent config. Invalid or empty
	// = every check records no_registry.
	RegistryURL string
	Reconciler  TemplateReconciler
	Health      TemplateHealth
	Images      ImageGC
}

// templateUpdater is the template half of the Manager.
type templateUpdater struct {
	m       *Manager
	reg     TemplateRegistry // nil = no usable registry url
	rec     TemplateReconciler
	health  TemplateHealth
	images  ImageGC
	verify  func(manifestBytes, sig []byte) error
	diskOK  func(minDiskMb int64) bool
	sleep   func(ctx context.Context, d time.Duration) error
	timings gateTimings

	// rowMu serialises every read-modify-write of instance_update rows and
	// every instance-row write of an attempt, so a user change
	// (InstanceChangedByUser) can never interleave with them.
	rowMu sync.Mutex
	// gen counts user changes per instance (guarded by rowMu). An install
	// picked before a user change must not start after it: start compares
	// the generation seen at the pick with the current one.
	gen map[string]uint64

	mu         sync.Mutex
	active     *attempt
	lastEnd    time.Time
	retryAfter map[string]time.Time // instance -> no apply-time fetch before
}

func newTemplateUpdater(m *Manager, o TemplateOptions) *templateUpdater {
	t := &templateUpdater{
		m:      m,
		rec:    o.Reconciler,
		health: o.Health,
		images: o.Images,
		verify: func(b, sig []byte) error {
			return manifest.Verify(b, sig, manifest.TrustDir())
		},
		diskOK: func(minDiskMb int64) bool {
			return diskcheck.EnsureFreeAtLeast(diskRoot, diskcheck.MiB(minDiskMb)) == nil
		},
		sleep:      sleepCtx,
		timings:    defaultGateTimings,
		retryAfter: map[string]time.Time{},
		gen:        map[string]uint64{},
	}
	if reg, err := newHTTPRegistry(o.RegistryURL, m.version); err == nil {
		t.reg = reg
	} else {
		m.log.Warn("template auto-update: no usable registry url", "err", err)
	}
	return t
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tm.C:
		return nil
	}
}

// isActive reports whether an attempt (or a restart recovery) runs.
func (t *templateUpdater) isActive() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.active != nil
}

// indexCache is the stored last index (agent_meta indexCacheMetaKey).
type indexCache struct {
	ETag     string            `json:"etag"`
	Versions map[string]string `json:"versions"`
}

// verifiedManifest is a manifest that passed signature and binding.
type verifiedManifest struct {
	bytes   []byte
	version string
}

// candidates lists the instances the template update looks at: container
// or compose runtime, desired installed.
func candidates(insts []store.Instance) []store.Instance {
	var out []store.Instance
	for _, i := range insts {
		if (i.Runtime == store.RuntimeContainer || i.Runtime == store.RuntimeCompose) &&
			i.DesiredState == store.DesiredInstalled {
			out = append(out, i)
		}
	}
	return out
}

// newer reports a > b for plain X.Y.Z versions (false when not comparable).
func newer(a, b string) bool {
	c, ok := selfupdate.CompareVersions(a, b)
	return ok && c > 0
}

// check runs the template part of a scheduler check (contract T3) and
// reports whether anything visible changed.
func (t *templateUpdater) check(ctx context.Context) bool {
	now := t.m.now().UTC()
	st, err := t.m.st.GetUpdateState(ctx, templatesComponent)
	if err != nil {
		t.m.log.Warn("template auto-update: read state", "err", err)
		return false
	}
	insts, err := t.m.st.ListInstances(ctx)
	if err != nil {
		t.m.log.Warn("template auto-update: list instances", "err", err)
		return false
	}
	cands := candidates(insts)
	if len(cands) == 0 {
		// Nothing to update: no registry traffic at all (T3.1).
		return false
	}
	st.LastCheckAt = now
	st.LastCheckError = ""
	code := t.checkInstances(ctx, cands, now)
	st.LastCheckError = code
	if err := t.m.st.PutUpdateState(ctx, *st); err != nil {
		t.m.log.Warn("template auto-update: write state", "err", err)
	}
	t.m.log.Info("template auto-update check", "instances", len(cands), "error", code)
	return true
}

// checkInstances fetches the index and the candidates' manifests and
// records each instance's state. Returns the first error code of the run.
func (t *templateUpdater) checkInstances(ctx context.Context, cands []store.Instance, now time.Time) string {
	if t.reg == nil {
		return CheckErrNoRegistry
	}
	versions, code := t.fetchIndex(ctx)
	if code != "" {
		return code
	}
	// Which templates have something newer than an installed instance.
	var want []string
	seen := map[string]bool{}
	for _, inst := range cands {
		iv, ok := versions[inst.TemplateID]
		if !ok || seen[inst.TemplateID] || !newer(iv, inst.Version) {
			continue
		}
		seen[inst.TemplateID] = true
		want = append(want, inst.TemplateID)
	}
	sort.Strings(want)
	firstErr := ""
	note := func(c string) {
		if firstErr == "" {
			firstErr = c
		}
	}
	fetched := map[string]*verifiedManifest{}
	for i, tid := range want {
		if i >= maxManifestFetches {
			note(CheckErrTooMany)
			break
		}
		vm, c := t.fetchManifest(ctx, tid)
		if c != "" {
			t.m.log.Info("template auto-update: manifest skipped", "template", tid, "code", c)
			note(c)
			continue
		}
		fetched[tid] = vm
	}
	pol := ReadPolicies(ctx, t.m.st)
	live := t.liveState(ctx)
	for _, inst := range cands {
		iv, inIndex := versions[inst.TemplateID]
		vm := fetched[inst.TemplateID]
		if vm == nil && inIndex && newer(iv, inst.Version) {
			// The fetch failed or was capped: keep what we knew.
			continue
		}
		if _, err := t.recordCandidate(ctx, inst, vm, pol, live, now); err != nil {
			note(CheckErrStore)
		}
	}
	return firstErr
}

// fetchIndex returns template id -> index version, using the cached copy
// on 304.
func (t *templateUpdater) fetchIndex(ctx context.Context) (map[string]string, string) {
	var cache indexCache
	if raw, err := t.m.st.GetMeta(ctx, indexCacheMetaKey); err == nil {
		_ = json.Unmarshal([]byte(raw), &cache)
	}
	etag := ""
	if cache.ETag != "" && cache.Versions != nil {
		etag = cache.ETag
	}
	entries, newETag, notModified, code := t.reg.Index(ctx, etag)
	if code != "" {
		return nil, code
	}
	if notModified {
		return cache.Versions, ""
	}
	versions := make(map[string]string, len(entries))
	for _, e := range entries {
		versions[e.ID] = e.Version
	}
	if newETag != "" && len(newETag) <= 256 {
		if b, err := json.Marshal(indexCache{ETag: newETag, Versions: versions}); err == nil {
			_ = t.m.st.SetMeta(ctx, indexCacheMetaKey, string(b))
		}
	} else {
		_ = t.m.st.SetMeta(ctx, indexCacheMetaKey, "{}")
	}
	return versions, ""
}

// fetchManifest downloads, verifies and binds one template's manifest.
func (t *templateUpdater) fetchManifest(ctx context.Context, templateID string) (*verifiedManifest, string) {
	mb, sig, code := t.reg.SignedManifest(ctx, templateID)
	if code != "" {
		return nil, code
	}
	if err := t.verify(mb, sig); err != nil {
		t.m.log.Warn("template auto-update: manifest signature rejected", "template", templateID)
		return nil, CheckErrSignatureRejected
	}
	if err := manifest.CheckBinding(mb, templateID); err != nil {
		t.m.log.Warn("template auto-update: manifest is not this template", "template", templateID)
		return nil, CheckErrNameMismatch
	}
	return &verifiedManifest{bytes: mb, version: manifest.ExtractVersion(mb)}, ""
}

// liveInputs are the device-wide live conditions of the install gate.
type liveInputs struct {
	busy       bool
	agentFirst bool
}

func (t *templateUpdater) liveState(ctx context.Context) liveInputs {
	return liveInputs{busy: t.rec != nil && t.rec.HasPendingWork(), agentFirst: t.agentFirst(ctx)}
}

// agentFirst: an agent self-update is in flight, or the agent check found
// a newer agent that nothing blocks, or that only waits for the device to
// be idle (busy is the agent gate's last condition, so everything else
// holds). Templates wait for the next run; otherwise a chain of template
// attempts, each making the agent "busy", could push a due agent update
// back again and again.
func (t *templateUpdater) agentFirst(ctx context.Context) bool {
	st, err := t.m.st.GetUpdateState(ctx, component)
	if err != nil {
		return false
	}
	if st.AttemptingVersion != "" {
		return true
	}
	return st.AvailableVersion != "" && (st.BlockedReason == "" || st.BlockedReason == BlockedBusy)
}

// recordCandidate folds one instance's verified manifest (nil: nothing
// newer) into its instance_update row and evaluates the gate.
func (t *templateUpdater) recordCandidate(ctx context.Context, inst store.Instance, vm *verifiedManifest, pol Policies, live liveInputs, now time.Time) (bool, error) {
	return t.mutateRow(ctx, inst.ID, nil, func(u *store.InstanceUpdate) bool {
		if u.AttemptingVersion != "" {
			return false // an attempt (or its recovery) owns the row
		}
		before := *u
		if vm == nil || !newer(vm.version, inst.Version) {
			clearInstanceAvailable(u)
			return *u != before
		}
		c := classify(inst, vm.bytes, t.m.version)
		t.foldCandidate(u, inst, c, pol, now)
		t.evaluateRow(u, inst, pol, live, now)
		return *u != before
	})
}

// foldCandidate stores the classified candidate: available version, meta,
// first_seen (reset when the version changes) and install_after.
func (t *templateUpdater) foldCandidate(u *store.InstanceUpdate, inst store.Instance, c classified, pol Policies, now time.Time) {
	if u.AvailableVersion != c.Version || u.FirstSeenAt.IsZero() {
		u.AvailableVersion = c.Version
		u.FirstSeenAt = now
	}
	meta := metaFor(c)
	b, _ := json.Marshal(meta)
	u.AvailableMetaJSON = string(b)
	t.recomputeInstallAfter(u, pol)
}

// recomputeInstallAfter derives install_after from the stored candidate
// (first_seen, version, security flag) and the CURRENT ring, so a ring
// change takes effect at the next re-evaluation, not only at the next check.
func (t *templateUpdater) recomputeInstallAfter(u *store.InstanceUpdate, pol Policies) {
	if u.AvailableVersion == "" || u.FirstSeenAt.IsZero() {
		return
	}
	meta := parseTemplateMeta(u.AvailableMetaJSON)
	u.InstallAfter = InstallAfter(u.FirstSeenAt, pol.Ring, t.m.deviceID+u.InstanceID, u.AvailableVersion, meta.Security)
}

// evaluateRow sets u.BlockedReason from the stored candidate and live
// state and reports whether the instance may be installed now. The disk
// is only measured when everything else holds.
func (t *templateUpdater) evaluateRow(u *store.InstanceUpdate, inst store.Instance, pol Policies, live liveInputs, now time.Time) bool {
	meta := parseTemplateMeta(u.AvailableMetaJSON)
	d := tplDecision{
		Policy:         pol.Templates,
		AutoUpdate:     u.AutoUpdate,
		Runtime:        inst.Runtime,
		Static:         meta.StaticReason,
		Desired:        inst.DesiredState,
		Observed:       inst.ObservedState,
		Ready:          inst.ServiceReady,
		Now:            now,
		InstallAfter:   u.InstallAfter,
		Version:        u.AvailableVersion,
		FailedVersions: u.FailedVersions,
		LastAttemptAt:  u.LastAttemptAt,
		LastAttemptTo:  lastAttemptVersion(u),
		Busy:           live.busy,
		AgentFirst:     live.agentFirst,
		DiskOK:         true,
	}
	ok, reason := decideTemplate(d)
	if ok {
		d.DiskOK = t.diskOK(meta.MinDiskMb)
		ok, reason = decideTemplate(d)
	}
	u.BlockedReason = reason
	return ok
}

func clearInstanceAvailable(u *store.InstanceUpdate) {
	u.AvailableVersion = ""
	u.AvailableMetaJSON = ""
	u.FirstSeenAt = time.Time{}
	u.InstallAfter = time.Time{}
	u.BlockedReason = ""
}

// errAbandoned: the user changed the instance; the attempt must not write.
var errAbandoned = errors.New("attempt abandoned by a user change")

// mutateRow is the only read-modify-write of instance_update rows. fn
// returns whether to store; mutateRow reports whether it stored. With a
// non-nil attempt that the user abandoned it writes nothing and returns
// errAbandoned.
func (t *templateUpdater) mutateRow(ctx context.Context, instanceID string, a *attempt, fn func(u *store.InstanceUpdate) bool) (bool, error) {
	t.rowMu.Lock()
	defer t.rowMu.Unlock()
	if a != nil && a.abandoned {
		return false, errAbandoned
	}
	if _, err := t.m.st.GetInstance(ctx, instanceID); err != nil {
		return false, err // no row without its instance (foreign key)
	}
	u, err := t.m.st.GetInstanceUpdate(ctx, instanceID)
	if err != nil {
		return false, err
	}
	if !fn(u) {
		return false, nil
	}
	if err := t.m.st.PutInstanceUpdate(ctx, *u); err != nil {
		return false, err
	}
	return true, nil
}

// tick runs every scheduler housekeeping pass (about once a minute) and
// right after a check: it resolves an attempt left over from a restart,
// refreshes blocked reasons, and starts at most ONE update. Never blocks.
func (t *templateUpdater) tick(ctx context.Context) bool {
	return t.evaluateAll(ctx, true)
}

// refresh re-evaluates the blocked reasons after a policy change (device
// templates policy or a per-instance override) without starting anything:
// installs only ever start from tick.
func (t *templateUpdater) refresh(ctx context.Context) bool {
	return t.evaluateAll(ctx, false)
}

func (t *templateUpdater) evaluateAll(ctx context.Context, mayStart bool) bool {
	now := t.m.now().UTC()
	t.mu.Lock()
	if t.active != nil || (mayStart && !t.lastEnd.IsZero() && now.Sub(t.lastEnd) < minWake) {
		t.mu.Unlock()
		return false
	}
	t.mu.Unlock()

	rows, err := t.m.st.ListInstanceUpdates(ctx)
	if err != nil {
		return false
	}
	// An attempt without a result and no attempt running here: the agent
	// restarted mid-attempt (T4.8). Its row belongs to the recovery.
	for _, u := range rows {
		if u.AttemptingVersion != "" {
			if mayStart {
				// The recovery re-reads its row: a user change that cleared
				// it meanwhile makes it a no-op.
				t.start(ctx, u.InstanceID, u.AttemptingVersion, true, t.genOf(u.InstanceID))
			}
			return false
		}
	}
	pol := ReadPolicies(ctx, t.m.st)
	live := t.liveState(ctx)
	changed := false
	type pick struct {
		id, version string
		after       time.Time
		gen         uint64
	}
	var picks []pick
	for _, row := range rows {
		if row.AvailableVersion == "" {
			continue
		}
		var install bool
		var version string
		var after time.Time
		var gen uint64
		wrote, err := t.mutateRow(ctx, row.InstanceID, nil, func(u *store.InstanceUpdate) bool {
			inst, err := t.m.st.GetInstance(ctx, u.InstanceID)
			if err != nil || u.AvailableVersion == "" || u.AttemptingVersion != "" {
				return false
			}
			before := *u
			if !newer(u.AvailableVersion, inst.Version) {
				// Installed meanwhile (user update): nothing pending.
				clearInstanceAvailable(u)
				return *u != before
			}
			// The ring may have changed since the check stored the row.
			t.recomputeInstallAfter(u, pol)
			install = t.evaluateRow(u, *inst, pol, live, now)
			version = u.AvailableVersion
			after = u.InstallAfter
			gen = t.gen[u.InstanceID] // rowMu is held
			return *u != before
		})
		if err != nil {
			continue
		}
		changed = changed || wrote
		if install {
			picks = append(picks, pick{row.InstanceID, version, after, gen})
		}
	}
	if mayStart && len(picks) > 0 {
		sort.Slice(picks, func(i, j int) bool {
			if !picks[i].after.Equal(picks[j].after) {
				return picks[i].after.Before(picks[j].after)
			}
			return picks[i].id < picks[j].id
		})
		for _, p := range picks {
			if t.fetchBlocked(p.id, now) {
				continue
			}
			t.start(ctx, p.id, p.version, false, p.gen)
			break
		}
	}
	return changed
}

// fetchBlocked: the apply-time fetch for this instance failed recently.
func (t *templateUpdater) fetchBlocked(instanceID string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	ra, ok := t.retryAfter[instanceID]
	if ok && now.After(ra) {
		delete(t.retryAfter, instanceID)
		return false
	}
	return ok
}
