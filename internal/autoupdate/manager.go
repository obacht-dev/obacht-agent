package autoupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/audit"
	"github.com/obacht-dev/obacht-agent/internal/selfupdate"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

// releaseBaseURL is where the daemon fetches release.json and its
// signature (a plain asset download that redirects to the CDN, no GitHub
// API). SECURITY: it is deliberately unexported and has no setter: the
// production value can only be changed at build time for test builds via
// -ldflags "-X github.com/obacht-dev/obacht-agent/internal/autoupdate.releaseBaseURL=...",
// never by config, env or the API. Whatever it points at, an index is only
// used with a valid release-key signature.
var releaseBaseURL = "https://github.com/obacht-dev/obacht-agent/releases/latest/download"

// WrapperPath is the root-owned self-update wrapper (contract C3).
const WrapperPath = "/usr/local/sbin/obacht-self-update"

const (
	// component is the update_state row for the agent.
	component = "agent"

	indexAsset = "release.json"
	sigAsset   = "release.json.minisig"

	fetchTimeout = 15 * time.Second
	maxSigSize   = 4 << 10

	// noResultTimeout: an attempt without a journal after this long (and
	// the old version still running) counts as failed.
	noResultTimeout = 30 * time.Minute
	// housekeepingEvery: how often the journal dir and an in-flight
	// attempt are looked at between checks.
	housekeepingEvery = time.Minute
	// busyRetry: when the reconciler was busy, look again this soon
	// instead of waiting for the next daily slot.
	busyRetry = 10 * time.Minute
	// minWake keeps a computed wake time from firing in a tight loop.
	minWake = time.Minute
	// failedCheckRetry: after a failed fetch, the earliest early retry
	// (install_after, busy, backoff). The daily slot still applies.
	failedCheckRetry = time.Hour
)

// Last-check error codes (status, never free text).
const (
	CheckErrNoIndex       = "no_index"
	CheckErrNoSignature   = "no_signature"
	CheckErrFetchFailed   = "fetch_failed"
	CheckErrHTTP          = "http_error"
	CheckErrTooLarge      = "too_large"
	CheckErrNoKeys        = "no_keys"
	CheckErrIndexRejected = "index_rejected"
	CheckErrStore         = "store_error"
)

var tagRe = regexp.MustCompile(`^v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$`)

// BusyReporter reports whether the reconciler has real work active or
// queued: installs, upgrades, config changes, stops and removes
// (reconciler.HasPendingWork). Not the UI's ActiveWork, which only shows
// first installs.
type BusyReporter interface {
	HasPendingWork() bool
}

// Options configures a Manager.
type Options struct {
	Store    *store.Store
	Audit    *audit.Writer // nil-safe
	Log      *slog.Logger  // nil = discard
	DeviceID string
	Version  string // running agent version, leading v stripped
	Busy     BusyReporter
	// Templates enables the template auto-update (contract T3/T4). nil =
	// agent update only.
	Templates *TemplateOptions
}

// Manager owns the agent auto-update: scheduler, journal and status.
// Construct it on every platform (Status works everywhere); Run only
// schedules on linux.
type Manager struct {
	st       *store.Store
	audit    *audit.Writer
	log      *slog.Logger
	deviceID string
	version  string
	busy     BusyReporter

	// Injectable for tests.
	now         func() time.Time
	jitter      func(max time.Duration) time.Duration
	httpClient  *http.Client
	baseURL     string
	journalDir  string
	goos        string
	wrapperPath string
	startCmd    func(name string, args ...string) error
	verify      func(content, sig []byte) (*selfupdate.Index, error)

	checkNow chan struct{}
	resched  chan struct{}

	mu        sync.Mutex
	nextCheck time.Time
	onChange  func()

	// tpl is the template auto-update; nil when not configured.
	tpl *templateUpdater
}

// New builds a Manager with production defaults.
func New(o Options) *Manager {
	log := o.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	m := &Manager{
		st:          o.Store,
		audit:       o.Audit,
		log:         log,
		deviceID:    o.DeviceID,
		version:     strings.TrimPrefix(o.Version, "v"),
		busy:        o.Busy,
		now:         time.Now,
		jitter:      func(max time.Duration) time.Duration { return time.Duration(rand.Int64N(int64(max) + 1)) },
		httpClient:  &http.Client{Timeout: fetchTimeout},
		baseURL:     releaseBaseURL,
		journalDir:  DefaultJournalDir,
		goos:        goruntime.GOOS,
		wrapperPath: WrapperPath,
		verify:      selfupdate.VerifyIndex,
		checkNow:    make(chan struct{}, 1),
		resched:     make(chan struct{}, 1),
	}
	m.startCmd = m.startDetached
	// The template scheduler runs on linux only in this release (contract
	// T5): on macOS the policy is reported, nothing is checked or applied.
	if t := o.Templates; t != nil && t.Reconciler != nil && t.Health != nil && m.goos == "linux" {
		m.tpl = newTemplateUpdater(m, *t)
	}
	return m
}

// TemplatesEnabled reports whether this agent runs the template auto-update
// (linux with the template options wired). It gates the
// auto-update.templates.v1 capability.
func (m *Manager) TemplatesEnabled() bool { return m.Enabled() && m.tpl != nil }

// InstanceChangedByUser must be called right BEFORE a user-signed (or
// local obachtctl) upsert, state change or delete of an instance is
// written: the user always wins (contract T4.10). An in-flight automatic
// update of that instance is abandoned without rollback (it writes nothing
// after this returns) and pending auto state (available, attempting) is
// cleared; the next check finds the candidate again. Never blocks long.
func (m *Manager) InstanceChangedByUser(ctx context.Context, instanceID string) {
	if m.tpl == nil || instanceID == "" {
		return
	}
	m.tpl.userChanged(ctx, instanceID)
}

// Enabled reports whether this platform runs the agent auto-update
// (linux only; macOS gets its agent with the Mac app).
func (m *Manager) Enabled() bool { return m.goos == "linux" }

// SetOnChange wires the immediate observed-state push. Called after a
// check, an applied journal entry or a policy re-evaluation.
func (m *Manager) SetOnChange(fn func()) {
	m.mu.Lock()
	m.onChange = fn
	m.mu.Unlock()
}

func (m *Manager) notify() {
	m.mu.Lock()
	fn := m.onChange
	m.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// ErrDisabled is returned by CheckNow on platforms without the scheduler.
var ErrDisabled = errors.New("agent auto-update is not available on this platform")

// CheckNow asks the scheduler for an immediate check (obachtctl system
// check-updates). It does not bypass the wait or any other install
// condition. Non-blocking; coalesces.
func (m *Manager) CheckNow() error {
	if !m.Enabled() {
		return ErrDisabled
	}
	select {
	case m.checkNow <- struct{}{}:
	default:
	}
	return nil
}

// PolicyChanged tells the scheduler a policy (device agent/templates, ring,
// or a per-instance override) changed so it re-evaluates the blocked
// reasons and its next wake. Nothing is fetched or installed from this
// path: a template install still starts only from the regular tick, with
// a freshly verified manifest. It also requests an immediate observed-state
// push. Non-blocking.
func (m *Manager) PolicyChanged() {
	if m.Enabled() {
		select {
		case m.resched <- struct{}{}:
		default:
		}
	}
	m.notify()
}

// Run is the scheduler loop. It returns at once on non-linux platforms and
// otherwise blocks until ctx is cancelled. It never blocks reconcile or
// sync: it runs in its own goroutine, the wrapper is started detached,
// and a failed check only records last_check_error.
func (m *Manager) Run(ctx context.Context) {
	if !m.Enabled() {
		m.log.Info("agent auto-update scheduler not started", "goos", m.goos)
		return
	}
	m.housekeeping(ctx)
	next := m.initialCheck(ctx)
	m.setNextCheck(next)
	m.log.Info("agent auto-update scheduler started", "next_check_at", rfc3339(next))

	hk := time.NewTicker(housekeepingEvery)
	defer hk.Stop()
	for {
		wait := next.Sub(m.now())
		if wait < 0 {
			wait = 0
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-hk.C:
			timer.Stop()
			m.housekeeping(ctx)
			continue
		case <-m.resched:
			timer.Stop()
			next = m.afterPolicyChange(ctx, next)
			m.setNextCheck(next)
			m.notify()
			continue
		case <-m.checkNow:
			timer.Stop()
			m.check(ctx)
		case <-timer.C:
			m.check(ctx)
		}
		next = m.nextWake(ctx, m.now())
		m.setNextCheck(next)
		m.notify()
	}
}

// afterPolicyChange re-evaluates after a policy or ring change and returns
// the next wake. A pending wake that comes earlier is kept: the start-up
// catch-up check (and any other pending one) must not move out to the daily
// slot just because the user answered the policy prompt in the meantime.
func (m *Manager) afterPolicyChange(ctx context.Context, pending time.Time) time.Time {
	m.reevaluate(ctx)
	if m.tpl != nil {
		// Wake the template side: blocked reasons follow the new policy at
		// once (policy, instance_off, waiting...). The next housekeeping
		// tick installs what became installable.
		m.tpl.refresh(ctx)
	}
	next := m.nextWake(ctx, m.now())
	if !pending.IsZero() && pending.Before(next) {
		return pending
	}
	return next
}

func (m *Manager) setNextCheck(t time.Time) {
	m.mu.Lock()
	m.nextCheck = t.UTC().Truncate(time.Second)
	m.mu.Unlock()
}

func (m *Manager) getNextCheck() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nextCheck
}

// initialCheck: a device whose last check is missing or older than a day
// checks at start + 5 min + 0..55 min; otherwise it waits for its slot (or
// a pending install_after).
func (m *Manager) initialCheck(ctx context.Context) time.Time {
	now := m.now()
	st, err := m.st.GetUpdateState(ctx, component)
	if err != nil || st.LastCheckAt.IsZero() || now.Sub(st.LastCheckAt) > day {
		return now.Add(catchUpMin + m.jitter(catchUpJitter))
	}
	return m.nextWake(ctx, now)
}

// nextWake = min(next daily slot, install_after), plus short retries for
// the transient blockers busy and backoff. Never earlier than now+1 min.
func (m *Manager) nextWake(ctx context.Context, now time.Time) time.Time {
	next := NextSlot(m.deviceID, now)
	st, err := m.st.GetUpdateState(ctx, component)
	if err != nil || st.AvailableVersion == "" {
		return next
	}
	floor := now.Add(minWake)
	// The early wakes below assume the stored state is fresh. After a failed
	// fetch it is not, and a past install_after would otherwise clamp to
	// now+1 min and re-fetch every minute until the network or the release
	// is fixed. Retry at most once per failedCheckRetry (the daily slot can
	// still come sooner).
	if st.LastCheckError != "" && !st.LastCheckAt.IsZero() {
		if r := st.LastCheckAt.Add(failedCheckRetry); r.After(floor) {
			floor = r
		}
	}
	consider := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if t.Before(floor) {
			t = floor
		}
		if t.Before(next) {
			next = t
		}
	}
	switch st.BlockedReason {
	case "":
		// Nothing blocks (typically right after a policy change made the
		// version installable): check again soon, unless an attempt is
		// already in flight.
		if st.AttemptingVersion == "" {
			consider(st.InstallAfter)
		}
	case BlockedWaiting:
		consider(st.InstallAfter)
	case BlockedPolicy:
		// Only worth waking if the policy allows it by then (re-evaluated
		// on every policy change).
	case BlockedBusy:
		consider(now.Add(busyRetry))
	case BlockedBackoff:
		if st.AttemptingVersion == "" && !st.LastAttemptAt.IsZero() {
			consider(st.LastAttemptAt.Add(attemptBackoff))
		}
	}
	return next
}

// --- check ---

// check is one scheduler run: the agent check, then the template check
// (contract T3: "after the agent check") and a template tick.
func (m *Manager) check(ctx context.Context) {
	m.checkAgent(ctx)
	if m.tpl != nil {
		m.tpl.check(ctx)
		m.tpl.tick(ctx)
	}
}

// checkAgent fetches and verifies the release index, updates the state and,
// when every condition holds, starts the wrapper.
func (m *Manager) checkAgent(ctx context.Context) {
	now := m.now().UTC()
	st, err := m.st.GetUpdateState(ctx, component)
	if err != nil {
		m.log.Warn("auto-update: read state", "err", err)
		return
	}
	st.LastCheckAt = now
	idx, code := m.fetchIndex(ctx)
	if code != "" {
		st.LastCheckError = code
		m.log.Info("auto-update check failed", "code", code)
		if err := m.st.PutUpdateState(ctx, *st); err != nil {
			m.log.Warn("auto-update: write state", "err", err)
		}
		return
	}
	st.LastCheckError = ""
	pol := ReadPolicies(ctx, m.st)
	install := m.evaluate(ctx, st, idx, pol, now)
	if install {
		st.AttemptingVersion = idx.Version
		st.LastAttemptAt = now
		st.BlockedReason = ""
	}
	if err := m.st.PutUpdateState(ctx, *st); err != nil {
		m.log.Warn("auto-update: write state", "err", err)
		return // never start an attempt we could not record
	}
	m.log.Info("auto-update check", "index_version", idx.Version, "current", m.version,
		"available", st.AvailableVersion, "blocked", st.BlockedReason, "install", install)
	if install {
		m.launch(ctx, idx.Version)
	}
}

// evaluate folds a verified index into st (available version, first seen,
// install_after, release hints) and runs the install gate. It records the
// blocked reason and returns whether to install now.
func (m *Manager) evaluate(ctx context.Context, st *store.UpdateState, idx *selfupdate.Index, pol Policies, now time.Time) bool {
	cmp, ok := selfupdate.CompareVersions(idx.Version, m.version)
	if ok && cmp > 0 {
		if st.AvailableVersion != idx.Version || st.FirstSeenAt.IsZero() {
			st.AvailableVersion = idx.Version
			st.FirstSeenAt = now
		}
		meta, _ := json.Marshal(availableMeta{
			Mode:     idx.Update.Mode,
			MinFrom:  idx.Update.MinFrom,
			Security: idx.Update.Security,
			Notes:    idx.Update.Notes,
		})
		st.AvailableMetaJSON = string(meta)
		st.InstallAfter = InstallAfter(st.FirstSeenAt, pol.Ring, m.deviceID, idx.Version, idx.Update.Security)
	} else {
		clearAvailable(st)
	}
	var lastTo string
	if lr := parseLastResult(st.LastResultJSON); lr != nil {
		lastTo = lr.To
	}
	install, reason := decide(decision{
		GOOS:              m.goos,
		Current:           m.version,
		Policy:            pol.Agent,
		Index:             idx,
		Now:               now,
		InstallAfter:      st.InstallAfter,
		FailedVersion:     st.FailedVersion,
		AttemptingVersion: st.AttemptingVersion,
		LastAttemptAt:     st.LastAttemptAt,
		LastResultTo:      lastTo,
		Busy:              m.isBusy(),
	})
	st.BlockedReason = reason
	return install
}

// reevaluate recomputes install_after and the blocked reason from the
// stored release hints after a policy or ring change. It never installs:
// an install always needs a fresh, verified index (the next check, which
// nextWake schedules).
func (m *Manager) reevaluate(ctx context.Context) {
	st, err := m.st.GetUpdateState(ctx, component)
	if err != nil || st.AvailableVersion == "" {
		return
	}
	var meta availableMeta
	_ = json.Unmarshal([]byte(st.AvailableMetaJSON), &meta)
	idx := &selfupdate.Index{
		Schema:  selfupdate.IndexSchema,
		Version: st.AvailableVersion,
		Update: selfupdate.IndexUpdate{
			Mode: meta.Mode, MinFrom: meta.MinFrom, Security: meta.Security, Notes: meta.Notes,
		},
	}
	pol := ReadPolicies(ctx, m.st)
	m.evaluate(ctx, st, idx, pol, m.now().UTC())
	if err := m.st.PutUpdateState(ctx, *st); err != nil {
		m.log.Warn("auto-update: write state", "err", err)
	}
}

func clearAvailable(st *store.UpdateState) {
	st.AvailableVersion = ""
	st.AvailableMetaJSON = ""
	st.FirstSeenAt = time.Time{}
	st.InstallAfter = time.Time{}
}

// isBusy: the reconciler has real work, or a template update (or its
// restart recovery) is in flight. The agent never restarts itself in the
// middle of a template attempt.
func (m *Manager) isBusy() bool {
	if m.tpl.isActive() {
		return true
	}
	if m.busy == nil {
		return false
	}
	return m.busy.HasPendingWork()
}

// fetchIndex downloads release.json and its signature and verifies them.
// It returns a fixed error code on failure; HTTP bodies are never logged
// or reported.
func (m *Manager) fetchIndex(ctx context.Context) (*selfupdate.Index, string) {
	content, code := m.fetch(ctx, indexAsset, selfupdate.MaxIndexSize)
	if code == "404" {
		return nil, CheckErrNoIndex
	}
	if code != "" {
		return nil, code
	}
	sig, code := m.fetch(ctx, sigAsset, maxSigSize)
	if code == "404" {
		return nil, CheckErrNoSignature
	}
	if code != "" {
		return nil, code
	}
	idx, err := m.verify(content, sig)
	if err != nil {
		if errors.Is(err, selfupdate.ErrNoKeys) {
			return nil, CheckErrNoKeys
		}
		m.log.Warn("auto-update: release index rejected", "err", err)
		return nil, CheckErrIndexRejected
	}
	return idx, ""
}

// fetch GETs one asset with the size cap. code "404" means not found.
func (m *Manager) fetch(ctx context.Context, name string, limit int64) ([]byte, string) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	url := strings.TrimRight(m.baseURL, "/") + "/" + name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, CheckErrFetchFailed
	}
	req.Header.Set("User-Agent", "obacht-agent/"+m.version)
	resp, err := m.httpClient.Do(req)
	if err != nil {
		m.log.Debug("auto-update: fetch failed", "asset", name, "err", err)
		return nil, CheckErrFetchFailed
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "404"
	}
	if resp.StatusCode != http.StatusOK {
		m.log.Debug("auto-update: fetch status", "asset", name, "status", resp.StatusCode)
		return nil, CheckErrHTTP
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, CheckErrFetchFailed
	}
	if int64(len(b)) > limit {
		return nil, CheckErrTooLarge
	}
	return b, ""
}

// launch starts `sudo -n <wrapper> v<version> --auto` without waiting.
// The wrapper restarts this daemon; being killed mid-way is expected.
func (m *Manager) launch(ctx context.Context, version string) {
	tag := "v" + version
	if !tagRe.MatchString(tag) {
		m.log.Error("auto-update: refusing invalid version", "version", version)
		return
	}
	err := m.startCmd("sudo", "-n", m.wrapperPath, tag, "--auto")
	e := audit.Entry{
		Op:            "agent.update.attempt",
		Actor:         "agent",
		Target:        version,
		Result:        audit.ResultOK,
		ParamsSummary: fmt.Sprintf("from=%s to=%s trigger=auto", m.version, version),
		Params:        map[string]any{"from": m.version, "to": version, "trigger": "auto"},
	}
	if err != nil {
		// The attempt stays recorded: without a journal the no_result
		// timeout marks it failed, which stops a retry loop.
		e.Result = audit.ResultError
		e.ErrorMessage = "start wrapper failed"
		m.log.Error("auto-update: start wrapper", "err", err)
	} else {
		m.log.Info("auto-update: wrapper started", "from", m.version, "to", version)
	}
	_ = m.audit.Append(ctx, e)
}

// startDetached is the production startCmd: start, don't wait, reap in the
// background. Output goes to /dev/null (the journal is the result).
func (m *Manager) startDetached(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		err := cmd.Wait()
		m.log.Info("auto-update: wrapper exited", "err", err)
	}()
	return nil
}

// --- housekeeping: journal + in-flight attempt ---

// housekeeping applies wrapper journals, drops stale available info after
// an update, and times out attempts without a result.
func (m *Manager) housekeeping(ctx context.Context) {
	changed := m.processJournal(ctx)
	if m.settle(ctx) {
		changed = true
	}
	if m.tpl != nil && m.tpl.tick(ctx) {
		changed = true
	}
	if changed {
		m.notify()
	}
}

// processJournal applies every journal file (capped) and deletes it.
// Malformed files are deleted and logged. A file whose result could not
// be stored stays for the next pass.
func (m *Manager) processJournal(ctx context.Context) bool {
	files, err := listJournal(m.journalDir)
	if err != nil {
		m.log.Debug("auto-update: read journal dir", "err", err)
		return false
	}
	if len(files) == 0 {
		return false
	}
	changed := false
	for _, f := range files {
		b, err := readJournalFile(f.path)
		var j JournalEntry
		if err == nil {
			j, err = parseJournal(b)
		}
		if err != nil {
			m.log.Warn("auto-update: dropping malformed journal file", "file", f.name, "err", err)
			_ = os.Remove(f.path)
			continue
		}
		st, err := m.st.GetUpdateState(ctx, component)
		if err != nil {
			m.log.Warn("auto-update: read state", "err", err)
			return changed
		}
		applyJournal(st, j)
		if err := m.st.PutUpdateState(ctx, *st); err != nil {
			m.log.Warn("auto-update: write state", "err", err)
			return changed
		}
		changed = true
		m.auditResult(ctx, j)
		if err := os.Remove(f.path); err != nil {
			m.log.Warn("auto-update: remove journal file", "file", f.name, "err", err)
		}
	}
	return changed
}

// applyJournal folds one wrapper result into the state.
func applyJournal(st *store.UpdateState, j JournalEntry) {
	lr := LastResult{
		ID: j.ID, Trigger: j.Trigger, From: j.From, To: j.To,
		Outcome: j.Outcome, ErrorCode: j.ErrorCode, FinishedAt: j.FinishedAt,
	}
	b, _ := json.Marshal(lr)
	st.LastResultJSON = string(b)
	if j.locksVersion() && j.To != "" {
		st.FailedVersion = failedAdd(st.FailedVersion, j.To)
	}
	if j.Outcome == OutcomeInstalled && j.To != "" && failedContains(st.FailedVersion, j.To) {
		st.FailedVersion = failedRemove(st.FailedVersion, j.To)
	}
	if st.AttemptingVersion != "" && (j.To == st.AttemptingVersion || j.Trigger == "auto") {
		st.AttemptingVersion = ""
	}
}

func (m *Manager) auditResult(ctx context.Context, j JournalEntry) {
	res := audit.ResultOK
	if j.isFailure() {
		res = audit.ResultError
	}
	_ = m.audit.Append(ctx, audit.Entry{
		Op:            "agent.update.result",
		Actor:         "update-wrapper",
		Target:        j.To,
		Result:        res,
		ParamsSummary: fmt.Sprintf("outcome=%s trigger=%s from=%s to=%s", j.Outcome, j.Trigger, j.From, j.To),
		Params: map[string]any{
			"id": j.ID, "trigger": j.Trigger, "from": j.From, "to": j.To,
			"outcome": j.Outcome, "error_code": j.ErrorCode,
			"started_at": j.StartedAt, "finished_at": j.FinishedAt,
		},
		ErrorMessage: j.ErrorCode,
	})
}

// settle clears an available version the running binary already reached
// and resolves an in-flight attempt: running the target means it landed
// (journal lost); no journal after noResultTimeout means failed/no_result.
func (m *Manager) settle(ctx context.Context) bool {
	st, err := m.st.GetUpdateState(ctx, component)
	if err != nil {
		return false
	}
	changed := false
	if st.AvailableVersion != "" {
		if c, ok := selfupdate.CompareVersions(st.AvailableVersion, m.version); !ok || c <= 0 {
			clearAvailable(st)
			st.BlockedReason = ""
			changed = true
		}
	}
	if st.AttemptingVersion != "" {
		now := m.now().UTC()
		switch {
		case st.AttemptingVersion == m.version:
			st.AttemptingVersion = ""
			changed = true
		case now.Sub(st.LastAttemptAt) >= noResultTimeout:
			lr := LastResult{
				ID:         now.Format("20060102T150405Z") + "-no-result",
				Trigger:    "auto",
				From:       m.version,
				To:         st.AttemptingVersion,
				Outcome:    OutcomeFailed,
				ErrorCode:  ErrorNoResult,
				FinishedAt: rfc3339(now),
			}
			b, _ := json.Marshal(lr)
			st.LastResultJSON = string(b)
			st.FailedVersion = failedAdd(st.FailedVersion, st.AttemptingVersion)
			st.AttemptingVersion = ""
			changed = true
			m.log.Warn("auto-update: no result from wrapper, marking version failed", "version", lr.To)
			_ = m.audit.Append(ctx, audit.Entry{
				Op:            "agent.update.result",
				Actor:         "agent",
				Target:        lr.To,
				Result:        audit.ResultError,
				ParamsSummary: fmt.Sprintf("outcome=failed error_code=no_result to=%s", lr.To),
				Params:        map[string]any{"id": lr.ID, "trigger": "auto", "from": lr.From, "to": lr.To, "outcome": lr.Outcome, "error_code": lr.ErrorCode},
				ErrorMessage:  ErrorNoResult,
			})
		}
	}
	if !changed {
		return false
	}
	if err := m.st.PutUpdateState(ctx, *st); err != nil {
		m.log.Warn("auto-update: write state", "err", err)
		return false
	}
	return true
}

// --- status ---

func parseLastResult(s string) *LastResult {
	if s == "" {
		return nil
	}
	var lr LastResult
	if err := json.Unmarshal([]byte(s), &lr); err != nil || lr.ID == "" {
		return nil
	}
	return &lr
}

// Status builds the C7 object from the store. Values only change on a
// check, a journal, a policy change or a reschedule.
func (m *Manager) Status(ctx context.Context) Status {
	pol := ReadPolicies(ctx, m.st)
	out := Status{
		Schema:    StatusSchema,
		Templates: TemplatesStatus{Policy: pol.Templates},
		Agent:     AgentStatus{Policy: pol.Agent, Ring: pol.Ring, CurrentVersion: m.version},
	}
	if !m.Enabled() {
		out.Agent = AgentStatus{Policy: PolicyExternal, CurrentVersion: m.version}
		return out
	}
	if m.tpl != nil {
		if ts, err := m.st.GetUpdateState(ctx, templatesComponent); err == nil {
			out.Templates.LastCheckAt = rfc3339(ts.LastCheckAt)
			out.Templates.LastCheckError = ts.LastCheckError
		}
		// Same scheduler: the template check runs with every check.
		out.Templates.NextCheckAt = rfc3339(m.getNextCheck())
	}
	st, err := m.st.GetUpdateState(ctx, component)
	if err != nil {
		return out
	}
	a := &out.Agent
	if st.AvailableVersion != "" {
		if c, ok := selfupdate.CompareVersions(st.AvailableVersion, m.version); ok && c > 0 {
			var meta availableMeta
			_ = json.Unmarshal([]byte(st.AvailableMetaJSON), &meta)
			a.AvailableVersion = st.AvailableVersion
			a.AvailableSince = rfc3339(st.FirstSeenAt)
			a.InstallAfter = rfc3339(st.InstallAfter)
			a.Security = meta.Security
			a.Mode = meta.Mode
			a.Notes = truncateRunes(meta.Notes, selfupdate.MaxIndexNotes)
		}
	}
	a.BlockedReason = st.BlockedReason
	a.FailedVersion = failedLast(st.FailedVersion)
	a.LastCheckAt = rfc3339(st.LastCheckAt)
	a.LastCheckError = st.LastCheckError
	a.NextCheckAt = rfc3339(m.getNextCheck())
	a.LastResult = parseLastResult(st.LastResultJSON)
	return out
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
