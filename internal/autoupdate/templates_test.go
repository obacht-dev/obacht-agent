package autoupdate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"aead.dev/minisign"

	"github.com/obacht-dev/obacht-agent/internal/diskcheck"
	"github.com/obacht-dev/obacht-agent/internal/manifest"
	"github.com/obacht-dev/obacht-agent/internal/readiness"
	"github.com/obacht-dev/obacht-agent/internal/store"
	"github.com/obacht-dev/obacht-agent/internal/trust"
)

// --- fixtures ---

const testDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// tplManifest is a minimal signed-registry-shaped container template.
// extraSpec lines go under spec (two-space indent), update is the body of
// a spec.update block (four-space indent) or "".
func tplManifest(name, version, extraSpec, update string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `apiVersion: obacht.dev/v2
kind: Template
metadata:
  name: %s
  version: %s
spec:
%s  runtime:
    type: container
    container:
      image: "example/%s:%s@%s"
      network: obacht-edge
      env:
        TITLE: "${cfg.title}"
  configSchema:
    - key: title
      type: string
      required: true
    - key: data_dir
      type: string
      immutable: true
      default: "/data"
  services:
    - name: web
      targetPort: 8080
      readiness:
        timeoutSeconds: 120
`, name, version, extraSpec, name, version, testDigest)
	if update != "" {
		b.WriteString("  update:\n" + update)
	}
	return []byte(b.String())
}

// fakeRegistry is a TemplateRegistry with canned answers.
type fakeRegistry struct {
	mu            sync.Mutex
	index         []IndexEntry
	etag          string
	indexCode     string
	manifests     map[string][2][]byte
	codes         map[string]string
	indexCalls    int
	manifestCalls map[string]int
	sentETags     []string
	onFetch       func() // called once from SignedManifest (outside the lock)
}

func newFakeRegistry() *fakeRegistry {
	return &fakeRegistry{manifests: map[string][2][]byte{}, codes: map[string]string{}, manifestCalls: map[string]int{}}
}

func (f *fakeRegistry) Index(_ context.Context, etag string) ([]IndexEntry, string, bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.indexCalls++
	f.sentETags = append(f.sentETags, etag)
	if f.indexCode != "" {
		return nil, "", false, f.indexCode
	}
	if etag != "" && etag == f.etag {
		return nil, etag, true, ""
	}
	return append([]IndexEntry(nil), f.index...), f.etag, false, ""
}

func (f *fakeRegistry) SignedManifest(_ context.Context, id string) ([]byte, []byte, string) {
	f.mu.Lock()
	hook := f.onFetch
	f.onFetch = nil
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.manifestCalls[id]++
	if c := f.codes[id]; c != "" {
		return nil, nil, c
	}
	m, ok := f.manifests[id]
	if !ok {
		return nil, nil, CheckErrNotFound
	}
	return m[0], m[1], ""
}

func (f *fakeRegistry) calls(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.manifestCalls[id]
}

// fakeRT stands in for the reconciler (TemplateReconciler, TemplateHealth,
// ImageGC). Behaviour is per instance version: apply "ok" (default),
// "failed" or "pending"; health defaults to installed + ready + running.
type fakeRT struct {
	mu        sync.Mutex
	st        *store.Store
	busy      bool
	pullErr   error
	pulls     []string // "<id>@<version>"
	events    []string // pull / trigger order
	triggers  int
	forgets   int
	apply     map[string]string
	health    map[string]InstanceHealth
	held      map[string]bool
	released  []string // "<id>:<reclaim>"
	onApply   func()   // called once from ApplyState (mid-attempt hook)
	onPull    func()   // called once from PrePull (mid-attempt hook)
	applySeen int
}

func newFakeRT(st *store.Store) *fakeRT {
	return &fakeRT{st: st, apply: map[string]string{}, health: map[string]InstanceHealth{}, held: map[string]bool{}}
}

func (f *fakeRT) Trigger() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.triggers++
	f.events = append(f.events, "trigger")
}

func (f *fakeRT) HasPendingWork() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.busy }
func (f *fakeRT) ForgetApply(string)   { f.mu.Lock(); f.forgets++; f.mu.Unlock() }

func (f *fakeRT) ApplyState(ctx context.Context, id string) (string, error) {
	f.mu.Lock()
	hook := f.onApply
	f.onApply = nil
	f.applySeen++
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	inst, err := f.st.GetInstance(ctx, id)
	if err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.apply[inst.Version]; ok {
		return s, nil
	}
	return ApplyOK, nil
}

func (f *fakeRT) PrePull(_ context.Context, inst store.Instance) error {
	f.mu.Lock()
	hook := f.onPull
	f.onPull = nil
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pulls = append(f.pulls, inst.ID+"@"+inst.Version)
	f.events = append(f.events, "pull")
	return f.pullErr
}

func (f *fakeRT) InstanceHealth(ctx context.Context, id string) (InstanceHealth, error) {
	inst, err := f.st.GetInstance(ctx, id)
	if err != nil {
		return InstanceHealth{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if h, ok := f.health[inst.Version]; ok {
		return h, nil
	}
	return InstanceHealth{Observed: "installed", Ready: readiness.StateReady, Probed: true, Running: true}, nil
}

func (f *fakeRT) HoldImages(id string) { f.mu.Lock(); f.held[id] = true; f.mu.Unlock() }
func (f *fakeRT) ReleaseImages(_ context.Context, id string, reclaim bool) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.held, id)
	f.released = append(f.released, fmt.Sprintf("%s:%v", id, reclaim))
	return 0
}

type tplEnv struct {
	*testEnv
	rt     *fakeRT
	reg    *fakeRegistry
	tpl    *templateUpdater
	priv   minisign.PrivateKey
	diskOK bool
}

func newTplEnv(t *testing.T) *tplEnv {
	t.Helper()
	e := newEnv(t, "0.9.0")
	te := &tplEnv{testEnv: e, rt: newFakeRT(e.st), reg: newFakeRegistry(), diskOK: true}
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	te.priv = priv
	text, _ := pub.MarshalText()
	bundle, err := trust.New([]trust.KeyEntry{{Label: "test", PubKey: string(text)}})
	if err != nil {
		t.Fatal(err)
	}
	tpl := newTemplateUpdater(e.m, TemplateOptions{Reconciler: te.rt, Health: te.rt, Images: te.rt})
	tpl.reg = te.reg
	tpl.verify = bundle.Verify
	tpl.diskOK = func(int64) bool { return te.diskOK }
	// The gate's sleeps drive the fake clock: no real waiting.
	tpl.sleep = func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		e.mu.Lock()
		e.now = e.now.Add(d)
		e.mu.Unlock()
		return nil
	}
	e.m.tpl = tpl
	te.tpl = tpl
	setTemplatePolicy(t, e.st, PolicyAuto, RingCanary)
	return te
}

func setTemplatePolicy(t *testing.T, st *store.Store, templates, ring string) {
	t.Helper()
	ctx := context.Background()
	if err := st.SetSystemSetting(ctx, KeyTemplatesPolicy, templates); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSystemSetting(ctx, KeyRing, ring); err != nil {
		t.Fatal(err)
	}
}

func (te *tplEnv) sign(b []byte) []byte {
	return minisign.SignWithComments(te.priv, b, "registry", "test")
}

// publish puts a signed manifest for id at version into the registry and
// the index.
func (te *tplEnv) publish(id, version, extraSpec, update string) []byte {
	mb := tplManifest(id, version, extraSpec, update)
	te.reg.mu.Lock()
	defer te.reg.mu.Unlock()
	te.reg.manifests[id] = [2][]byte{mb, te.sign(mb)}
	found := false
	for i := range te.reg.index {
		if te.reg.index[i].ID == id {
			te.reg.index[i].Version = version
			found = true
		}
	}
	if !found {
		te.reg.index = append(te.reg.index, IndexEntry{ID: id, Version: version})
	}
	return mb
}

// install creates an installed, ready instance materialised from template
// version `version`.
func (te *tplEnv) install(t *testing.T, id, templateID, version string) store.Instance {
	t.Helper()
	ctx := context.Background()
	built, err := manifest.BuildInstanceConfig(tplManifest(templateID, version, "", ""),
		map[string]any{"title": "hello"}, id, templateID, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := mustJSON(t, built.Config)
	inst := store.Instance{ID: id, TemplateID: templateID, Runtime: store.RuntimeContainer,
		Version: built.Version, DesiredState: store.DesiredInstalled, ConfigJSON: cfg}
	if err := te.st.UpsertInstance(ctx, inst); err != nil {
		t.Fatal(err)
	}
	if err := te.st.SetObservedState(ctx, id, "installed", ""); err != nil {
		t.Fatal(err)
	}
	if err := te.st.SetServiceReady(ctx, id, readiness.StateReady, te.m.now()); err != nil {
		t.Fatal(err)
	}
	got, _ := te.st.GetInstance(ctx, id)
	return *got
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (te *tplEnv) row(t *testing.T, id string) *store.InstanceUpdate {
	t.Helper()
	u, err := te.st.GetInstanceUpdate(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (te *tplEnv) inst(t *testing.T, id string) *store.Instance {
	t.Helper()
	i, err := te.st.GetInstance(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// wait blocks until the running attempt (if any) finished.
func (te *tplEnv) wait(t *testing.T) {
	t.Helper()
	te.tpl.mu.Lock()
	a := te.tpl.active
	te.tpl.mu.Unlock()
	if a == nil {
		return
	}
	select {
	case <-a.done:
	case <-time.After(10 * time.Second):
		t.Fatal("attempt did not finish")
	}
}

func (te *tplEnv) advance(d time.Duration) {
	te.mu.Lock()
	te.now = te.now.Add(d)
	te.mu.Unlock()
}

// checkAndRun runs a template check plus a tick and waits for the attempt.
func (te *tplEnv) checkAndRun(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	te.tpl.check(ctx)
	te.tpl.tick(ctx)
	te.wait(t)
}

func auditHas(t *testing.T, st *store.Store, op, target string) bool {
	t.Helper()
	rows, _ := store.TailAudit(context.Background(), st, 50)
	for _, r := range rows {
		if r.Op == op && r.Target == target {
			return true
		}
	}
	return false
}

// --- decision ---

func TestTemplateDecideMatrix(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	ok := tplDecision{
		Policy: PolicyAuto, AutoUpdate: store.InstanceAutoUpdateInherit, Runtime: store.RuntimeContainer,
		Desired: store.DesiredInstalled, Observed: "installed", Ready: readiness.StateReady,
		Now: now, InstallAfter: now.Add(-time.Minute), Version: "1.2.4", DiskOK: true,
	}
	cases := []struct {
		name string
		mod  func(d *tplDecision)
		want string
	}{
		{"ok", func(*tplDecision) {}, ""},
		{"compose ok", func(d *tplDecision) { d.Runtime = store.RuntimeCompose }, ""},
		{"ready empty ok (no probe)", func(d *tplDecision) { d.Ready = "" }, ""},
		{"policy manual", func(d *tplDecision) { d.Policy = PolicyManual }, BlockedPolicy},
		{"policy unset", func(d *tplDecision) { d.Policy = PolicyUnset }, BlockedPolicy},
		{"instance off", func(d *tplDecision) { d.AutoUpdate = store.InstanceAutoUpdateOff }, BlockedInstanceOff},
		{"system runtime", func(d *tplDecision) { d.Runtime = store.RuntimeSystem }, BlockedRuntime},
		{"runtime changed", func(d *tplDecision) { d.Static = BlockedRuntimeChanged }, BlockedRuntimeChanged},
		{"power", func(d *tplDecision) { d.Static = BlockedPower }, BlockedPower},
		{"major", func(d *tplDecision) { d.Static = BlockedMajor }, BlockedMajor},
		{"manual", func(d *tplDecision) { d.Static = BlockedManual }, BlockedManual},
		{"min_from", func(d *tplDecision) { d.Static = BlockedMinFrom }, BlockedMinFrom},
		{"version", func(d *tplDecision) { d.Static = BlockedVersion }, BlockedVersion},
		{"needs_agent", func(d *tplDecision) { d.Static = BlockedNeedsAgent }, BlockedNeedsAgent},
		{"needs_input", func(d *tplDecision) { d.Static = BlockedNeedsInput }, BlockedNeedsInput},
		{"stopped", func(d *tplDecision) { d.Desired = store.DesiredStopped }, BlockedNotHealthy},
		{"observed error", func(d *tplDecision) { d.Observed = "error" }, BlockedNotHealthy},
		{"starting", func(d *tplDecision) { d.Ready = readiness.StateStarting }, BlockedNotHealthy},
		{"unhealthy", func(d *tplDecision) { d.Ready = readiness.StateUnhealthy }, BlockedNotHealthy},
		{"waiting", func(d *tplDecision) { d.InstallAfter = now.Add(time.Hour) }, BlockedWaiting},
		{"no install_after", func(d *tplDecision) { d.InstallAfter = time.Time{} }, BlockedWaiting},
		{"failed before", func(d *tplDecision) { d.FailedVersions = "1.0.0,1.2.4" }, BlockedFailedBefore},
		{"backoff", func(d *tplDecision) { d.LastAttemptAt = now.Add(-5 * time.Hour); d.LastAttemptTo = d.Version }, BlockedBackoff},
		{"no backoff for another version", func(d *tplDecision) { d.LastAttemptAt = now.Add(-time.Minute); d.LastAttemptTo = "1.0.0" }, ""},
		{"backoff over", func(d *tplDecision) { d.LastAttemptAt = now.Add(-7 * time.Hour) }, ""},
		{"busy", func(d *tplDecision) { d.Busy = true }, BlockedBusy},
		{"agent first", func(d *tplDecision) { d.AgentFirst = true }, BlockedAgentFirst},
		{"disk", func(d *tplDecision) { d.DiskOK = false }, BlockedDisk},
		// Order: the first reason in contract order wins.
		{"policy before off", func(d *tplDecision) { d.Policy = PolicyManual; d.AutoUpdate = store.InstanceAutoUpdateOff }, BlockedPolicy},
		{"static before health", func(d *tplDecision) { d.Static = BlockedMajor; d.Observed = "error" }, BlockedMajor},
		{"waiting before busy", func(d *tplDecision) { d.InstallAfter = now.Add(time.Hour); d.Busy = true }, BlockedWaiting},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := ok
			c.mod(&d)
			install, reason := decideTemplate(d)
			if reason != c.want || install != (c.want == "") {
				t.Errorf("decide = %v %q, want %q", install, reason, c.want)
			}
		})
	}
}

func TestTemplateClassify(t *testing.T) {
	inst := func(version string) store.Instance {
		built, err := manifest.BuildInstanceConfig(tplManifest("memos", "1.2.3", "", ""), map[string]any{"title": "hi"}, "memos-1", "memos", "")
		if err != nil {
			t.Fatal(err)
		}
		return store.Instance{ID: "memos-1", TemplateID: "memos", Runtime: store.RuntimeContainer, Version: version, ConfigJSON: mustJSON(t, built.Config)}
	}
	composeManifest := []byte("apiVersion: obacht.dev/v2\nmetadata:\n  name: memos\n  version: 1.2.4\nspec:\n  runtime:\n    type: compose\n")
	noTitle := store.Instance{ID: "memos-1", TemplateID: "memos", Runtime: store.RuntimeContainer, Version: "1.2.3",
		ConfigJSON: `{"image":"x","__input":{"data_dir":"/data"}}`}
	noImmutable := store.Instance{ID: "memos-1", TemplateID: "memos", Runtime: store.RuntimeContainer, Version: "1.2.3",
		ConfigJSON: `{"image":"x","__input":{"title":"hi"}}`}
	cases := []struct {
		name string
		inst store.Instance
		mb   []byte
		want string
	}{
		{"ok", inst("1.2.3"), tplManifest("memos", "1.2.4", "", ""), ""},
		{"ok with update block", inst("1.2.3"), tplManifest("memos", "1.2.4", "", "    mode: auto\n    minFrom: 1.2.0\n    security: true\n"), ""},
		{"runtime changed", inst("1.2.3"), composeManifest, BlockedRuntimeChanged},
		{"power", inst("1.2.3"), tplManifest("memos", "1.2.4", "  minSudoLevel: power\n", ""), BlockedPower},
		{"major", inst("1.2.3"), tplManifest("memos", "2.0.0", "", ""), BlockedMajor},
		{"manual", inst("1.2.3"), tplManifest("memos", "1.2.4", "", "    mode: manual\n"), BlockedManual},
		{"invalid update block", inst("1.2.3"), tplManifest("memos", "1.2.4", "", "    mode: sometimes\n"), BlockedManual},
		{"min_from", inst("1.1.0"), tplManifest("memos", "1.2.4", "", "    minFrom: 1.2.0\n"), BlockedMinFrom},
		{"installed not comparable", inst("unknown"), tplManifest("memos", "1.2.4", "", ""), BlockedVersion},
		{"not newer", inst("1.2.4"), tplManifest("memos", "1.2.4", "", ""), BlockedVersion},
		{"needs agent", inst("1.2.3"), tplManifest("memos", "1.2.4", "  minAgentVersion: 9.0.0\n", ""), BlockedNeedsAgent},
		{"needs spec", inst("1.2.3"), tplManifest("memos", "1.2.4", "  minSpecVersion: v9.1\n", ""), BlockedNeedsAgent},
		{"required input missing", noTitle, tplManifest("memos", "1.2.4", "", ""), BlockedNeedsInput},
		{"immutable not stored", noImmutable, tplManifest("memos", "1.2.4", "", ""), BlockedNeedsInput},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := classify(c.inst, c.mb, "0.9.0")
			if got.Reason != c.want {
				t.Fatalf("reason = %q, want %q", got.Reason, c.want)
			}
			if c.want != "" {
				if got.ConfigJSON != "" {
					t.Error("a blocked candidate must not carry a config")
				}
				return
			}
			if got.Version != "1.2.4" || got.Runtime != store.RuntimeContainer || got.ConfigJSON == "" {
				t.Errorf("classified = %+v", got)
			}
			if got.Budget != 120*time.Second {
				t.Errorf("budget = %v, want 120s from readiness.timeoutSeconds", got.Budget)
			}
			// The new config keeps the user's stored input.
			if !strings.Contains(got.ConfigJSON, `"TITLE":"hi"`) || !strings.Contains(got.ConfigJSON, "example/memos:1.2.4") {
				t.Errorf("config = %s", got.ConfigJSON)
			}
		})
	}
}

func TestConfigHintsBudgetCap(t *testing.T) {
	_, b := configHints([]byte(`{"services":[{"readiness":{"timeoutSeconds":3600}}],"min_disk_mb":512}`))
	if b != maxHealthBudget {
		t.Errorf("budget = %v, want cap %v", b, maxHealthBudget)
	}
	d, b := configHints([]byte(`{"min_disk_mb":512}`))
	if b != defaultHealthBudget || d != 512 {
		t.Errorf("hints = %d %v", d, b)
	}
}

// --- check ---

func TestTemplateCheckNoInstancesNoFetch(t *testing.T) {
	te := newTplEnv(t)
	te.publish("memos", "1.2.4", "", "")
	if te.tpl.check(context.Background()) {
		t.Error("check without instances reported a change")
	}
	if te.reg.indexCalls != 0 {
		t.Error("registry contacted without any container/compose instance")
	}
}

func TestTemplateCheckRecordsCandidates(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "memos-1", "memos", "1.2.3")
	te.install(t, "memos-2", "memos", "1.2.3")
	te.install(t, "bad-1", "badsig", "1.0.0")
	te.install(t, "liar-1", "liar", "1.0.0")
	te.install(t, "lower-1", "lower", "2.0.0")
	te.install(t, "same-1", "same", "1.0.0")
	te.publish("memos", "1.2.4", "", "    security: true\n    notes: \"fixes the login\"\n")
	te.publish("same", "1.0.0", "", "")
	// badsig: signed with another key.
	mb := tplManifest("badsig", "1.1.0", "", "")
	_, otherPriv, _ := minisign.GenerateKey(rand.Reader)
	te.reg.manifests["badsig"] = [2][]byte{mb, minisign.SignWithComments(otherPriv, mb, "x", "y")}
	te.reg.index = append(te.reg.index, IndexEntry{ID: "badsig", Version: "1.1.0"})
	// liar: validly signed, but it is another template's manifest.
	mb = tplManifest("memos", "1.1.0", "", "")
	te.reg.manifests["liar"] = [2][]byte{mb, te.sign(mb)}
	te.reg.index = append(te.reg.index, IndexEntry{ID: "liar", Version: "1.1.0"})
	// lower: the index claims 2.1.0, the signed manifest says 1.9.0.
	mb = tplManifest("lower", "1.9.0", "", "")
	te.reg.manifests["lower"] = [2][]byte{mb, te.sign(mb)}
	te.reg.index = append(te.reg.index, IndexEntry{ID: "lower", Version: "2.1.0"})

	te.tpl.check(ctx)

	st, _ := te.st.GetUpdateState(ctx, templatesComponent)
	if st.LastCheckAt.IsZero() || st.LastCheckError != CheckErrSignatureRejected {
		t.Errorf("templates state = %+v", st)
	}
	for _, id := range []string{"memos-1", "memos-2"} {
		u := te.row(t, id)
		if u.AvailableVersion != "1.2.4" || u.FirstSeenAt.IsZero() {
			t.Errorf("%s: row = %+v", id, u)
		}
		meta := parseTemplateMeta(u.AvailableMetaJSON)
		if !meta.Security || meta.Notes != "fixes the login" || meta.Mode != "auto" || meta.StaticReason != "" {
			t.Errorf("%s: meta = %+v", id, meta)
		}
	}
	if te.reg.calls("memos") != 1 {
		t.Errorf("memos manifest fetched %d times, want once for two instances", te.reg.calls("memos"))
	}
	if te.reg.calls("same") != 0 {
		t.Error("fetched a manifest whose index version is not newer")
	}
	for _, id := range []string{"bad-1", "liar-1", "lower-1", "same-1"} {
		if u := te.row(t, id); u.AvailableVersion != "" {
			t.Errorf("%s: unverified/not-newer manifest stored: %+v", id, u)
		}
	}
}

func TestTemplateCheckNameMismatchCode(t *testing.T) {
	te := newTplEnv(t)
	te.install(t, "liar-1", "liar", "1.0.0")
	mb := tplManifest("memos", "1.1.0", "", "")
	te.reg.manifests["liar"] = [2][]byte{mb, te.sign(mb)}
	te.reg.index = []IndexEntry{{ID: "liar", Version: "1.1.0"}}
	te.tpl.check(context.Background())
	st, _ := te.st.GetUpdateState(context.Background(), templatesComponent)
	if st.LastCheckError != CheckErrNameMismatch {
		t.Errorf("last_check_error = %q", st.LastCheckError)
	}
}

func TestTemplateCheckETagReuse(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.reg.etag = `"v1"`
	te.tpl.check(ctx)
	// Drop the row's knowledge so the second run must rebuild it from the
	// cached index.
	u := te.row(t, "memos-1")
	clearInstanceAvailable(u)
	if err := te.st.PutInstanceUpdate(ctx, *u); err != nil {
		t.Fatal(err)
	}
	te.tpl.check(ctx)
	if len(te.reg.sentETags) != 2 || te.reg.sentETags[0] != "" || te.reg.sentETags[1] != `"v1"` {
		t.Errorf("If-None-Match sent = %q", te.reg.sentETags)
	}
	if u := te.row(t, "memos-1"); u.AvailableVersion != "1.2.4" {
		t.Errorf("304 did not reuse the cached index: %+v", u)
	}
}

func TestTemplateCheckIndexErrorKeepsRows(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.tpl.check(ctx)
	te.reg.indexCode = CheckErrFetchFailed
	te.tpl.check(ctx)
	st, _ := te.st.GetUpdateState(ctx, templatesComponent)
	if st.LastCheckError != CheckErrFetchFailed {
		t.Errorf("last_check_error = %q", st.LastCheckError)
	}
	if u := te.row(t, "memos-1"); u.AvailableVersion != "1.2.4" {
		t.Error("a failed index fetch must not drop what a verified manifest said")
	}
}

func TestTemplateNoRegistryURL(t *testing.T) {
	te := newTplEnv(t)
	te.tpl.reg = nil
	te.install(t, "memos-1", "memos", "1.2.3")
	te.tpl.check(context.Background())
	st, _ := te.st.GetUpdateState(context.Background(), templatesComponent)
	if st.LastCheckError != CheckErrNoRegistry {
		t.Errorf("last_check_error = %q", st.LastCheckError)
	}
}

func TestTemplateManifestFetchCap(t *testing.T) {
	te := newTplEnv(t)
	for i := 0; i < maxManifestFetches+3; i++ {
		id := fmt.Sprintf("t%03d", i)
		te.install(t, id+"-1", id, "1.0.0")
		te.publish(id, "1.0.1", "", "")
	}
	te.tpl.check(context.Background())
	total := 0
	for id := range te.reg.manifests {
		total += te.reg.calls(id)
	}
	if total != maxManifestFetches {
		t.Errorf("fetched %d manifests, cap is %d", total, maxManifestFetches)
	}
}

func TestTemplateWaitSecurityVsNormal(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	setTemplatePolicy(t, te.st, PolicyAuto, RingStable)
	te.install(t, "norm-1", "norm", "1.0.0")
	te.install(t, "sec-1", "sec", "1.0.0")
	te.publish("norm", "1.0.1", "", "")
	te.publish("sec", "1.0.1", "", "    security: true\n")
	te.tpl.check(ctx)
	now := te.m.now().UTC().Truncate(time.Second)

	n := te.row(t, "norm-1")
	wantN := now.Add(stableBase + hashMod("dev-1234"+"norm-1"+"1.0.1", stableSpread))
	if !n.InstallAfter.Equal(wantN) || n.BlockedReason != BlockedWaiting {
		t.Errorf("normal: install_after %v (want %v), reason %q", n.InstallAfter, wantN, n.BlockedReason)
	}
	s := te.row(t, "sec-1")
	wantS := now.Add(hashMod("dev-1234"+"sec-1"+"1.0.1", securitySpread))
	if !s.InstallAfter.Equal(wantS) {
		t.Errorf("security: install_after %v, want %v", s.InstallAfter, wantS)
	}
	if s.InstallAfter.Sub(now) > securitySpread || n.InstallAfter.Sub(now) < stableBase {
		t.Error("security wait must be shorter than the stable wait")
	}
	// first_seen stays on a re-check of the same version, resets on a new one.
	te.advance(time.Hour)
	te.tpl.check(ctx)
	if got := te.row(t, "norm-1"); !got.FirstSeenAt.Equal(n.FirstSeenAt) {
		t.Error("first_seen moved on a re-check of the same version")
	}
	te.publish("norm", "1.0.2", "", "")
	te.tpl.check(ctx)
	if got := te.row(t, "norm-1"); got.FirstSeenAt.Equal(n.FirstSeenAt) || got.AvailableVersion != "1.0.2" {
		t.Errorf("a new version must reset first_seen: %+v", got)
	}
}

func TestTemplatePolicyAndInstanceOffNeverInstall(t *testing.T) {
	for _, c := range []struct {
		name, policy, override, want string
	}{
		{"manual", PolicyManual, "", BlockedPolicy},
		{"unset", PolicyUnset, "", BlockedPolicy},
		{"instance off", PolicyAuto, store.InstanceAutoUpdateOff, BlockedInstanceOff},
	} {
		t.Run(c.name, func(t *testing.T) {
			te := newTplEnv(t)
			ctx := context.Background()
			setTemplatePolicy(t, te.st, c.policy, RingCanary)
			te.install(t, "memos-1", "memos", "1.2.3")
			if c.override != "" {
				if err := te.st.SetInstanceAutoUpdate(ctx, "memos-1", c.override); err != nil {
					t.Fatal(err)
				}
			}
			te.publish("memos", "1.2.4", "", "")
			te.checkAndRun(t)
			if u := te.row(t, "memos-1"); u.BlockedReason != c.want || u.AvailableVersion != "1.2.4" {
				t.Errorf("row = %+v, want reason %q", u, c.want)
			}
			if len(te.rt.pulls) != 0 || te.inst(t, "memos-1").Version != "1.2.3" {
				t.Error("installed although blocked")
			}
		})
	}
}

func TestTemplateBusyAgentFirstDisk(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(te *tplEnv)
		want string
	}{
		{"busy", func(te *tplEnv) { te.rt.busy = true }, BlockedBusy},
		{"disk", func(te *tplEnv) { te.diskOK = false }, BlockedDisk},
		{"agent available", func(te *tplEnv) {
			_ = te.st.PutUpdateState(context.Background(), store.UpdateState{Component: component, AvailableVersion: "0.9.1"})
		}, BlockedAgentFirst},
		{"agent in flight", func(te *tplEnv) {
			_ = te.st.PutUpdateState(context.Background(), store.UpdateState{Component: component, AvailableVersion: "0.9.1",
				BlockedReason: BlockedBackoff, AttemptingVersion: "0.9.1"})
		}, BlockedAgentFirst},
		{"agent due, only busy", func(te *tplEnv) {
			// Busy is the agent gate's last condition: the agent update is
			// due and must not be pushed back by more template attempts.
			_ = te.st.PutUpdateState(context.Background(), store.UpdateState{Component: component, AvailableVersion: "0.9.1",
				BlockedReason: BlockedBusy})
		}, BlockedAgentFirst},
		{"agent waiting does not block", func(te *tplEnv) {
			_ = te.st.PutUpdateState(context.Background(), store.UpdateState{Component: component, AvailableVersion: "0.9.1",
				BlockedReason: BlockedWaiting})
		}, ""},
		{"not healthy", func(te *tplEnv) {
			_ = te.st.SetServiceReady(context.Background(), "memos-1", readiness.StateUnhealthy, time.Time{})
		}, BlockedNotHealthy},
	} {
		t.Run(c.name, func(t *testing.T) {
			te := newTplEnv(t)
			te.install(t, "memos-1", "memos", "1.2.3")
			te.publish("memos", "1.2.4", "", "")
			c.set(te)
			te.checkAndRun(t)
			u := te.row(t, "memos-1")
			if c.want == "" {
				if te.inst(t, "memos-1").Version != "1.2.4" {
					t.Errorf("not installed: %+v", u)
				}
				return
			}
			if u.BlockedReason != c.want || len(te.rt.pulls) != 0 {
				t.Errorf("reason %q (want %q), pulls %v", u.BlockedReason, c.want, te.rt.pulls)
			}
		})
	}
}

// --- apply ---

func TestTemplateApplySuccess(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	old := te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.checkAndRun(t)

	inst := te.inst(t, "memos-1")
	if inst.Version != "1.2.4" || inst.ConfigJSON == old.ConfigJSON || inst.DesiredState != store.DesiredInstalled {
		t.Fatalf("instance not updated: %+v", inst)
	}
	if !strings.Contains(inst.ConfigJSON, `"TITLE":"hello"`) {
		t.Errorf("user input lost: %s", inst.ConfigJSON)
	}
	// Pull first (old version still running), then the store write + trigger.
	if len(te.rt.events) < 2 || te.rt.events[0] != "pull" || te.rt.events[1] != "trigger" {
		t.Errorf("events = %v, want pull before trigger", te.rt.events)
	}
	if te.rt.pulls[0] != "memos-1@1.2.4" {
		t.Errorf("pulled %v", te.rt.pulls)
	}
	u := te.row(t, "memos-1")
	r := ParseTemplateResult(u.LastResultJSON)
	if r == nil || r.Outcome != OutcomeInstalled || r.ErrorCode != "" || r.From != "1.2.3" || r.To != "1.2.4" ||
		r.Trigger != "auto" || r.InstanceID != "memos-1" || r.TemplateID != "memos" || !strings.HasSuffix(r.ID, "Z-memos-1") {
		t.Errorf("result = %+v", r)
	}
	if u.AttemptingVersion != "" || u.PrevVersion != "" || u.PrevConfigJSON != "" || u.AvailableVersion != "" || u.LastAttemptAt.IsZero() {
		t.Errorf("row after success = %+v", u)
	}
	if got := strings.Join(te.rt.released, ","); got != "memos-1:true" {
		t.Errorf("image release = %q, want old images reclaimed after the gate", got)
	}
	if !auditHas(t, te.st, "template.update.attempt", "memos-1") || !auditHas(t, te.st, "template.update.result", "memos-1") {
		t.Error("audit entries missing")
	}
	_ = ctx
}

func TestTemplatePullFailureChangesNothing(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		code string
	}{
		{"pull", errors.New("pull image: manifest unknown"), TplErrPullFailed},
		{"disk", fmt.Errorf("pre-pull: %w", diskcheck.ErrInsufficientSpace), TplErrDiskLow},
	} {
		t.Run(c.name, func(t *testing.T) {
			te := newTplEnv(t)
			old := te.install(t, "memos-1", "memos", "1.2.3")
			te.publish("memos", "1.2.4", "", "")
			te.rt.pullErr = c.err
			te.checkAndRun(t)

			inst := te.inst(t, "memos-1")
			if inst.Version != "1.2.3" || inst.ConfigJSON != old.ConfigJSON || te.rt.triggers != 0 {
				t.Fatalf("pull failure changed the instance: %+v triggers=%d", inst, te.rt.triggers)
			}
			u := te.row(t, "memos-1")
			r := ParseTemplateResult(u.LastResultJSON)
			if r == nil || r.Outcome != OutcomeFailed || r.ErrorCode != c.code {
				t.Fatalf("result = %+v", r)
			}
			if u.FailedVersions != "" {
				t.Errorf("%s must not lock the version: %q", c.code, u.FailedVersions)
			}
			if u.AttemptingVersion != "" || u.PrevConfigJSON != "" {
				t.Errorf("attempt state left: %+v", u)
			}
			// Back off for 6 h, then the same version is tried again.
			te.advance(2 * time.Minute)
			te.tpl.tick(context.Background())
			if got := te.row(t, "memos-1").BlockedReason; got != BlockedBackoff {
				t.Errorf("reason after failure = %q, want backoff", got)
			}
			te.rt.pullErr = nil
			te.advance(attemptBackoff)
			te.tpl.tick(context.Background())
			te.wait(t)
			if te.inst(t, "memos-1").Version != "1.2.4" {
				t.Error("version not retried after the back-off")
			}
		})
	}
}

func TestTemplateHealthTimeoutRollsBack(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	old := te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.rt.health["1.2.4"] = InstanceHealth{Observed: "installed", Ready: readiness.StateStarting, Probed: true, Running: true}
	te.checkAndRun(t)

	inst := te.inst(t, "memos-1")
	if inst.Version != "1.2.3" || inst.ConfigJSON != old.ConfigJSON {
		t.Fatalf("not rolled back: %+v", inst)
	}
	u := te.row(t, "memos-1")
	r := ParseTemplateResult(u.LastResultJSON)
	if r == nil || r.Outcome != OutcomeRolledBack || r.ErrorCode != TplErrHealthTimeout {
		t.Fatalf("result = %+v", r)
	}
	if !failedContains(u.FailedVersions, "1.2.4") {
		t.Errorf("failed_versions = %q, want the version locked", u.FailedVersions)
	}
	if got := strings.Join(te.rt.released, ","); got != "memos-1:true" {
		t.Errorf("release = %q", got)
	}
	// The version stays locked even after the back-off.
	te.advance(attemptBackoff + time.Hour)
	te.tpl.check(ctx)
	te.tpl.tick(ctx)
	te.wait(t)
	if got := te.row(t, "memos-1").BlockedReason; got != BlockedFailedBefore {
		t.Errorf("reason = %q, want failed_before", got)
	}
	// A newer release is a new chance.
	te.publish("memos", "1.2.5", "", "")
	delete(te.rt.health, "1.2.4")
	te.advance(2 * time.Minute)
	te.checkAndRun(t)
	if te.inst(t, "memos-1").Version != "1.2.5" {
		t.Error("newer release after a locked one not installed")
	}
}

func TestTemplateHealthBudgetFromManifest(t *testing.T) {
	te := newTplEnv(t)
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.rt.health["1.2.4"] = InstanceHealth{Observed: "installed", Ready: readiness.StateStarting, Probed: true, Running: true}
	start := te.m.now()
	te.checkAndRun(t)
	// Forward gate (120 s budget + 90 s slack) and rollback gate (healthy
	// after 30 s), polled every 5 s.
	elapsed := te.m.now().Sub(start)
	if elapsed < 200*time.Second || elapsed > 400*time.Second {
		t.Errorf("gate took %v of fake time, budget is 120 s", elapsed)
	}
}

func TestTemplateApplyFailedRollsBack(t *testing.T) {
	te := newTplEnv(t)
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.rt.apply["1.2.4"] = ApplyFailed
	te.checkAndRun(t)
	u := te.row(t, "memos-1")
	r := ParseTemplateResult(u.LastResultJSON)
	if r == nil || r.Outcome != OutcomeRolledBack || r.ErrorCode != TplErrApplyFailed {
		t.Fatalf("result = %+v", r)
	}
	if te.inst(t, "memos-1").Version != "1.2.3" || !failedContains(u.FailedVersions, "1.2.4") {
		t.Errorf("row = %+v", u)
	}
}

func TestTemplateRollbackFailure(t *testing.T) {
	te := newTplEnv(t)
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	bad := InstanceHealth{Observed: "installed", Probed: false, Running: false}
	te.rt.health["1.2.4"] = bad
	te.rt.health["1.2.3"] = bad
	te.checkAndRun(t)
	u := te.row(t, "memos-1")
	r := ParseTemplateResult(u.LastResultJSON)
	if r == nil || r.Outcome != OutcomeRollbackFailed || r.ErrorCode != TplErrRollbackFailed {
		t.Fatalf("result = %+v", r)
	}
	if !failedContains(u.FailedVersions, "1.2.4") {
		t.Errorf("failed_versions = %q", u.FailedVersions)
	}
	if got := strings.Join(te.rt.released, ","); got != "memos-1:false" {
		t.Errorf("release = %q: after a failed rollback both versions' images stay", got)
	}
	if u.AttemptingVersion != "" {
		t.Error("attempt still marked in flight")
	}
}

func TestTemplateNoServiceNeedsRunningWindow(t *testing.T) {
	te := newTplEnv(t)
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.rt.health["1.2.4"] = InstanceHealth{Observed: "installed", Probed: false, Running: true}
	start := te.m.now()
	te.checkAndRun(t)
	if te.inst(t, "memos-1").Version != "1.2.4" {
		t.Fatal("not installed")
	}
	if el := te.m.now().Sub(start); el < 90*time.Second {
		t.Errorf("an unprobed instance passed after %v, want >= 60 s running + 30 s stable", el)
	}
}

func TestTemplateLocksTable(t *testing.T) {
	for _, c := range []struct {
		outcome, code string
		locks         bool
	}{
		{OutcomeRolledBack, TplErrHealthTimeout, true},
		{OutcomeRolledBack, TplErrApplyFailed, true},
		{OutcomeRolledBack, TplErrInterrupted, true},
		{OutcomeRollbackFailed, TplErrRollbackFailed, true},
		{OutcomeFailed, TplErrHealthTimeout, true},
		{OutcomeFailed, TplErrApplyFailed, true},
		{OutcomeFailed, TplErrPullFailed, false},
		{OutcomeFailed, TplErrDiskLow, false},
		{OutcomeFailed, TplErrInterrupted, false},
		{OutcomeInstalled, "", false},
	} {
		if got := templateLocks(c.outcome, c.code); got != c.locks {
			t.Errorf("templateLocks(%s, %s) = %v", c.outcome, c.code, got)
		}
	}
}

func TestTemplateOneUpdatePerTick(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "a-1", "alpha", "1.0.0")
	te.install(t, "b-1", "beta", "1.0.0")
	te.publish("alpha", "1.0.1", "", "")
	te.publish("beta", "1.0.1", "", "")
	te.tpl.check(ctx)
	te.tpl.tick(ctx)
	te.tpl.tick(ctx) // while one runs: nothing new
	te.wait(t)
	updated := 0
	for _, id := range []string{"a-1", "b-1"} {
		if te.inst(t, id).Version == "1.0.1" {
			updated++
		}
	}
	if updated != 1 {
		t.Fatalf("%d updates in one tick, want 1", updated)
	}
	// Less than a minute after the attempt ended: still nothing.
	te.tpl.tick(ctx)
	te.wait(t)
	if te.inst(t, "a-1").Version == "1.0.1" && te.inst(t, "b-1").Version == "1.0.1" {
		t.Fatal("second update less than a minute after the first")
	}
	te.advance(time.Minute)
	te.tpl.tick(ctx)
	te.wait(t)
	if te.inst(t, "a-1").Version != "1.0.1" || te.inst(t, "b-1").Version != "1.0.1" {
		t.Error("second update did not follow on the next tick")
	}
}

func TestTemplateAttemptBlocksAgentUpdate(t *testing.T) {
	te := newTplEnv(t)
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	release := make(chan struct{})
	seen := make(chan struct{})
	te.rt.onApply = func() { close(seen); <-release }
	te.tpl.check(context.Background())
	te.tpl.tick(context.Background())
	<-seen
	if !te.m.isBusy() {
		t.Error("agent self-update not blocked while a template attempt runs")
	}
	close(release)
	te.wait(t)
	if te.m.isBusy() {
		t.Error("still busy after the attempt")
	}
}

func TestTemplateUserUpsertWins(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	// Mid-attempt (new row written, gate waiting) the user upserts.
	userCfg := `{"image":"example/memos:user","__input":{"title":"mine","data_dir":"/data"}}`
	te.rt.onApply = func() {
		te.m.InstanceChangedByUser(ctx, "memos-1")
		_ = te.st.UpsertInstance(ctx, store.Instance{ID: "memos-1", TemplateID: "memos", Runtime: store.RuntimeContainer,
			Version: "1.2.3", DesiredState: store.DesiredInstalled, ConfigJSON: userCfg})
	}
	te.rt.health["1.2.4"] = InstanceHealth{Observed: "installed", Ready: readiness.StateStarting, Probed: true, Running: true}
	te.checkAndRun(t)

	inst := te.inst(t, "memos-1")
	if inst.ConfigJSON != userCfg {
		t.Fatalf("the auto-update overwrote the user's change: %s", inst.ConfigJSON)
	}
	u := te.row(t, "memos-1")
	if u.LastResultJSON != "" {
		t.Errorf("abandoned attempt recorded a result: %s", u.LastResultJSON)
	}
	if u.AttemptingVersion != "" || u.AvailableVersion != "" || u.PrevConfigJSON != "" {
		t.Errorf("pending auto state not cleared: %+v", u)
	}
	if u.FailedVersions != "" {
		t.Error("abandon must not lock the version")
	}
	if got := strings.Join(te.rt.released, ","); got != "memos-1:true" {
		t.Errorf("release = %q", got)
	}
	if !auditHas(t, te.st, "template.update.abandoned", "memos-1") {
		t.Error("no audit entry for the abandoned attempt")
	}
}

func TestTemplateUserChangeClearsPending(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	setTemplatePolicy(t, te.st, PolicyAuto, RingStable)
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.tpl.check(ctx)
	if err := te.st.SetInstanceAutoUpdate(ctx, "memos-1", store.InstanceAutoUpdateOff); err != nil {
		t.Fatal(err)
	}
	te.m.InstanceChangedByUser(ctx, "memos-1")
	u := te.row(t, "memos-1")
	if u.AvailableVersion != "" || u.BlockedReason != "" || u.AutoUpdate != store.InstanceAutoUpdateOff {
		t.Errorf("row = %+v", u)
	}
	// Unknown instance: no-op, no panic.
	te.m.InstanceChangedByUser(ctx, "nope")
}

func TestTemplateApplyTimeFetchRechecks(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.tpl.check(ctx)
	// Between check and apply the registry turns manual: nothing installs.
	te.publish("memos", "1.2.4", "", "    mode: manual\n")
	te.tpl.tick(ctx)
	te.wait(t)
	if te.inst(t, "memos-1").Version != "1.2.3" || len(te.rt.pulls) != 0 {
		t.Fatal("installed on a stale verdict")
	}
	if got := te.row(t, "memos-1").BlockedReason; got != BlockedManual {
		t.Errorf("reason = %q", got)
	}
	// A failed apply-time fetch backs off in memory instead of looping.
	te.publish("memos", "1.2.5", "", "")
	te.advance(2 * time.Minute)
	te.tpl.check(ctx)
	te.reg.codes["memos"] = CheckErrFetchFailed
	te.advance(2 * time.Minute)
	before := te.reg.calls("memos")
	te.tpl.tick(ctx)
	te.wait(t)
	te.advance(2 * time.Minute)
	te.tpl.tick(ctx)
	te.wait(t)
	if got := te.reg.calls("memos") - before; got != 1 {
		t.Errorf("apply-time fetches = %d, want 1 then a pause", got)
	}
}

// --- restart recovery ---

func TestTemplateRestartRecovery(t *testing.T) {
	type tc struct {
		name        string
		instVersion string // version the instance row holds at restart
		prevConfig  bool   // prev_config_json still set
		health      map[string]InstanceHealth
		outcome     string
		code        string
		wantVersion string
		locked      bool
	}
	bad := InstanceHealth{Observed: "installed", Ready: readiness.StateUnhealthy, Probed: true, Running: true}
	cases := []tc{
		{"new running healthy", "1.2.4", true, nil, OutcomeInstalled, "", "1.2.4", false},
		{"new unhealthy rolls back", "1.2.4", true, map[string]InstanceHealth{"1.2.4": bad}, OutcomeRolledBack, TplErrHealthTimeout, "1.2.3", true},
		{"never applied", "1.2.3", true, nil, OutcomeFailed, TplErrInterrupted, "1.2.3", false},
		{"was rolling back", "1.2.3", false, nil, OutcomeRolledBack, TplErrInterrupted, "1.2.3", true},
		{"rolling back fails", "1.2.3", false, map[string]InstanceHealth{"1.2.3": bad}, OutcomeRollbackFailed, TplErrRollbackFailed, "1.2.3", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			te := newTplEnv(t)
			ctx := context.Background()
			old := te.install(t, "memos-1", "memos", "1.2.3")
			newCfg := classify(old, tplManifest("memos", "1.2.4", "", ""), "0.9.0").ConfigJSON
			if c.instVersion == "1.2.4" {
				n := old
				n.Version, n.ConfigJSON = "1.2.4", newCfg
				if err := te.st.UpsertInstance(ctx, n); err != nil {
					t.Fatal(err)
				}
			}
			u := store.InstanceUpdate{InstanceID: "memos-1", AttemptingVersion: "1.2.4", PrevVersion: "1.2.3",
				LastAttemptAt: te.m.now().Add(-time.Minute), AvailableVersion: "1.2.4"}
			if c.prevConfig {
				u.PrevConfigJSON = old.ConfigJSON
			}
			if err := te.st.PutInstanceUpdate(ctx, u); err != nil {
				t.Fatal(err)
			}
			for v, h := range c.health {
				te.rt.health[v] = h
			}
			te.tpl.tick(ctx) // the first tick after a restart resolves it
			te.wait(t)

			got := te.row(t, "memos-1")
			r := ParseTemplateResult(got.LastResultJSON)
			if r == nil || r.Outcome != c.outcome || r.ErrorCode != c.code || r.From != "1.2.3" || r.To != "1.2.4" {
				t.Fatalf("result = %+v", r)
			}
			if v := te.inst(t, "memos-1").Version; v != c.wantVersion {
				t.Errorf("instance version = %s, want %s", v, c.wantVersion)
			}
			if c.wantVersion == "1.2.3" && te.inst(t, "memos-1").ConfigJSON != old.ConfigJSON {
				t.Error("previous config not restored")
			}
			if failedContains(got.FailedVersions, "1.2.4") != c.locked {
				t.Errorf("failed_versions = %q, locked want %v", got.FailedVersions, c.locked)
			}
			if got.AttemptingVersion != "" || got.PrevConfigJSON != "" {
				t.Errorf("attempt state left: %+v", got)
			}
		})
	}
}

func TestTemplateRestartRecoveryUserChanged(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	old := te.install(t, "memos-1", "memos", "1.2.3")
	n := old
	n.Version = "1.1.0" // the user reinstalled another version meanwhile
	if err := te.st.UpsertInstance(ctx, n); err != nil {
		t.Fatal(err)
	}
	if err := te.st.PutInstanceUpdate(ctx, store.InstanceUpdate{InstanceID: "memos-1", AttemptingVersion: "1.2.4",
		PrevVersion: "1.2.3", PrevConfigJSON: old.ConfigJSON}); err != nil {
		t.Fatal(err)
	}
	te.tpl.tick(ctx)
	te.wait(t)
	got := te.row(t, "memos-1")
	if got.AttemptingVersion != "" || got.LastResultJSON != "" || te.inst(t, "memos-1").Version != "1.1.0" {
		t.Errorf("row = %+v", got)
	}
}

// --- scheduler integration ---

func TestTemplateCheckRunsAfterAgentCheck(t *testing.T) {
	te := newTplEnv(t)
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	// The agent check fails (unreachable release URL): templates still run.
	te.m.check(context.Background())
	te.wait(t)
	if te.inst(t, "memos-1").Version != "1.2.4" {
		t.Error("template check did not run after a failed agent check")
	}
	ast, _ := te.st.GetUpdateState(context.Background(), component)
	if ast.LastCheckError == "" {
		t.Error("agent check unexpectedly succeeded")
	}
}

func TestNewManagerWithoutTemplatesUnchanged(t *testing.T) {
	e := newEnv(t, "0.9.0")
	if e.m.tpl != nil || e.m.tpl.isActive() {
		t.Error("template updater present without options")
	}
	e.m.InstanceChangedByUser(context.Background(), "x") // no-op
}

// --- races with user changes, ring changes ---

// A ring change re-derives install_after on the next re-evaluation (as the
// agent side does), not only at the next daily check.
func TestTemplateRingChangeRecomputesInstallAfter(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	setTemplatePolicy(t, te.st, PolicyAuto, RingStable)
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.tpl.check(ctx)
	u := te.row(t, "memos-1")
	if u.BlockedReason != BlockedWaiting || u.InstallAfter.Sub(u.FirstSeenAt) < stableBase {
		t.Fatalf("stable: %+v", u)
	}

	setTemplatePolicy(t, te.st, PolicyAuto, RingCanary)
	te.tpl.refresh(ctx)
	u = te.row(t, "memos-1")
	if !u.InstallAfter.Equal(u.FirstSeenAt) || u.BlockedReason == BlockedWaiting {
		t.Fatalf("canary after refresh: install_after %v first_seen %v reason %q", u.InstallAfter, u.FirstSeenAt, u.BlockedReason)
	}
	te.tpl.tick(ctx)
	te.wait(t)
	if te.inst(t, "memos-1").Version != "1.2.4" {
		t.Error("canary ring did not install without a new check")
	}

	// And back: canary -> stable puts the wait back.
	te2 := newTplEnv(t)
	te2.install(t, "memos-1", "memos", "1.2.3")
	te2.publish("memos", "1.2.4", "", "")
	te2.rt.busy = true // keep it from installing on the canary ring
	te2.tpl.check(ctx)
	setTemplatePolicy(t, te2.st, PolicyAuto, RingStable)
	te2.rt.busy = false
	te2.tpl.tick(ctx)
	te2.wait(t)
	if u := te2.row(t, "memos-1"); u.BlockedReason != BlockedWaiting || te2.inst(t, "memos-1").Version != "1.2.3" {
		t.Errorf("stable after canary: reason %q, version %s", u.BlockedReason, te2.inst(t, "memos-1").Version)
	}
}

// An install picked before a user change must not start after it.
func TestTemplateStalePickNotStarted(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "memos-1", "memos", "1.2.3")
	gen := te.tpl.genOf("memos-1")
	te.m.InstanceChangedByUser(ctx, "memos-1")
	te.tpl.start(ctx, "memos-1", "1.2.4", false, gen)
	if te.tpl.isActive() {
		te.wait(t)
		t.Fatal("a stale pick started an attempt")
	}
	if len(te.rt.pulls) != 0 {
		t.Errorf("pulled %v", te.rt.pulls)
	}
}

// The instance row changes after the attempt read it and before it decided
// (a user write whose notification came before the attempt started): the
// attempt must not build on the stale row.
func TestTemplateRowChangedBeforeDecision(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.tpl.check(ctx)
	te.reg.onFetch = func() {
		inst := te.inst(t, "memos-1")
		inst.DesiredState = store.DesiredRemoved
		_ = te.st.UpsertInstance(ctx, *inst)
	}
	te.tpl.tick(ctx)
	te.wait(t)
	inst := te.inst(t, "memos-1")
	if inst.DesiredState != store.DesiredRemoved || inst.Version != "1.2.3" {
		t.Fatalf("the user's removal was undone: desired %s version %s", inst.DesiredState, inst.Version)
	}
	if len(te.rt.pulls) != 0 {
		t.Errorf("pulled %v", te.rt.pulls)
	}
	if u := te.row(t, "memos-1"); u.AttemptingVersion != "" || u.LastResultJSON != "" {
		t.Errorf("row = %+v", u)
	}
}

// The instance row changes while the new images are pulled: writing the new
// row is a compare-and-swap, so the other writer wins and the attempt is
// abandoned without a result or a lock.
func TestTemplateRowChangedDuringPullAbandons(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.rt.onPull = func() {
		inst := te.inst(t, "memos-1")
		inst.DesiredState = store.DesiredStopped
		_ = te.st.UpsertInstance(ctx, *inst)
	}
	te.checkAndRun(t)

	inst := te.inst(t, "memos-1")
	if inst.DesiredState != store.DesiredStopped || inst.Version != "1.2.3" {
		t.Fatalf("the other writer lost: desired %s version %s", inst.DesiredState, inst.Version)
	}
	u := te.row(t, "memos-1")
	if u.LastResultJSON != "" || u.FailedVersions != "" || u.AttemptingVersion != "" || u.PrevConfigJSON != "" {
		t.Errorf("row = %+v", u)
	}
	if got := strings.Join(te.rt.released, ","); got != "memos-1:true" {
		t.Errorf("release = %q", got)
	}
	if !auditHas(t, te.st, "template.update.abandoned", "memos-1") {
		t.Error("no audit entry for the abandoned attempt")
	}
}
