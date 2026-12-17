package autoupdate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"aead.dev/minisign"

	"github.com/obacht-dev/obacht-agent/internal/audit"
	"github.com/obacht-dev/obacht-agent/internal/selfupdate"
	"github.com/obacht-dev/obacht-agent/internal/store"
	"github.com/obacht-dev/obacht-agent/internal/trust"
)

// --- helpers ---

func openStore(t *testing.T) (*store.Store, *audit.Writer) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "agent.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	w, err := audit.New(st, filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	t.Cleanup(func() { w.Close() })
	return st, w
}

type fakeBusy struct{ busy bool }

func (f *fakeBusy) HasPendingWork() bool { return f.busy }

type startCall struct {
	name string
	args []string
}

type testEnv struct {
	m       *Manager
	st      *store.Store
	now     time.Time
	busy    *fakeBusy
	mu      sync.Mutex
	starts  []startCall
	notifed int
}

func (e *testEnv) setNow(t time.Time) { e.mu.Lock(); e.now = t; e.mu.Unlock() }

func newEnv(t *testing.T, version string) *testEnv {
	t.Helper()
	st, w := openStore(t)
	e := &testEnv{st: st, busy: &fakeBusy{}, now: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}
	m := New(Options{
		Store:    st,
		Audit:    w,
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		DeviceID: "dev-1234",
		Version:  version,
		Busy:     e.busy,
	})
	m.goos = "linux"
	m.now = func() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now }
	m.jitter = func(max time.Duration) time.Duration { return max / 2 }
	m.journalDir = t.TempDir()
	m.baseURL = "http://127.0.0.1:1/unreachable"
	m.startCmd = func(name string, args ...string) error {
		e.mu.Lock()
		e.starts = append(e.starts, startCall{name, args})
		e.mu.Unlock()
		return nil
	}
	m.SetOnChange(func() { e.mu.Lock(); e.notifed++; e.mu.Unlock() })
	e.m = m
	return e
}

func setPolicy(t *testing.T, st *store.Store, agent, ring string) {
	t.Helper()
	ctx := context.Background()
	if err := st.SetSystemSetting(ctx, KeyAgentPolicy, agent); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSystemSetting(ctx, KeyRing, ring); err != nil {
		t.Fatal(err)
	}
}

// releaseServer serves a signed release.json and lets tests swap it.
type releaseServer struct {
	srv     *httptest.Server
	mu      sync.Mutex
	index   []byte
	sig     []byte
	status  int
	hits    int
	sigGone bool
}

func newReleaseServer(t *testing.T, e *testEnv) (*releaseServer, func(version string, update map[string]any)) {
	t.Helper()
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := pub.MarshalText()
	keys := []trust.KeyEntry{{Label: "test", PubKey: string(text)}}
	e.m.verify = func(c, s []byte) (*selfupdate.Index, error) { return selfupdate.VerifyIndexWithKeys(keys, c, s) }

	rs := &releaseServer{status: http.StatusOK}
	rs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.mu.Lock()
		defer rs.mu.Unlock()
		rs.hits++
		if rs.status != http.StatusOK {
			w.WriteHeader(rs.status)
			_, _ = w.Write([]byte("secret body that must never be logged"))
			return
		}
		switch r.URL.Path {
		case "/dl/release.json":
			_, _ = w.Write(rs.index)
		case "/dl/release.json.minisig":
			if rs.sigGone {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(rs.sig)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(rs.srv.Close)
	e.m.baseURL = rs.srv.URL + "/dl"
	e.m.httpClient = rs.srv.Client()

	publish := func(version string, update map[string]any) {
		idx := map[string]any{
			"schema":      1,
			"version":     version,
			"released_at": "2026-12-06T09:00:00Z",
			"assets": map[string]string{
				"install.sh": "sha256:" + strings.Repeat("a", 64),
			},
		}
		if update != nil {
			idx["update"] = update
		}
		b, _ := json.Marshal(idx)
		rs.mu.Lock()
		rs.index = b
		rs.sig = minisign.SignWithComments(priv, b, "obacht-agent release-index v"+version, "test")
		rs.mu.Unlock()
	}
	return rs, publish
}

// --- slot and wait ---

func TestDailySlotDistribution(t *testing.T) {
	r := mrand.New(mrand.NewPCG(1, 2))
	const n = 10000
	var buckets [24]int
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", r.Uint32(), r.Uint32()&0xffff, r.Uint32()&0xffff, r.Uint32()&0xffff, r.Uint64()&0xffffffffffff)
		slot := DailySlot(id)
		if slot < 0 || slot >= day {
			t.Fatalf("slot out of range: %v", slot)
		}
		if slot%time.Second != 0 {
			t.Fatalf("slot not whole seconds: %v", slot)
		}
		buckets[int(slot/time.Hour)]++
	}
	expected := float64(n) / 24
	chi := 0.0
	for h, c := range buckets {
		d := float64(c) - expected
		chi += d * d / expected
		if float64(c) < expected*0.75 || float64(c) > expected*1.25 {
			t.Errorf("hour %02d has %d ids, expected about %.0f", h, c, expected)
		}
	}
	// df=23, p=0.001 critical value is 49.7.
	if chi > 49.7 {
		t.Errorf("slot distribution not uniform: chi^2=%.1f buckets=%v", chi, buckets)
	}
}

func TestNextSlot(t *testing.T) {
	slot := DailySlot("dev-a")
	day0 := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	before := day0.Add(slot).Add(-time.Second)
	if got := NextSlot("dev-a", before); !got.Equal(day0.Add(slot)) {
		t.Errorf("before slot: got %v want %v", got, day0.Add(slot))
	}
	at := day0.Add(slot)
	if got := NextSlot("dev-a", at); !got.Equal(day0.Add(slot).Add(day)) {
		t.Errorf("at slot must move to the next day: got %v", got)
	}
	// Non-UTC input is handled in UTC.
	loc := time.FixedZone("x", 5*3600)
	if got := NextSlot("dev-a", before.In(loc)); !got.Equal(day0.Add(slot)) {
		t.Errorf("non-UTC input: got %v", got)
	}
}

func TestWait(t *testing.T) {
	if w := Wait(RingCanary, "dev", "0.8.1", false); w != 0 {
		t.Errorf("canary wait = %v, want 0", w)
	}
	if w := Wait(RingCanary, "dev", "0.8.1", true); w != 0 {
		t.Errorf("canary security wait = %v, want 0", w)
	}
	r := mrand.New(mrand.NewPCG(3, 4))
	var stableBuckets [4]int
	for i := 0; i < 4000; i++ {
		id := fmt.Sprintf("dev-%d-%d", i, r.Uint64())
		w := Wait(RingStable, id, "0.8.1", false)
		if w < 48*time.Hour || w >= 96*time.Hour {
			t.Fatalf("stable wait out of range: %v", w)
		}
		stableBuckets[int((w-48*time.Hour)/(12*time.Hour))]++
		ws := Wait(RingStable, id, "0.8.1", true)
		if ws < 0 || ws >= 12*time.Hour {
			t.Fatalf("security wait out of range: %v", ws)
		}
		// Deterministic per device and version.
		if Wait(RingStable, id, "0.8.1", false) != w {
			t.Fatal("wait not deterministic")
		}
	}
	for i, c := range stableBuckets {
		if c < 800 || c > 1200 {
			t.Errorf("stable spread bucket %d has %d of 4000", i, c)
		}
	}
	// The spread depends on the version too.
	same := 0
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("dev-%d", i)
		if Wait(RingStable, id, "0.8.1", false) == Wait(RingStable, id, "0.8.2", false) {
			same++
		}
	}
	if same > 5 {
		t.Errorf("spread ignores the version (%d/100 equal)", same)
	}
	fs := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	want := fs.Add(Wait(RingStable, "dev", "0.8.1", false))
	if got := InstallAfter(fs, RingStable, "dev", "0.8.1", false); !got.Equal(want) {
		t.Errorf("InstallAfter = %v want %v", got, want)
	}
}

// --- decision matrix ---

func TestDecideMatrix(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	idx := func(v, mode, minFrom string) *selfupdate.Index {
		return &selfupdate.Index{Schema: 1, Version: v, Update: selfupdate.IndexUpdate{Mode: mode, MinFrom: minFrom}}
	}
	base := func() decision {
		return decision{
			GOOS: "linux", Current: "0.8.0", Policy: PolicyAuto,
			Index: idx("0.8.1", "auto", ""), Now: now,
			InstallAfter: now.Add(-time.Minute),
		}
	}
	cases := []struct {
		name    string
		mut     func(d *decision)
		install bool
		reason  string
	}{
		{"all conditions hold", func(d *decision) {}, true, ""},
		{"darwin", func(d *decision) { d.GOOS = "darwin" }, false, BlockedPlatform},
		{"dev build", func(d *decision) { d.Current = "dev" }, false, BlockedVersionNotComparable},
		{"pre-release build", func(d *decision) { d.Current = "0.8.0-rc1" }, false, BlockedVersionNotComparable},
		{"same version", func(d *decision) { d.Index = idx("0.8.0", "auto", "") }, false, ""},
		{"older version", func(d *decision) { d.Index = idx("0.7.9", "auto", "") }, false, ""},
		{"no index", func(d *decision) { d.Index = nil }, false, ""},
		{"policy manual", func(d *decision) { d.Policy = PolicyManual }, false, BlockedPolicy},
		{"policy unset", func(d *decision) { d.Policy = PolicyUnset }, false, BlockedPolicy},
		{"policy empty", func(d *decision) { d.Policy = "" }, false, BlockedPolicy},
		{"manual release", func(d *decision) { d.Index = idx("0.8.1", "manual", "") }, false, BlockedManualRelease},
		{"min_from above current", func(d *decision) { d.Index = idx("0.9.0", "auto", "0.8.5") }, false, BlockedMinFrom},
		{"min_from equal current", func(d *decision) { d.Index = idx("0.9.0", "auto", "0.8.0") }, true, ""},
		{"min_from below current", func(d *decision) { d.Index = idx("0.9.0", "auto", "0.7.0") }, true, ""},
		{"failed before", func(d *decision) { d.FailedVersion = "0.8.1" }, false, BlockedFailedBefore},
		{"failed other version", func(d *decision) { d.FailedVersion = "0.8.0" }, true, ""},
		{"attempt in flight", func(d *decision) { d.AttemptingVersion = "0.8.1" }, false, BlockedBackoff},
		{"attempt same version 5h ago", func(d *decision) {
			d.LastAttemptAt = now.Add(-5 * time.Hour)
			d.LastResultTo = "0.8.1"
		}, false, BlockedBackoff},
		{"attempt same version 7h ago", func(d *decision) {
			d.LastAttemptAt = now.Add(-7 * time.Hour)
			d.LastResultTo = "0.8.1"
		}, true, ""},
		{"attempt other version 1h ago", func(d *decision) {
			d.LastAttemptAt = now.Add(-time.Hour)
			d.LastResultTo = "0.8.0"
		}, true, ""},
		{"still waiting", func(d *decision) { d.InstallAfter = now.Add(time.Hour) }, false, BlockedWaiting},
		{"no install_after", func(d *decision) { d.InstallAfter = time.Time{} }, false, BlockedWaiting},
		{"install_after exactly now", func(d *decision) { d.InstallAfter = now }, true, ""},
		{"reconciler busy", func(d *decision) { d.Busy = true }, false, BlockedBusy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := base()
			c.mut(&d)
			install, reason := decide(d)
			if install != c.install || reason != c.reason {
				t.Errorf("got (%v, %q), want (%v, %q)", install, reason, c.install, c.reason)
			}
		})
	}
	// Every blocked reason from the contract is reachable above.
	seen := map[string]bool{}
	for _, c := range cases {
		seen[c.reason] = true
	}
	for _, r := range []string{BlockedPolicy, BlockedManualRelease, BlockedMinFrom, BlockedWaiting,
		BlockedFailedBefore, BlockedBusy, BlockedPlatform, BlockedVersionNotComparable, BlockedBackoff} {
		if !seen[r] {
			t.Errorf("blocked reason %q not covered", r)
		}
	}
}

// --- first-start defaults ---

func TestEnsureDefaultsFreshInstall(t *testing.T) {
	st, w := openStore(t)
	ctx := context.Background()
	if err := EnsureDefaults(ctx, st, w); err != nil {
		t.Fatal(err)
	}
	p := ReadPolicies(ctx, st)
	// Templates default to unset during the canary phase
	// (freshInstallTemplatesPolicy); the agent keeps part 1's auto.
	if p.Agent != PolicyAuto || p.Templates != PolicyUnset || p.Ring != RingStable {
		t.Errorf("fresh install defaults = %+v", p)
	}
	// Bootstrap later stores a JWT: the next start must not flip anything.
	if err := st.SetMeta(ctx, "device_jwt", "jwt"); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDefaults(ctx, st, w); err != nil {
		t.Fatal(err)
	}
	if p2 := ReadPolicies(ctx, st); p2 != p {
		t.Errorf("defaults changed on second start: %+v", p2)
	}
}

func TestEnsureDefaultsExistingDevice(t *testing.T) {
	st, w := openStore(t)
	ctx := context.Background()
	if err := st.SetMeta(ctx, "device_jwt", "jwt"); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDefaults(ctx, st, w); err != nil {
		t.Fatal(err)
	}
	p := ReadPolicies(ctx, st)
	if p.Agent != PolicyUnset || p.Templates != PolicyUnset || p.Ring != RingStable {
		t.Errorf("existing device defaults = %+v", p)
	}
	settings, _ := st.AllSystemSettings(ctx)
	if settings[KeyAgentPolicy] != PolicyUnset {
		t.Errorf("unset not stored: %q", settings[KeyAgentPolicy])
	}
}

func TestEnsureDefaultsKeepsExisting(t *testing.T) {
	st, w := openStore(t)
	ctx := context.Background()
	_ = st.SetSystemSetting(ctx, KeyAgentPolicy, PolicyManual)
	_ = st.SetSystemSetting(ctx, KeyRing, RingCanary)
	if err := EnsureDefaults(ctx, st, w); err != nil {
		t.Fatal(err)
	}
	p := ReadPolicies(ctx, st)
	if p.Agent != PolicyManual || p.Ring != RingCanary || p.Templates != PolicyUnset {
		t.Errorf("got %+v", p)
	}
}

// v0.9.0: an update.templates = auto left by part 1 goes back to unset,
// exactly once; manual and unset are kept; update.agent is untouched.
func TestEnsureDefaultsResetsTemplatesOnce(t *testing.T) {
	st, w := openStore(t)
	ctx := context.Background()
	_ = st.SetMeta(ctx, "device_jwt", "jwt")
	_ = st.SetSystemSetting(ctx, KeyAgentPolicy, PolicyAuto)
	_ = st.SetSystemSetting(ctx, KeyTemplatesPolicy, PolicyAuto)
	_ = st.SetSystemSetting(ctx, KeyRing, RingStable)
	if err := EnsureDefaults(ctx, st, w); err != nil {
		t.Fatal(err)
	}
	p := ReadPolicies(ctx, st)
	if p.Templates != PolicyUnset || p.Agent != PolicyAuto {
		t.Fatalf("after reset: %+v", p)
	}
	if v, err := st.GetMeta(ctx, templatesResetMetaKey); err != nil || v == "" {
		t.Fatalf("reset marker not written: %q %v", v, err)
	}
	// The owner opts in afterwards: later starts never reset it again.
	if err := ApplyPolicy(ctx, st, PolicyChange{Templates: PolicyAuto}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := EnsureDefaults(ctx, st, w); err != nil {
			t.Fatal(err)
		}
	}
	if p := ReadPolicies(ctx, st); p.Templates != PolicyAuto {
		t.Fatalf("owner's auto was reset again: %+v", p)
	}
}

func TestEnsureDefaultsResetKeepsManual(t *testing.T) {
	st, w := openStore(t)
	ctx := context.Background()
	_ = st.SetMeta(ctx, "device_jwt", "jwt")
	_ = st.SetSystemSetting(ctx, KeyTemplatesPolicy, PolicyManual)
	if err := EnsureDefaults(ctx, st, w); err != nil {
		t.Fatal(err)
	}
	if p := ReadPolicies(ctx, st); p.Templates != PolicyManual {
		t.Fatalf("manual changed: %+v", p)
	}
	if _, err := st.GetMeta(ctx, templatesResetMetaKey); err != nil {
		t.Fatalf("marker must be written even when nothing was reset: %v", err)
	}
}

// A fresh install built with freshInstallTemplatesPolicy=auto keeps auto:
// the reset runs before the defaults on the very first start.
func TestEnsureDefaultsTemplatesBuildFlag(t *testing.T) {
	old := freshInstallTemplatesPolicy
	t.Cleanup(func() { freshInstallTemplatesPolicy = old })
	freshInstallTemplatesPolicy = PolicyAuto
	st, w := openStore(t)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := EnsureDefaults(ctx, st, w); err != nil {
			t.Fatal(err)
		}
	}
	if p := ReadPolicies(ctx, st); p.Templates != PolicyAuto {
		t.Fatalf("templates build flag ignored: %+v", p)
	}
	freshInstallTemplatesPolicy = "bogus"
	st2, w2 := openStore(t)
	if err := EnsureDefaults(ctx, st2, w2); err != nil {
		t.Fatal(err)
	}
	if p := ReadPolicies(ctx, st2); p.Templates != PolicyUnset {
		t.Fatalf("invalid build flag must fall back to unset: %+v", p)
	}
}

func TestEnsureDefaultsBuildFlag(t *testing.T) {
	old := freshInstallPolicy
	t.Cleanup(func() { freshInstallPolicy = old })
	freshInstallPolicy = PolicyUnset
	st, w := openStore(t)
	if err := EnsureDefaults(context.Background(), st, w); err != nil {
		t.Fatal(err)
	}
	if p := ReadPolicies(context.Background(), st); p.Agent != PolicyUnset {
		t.Errorf("build flag ignored: %+v", p)
	}
}

// --- policy params ---

func TestParseSignedPolicyParams(t *testing.T) {
	good := []struct {
		in   string
		want PolicyChange
	}{
		{`{"agent":"auto"}`, PolicyChange{Agent: "auto"}},
		{`{"agent":"manual"}`, PolicyChange{Agent: "manual"}},
		{`{"templates":"manual"}`, PolicyChange{Templates: "manual"}},
		{`{"agent":"auto","templates":"manual"}`, PolicyChange{Agent: "auto", Templates: "manual"}},
	}
	for _, g := range good {
		got, err := ParseSignedPolicyParams(json.RawMessage(g.in))
		if err != nil || got != g.want {
			t.Errorf("%s: got %+v, %v", g.in, got, err)
		}
	}
	bad := map[string]string{
		"missing (empty object)": `{}`,
		"missing (null)":         `null`,
		"missing (empty)":        ``,
		"not an object":          `["agent"]`,
		"string":                 `"auto"`,
		"unknown field":          `{"agent":"auto","foo":"bar"}`,
		"unknown only":           `{"version":"0.8.1"}`,
		"ring not signable":      `{"ring":"canary"}`,
		"unset agent":            `{"agent":"unset"}`,
		"unset templates":        `{"templates":"unset"}`,
		"external":               `{"agent":"external"}`,
		"bad value":              `{"agent":"yes"}`,
		"uppercase":              `{"agent":"AUTO"}`,
		"null value":             `{"agent":null}`,
		"bool value":             `{"agent":true}`,
		"empty value":            `{"agent":""}`,
		"broken json":            `{"agent":`,
	}
	for name, in := range bad {
		if c, err := ParseSignedPolicyParams(json.RawMessage(in)); err == nil {
			t.Errorf("%s: %s accepted as %+v", name, in, c)
		}
	}
}

func TestParseLocalPolicyParams(t *testing.T) {
	c, err := ParseLocalPolicyParams(json.RawMessage(`{"ring":"canary","agent":"manual"}`))
	if err != nil || c.Ring != RingCanary || c.Agent != PolicyManual {
		t.Fatalf("got %+v, %v", c, err)
	}
	for _, in := range []string{`{"ring":"beta"}`, `{"ring":"unset"}`, `{"agent":"unset"}`, `{}`, `{"x":"y"}`} {
		if _, err := ParseLocalPolicyParams(json.RawMessage(in)); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

func TestApplyPolicy(t *testing.T) {
	st, _ := openStore(t)
	ctx := context.Background()
	if err := ApplyPolicy(ctx, st, PolicyChange{Agent: "auto", Ring: "canary"}); err != nil {
		t.Fatal(err)
	}
	p := ReadPolicies(ctx, st)
	if p.Agent != "auto" || p.Ring != "canary" || p.Templates != PolicyUnset {
		t.Errorf("got %+v", p)
	}
	if err := ApplyPolicy(ctx, st, PolicyChange{}); err == nil {
		t.Error("empty change accepted")
	}
}

// --- journal ---

func writeJournal(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func journalJSON(id, trigger, from, to, outcome, code string) string {
	b, _ := json.Marshal(map[string]any{
		"schema": 1, "id": id, "component": "agent", "trigger": trigger,
		"from": from, "to": to, "outcome": outcome, "error_code": code,
		"started_at": "2026-12-06T12:00:00Z", "finished_at": "2026-12-06T12:01:10Z",
	})
	return string(b)
}

func TestJournalOutcomes(t *testing.T) {
	cases := []struct {
		outcome, code   string
		failedVersion   string
		priorFailed     string
		wantAuditResult string
	}{
		{OutcomeInstalled, "", "", "", "ok"},
		{OutcomeInstalled, "", "", "0.8.1", "ok"}, // a manual install clears the lock
		{OutcomeUpToDate, "", "", "", "ok"},
		{OutcomeRolledBack, "health_failed", "0.8.1", "", "error"},
		{OutcomeRollbackFailed, "rollback_failed", "0.8.1", "", "error"},
		{OutcomeFailed, "hash_mismatch", "0.8.1", "", "error"},
	}
	for _, c := range cases {
		t.Run(c.outcome+"/"+c.priorFailed, func(t *testing.T) {
			e := newEnv(t, "0.8.0")
			ctx := context.Background()
			_ = e.st.PutUpdateState(ctx, store.UpdateState{
				Component: "agent", AttemptingVersion: "0.8.1", FailedVersion: c.priorFailed,
				LastAttemptAt: e.now.Add(-time.Minute),
			})
			p := writeJournal(t, e.m.journalDir, "20261206T120000Z-1.json",
				journalJSON("20261206T120000Z-1", "auto", "0.8.0", "0.8.1", c.outcome, c.code))
			e.m.housekeeping(ctx)
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Error("journal file not deleted")
			}
			st, _ := e.st.GetUpdateState(ctx, "agent")
			if st.FailedVersion != c.failedVersion {
				t.Errorf("failed_version = %q, want %q", st.FailedVersion, c.failedVersion)
			}
			if st.AttemptingVersion != "" {
				t.Errorf("attempting_version not cleared: %q", st.AttemptingVersion)
			}
			lr := parseLastResult(st.LastResultJSON)
			if lr == nil || lr.ID != "20261206T120000Z-1" || lr.Outcome != c.outcome || lr.ErrorCode != c.code ||
				lr.From != "0.8.0" || lr.To != "0.8.1" || lr.Trigger != "auto" || lr.FinishedAt != "2026-12-06T12:01:10Z" {
				t.Errorf("last_result = %+v", lr)
			}
			rows, _ := store.TailAudit(ctx, e.st, 5)
			found := false
			for _, r := range rows {
				if r.Op == "agent.update.result" && r.Result == c.wantAuditResult && r.Target == "0.8.1" {
					found = true
				}
			}
			if !found {
				t.Errorf("no audit entry: %+v", rows)
			}
			if e.notifed == 0 {
				t.Error("no push requested after journal")
			}
		})
	}
}

func TestJournalMalformed(t *testing.T) {
	e := newEnv(t, "0.8.0")
	ctx := context.Background()
	dir := e.m.journalDir
	bad := map[string]string{
		"a-badjson.json":   `{not json`,
		"b-schema.json":    strings.Replace(journalJSON("x1", "auto", "0.8.0", "0.8.1", "installed", ""), `"schema":1`, `"schema":2`, 1),
		"c-outcome.json":   journalJSON("x2", "auto", "0.8.0", "0.8.1", "exploded", ""),
		"d-code.json":      journalJSON("x3", "auto", "0.8.0", "0.8.1", "failed", "rm -rf"),
		"e-version.json":   journalJSON("x4", "auto", "0.8.0", "0.8.1;id", "failed", ""),
		"f-trigger.json":   journalJSON("x5", "api", "0.8.0", "0.8.1", "failed", ""),
		"g-id.json":        journalJSON("../x", "auto", "0.8.0", "0.8.1", "failed", ""),
		"h-component.json": strings.Replace(journalJSON("x6", "auto", "0.8.0", "0.8.1", "failed", ""), `"agent"`, `"templates"`, 1),
		"i-big.json":       `{"schema":1,"pad":"` + strings.Repeat("x", 5000) + `"}`,
		"j-trailing.json":  journalJSON("x7", "auto", "0.8.0", "0.8.1", "failed", "") + `{}`,
		"l-from.json":      journalJSON("x9", "manual", "0.8.0;id", "0.8.1", "failed", "not_newer"),
		"m-to-dev.json":    journalJSON("x10", "manual", "0.8.0", "dev", "failed", "not_newer"),
	}
	for n, b := range bad {
		writeJournal(t, dir, n, b)
	}
	// A symlink is never followed.
	target := writeJournal(t, t.TempDir(), "real.json", journalJSON("x8", "auto", "0.8.0", "0.8.1", "failed", ""))
	if err := os.Symlink(target, filepath.Join(dir, "k-link.json")); err != nil {
		t.Fatal(err)
	}
	// In-progress tmp files and other names are left alone.
	tmp := writeJournal(t, dir, ".20261206T120000Z-1.json.tmp", "partial")
	other := writeJournal(t, dir, "README", "x")

	e.m.housekeeping(ctx)

	entries, _ := os.ReadDir(dir)
	var left []string
	for _, en := range entries {
		left = append(left, en.Name())
	}
	sort.Strings(left)
	if want := []string{filepath.Base(tmp), filepath.Base(other)}; !reflect.DeepEqual(left, want) {
		t.Errorf("left in journal dir: %v, want %v", left, want)
	}
	st, _ := e.st.GetUpdateState(ctx, "agent")
	if st.LastResultJSON != "" || st.FailedVersion != "" {
		t.Errorf("malformed journal applied: %+v", st)
	}
}

// A manual run on a non-comparable build (from = "dev" or a suffixed
// version) still reports its result; only `to` must be strict X.Y.Z.
func TestJournalNonComparableFrom(t *testing.T) {
	for _, from := range []string{"dev", "0.8.0-rc1", "mac-abc123"} {
		t.Run(from, func(t *testing.T) {
			e := newEnv(t, from)
			ctx := context.Background()
			p := writeJournal(t, e.m.journalDir, "20261206T120000Z-1.json",
				journalJSON("20261206T120000Z-1", "manual", from, "0.8.1", OutcomeFailed, "not_newer"))
			e.m.housekeeping(ctx)
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Error("journal file not deleted")
			}
			st, _ := e.st.GetUpdateState(ctx, "agent")
			lr := parseLastResult(st.LastResultJSON)
			if lr == nil || lr.From != from || lr.To != "0.8.1" || lr.Outcome != OutcomeFailed || lr.ErrorCode != "not_newer" {
				t.Fatalf("last_result = %+v", lr)
			}
		})
	}
}

func TestJournalCapAndOrder(t *testing.T) {
	e := newEnv(t, "0.8.0")
	ctx := context.Background()
	for i := 0; i < 60; i++ {
		id := fmt.Sprintf("20261206T12%04dZ-%d", i, i)
		writeJournal(t, e.m.journalDir, id+".json", journalJSON(id, "manual", "0.8.0", "0.8.0", "up_to_date", ""))
	}
	e.m.processJournal(ctx)
	entries, _ := os.ReadDir(e.m.journalDir)
	if len(entries) != 10 {
		t.Fatalf("after one pass %d files left, want 10", len(entries))
	}
	st, _ := e.st.GetUpdateState(ctx, "agent")
	if lr := parseLastResult(st.LastResultJSON); lr == nil || lr.ID != "20261206T120049Z-49" {
		t.Errorf("last_result after first pass = %+v", lr)
	}
	e.m.processJournal(ctx)
	entries, _ = os.ReadDir(e.m.journalDir)
	if len(entries) != 0 {
		t.Fatalf("second pass left %d files", len(entries))
	}
	st, _ = e.st.GetUpdateState(ctx, "agent")
	if lr := parseLastResult(st.LastResultJSON); lr == nil || lr.ID != "20261206T120059Z-59" {
		t.Errorf("last_result after second pass = %+v", lr)
	}
}

func TestJournalMissingDir(t *testing.T) {
	e := newEnv(t, "0.8.0")
	e.m.journalDir = filepath.Join(t.TempDir(), "does-not-exist")
	if e.m.processJournal(context.Background()) {
		t.Error("missing dir reported a change")
	}
}

// --- no_result timeout ---

func TestNoResultTimeout(t *testing.T) {
	ctx := context.Background()

	e := newEnv(t, "0.8.0")
	_ = e.st.PutUpdateState(ctx, store.UpdateState{Component: "agent", AttemptingVersion: "0.8.1", LastAttemptAt: e.now.Add(-29 * time.Minute)})
	e.m.housekeeping(ctx)
	st, _ := e.st.GetUpdateState(ctx, "agent")
	if st.AttemptingVersion != "0.8.1" || st.FailedVersion != "" {
		t.Fatalf("timed out too early: %+v", st)
	}

	e.setNow(e.now.Add(2 * time.Minute)) // 31 min after the attempt
	e.m.housekeeping(ctx)
	st, _ = e.st.GetUpdateState(ctx, "agent")
	if st.AttemptingVersion != "" || st.FailedVersion != "0.8.1" {
		t.Fatalf("no_result not applied: %+v", st)
	}
	lr := parseLastResult(st.LastResultJSON)
	if lr == nil || lr.Outcome != OutcomeFailed || lr.ErrorCode != ErrorNoResult || lr.To != "0.8.1" || lr.From != "0.8.0" || lr.Trigger != "auto" {
		t.Fatalf("last_result = %+v", lr)
	}

	// The running version already is the target: the attempt landed, the
	// journal got lost. Clear it, never mark it failed.
	e2 := newEnv(t, "0.8.1")
	_ = e2.st.PutUpdateState(ctx, store.UpdateState{Component: "agent", AttemptingVersion: "0.8.1", LastAttemptAt: e2.now.Add(-time.Hour)})
	e2.m.housekeeping(ctx)
	st, _ = e2.st.GetUpdateState(ctx, "agent")
	if st.AttemptingVersion != "" || st.FailedVersion != "" {
		t.Fatalf("landed attempt mishandled: %+v", st)
	}
}

// --- check + install ---

func TestCheckFlow(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	setPolicy(t, e.st, PolicyAuto, RingStable)
	rs, publish := newReleaseServer(t, e)
	publish("0.8.1", map[string]any{"mode": "auto", "notes": "fixes"})

	t0 := e.now
	e.m.check(ctx)
	st, _ := e.st.GetUpdateState(ctx, "agent")
	if st.AvailableVersion != "0.8.1" || !st.FirstSeenAt.Equal(t0) || st.BlockedReason != BlockedWaiting || st.LastCheckError != "" {
		t.Fatalf("after first check: %+v", st)
	}
	wantAfter := InstallAfter(t0, RingStable, "dev-1234", "0.8.1", false)
	if !st.InstallAfter.Equal(wantAfter) {
		t.Fatalf("install_after = %v, want %v", st.InstallAfter, wantAfter)
	}
	if len(e.starts) != 0 {
		t.Fatal("installed while waiting")
	}

	// Next day: first_seen is kept.
	e.setNow(t0.Add(day))
	e.m.check(ctx)
	st, _ = e.st.GetUpdateState(ctx, "agent")
	if !st.FirstSeenAt.Equal(t0) {
		t.Fatalf("first_seen moved: %v", st.FirstSeenAt)
	}

	// Wait over but reconciler busy.
	e.setNow(wantAfter.Add(time.Second))
	e.busy.busy = true
	e.m.check(ctx)
	st, _ = e.st.GetUpdateState(ctx, "agent")
	if st.BlockedReason != BlockedBusy || len(e.starts) != 0 {
		t.Fatalf("busy not respected: %+v starts=%d", st, len(e.starts))
	}
	if next := e.m.nextWake(ctx, e.m.now()); next.Sub(e.m.now()) > busyRetry {
		t.Errorf("busy retry wake too late: %v", next)
	}

	// Idle: install.
	e.busy.busy = false
	e.m.check(ctx)
	st, _ = e.st.GetUpdateState(ctx, "agent")
	if len(e.starts) != 1 {
		t.Fatalf("starts = %d, want 1", len(e.starts))
	}
	got := e.starts[0]
	if got.name != "sudo" || !reflect.DeepEqual(got.args, []string{"-n", WrapperPath, "v0.8.1", "--auto"}) {
		t.Fatalf("wrapper call = %+v", got)
	}
	if st.AttemptingVersion != "0.8.1" || !st.LastAttemptAt.Equal(e.m.now().UTC()) {
		t.Fatalf("attempt not recorded: %+v", st)
	}

	// Another check while the attempt is in flight does not start again.
	e.m.check(ctx)
	if len(e.starts) != 1 {
		t.Fatalf("double start: %d", len(e.starts))
	}
	st, _ = e.st.GetUpdateState(ctx, "agent")
	if st.BlockedReason != BlockedBackoff {
		t.Errorf("blocked while in flight = %q", st.BlockedReason)
	}

	// A new version resets first_seen.
	t2 := e.m.now()
	publish("0.8.2", nil)
	_ = e.st.PutUpdateState(ctx, func() store.UpdateState { s := *st; s.AttemptingVersion = ""; return s }())
	e.m.check(ctx)
	st, _ = e.st.GetUpdateState(ctx, "agent")
	if st.AvailableVersion != "0.8.2" || !st.FirstSeenAt.Equal(t2.UTC()) {
		t.Fatalf("first_seen not reset: %+v", st)
	}

	// The release gets pulled back to the running version: nothing to do.
	publish("0.8.0", nil)
	e.m.check(ctx)
	st, _ = e.st.GetUpdateState(ctx, "agent")
	if st.AvailableVersion != "" || !st.InstallAfter.IsZero() || st.BlockedReason != "" {
		t.Fatalf("not cleared after pullback: %+v", st)
	}
	_ = rs
}

func TestCheckErrors(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	setPolicy(t, e.st, PolicyAuto, RingCanary)
	rs, publish := newReleaseServer(t, e)
	publish("0.8.1", nil)

	// Seed an available version: errors must keep it.
	e.m.check(ctx)
	if len(e.starts) != 1 {
		t.Fatalf("canary should install at once, starts=%d", len(e.starts))
	}
	before, _ := e.st.GetUpdateState(ctx, "agent")

	set := func(status int, sigGone bool) {
		rs.mu.Lock()
		rs.status, rs.sigGone = status, sigGone
		rs.mu.Unlock()
	}
	cases := []struct {
		name string
		prep func()
		code string
	}{
		{"404", func() { set(http.StatusNotFound, false) }, CheckErrNoIndex},
		{"500", func() { set(http.StatusInternalServerError, false) }, CheckErrHTTP},
		{"sig missing", func() { set(http.StatusOK, true) }, CheckErrNoSignature},
		{"tampered", func() {
			set(http.StatusOK, false)
			rs.mu.Lock()
			rs.index = []byte(strings.Replace(string(rs.index), "0.8.1", "0.9.9", 1))
			rs.mu.Unlock()
		}, CheckErrIndexRejected},
		{"too large", func() {
			rs.mu.Lock()
			rs.index = []byte(strings.Repeat(" ", selfupdate.MaxIndexSize+1))
			rs.mu.Unlock()
		}, CheckErrTooLarge},
		{"unreachable", func() { e.m.baseURL = "http://127.0.0.1:1/x" }, CheckErrFetchFailed},
	}
	for _, c := range cases {
		c.prep()
		e.m.check(ctx)
		st, _ := e.st.GetUpdateState(ctx, "agent")
		if st.LastCheckError != c.code {
			t.Errorf("%s: last_check_error = %q, want %q", c.name, st.LastCheckError, c.code)
		}
		if st.AvailableVersion != before.AvailableVersion || st.FailedVersion != before.FailedVersion {
			t.Errorf("%s: state changed on error: %+v", c.name, st)
		}
	}
	if len(e.starts) != 1 {
		t.Errorf("a failed check started an install")
	}

	// No trusted keys.
	e.m.verify = func(c, s []byte) (*selfupdate.Index, error) { return nil, selfupdate.ErrNoKeys }
	e.m.baseURL = rs.srv.URL + "/dl"
	publish("0.8.1", nil)
	e.m.check(ctx)
	st, _ := e.st.GetUpdateState(ctx, "agent")
	if st.LastCheckError != CheckErrNoKeys {
		t.Errorf("no keys: %q", st.LastCheckError)
	}
}

func TestCheckPolicyAndManualReleaseStillReport(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	setPolicy(t, e.st, PolicyUnset, RingCanary)
	_, publish := newReleaseServer(t, e)
	publish("0.8.1", map[string]any{"mode": "manual", "security": true, "notes": "read me"})
	e.m.check(ctx)
	st, _ := e.st.GetUpdateState(ctx, "agent")
	if st.AvailableVersion != "0.8.1" || st.BlockedReason != BlockedPolicy || len(e.starts) != 0 {
		t.Fatalf("got %+v starts=%d", st, len(e.starts))
	}
	s := e.m.Status(ctx)
	if s.Agent.AvailableVersion != "0.8.1" || s.Agent.Mode != "manual" || !s.Agent.Security || s.Agent.Notes != "read me" || s.Agent.Policy != PolicyUnset {
		t.Errorf("status = %+v", s.Agent)
	}

	// Policy -> auto: re-evaluated without a fetch, still never installs
	// a manual release.
	_ = ApplyPolicy(ctx, e.st, PolicyChange{Agent: PolicyAuto})
	e.m.reevaluate(ctx)
	st, _ = e.st.GetUpdateState(ctx, "agent")
	if st.BlockedReason != BlockedManualRelease || len(e.starts) != 0 {
		t.Fatalf("after policy auto: %+v", st)
	}
}

func TestReevaluateNeverInstalls(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	setPolicy(t, e.st, PolicyManual, RingCanary)
	_, publish := newReleaseServer(t, e)
	publish("0.8.1", nil)
	e.m.check(ctx)
	_ = ApplyPolicy(ctx, e.st, PolicyChange{Agent: PolicyAuto})
	e.m.reevaluate(ctx)
	st, _ := e.st.GetUpdateState(ctx, "agent")
	if len(e.starts) != 0 {
		t.Fatal("reevaluate started an install")
	}
	if st.BlockedReason != "" {
		t.Fatalf("blocked = %q", st.BlockedReason)
	}
	// ...but the next wake comes soon so a fresh, verified check installs.
	if next := e.m.nextWake(ctx, e.m.now()); next.Sub(e.m.now()) > 2*minWake {
		t.Errorf("next wake after enabling = %v", next.Sub(e.m.now()))
	}
	e.m.check(ctx)
	if len(e.starts) != 1 {
		t.Fatalf("check after enabling did not install")
	}
}

func TestVersionNotComparable(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "dev")
	setPolicy(t, e.st, PolicyAuto, RingCanary)
	_, publish := newReleaseServer(t, e)
	publish("0.8.1", nil)
	e.m.check(ctx)
	st, _ := e.st.GetUpdateState(ctx, "agent")
	if st.BlockedReason != BlockedVersionNotComparable || st.AvailableVersion != "" || len(e.starts) != 0 {
		t.Fatalf("got %+v", st)
	}
	if s := e.m.Status(ctx); s.Agent.CurrentVersion != "dev" || s.Agent.AvailableVersion != "" {
		t.Errorf("status = %+v", s.Agent)
	}
}

// --- scheduling ---

func TestInitialCheck(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	now := e.m.now()
	// Never checked: start + 5 min + jitter.
	if got := e.m.initialCheck(ctx); !got.Equal(now.Add(catchUpMin + catchUpJitter/2)) {
		t.Errorf("never checked: %v", got.Sub(now))
	}
	// Checked 25 h ago: same catch-up.
	_ = e.st.PutUpdateState(ctx, store.UpdateState{Component: "agent", LastCheckAt: now.Add(-25 * time.Hour)})
	if got := e.m.initialCheck(ctx); !got.Equal(now.Add(catchUpMin + catchUpJitter/2)) {
		t.Errorf("stale check: %v", got.Sub(now))
	}
	// Checked 2 h ago: wait for the slot.
	_ = e.st.PutUpdateState(ctx, store.UpdateState{Component: "agent", LastCheckAt: now.Add(-2 * time.Hour)})
	if got := e.m.initialCheck(ctx); !got.Equal(NextSlot("dev-1234", now)) {
		t.Errorf("recent check: got %v want slot %v", got, NextSlot("dev-1234", now))
	}
	// Pending install_after before the slot wins.
	ia := now.Add(10 * time.Minute)
	_ = e.st.PutUpdateState(ctx, store.UpdateState{Component: "agent", LastCheckAt: now.Add(-2 * time.Hour),
		AvailableVersion: "0.8.1", InstallAfter: ia, BlockedReason: BlockedWaiting})
	want := NextSlot("dev-1234", now)
	if ia.Before(want) {
		want = ia
	}
	if got := e.m.initialCheck(ctx); !got.Equal(want) {
		t.Errorf("pending install_after: got %v want %v", got, want)
	}
}

// A failed fetch after install_after must not re-fetch every minute: the
// stored state is stale, so the next early wake is at most once an hour.
func TestFailedCheckAfterInstallAfterBacksOff(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	setPolicy(t, e.st, PolicyAuto, RingStable)
	rs, publish := newReleaseServer(t, e)
	publish("0.8.1", nil)
	e.m.check(ctx)
	st, _ := e.st.GetUpdateState(ctx, "agent")
	if st.BlockedReason != BlockedWaiting {
		t.Fatalf("setup: %+v", st)
	}

	rs.mu.Lock()
	rs.status = http.StatusBadGateway
	rs.mu.Unlock()
	e.setNow(st.InstallAfter.Add(time.Second))
	for i := 0; i < 3; i++ {
		e.m.check(ctx)
		now := e.m.now()
		next := e.m.nextWake(ctx, now)
		if next.Sub(now) < failedCheckRetry-time.Second && !next.Equal(NextSlot("dev-1234", now)) {
			t.Fatalf("iteration %d: next wake in %v after a failed check", i, next.Sub(now))
		}
		e.setNow(next)
	}
	if len(e.starts) != 0 {
		t.Fatal("installed without a verified index")
	}

	// Once the fetch works again the install goes ahead.
	rs.mu.Lock()
	rs.status = http.StatusOK
	rs.mu.Unlock()
	e.m.check(ctx)
	if len(e.starts) != 1 {
		t.Fatalf("starts = %d after recovery", len(e.starts))
	}
}

// A policy change during the start-up catch-up window keeps the pending
// catch-up check instead of moving it out to the daily slot.
func TestPolicyChangeKeepsCatchUp(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	setPolicy(t, e.st, PolicyUnset, RingStable)
	now := e.m.now()
	pending := e.m.initialCheck(ctx)
	if !pending.Equal(now.Add(catchUpMin + catchUpJitter/2)) {
		t.Fatalf("setup: catch-up at %v", pending.Sub(now))
	}
	_ = ApplyPolicy(ctx, e.st, PolicyChange{Agent: PolicyAuto})
	if got := e.m.afterPolicyChange(ctx, pending); !got.Equal(pending) {
		t.Fatalf("catch-up moved from %v to %v", pending.Sub(now), got.Sub(now))
	}

	// An earlier wake from the change itself still wins.
	_, publish := newReleaseServer(t, e)
	setPolicy(t, e.st, PolicyManual, RingCanary)
	publish("0.8.1", nil)
	e.m.check(ctx)
	_ = ApplyPolicy(ctx, e.st, PolicyChange{Agent: PolicyAuto})
	late := e.m.now().Add(20 * time.Hour)
	if got := e.m.afterPolicyChange(ctx, late); got.Sub(e.m.now()) > 2*minWake {
		t.Fatalf("installable after the change, but next wake in %v", got.Sub(e.m.now()))
	}
}

func TestRunStopsAndDarwinSkips(t *testing.T) {
	e := newEnv(t, "0.8.0")
	e.m.goos = "darwin"
	done := make(chan struct{})
	go func() { e.m.Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run on darwin did not return")
	}
	if err := e.m.CheckNow(); err == nil {
		t.Error("CheckNow on darwin should fail")
	}

	e2 := newEnv(t, "0.8.0")
	e2.m.now = time.Now
	ctx, cancel := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() { e2.m.Run(ctx); close(done2) }()
	if err := e2.m.CheckNow(); err != nil {
		t.Fatal(err)
	}
	// The forced check fails (unreachable) and only records the error.
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, _ := e2.st.GetUpdateState(context.Background(), "agent")
		if st.LastCheckError == CheckErrFetchFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("forced check did not run")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
}

// --- status (C7) ---

// contractStatus is the C7 example from the part-1 contract, with
// `templates` grown to the part-2 shape (contract T6). Without a template
// updater the check fields are empty.
const contractStatus = `{
  "schema": 1,
  "agent": {
    "policy": "auto",
    "ring": "stable",
    "current_version": "0.8.0",
    "available_version": "0.8.1",
    "available_since": "2026-12-06T10:00:00Z",
    "install_after": "2026-12-08T13:12:00Z",
    "security": false,
    "mode": "auto",
    "notes": "",
    "blocked_reason": "waiting",
    "failed_version": "",
    "last_check_at": "2026-12-06T10:00:00Z",
    "last_check_error": "",
    "next_check_at": "2026-12-07T10:00:00Z",
    "last_result": {
      "id": "20261206T120000Z-1234",
      "trigger": "auto",
      "from": "0.8.0",
      "to": "0.8.1",
      "outcome": "installed",
      "error_code": "",
      "finished_at": "2026-12-06T12:01:10Z"
    }
  },
  "templates": { "policy": "unset", "last_check_at": "", "last_check_error": "",
    "next_check_at": "" }
}`

// keyShape maps every object path to its sorted keys and every leaf to its
// JSON type.
func keyShape(t *testing.T, v any, path string, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out[path] = "{" + strings.Join(keys, ",") + "}"
		for k, c := range x {
			keyShape(t, c, path+"."+k, out)
		}
	case string:
		out[path] = "string"
	case bool:
		out[path] = "bool"
	case float64:
		out[path] = "number"
	case nil:
		out[path] = "null"
	default:
		t.Fatalf("unexpected type at %s: %T", path, v)
	}
}

func shapeOf(t *testing.T, b []byte) map[string]string {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	keyShape(t, v, "$", out)
	return out
}

func TestStatusShapeMatchesContract(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	setPolicy(t, e.st, PolicyAuto, RingStable)
	_ = e.st.SetSystemSetting(ctx, KeyTemplatesPolicy, PolicyUnset)
	lr, _ := json.Marshal(LastResult{ID: "20261206T120000Z-1234", Trigger: "auto", From: "0.8.0", To: "0.8.1", Outcome: "installed", FinishedAt: "2026-12-06T12:01:10Z"})
	meta, _ := json.Marshal(availableMeta{Mode: "auto"})
	_ = e.st.PutUpdateState(ctx, store.UpdateState{
		Component: "agent", AvailableVersion: "0.8.1", AvailableMetaJSON: string(meta),
		FirstSeenAt:   time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		InstallAfter:  time.Date(2026, 12, 8, 13, 12, 0, 0, time.UTC),
		BlockedReason: BlockedWaiting, LastCheckAt: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		LastResultJSON: string(lr),
	})
	e.m.setNextCheck(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

	got, err := json.Marshal(e.m.Status(ctx))
	if err != nil {
		t.Fatal(err)
	}
	if want, have := shapeOf(t, []byte(contractStatus)), shapeOf(t, got); !reflect.DeepEqual(want, have) {
		t.Errorf("shape mismatch\nwant %v\nhave %v", want, have)
	}
	// With this state the values equal the contract example too.
	var a, b any
	_ = json.Unmarshal([]byte(contractStatus), &a)
	_ = json.Unmarshal(got, &b)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("values differ from the contract example:\n%s", got)
	}

	// Empty state: same keys, last_result null.
	e2 := newEnv(t, "0.8.0")
	got2, _ := json.Marshal(e2.m.Status(ctx))
	shape := shapeOf(t, got2)
	if shape["$.agent.last_result"] != "null" {
		t.Errorf("last_result should be null, got %s", shape["$.agent.last_result"])
	}
	want := shapeOf(t, []byte(contractStatus))
	for k, v := range want {
		if strings.HasPrefix(k, "$.agent.last_result") {
			continue
		}
		if shape[k] != v {
			t.Errorf("empty status %s = %q, want %q", k, shape[k], v)
		}
	}
}

func TestStatusDarwin(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "mac-abc")
	e.m.goos = "darwin"
	_ = e.st.SetSystemSetting(ctx, KeyAgentPolicy, PolicyAuto)
	_ = e.st.SetSystemSetting(ctx, KeyTemplatesPolicy, PolicyManual)
	s := e.m.Status(ctx)
	if s.Agent.Policy != PolicyExternal || s.Templates.Policy != PolicyManual || s.Agent.LastResult != nil {
		t.Errorf("darwin status = %+v", s)
	}
	b, _ := json.Marshal(s)
	shape := shapeOf(t, b)
	if shape["$.agent"] != shapeOf(t, []byte(contractStatus))["$.agent"] {
		t.Errorf("darwin agent keys differ: %s", shape["$.agent"])
	}
	if e.m.Enabled() {
		t.Error("darwin must not be enabled")
	}
}

func TestStatusStable(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	setPolicy(t, e.st, PolicyAuto, RingStable)
	_, publish := newReleaseServer(t, e)
	publish("0.8.1", map[string]any{"notes": "n"})
	e.m.check(ctx)
	e.m.setNextCheck(e.m.nextWake(ctx, e.m.now()))
	a, _ := json.Marshal(e.m.Status(ctx))
	// Time passes, housekeeping runs, nothing changes.
	e.setNow(e.now.Add(3 * time.Hour))
	e.m.housekeeping(ctx)
	b, _ := json.Marshal(e.m.Status(ctx))
	if string(a) != string(b) {
		t.Errorf("status changed without a change:\n%s\n%s", a, b)
	}
}

func TestStatusNotesCapped(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, "0.8.0")
	meta, _ := json.Marshal(availableMeta{Notes: strings.Repeat("ü", 600)})
	_ = e.st.PutUpdateState(ctx, store.UpdateState{Component: "agent", AvailableVersion: "0.8.1", AvailableMetaJSON: string(meta)})
	if n := len([]rune(e.m.Status(ctx).Agent.Notes)); n != 500 {
		t.Errorf("notes length %d", n)
	}
}
