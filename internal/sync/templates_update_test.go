package sync

import (
	"context"
	"encoding/json"
	goruntime "runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/autoupdate"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

func putInstance(t *testing.T, st *store.Store, id, version string) {
	t.Helper()
	if err := st.UpsertInstance(context.Background(), store.Instance{
		ID: id, TemplateID: "memos", Runtime: store.RuntimeContainer, Version: version,
		DesiredState: store.DesiredInstalled, ConfigJSON: `{"__input":{"title":"x"}}`,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDispatchInstanceSetUpdatePolicy(t *testing.T) {
	s, st, spy := newDispatchSyncer(t)
	ctx := context.Background()
	putInstance(t, st, "memos-1", "1.2.3")
	fu := &fakeUpdates{st: st}
	s.SetUpdates(fu)

	if err := s.dispatchSignedMutation(ctx, mutation(t, "instance.set_update_policy",
		map[string]any{"instance_id": "memos-1", "auto_update": "off"})); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if u, _ := st.GetInstanceUpdate(ctx, "memos-1"); u.AutoUpdate != store.InstanceAutoUpdateOff {
		t.Errorf("auto_update = %q", u.AutoUpdate)
	}
	if fu.policyChanged != 1 {
		t.Errorf("re-evaluation not requested (%d)", fu.policyChanged)
	}
	select {
	case <-s.pushNow:
	default:
		t.Error("no immediate observed-state push requested")
	}
	if spy.count != 0 {
		t.Error("a policy change must not trigger the reconciler")
	}

	bad := []map[string]any{
		{},
		{"instance_id": "memos-1"},
		{"auto_update": "off"},
		{"instance_id": "memos-1", "auto_update": "auto"},
		{"instance_id": "memos-1", "auto_update": "inherit", "version": "1.2.4"},
		{"instance_id": "memos-1", "auto_update": nil},
		{"instance_id": 7, "auto_update": "off"},
		{"instance_id": "nope", "auto_update": "off"}, // must exist
	}
	for _, p := range bad {
		if err := s.dispatchSignedMutation(ctx, mutation(t, "instance.set_update_policy", p)); err == nil {
			t.Errorf("params %v accepted", p)
		}
	}
	if u, _ := st.GetInstanceUpdate(ctx, "memos-1"); u.AutoUpdate != store.InstanceAutoUpdateOff {
		t.Errorf("rejected params changed the override: %q", u.AutoUpdate)
	}
	if _, err := st.GetInstance(ctx, "nope"); err == nil {
		t.Error("unknown instance created")
	}

	// Without an update manager the store still takes it.
	s.SetUpdates(nil)
	if err := s.dispatchSignedMutation(ctx, mutation(t, "instance.set_update_policy",
		map[string]any{"instance_id": "memos-1", "auto_update": "inherit"})); err != nil {
		t.Fatal(err)
	}
	if u, _ := st.GetInstanceUpdate(ctx, "memos-1"); u.AutoUpdate != store.InstanceAutoUpdateInherit {
		t.Errorf("auto_update = %q", u.AutoUpdate)
	}
}

// contractInstanceUpdateKeys are the keys of the T6 per-instance object.
var contractInstanceUpdateKeys = []string{"auto_update", "available_since", "available_version", "blocked_reason",
	"failed_version", "install_after", "last_result", "mode", "notes", "security"}

var contractLastResultKeys = []string{"error_code", "finished_at", "from", "id", "outcome", "to", "trigger"}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestObservedInstanceUpdateObject(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	ctx := context.Background()
	putInstance(t, st, "a-plain", "1.2.3")
	putInstance(t, st, "b-update", "1.2.3")
	putInstance(t, st, "c-off", "1.2.3")
	lr, _ := json.Marshal(autoupdate.TemplateResult{ID: "20261217T101500Z-b-update", InstanceID: "b-update", TemplateID: "memos",
		Trigger: "auto", From: "1.2.2", To: "1.2.3", Outcome: autoupdate.OutcomeInstalled, FinishedAt: "2026-12-17T10:15:00Z"})
	if err := st.PutInstanceUpdate(ctx, store.InstanceUpdate{
		InstanceID: "b-update", AutoUpdate: "inherit", AvailableVersion: "1.2.4",
		AvailableMetaJSON: `{"mode":"auto","min_from":"","security":true,"notes":"n","static_reason":"","min_disk_mb":10}`,
		FirstSeenAt:       time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		InstallAfter:      time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC),
		BlockedReason:     "waiting", LastResultJSON: string(lr),
		PrevConfigJSON: `{"__input":{"password":"s3cret"}}`, LastAttemptAt: time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetInstanceAutoUpdate(ctx, "c-off", "off"); err != nil {
		t.Fatal(err)
	}
	m := autoupdate.New(autoupdate.Options{Store: st, DeviceID: "dev-1", Version: "0.9.0"})
	s.SetUpdates(m)

	instances := func() []map[string]any {
		t.Helper()
		p, ok := s.observedPayload(ctx)
		if !ok {
			t.Fatal("no payload")
		}
		b, err := json.Marshal(p["instances"])
		if err != nil {
			t.Fatal(err)
		}
		var out []map[string]any
		_ = json.Unmarshal(b, &out)
		return out
	}
	got := instances()
	if len(got) != 3 {
		t.Fatalf("instances = %v", got)
	}
	byID := map[string]map[string]any{}
	for _, i := range got {
		byID[i["id"].(string)] = i
	}
	if _, ok := byID["a-plain"]["update"]; ok {
		t.Error("update object present with nothing to say")
	}
	upd, ok := byID["b-update"]["update"].(map[string]any)
	if !ok {
		t.Fatalf("update object missing: %v", byID["b-update"])
	}
	if k := strings.Join(sortedKeys(upd), ","); k != strings.Join(contractInstanceUpdateKeys, ",") {
		t.Errorf("update keys = %s", k)
	}
	res, _ := upd["last_result"].(map[string]any)
	if k := strings.Join(sortedKeys(res), ","); k != strings.Join(contractLastResultKeys, ",") {
		t.Errorf("last_result keys = %s", k)
	}
	if upd["available_version"] != "1.2.4" || upd["blocked_reason"] != "waiting" || upd["security"] != true ||
		upd["install_after"] != "2026-12-17T12:00:00Z" || res["outcome"] != "installed" {
		t.Errorf("update = %v", upd)
	}
	raw, _ := json.Marshal(got)
	for _, leak := range []string{"s3cret", "min_disk", "static_reason", "prev_", "instance_id"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("payload leaks %q", leak)
		}
	}
	off, ok := byID["c-off"]["update"].(map[string]any)
	if !ok || off["auto_update"] != "off" || off["last_result"] != nil || off["available_version"] != "" {
		t.Errorf("override-only object = %v", byID["c-off"]["update"])
	}

	// Stable between pushes: no "now" anywhere in instances or system.
	p1, _ := s.observedPayload(ctx)
	time.Sleep(1100 * time.Millisecond)
	p2, _ := s.observedPayload(ctx)
	for _, k := range []string{"instances", "system"} {
		a, _ := json.Marshal(p1[k])
		b, _ := json.Marshal(p2[k])
		if string(a) != string(b) {
			t.Errorf("%s differs between two pushes:\n%s\n%s", k, a, b)
		}
	}

	// T6 device object rides in system.update.templates.
	sys, _ := json.Marshal(p1["system"])
	var sysMap map[string]any
	_ = json.Unmarshal(sys, &sysMap)
	tpl, _ := sysMap["update"].(map[string]any)["templates"].(map[string]any)
	if k := strings.Join(sortedKeys(tpl), ","); k != "last_check_at,last_check_error,next_check_at,policy" {
		t.Errorf("system.update.templates keys = %s", k)
	}

	// Without a manager there is no update object at all (old behaviour).
	s.SetUpdates(nil)
	for _, i := range instances() {
		if _, ok := i["update"]; ok {
			t.Errorf("update object without a manager: %v", i)
		}
	}
}

type nopRec struct{}

func (nopRec) Trigger()                                           {}
func (nopRec) HasPendingWork() bool                               { return false }
func (nopRec) ForgetApply(string)                                 {}
func (nopRec) ApplyState(context.Context, string) (string, error) { return autoupdate.ApplyOK, nil }
func (nopRec) PrePull(context.Context, store.Instance) error      { return nil }
func (nopRec) HoldImages(string)                                  {}
func (nopRec) ReleaseImages(context.Context, string, bool) int    { return 0 }
func (nopRec) InstanceHealth(context.Context, string) (autoupdate.InstanceHealth, error) {
	return autoupdate.InstanceHealth{}, nil
}

func TestUpdateCapabilities(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	if got := s.updateCapabilities(); len(got) != 0 {
		t.Errorf("no manager: %v", got)
	}
	for _, c := range []struct {
		agent, templates bool
		want             string
	}{
		{false, false, ""},
		{true, false, autoupdate.Capability},
		{true, true, autoupdate.Capability + "," + autoupdate.TemplatesCapability},
	} {
		s.SetUpdates(&fakeUpdates{enabled: c.agent, templatesEnabled: c.templates})
		if got := strings.Join(s.updateCapabilities(), ","); got != c.want {
			t.Errorf("agent=%v templates=%v: %q, want %q", c.agent, c.templates, got, c.want)
		}
	}

	// The real manager, by platform: linux advertises both, anything else
	// (macOS) neither.
	m := autoupdate.New(autoupdate.Options{Store: st, DeviceID: "dev-1", Version: "0.9.0",
		Templates: &autoupdate.TemplateOptions{RegistryURL: "https://registry.example", Reconciler: nopRec{}, Health: nopRec{}, Images: nopRec{}}})
	s.SetUpdates(m)
	got := strings.Join(s.updateCapabilities(), ",")
	want := ""
	if goruntime.GOOS == "linux" {
		want = autoupdate.Capability + "," + autoupdate.TemplatesCapability
	}
	if got != want {
		t.Errorf("%s: capabilities %q, want %q", goruntime.GOOS, got, want)
	}
}
