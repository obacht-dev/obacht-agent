package sync

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/obacht-dev/obacht-agent/internal/autoupdate"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

type fakeUpdates struct {
	enabled          bool
	templatesEnabled bool
	policyChanged    int
	status           autoupdate.Status
	instUpdates      map[string]*autoupdate.InstanceUpdateStatus
	st               *store.Store // SetInstanceAutoUpdate writes here when set
	instanceSets     []string
}

func (f *fakeUpdates) Enabled() bool                            { return f.enabled }
func (f *fakeUpdates) TemplatesEnabled() bool                   { return f.templatesEnabled }
func (f *fakeUpdates) Status(context.Context) autoupdate.Status { return f.status }
func (f *fakeUpdates) PolicyChanged()                           { f.policyChanged++ }
func (f *fakeUpdates) InstanceUpdates(context.Context, []store.Instance) map[string]*autoupdate.InstanceUpdateStatus {
	return f.instUpdates
}
func (f *fakeUpdates) SetInstanceAutoUpdate(ctx context.Context, id, v string) error {
	f.instanceSets = append(f.instanceSets, id+"="+v)
	if f.st == nil {
		return nil
	}
	if err := f.st.SetInstanceAutoUpdate(ctx, id, v); err != nil {
		return err
	}
	f.policyChanged++
	return nil
}

func TestDispatchSetUpdatePolicy(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	fu := &fakeUpdates{enabled: true}
	s.SetUpdates(fu)
	ctx := context.Background()

	err := s.dispatchSignedMutation(ctx, mutation(t, "device.set_update_policy", map[string]any{
		"agent": "auto", "templates": "manual",
	}))
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	p := autoupdate.ReadPolicies(ctx, st)
	if p.Agent != "auto" || p.Templates != "manual" {
		t.Errorf("policies = %+v", p)
	}
	if fu.policyChanged != 1 {
		t.Errorf("PolicyChanged calls = %d", fu.policyChanged)
	}
	select {
	case <-s.pushNow:
	default:
		t.Error("no immediate observed-state push requested")
	}

	// Rejections leave the stored policy alone.
	bad := []map[string]any{
		{},
		{"agent": "unset"},
		{"agent": "auto", "ring": "canary"},
		{"agent": "auto", "version": "0.9.0"},
		{"templates": "sometimes"},
		{"agent": nil},
	}
	for _, params := range bad {
		if err := s.dispatchSignedMutation(ctx, mutation(t, "device.set_update_policy", params)); err == nil {
			t.Errorf("params %v accepted", params)
		}
	}
	if p2 := autoupdate.ReadPolicies(ctx, st); p2 != p {
		t.Errorf("rejected params changed the policy: %+v", p2)
	}
	if fu.policyChanged != 1 {
		t.Errorf("PolicyChanged called on rejection")
	}
}

func TestSystemPayloadUpdateStable(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	ctx := context.Background()
	m := autoupdate.New(autoupdate.Options{Store: st, DeviceID: "dev-1", Version: "0.8.0"})
	s.SetUpdates(m)
	_ = autoupdate.ApplyPolicy(ctx, st, autoupdate.PolicyChange{Agent: "auto", Templates: "manual"})

	a, err := json.Marshal(s.systemPayload(ctx))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s.systemPayload(ctx))
	if string(a) != string(b) {
		t.Errorf("system payload differs between two pushes:\n%s\n%s", a, b)
	}
	var sys map[string]any
	_ = json.Unmarshal(a, &sys)
	upd, ok := sys["update"].(map[string]any)
	if !ok {
		t.Fatalf("system.update missing: %s", a)
	}
	if upd["schema"] != float64(1) {
		t.Errorf("schema = %v", upd["schema"])
	}
	if _, ok := sys["power_mode"]; !ok {
		t.Error("power_mode dropped")
	}

	// Without a manager the key is absent (old behaviour).
	s.SetUpdates(nil)
	if _, ok := s.systemPayload(ctx)["update"]; ok {
		t.Error("update present without a manager")
	}
}

// changeSpy records the user-change notifications (contract T4.10).
type changeSpy struct {
	fakeUpdates
	changed []string
	// rowAtCall is the stored version of the instance when notified: the
	// notification must come BEFORE the user's write.
	st        *store.Store
	rowAtCall []string
}

func (c *changeSpy) InstanceChangedByUser(ctx context.Context, id string) {
	c.changed = append(c.changed, id)
	v := "-"
	if inst, err := c.st.GetInstance(ctx, id); err == nil {
		v = string(inst.DesiredState)
	}
	c.rowAtCall = append(c.rowAtCall, v)
}

func TestSignedInstanceChangesNotifyAutoUpdate(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	spy := &changeSpy{st: st}
	s.SetUpdates(spy)
	ctx := context.Background()
	mb64, sb64 := signWithTestTrust(t, []byte(containerTestManifest))
	upsert := map[string]any{
		"instance_id": "inst-1", "template_id": "whoami", "user_config": map[string]any{"name": "blog"},
		"manifest_b64": mb64, "manifest_sig_b64": sb64,
	}
	if err := s.dispatchSignedMutation(ctx, mutation(t, "instance.upsert", upsert)); err != nil {
		t.Fatal(err)
	}
	if err := s.dispatchSignedMutation(ctx, mutation(t, "instance.set_state",
		map[string]any{"instance_id": "inst-1", "desired_state": "stopped"})); err != nil {
		t.Fatal(err)
	}
	if err := s.dispatchSignedMutation(ctx, mutation(t, "instance.delete", map[string]any{"instance_id": "inst-1"})); err != nil {
		t.Fatal(err)
	}
	if strings.Join(spy.changed, ",") != "inst-1,inst-1,inst-1" {
		t.Fatalf("notified %v", spy.changed)
	}
	if got := strings.Join(spy.rowAtCall, ","); got != "-,installed,stopped" {
		t.Errorf("row at notification = %s: must be called before the write", got)
	}
	// A rejected mutation does not abandon anything.
	spy.changed = nil
	bad := map[string]any{"instance_id": "inst-1", "template_id": "other", "manifest_b64": mb64, "manifest_sig_b64": sb64}
	if err := s.dispatchSignedMutation(ctx, mutation(t, "instance.upsert", bad)); err == nil {
		t.Fatal("wrong template accepted")
	}
	if len(spy.changed) != 0 {
		t.Errorf("rejected upsert notified %v", spy.changed)
	}
}

// racingSpy simulates a template auto-update write landing right before
// the user change abandons it: on notification it changes the stored
// version. set_state and delete must read the row AFTER the notification,
// so the user's write keeps that version instead of restoring a stale row.
type racingSpy struct {
	fakeUpdates
	st *store.Store
}

func (r *racingSpy) InstanceChangedByUser(ctx context.Context, id string) {
	inst, err := r.st.GetInstance(ctx, id)
	if err != nil {
		return
	}
	inst.Version = "9.9.9"
	_ = r.st.UpsertInstance(ctx, *inst)
}

func TestSignedInstanceChangesReadAfterNotify(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	ctx := context.Background()
	seed := func() {
		t.Helper()
		if err := st.UpsertInstance(ctx, store.Instance{ID: "inst-1", TemplateID: "whoami", Runtime: store.RuntimeContainer,
			Version: "1.0.0", DesiredState: store.DesiredInstalled}); err != nil {
			t.Fatal(err)
		}
	}
	s.SetUpdates(&racingSpy{st: st})
	for _, c := range []struct {
		op     string
		params map[string]any
		want   store.DesiredState
	}{
		{"instance.set_state", map[string]any{"instance_id": "inst-1", "desired_state": "stopped"}, store.DesiredStopped},
		{"instance.delete", map[string]any{"instance_id": "inst-1"}, store.DesiredRemoved},
	} {
		seed()
		if err := s.dispatchSignedMutation(ctx, mutation(t, c.op, c.params)); err != nil {
			t.Fatalf("%s: %v", c.op, err)
		}
		got, err := st.GetInstance(ctx, "inst-1")
		if err != nil {
			t.Fatal(err)
		}
		if got.DesiredState != c.want || got.Version != "9.9.9" {
			t.Errorf("%s: desired %s version %s (stale row written back)", c.op, got.DesiredState, got.Version)
		}
	}
}
