package sync

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/obacht-dev/obacht-agent/internal/autoupdate"
)

type fakeUpdates struct {
	enabled       bool
	policyChanged int
	status        autoupdate.Status
}

func (f *fakeUpdates) Enabled() bool                            { return f.enabled }
func (f *fakeUpdates) Status(context.Context) autoupdate.Status { return f.status }
func (f *fakeUpdates) PolicyChanged()                           { f.policyChanged++ }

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
