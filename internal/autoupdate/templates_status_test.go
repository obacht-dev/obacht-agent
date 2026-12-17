package autoupdate

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/store"
)

// contractTemplates is the T6 example for payload.system.update.templates.
const contractTemplates = `{ "policy": "auto", "last_check_at": "2026-12-17T10:00:00Z",
  "last_check_error": "", "next_check_at": "2026-12-18T10:00:00Z" }`

// contractInstanceUpdate is the T6 example for payload.instances[].update,
// verbatim.
const contractInstanceUpdate = `{
  "auto_update": "inherit",
  "available_version": "1.2.4",
  "available_since": "RFC3339",
  "install_after": "RFC3339",
  "mode": "auto",
  "security": false,
  "notes": "",
  "blocked_reason": "waiting",
  "failed_version": "",
  "last_result": { "id": "20261217T101500Z-vaultwarden-ab12", "trigger": "auto",
    "from": "1.2.3", "to": "1.2.4", "outcome": "installed", "error_code": "",
    "finished_at": "RFC3339" }
}`

func TestTemplatesStatusShapeT6(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	if err := te.st.PutUpdateState(ctx, store.UpdateState{Component: templatesComponent,
		LastCheckAt: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	te.m.setNextCheck(time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC))
	got, _ := json.Marshal(te.m.Status(ctx).Templates)
	var a, b any
	_ = json.Unmarshal([]byte(contractTemplates), &a)
	_ = json.Unmarshal(got, &b)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("templates status = %s\nwant %s", got, contractTemplates)
	}

	// A failed check reports its code.
	_ = te.st.PutUpdateState(ctx, store.UpdateState{Component: templatesComponent,
		LastCheckAt: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC), LastCheckError: CheckErrSignatureRejected})
	if s := te.m.Status(ctx).Templates; s.LastCheckError != CheckErrSignatureRejected {
		t.Errorf("last_check_error = %q", s.LastCheckError)
	}

	// macOS: policy only, same keys.
	te.m.goos = "darwin"
	got, _ = json.Marshal(te.m.Status(ctx).Templates)
	if want := shapeOf(t, []byte(contractTemplates))["$"]; shapeOf(t, got)["$"] != want {
		t.Errorf("darwin keys %s, want %s", shapeOf(t, got)["$"], want)
	}
	if s := te.m.Status(ctx).Templates; s.Policy != PolicyAuto || s.LastCheckAt != "" || s.NextCheckAt != "" {
		t.Errorf("darwin templates status = %+v", s)
	}
}

// fullRow is an instance_update row that says everything T6 can say.
func fullRow(id string) store.InstanceUpdate {
	meta, _ := json.Marshal(templateMeta{Mode: "auto", Notes: "", StaticReason: "", MinDiskMb: 512})
	lr, _ := json.Marshal(TemplateResult{ID: "20261217T101500Z-vaultwarden-ab12", InstanceID: id, TemplateID: "memos",
		Trigger: "auto", From: "1.2.3", To: "1.2.4", Outcome: OutcomeInstalled, FinishedAt: "2026-12-17T10:15:00Z"})
	return store.InstanceUpdate{
		InstanceID: id, AutoUpdate: store.InstanceAutoUpdateInherit,
		AvailableVersion: "1.2.4", AvailableMetaJSON: string(meta),
		FirstSeenAt:  time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC),
		InstallAfter: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC),
		// Internal fields that must never reach the status:
		BlockedReason: BlockedWaiting, LastAttemptAt: time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC),
		LastResultJSON: string(lr), PrevVersion: "1.2.2", PrevConfigJSON: `{"__input":{"password":"s3cret"}}`,
	}
}

func TestInstanceUpdateShapeT6(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	inst := te.install(t, "memos-1", "memos", "1.2.3")
	if err := te.st.PutInstanceUpdate(ctx, fullRow("memos-1")); err != nil {
		t.Fatal(err)
	}
	ups := te.m.InstanceUpdates(ctx, []store.Instance{inst})
	got, err := json.Marshal(ups["memos-1"])
	if err != nil {
		t.Fatal(err)
	}
	if want, have := shapeOf(t, []byte(contractInstanceUpdate)), shapeOf(t, got); !reflect.DeepEqual(want, have) {
		t.Errorf("shape mismatch\nwant %v\nhave %v", want, have)
	}
	for _, bad := range []string{"s3cret", "prev", "min_disk", "static_reason", "instance_id", "template_id", "last_attempt"} {
		if strings.Contains(string(got), bad) {
			t.Errorf("status leaks %q: %s", bad, got)
		}
	}
	u := ups["memos-1"]
	if u.AvailableSince != "2026-12-17T09:00:00Z" || u.InstallAfter != "2026-12-19T09:00:00Z" ||
		u.BlockedReason != BlockedWaiting || u.LastResult.From != "1.2.3" || u.LastResult.FinishedAt != "2026-12-17T10:15:00Z" {
		t.Errorf("values = %+v", u)
	}
}

func TestInstanceUpdateOmittedWhenEmpty(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	a := te.install(t, "a", "memos", "1.2.3")
	b := te.install(t, "b", "memos", "1.2.3")
	c := te.install(t, "c", "memos", "1.2.4")
	d := te.install(t, "d", "memos", "1.2.3")
	insts := []store.Instance{a, b, c, d}

	// a: no row at all. b: a row with nothing to say (cleared state).
	_ = te.st.PutInstanceUpdate(ctx, store.InstanceUpdate{InstanceID: "b", AutoUpdate: store.InstanceAutoUpdateInherit})
	// c: the candidate is already installed (user update since the check).
	row := fullRow("c")
	row.LastResultJSON = ""
	_ = te.st.PutInstanceUpdate(ctx, row)
	// d: only the override.
	_ = te.st.SetInstanceAutoUpdate(ctx, "d", store.InstanceAutoUpdateOff)

	ups := te.m.InstanceUpdates(ctx, insts)
	if _, ok := ups["a"]; ok {
		t.Error("a: update object without a row")
	}
	if _, ok := ups["b"]; ok {
		t.Error("b: update object for an empty row")
	}
	if _, ok := ups["c"]; ok {
		t.Errorf("c: reached version reported: %+v", ups["c"])
	}
	if u := ups["d"]; u == nil || u.AutoUpdate != store.InstanceAutoUpdateOff || u.AvailableVersion != "" || u.LastResult != nil {
		t.Errorf("d: %+v", u)
	}
	b2, _ := json.Marshal(ups["d"])
	if shapeOf(t, b2)["$"] != shapeOf(t, []byte(contractInstanceUpdate))["$"] {
		t.Errorf("override-only object misses keys: %s", b2)
	}
}

func TestInstanceUpdateStableAndNotesCapped(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	inst := te.install(t, "memos-1", "memos", "1.2.3")
	row := fullRow("memos-1")
	meta, _ := json.Marshal(templateMeta{Mode: "auto", Notes: strings.Repeat("ü", 700), Security: true})
	row.AvailableMetaJSON = string(meta)
	_ = te.st.PutInstanceUpdate(ctx, row)
	x, _ := json.Marshal(te.m.InstanceUpdates(ctx, []store.Instance{inst}))
	te.advance(5 * time.Hour)
	y, _ := json.Marshal(te.m.InstanceUpdates(ctx, []store.Instance{inst}))
	if string(x) != string(y) {
		t.Errorf("status changed without a change:\n%s\n%s", x, y)
	}
	u := te.m.InstanceUpdates(ctx, []store.Instance{inst})["memos-1"]
	if n := len([]rune(u.Notes)); n != 500 || !u.Security {
		t.Errorf("notes %d runes, security %v", n, u.Security)
	}
}

func TestParseInstancePolicyParams(t *testing.T) {
	good := []struct {
		raw  string
		want InstancePolicyChange
	}{
		{`{"instance_id":"memos-1","auto_update":"off"}`, InstancePolicyChange{"memos-1", "off"}},
		{`{"auto_update":"inherit","instance_id":"x"}`, InstancePolicyChange{"x", "inherit"}},
	}
	for _, c := range good {
		got, err := ParseSignedInstancePolicyParams(json.RawMessage(c.raw))
		if err != nil || got != c.want {
			t.Errorf("%s: %+v, %v", c.raw, got, err)
		}
	}
	for _, raw := range []string{
		``, `null`, `[]`, `"off"`, `{}`,
		`{"instance_id":"x"}`,
		`{"auto_update":"off"}`,
		`{"instance_id":"","auto_update":"off"}`,
		`{"instance_id":"x","auto_update":"on"}`,
		`{"instance_id":"x","auto_update":"auto"}`,
		`{"instance_id":"x","auto_update":""}`,
		`{"instance_id":"x","auto_update":null}`,
		`{"instance_id":1,"auto_update":"off"}`,
		`{"instance_id":"x","auto_update":"off","version":"1.2.4"}`,
		`{"instance_id":"x","auto_update":"off","templates":"auto"}`,
		`{"instance_id":"` + strings.Repeat("a", 129) + `","auto_update":"off"}`,
	} {
		if got, err := ParseSignedInstancePolicyParams(json.RawMessage(raw)); err == nil {
			t.Errorf("%q accepted: %+v", raw, got)
		}
	}

	if v, err := ParseLocalInstancePolicyParams(json.RawMessage(`{"auto_update":"off"}`)); err != nil || v != "off" {
		t.Errorf("local: %q %v", v, err)
	}
	for _, raw := range []string{``, `{}`, `{"auto_update":"auto"}`, `{"auto_update":"off","instance_id":"x"}`, `{"auto_update":true}`} {
		if _, err := ParseLocalInstancePolicyParams(json.RawMessage(raw)); err == nil {
			t.Errorf("local %q accepted", raw)
		}
	}
}

func TestSetInstanceAutoUpdateReevaluates(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	setTemplatePolicy(t, te.st, PolicyManual, RingCanary)
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.tpl.check(ctx)
	if r := te.row(t, "memos-1").BlockedReason; r != BlockedPolicy {
		t.Fatalf("reason %q", r)
	}

	if err := te.m.SetInstanceAutoUpdate(ctx, "missing", store.InstanceAutoUpdateOff); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown instance: %v", err)
	}
	if err := te.m.SetInstanceAutoUpdate(ctx, "memos-1", "auto"); err == nil {
		t.Error("invalid value accepted")
	}
	if err := te.m.SetInstanceAutoUpdate(ctx, "memos-1", store.InstanceAutoUpdateOff); err != nil {
		t.Fatal(err)
	}
	select {
	case <-te.m.resched:
	default:
		t.Error("the scheduler was not woken")
	}
	// The device policy goes to auto: the wake re-evaluates at once (no
	// waiting for the next check), and the override wins.
	setTemplatePolicy(t, te.st, PolicyAuto, RingCanary)
	te.m.afterPolicyChange(ctx, time.Time{})
	u := te.row(t, "memos-1")
	if u.BlockedReason != BlockedInstanceOff || u.AutoUpdate != store.InstanceAutoUpdateOff || u.AvailableVersion != "1.2.4" {
		t.Errorf("row = %+v", u)
	}

	// Back to inherit: installable now, but the policy path never installs.
	if err := te.m.SetInstanceAutoUpdate(ctx, "memos-1", store.InstanceAutoUpdateInherit); err != nil {
		t.Fatal(err)
	}
	te.m.afterPolicyChange(ctx, time.Time{})
	te.wait(t)
	if u := te.row(t, "memos-1"); u.BlockedReason != "" || u.AttemptingVersion != "" {
		t.Errorf("row after inherit = %+v", u)
	}
	if len(te.rt.pulls) != 0 || te.inst(t, "memos-1").Version != "1.2.3" {
		t.Error("policy change started an install")
	}
	// The regular tick does.
	te.tpl.tick(ctx)
	te.wait(t)
	if te.inst(t, "memos-1").Version != "1.2.4" {
		t.Error("tick did not install")
	}
	// The override survived the attempt's row writes.
	if a := te.row(t, "memos-1").AutoUpdate; a != store.InstanceAutoUpdateInherit {
		t.Errorf("auto_update = %q", a)
	}
}

func TestOverrideSurvivesAttemptWrites(t *testing.T) {
	te := newTplEnv(t)
	ctx := context.Background()
	te.install(t, "memos-1", "memos", "1.2.3")
	te.publish("memos", "1.2.4", "", "")
	te.tpl.check(ctx)
	// The owner turns this app off while the attempt waits for the
	// reconciler: no later row write of the attempt may undo it.
	te.rt.onApply = func() {
		if err := te.m.SetInstanceAutoUpdate(ctx, "memos-1", store.InstanceAutoUpdateOff); err != nil {
			t.Error(err)
		}
	}
	te.tpl.tick(ctx)
	te.wait(t)
	if a := te.row(t, "memos-1").AutoUpdate; a != store.InstanceAutoUpdateOff {
		t.Errorf("auto_update = %q after the attempt", a)
	}
}

func TestTemplatesEnabledByGOOS(t *testing.T) {
	e := newEnv(t, "0.9.0")
	rt := newFakeRT(e.st)
	m := New(Options{Store: e.st, DeviceID: "dev-1", Version: "0.9.0",
		Templates: &TemplateOptions{RegistryURL: "https://registry.example", Reconciler: rt, Health: rt, Images: rt}})
	if got, want := m.TemplatesEnabled(), goruntime.GOOS == "linux"; got != want {
		t.Errorf("TemplatesEnabled = %v on %s", got, goruntime.GOOS)
	}
	if goruntime.GOOS != "linux" && m.tpl != nil {
		t.Error("template updater built on a non-linux platform")
	}

	te := newTplEnv(t)
	if !te.m.TemplatesEnabled() {
		t.Error("linux with templates: not enabled")
	}
	te.m.goos = "darwin"
	if te.m.TemplatesEnabled() {
		t.Error("darwin: enabled")
	}
	if e.m.TemplatesEnabled() {
		t.Error("enabled without template options")
	}
}
