package ipc

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/obacht-dev/obacht-agent/internal/audit"
	"github.com/obacht-dev/obacht-agent/internal/autoupdate"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

type fakeUpdates struct {
	checks, changes int
	checkErr        error
	st              *store.Store
	instUpdates     map[string]*autoupdate.InstanceUpdateStatus
}

func (f *fakeUpdates) Status(context.Context) autoupdate.Status {
	return autoupdate.Status{Schema: 1, Agent: autoupdate.AgentStatus{Policy: "auto"}}
}
func (f *fakeUpdates) CheckNow() error { f.checks++; return f.checkErr }
func (f *fakeUpdates) PolicyChanged()  { f.changes++ }
func (f *fakeUpdates) InstanceUpdates(context.Context, []store.Instance) map[string]*autoupdate.InstanceUpdateStatus {
	return f.instUpdates
}
func (f *fakeUpdates) SetInstanceAutoUpdate(ctx context.Context, id, v string) error {
	if err := f.st.SetInstanceAutoUpdate(ctx, id, v); err != nil {
		return err
	}
	f.changes++
	return nil
}

func newUpdateServer(t *testing.T) (*Server, *store.Store, *fakeUpdates) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	w, err := audit.New(st, filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	s := New(filepath.Join(dir, "sock"), st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.SetAudit(w)
	fu := &fakeUpdates{st: st}
	s.SetUpdates(fu)
	return s, st, fu
}

func TestAdminSetUpdatePolicy(t *testing.T) {
	s, st, fu := newUpdateServer(t)
	ctx := context.Background()

	rec := httptest.NewRecorder()
	s.adminSetUpdatePolicy(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"agent":"manual","ring":"canary"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	p := autoupdate.ReadPolicies(ctx, st)
	if p.Agent != "manual" || p.Ring != "canary" {
		t.Errorf("policies = %+v", p)
	}
	if fu.changes != 1 {
		t.Errorf("PolicyChanged = %d", fu.changes)
	}
	rows, _ := store.TailAudit(ctx, st, 1)
	if len(rows) != 1 || rows[0].Op != "system.update_policy.set" || rows[0].Actor != "obachtctl" || rows[0].Result != "ok" {
		t.Errorf("audit = %+v", rows)
	}

	for _, body := range []string{`{}`, `{"agent":"unset"}`, `{"ring":"beta"}`, `{"key":"power_mode"}`, `nope`} {
		rec := httptest.NewRecorder()
		s.adminSetUpdatePolicy(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", body, rec.Code)
		}
	}
	if p2 := autoupdate.ReadPolicies(ctx, st); p2 != p {
		t.Errorf("rejected body changed policies: %+v", p2)
	}
}

func TestGenericSettingsStillClosed(t *testing.T) {
	s, _, _ := newUpdateServer(t)
	rec := httptest.NewRecorder()
	s.adminSetSystemSetting(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"key":"update.agent","value":"auto"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("generic settings endpoint accepted update.agent: %d", rec.Code)
	}
}

func TestAdminUpdateStatusAndCheck(t *testing.T) {
	s, _, fu := newUpdateServer(t)
	rec := httptest.NewRecorder()
	s.adminUpdateStatus(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	var got autoupdate.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Agent.Policy != "auto" {
		t.Fatalf("status body %s (%v)", rec.Body, err)
	}
	rec = httptest.NewRecorder()
	s.adminCheckUpdates(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusAccepted || fu.checks != 1 {
		t.Errorf("check: %d checks=%d", rec.Code, fu.checks)
	}
	fu.checkErr = autoupdate.ErrDisabled
	rec = httptest.NewRecorder()
	s.adminCheckUpdates(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusConflict {
		t.Errorf("disabled check: %d", rec.Code)
	}
}

func TestAdminSetInstanceUpdatePolicy(t *testing.T) {
	s, st, fu := newUpdateServer(t)
	ctx := context.Background()
	if err := st.UpsertInstance(ctx, store.Instance{ID: "memos-1", TemplateID: "memos", Runtime: store.RuntimeContainer,
		Version: "1.2.3", DesiredState: store.DesiredInstalled}); err != nil {
		t.Fatal(err)
	}
	call := func(id, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/admin/instances/"+id+"/update-policy", strings.NewReader(body))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.adminSetInstanceUpdatePolicy(rec, req)
		return rec
	}

	if rec := call("memos-1", `{"auto_update":"off"}`); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if u, _ := st.GetInstanceUpdate(ctx, "memos-1"); u.AutoUpdate != "off" {
		t.Errorf("auto_update = %q", u.AutoUpdate)
	}
	if fu.changes != 1 {
		t.Errorf("re-evaluation calls = %d", fu.changes)
	}
	rows, _ := store.TailAudit(ctx, st, 1)
	if len(rows) != 1 || rows[0].Op != "instance.update_policy.set" || rows[0].Target != "memos-1" || rows[0].Result != "ok" {
		t.Errorf("audit = %+v", rows)
	}

	for _, body := range []string{``, `{}`, `{"auto_update":"auto"}`, `{"auto_update":"off","x":1}`, `{"auto_update":1}`, `nope`} {
		if rec := call("memos-1", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%q: status %d", body, rec.Code)
		}
	}
	if rec := call("missing", `{"auto_update":"off"}`); rec.Code != http.StatusNotFound {
		t.Errorf("unknown instance: status %d", rec.Code)
	}
	if u, _ := st.GetInstanceUpdate(ctx, "memos-1"); u.AutoUpdate != "off" {
		t.Errorf("rejected bodies changed the override: %q", u.AutoUpdate)
	}
}

func TestAdminUpdateStatusIncludesInstances(t *testing.T) {
	s, _, fu := newUpdateServer(t)
	rec := httptest.NewRecorder()
	s.adminUpdateStatus(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if inst, ok := body["instances"].(map[string]any); !ok || len(inst) != 0 {
		t.Errorf("instances = %v, want an empty object", body["instances"])
	}
	if _, ok := body["agent"]; !ok {
		t.Errorf("device status missing: %s", rec.Body)
	}
	fu.instUpdates = map[string]*autoupdate.InstanceUpdateStatus{"memos-1": {AutoUpdate: "off"}}
	rec = httptest.NewRecorder()
	s.adminUpdateStatus(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(rec.Body.String(), `"instances":{"memos-1":{"auto_update":"off"`) {
		t.Errorf("body = %s", rec.Body)
	}
}

func TestInstanceUpdatePolicyRoute(t *testing.T) {
	s, _, _ := newUpdateServer(t)
	mux := http.NewServeMux()
	s.routes(mux) // panics on a conflicting pattern
	req := httptest.NewRequest(http.MethodPost, "/v1/admin/instances/memos-1/update-policy", nil)
	if _, pattern := mux.Handler(req); pattern != "POST /v1/admin/instances/{id}/update-policy" {
		t.Errorf("pattern = %q", pattern)
	}
}

// racingUpdates simulates a template auto-update write that lands right
// before the user change abandons it: on notification it bumps the stored
// version. The handler must read the row AFTER the notification, so the
// user's write keeps that version and does not restore a stale one.
type racingUpdates struct {
	fakeUpdates
	notified int
}

func (r *racingUpdates) InstanceChangedByUser(ctx context.Context, id string) {
	r.notified++
	inst, err := r.st.GetInstance(ctx, id)
	if err != nil {
		return
	}
	inst.Version = "1.2.4"
	_ = r.st.UpsertInstance(ctx, *inst)
}

func TestAdminInstanceChangesReadAfterNotify(t *testing.T) {
	s, st, _ := newUpdateServer(t)
	ru := &racingUpdates{fakeUpdates: fakeUpdates{st: st}}
	s.SetUpdates(ru)
	ctx := context.Background()
	if err := st.UpsertInstance(ctx, store.Instance{ID: "memos-1", TemplateID: "memos", Runtime: store.RuntimeContainer,
		Version: "1.2.3", DesiredState: store.DesiredInstalled}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/admin/instances/memos-1/state", strings.NewReader(`{"state":"stopped"}`))
	req.SetPathValue("id", "memos-1")
	rec := httptest.NewRecorder()
	s.adminSetInstanceState(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("set state: %d %s", rec.Code, rec.Body)
	}
	got, _ := st.GetInstance(ctx, "memos-1")
	if got.DesiredState != store.DesiredStopped || got.Version != "1.2.4" {
		t.Fatalf("after set state: desired %s version %s (stale row written back)", got.DesiredState, got.Version)
	}

	// Soft delete: same rule.
	if err := st.UpsertInstance(ctx, store.Instance{ID: "memos-1", TemplateID: "memos", Runtime: store.RuntimeContainer,
		Version: "1.2.3", DesiredState: store.DesiredInstalled}); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodDelete, "/v1/admin/instances/memos-1", nil)
	req.SetPathValue("id", "memos-1")
	rec = httptest.NewRecorder()
	s.adminDeleteInstance(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	got, _ = st.GetInstance(ctx, "memos-1")
	if got.DesiredState != store.DesiredRemoved || got.Version != "1.2.4" {
		t.Fatalf("after delete: desired %s version %s (stale row written back)", got.DesiredState, got.Version)
	}
	if ru.notified != 2 {
		t.Errorf("notified %d times", ru.notified)
	}
}
