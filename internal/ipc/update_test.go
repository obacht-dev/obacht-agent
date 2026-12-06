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
}

func (f *fakeUpdates) Status(context.Context) autoupdate.Status {
	return autoupdate.Status{Schema: 1, Agent: autoupdate.AgentStatus{Policy: "auto"}}
}
func (f *fakeUpdates) CheckNow() error { f.checks++; return f.checkErr }
func (f *fakeUpdates) PolicyChanged()  { f.changes++ }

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
	fu := &fakeUpdates{}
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
