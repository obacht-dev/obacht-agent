// Package ipc serves the agent's HTTP API over a unix socket.
//
// Two distinct caller classes share the socket:
//
//  1. obachtctl  — the device admin CLI. It runs as a member of group
//     `obacht`, which gives it FS-level access to the socket. No bearer
//     token is required for /v1/admin/* endpoints; trust is purely socket
//     permissions.
//
//  2. Templates  — containers that mount the socket read/write inside
//     themselves. They authenticate by sending an `Authorization: Bearer
//     <secret>` header whose value matches a row in `instance_secrets`.
//     Only /v1/template/* endpoints accept this auth.
//
// The split keeps a compromised template container from arbitrarily mutating
// other instances or domains.
package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/audit"
	"github.com/obacht-dev/obacht-agent/internal/autoupdate"
	"github.com/obacht-dev/obacht-agent/internal/basicauth"
	"github.com/obacht-dev/obacht-agent/internal/redact"
	"github.com/obacht-dev/obacht-agent/internal/runtime/system"
	"github.com/obacht-dev/obacht-agent/internal/signedmut"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

// Reconciler is the subset of the reconcile loop the IPC server can poke.
type Reconciler interface {
	Trigger()
}

// IngressManager is the subset of internal/ingress used by IPC handlers.
type IngressManager interface {
	Reload(ctx context.Context) error
}

// Server is an HTTP server that listens on a unix socket.
type Server struct {
	socket  string
	store   *store.Store
	rec     Reconciler
	ingress IngressManager
	audit   *audit.Writer
	version string
	log     *slog.Logger

	// user-keys trust store (signed mutations). userKeysDir is set once
	// before Listen; onUserKeysChanged is wired after the syncer exists
	// (only when a backend is configured), hence the mutex.
	userKeysDir       string
	userKeysChangedMu sync.Mutex
	onUserKeysChanged func() (int, []error)

	// onSystemSettingChanged is invoked (when wired) after a system setting
	// mutates — the syncer re-registers so capability flips tied to settings
	// (runtime.system ↔ power_mode) reach the backend without a restart.
	settingChangedMu       sync.Mutex
	onSystemSettingChanged func(key string)

	// updates is the agent auto-update manager (contract C6). nil = the
	// update endpoints answer 503.
	updates UpdateManager

	srv *http.Server
}

// New constructs an IPC server. The socket file will be created with mode
// 0660 inside Listen().
func New(socket string, st *store.Store, rec Reconciler, log *slog.Logger) *Server {
	return &Server{socket: socket, store: st, rec: rec, log: log}
}

// connContextKey carries the raw unix conn into request handlers so the
// SEC-26 peer-credential guard can inspect SO_PEERCRED.
type connContextKey struct{}

// adminGuard wraps an admin handler with a SEC-26 peer-credential check.
// Only the agent's own uid or root may invoke /v1/admin/* — a template
// container that managed to reach the socket is rejected even if it can
// open the fd.
func (s *Server) adminGuard(h http.HandlerFunc) http.HandlerFunc {
	selfUID := os.Getuid()
	return func(w http.ResponseWriter, r *http.Request) {
		conn, _ := r.Context().Value(connContextKey{}).(net.Conn)
		uid, err := peerUID(conn)
		if err != nil {
			// On platforms where we can't read peer creds (and only there),
			// peerUID returns -1 with a nil error; fall back to socket-FS
			// trust. A real error means we couldn't authenticate -> deny.
			s.log.Warn("ipc admin peercred", "err", err)
			writeErr(w, http.StatusForbidden, errors.New("peer credential check failed"))
			return
		}
		if uid >= 0 && uid != selfUID && uid != 0 {
			s.log.Warn("ipc admin denied", "peer_uid", uid, "self_uid", selfUID, "path", r.URL.Path)
			writeErr(w, http.StatusForbidden, errors.New("admin endpoints require root or the agent uid"))
			return
		}
		h(w, r)
	}
}

// SetIngress wires the ingress manager so the server can expose domain/
// binding mutations and force reloads.
func (s *Server) SetIngress(m IngressManager) { s.ingress = m }

// ingressTriggerable is optionally implemented by the reconciler (C1): the
// ingress loop runs decoupled from the reconcile pass, so domain/binding
// mutations nudge it directly to converge in seconds even mid-install.
type ingressTriggerable interface {
	TriggerIngress()
}

func (s *Server) nudgeIngressLoop() {
	if it, ok := s.rec.(ingressTriggerable); ok {
		it.TriggerIngress()
	}
}

// UpdateManager is the subset of *autoupdate.Manager the IPC layer uses.
type UpdateManager interface {
	Status(ctx context.Context) autoupdate.Status
	// InstanceUpdates is the per-instance T6 `update` object (instances
	// with nothing to say are absent).
	InstanceUpdates(ctx context.Context, insts []store.Instance) map[string]*autoupdate.InstanceUpdateStatus
	// SetInstanceAutoUpdate stores a per-instance override and
	// re-evaluates (store.ErrNotFound for an unknown instance).
	SetInstanceAutoUpdate(ctx context.Context, instanceID, value string) error
	CheckNow() error
	PolicyChanged()
}

// SetUpdates wires the auto-update manager for the update-policy,
// update-status and check-updates endpoints. Must be called before Listen.
func (s *Server) SetUpdates(u UpdateManager) { s.updates = u }

// instanceChangeNotifier is implemented by *autoupdate.Manager: a local
// obachtctl change of an instance wins over a template auto-update
// (contract T4.10).
type instanceChangeNotifier interface {
	InstanceChangedByUser(ctx context.Context, instanceID string)
}

// userChangesInstance must run right before an instance row is written.
func (s *Server) userChangesInstance(ctx context.Context, instanceID string) {
	if n, ok := s.updates.(instanceChangeNotifier); ok && n != nil {
		n.InstanceChangedByUser(ctx, instanceID)
	}
}

// SetAudit wires the audit writer used by mutating handlers.
func (s *Server) SetAudit(w *audit.Writer) { s.audit = w }

// SetVersion records the agent version for /v1/system/status.
func (s *Server) SetVersion(v string) { s.version = v }

// SetUserKeysDir enables the /v1/admin/user-keys endpoints on the given
// trust-store directory. Must be called before Listen.
func (s *Server) SetUserKeysDir(dir string) { s.userKeysDir = dir }

// SetOnUserKeysChanged wires the syncer's hot-reload: called after a pin or
// unpin so the verifier swaps and the capability re-registers without an
// agent restart. May be set after Listen (the syncer is constructed later);
// until then pins still land on disk and take effect on the next start.
func (s *Server) SetOnUserKeysChanged(fn func() (int, []error)) {
	s.userKeysChangedMu.Lock()
	s.onUserKeysChanged = fn
	s.userKeysChangedMu.Unlock()
}

// SetOnSystemSettingChanged wires the syncer's re-register on setting flips
// (e.g. power_mode gates the runtime.system capability). May be set after
// Listen, same as SetOnUserKeysChanged.
func (s *Server) SetOnSystemSettingChanged(fn func(key string)) {
	s.settingChangedMu.Lock()
	s.onSystemSettingChanged = fn
	s.settingChangedMu.Unlock()
}

func (s *Server) notifySystemSettingChanged(key string) {
	s.settingChangedMu.Lock()
	fn := s.onSystemSettingChanged
	s.settingChangedMu.Unlock()
	if fn != nil {
		fn(key)
	}
}

func (s *Server) notifyUserKeysChanged() (int, bool) {
	s.userKeysChangedMu.Lock()
	fn := s.onUserKeysChanged
	s.userKeysChangedMu.Unlock()
	if fn == nil {
		return 0, false
	}
	n, problems := fn()
	for _, p := range problems {
		s.log.Warn("user key skipped on reload", "err", p)
	}
	return n, true
}

// Listen binds the unix socket and starts serving in a goroutine.
// Returns once the listener is up; call Shutdown to stop.
func (s *Server) Listen(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.socket), 0o755); err != nil {
		return fmt.Errorf("mkdir socket dir: %w", err)
	}
	_ = os.Remove(s.socket) // stale from previous run
	l, err := net.Listen("unix", s.socket)
	if err != nil {
		return fmt.Errorf("listen unix: %w", err)
	}
	if err := os.Chmod(s.socket, 0o660); err != nil {
		return fmt.Errorf("chmod socket: %w", err)
	}

	mux := http.NewServeMux()
	s.routes(mux)

	s.srv = &http.Server{
		Handler:           s.logMW(mux),
		ReadHeaderTimeout: 5 * time.Second,
		// SEC-26: stash the underlying unix conn so admin handlers can read
		// the peer's credentials (SO_PEERCRED) and reject callers that aren't
		// root or the agent's own uid, rather than trusting socket FS perms
		// alone.
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connContextKey{}, c)
		},
	}

	go func() {
		if err := s.srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("ipc serve", "err", err)
		}
	}()
	go func() {
		<-ctx.Done()
		_ = s.Shutdown()
	}()
	s.log.Info("ipc listening", "socket", s.socket)
	return nil
}

// Shutdown stops the IPC server and removes the socket file.
func (s *Server) Shutdown() error {
	if s.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := s.srv.Shutdown(ctx)
	_ = os.Remove(s.socket)
	return err
}

func (s *Server) logMW(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRW{ResponseWriter: w, code: 200}
		next.ServeHTTP(rw, r)
		s.log.Debug("ipc",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rw.code,
			"dur_ms", time.Since(start).Milliseconds(),
		)
	})
}

type statusRW struct {
	http.ResponseWriter
	code int
}

func (w *statusRW) WriteHeader(code int) { w.code = code; w.ResponseWriter.WriteHeader(code) }

// --- routing ---

func (s *Server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/health", s.handleHealth)

	// admin wraps a handler with the SEC-26 peer-credential guard so only
	// root or the agent's own uid (i.e. obachtctl run by an admin, never a
	// template container) can reach /v1/admin/* endpoints.
	admin := func(h http.HandlerFunc) http.HandlerFunc { return s.adminGuard(h) }

	// Admin (peer-cred gated; trust is FS perms on the socket + SO_PEERCRED).
	mux.HandleFunc("GET /v1/admin/instances", admin(s.adminListInstances))
	mux.HandleFunc("POST /v1/admin/instances", admin(s.adminUpsertInstance))
	mux.HandleFunc("DELETE /v1/admin/instances/{id}", admin(s.adminDeleteInstance))
	mux.HandleFunc("POST /v1/admin/instances/{id}/state", admin(s.adminSetInstanceState))
	mux.HandleFunc("POST /v1/admin/reconcile", admin(s.adminTriggerReconcile))
	mux.HandleFunc("POST /v1/admin/instances/{id}/secret", admin(s.adminIssueSecret))
	// Raw (unredacted) stored `__input` for the keep-sentinel resolution in
	// `obachtctl template install`: the ssh-plan reconfigure path receives
	// SecretKeepSentinel values from the webapp and must substitute the
	// device-local plaintext BEFORE materialising (the sentinel would land in
	// env otherwise). Peercred-gated like every admin route; deliberately a
	// separate endpoint so `instance get` keeps its redaction.
	mux.HandleFunc("GET /v1/admin/instances/{id}/config-input", admin(s.adminInstanceConfigInput))

	// Phase-3 ingress endpoints.
	mux.HandleFunc("GET /v1/admin/domains", admin(s.adminListDomains))
	mux.HandleFunc("POST /v1/admin/domains", admin(s.adminUpsertDomain))
	mux.HandleFunc("DELETE /v1/admin/domains/{domain}", admin(s.adminDeleteDomain))
	mux.HandleFunc("POST /v1/admin/domains/{domain}/basic-auth", admin(s.adminSetDomainBasicAuth))
	mux.HandleFunc("DELETE /v1/admin/domains/{domain}/basic-auth", admin(s.adminClearDomainBasicAuth))
	mux.HandleFunc("POST /v1/admin/bindings", admin(s.adminUpsertBinding))
	mux.HandleFunc("DELETE /v1/admin/bindings/{domain}", admin(s.adminDeleteBinding))
	mux.HandleFunc("POST /v1/admin/services", admin(s.adminUpsertService))
	mux.HandleFunc("POST /v1/admin/ingress/reload", admin(s.adminIngressReload))

	// Signed-mutation trust store (PLAN-PI-SIGNED-MUTATIONS A1): pin/unpin
	// the user pubkeys the agent verifies signed mutations against. Reached
	// only via obachtctl (peer-cred gated) — i.e. via a user-authorised SSH
	// session or local shell, never from the backend (invariant I3).
	mux.HandleFunc("GET /v1/admin/user-keys", admin(s.adminListUserKeys))
	mux.HandleFunc("POST /v1/admin/user-keys", admin(s.adminPinUserKey))
	mux.HandleFunc("DELETE /v1/admin/user-keys", admin(s.adminUnpinUserKey))

	// Phase S1: audit + system introspection.
	mux.HandleFunc("GET /v1/admin/audit", admin(s.adminAuditTail))
	mux.HandleFunc("GET /v1/system/status", s.systemStatus)
	// Phase S3: power-mode toggle (writes to system_settings via audit hook).
	mux.HandleFunc("POST /v1/admin/system/settings", admin(s.adminSetSystemSetting))
	// Agent auto-update (contract C6). Dedicated endpoints with their own
	// value validation; the generic settings allow-list above stays closed.
	mux.HandleFunc("POST /v1/admin/system/update-policy", admin(s.adminSetUpdatePolicy))
	mux.HandleFunc("GET /v1/admin/system/update-status", admin(s.adminUpdateStatus))
	mux.HandleFunc("POST /v1/admin/system/check-updates", admin(s.adminCheckUpdates))
	// Template auto-update, per-instance override (contract T5).
	mux.HandleFunc("POST /v1/admin/instances/{id}/update-policy", admin(s.adminSetInstanceUpdatePolicy))

	// Phase F2: read-only enumeration of admin-installed systemd units.
	// Mutating actions (start/stop/restart/enable/disable) are NOT exposed
	// over IPC — they happen via `obachtctl service <verb>` which shells
	// out to `sudo -n systemctl ...` (gated by Power Mode in the sudoers
	// snippet maintained by obacht-power-toggle).
	mux.HandleFunc("GET /v1/admin/systemd-services", admin(s.adminListSystemdServices))

	// Read-only container logs for an installed instance. Tail-only,
	// capped at 5000 lines per request — operator UX for "why did my
	// thing crash". Shells out to `docker logs`.
	mux.HandleFunc("GET /v1/admin/instances/{id}/logs", admin(s.adminInstanceLogs))

	// Template (Bearer per-instance secret required).
	mux.HandleFunc("GET /v1/template/self", s.templateSelf)
	mux.HandleFunc("POST /v1/template/state", s.templateState)
	mux.HandleFunc("POST /v1/template/event", s.templateEvent)
}

// --- handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ts": time.Now().Unix()})
}

func (s *Server) adminListInstances(w http.ResponseWriter, r *http.Request) {
	insts, err := s.store.ListInstances(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	// C2.5: surface the serial apply queue so power users can see WHY an
	// install is waiting ("work_state": applying|queued). Optional
	// interface — reported for real first installs only (see
	// reconciler.ActiveWork), transient, never persisted.
	active, queuedSet := "", map[string]bool{}
	if aw, ok := s.rec.(interface{ ActiveWork() (string, []string) }); ok {
		var queued []string
		active, queued = aw.ActiveWork()
		for _, id := range queued {
			queuedSet[id] = true
		}
	}
	out := make([]map[string]any, 0, len(insts))
	for _, i := range insts {
		m := instanceToMap(&i)
		switch {
		case active != "" && i.ID == active:
			m["work_state"] = "applying"
		case queuedSet[i.ID]:
			m["work_state"] = "queued"
		}
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, out)
}

type upsertReq struct {
	ID           string `json:"id"`
	TemplateID   string `json:"template_id"`
	Runtime      string `json:"runtime"`
	Version      string `json:"version"`
	DesiredState string `json:"desired_state"`
	ConfigJSON   any    `json:"config"` // accepted as raw object or string
}

func (s *Server) adminUpsertInstance(w http.ResponseWriter, r *http.Request) {
	var body upsertReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if body.ID == "" || body.TemplateID == "" {
		writeErr(w, http.StatusBadRequest, errors.New("id and template_id are required"))
		return
	}
	if body.Runtime == "" {
		body.Runtime = "container"
	}
	if body.DesiredState == "" {
		body.DesiredState = "installed"
	}
	cfg := ""
	switch v := body.ConfigJSON.(type) {
	case string:
		cfg = v
	case nil:
	default:
		b, _ := json.Marshal(v)
		cfg = string(b)
	}

	s.userChangesInstance(r.Context(), body.ID)
	if err := s.store.UpsertInstance(r.Context(), store.Instance{
		ID:           body.ID,
		TemplateID:   body.TemplateID,
		Runtime:      store.Runtime(body.Runtime),
		Version:      body.Version,
		DesiredState: store.DesiredState(body.DesiredState),
		ConfigJSON:   cfg,
	}); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{
			Op: "instance.upsert", Actor: "obachtctl", Target: body.ID,
			Result: audit.ResultError, ErrorMessage: err.Error(),
			Params: map[string]any{"template": body.TemplateID, "state": body.DesiredState},
		})
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{
		Op: "instance.upsert", Actor: "obachtctl", Target: body.ID,
		Params:        map[string]any{"template": body.TemplateID, "runtime": body.Runtime, "state": body.DesiredState, "version": body.Version},
		ParamsSummary: fmt.Sprintf("template=%s state=%s", body.TemplateID, body.DesiredState),
	})
	if s.rec != nil {
		s.rec.Trigger()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": body.ID})
}

// adminInstanceConfigInput returns the stored raw `__input` map of an
// instance (unredacted — the caller is peercred-gated obachtctl resolving
// keep-sentinels; see routes()). 404 when the instance does not exist;
// an empty object when it has no `__input`.
func (s *Server) adminInstanceConfigInput(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inst, err := s.store.GetInstance(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, err)
		} else {
			writeErr(w, http.StatusInternalServerError, err)
		}
		return
	}
	input := map[string]any{}
	if inst.ConfigJSON != "" {
		var cfg map[string]any
		if err := json.Unmarshal([]byte(inst.ConfigJSON), &cfg); err == nil {
			if in, ok := cfg["__input"].(map[string]any); ok {
				input = in
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "input": input})
}

func (s *Server) adminDeleteInstance(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	hard := r.URL.Query().Get("hard") == "1"
	if hard {
		s.userChangesInstance(r.Context(), id)
		if err := s.store.DeleteInstance(r.Context(), id); err != nil {
			_ = s.audit.Append(r.Context(), audit.Entry{Op: "instance.delete", Actor: "obachtctl", Target: id, Result: audit.ResultError, ErrorMessage: err.Error(), ParamsSummary: "hard=true"})
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "instance.delete", Actor: "obachtctl", Target: id, ParamsSummary: "hard=true"})
		if s.rec != nil {
			s.rec.Trigger()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
		return
	}
	// Announce the user change BEFORE reading the row: a template
	// auto-update write can then no longer land between our read and our
	// write (it would be overwritten with the stale row).
	s.userChangesInstance(r.Context(), id)
	inst, err := s.store.GetInstance(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, err)
		} else {
			writeErr(w, http.StatusInternalServerError, err)
		}
		return
	}
	inst.DesiredState = store.DesiredRemoved
	if err := s.store.UpsertInstance(r.Context(), *inst); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if s.rec != nil {
		s.rec.Trigger()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "marked_removed": id})
}

// adminSetInstanceState flips the desired_state of an existing
// instance to "stopped" or "installed" and triggers a reconcile.
//
// Lighter-weight than the full upsert path: callers don't need the
// template id / runtime / config, just the new state. Used by the
// "Stop" / "Start" buttons in the webapp.
func (s *Server) adminSetInstanceState(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		State string `json:"state"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	switch body.State {
	case string(store.DesiredInstalled), string(store.DesiredStopped):
	default:
		writeErr(w, http.StatusBadRequest, fmt.Errorf("state must be 'installed' or 'stopped', got %q", body.State))
		return
	}
	inst, err := s.store.GetInstance(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, err)
		} else {
			writeErr(w, http.StatusInternalServerError, err)
		}
		return
	}
	if string(inst.DesiredState) == body.State {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "state": body.State, "noop": true})
		return
	}
	// Announce the user change, then read the row again: a template
	// auto-update write that landed after the read above would otherwise
	// be overwritten with the stale row. After the announcement no
	// auto-update write can land any more.
	s.userChangesInstance(r.Context(), id)
	if inst, err = s.store.GetInstance(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, err)
		} else {
			writeErr(w, http.StatusInternalServerError, err)
		}
		return
	}
	inst.DesiredState = store.DesiredState(body.State)
	if err := s.store.UpsertInstance(r.Context(), *inst); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{
			Op: "instance.set_state", Actor: "obachtctl", Target: id,
			Result: audit.ResultError, ErrorMessage: err.Error(),
			ParamsSummary: "state=" + body.State,
		})
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{
		Op: "instance.set_state", Actor: "obachtctl", Target: id,
		ParamsSummary: "state=" + body.State,
	})
	if s.rec != nil {
		s.rec.Trigger()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "state": body.State})
}

func (s *Server) adminTriggerReconcile(w http.ResponseWriter, r *http.Request) {
	if s.rec == nil {
		writeErr(w, http.StatusServiceUnavailable, errors.New("reconciler not wired"))
		return
	}
	s.rec.Trigger()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "triggered": true})
}

func (s *Server) adminIssueSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.store.GetInstance(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	secret, err := s.store.CreateInstanceSecret(r.Context(), id)
	if err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "instance.secret.issue", Actor: "obachtctl", Target: id, Result: audit.ResultError, ErrorMessage: err.Error()})
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{Op: "instance.secret.issue", Actor: "obachtctl", Target: id, ParamsSummary: "secret rotated"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "instance_id": id, "secret": secret})
}

// --- ingress / domains ---

func (s *Server) adminListDomains(w http.ResponseWriter, r *http.Request) {
	domains, err := s.store.ListDomains(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	bindings, _ := s.store.ListBindings(r.Context())
	bindByDomain := map[string]store.IngressBinding{}
	for _, b := range bindings {
		bindByDomain[b.Domain] = b
	}
	out := make([]map[string]any, 0, len(domains))
	for _, d := range domains {
		m := map[string]any{
			"domain":          d.Domain,
			"desired_status":  d.DesiredStatus,
			"observed_status": d.ObservedStatus,
			"last_error":      d.LastError,
			"created_at":      d.CreatedAt.Unix(),
			"updated_at":      d.UpdatedAt.Unix(),
		}
		if !d.CertNotAfter.IsZero() {
			m["cert_not_after"] = d.CertNotAfter.Unix()
		}
		if d.BasicAuthUser != "" {
			// Username only — the hash stays in the DB.
			m["basic_auth_user"] = d.BasicAuthUser
		}
		if b, ok := bindByDomain[d.Domain]; ok {
			m["binding"] = map[string]any{
				"instance_id":  b.InstanceID,
				"service_name": b.ServiceName,
				"mode":         b.Mode,
				"path_prefix":  b.PathPrefix,
			}
		}
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, out)
}

type domainReq struct {
	Domain  string `json:"domain"`
	Desired string `json:"desired_status"`
}

func (s *Server) adminUpsertDomain(w http.ResponseWriter, r *http.Request) {
	var body domainReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.UpsertDomain(r.Context(), body.Domain, body.Desired); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "domain.upsert", Actor: "obachtctl", Target: body.Domain, Result: audit.ResultError, ErrorMessage: err.Error(), Params: map[string]any{"desired": body.Desired}})
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{Op: "domain.upsert", Actor: "obachtctl", Target: body.Domain, Params: map[string]any{"desired": body.Desired}, ParamsSummary: "desired=" + body.Desired})
	if s.ingress != nil {
		_ = s.ingress.Reload(r.Context())
	}
	if s.rec != nil {
		s.rec.Trigger()
	}
	s.nudgeIngressLoop()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": body.Domain})
}

func (s *Server) adminDeleteDomain(w http.ResponseWriter, r *http.Request) {
	d := r.PathValue("domain")
	if err := s.store.DeleteDomain(r.Context(), d); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "domain.delete", Actor: "obachtctl", Target: d, Result: audit.ResultError, ErrorMessage: err.Error()})
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{Op: "domain.delete", Actor: "obachtctl", Target: d})
	if s.rec != nil {
		s.rec.Trigger()
	}
	s.nudgeIngressLoop()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": d})
}

// adminSetDomainBasicAuth sets HTTP Basic Auth for a domain. The password is
// bcrypt-hashed immediately and never stored or audited in plaintext.
func (s *Server) adminSetDomainBasicAuth(w http.ResponseWriter, r *http.Request) {
	d := r.PathValue("domain")
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := basicauth.ValidateCredentials(body.Username, body.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	hash, err := basicauth.Hash(body.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if err := s.store.SetDomainBasicAuth(r.Context(), d, body.Username, hash); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "domain.set_basic_auth", Actor: "obachtctl", Target: d, Result: audit.ResultError, ErrorMessage: err.Error(), Params: map[string]any{"username": body.Username}})
		code := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{Op: "domain.set_basic_auth", Actor: "obachtctl", Target: d, Params: map[string]any{"username": body.Username}, ParamsSummary: "user=" + body.Username})
	// No ingress.Reload: it re-pushes the previously rendered Caddyfile and
	// cannot apply this change; the nudged ingress loop renders + reloads.
	s.nudgeIngressLoop()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": d, "username": body.Username})
}

func (s *Server) adminClearDomainBasicAuth(w http.ResponseWriter, r *http.Request) {
	d := r.PathValue("domain")
	if err := s.store.SetDomainBasicAuth(r.Context(), d, "", ""); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "domain.clear_basic_auth", Actor: "obachtctl", Target: d, Result: audit.ResultError, ErrorMessage: err.Error()})
		code := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{Op: "domain.clear_basic_auth", Actor: "obachtctl", Target: d})
	// No ingress.Reload — see adminSetDomainBasicAuth.
	s.nudgeIngressLoop()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": d, "cleared": true})
}

type bindingReq struct {
	Domain      string `json:"domain"`
	InstanceID  string `json:"instance_id"`
	ServiceName string `json:"service_name"`
	LocalPort   int    `json:"local_port"`
	Mode        string `json:"mode"`
	PathPrefix  string `json:"path_prefix"`
}

func (s *Server) adminUpsertBinding(w http.ResponseWriter, r *http.Request) {
	var body bindingReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.UpsertBinding(r.Context(), store.IngressBinding{
		Domain:      body.Domain,
		InstanceID:  body.InstanceID,
		ServiceName: body.ServiceName,
		LocalPort:   body.LocalPort,
		Mode:        body.Mode,
		PathPrefix:  body.PathPrefix,
	}); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "binding.upsert", Actor: "obachtctl", Target: body.Domain, Result: audit.ResultError, ErrorMessage: err.Error(), Params: map[string]any{"instance": body.InstanceID, "service": body.ServiceName, "local_port": body.LocalPort, "mode": body.Mode}})
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{Op: "binding.upsert", Actor: "obachtctl", Target: body.Domain, Params: map[string]any{"instance": body.InstanceID, "service": body.ServiceName, "local_port": body.LocalPort, "mode": body.Mode, "path_prefix": body.PathPrefix}, ParamsSummary: fmt.Sprintf("%s -> %s/%s", body.Domain, body.InstanceID, body.ServiceName)})
	if s.rec != nil {
		s.rec.Trigger()
	}
	s.nudgeIngressLoop()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": body.Domain})
}

func (s *Server) adminDeleteBinding(w http.ResponseWriter, r *http.Request) {
	d := r.PathValue("domain")
	if err := s.store.DeleteBinding(r.Context(), d); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "binding.delete", Actor: "obachtctl", Target: d, Result: audit.ResultError, ErrorMessage: err.Error()})
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{Op: "binding.delete", Actor: "obachtctl", Target: d})
	if s.rec != nil {
		s.rec.Trigger()
	}
	s.nudgeIngressLoop()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "unbound": d})
}

type serviceReq struct {
	InstanceID  string `json:"instance_id"`
	ServiceName string `json:"service_name"`
	TargetType  string `json:"target_type"`
	Target      string `json:"target"`
}

func (s *Server) adminUpsertService(w http.ResponseWriter, r *http.Request) {
	var body serviceReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.UpsertService(r.Context(), store.InstanceService{
		InstanceID:  body.InstanceID,
		ServiceName: body.ServiceName,
		TargetType:  body.TargetType,
		Target:      body.Target,
	}); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "service.upsert", Actor: "obachtctl", Target: body.InstanceID + "/" + body.ServiceName, Result: audit.ResultError, ErrorMessage: err.Error(), Params: map[string]any{"target_type": body.TargetType, "target": body.Target}})
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{Op: "service.upsert", Actor: "obachtctl", Target: body.InstanceID + "/" + body.ServiceName, Params: map[string]any{"target_type": body.TargetType, "target": body.Target}, ParamsSummary: body.TargetType + "=" + body.Target})
	if s.rec != nil {
		s.rec.Trigger()
	}
	s.nudgeIngressLoop()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) adminIngressReload(w http.ResponseWriter, r *http.Request) {
	if s.ingress == nil {
		writeErr(w, http.StatusServiceUnavailable, errors.New("ingress not enabled"))
		return
	}
	if err := s.ingress.Reload(r.Context()); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{Op: "ingress.reload", Actor: "obachtctl", Result: audit.ResultError, ErrorMessage: err.Error()})
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{Op: "ingress.reload", Actor: "obachtctl"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reloaded": true})
}

// --- template-auth handlers ---

func (s *Server) requireTemplateAuth(r *http.Request) (string, error) {
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(hdr, "Bearer ") {
		return "", errors.New("missing bearer token")
	}
	token := strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
	id, err := s.store.LookupInstanceBySecret(r.Context(), token)
	if err != nil {
		return "", errors.New("invalid token")
	}
	return id, nil
}

func (s *Server) templateSelf(w http.ResponseWriter, r *http.Request) {
	id, err := s.requireTemplateAuth(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err)
		return
	}
	inst, err := s.store.GetInstance(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, instanceToMap(inst))
}

type stateReq struct {
	State   string          `json:"state"`
	Payload json.RawMessage `json:"payload"`
}

func (s *Server) templateState(w http.ResponseWriter, r *http.Request) {
	id, err := s.requireTemplateAuth(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err)
		return
	}
	var body stateReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.store.SetObservedState(r.Context(), id, body.State, string(body.Payload)); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type eventReq struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

func (s *Server) templateEvent(w http.ResponseWriter, r *http.Request) {
	id, err := s.requireTemplateAuth(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err)
		return
	}
	var body eventReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	// For phase 1 events are only logged; phase 4 forwards them via WS to backend.
	s.log.Info("template event", "instance", id, "type", body.Type, "payload", string(body.Payload))
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

// --- helpers ---

func instanceToMap(i *store.Instance) map[string]any {
	m := map[string]any{
		"id":             i.ID,
		"template_id":    i.TemplateID,
		"runtime":        string(i.Runtime),
		"version":        i.Version,
		"desired_state":  string(i.DesiredState),
		"observed_state": i.ObservedState,
		"created_at":     i.CreatedAt.Unix(),
		"updated_at":     i.UpdatedAt.Unix(),
	}
	if !i.ObservedAt.IsZero() {
		m["observed_at"] = i.ObservedAt.Unix()
	}
	if i.ConfigJSON != "" {
		// S7: surface config but redact secret-looking env values.
		// `obachtctl instance get/list` is the operator's primary
		// debug surface and its output flows up an SSH session, so
		// we never want to spit raw `DB_PASSWORD` or `API_TOKEN`
		// values back even to the legitimate device owner. The
		// manifest-declared secrets[] list isn't persisted on the
		// agent yet (TODO: thread through from upsert payload), so
		// redaction is heuristic-only for now.
		m["config"] = redactInstanceConfig(json.RawMessage(i.ConfigJSON))
		m["sanitized"] = true
	}
	return m
}

// redactInstanceConfig parses the stored config JSON and replaces
// secret-looking env values with redact.Placeholder. On parse error
// it returns the original raw bytes so we never *fail* a list call
// because of a hand-edited config; the caller still sees `sanitized:
// true` so a reviewer can spot the case.
func redactInstanceConfig(raw json.RawMessage) any {
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return raw
	}
	envAny, ok := cfg["env"]
	if !ok {
		return cfg
	}
	switch v := envAny.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, val := range v {
			if redact.IsSecretKey(k) {
				out[k] = redact.Placeholder
			} else {
				out[k] = val
			}
		}
		cfg["env"] = out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			s, ok := e.(string)
			if !ok {
				out[i] = e
				continue
			}
			eq := strings.IndexByte(s, '=')
			if eq <= 0 {
				out[i] = s
				continue
			}
			k := s[:eq]
			if redact.IsSecretKey(k) {
				out[i] = k + "=" + redact.Placeholder
			} else {
				out[i] = s
			}
		}
		cfg["env"] = out
	}
	return cfg
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]any{"error": err.Error()})
}

// --- Phase S1: audit + system status ---

func (s *Server) adminAuditTail(w http.ResponseWriter, r *http.Request) {
	n := 50
	if v := r.URL.Query().Get("n"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 && parsed <= 1000 {
			n = parsed
		}
	}
	if s.audit == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	entries, err := s.audit.Tail(r.Context(), n)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) systemStatus(w http.ResponseWriter, r *http.Request) {
	settings, err := s.store.AllSystemSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	counters, err := store.AuditCounters(r.Context(), s.store)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	instances, _ := s.store.ListInstances(r.Context())
	domains, _ := s.store.ListDomains(r.Context())
	bindings, _ := s.store.ListBindings(r.Context())

	out := map[string]any{
		"agent_version":   s.version,
		"system_settings": settings,
		"power_mode":      settings["power_mode"] == "true",
		"security_mode":   settings["security_mode"],
		"counters": map[string]any{
			"instances": len(instances),
			"domains":   len(domains),
			"bindings":  len(bindings),
			"audit_ops": counters,
		},
		"audit_log_path": "", // populated by main.go via SetAudit; for now empty
		"now":            time.Now().Unix(),
	}
	writeJSON(w, http.StatusOK, out)
}

// --- Phase S3: system settings (power-mode toggle) ---

// adminSetSystemSetting writes a single key into the system_settings table.
// We restrict it to a small allow-list so a compromised actor with IPC
// access can't abuse it as a generic kv store.
func (s *Server) adminSetSystemSetting(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	allowed := map[string]bool{
		"power_mode":    true,
		"security_mode": true,
	}
	if !allowed[body.Key] {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("setting %q is not writable", body.Key))
		return
	}
	if err := s.store.SetSystemSetting(r.Context(), body.Key, body.Value); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{
			Op:            "system.setting.set",
			Actor:         "obachtctl",
			Target:        body.Key,
			Result:        audit.ResultError,
			ParamsSummary: "value=" + body.Value,
			Params:        map[string]any{"key": body.Key, "value": body.Value},
			ErrorMessage:  err.Error(),
		})
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{
		Op:            "system.setting.set",
		Actor:         "obachtctl",
		Target:        body.Key,
		Result:        audit.ResultOK,
		ParamsSummary: "value=" + body.Value,
		Params:        map[string]any{"key": body.Key, "value": body.Value},
	})
	// Re-register so setting-gated capabilities (runtime.system ↔
	// power_mode) flip on the backend without an agent restart.
	s.notifySystemSettingChanged(body.Key)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "key": body.Key, "value": body.Value})
}

// --- agent auto-update (contract C6) ---

// adminSetUpdatePolicy sets update.agent / update.templates (auto|manual)
// and update.ring (stable|canary). "unset" cannot be written back.
func (s *Server) adminSetUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	change, err := autoupdate.ParseLocalPolicyParams(raw)
	if err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{
			Op:           "system.update_policy.set",
			Actor:        "obachtctl",
			Result:       audit.ResultDenied,
			ErrorMessage: err.Error(),
		})
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	params := map[string]any{"source": "local"}
	if change.Agent != "" {
		params["agent"] = change.Agent
	}
	if change.Templates != "" {
		params["templates"] = change.Templates
	}
	if change.Ring != "" {
		params["ring"] = change.Ring
	}
	if err := autoupdate.ApplyPolicy(r.Context(), s.store, change); err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{
			Op:            "system.update_policy.set",
			Actor:         "obachtctl",
			Result:        audit.ResultError,
			ParamsSummary: change.Summary(),
			Params:        params,
			ErrorMessage:  err.Error(),
		})
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{
		Op:            "system.update_policy.set",
		Actor:         "obachtctl",
		Result:        audit.ResultOK,
		ParamsSummary: change.Summary(),
		Params:        params,
	})
	if s.updates != nil {
		s.updates.PolicyChanged()
	}
	p := autoupdate.ReadPolicies(r.Context(), s.store)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agent": p.Agent, "templates": p.Templates, "ring": p.Ring})
}

// updateStatusOut is the body of GET /v1/admin/system/update-status: the
// C7/T6 device object (exactly payload.system.update) plus the per-instance
// T6 `update` objects keyed by instance id (empty object when none).
type updateStatusOut struct {
	autoupdate.Status
	Instances map[string]*autoupdate.InstanceUpdateStatus `json:"instances"`
}

// adminUpdateStatus returns the C7/T6 status objects.
func (s *Server) adminUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeErr(w, http.StatusServiceUnavailable, errors.New("auto-update not configured"))
		return
	}
	out := updateStatusOut{Status: s.updates.Status(r.Context())}
	if insts, err := s.store.ListInstances(r.Context()); err == nil {
		out.Instances = s.updates.InstanceUpdates(r.Context(), insts)
	}
	if out.Instances == nil {
		out.Instances = map[string]*autoupdate.InstanceUpdateStatus{}
	}
	writeJSON(w, http.StatusOK, out)
}

// adminSetInstanceUpdatePolicy sets the per-instance template auto-update
// override (contract T5): body {"auto_update": "inherit"|"off"}, unknown
// fields rejected, the instance must exist.
func (s *Server) adminSetInstanceUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	value, err := autoupdate.ParseLocalInstancePolicyParams(raw)
	if err == nil && id == "" {
		err = errors.New("instance id is required")
	}
	if err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{
			Op:           "instance.update_policy.set",
			Actor:        "obachtctl",
			Target:       id,
			Result:       audit.ResultDenied,
			ErrorMessage: err.Error(),
		})
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if s.updates != nil {
		err = s.updates.SetInstanceAutoUpdate(r.Context(), id, value)
	} else {
		err = s.store.SetInstanceAutoUpdate(r.Context(), id, value)
	}
	params := map[string]any{"instance_id": id, "auto_update": value, "source": "local"}
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			code = http.StatusNotFound
		}
		_ = s.audit.Append(r.Context(), audit.Entry{
			Op:            "instance.update_policy.set",
			Actor:         "obachtctl",
			Target:        id,
			Result:        audit.ResultError,
			ParamsSummary: "auto_update=" + value,
			Params:        params,
			ErrorMessage:  err.Error(),
		})
		writeErr(w, code, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{
		Op:            "instance.update_policy.set",
		Actor:         "obachtctl",
		Target:        id,
		Result:        audit.ResultOK,
		ParamsSummary: "auto_update=" + value,
		Params:        params,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "auto_update": value})
}

// adminCheckUpdates asks the scheduler for an immediate check. It does not
// bypass the wait or any other install condition.
func (s *Server) adminCheckUpdates(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeErr(w, http.StatusServiceUnavailable, errors.New("auto-update not configured"))
		return
	}
	if err := s.updates.CheckNow(); err != nil {
		writeErr(w, http.StatusConflict, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{
		Op:     "system.update.check",
		Actor:  "obachtctl",
		Result: audit.ResultOK,
	})
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "queued": true})
}

// --- signed-mutation user-key trust store ---

func (s *Server) requireUserKeysDir(w http.ResponseWriter) bool {
	if s.userKeysDir == "" {
		writeErr(w, http.StatusServiceUnavailable, errors.New("user-keys store not configured"))
		return false
	}
	return true
}

func (s *Server) adminListUserKeys(w http.ResponseWriter, r *http.Request) {
	if !s.requireUserKeysDir(w) {
		return
	}
	keys, problems := signedmut.LoadUserKeys(s.userKeysDir)
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, map[string]any{"label": k.Label, "fingerprint": k.Fingerprint()})
	}
	resp := map[string]any{"keys": out, "count": len(keys)}
	if len(problems) > 0 {
		msgs := make([]string, 0, len(problems))
		for _, p := range problems {
			msgs = append(msgs, p.Error())
		}
		resp["problems"] = msgs
	}
	writeJSON(w, http.StatusOK, resp)
}

// adminPinUserKey adds one OpenSSH ed25519 public key to the trust store
// and hot-reloads the verifier so the signed-mutation capability flips
// without a restart. Idempotent per key.
func (s *Server) adminPinUserKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireUserKeysDir(w) {
		return
	}
	var body struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	key, created, err := signedmut.PinUserKey(s.userKeysDir, body.PublicKey)
	if err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{
			Op:           "security.user_key.pinned",
			Actor:        "obachtctl",
			Result:       audit.ResultError,
			ErrorMessage: err.Error(),
		})
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{
		Op:            "security.user_key.pinned",
		Actor:         "obachtctl",
		Target:        key.Fingerprint(),
		Result:        audit.ResultOK,
		ParamsSummary: "label=" + key.Label,
		Params:        map[string]any{"label": key.Label, "fingerprint": key.Fingerprint(), "created": created},
	})
	count, reloaded := s.notifyUserKeysChanged()
	if !reloaded {
		keys, _ := signedmut.LoadUserKeys(s.userKeysDir)
		count = len(keys)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"created":     created,
		"label":       key.Label,
		"fingerprint": key.Fingerprint(),
		"keyCount":    count,
		// Without a backend connection the reload is deferred to the next
		// agent start; the pin itself is durable either way.
		"reloaded": reloaded,
	})
}

// adminUnpinUserKey removes all pins matching a fingerprint and hot-reloads
// the verifier. With zero keys left the agent stops advertising the
// signed-mutation capability on the re-register.
func (s *Server) adminUnpinUserKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireUserKeysDir(w) {
		return
	}
	var body struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	removed, err := signedmut.UnpinUserKey(s.userKeysDir, body.Fingerprint)
	if err != nil {
		_ = s.audit.Append(r.Context(), audit.Entry{
			Op:           "security.user_key.unpinned",
			Actor:        "obachtctl",
			Target:       body.Fingerprint,
			Result:       audit.ResultError,
			ErrorMessage: err.Error(),
		})
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	_ = s.audit.Append(r.Context(), audit.Entry{
		Op:            "security.user_key.unpinned",
		Actor:         "obachtctl",
		Target:        body.Fingerprint,
		Result:        audit.ResultOK,
		ParamsSummary: fmt.Sprintf("removed=%d", removed),
		Params:        map[string]any{"fingerprint": body.Fingerprint, "removed": removed},
	})
	count, reloaded := s.notifyUserKeysChanged()
	if !reloaded {
		keys, _ := signedmut.LoadUserKeys(s.userKeysDir)
		count = len(keys)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "removed": removed, "keyCount": count, "reloaded": reloaded,
	})
}

// adminListSystemdServices returns the filtered list of admin-installed
// systemd units (.service) on the host. Read-only — see runtime/system
// services.go for the filter rules.
//
// SECURITY: this endpoint is intentionally not under any auth other than
// the unix-socket FS perms (mode 0660, group `obacht`). It returns no
// secrets — only unit names + lifecycle state — so a compromised template
// container that tricks its way into the admin socket sees public-ish info.
func (s *Server) adminListSystemdServices(w http.ResponseWriter, r *http.Request) {
	svcs, err := system.ListCustomServices(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": svcs})
}

// adminInstanceLogs returns docker logs for a specific service of a
// compose-runtime instance, OR the single managed container of a
// container-runtime instance. Pure read-only; no auth beyond socket FS
// perms (same trust model as adminListSystemdServices).
//
// Query:
//   - service:  optional. compose service name (e.g. "ollama"). Required
//     for compose instances; ignored for container instances. Validated
//     against `^[a-zA-Z0-9_-]+$` to keep shell-injection out of reach.
//   - tail:     optional, default 200, max 5000.
//
// We pick the container by listing all containers labelled
// com.docker.compose.project=obacht-<id> and matching service label —
// this avoids guessing the "-1" suffix and works for replicated services
// even though we never set replicas > 1 today.
func (s *Server) adminInstanceLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("instance id required"))
		return
	}
	// Validate id — instance ids are alphanumeric + dash already, but
	// be paranoid.
	if !isSafeArg(id) {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid instance id"))
		return
	}
	service := r.URL.Query().Get("service")
	if service != "" && !isSafeArg(service) {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid service name"))
		return
	}
	tail := 200
	if t := r.URL.Query().Get("tail"); t != "" {
		if n, err := strconv.Atoi(t); err == nil {
			if n < 1 {
				n = 1
			}
			if n > 5000 {
				n = 5000
			}
			tail = n
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	project := "obacht-" + id

	// Resolve container name. Filter by compose project (always set by
	// our compose runtime) and, when given, by service label.
	psArgs := []string{
		"ps", "-a",
		"--filter", "label=com.docker.compose.project=" + project,
		"--format", "{{.Names}}|{{.Label \"com.docker.compose.service\"}}",
	}
	out, err := exec.CommandContext(ctx, "docker", psArgs...).Output()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("docker ps: %w", err))
		return
	}
	type entry struct{ name, svc string }
	var matches []entry
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			continue
		}
		if service != "" && parts[1] != service {
			continue
		}
		matches = append(matches, entry{name: parts[0], svc: parts[1]})
	}
	// Fall back to container-runtime naming (single container, name is
	// "obacht-<id>") if nothing matched the compose project.
	if len(matches) == 0 && service == "" {
		fallback := "obacht-" + id
		out2, err2 := exec.CommandContext(ctx, "docker", "ps", "-a",
			"--filter", "name=^"+fallback+"$",
			"--format", "{{.Names}}").Output()
		if err2 == nil {
			if name := strings.TrimSpace(string(out2)); name != "" {
				matches = append(matches, entry{name: name, svc: ""})
			}
		}
	}
	if len(matches) == 0 {
		writeErr(w, http.StatusNotFound, fmt.Errorf("no container found for instance %q service %q", id, service))
		return
	}
	// Always log the FIRST match (we don't have replicated services).
	container := matches[0].name

	logsArgs := []string{"logs", "--tail", strconv.Itoa(tail), "--timestamps", container}
	logsOut, err := exec.CommandContext(ctx, "docker", logsArgs...).CombinedOutput()
	if err != nil && len(logsOut) == 0 {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("docker logs: %w", err))
		return
	}

	// Build a small list of available services so the UI can populate a
	// service-picker without a second roundtrip.
	services := make([]string, 0, len(matches))
	seen := map[string]bool{}
	if service == "" {
		// Re-query without service filter to enumerate all.
		out3, _ := exec.CommandContext(ctx, "docker", "ps", "-a",
			"--filter", "label=com.docker.compose.project="+project,
			"--format", "{{.Label \"com.docker.compose.service\"}}").Output()
		for _, l := range strings.Split(strings.TrimSpace(string(out3)), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || seen[l] {
				continue
			}
			seen[l] = true
			services = append(services, l)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"instance":  id,
		"service":   service,
		"container": container,
		"tail":      tail,
		"logs":      string(logsOut),
		"services":  services,
	})
}

// isSafeArg ensures the value is non-empty and matches the
// alphanumeric+dash+underscore pattern. Used as an extra guardrail
// before passing to docker CLI args (which already only takes them as
// argv elements, not via shell, so injection is structurally
// impossible — but better explicit than implicit).
func isSafeArg(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z') &&
			!(c >= 'A' && c <= 'Z') &&
			!(c >= '0' && c <= '9') &&
			c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}
