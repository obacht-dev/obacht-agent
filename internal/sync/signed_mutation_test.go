package sync

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aead.dev/minisign"

	"github.com/obacht-dev/obacht-agent/internal/api"
	"github.com/obacht-dev/obacht-agent/internal/audit"
	"github.com/obacht-dev/obacht-agent/internal/signedmut"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

// signWithTestTrust generates a minisign keypair, drops the pubkey into a
// temp trust dir, points OBACHT_TRUST_DIR at it, and returns the manifest
// bytes + signature so manifest.Verify (embedded keys + trust.d) accepts
// it. Lets us exercise the post-verify gating + materialise path without
// the prod registry private key.
func signWithTestTrust(t *testing.T, manifestBytes []byte) (b64Manifest, b64Sig string) {
	t.Helper()
	pub, priv, err := minisign.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("genkey: %v", err)
	}
	sig := minisign.Sign(priv, manifestBytes)
	pubText, err := pub.MarshalText()
	if err != nil {
		t.Fatalf("marshal pub: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test.pub"), pubText, 0o600); err != nil {
		t.Fatalf("write pub: %v", err)
	}
	t.Setenv("OBACHT_TRUST_DIR", dir)
	return base64.StdEncoding.EncodeToString(manifestBytes),
		base64.StdEncoding.EncodeToString(sig)
}

func newDispatchSyncer(t *testing.T) (*Syncer, *store.Store, *triggerSpy) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "agent.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	w, err := audit.New(st, filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	t.Cleanup(func() { w.Close() })
	client := api.New("", "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	spy := &triggerSpy{}
	s := New(client, st, spy, "dev-1", "test", slog.New(slog.NewTextHandler(io.Discard, nil)), w)
	return s, st, spy
}

func mutation(t *testing.T, op string, params map[string]any) *signedmut.Mutation {
	t.Helper()
	raw, _ := json.Marshal(params)
	return &signedmut.Mutation{V: 1, DeviceID: "dev-1", Op: op, Params: raw, Nonce: "n"}
}

func TestDispatchInstanceUpsertContainer(t *testing.T) {
	s, st, spy := newDispatchSyncer(t)
	manifestBytes := []byte(containerTestManifest)
	mb64, sb64 := signWithTestTrust(t, manifestBytes)

	err := s.dispatchSignedMutation(context.Background(), mutation(t, "instance.upsert", map[string]any{
		"instance_id":      "inst-1",
		"template_id":      "whoami",
		"user_config":      map[string]any{"name": "blog"},
		"manifest_b64":     mb64,
		"manifest_sig_b64": sb64,
	}))
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if spy.count != 1 {
		t.Errorf("reconcile should be triggered once, got %d", spy.count)
	}
	inst, err := st.GetInstance(context.Background(), "inst-1")
	if err != nil {
		t.Fatalf("instance not stored: %v", err)
	}
	if inst.Runtime != store.RuntimeContainer || inst.Version != "1.2.3" {
		t.Errorf("stored wrong: runtime=%s version=%s", inst.Runtime, inst.Version)
	}
	if inst.DesiredState != store.DesiredInstalled {
		t.Errorf("desired state: %s", inst.DesiredState)
	}
}

// The stored version comes from the verified manifest; a stale or forged
// client `version` label is ignored, not an error.
func TestDispatchInstanceUpsertIgnoresClientVersion(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	mb64, sb64 := signWithTestTrust(t, []byte(containerTestManifest))
	err := s.dispatchSignedMutation(context.Background(), mutation(t, "instance.upsert", map[string]any{
		"instance_id":      "inst-1",
		"template_id":      "whoami",
		"version":          "9.9.9",
		"user_config":      map[string]any{"name": "blog"},
		"manifest_b64":     mb64,
		"manifest_sig_b64": sb64,
	}))
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	inst, err := st.GetInstance(context.Background(), "inst-1")
	if err != nil {
		t.Fatal(err)
	}
	if inst.Version != "1.2.3" {
		t.Fatalf("stored version = %q, want metadata.version 1.2.3", inst.Version)
	}
}

// A validly signed manifest of another template must not install under
// this template id.
func TestDispatchInstanceUpsertRejectsWrongTemplate(t *testing.T) {
	s, st, spy := newDispatchSyncer(t)
	mb64, sb64 := signWithTestTrust(t, []byte(containerTestManifest)) // metadata.name: whoami
	err := s.dispatchSignedMutation(context.Background(), mutation(t, "instance.upsert", map[string]any{
		"instance_id":      "inst-1",
		"template_id":      "vaultwarden",
		"user_config":      map[string]any{"name": "blog"},
		"manifest_b64":     mb64,
		"manifest_sig_b64": sb64,
	}))
	if err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("wrong-template manifest must be rejected, got %v", err)
	}
	if spy.count != 0 {
		t.Error("no reconcile on rejection")
	}
	if _, err := st.GetInstance(context.Background(), "inst-1"); err == nil {
		t.Fatal("rejected upsert stored an instance")
	}
}

// A manifest needing a newer spec revision or a newer agent is refused;
// a non-release agent build ("test" here) skips the agent check only.
func TestDispatchInstanceUpsertEnforcesRequirements(t *testing.T) {
	cases := []struct {
		name, extra, agent string
		wantErr            string
	}{
		{"spec too new", "  minSpecVersion: \"v2.11\"\n", "test", "needs spec v2.11"},
		{"spec ok numeric", "  minSpecVersion: \"v2.10\"\n", "test", ""},
		{"spec older", "  minSpecVersion: \"v2.9\"\n", "test", ""},
		{"agent too old", "  minAgentVersion: \"0.9.0\"\n", "0.8.5", "needs agent 0.9.0"},
		{"agent ok numeric", "  minAgentVersion: \"0.9.0\"\n", "0.10.0", ""},
		{"agent dev skips", "  minAgentVersion: \"9.0.0\"\n", "dev", ""},
		{"agent mac skips", "  minAgentVersion: \"9.0.0\"\n", "mac-abc1234", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, _, _ := newDispatchSyncer(t)
			s.agentVersion = c.agent
			m := strings.Replace(containerTestManifest, "spec:\n", "spec:\n"+c.extra, 1)
			mb64, sb64 := signWithTestTrust(t, []byte(m))
			err := s.dispatchSignedMutation(context.Background(), mutation(t, "instance.upsert", map[string]any{
				"instance_id":      "inst-1",
				"template_id":      "whoami",
				"user_config":      map[string]any{"name": "blog"},
				"manifest_b64":     mb64,
				"manifest_sig_b64": sb64,
			}))
			if c.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("err = %v, want containing %q", err, c.wantErr)
			}
		})
	}
}

func TestDispatchInstanceUpsertRejectsUnsigned(t *testing.T) {
	s, _, spy := newDispatchSyncer(t)
	err := s.dispatchSignedMutation(context.Background(), mutation(t, "instance.upsert", map[string]any{
		"instance_id": "inst-1",
		"template_id": "whoami",
	}))
	if err == nil {
		t.Fatal("unsigned instance.upsert must be rejected")
	}
	if spy.count != 0 {
		t.Error("no reconcile on rejection")
	}
}

func TestDispatchInstanceUpsertRejectsBadSignature(t *testing.T) {
	s, _, _ := newDispatchSyncer(t)
	manifestBytes := []byte(containerTestManifest)
	mb64, sb64 := signWithTestTrust(t, manifestBytes)
	// Tamper the manifest after signing: same sig, different bytes.
	tampered := base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(containerTestManifest, "traefik/whoami:latest", "evil/miner:latest")))
	err := s.dispatchSignedMutation(context.Background(), mutation(t, "instance.upsert", map[string]any{
		"instance_id":      "inst-1",
		"template_id":      "whoami",
		"manifest_b64":     tampered,
		"manifest_sig_b64": sb64,
	}))
	if err == nil {
		t.Fatal("tampered manifest must be rejected")
	}
	_ = mb64
}

func TestDispatchInstanceUpsertRejectsSystemRuntime(t *testing.T) {
	s, _, _ := newDispatchSyncer(t)
	sysManifest := []byte(`apiVersion: obacht.dev/v2
metadata:
  name: foo
  version: "1.0.0"
spec:
  runtime:
    type: system
    system:
      unitName: foo.service
`)
	mb64, sb64 := signWithTestTrust(t, sysManifest)
	err := s.dispatchSignedMutation(context.Background(), mutation(t, "instance.upsert", map[string]any{
		"instance_id":      "inst-1",
		"template_id":      "foo",
		"manifest_b64":     mb64,
		"manifest_sig_b64": sb64,
	}))
	if err == nil || !strings.Contains(err.Error(), "system-runtime") {
		t.Fatalf("system-runtime template must be rejected, got %v", err)
	}
}

func TestDispatchInstanceSetStateAndDelete(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	ctx := context.Background()
	// seed an instance
	if err := st.UpsertInstance(ctx, store.Instance{
		ID: "inst-1", TemplateID: "whoami", Runtime: store.RuntimeContainer,
		Version: "1.0.0", DesiredState: store.DesiredInstalled,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.dispatchSignedMutation(ctx, mutation(t, "instance.set_state", map[string]any{
		"instance_id": "inst-1", "desired_state": "stopped",
	})); err != nil {
		t.Fatalf("set_state: %v", err)
	}
	inst, _ := st.GetInstance(ctx, "inst-1")
	if inst.DesiredState != store.DesiredStopped {
		t.Errorf("state not stopped: %s", inst.DesiredState)
	}
	if err := s.dispatchSignedMutation(ctx, mutation(t, "instance.delete", map[string]any{
		"instance_id": "inst-1",
	})); err != nil {
		t.Fatalf("delete: %v", err)
	}
	inst, _ = st.GetInstance(ctx, "inst-1")
	if inst.DesiredState != store.DesiredRemoved {
		t.Errorf("state not removed: %s", inst.DesiredState)
	}
}

func TestDispatchBindingUpsertDelete(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	ctx := context.Background()
	// Bindings FK domain + instance — both exist in the real flow (domain
	// claimed, instance installed) before a bind. Seed them.
	if err := st.UpsertDomain(ctx, "blog.example.com", store.DomainStatusReady); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInstance(ctx, store.Instance{
		ID: "inst-1", TemplateID: "whoami", Runtime: store.RuntimeContainer,
		Version: "1.0.0", DesiredState: store.DesiredInstalled,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.dispatchSignedMutation(ctx, mutation(t, "binding.upsert", map[string]any{
		"domain": "blog.example.com", "instance_id": "inst-1", "service": "web",
	})); err != nil {
		t.Fatalf("binding.upsert: %v", err)
	}
	binds, _ := st.ListBindings(ctx)
	if len(binds) != 1 || binds[0].Domain != "blog.example.com" {
		t.Fatalf("binding not stored: %#v", binds)
	}
	if err := s.dispatchSignedMutation(ctx, mutation(t, "binding.delete", map[string]any{
		"domain": "blog.example.com",
	})); err != nil {
		t.Fatalf("binding.delete: %v", err)
	}
	binds, _ = st.ListBindings(ctx)
	if len(binds) != 0 {
		t.Errorf("binding not deleted: %#v", binds)
	}
}

// Redirect bindings: a valid target is normalised and stored; switching the
// domain to an instance afterwards clears the redirect; invalid targets and
// mixed targets are rejected before anything is stored.
func TestDispatchBindingUpsertRedirect(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	ctx := context.Background()
	if err := st.UpsertDomain(ctx, "alt.example.com", store.DomainStatusReady); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInstance(ctx, store.Instance{
		ID: "inst-1", TemplateID: "whoami", Runtime: store.RuntimeContainer,
		Version: "1.0.0", DesiredState: store.DesiredInstalled,
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.dispatchSignedMutation(ctx, mutation(t, "binding.upsert", map[string]any{
		"domain": "alt.example.com", "redirect_url": "HTTPS://Neu.Example.org/", "redirect_preserve_path": true,
	})); err != nil {
		t.Fatalf("binding.upsert redirect: %v", err)
	}
	binds, _ := st.ListBindings(ctx)
	if len(binds) != 1 || binds[0].RedirectURL != "https://neu.example.org/" || !binds[0].RedirectPreservePath {
		t.Fatalf("redirect not stored normalised: %#v", binds)
	}

	// Switch to an instance: the redirect columns must be cleared.
	if err := s.dispatchSignedMutation(ctx, mutation(t, "binding.upsert", map[string]any{
		"domain": "alt.example.com", "instance_id": "inst-1", "service": "web",
	})); err != nil {
		t.Fatalf("binding.upsert instance: %v", err)
	}
	binds, _ = st.ListBindings(ctx)
	if len(binds) != 1 || binds[0].RedirectURL != "" || binds[0].RedirectPreservePath || binds[0].InstanceID != "inst-1" {
		t.Fatalf("stale redirect after rebind: %#v", binds)
	}

	bad := []map[string]any{
		{"domain": "alt.example.com", "redirect_url": "https://x.de/{env.HOME}"},
		{"domain": "alt.example.com", "redirect_url": "javascript:alert(1)"},
		{"domain": "alt.example.com", "redirect_url": "https://alt.example.com/loop"},
		{"domain": "alt.example.com", "redirect_url": "https://x.de/?q=1", "redirect_preserve_path": true},
		{"domain": "alt.example.com", "redirect_url": "https://x.de/", "local_port": 8080},
		{"domain": "alt.example.com", "redirect_url": "https://x.de/", "instance_id": "inst-1", "service": "web"},
	}
	for _, p := range bad {
		if err := s.dispatchSignedMutation(ctx, mutation(t, "binding.upsert", p)); err == nil {
			t.Errorf("binding.upsert %v: want error", p)
		}
	}
	binds, _ = st.ListBindings(ctx)
	if len(binds) != 1 || binds[0].InstanceID != "inst-1" || binds[0].RedirectURL != "" {
		t.Errorf("rejected upserts must not change the binding: %#v", binds)
	}
}

func TestDispatchDomainSetBasicAuth(t *testing.T) {
	s, st, _ := newDispatchSyncer(t)
	ctx := context.Background()
	if err := st.UpsertDomain(ctx, "auth.example.com", store.DomainStatusReady); err != nil {
		t.Fatal(err)
	}

	if err := s.dispatchSignedMutation(ctx, mutation(t, "domain.set_basic_auth", map[string]any{
		"domain": "auth.example.com", "username": "admin", "password": "supersecret",
	})); err != nil {
		t.Fatalf("domain.set_basic_auth: %v", err)
	}
	d, err := st.GetDomain(ctx, "auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if d.BasicAuthUser != "admin" || !strings.HasPrefix(d.BasicAuthHash, "$2") {
		t.Fatalf("credentials not stored as bcrypt: %#v", d)
	}
	if strings.Contains(d.BasicAuthHash, "supersecret") {
		t.Fatal("plaintext password stored")
	}

	// Weak/invalid inputs are rejected.
	if err := s.dispatchSignedMutation(ctx, mutation(t, "domain.set_basic_auth", map[string]any{
		"domain": "auth.example.com", "username": "admin", "password": "short",
	})); err == nil {
		t.Fatal("short password must be rejected")
	}
	if err := s.dispatchSignedMutation(ctx, mutation(t, "domain.set_basic_auth", map[string]any{
		"domain": "auth.example.com", "username": "bad user", "password": "supersecret",
	})); err == nil {
		t.Fatal("username with whitespace must be rejected")
	}
	// Unknown domain errors.
	if err := s.dispatchSignedMutation(ctx, mutation(t, "domain.set_basic_auth", map[string]any{
		"domain": "nope.example.com", "username": "admin", "password": "supersecret",
	})); err == nil {
		t.Fatal("unknown domain must be rejected")
	}

	// Clear removes the credentials.
	if err := s.dispatchSignedMutation(ctx, mutation(t, "domain.set_basic_auth", map[string]any{
		"domain": "auth.example.com", "clear": true,
	})); err != nil {
		t.Fatalf("clear: %v", err)
	}
	d, _ = st.GetDomain(ctx, "auth.example.com")
	if d.BasicAuthUser != "" || d.BasicAuthHash != "" {
		t.Fatalf("credentials not cleared: %#v", d)
	}
}

const containerTestManifest = `apiVersion: obacht.dev/v2
kind: TemplateManifest
metadata:
  name: whoami
  version: "1.2.3"
spec:
  runtime:
    type: container
    container:
      image: traefik/whoami:latest
      cmd: ["--name=${cfg.name}"]
  services:
    - name: web
      targetPort: 80
  configSchema:
    - key: name
      type: text
      default: hello
`
