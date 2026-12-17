// Package container is a small Docker driver that talks to the engine over
// its unix socket REST API. We avoid the official Go SDK on purpose: the SDK
// pulls a very large dep tree which is overkill for our needs (run/stop/list/
// remove labelled containers).
//
// Every container we manage is labelled with:
//
//	obacht.managed=1
//	obacht.instance.id=<instance id>
//	obacht.template.id=<template id>
//	obacht.config.hash=<sha256 of normalised spec>
//
// The hash lets the reconciler decide whether an existing container matches
// the desired spec or needs to be replaced.
package container

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/diskcheck"
	"github.com/obacht-dev/obacht-agent/internal/progress"
	"github.com/obacht-dev/obacht-agent/internal/readiness"
)

// obachtDataRoot is the agent's on-disk data root. On a Pi the Docker image
// store lives on the same filesystem, so a statfs here reflects the space a
// pull will consume. Used only for the pre-pull disk-space guard.
const obachtDataRoot = "/var/lib/obacht"

// DefaultSocketPath returns the canonical Docker socket path for the host OS.
func DefaultSocketPath() string {
	if runtime.GOOS == "darwin" {
		// Mac users typically use Docker Desktop, which symlinks to /var/run/docker.sock.
		return "/var/run/docker.sock"
	}
	return "/var/run/docker.sock"
}

// Driver wraps a Docker engine REST client.
type Driver struct {
	socket  string
	http    *http.Client
	pullCli *http.Client // long-running, no overall timeout (image pulls)
	log     *slog.Logger

	// prog receives transient pull/create/start progress for UX feedback.
	// Never persisted (see internal/progress). Defaults to a no-op.
	prog progress.Reporter

	// keepImage, when set, is asked before Apply reclaims the image of a
	// replaced container. Returning true means "keep it, I took note": the
	// template auto-update holds the previous version's images until its
	// health gate passed, so a rollback finds them on disk. nil = reclaim at
	// once (every user-triggered update).
	keepImage func(instanceID, imageID string) bool
}

// New returns a Driver pointing at the given unix socket path.
func New(socketPath string) *Driver {
	if socketPath == "" {
		socketPath = DefaultSocketPath()
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Driver{
		socket:  socketPath,
		http:    &http.Client{Transport: tr, Timeout: 30 * time.Second},
		pullCli: &http.Client{Transport: tr}, // image pulls can legitimately take minutes on arm/v7
		log:     slog.Default().With("component", "docker"),
		prog:    progress.Nop{},
	}
}

// HTTP exposes the underlying HTTP client (talks to the docker unix socket).
// Other packages (e.g. ingress) use this to make ad-hoc requests against the
// Docker REST API without re-implementing the unix-socket dialler.
func (d *Driver) HTTP() *http.Client { return d.http }

// doWithRetry issues an idempotent request, retrying once on a transient
// transport error. On the Mac, dockerd lives in a VM behind a vsock bridge
// that occasionally drops a single connection (EOF / connection refused)
// then recovers; a one-shot retry hides that blip so callers (e.g. the
// reconciler's List) don't see spurious failures. Only use for body-less,
// idempotent requests (GETs).
func (d *Driver) doWithRetry(req *http.Request) (*http.Response, error) {
	resp, err := d.http.Do(req)
	if err == nil || !isTransientNetErr(err) {
		return resp, err
	}
	time.Sleep(150 * time.Millisecond)
	return d.http.Do(req.Clone(req.Context()))
}

func isTransientNetErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "EOF") ||
		strings.Contains(s, "connection refused") ||
		strings.Contains(s, "connection reset") ||
		strings.Contains(s, "broken pipe")
}

// PullImage pulls an image if it is not already present locally.
func (d *Driver) PullImage(ctx context.Context, image string) error {
	return d.pullIfMissing(ctx, "", image, 0)
}

// PullImageFor is PullImage with progress attribution to an instance, used
// by the compose driver's pre-pull so bundle installs report pull percent.
func (d *Driver) PullImageFor(ctx context.Context, instanceID, image string) error {
	// minBytes 0: the compose driver already ran the template-aware disk
	// preflight against its own spec before pre-pulling; here only the
	// agent floor applies.
	return d.pullIfMissing(ctx, instanceID, image, 0)
}

// PullImageMin is PullImageFor with the template's free-disk requirement
// (MiB, 0 = agent floor only). The template auto-update uses it to pull a new
// version's image while the old container keeps running; a low disk comes
// back as an error matching diskcheck.ErrInsufficientSpace.
func (d *Driver) PullImageMin(ctx context.Context, instanceID, image string, minDiskMb int64) error {
	return d.pullIfMissing(ctx, instanceID, image, diskcheck.MiB(minDiskMb))
}

// SetProgress wires a progress sink. Must be wired before concurrent use of
// the driver starts (main.go wires it before the reconciler runs).
func (d *Driver) SetProgress(p progress.Reporter) { d.prog = progress.OrNop(p) }

// SetImageKeeper wires the hook Apply asks before it reclaims the image of a
// replaced container (see Driver.keepImage). Wire before the reconciler runs.
func (d *Driver) SetImageKeeper(fn func(instanceID, imageID string) bool) { d.keepImage = fn }

// RemoveImage best-effort deletes an image by id (not forced: an image a
// container still uses is kept). Used to reclaim images held back during a
// template auto-update.
func (d *Driver) RemoveImage(ctx context.Context, imageID string) { d.removeImageByID(ctx, imageID) }

// Ping verifies that the Docker daemon is reachable.
func (d *Driver) Ping(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/_ping", nil)
	resp, err := d.http.Do(req)
	if err != nil {
		return fmt.Errorf("docker ping: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("docker ping: unexpected status %d", resp.StatusCode)
	}
	return nil
}

// Spec is the minimal description of a single container we know how to run.
// Stored per-instance as JSON in instances.config_json.
type Spec struct {
	Image    string            `json:"image"`
	Env      map[string]string `json:"env,omitempty"`
	Ports    []PortMap         `json:"ports,omitempty"`
	Volumes  []VolumeMount     `json:"volumes,omitempty"`
	Network  string            `json:"network,omitempty"`
	Cmd      []string          `json:"cmd,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	Services []ServiceSpec     `json:"services,omitempty"`

	// SecretsSchema lists secret keys to generate per instance. The
	// reconciler substitutes ${secret.<key>} placeholders in env /
	// volumes / labels / cmd with values fetched from the agent's
	// secret store before calling Apply. Mirrors compose.SecretsSchema.
	SecretsSchema []SecretField `json:"secretsSchema,omitempty"`

	// MinDiskMb is the free disk the install needs, resolved by the
	// materializer from compatibility.resources.minDiskMb and the chosen
	// select option's optionRequirements (spec v2.9). 0 = no template
	// requirement; the agent's fixed floor still applies. Mirrors
	// compose.Spec.MinDiskMb.
	MinDiskMb int64 `json:"min_disk_mb,omitempty"`
}

// SecretField mirrors manifest spec.secretsSchema entries. Same shape as
// compose.SecretField — kept duplicated to avoid an import cycle.
type SecretField struct {
	Key     string `json:"key"`
	Length  int    `json:"length,omitempty"`
	Charset string `json:"charset,omitempty"`
}

// SecretProvider resolves ${secret.<key>} placeholders. Satisfied by the
// agent store; tests can pass a stub.
type SecretProvider interface {
	EnsureTemplateSecret(ctx context.Context, instanceID, key, charset string, length int) (string, error)
	DropTemplateSecrets(ctx context.Context, instanceID string) error
}

// ExpandSecrets resolves any ${secret.<key>} placeholders in env values,
// volume sources/targets, label values and cmd args using the supplied
// SecretProvider. Idempotent across reconcile passes — EnsureTemplateSecret
// returns the existing value once one has been generated.
func (s *Spec) ExpandSecrets(ctx context.Context, instanceID string, sp SecretProvider) error {
	if s == nil || len(s.SecretsSchema) == 0 {
		return nil
	}
	if sp == nil {
		return errors.New("expand secrets: provider not wired")
	}
	repl := make(map[string]string, len(s.SecretsSchema))
	for _, sf := range s.SecretsSchema {
		if sf.Key == "" {
			continue
		}
		val, err := sp.EnsureTemplateSecret(ctx, instanceID, sf.Key, sf.Charset, sf.Length)
		if err != nil {
			return fmt.Errorf("ensure secret %s: %w", sf.Key, err)
		}
		repl["${secret."+sf.Key+"}"] = val
	}
	sub := func(in string) string {
		out := in
		for k, v := range repl {
			out = strings.ReplaceAll(out, k, v)
		}
		return out
	}
	for k, v := range s.Env {
		s.Env[k] = sub(v)
	}
	for i := range s.Volumes {
		s.Volumes[i].Source = sub(s.Volumes[i].Source)
		s.Volumes[i].Target = sub(s.Volumes[i].Target)
	}
	for k, v := range s.Labels {
		s.Labels[k] = sub(v)
	}
	for i := range s.Cmd {
		s.Cmd[i] = sub(s.Cmd[i])
	}
	return nil
}

// ExpandHostVars resolves agent-host placeholders that the API cannot know at
// install time. Currently just ${host.gateway} = the VZ gateway IP a VM
// container uses to reach a macOS host-service (e.g. Ollama). No-op when
// gatewayIP is empty (Pis), so the placeholder simply never appears there.
func (s *Spec) ExpandHostVars(gatewayIP string) {
	if s == nil || gatewayIP == "" {
		return
	}
	sub := func(in string) string {
		return strings.ReplaceAll(in, "${host.gateway}", gatewayIP)
	}
	for k, v := range s.Env {
		s.Env[k] = sub(v)
	}
	for i := range s.Cmd {
		s.Cmd[i] = sub(s.Cmd[i])
	}
	for k, v := range s.Labels {
		s.Labels[k] = sub(v)
	}
}

// ServiceSpec declares a named service exposed by the container that the
// ingress layer can route domain traffic to. targetType="container_port"
// resolves via docker DNS on the shared edge network.
type ServiceSpec struct {
	Name       string `json:"name"`
	TargetType string `json:"targetType,omitempty"`
	TargetPort int    `json:"targetPort"`
	AppPath    string `json:"appPath,omitempty"`
	// Readiness (spec v2.9) tunes how the reconciler probes this service
	// before reporting the instance ready. Nil = defaults.
	Readiness *readiness.Config `json:"readiness,omitempty"`
}

// PortMap maps a host port to a container port (TCP only for v1).
type PortMap struct {
	Host      int `json:"host"`
	Container int `json:"container"`
}

// VolumeMount mounts a host path or named volume into the container.
type VolumeMount struct {
	Source   string `json:"source"` // host path or volume name
	Target   string `json:"target"` // path in container
	ReadOnly bool   `json:"readOnly,omitempty"`
	// AgentManaged marks a mount injected by the agent itself (today: the IPC
	// socket the reconciler binds in via injectIPC). Such a mount binds a
	// trusted agent-owned host path that legitimately lives outside the instance
	// workspace and points at an existing socket/file, not a directory we own —
	// so it bypasses both workspace confinement and the bind-dir pre-create.
	// json:"-" so a template manifest can never set it and smuggle an arbitrary
	// host source past validateBindSource.
	AgentManaged bool `json:"-"`
}

// validateBindSource confines an absolute bind-mount source to the instance
// workspace. Named volumes (no leading "/") are passed through untouched —
// Docker resolves those by name, they are not host paths. Absolute paths must
// resolve (after Clean, which collapses "..") to instanceWorkspace itself or a
// path beneath it; anything else is rejected as a workspace escape.
func validateBindSource(instanceWorkspace, src string) error {
	if src == "" {
		return errors.New("volume source is empty")
	}
	if !strings.HasPrefix(src, "/") {
		return nil // named docker volume, not a host path
	}
	if strings.ContainsAny(src, "\x00\n\r") {
		return fmt.Errorf("bind source %q contains control characters", src)
	}
	ws := filepath.Clean(instanceWorkspace)
	// Guard against a degenerate workspace (empty/odd template or instance id)
	// that would widen the confinement.
	if !strings.HasPrefix(ws+"/", "/var/lib/obacht/") || ws == "/var/lib/obacht" {
		return fmt.Errorf("refusing bind: degenerate instance workspace %q", instanceWorkspace)
	}
	clean := filepath.Clean(src)
	if clean != ws && !strings.HasPrefix(clean, ws+"/") {
		return fmt.Errorf("bind source %q escapes instance workspace %q", src, ws)
	}
	return nil
}

// resolveBinds renders the docker bind specs ("src:target:mode") for a
// container's declared volumes and reports which host directories must be
// pre-created (the rw, non-agent mounts). Manifest/user-controlled sources are
// confined to instanceWorkspace via validateBindSource; agent-injected mounts
// (the IPC socket, marked AgentManaged) bypass both confinement and pre-create
// because their source is a trusted agent-owned socket that intentionally lives
// outside the workspace. Keeping this pure — no docker, no filesystem writes —
// is what makes the confinement rules unit-testable; the absence of that test
// is what let the injected socket mount trip the workspace-escape check for
// every container template (agent ≥ v0.3.18).
func resolveBinds(instanceWorkspace string, vols []VolumeMount) (binds, preCreateDirs []string, err error) {
	binds = make([]string, 0, len(vols))
	for _, v := range vols {
		mode := "rw"
		if v.ReadOnly {
			mode = "ro"
		}
		if v.AgentManaged {
			binds = append(binds, fmt.Sprintf("%s:%s:%s", v.Source, v.Target, mode))
			continue
		}
		if err := validateBindSource(instanceWorkspace, v.Source); err != nil {
			return nil, nil, err
		}
		if !v.ReadOnly {
			preCreateDirs = append(preCreateDirs, v.Source)
		}
		binds = append(binds, fmt.Sprintf("%s:%s:%s", v.Source, v.Target, mode))
	}
	return binds, preCreateDirs, nil
}

// hash returns a stable sha256 hex of the spec, used to detect drift.
func (s Spec) hash() string {
	// Re-marshal with sorted maps for stable output.
	type stableSpec struct {
		Image   string        `json:"image"`
		Env     []string      `json:"env"`
		Ports   []PortMap     `json:"ports"`
		Volumes []VolumeMount `json:"volumes"`
		Network string        `json:"network"`
		Cmd     []string      `json:"cmd"`
		Labels  []string      `json:"labels"`
	}
	envs := make([]string, 0, len(s.Env))
	for k, v := range s.Env {
		envs = append(envs, k+"="+v)
	}
	sort.Strings(envs)
	labels := make([]string, 0, len(s.Labels))
	for k, v := range s.Labels {
		labels = append(labels, k+"="+v)
	}
	sort.Strings(labels)
	body, _ := json.Marshal(stableSpec{
		Image:   s.Image,
		Env:     envs,
		Ports:   s.Ports,
		Volumes: s.Volumes,
		Network: s.Network,
		Cmd:     s.Cmd,
		Labels:  labels,
	})
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ManagedContainer is what we observe back from the Docker daemon, scoped to
// containers labelled as managed by us.
type ManagedContainer struct {
	ID         string
	Name       string
	State      string // "running", "exited", ...
	InstanceID string
	TemplateID string
	ConfigHash string
}

// List returns every container labelled obacht.managed=1.
func (d *Driver) List(ctx context.Context) ([]ManagedContainer, error) {
	filters, _ := json.Marshal(map[string][]string{
		"label": {"obacht.managed=1"},
	})
	q := url.Values{}
	q.Set("all", "true")
	q.Set("filters", string(filters))
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/v1.43/containers/json?"+q.Encode(), nil)
	resp, err := d.doWithRetry(req)
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("list containers: status %d", resp.StatusCode)
	}
	var raw []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		State  string            `json:"State"`
		Labels map[string]string `json:"Labels"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode containers: %w", err)
	}
	out := make([]ManagedContainer, 0, len(raw))
	for _, c := range raw {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		out = append(out, ManagedContainer{
			ID:         c.ID,
			Name:       name,
			State:      c.State,
			InstanceID: c.Labels["obacht.instance.id"],
			TemplateID: c.Labels["obacht.template.id"],
			ConfigHash: c.Labels["obacht.config.hash"],
		})
	}
	return out, nil
}

// Apply ensures a single container exists for the given instance, matching
// the spec. Returns true if the container was created or recreated, false if
// it was already correct (no-op).
func (d *Driver) Apply(ctx context.Context, instanceID, templateID string, spec Spec) (bool, error) {
	hash := spec.hash()
	containerName := "obacht-" + instanceID

	existing, err := d.findByName(ctx, containerName)
	if err != nil {
		return false, err
	}
	if existing != nil && existing.Labels["obacht.config.hash"] == hash && existing.State == "running" {
		return false, nil // already correct
	}

	// Pull BEFORE the old container goes away: on an update the old version
	// keeps serving while the new image downloads, and a failed pull (no
	// network, digest gone upstream, disk full) leaves it running instead of
	// leaving the instance with no container at all.
	if err := d.pullIfMissing(ctx, instanceID, spec.Image, diskcheck.MiB(spec.MinDiskMb)); err != nil {
		return false, fmt.Errorf("pull image %s: %w", spec.Image, err)
	}

	if existing != nil {
		d.log.Info("recreate container",
			"instance", instanceID,
			"reason_state", existing.State,
			"hash_existing", existing.Labels["obacht.config.hash"],
			"hash_new", hash,
		)
		if err := d.removeContainer(ctx, existing.ID); err != nil {
			return false, fmt.Errorf("remove stale container: %w", err)
		}
	}

	d.prog.Report(instanceID, progress.PhaseCreating, -1)
	if err := d.create(ctx, containerName, instanceID, templateID, hash, spec); err != nil {
		return false, fmt.Errorf("create container: %w", err)
	}
	d.prog.Report(instanceID, progress.PhaseStarting, -1)
	if err := d.start(ctx, containerName); err != nil {
		return false, fmt.Errorf("start container: %w", err)
	}
	// If this was a recreate, the previous container's image may now be orphaned
	// — that is exactly what happens on a template image *update* (new digest),
	// where the old image would otherwise linger on disk forever. Reclaim it
	// best-effort. The delete is not forced, so when the image is unchanged (a
	// config-only recreate) the just-started container still references that
	// id and dockerd keeps it.
	//
	// During a template auto-update the keeper holds the image instead, so a
	// rollback still finds the previous version on disk.
	if existing != nil && existing.ImageID != "" {
		if d.keepImage == nil || !d.keepImage(instanceID, existing.ImageID) {
			d.removeImageByID(ctx, existing.ImageID)
		}
	}
	return true, nil
}

// Remove deletes the container for the given instance. Returns true if a
// container was actually removed, false if there was nothing to remove.
func (d *Driver) Remove(ctx context.Context, instanceID string) (bool, error) {
	c, err := d.findByName(ctx, "obacht-"+instanceID)
	if err != nil {
		return false, err
	}
	if c == nil {
		return false, nil
	}
	if err := d.removeContainer(ctx, c.ID); err != nil {
		return false, err
	}
	// Reclaim the image now its container is gone (best-effort; a non-forced
	// delete keeps any image still used by another instance/shared base).
	d.removeImageByID(ctx, c.ImageID)
	return true, nil
}

// removeImageByID best-effort deletes an image once the container that used it
// is gone. The delete is NOT forced, so dockerd keeps any image still
// referenced by another container (a shared base like postgres, or another
// instance of the same template) and only reclaims a truly-orphaned one.
// Image cleanup must never fail the operation that triggered it (uninstall or
// image update), so every outcome other than a real reclaim is logged and
// swallowed.
//
// Until this was added neither uninstall nor in-place image updates removed
// images, so every image a device ever pulled stayed on disk and slowly filled
// the SD card.
func (d *Driver) removeImageByID(ctx context.Context, imageID string) {
	if imageID == "" {
		return
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete,
		"http://docker/v1.43/images/"+url.PathEscape(imageID), nil)
	resp, err := d.http.Do(req)
	if err != nil {
		d.log.Debug("image cleanup: delete failed", "image", imageID, "err", err)
		return
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200:
		d.log.Info("reclaimed orphaned image", "image", imageID)
	case 404:
		// already gone — nothing to do
	case 409:
		d.log.Debug("kept image still referenced elsewhere", "image", imageID)
	default:
		body, _ := io.ReadAll(resp.Body)
		d.log.Warn("image cleanup: unexpected status", "image", imageID,
			"status", resp.StatusCode, "body", strings.TrimSpace(string(body)))
	}
}

// --- low-level helpers ---

type containerSummary struct {
	ID      string
	Name    string
	State   string
	Labels  map[string]string
	ImageID string // sha256 image id, used to reclaim the image on remove/update
}

func (d *Driver) findByName(ctx context.Context, name string) (*containerSummary, error) {
	filters, _ := json.Marshal(map[string][]string{
		"name": {"^/" + name + "$"},
	})
	q := url.Values{}
	q.Set("all", "true")
	q.Set("filters", string(filters))
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/v1.43/containers/json?"+q.Encode(), nil)
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("find container: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("find container: status %d", resp.StatusCode)
	}
	var raw []struct {
		ID      string            `json:"Id"`
		Names   []string          `json:"Names"`
		State   string            `json:"State"`
		Labels  map[string]string `json:"Labels"`
		ImageID string            `json:"ImageID"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	c := raw[0]
	cn := ""
	if len(c.Names) > 0 {
		cn = strings.TrimPrefix(c.Names[0], "/")
	}
	return &containerSummary{ID: c.ID, Name: cn, State: c.State, Labels: c.Labels, ImageID: c.ImageID}, nil
}

// minDiskBytes is the template-declared free-disk requirement (0 = none);
// the agent floor applies regardless.
func (d *Driver) pullIfMissing(ctx context.Context, instanceID, image string, minDiskBytes uint64) error {
	// Cheap existence check via /images/{image}/json.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/v1.43/images/"+url.PathEscape(image)+"/json", nil)
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		return nil
	}

	// Preflight: refuse to start a pull onto a near-full filesystem. A pull
	// that runs out of space fails mid-stream with a cryptic ENOSPC and can
	// leave partial layers behind; failing fast here gives the user a clear,
	// actionable message (recorded as the instance's observed error). Fails
	// open where the data root isn't a local path (mac VM).
	if err := diskcheck.EnsureFreeAtLeast(obachtDataRoot, minDiskBytes); err != nil {
		return err
	}

	// Pull. Use the long-lived client because image pulls can legitimately
	// take several minutes (uptime-kuma is ~400MB on arm64) and the 30s
	// timeout on the default client kills the connection mid-stream — the
	// pull then aborts silently and the next CreateContainer 404s.
	q := url.Values{}
	q.Set("fromImage", image)
	pullReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker/v1.43/images/create?"+q.Encode(), nil)
	pullReq.Header.Set("X-Registry-Auth", "")
	pullResp, err := d.pullCli.Do(pullReq)
	if err != nil {
		return err
	}
	defer pullResp.Body.Close()
	if pullResp.StatusCode >= 300 {
		body, _ := io.ReadAll(pullResp.Body)
		return fmt.Errorf("pull failed: %d %s", pullResp.StatusCode, string(body))
	}
	// Consume the JSON-stream until the pull completes. Docker emits one
	// JSON object per layer event ({status, id, progressDetail:{current,
	// total}}); we aggregate them into a coarse overall percent for the
	// progress sink (finding F3 — this data used to be io.Discard-ed).
	// Decode failures degrade to draining: the pull itself is unaffected.
	d.consumePullStream(instanceID, image, pullResp.Body)
	// SEC-25: if the ref is digest-pinned, confirm the daemon actually
	// materialised that digest before we run it. Docker normally refuses to
	// pull a mismatched digest, but verifying RepoDigests here fails closed
	// against a buggy/compromised daemon that returns a substitute image.
	if err := d.verifyPulledDigest(ctx, image); err != nil {
		return err
	}
	return nil
}

// consumePullStream reads docker's /images/create JSON event stream to
// completion, reporting an aggregated pull percent to the progress sink.
// Percent = sum(current)/sum(total) over layers that advertise a total;
// while no layer has a known total yet we report -1 (indeterminate).
// Event-throttling (max ~1/2s) is the sink's job, not ours. Never fails:
// on a malformed stream we silently drain the rest so the pull finishes.
func (d *Driver) consumePullStream(instanceID, image string, body io.Reader) {
	if instanceID == "" {
		_, _ = io.Copy(io.Discard, body)
		return
	}
	type layerState struct{ current, total int64 }
	layers := map[string]*layerState{}
	// High-water mark: the aggregate denominator grows as layers announce
	// their totals, which would make the naive percent jump backwards. A
	// progress bar must be monotonic, so we only ever report increases.
	maxPct := -1
	dec := json.NewDecoder(body)
	for {
		var ev struct {
			Status         string `json:"status"`
			ID             string `json:"id"`
			ProgressDetail struct {
				Current int64 `json:"current"`
				Total   int64 `json:"total"`
			} `json:"progressDetail"`
		}
		if err := dec.Decode(&ev); err != nil {
			if err != io.EOF {
				d.log.Debug("pull stream decode", "image", image, "err", err)
				_, _ = io.Copy(io.Discard, body)
			}
			return
		}
		if ev.ID == "" {
			continue
		}
		ls, ok := layers[ev.ID]
		if !ok {
			ls = &layerState{}
			layers[ev.ID] = ls
		}
		// Percent tracks the DOWNLOAD phase only. "Extracting" events reuse
		// progressDetail with the (different) uncompressed size — letting
		// them overwrite the download totals corrupts the aggregate and,
		// with the monotonic clamp, freezes the bar. Extraction shows as
		// the bar holding at its final download percent, which is honest
		// enough for a coarse install indicator.
		switch ev.Status {
		case "Downloading":
			if ev.ProgressDetail.Total > 0 {
				ls.total = ev.ProgressDetail.Total
				ls.current = ev.ProgressDetail.Current
			}
		case "Download complete", "Already exists":
			if ls.total > 0 {
				ls.current = ls.total
			}
		default:
			continue
		}
		var cur, tot int64
		for _, l := range layers {
			cur += l.current
			tot += l.total
		}
		pct := -1
		if tot > 0 {
			pct = int(cur * 100 / tot)
			if pct < maxPct {
				pct = maxPct
			}
			maxPct = pct
		}
		d.prog.Report(instanceID, progress.PhasePulling, pct)
	}
}

// verifyPulledDigest checks that, when image is pinned as repo@sha256:<hex>,
// the locally-present image reports that digest in RepoDigests. For tag-only
// refs (no @sha256:) it is a no-op. SEC-25.
func (d *Driver) verifyPulledDigest(ctx context.Context, image string) error {
	at := strings.Index(image, "@sha256:")
	if at < 0 {
		return nil // not digest-pinned; nothing to verify
	}
	wantDigest := image[at+1:] // "sha256:<hex>"

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://docker/v1.43/images/"+url.PathEscape(image)+"/json", nil)
	resp, err := d.http.Do(req)
	if err != nil {
		return fmt.Errorf("verify digest: inspect: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("verify digest: inspect %d: %s", resp.StatusCode, string(body))
	}
	var info struct {
		RepoDigests []string `json:"RepoDigests"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return fmt.Errorf("verify digest: decode: %w", err)
	}
	for _, rd := range info.RepoDigests {
		// RepoDigests entries look like "repo@sha256:<hex>".
		if i := strings.Index(rd, "@"); i >= 0 && rd[i+1:] == wantDigest {
			return nil
		}
	}
	return fmt.Errorf("verify digest: pulled image %q does not report expected digest %s", image, wantDigest)
}

// imageRunUID inspects the image config and returns the numeric UID/GID the
// container will run as. resolved is false when the image declares a
// non-numeric user name we cannot map to a UID without the image's passwd
// database. SEC-24: lets us chown bind dirs to the exact runtime UID instead
// of making them world-writable. An empty USER means the container runs as
// root (uid 0), which resolves cleanly.
func (d *Driver) imageRunUID(ctx context.Context, image string) (uid, gid int, resolved bool) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://docker/v1.43/images/"+url.PathEscape(image)+"/json", nil)
	resp, err := d.http.Do(req)
	if err != nil {
		return 0, 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, 0, false
	}
	var info struct {
		Config struct {
			User string `json:"User"`
		} `json:"Config"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return 0, 0, false
	}
	u := strings.TrimSpace(info.Config.User)
	if u == "" {
		return 0, 0, true // no USER set -> runs as root (uid 0)
	}
	// USER may be "uid", "uid:gid", "name", or "name:group". We can only
	// resolve the purely-numeric forms without the image's /etc/passwd.
	userPart, groupPart := u, ""
	if i := strings.IndexByte(u, ':'); i >= 0 {
		userPart, groupPart = u[:i], u[i+1:]
	}
	uid, err = strconv.Atoi(userPart)
	if err != nil {
		return 0, 0, false // named user, cannot resolve
	}
	gid = uid
	if groupPart != "" {
		if g, gerr := strconv.Atoi(groupPart); gerr == nil {
			gid = g
		}
	}
	return uid, gid, true
}

type createBody struct {
	Image            string              `json:"Image"`
	Cmd              []string            `json:"Cmd,omitempty"`
	Env              []string            `json:"Env,omitempty"`
	Labels           map[string]string   `json:"Labels"`
	ExposedPorts     map[string]struct{} `json:"ExposedPorts,omitempty"`
	HostConfig       hostConfig          `json:"HostConfig"`
	NetworkingConfig *networkingConfig   `json:"NetworkingConfig,omitempty"`
}

type hostConfig struct {
	Binds         []string                 `json:"Binds,omitempty"`
	PortBindings  map[string][]portBinding `json:"PortBindings,omitempty"`
	NetworkMode   string                   `json:"NetworkMode,omitempty"`
	RestartPolicy struct {
		Name string `json:"Name"`
	} `json:"RestartPolicy"`
}

type portBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

type networkingConfig struct {
	EndpointsConfig map[string]map[string]any `json:"EndpointsConfig"`
}

func (d *Driver) create(ctx context.Context, name, instanceID, templateID, hash string, spec Spec) error {
	labels := map[string]string{
		"obacht.managed":     "1",
		"obacht.instance.id": instanceID,
		"obacht.template.id": templateID,
		"obacht.config.hash": hash,
	}
	for k, v := range spec.Labels {
		if !strings.HasPrefix(k, "obacht.") { // never let templates spoof our labels
			labels[k] = v
		}
	}

	envs := make([]string, 0, len(spec.Env))
	for k, v := range spec.Env {
		envs = append(envs, k+"="+v)
	}
	sort.Strings(envs)

	exposed := map[string]struct{}{}
	bindings := map[string][]portBinding{}
	for _, p := range spec.Ports {
		key := fmt.Sprintf("%d/tcp", p.Container)
		exposed[key] = struct{}{}
		bindings[key] = []portBinding{{HostIP: "0.0.0.0", HostPort: fmt.Sprintf("%d", p.Host)}}
	}

	// instanceWorkspace is the only host directory tree a container template is
	// allowed to bind-mount from. Absolute bind sources (after cfg/secret
	// substitution) that escape this prefix are rejected — this stops a manifest
	// like `source: "/data/${cfg.subdir}"` + user-config `subdir=../../../` (or
	// an absolute `/`) from mounting arbitrary host paths (host secrets, the
	// docker socket, other instances' data) into the container.
	instanceWorkspace := filepath.Clean("/var/lib/obacht/" + templateID + "/" + instanceID)
	binds, preCreateDirs, err := resolveBinds(instanceWorkspace, spec.Volumes)
	if err != nil {
		return err
	}
	// Pre-create the host directory for each rw bind mount so it is writable by
	// BOTH the container's runtime identity AND the agent's own file-browser,
	// which serves uploads/deletes as the unprivileged `obacht` agent user
	// (gid os.Getegid()), not root.
	//
	// SEC-24: templates run as varied UIDs — root (caddy), a non-root *numeric*
	// uid (grafana=472, etherpad), or a non-numeric USER we cannot map without
	// the image's /etc/passwd. We own the dir after MkdirAll, but the container
	// usually needs to write as its own uid, so we chown the dir to that uid.
	// That chown (and chmod of a pre-existing root-owned dir) needs CAP_CHOWN /
	// CAP_FOWNER, granted to the agent via the systemd unit — the agent is
	// already in the docker group (root-equivalent: it can launch privileged
	// containers), so this adds no real privilege but lets the chown actually
	// succeed instead of silently failing under the unprivileged user.
	//
	// Owner = container uid; group = the agent's gid (+ setgid so new entries
	// inherit it) so the file-browser can write too. "other" gets nothing — and
	// the dir lives under /var/lib/obacht (0750), which already excludes the
	// world. Non-numeric users we can't map fall back to world-writable (still
	// contained by that 0750 parent) so we never break a running template.
	//
	// Not on macOS: there the bind source lives inside the VM's filesystem
	// (dockerd runs in the VM), so the host-side MkdirAll could only fail
	// with "permission denied" under /var/lib/obacht and warned on every
	// install. The VM's dockerd creates missing bind sources itself.
	if runtime.GOOS == "darwin" {
		preCreateDirs = nil
	}
	agentGID := os.Getegid()
	for _, src := range preCreateDirs {
		if err := os.MkdirAll(src, 0o750); err != nil {
			if d.log != nil {
				d.log.Warn("pre-create bind dir", "err", err, "dir", src)
			}
			continue
		}
		uid, _, ok := d.imageRunUID(ctx, spec.Image)
		if !ok {
			// Unresolvable named user: keep it group-owned by the agent but
			// fall back to world-writable so the container can still write.
			_ = os.Chown(src, -1, agentGID)
			if err := os.Chmod(src, 0o777); err != nil && d.log != nil {
				d.log.Warn("chmod bind dir", "err", err, "dir", src)
			}
			if d.log != nil {
				d.log.Warn("bind dir left world-writable: image declares a non-numeric USER",
					"image", spec.Image, "dir", src)
			}
			continue
		}
		if err := os.Chown(src, uid, agentGID); err != nil && d.log != nil {
			d.log.Warn("chown bind dir", "err", err, "dir", src, "uid", uid, "gid", agentGID)
		}
		if err := os.Chmod(src, 0o770|os.ModeSetgid); err != nil && d.log != nil {
			d.log.Warn("chmod bind dir", "err", err, "dir", src)
		}
	}

	// Ensure the target network exists before create. On the Mac the agent
	// runs with ingress disabled (Caddy lives in the VM), so the ingress
	// bootstrap that normally creates obacht-edge never runs — without this
	// the create fails with "network obacht-edge not found". Idempotent:
	// a no-op when the network already exists (the Pi case).
	if spec.Network != "" {
		if err := d.EnsureNetwork(ctx, spec.Network); err != nil {
			return fmt.Errorf("ensure network %q: %w", spec.Network, err)
		}
	}

	body := createBody{
		Image:        spec.Image,
		Cmd:          spec.Cmd,
		Env:          envs,
		Labels:       labels,
		ExposedPorts: exposed,
		HostConfig: hostConfig{
			Binds:        binds,
			PortBindings: bindings,
			NetworkMode:  spec.Network,
		},
	}
	body.HostConfig.RestartPolicy.Name = "unless-stopped"
	if spec.Network != "" {
		body.NetworkingConfig = &networkingConfig{
			EndpointsConfig: map[string]map[string]any{
				spec.Network: {},
			},
		}
	}

	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	q := url.Values{}
	q.Set("name", name)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker/v1.43/containers/create?"+q.Encode(), bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("create %d: %s", resp.StatusCode, string(respBody))
	}
	return nil
}

func (d *Driver) start(ctx context.Context, name string) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker/v1.43/containers/"+url.PathEscape(name)+"/start", nil)
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 204 || resp.StatusCode == 304 {
		return nil
	}
	respBody, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("start %d: %s", resp.StatusCode, string(respBody))
}

func (d *Driver) removeContainer(ctx context.Context, id string) error {
	q := url.Values{}
	q.Set("force", "true")
	q.Set("v", "true")
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, "http://docker/v1.43/containers/"+url.PathEscape(id)+"?"+q.Encode(), nil)
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 204 || resp.StatusCode == 404 {
		return nil
	}
	respBody, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("remove %d: %s", resp.StatusCode, string(respBody))
}

// ParseSpec parses an instance.config_json blob. Empty input is treated as
// "no spec" and returns ErrEmptySpec so the caller can decide.
func ParseSpec(configJSON string) (Spec, error) {
	if strings.TrimSpace(configJSON) == "" {
		return Spec{}, ErrEmptySpec
	}
	var s Spec
	if err := json.Unmarshal([]byte(configJSON), &s); err != nil {
		return Spec{}, fmt.Errorf("parse spec: %w", err)
	}
	if s.Image == "" {
		return Spec{}, errors.New("spec.image is required")
	}
	for _, svc := range s.Services {
		if err := svc.Readiness.Validate(); err != nil {
			return Spec{}, fmt.Errorf("service %q: %w", svc.Name, err)
		}
	}
	return s, nil
}

// ErrEmptySpec is returned by ParseSpec when the input is blank.
var ErrEmptySpec = errors.New("empty container spec")

// EnsureNetwork creates a user-defined bridge network if it does not exist.
// Idempotent — used by the ingress manager to set up the shared edge network.
func (d *Driver) EnsureNetwork(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("network name required")
	}
	// Probe with /networks/{name}.
	probe, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://docker/v1.43/networks/"+url.PathEscape(name), nil)
	resp, err := d.http.Do(probe)
	if err != nil {
		return fmt.Errorf("inspect network: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		return nil
	}
	if resp.StatusCode != 404 {
		return fmt.Errorf("inspect network: status %d", resp.StatusCode)
	}
	body, _ := json.Marshal(map[string]any{
		"Name":   name,
		"Driver": "bridge",
		"Labels": map[string]string{"obacht.managed": "1"},
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://docker/v1.43/networks/create", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	cresp, err := d.http.Do(req)
	if err != nil {
		return fmt.Errorf("create network: %w", err)
	}
	defer cresp.Body.Close()
	if cresp.StatusCode >= 300 && cresp.StatusCode != 409 {
		raw, _ := io.ReadAll(cresp.Body)
		return fmt.Errorf("create network %d: %s", cresp.StatusCode, string(raw))
	}
	return nil
}

// ConnectContainerToNetwork attaches an already-running container to an
// additional docker network. No-op if it is already attached.
func (d *Driver) ConnectContainerToNetwork(ctx context.Context, container, network string) error {
	body, _ := json.Marshal(map[string]any{"Container": container})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://docker/v1.43/networks/"+url.PathEscape(network)+"/connect", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 || resp.StatusCode == 204 {
		return nil
	}
	raw, _ := io.ReadAll(resp.Body)
	// 403 with "already exists" → already attached.
	if resp.StatusCode == 403 && strings.Contains(string(raw), "already exists") {
		return nil
	}
	return fmt.Errorf("connect %s → %s: %d %s", container, network, resp.StatusCode, string(raw))
}

// Inspect returns the raw container JSON for a name (or nil if not found).
// Used by the ingress manager to discover container IPs / network membership.
func (d *Driver) Inspect(ctx context.Context, name string) (map[string]any, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://docker/v1.43/containers/"+url.PathEscape(name)+"/json", nil)
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, nil
	}
	if resp.StatusCode != 200 {
		raw, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("inspect %d: %s", resp.StatusCode, string(raw))
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}
