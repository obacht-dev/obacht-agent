package autoupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/manifest"
)

// allowInsecureRegistry lets a TEST build talk to an http:// registry:
// -ldflags "-X github.com/obacht-dev/obacht-agent/internal/autoupdate.allowInsecureRegistry=1".
// SECURITY: deliberately unexported with no setter, never read from config,
// env or the API (contract invariant 6). Production builds only accept https.
// Whatever the transport, a manifest is only used with a valid signature.
var allowInsecureRegistry = ""

const (
	// registryTimeout bounds one registry request (index or manifest).
	registryTimeout = 20 * time.Second
	// maxIndexBytes caps GET /templates/v2.
	maxIndexBytes = 1 << 20
	// maxManifestBytes caps one GET /templates/v2/<id>/signed-manifest.
	maxManifestBytes = 1 << 20
	// maxRedirects: same-host redirects followed per request.
	maxRedirects = 3
)

// Template check error codes (update_state "templates".last_check_error).
// Shared with the agent check where the meaning is the same.
const (
	CheckErrNoRegistry        = "no_registry"
	CheckErrBadIndex          = "bad_index"
	CheckErrNotFound          = "not_found"
	CheckErrBadManifest       = "bad_manifest"
	CheckErrSignatureRejected = "signature_rejected"
	CheckErrNameMismatch      = "name_mismatch"
	// CheckErrTooMany: more candidates than one run fetches; the rest
	// waits for the next check.
	CheckErrTooMany = "too_many"
)

// templateIDRe bounds a template id before it goes into a registry URL
// (same shape as compose instance ids).
var templateIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// IndexEntry is one element of GET <registry>/templates/v2 that the agent
// reads. The index is an UNSIGNED hint: it only decides which manifests are
// worth fetching.
type IndexEntry struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// TemplateRegistry is the registry client the template check uses.
// Returned codes are the CheckErr* values ("" = ok); bodies are never
// returned in errors or logged.
type TemplateRegistry interface {
	// Index fetches the template index. etag, when set, goes out as
	// If-None-Match; notModified reports a 304 (entries is then nil).
	Index(ctx context.Context, etag string) (entries []IndexEntry, newETag string, notModified bool, code string)
	// SignedManifest fetches the raw manifest bytes and the minisign
	// signature over them. Neither is trusted yet.
	SignedManifest(ctx context.Context, templateID string) (manifestBytes, sig []byte, code string)
}

// httpRegistry is the production TemplateRegistry.
type httpRegistry struct {
	base   *url.URL
	client *http.Client
	ua     string
}

// newHTTPRegistry validates the configured registry base URL: https only
// (http only in a test build), a host, no user info, query or fragment.
func newHTTPRegistry(raw, agentVersion string) (*httpRegistry, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("registry url not configured")
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil {
		return nil, fmt.Errorf("registry url: %w", err)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowInsecureRegistry == "1":
	default:
		return nil, fmt.Errorf("registry url must use https, got %q", u.Scheme)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("registry url must be a plain https://host[/path] base")
	}
	r := &httpRegistry{base: u, ua: "obacht-agent/" + agentVersion}
	r.client = &http.Client{Timeout: registryTimeout, CheckRedirect: r.checkRedirect}
	return r, nil
}

// checkRedirect follows a redirect only to the same scheme and host as the
// configured registry, at most maxRedirects times.
func (r *httpRegistry) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("too many redirects")
	}
	if req.URL.Scheme != r.base.Scheme || !strings.EqualFold(req.URL.Host, r.base.Host) {
		return errors.New("redirect to another host refused")
	}
	return nil
}

func (r *httpRegistry) endpoint(parts ...string) string {
	u := *r.base
	p := strings.TrimRight(u.Path, "/")
	for _, s := range parts {
		p += "/" + url.PathEscape(s)
	}
	u.Path = p
	u.RawPath = ""
	return u.String()
}

// get runs one GET with the timeout and the size cap. code "404" = not found,
// "304" = not modified.
func (r *httpRegistry) get(ctx context.Context, target, etag string, limit int64) (body []byte, respETag, code string) {
	ctx, cancel := context.WithTimeout(ctx, registryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, "", CheckErrFetchFailed
	}
	req.Header.Set("User-Agent", r.ua)
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, "", CheckErrFetchFailed
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		return nil, resp.Header.Get("ETag"), "304"
	case http.StatusNotFound:
		return nil, "", "404"
	default:
		return nil, "", CheckErrHTTP
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", CheckErrFetchFailed
	}
	if int64(len(b)) > limit {
		return nil, "", CheckErrTooLarge
	}
	return b, resp.Header.Get("ETag"), ""
}

// Index implements TemplateRegistry.
func (r *httpRegistry) Index(ctx context.Context, etag string) ([]IndexEntry, string, bool, string) {
	body, newETag, code := r.get(ctx, r.endpoint("templates", "v2"), etag, maxIndexBytes)
	switch code {
	case "":
	case "304":
		if etag == "" {
			return nil, "", false, CheckErrHTTP
		}
		if newETag == "" {
			newETag = etag
		}
		return nil, newETag, true, ""
	case "404":
		return nil, "", false, CheckErrNoIndex
	default:
		return nil, "", false, code
	}
	entries, err := parseIndex(body)
	if err != nil {
		return nil, "", false, CheckErrBadIndex
	}
	return entries, newETag, false, ""
}

// parseIndex decodes the index array. Entries with an unusable id or
// version are dropped; a body that is not a JSON array is an error.
func parseIndex(b []byte) ([]IndexEntry, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]IndexEntry, 0, len(raw))
	for _, r := range raw {
		var e IndexEntry
		if err := json.Unmarshal(r, &e); err != nil {
			continue
		}
		if !templateIDRe.MatchString(e.ID) || len(e.Version) > 32 {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// SignedManifest implements TemplateRegistry. The registry answers
// {"manifest": {...}, "manifest_bytes_base64": "...", "signature": "<base64
// of the .minisig file>" | null, "signed_by_key_id": ...}; only the raw
// bytes and the signature are used (the parsed "manifest" is ignored: the
// signature covers the raw YAML bytes only).
func (r *httpRegistry) SignedManifest(ctx context.Context, templateID string) ([]byte, []byte, string) {
	if !templateIDRe.MatchString(templateID) {
		return nil, nil, CheckErrBadManifest
	}
	body, _, code := r.get(ctx, r.endpoint("templates", "v2", templateID, "signed-manifest"), "", maxManifestBytes)
	switch code {
	case "":
	case "404":
		return nil, nil, CheckErrNotFound
	case "304":
		return nil, nil, CheckErrHTTP
	default:
		return nil, nil, code
	}
	return parseSignedManifest(body)
}

func parseSignedManifest(body []byte) ([]byte, []byte, string) {
	var env struct {
		ManifestB64 string  `json:"manifest_bytes_base64"`
		Signature   *string `json:"signature"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.ManifestB64 == "" {
		return nil, nil, CheckErrBadManifest
	}
	if env.Signature == nil || *env.Signature == "" {
		return nil, nil, CheckErrNoSignature
	}
	mb, err := manifest.DecodeBase64(env.ManifestB64)
	if err != nil {
		return nil, nil, CheckErrBadManifest
	}
	sig, err := manifest.DecodeBase64(*env.Signature)
	if err != nil {
		return nil, nil, CheckErrBadManifest
	}
	return mb, sig, ""
}
