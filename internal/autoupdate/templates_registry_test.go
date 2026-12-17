package autoupdate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// insecureRegistryForTest enables http:// registries for one test (the
// production build only accepts https).
func insecureRegistryForTest(t *testing.T) {
	t.Helper()
	old := allowInsecureRegistry
	allowInsecureRegistry = "1"
	t.Cleanup(func() { allowInsecureRegistry = old })
}

func TestRegistryURLValidation(t *testing.T) {
	for _, u := range []string{"", "http://registry.example", "ftp://x", "https://", "https://u:p@registry.example",
		"https://registry.example/?a=b", "https://registry.example/#x"} {
		if _, err := newHTTPRegistry(u, "0.9.0"); err == nil {
			t.Errorf("accepted %q", u)
		}
	}
	for _, u := range []string{"https://registry.eu.obacht.dev", "https://registry.example/base/"} {
		if _, err := newHTTPRegistry(u, "0.9.0"); err != nil {
			t.Errorf("rejected %q: %v", u, err)
		}
	}
	insecureRegistryForTest(t)
	if _, err := newHTTPRegistry("http://127.0.0.1:9", "0.9.0"); err != nil {
		t.Errorf("test build refused http: %v", err)
	}
}

type regServer struct {
	mu       sync.Mutex
	srv      *httptest.Server
	handlers map[string]http.HandlerFunc
	hits     map[string]int
	ims      []string
}

func newRegServer(t *testing.T) *regServer {
	t.Helper()
	insecureRegistryForTest(t)
	rs := &regServer{handlers: map[string]http.HandlerFunc{}, hits: map[string]int{}}
	rs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.mu.Lock()
		rs.hits[r.URL.Path]++
		rs.ims = append(rs.ims, r.Header.Get("If-None-Match"))
		h := rs.handlers[r.URL.Path]
		rs.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	t.Cleanup(rs.srv.Close)
	return rs
}

func (rs *regServer) on(path string, h http.HandlerFunc) {
	rs.mu.Lock()
	rs.handlers[path] = h
	rs.mu.Unlock()
}

func (rs *regServer) client(t *testing.T, base string) *httpRegistry {
	t.Helper()
	r, err := newHTTPRegistry(base, "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRegistryIndexETag(t *testing.T) {
	rs := newRegServer(t)
	rs.on("/templates/v2", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"abc"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"abc"`)
		_, _ = w.Write([]byte(`[{"id":"memos","displayName":"Memos","version":"1.2.4","tags":["x"]},
			{"id":"../etc","version":"1.0.0"},{"id":"ok-2","version":"2.0.0"}]`))
	})
	reg := rs.client(t, rs.srv.URL)
	entries, etag, nm, code := reg.Index(context.Background(), "")
	if code != "" || nm || etag != `"abc"` || len(entries) != 2 || entries[0] != (IndexEntry{ID: "memos", Version: "1.2.4"}) {
		t.Fatalf("index = %+v %q %v %q", entries, etag, nm, code)
	}
	entries, etag, nm, code = reg.Index(context.Background(), `"abc"`)
	if code != "" || !nm || entries != nil || etag != `"abc"` {
		t.Errorf("304 = %+v %q %v %q", entries, etag, nm, code)
	}
}

func TestRegistryIndexErrors(t *testing.T) {
	for _, c := range []struct {
		name string
		h    http.HandlerFunc
		code string
	}{
		{"bad json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"not":"an array"}`)) }, CheckErrBadIndex},
		{"garbage", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`<html>`)) }, CheckErrBadIndex},
		{"too large", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("[" + strings.Repeat(" ", maxIndexBytes) + "]"))
		}, CheckErrTooLarge},
		{"500", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("secret stack trace"))
		}, CheckErrHTTP},
		{"unsolicited 304", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotModified) }, CheckErrHTTP},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs := newRegServer(t)
			rs.on("/templates/v2", c.h)
			_, _, _, code := rs.client(t, rs.srv.URL).Index(context.Background(), "")
			if code != c.code {
				t.Errorf("code = %q, want %q", code, c.code)
			}
		})
	}
	rs := newRegServer(t)
	if _, _, _, code := rs.client(t, rs.srv.URL).Index(context.Background(), ""); code != CheckErrNoIndex {
		t.Errorf("404 index code = %q", code)
	}
}

func signedManifestBody(mb, sig []byte, nullSig bool) []byte {
	env := map[string]any{
		"manifest":              map[string]any{"metadata": map[string]any{"name": "ignored"}},
		"manifest_bytes_base64": base64.StdEncoding.EncodeToString(mb),
		"signed_by_key_id":      "obacht-registry-prod-1",
	}
	if nullSig {
		env["signature"] = nil
	} else {
		env["signature"] = base64.StdEncoding.EncodeToString(sig)
	}
	b, _ := json.Marshal(env)
	return b
}

func TestRegistrySignedManifest(t *testing.T) {
	rs := newRegServer(t)
	mb := []byte("apiVersion: obacht.dev/v2\nmetadata:\n  name: memos\n")
	rs.on("/base/templates/v2/memos/signed-manifest", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(signedManifestBody(mb, []byte("sig-bytes"), false))
	})
	rs.on("/base/templates/v2/nosig/signed-manifest", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(signedManifestBody(mb, nil, true))
	})
	rs.on("/base/templates/v2/garbage/signed-manifest", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"manifest_bytes_base64":"%%%","signature":"eA=="}`))
	})
	rs.on("/base/templates/v2/huge/signed-manifest", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxManifestBytes+10)))
	})
	reg := rs.client(t, rs.srv.URL+"/base/")
	got, sig, code := reg.SignedManifest(context.Background(), "memos")
	if code != "" || string(got) != string(mb) || string(sig) != "sig-bytes" {
		t.Fatalf("manifest = %q %q %q", got, sig, code)
	}
	for id, want := range map[string]string{
		"nosig": CheckErrNoSignature, "garbage": CheckErrBadManifest, "huge": CheckErrTooLarge,
		"missing": CheckErrNotFound, "../x": CheckErrBadManifest, "UPPER": CheckErrBadManifest,
	} {
		if _, _, code := reg.SignedManifest(context.Background(), id); code != want {
			t.Errorf("%s: code = %q, want %q", id, code, want)
		}
	}
}

func TestRegistryRedirects(t *testing.T) {
	other := newRegServer(t)
	other.on("/templates/v2", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`[]`)) })
	rs := newRegServer(t)
	rs.on("/templates/v2", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.srv.URL+"/templates/v2", http.StatusFound)
	})
	if _, _, _, code := rs.client(t, rs.srv.URL).Index(context.Background(), ""); code != CheckErrFetchFailed {
		t.Errorf("redirect to another host: code = %q, want fetch_failed", code)
	}
	if other.hits["/templates/v2"] != 0 {
		t.Error("the other host was contacted")
	}
	// Same host: followed.
	rs.on("/old/templates/v2", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/new/templates/v2", http.StatusMovedPermanently)
	})
	rs.on("/new/templates/v2", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"memos","version":"1.0.0"}]`))
	})
	entries, _, _, code := rs.client(t, rs.srv.URL+"/old").Index(context.Background(), "")
	if code != "" || len(entries) != 1 {
		t.Errorf("same-host redirect: %+v %q", entries, code)
	}
	// A redirect loop stops.
	rs.on("/loop/templates/v2", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop/templates/v2", http.StatusFound)
	})
	if _, _, _, code := rs.client(t, rs.srv.URL+"/loop").Index(context.Background(), ""); code != CheckErrFetchFailed {
		t.Errorf("redirect loop: code = %q", code)
	}
}

func TestRegistryHTTPRefusedInProduction(t *testing.T) {
	if allowInsecureRegistry != "" {
		t.Fatal("production default must refuse http")
	}
	if _, err := newHTTPRegistry("http://registry.eu.obacht.dev", "0.9.0"); err == nil {
		t.Error("http registry accepted")
	}
}
