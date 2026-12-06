package redirect

import (
	"strings"
	"testing"
)

func TestNormalizeAccepts(t *testing.T) {
	cases := []struct {
		in, want string
		preserve bool
	}{
		{"https://example.org", "https://example.org", false},
		{"https://example.org/", "https://example.org/", true},
		{"HTTPS://Example.ORG/Start", "https://example.org/Start", false},
		{"http://neu.example.com:8443/a/b?x=1&y=2", "http://neu.example.com:8443/a/b?x=1&y=2", false},
		{"https://example.org/%C3%A4bc", "https://example.org/%C3%A4bc", false},
		{"https://xn--mnchen-3ya.de/", "https://xn--mnchen-3ya.de/", true},
		{"https://example.org/base", "https://example.org/base", true},
	}
	for _, c := range cases {
		got, err := Normalize(c.in, "alt.example.com", c.preserve)
		if err != nil {
			t.Errorf("Normalize(%q) unexpected error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeRejects(t *testing.T) {
	cases := []struct {
		in       string
		preserve bool
	}{
		{"", false},
		{"javascript:alert(1)", false},
		{"ftp://x.de", false},
		{"data:text/html,hi", false},
		{"//x.de", false},
		{"x.de", false},
		{"https://user:pw@x.de", false},
		{"https://user@x.de", false},
		{"https://x.de/{env.HOME}", false},
		{"https://x.de/{file./etc/passwd}", false},
		{"https://x.de/{$HOME}", false},
		{"https://x.de/a b", false},
		{"https://x.de/\"\nrespond hacked 200", false},
		{"https://x.de/a\nreverse_proxy evil:80", false},
		{"https://x.de/a\\b", false},
		{"https://x.de/#frag", false},
		{"https://x.de/a#", false},
		{"https://localhost/", false},
		{"https://10.0.0.1/", false},
		{"https://[::1]/", false},
		{"https://x.de:0/", false},
		{"https://x.de:70000/", false},
		{"https://alt.example.com/somewhere", false},
		{"https://ALT.example.com", false},
		{"https://x.de/?a=1", true},
		{"https://x.de/?", true},
		{"https://x.de/ä", false},
		{"https://x.de/" + strings.Repeat("a", MaxLen), false},
		{"https://x.de/a%zz", false},
		{"https://-bad.de/", false},
	}
	for _, c := range cases {
		if got, err := Normalize(c.in, "alt.example.com", c.preserve); err == nil {
			t.Errorf("Normalize(%q, preserve=%v) = %q, want error", c.in, c.preserve, got)
		}
	}
}

func TestDirective(t *testing.T) {
	if got := Directive("https://example.org/start", false); got != `"https://example.org/start"` {
		t.Errorf("plain: %s", got)
	}
	if got := Directive("https://example.org/", true); got != `"https://example.org{uri}"` {
		t.Errorf("preserve root: %s", got)
	}
	if got := Directive("https://example.org/base/", true); got != `"https://example.org/base{uri}"` {
		t.Errorf("preserve base: %s", got)
	}
}
