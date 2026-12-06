// Package redirect validates the target URL of a domain redirect binding
// (`binding.upsert` with redirect_url). The target is rendered into the
// Caddyfile as the argument of a `redir` directive, so it is held to a strict
// allowlist (same defense-in-depth stance as ingress.isValidDomain and
// basicauth, SEC-12):
//
//   - whitespace, quotes, backslashes or newlines could break out of the
//     quoted token and inject arbitrary Caddy directives;
//   - `{` / `}` would let a caller plant Caddy placeholders such as
//     {env.NAME} or {file./path}, which Caddy expands in the redir target and
//     would leak container data into the Location header.
//
// The API is a blind relay for signed mutations, so this is the only
// trustworthy check. It runs on upsert and again at render time.
package redirect

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// MaxLen bounds the stored target URL.
const MaxLen = 2048

// hostRe matches a DNS hostname with at least one dot (no bare "localhost",
// no IP literals: an IPv4 address fails the final-label letter check below).
var hostRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// allowedRe is the final shape check on the normalised URL. Deliberately
// narrower than RFC 3986: no braces, quotes, backslash, '#', '$', spaces.
var allowedRe = regexp.MustCompile(`^https?://[a-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%/+,;=:@&-]*)?(?:\?[A-Za-z0-9._~%/+,;=:@&?-]*)?$`)

// forbidden is checked in addition to allowedRe so these characters stay out
// even if the allowlist is loosened later.
const forbidden = "{}\"`\\#$ \t\r\n'<>"

// Normalize validates raw as a redirect target for ownDomain and returns the
// normalised URL (lower-case scheme and host). preservePath means the
// request URI is appended at render time, which only works on a target
// without a query string.
func Normalize(raw, ownDomain string, preservePath bool) (string, error) {
	if raw == "" {
		return "", errors.New("redirect target is empty")
	}
	if len(raw) > MaxLen {
		return "", errors.New("redirect target is too long")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x21 || c > 0x7e {
			return "", errors.New("redirect target must be printable ASCII without spaces")
		}
	}
	if strings.ContainsAny(raw, forbidden) {
		return "", errors.New("redirect target contains a forbidden character")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("redirect target is not a valid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("redirect target must start with http:// or https://")
	}
	if u.Opaque != "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" {
		return "", errors.New("redirect target must not contain credentials or a fragment")
	}
	host := strings.ToLower(u.Hostname())
	if len(host) > 253 || !hostRe.MatchString(host) || isNumericTLD(host) {
		return "", errors.New("redirect target needs a valid domain name as host")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("redirect target port is out of range")
		}
	}
	if ownDomain != "" && strings.EqualFold(host, strings.TrimSuffix(ownDomain, ".")) {
		return "", errors.New("redirect target points back at the same domain")
	}
	if preservePath && (u.RawQuery != "" || u.ForceQuery) {
		return "", errors.New("redirect target must not have a query when the path is passed through")
	}

	port := u.Port()
	u.Scheme = scheme
	u.Host = host
	if port != "" {
		u.Host = host + ":" + port
	}
	out := u.String()
	if len(out) > MaxLen || strings.ContainsAny(out, forbidden) || !allowedRe.MatchString(out) {
		return "", errors.New("redirect target contains characters that are not allowed")
	}
	return out, nil
}

// isNumericTLD rejects hosts whose last label is all digits (IPv4 literals
// like 10.0.0.1 match hostRe otherwise).
func isNumericTLD(host string) bool {
	last := host[strings.LastIndex(host, ".")+1:]
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return false
		}
	}
	return true
}

// Directive returns the Caddyfile `redir` target token (quoted) for an
// already-normalised URL. With preservePath the request URI ({uri}: path plus
// query, always starting with "/") is appended to the target with its
// trailing slash removed. The {uri} placeholder comes from this code, never
// from user input.
func Directive(normalized string, preservePath bool) string {
	if !preservePath {
		return `"` + normalized + `"`
	}
	return `"` + strings.TrimRight(normalized, "/") + `{uri}"`
}
