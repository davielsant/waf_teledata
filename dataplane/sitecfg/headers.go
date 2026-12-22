package sitecfg

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// HeaderPolicy adds security headers to a site's responses and removes fingerprinting headers
// (ADR-0020 §3, L-048). Only allow-listed headers with checked values are accepted: a policy can
// neither weaken the origin's own security headers nor inject anything into the Caddyfile.
type HeaderPolicy struct {
	// Set maps a security header to its value. Without Override a header is set only when the
	// response does not already carry it (the origin's own value wins).
	Set      map[string]string `json:"set,omitempty"`
	Override bool              `json:"override,omitempty"`
	// Remove lists fingerprinting headers to strip from responses.
	Remove []string `json:"remove,omitempty"`
}

var (
	hstsRE    = regexp.MustCompile(`^max-age=([0-9]{1,9})(; ?includeSubDomains)?(; ?preload)?$`)
	policyRE  = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x5f\x61-\x7a\x7c\x7e ]+$`) // printable ASCII without " \ ` { }
	oneOf     = func(v ...string) func(string) bool { return func(s string) bool { return contains(v, s) } }
	headerSet = map[string]func(string) bool{
		"Strict-Transport-Security": func(v string) bool { return hstsRE.MatchString(v) },
		"X-Content-Type-Options":    oneOf("nosniff"),
		"X-Frame-Options":           oneOf("DENY", "SAMEORIGIN"),
		"Referrer-Policy": oneOf("no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin",
			"strict-origin", "strict-origin-when-cross-origin", "unsafe-url"),
		"Content-Security-Policy":             policyValue,
		"Content-Security-Policy-Report-Only": policyValue,
		"Permissions-Policy":                  policyValue,
		"Cross-Origin-Resource-Policy":        oneOf("same-origin", "same-site", "cross-origin"),
		"Cross-Origin-Opener-Policy":          oneOf("same-origin", "same-origin-allow-popups", "unsafe-none"),
		"Cross-Origin-Embedder-Policy":        oneOf("require-corp", "credentialless", "unsafe-none"),
	}
	// Only headers that reveal the origin's software may be removed.
	headerRemove = map[string]bool{"Server": true, "X-Powered-By": true, "X-AspNet-Version": true, "X-AspNetMvc-Version": true, "X-Generator": true}
)

// policyValue accepts a CSP or Permissions-Policy value: up to 2 KiB of printable ASCII that can
// neither close the Caddyfile token nor be read as a placeholder.
func policyValue(v string) bool { return len(v) <= 2048 && policyRE.MatchString(v) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// RecommendedHeaders is the policy the dashboard offers as a starting point.
func RecommendedHeaders() HeaderPolicy {
	return HeaderPolicy{Set: map[string]string{
		"Strict-Transport-Security":    "max-age=31536000",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "SAMEORIGIN",
		"Referrer-Policy":              "strict-origin-when-cross-origin",
		"Cross-Origin-Resource-Policy": "same-site",
	}, Remove: []string{"Server", "X-Powered-By"}}
}

// validate canonicalises header names and checks every name and value.
func (p *HeaderPolicy) validate() error {
	if len(p.Set) == 0 && len(p.Remove) == 0 {
		return fmt.Errorf("response_headers: set or remove at least one header")
	}
	set := make(map[string]string, len(p.Set))
	for name, value := range p.Set {
		n := http.CanonicalHeaderKey(strings.TrimSpace(name))
		check, ok := headerSet[n]
		if !ok {
			return fmt.Errorf("response_headers: %q is not a header a policy may set", name)
		}
		if _, dup := set[n]; dup {
			return fmt.Errorf("response_headers: %s given twice", n)
		}
		v := strings.TrimSpace(value)
		if !check(v) {
			return fmt.Errorf("response_headers: invalid value for %s", n)
		}
		set[n] = v
	}
	p.Set = set
	seen := map[string]bool{}
	for i, name := range p.Remove {
		n := http.CanonicalHeaderKey(strings.TrimSpace(name))
		if !headerRemove[n] {
			return fmt.Errorf("response_headers: %q cannot be removed (only Server, X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version, X-Generator)", name)
		}
		if seen[n] {
			return fmt.Errorf("response_headers: %s removed twice", n)
		}
		if _, ok := p.Set[n]; ok {
			return fmt.Errorf("response_headers: %s both set and removed", n)
		}
		seen[n] = true
		p.Remove[i] = n
	}
	sort.Strings(p.Remove)
	return nil
}

// caddyLines renders the policy as the lines of a deferred Caddy header block, in a stable order.
// "?" sets a header only when the response lacks it.
func (p *HeaderPolicy) caddyLines() []string {
	names := make([]string, 0, len(p.Set))
	for n := range p.Set {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []string
	prefix := "?"
	if p.Override {
		prefix = ""
	}
	for _, n := range names {
		out = append(out, fmt.Sprintf("%s%s `%s`", prefix, n, p.Set[n]))
	}
	for _, n := range p.Remove {
		out = append(out, "-"+n)
	}
	return append(out, "defer")
}

// errorLines are the same headers for responses written through Caddy's error path (a Coraza
// refusal or an unreachable origin is a handler error: the site's header block does not apply to it).
func (p *HeaderPolicy) errorLines() []string {
	lines := p.caddyLines()
	return lines[:len(lines)-1] // no origin response to wait for
}
