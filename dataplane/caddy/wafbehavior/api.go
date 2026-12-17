package wafbehavior

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/davielsant/waf_teledata/dataplane/apischema"
	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

// API is the waf_api handler of one site (Phase 7, ADR-0014). Requests under a declared prefix must
// match the site's OpenAPI document: undeclared paths and methods, invalid parameters and invalid
// JSON bodies are refused with 400 on blocking sites and recorded everywhere. The body is read up to
// the site's limit and passed on unchanged, so CRS still inspects it.
type API struct {
	common
	// MaxBody is the site's request body limit; larger bodies are left to Coraza, which refuses them.
	MaxBody int64 `json:"max_body"`

	mode    string
	schemas []apiSchema
	em      *emitter
	logger  *zap.Logger
	now     func() time.Time
}

type apiSchema struct {
	prefix       string
	api          *apischema.API
	allowUnknown bool
}

// CaddyModule returns the Caddy module information.
func (API) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.waf_api", New: func() caddy.Module { return new(API) }}
}

// UnmarshalCaddyfile parses the directive block (the common options plus max_body).
func (h *API) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	return h.common.unmarshalWith(d, func(key, val string) error {
		if key != "max_body" {
			return fmt.Errorf("unknown option %q", key)
		}
		_, err := fmt.Sscan(val, &h.MaxBody)
		return err
	})
}

// Validate checks the directive.
func (h *API) Validate() error {
	if h.MaxBody < 1 {
		return fmt.Errorf("waf_api: max_body must be positive")
	}
	return h.validate("waf_api")
}

// Provision loads and compiles the site's documents; an invalid document fails the configuration
// (the agent keeps the last good bundle).
func (h *API) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	return h.setup()
}

func (h *API) setup() error {
	if h.now == nil {
		h.now = time.Now
	}
	p, err := loadPolicy(h.Policy, h.Site)
	if err != nil {
		return fmt.Errorf("waf_api: %w", err)
	}
	if p.API == nil {
		return fmt.Errorf("waf_api: site %s has no api_security policy", h.Site)
	}
	h.mode = p.API.Mode
	h.schemas = nil
	for _, s := range p.API.Schemas {
		a, err := apischema.Compile(s.Spec)
		if err != nil {
			return fmt.Errorf("waf_api: %s: %w", s.PathPrefix, err)
		}
		h.schemas = append(h.schemas, apiSchema{prefix: s.PathPrefix, api: a, allowUnknown: s.UnknownPaths == "allow"})
	}
	sort.Slice(h.schemas, func(i, j int) bool { return len(h.schemas[i].prefix) > len(h.schemas[j].prefix) }) // longest prefix first
	if h.em, err = newEmitter(h.Site, h.Spool); err != nil {
		return fmt.Errorf("waf_api: %w", err)
	}
	return nil
}

func (h *API) match(path string) (*apiSchema, string) {
	for i := range h.schemas {
		s := &h.schemas[i]
		if s.prefix == "/" {
			return s, path
		}
		if path == s.prefix || strings.HasPrefix(path, s.prefix+"/") {
			return s, strings.TrimPrefix(path, s.prefix)
		}
	}
	return nil, ""
}

// ServeHTTP validates the request against the matching document.
func (h *API) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	s, rel := h.match(r.URL.Path)
	if s == nil {
		return next.ServeHTTP(w, r)
	}
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		buf, err := io.ReadAll(io.LimitReader(r.Body, h.MaxBody+1))
		if err != nil {
			return caddyhttp.Error(http.StatusBadRequest, err)
		}
		// Hand the body on unchanged (and the rest of an oversized one, which Coraza refuses).
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), r.Body))
		if int64(len(buf)) > h.MaxBody {
			return next.ServeHTTP(w, r)
		}
		body = buf
	}
	v := s.api.Check(apischema.Request{Method: r.Method, Path: rel, Query: r.URL.Query(), Header: r.Header,
		ContentType: r.Header.Get("Content-Type"), Body: body})
	if v == nil || (s.allowUnknown && v.Where == "path" && v.Keyword == "undeclared") {
		return next.ServeHTTP(w, r)
	}
	rule := RuleAPIParameter
	switch {
	case v.Keyword == "undeclared" && (v.Where == "path" || v.Where == "method"):
		rule = RuleAPIUndeclared
	case strings.HasPrefix(v.Where, "body"):
		rule = RuleAPIBody
	}
	now := h.now()
	ip := clientIP(r)
	block := h.mode == behavior.ActionBlock && h.Mode == "block"
	action, severity := "detected", "WARNING"
	if block {
		action, severity = "blocked", "CRITICAL"
	}
	// The violation names the location and the keyword only, never the value.
	h.em.emit(r, ip, now, fmt.Sprintf("api|%s|%s", ip, v.Error()), time.Minute, event{action: action, status: statusIf(block), severity: severity,
		rule: rule, category: "api-schema", msg: "Request does not match the API schema", data: fmt.Sprintf("%s (schema %s)", v.Error(), s.prefix)})
	if !block {
		return next.ServeHTTP(w, r)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(`{"error":"request does not match the API schema"}` + "\n"))
	return nil
}

func statusIf(block bool) int {
	if block {
		return http.StatusBadRequest
	}
	return 0
}

var (
	_ caddy.Provisioner           = (*API)(nil)
	_ caddy.Validator             = (*API)(nil)
	_ caddyhttp.MiddlewareHandler = (*API)(nil)
	_ caddyfile.Unmarshaler       = (*API)(nil)
)
