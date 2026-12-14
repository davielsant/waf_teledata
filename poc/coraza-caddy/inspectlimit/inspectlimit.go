// Package inspectlimit bounds the number of requests a site may have in WAF inspection at once.
// Inspection is CPU-bound (docs/audit/PERFORMANCE_AUDIT.md), so without a bound a few expensive
// bodies can occupy every core. When the bound is reached and no slot frees up within wait_timeout,
// the request is refused with 503 and logged. It is never forwarded without inspection (ADR-0004).
// Phase 0 PoC module, compiled into Caddy with xcaddy.
package inspectlimit

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("inspect_limit", parseCaddyfile)
}

// Handler admits at most MaxConcurrent requests into the rest of the route (the WAF and the proxy).
type Handler struct {
	MaxConcurrent int            `json:"max_concurrent,omitempty"`
	WaitTimeout   caddy.Duration `json:"wait_timeout,omitempty"`

	slots  chan struct{}
	logger *zap.Logger
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.inspect_limit", New: func() caddy.Module { return new(Handler) }}
}

// Provision sets up the semaphore. Each site block gets its own instance, so the limit is per site.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	if h.WaitTimeout == 0 {
		h.WaitTimeout = caddy.Duration(time.Second)
	}
	h.slots = make(chan struct{}, h.MaxConcurrent)
	return nil
}

// Validate refuses a configuration without a positive limit: an unbounded "limit" would be silent.
func (h *Handler) Validate() error {
	if h.MaxConcurrent <= 0 {
		return fmt.Errorf("inspect_limit: max_concurrent must be > 0, got %d", h.MaxConcurrent)
	}
	if h.WaitTimeout < 0 {
		return fmt.Errorf("inspect_limit: wait_timeout must not be negative")
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	timer := time.NewTimer(time.Duration(h.WaitTimeout))
	defer timer.Stop()
	select {
	case h.slots <- struct{}{}:
	case <-timer.C:
		h.logger.Warn("inspection limit reached, request refused",
			zap.String("host", r.Host), zap.String("method", r.Method), zap.String("path", r.URL.Path),
			zap.Int("max_concurrent", h.MaxConcurrent))
		w.Header().Set("Retry-After", "1")
		return caddyhttp.Error(http.StatusServiceUnavailable, fmt.Errorf("inspection limit reached"))
	case <-r.Context().Done():
		return caddyhttp.Error(http.StatusServiceUnavailable, r.Context().Err())
	}
	defer func() { <-h.slots }()
	return next.ServeHTTP(w, r)
}

// UnmarshalCaddyfile parses:
//
//	inspect_limit {
//	    max_concurrent <n>
//	    wait_timeout   <duration>
//	}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	for d.NextBlock(0) {
		switch d.Val() {
		case "max_concurrent":
			if !d.NextArg() {
				return d.ArgErr()
			}
			n, err := strconv.Atoi(d.Val())
			if err != nil {
				return d.Errf("max_concurrent: %v", err)
			}
			h.MaxConcurrent = n
		case "wait_timeout":
			if !d.NextArg() {
				return d.ArgErr()
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("wait_timeout: %v", err)
			}
			h.WaitTimeout = caddy.Duration(dur)
		default:
			return d.Errf("unknown inspect_limit option %q", d.Val())
		}
	}
	return nil
}

func parseCaddyfile(hp httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var h Handler
	err := h.UnmarshalCaddyfile(hp.Dispenser)
	return &h, err
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)
