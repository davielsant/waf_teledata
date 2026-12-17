// Package inspectlimit bounds how many requests are in WAF inspection at once. Inspection is
// CPU-bound (docs/audit/PERFORMANCE_AUDIT.md), so without a bound a few expensive bodies can occupy
// every core. Three bounds apply, always taken in the same order (site, organization, node), so two
// requests can never wait on each other:
//   - max_concurrent: per site;
//   - org_max_concurrent: shared by all sites of one organization on this node (optional), so one
//     customer cannot take the node from the others (L-050);
//   - node_max_concurrent: shared by every site on this node, which also bounds the memory held by
//     inspections in progress (L-018).
//
// When a bound is reached and no slot frees up within wait_timeout, the request is refused with 503
// and counted. It is never forwarded without inspection (ADR-0004).
//
// Per-site load figures (admitted, refused per bound, time waited, peak concurrency) are kept in
// memory and taken once a minute by the usage metering of wafbehavior (TakeStats), which writes them
// to the spool with the request counts.
package inspectlimit

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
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

// Handler admits requests into the rest of the route (the WAF and the proxy).
type Handler struct {
	MaxConcurrent     int            `json:"max_concurrent,omitempty"`
	WaitTimeout       caddy.Duration `json:"wait_timeout,omitempty"`
	Site              string         `json:"site,omitempty"`
	Org               string         `json:"org,omitempty"`
	OrgMaxConcurrent  int            `json:"org_max_concurrent,omitempty"`
	NodeMaxConcurrent int            `json:"node_max_concurrent,omitempty"`

	slots  chan struct{}
	org    chan struct{} // nil: no organization bound
	node   chan struct{} // nil: no node bound
	stats  *siteStats
	logger *zap.Logger
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.inspect_limit", New: func() caddy.Module { return new(Handler) }}
}

var (
	shared   sync.Mutex
	sharedCh = map[string]chan struct{}{} // "org|<id>|<n>" and "node|<n>": survive configuration reloads
)

// sharedSlots returns the process-wide semaphore for key and size. A changed size creates a new
// semaphore; requests holding a slot of the old one release it there.
func sharedSlots(key string, n int) chan struct{} {
	shared.Lock()
	defer shared.Unlock()
	k := key + "|" + strconv.Itoa(n)
	if ch, ok := sharedCh[k]; ok {
		return ch
	}
	ch := make(chan struct{}, n)
	sharedCh[k] = ch
	return ch
}

// Provision sets up the semaphores. Each site block gets its own handler, so max_concurrent is per
// site; the organization and node bounds are shared through process-wide semaphores.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	h.setup()
	return nil
}

func (h *Handler) setup() {
	if h.WaitTimeout == 0 {
		h.WaitTimeout = caddy.Duration(time.Second)
	}
	h.slots = make(chan struct{}, h.MaxConcurrent)
	if h.Org != "" && h.OrgMaxConcurrent > 0 {
		h.org = sharedSlots("org|"+h.Org, h.OrgMaxConcurrent)
	}
	if h.NodeMaxConcurrent > 0 {
		h.node = sharedSlots("node", h.NodeMaxConcurrent)
	}
	h.stats = statsFor(h.Site, h.MaxConcurrent)
}

// Validate refuses a configuration without a positive limit: an unbounded "limit" would be silent.
func (h *Handler) Validate() error {
	if h.MaxConcurrent <= 0 {
		return fmt.Errorf("inspect_limit: max_concurrent must be > 0, got %d", h.MaxConcurrent)
	}
	if h.WaitTimeout < 0 || h.OrgMaxConcurrent < 0 || h.NodeMaxConcurrent < 0 {
		return fmt.Errorf("inspect_limit: negative wait_timeout or limit")
	}
	return nil
}

// Bounds named in the refusal log and the statistics.
const (
	BoundSite = "site"
	BoundOrg  = "org"
	BoundNode = "node"
)

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	start := time.Now()
	timer := time.NewTimer(time.Duration(h.WaitTimeout))
	defer timer.Stop()
	var held []chan struct{}
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			<-held[i]
		}
	}
	for _, b := range []struct {
		name string
		ch   chan struct{}
	}{{BoundSite, h.slots}, {BoundOrg, h.org}, {BoundNode, h.node}} {
		if b.ch == nil {
			continue
		}
		select {
		case b.ch <- struct{}{}:
			held = append(held, b.ch)
		case <-timer.C:
			release()
			h.stats.refuse(b.name)
			if h.stats.logDue(start) {
				h.logger.Warn("inspection limit reached, request refused",
					zap.String("site", h.Site), zap.String("bound", b.name), zap.String("host", r.Host),
					zap.Int("site_max_concurrent", h.MaxConcurrent), zap.Int("org_max_concurrent", h.OrgMaxConcurrent),
					zap.Int("node_max_concurrent", h.NodeMaxConcurrent))
			}
			w.Header().Set("Retry-After", "1")
			return caddyhttp.Error(http.StatusServiceUnavailable, fmt.Errorf("inspection limit reached (%s)", b.name))
		case <-r.Context().Done():
			release()
			return caddyhttp.Error(http.StatusServiceUnavailable, r.Context().Err())
		}
	}
	h.stats.admit(time.Since(start))
	defer func() {
		h.stats.done()
		release()
	}()
	return next.ServeHTTP(w, r)
}

// UnmarshalCaddyfile parses:
//
//	inspect_limit {
//	    max_concurrent      <n>
//	    wait_timeout        <duration>
//	    site                <name>
//	    org                 <uuid>
//	    org_max_concurrent  <n>
//	    node_max_concurrent <n>
//	}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	for d.NextBlock(0) {
		key := d.Val()
		if !d.NextArg() {
			return d.ArgErr()
		}
		val := d.Val()
		var err error
		switch key {
		case "max_concurrent":
			h.MaxConcurrent, err = strconv.Atoi(val)
		case "org_max_concurrent":
			h.OrgMaxConcurrent, err = strconv.Atoi(val)
		case "node_max_concurrent":
			h.NodeMaxConcurrent, err = strconv.Atoi(val)
		case "wait_timeout":
			var dur time.Duration
			dur, err = caddy.ParseDuration(val)
			h.WaitTimeout = caddy.Duration(dur)
		case "site":
			h.Site = val
		case "org":
			h.Org = val
		default:
			return d.Errf("unknown inspect_limit option %q", key)
		}
		if err != nil {
			return d.Errf("%s: %v", key, err)
		}
	}
	return nil
}

func parseCaddyfile(hp httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var h Handler
	err := h.UnmarshalCaddyfile(hp.Dispenser)
	return &h, err
}

// siteStats are one site's load figures since the last TakeStats.
type siteStats struct {
	limit                   atomic.Int64
	admitted, waitNanos     atomic.Int64
	refusedSite, refusedOrg atomic.Int64
	refusedNode             atomic.Int64
	inflight, peak          atomic.Int64
	lastLog                 atomic.Int64 // unix nanos of the last refusal logged
}

func (s *siteStats) admit(waited time.Duration) {
	s.admitted.Add(1)
	s.waitNanos.Add(int64(waited))
	n := s.inflight.Add(1)
	for {
		p := s.peak.Load()
		if n <= p || s.peak.CompareAndSwap(p, n) {
			return
		}
	}
}

func (s *siteStats) done() { s.inflight.Add(-1) }

func (s *siteStats) refuse(bound string) {
	switch bound {
	case BoundSite:
		s.refusedSite.Add(1)
	case BoundOrg:
		s.refusedOrg.Add(1)
	default:
		s.refusedNode.Add(1)
	}
}

// logDue allows one refusal log line per second per site: a flood must not become a log flood.
func (s *siteStats) logDue(now time.Time) bool {
	last := s.lastLog.Load()
	return now.UnixNano()-last >= int64(time.Second) && s.lastLog.CompareAndSwap(last, now.UnixNano())
}

var (
	statsMu sync.Mutex
	stats   = map[string]*siteStats{}
)

func statsFor(site string, limit int) *siteStats {
	statsMu.Lock()
	defer statsMu.Unlock()
	s, ok := stats[site]
	if !ok {
		s = &siteStats{}
		stats[site] = s
	}
	s.limit.Store(int64(limit))
	return s
}

// Stats is one site's load during one interval.
type Stats struct {
	Admitted     int64 // requests admitted to inspection
	RefusedSite  int64 // refused at the site bound
	RefusedOrg   int64 // refused at the organization bound
	RefusedNode  int64 // refused at the node bound
	WaitMillis   int64 // total time admitted requests waited for a slot
	PeakInflight int64 // most requests in inspection at once
	Limit        int64 // the site's max_concurrent
}

// TakeStats returns every site's figures since the previous call and starts a new interval.
func TakeStats() map[string]Stats {
	statsMu.Lock()
	defer statsMu.Unlock()
	out := make(map[string]Stats, len(stats))
	for site, s := range stats {
		st := Stats{Admitted: s.admitted.Swap(0), RefusedSite: s.refusedSite.Swap(0), RefusedOrg: s.refusedOrg.Swap(0),
			RefusedNode: s.refusedNode.Swap(0), WaitMillis: s.waitNanos.Swap(0) / int64(time.Millisecond),
			PeakInflight: s.peak.Swap(s.inflight.Load()), Limit: s.limit.Load()}
		if st.Admitted+st.RefusedSite+st.RefusedOrg+st.RefusedNode > 0 {
			out[site] = st
		}
	}
	return out
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)
