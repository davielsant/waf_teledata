// Package wafintel is the waf_intel Caddy handler (ADR-0011): it matches the client address against
// the local threat-intelligence snapshot before any other inspection, so listed sources are refused
// cheaply. It reads only a local file written by waf-agent; it never calls the control plane while
// serving requests (ADR-0001).
//
//	waf_intel {
//		site     shop
//		snapshot /bundles/intel/snapshot.json
//		mode     block | monitor
//		spool    /spool
//	}
//
// block entries are refused with 403 (mode block) or logged and passed (mode monitor). score entries
// are logged at most once per address and site every SignalInterval and always passed; they feed
// behavioural detection later. allow entries short-circuit everything else. Every decision becomes a
// redacted security event in the waf_events spool.
package wafintel

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/davielsant/waf_teledata/dataplane/caddy/wafevents"
	"github.com/davielsant/waf_teledata/dataplane/intel"
)

// Rule IDs of intel events (own range 100900-100999).
const (
	RuleBlock  = 100900
	RuleSignal = 100901
)

// Request variables read by waf_ratelimit and waf_bot.
const (
	VarCrawler = "waf_crawler"     // "verified:", "fake:" or "unverified:" + source when the User-Agent claims a crawler
	VarScore   = "waf_intel_score" // reputation score (int) of score entries
)

// Tunables (variables for tests).
var (
	ReloadInterval = 5 * time.Second
	SignalInterval = 10 * time.Minute
	maxSignalKeys  = 50000
)

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("waf_intel", parseCaddyfile)
}

var orgRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Handler is one site's waf_intel instance.
type Handler struct {
	Site     string `json:"site"`
	Snapshot string `json:"snapshot"`
	Mode     string `json:"mode"`
	Spool    string `json:"spool"`
	// Org is the site's organization: its own intel entries apply, other organizations' never do
	// (ADR-0015). Empty: global entries only.
	Org string `json:"org,omitempty"`

	loader *loader
	spool  *wafevents.Spooler
	logger *zap.Logger
	now    func() time.Time

	signals *signalCache
}

// signalCache remembers when each address last produced a signal event.
type signalCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.waf_intel", New: func() caddy.Module { return new(Handler) }}
}

// Provision attaches the shared snapshot loader and the spool.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	if h.now == nil {
		h.now = time.Now
	}
	h.loader = loaderFor(h.Snapshot, h.logger)
	sp, err := wafevents.SpoolerFor(h.Spool)
	if err != nil {
		return fmt.Errorf("waf_intel: %w", err)
	}
	h.spool = sp
	h.signals = &signalCache{seen: map[string]time.Time{}}
	return nil
}

// Validate refuses incomplete configurations.
func (h *Handler) Validate() error {
	switch {
	case h.Site == "" || strings.ContainsAny(h.Site, "/\\ "):
		return fmt.Errorf("waf_intel: invalid site %q", h.Site)
	case !strings.HasPrefix(h.Snapshot, "/"):
		return fmt.Errorf("waf_intel: snapshot must be an absolute path")
	case h.Org != "" && !orgRE.MatchString(h.Org):
		return fmt.Errorf("waf_intel: invalid org %q", h.Org)
	case h.Mode != "block" && h.Mode != "monitor":
		return fmt.Errorf("waf_intel: mode must be block or monitor, got %q", h.Mode)
	case !strings.HasPrefix(h.Spool, "/"):
		return fmt.Errorf("waf_intel: spool must be an absolute path")
	}
	return nil
}

// ServeHTTP never blocks on I/O: the lookup is in memory and events are enqueued without waiting.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	ipStr, _ := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string)
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return next.ServeHTTP(w, r)
	}
	now := h.now()
	t := h.loader.table()
	// Crawler verification for waf_ratelimit / waf_bot: a claimed crawler is verified only from its
	// published ranges (no reverse DNS on the request path).
	if c, ok := intel.ClaimedCrawler(r.UserAgent()); ok {
		// Without the crawler's ranges in the snapshot it cannot be verified either way: never call
		// it fake (a real crawler would be refused), only unverified.
		state := "unverified:"
		switch {
		case t.AllowedBy(addr, now, c.Source):
			state = "verified:"
		case t.HasRanges(c.Source):
			state = "fake:"
		}
		caddyhttp.SetVar(r.Context(), VarCrawler, state+c.Source)
	}
	v := t.LookupOrg(addr, h.Org, now)
	if v.Action == intel.Score {
		caddyhttp.SetVar(r.Context(), VarScore, v.Score)
	}
	switch v.Action {
	case intel.Block:
		action := "detected"
		if h.Mode == "block" {
			action = "blocked"
		}
		h.emit(r, ipStr, now, action, RuleBlock, "IP reputation: source listed by "+strings.Join(v.Sources, ", "), "CRITICAL", v)
		if h.Mode == "block" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden\n"))
			return nil
		}
	case intel.Score:
		if h.signals.first(ipStr, now) {
			h.emit(r, ipStr, now, "detected", RuleSignal, fmt.Sprintf("IP reputation signal (score %d): %s", v.Score, strings.Join(v.Sources, ", ")), "NOTICE", v)
		}
	}
	return next.ServeHTTP(w, r)
}

func (h *Handler) emit(r *http.Request, ip string, now time.Time, action string, rule int, msg, severity string, v intel.Verdict) {
	var id [12]byte
	_, _ = rand.Read(id[:])
	ev := wafevents.FromRequest(h.Site, ip, r, now, "intel-"+hex.EncodeToString(id[:]))
	ev.Action, ev.Engine, ev.Severity = action, "waf_intel", severity
	if action == "blocked" {
		ev.Status = http.StatusForbidden
	}
	ev.Rules = []wafevents.Rule{wafevents.RuleFor(rule, msg, severity, "matched "+v.CIDR, []string{"attack-reputation-ip", "teledata/intel"})}
	if err := h.spool.EnqueueEvent(ev); err != nil {
		h.logger.Warn("intel event dropped", zap.Error(err))
	}
}

// first reports whether ip has not produced a signal event in the last SignalInterval.
func (c *signalCache) first(ip string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if last, ok := c.seen[ip]; ok && now.Sub(last) < SignalInterval {
		return false
	}
	if len(c.seen) >= maxSignalKeys { // bounded memory under address floods
		c.seen = map[string]time.Time{}
	}
	c.seen[ip] = now
	return true
}

// loader keeps the parsed snapshot of one file, shared by every site of the process, and reloads it
// when the file changes. A missing or invalid file never replaces a good table.
type loader struct {
	path   string
	logger *zap.Logger
	cur    atomic.Pointer[intel.Table]
	mod    time.Time
	size   int64
}

var (
	loadersMu sync.Mutex
	loaders   = map[string]*loader{}
)

func loaderFor(path string, logger *zap.Logger) *loader {
	loadersMu.Lock()
	defer loadersMu.Unlock()
	if l, ok := loaders[path]; ok {
		return l
	}
	l := &loader{path: path, logger: logger}
	l.reload()
	go func() {
		for range time.Tick(ReloadInterval) {
			l.reload()
		}
	}()
	loaders[path] = l
	return l
}

func (l *loader) table() *intel.Table { return l.cur.Load() }

func (l *loader) reload() {
	fi, err := os.Stat(l.path)
	if err != nil {
		if l.size != -1 {
			l.logger.Warn("intel snapshot not available; no reputation entries enforced", zap.String("path", l.path), zap.Error(err))
			l.size = -1
		}
		return
	}
	if fi.ModTime().Equal(l.mod) && fi.Size() == l.size {
		return
	}
	raw, err := os.ReadFile(l.path)
	if err != nil {
		l.logger.Error("read intel snapshot", zap.Error(err))
		return
	}
	t, err := intel.Parse(raw)
	if err != nil {
		l.logger.Error("invalid intel snapshot ignored; keeping the previous one", zap.Error(err))
		l.mod, l.size = fi.ModTime(), fi.Size()
		return
	}
	l.cur.Store(t)
	l.mod, l.size = fi.ModTime(), fi.Size()
	l.logger.Info("intel snapshot loaded", zap.String("version", t.Version), zap.Int("entries", t.Entries))
}

func parseCaddyfile(hp httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h := new(Handler)
	err := h.UnmarshalCaddyfile(hp.Dispenser)
	return h, err
}

// UnmarshalCaddyfile parses the waf_intel block.
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			key := d.Val()
			if !d.NextArg() {
				return d.ArgErr()
			}
			switch key {
			case "site":
				h.Site = d.Val()
			case "snapshot":
				h.Snapshot = d.Val()
			case "mode":
				h.Mode = d.Val()
			case "spool":
				h.Spool = d.Val()
			case "org":
				h.Org = d.Val()
			default:
				return d.Errf("waf_intel: unknown option %q", key)
			}
		}
	}
	return nil
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)
