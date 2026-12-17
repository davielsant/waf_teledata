package wafbehavior

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

func init() {
	caddy.RegisterModule(RateLimit{})
	caddy.RegisterModule(Bot{})
	caddy.RegisterModule(API{})
	caddy.RegisterModule(WebSocket{})
	httpcaddyfile.RegisterHandlerDirective("waf_websocket", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		m := new(WebSocket)
		return m, m.UnmarshalCaddyfile(h.Dispenser)
	})
	httpcaddyfile.RegisterHandlerDirective("waf_ratelimit", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		m := new(RateLimit)
		return m, m.UnmarshalCaddyfile(h.Dispenser)
	})
	httpcaddyfile.RegisterHandlerDirective("waf_bot", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		m := new(Bot)
		return m, m.UnmarshalCaddyfile(h.Dispenser)
	})
	httpcaddyfile.RegisterHandlerDirective("waf_api", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		m := new(API)
		return m, m.UnmarshalCaddyfile(h.Dispenser)
	})
}

// RateLimit is the waf_ratelimit handler of one site.
type RateLimit struct {
	common

	limits   []rateRule
	logins   []loginRule
	baseline *baseline
	em       *emitter
	usage    *usageEntry
	logger   *zap.Logger
	now      func() time.Time
}

type rateRule struct {
	behavior.RateLimit
	lim *limiter
}

type loginRule struct {
	behavior.LoginRule
	lim      *limiter
	stuffing *stuffing
}

// CaddyModule returns the Caddy module information.
func (RateLimit) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.waf_ratelimit", New: func() caddy.Module { return new(RateLimit) }}
}

// UnmarshalCaddyfile parses the directive block.
func (h *RateLimit) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { return h.common.unmarshal(d) }

// Validate checks the directive.
func (h *RateLimit) Validate() error { return h.validate("waf_ratelimit") }

// Provision loads the policy and attaches the process-wide limiters.
func (h *RateLimit) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	return h.setup()
}

func (h *RateLimit) setup() error {
	if h.now == nil {
		h.now = time.Now
	}
	p, err := loadPolicy(h.Policy, h.Site)
	if err != nil {
		return fmt.Errorf("waf_ratelimit: %w", err)
	}
	if h.em, err = newEmitter(h.Site, h.Spool); err != nil {
		return fmt.Errorf("waf_ratelimit: %w", err)
	}
	h.usage = usageFor(h.Site, h.Spool, h.em.spool)
	for _, r := range p.RateLimits {
		id := fmt.Sprintf("rl|%s|%s|%s|%d|%d", h.Site, r.Name, r.Key, r.Requests, r.WindowSeconds)
		h.limits = append(h.limits, rateRule{RateLimit: r, lim: limiterFor(id, float64(r.Requests), float64(r.Requests)/float64(r.WindowSeconds))})
	}
	for _, l := range p.LoginProtection {
		id := fmt.Sprintf("login|%s|%s|%d|%d", h.Site, l.Name, l.MaxFailures, l.WindowSeconds)
		h.logins = append(h.logins, loginRule{LoginRule: l, lim: limiterFor(id, float64(l.MaxFailures), float64(l.MaxFailures)/float64(l.WindowSeconds)),
			stuffing: stuffingFor(h.Site + "|" + l.Name)})
	}
	if p.Baseline != nil && p.Baseline.Factor > 0 {
		h.baseline = baselineFor(h.Site, p.Baseline.Factor, p.Baseline.MinPerMinute)
	}
	return nil
}

func matchPrefix(path, prefix string) bool {
	return prefix == "/" || path == prefix || strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")+"/")
}

// ServeHTTP applies the site's rules in order; nothing here waits on I/O.
func (h *RateLimit) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	h.usage.n.Add(1) // usage metering: every request the site receives
	now := h.now()
	ip := clientIP(r)
	if h.baseline != nil {
		if n, limit, spike := h.baseline.add(now); spike {
			markSpike(h.Site, now)
			h.em.emit(r, ip, now, "spike", time.Minute, event{action: "detected", severity: "WARNING", rule: RuleTrafficSpike, category: "traffic-spike",
				msg: "Traffic spike above the learned baseline", data: fmt.Sprintf("%d requests this minute, threshold %d", n, limit)})
		}
	}
	verified := strings.HasPrefix(strVar(r, varCrawler), "verified:")
	block := h.Mode == "block"

	for _, rl := range h.limits {
		if !matchPrefix(r.URL.Path, rl.PathPrefix) || !behavior.MatchMethod(rl.Methods, r.Method) {
			continue
		}
		if verified && rl.Key != behavior.KeySite && !rl.IncludeCrawlers {
			continue
		}
		key, shown := ip, ip
		switch rl.Key {
		case behavior.KeySite:
			key, shown = "site", "site"
		case behavior.KeySession:
			if c, err := r.Cookie(rl.SessionCookie); err == nil && c.Value != "" {
				key = "s:" + hashKey(c.Value)
				shown = "session " + key[2:]
			}
		}
		ok, until := rl.lim.take(key, now, time.Duration(rl.BlockSeconds)*time.Second)
		if ok {
			continue
		}
		enforce := block && rl.Action == behavior.ActionBlock
		action, status := "detected", 0
		if enforce {
			action, status = "blocked", http.StatusTooManyRequests
		}
		h.em.emit(r, ip, now, "rl|"+rl.Name+"|"+key, time.Minute, event{action: action, status: status, severity: "WARNING", rule: RuleRateLimit,
			category: "rate-limit", msg: "Rate limit " + rl.Name + " exceeded",
			data: fmt.Sprintf("key %s: more than %d requests in %d s", shown, rl.Requests, rl.WindowSeconds)})
		if enforce {
			refuse(w, http.StatusTooManyRequests, until, now)
			return nil
		}
	}

	var watch []loginRule
	for _, lr := range h.logins {
		if !matchPrefix(r.URL.Path, lr.Path) || lr.Path == "/" || !behavior.MatchMethod(lr.Methods, r.Method) {
			continue
		}
		if locked, until := lr.lim.blocked(ip, now); locked {
			enforce := block && lr.Action == behavior.ActionBlock
			action, status := "detected", 0
			if enforce {
				action, status = "blocked", http.StatusTooManyRequests
			}
			h.em.emit(r, ip, now, "lr|"+lr.Name+"|"+ip, time.Minute, event{action: action, status: status, severity: "WARNING", rule: RuleLoginRefused,
				category: "brute-force", msg: "Login attempt from a locked address (" + lr.Name + ")", data: "locked until " + until.UTC().Format(time.RFC3339)})
			if enforce {
				refuse(w, http.StatusTooManyRequests, until, now)
				return nil
			}
		}
		watch = append(watch, lr)
	}
	if len(watch) == 0 {
		return next.ServeHTTP(w, r)
	}

	rec := &statusRecorder{ResponseWriterWrapper: &caddyhttp.ResponseWriterWrapper{ResponseWriter: w}}
	err := next.ServeHTTP(rec, r)
	status := rec.status
	var he caddyhttp.HandlerError
	if err != nil && errors.As(err, &he) && status == 0 {
		status = he.StatusCode
	}
	for _, lr := range watch {
		if !slices.Contains(lr.FailureStatus, status) {
			continue
		}
		end := h.now()
		if n, addrs, alert := lr.stuffing.add(ip, end, lr.StuffingFailuresPerMinute); alert {
			h.em.emit(r, ip, end, "stuff|"+lr.Name, time.Minute, event{action: "detected", severity: "CRITICAL", rule: RuleStuffing, category: "credential-stuffing",
				msg: "Credential stuffing suspected on " + lr.Name, data: fmt.Sprintf("%d failed logins from %d addresses in the current minute", n, addrs)})
		}
		if locked, until := lr.lim.fail(ip, end, time.Duration(lr.BlockSeconds)*time.Second); locked {
			action := "detected"
			if block && lr.Action == behavior.ActionBlock {
				action = "blocked"
			}
			h.em.emit(r, ip, end, "bf|"+lr.Name+"|"+ip, time.Minute, event{action: action, status: status, severity: "CRITICAL", rule: RuleBruteForce,
				category: "brute-force", msg: "Login brute force on " + lr.Name,
				data: fmt.Sprintf("%d failed logins in %d s; address locked until %s", lr.MaxFailures, lr.WindowSeconds, until.UTC().Format(time.RFC3339))})
		}
	}
	return err
}

// stuffing counts failed logins of one rule per minute across all addresses.
type stuffing struct {
	mu      sync.Mutex
	minute  int64
	count   int
	addrs   map[string]struct{}
	alerted bool
}

var (
	stuffingMu  sync.Mutex
	stuffingAll = map[string]*stuffing{}
)

func stuffingFor(id string) *stuffing {
	stuffingMu.Lock()
	defer stuffingMu.Unlock()
	if s, ok := stuffingAll[id]; ok {
		return s
	}
	s := &stuffing{addrs: map[string]struct{}{}}
	stuffingAll[id] = s
	return s
}

func (s *stuffing) add(ip string, now time.Time, threshold int) (int, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := now.Unix() / 60; m != s.minute {
		s.minute, s.count, s.alerted = m, 0, false
		s.addrs = map[string]struct{}{}
	}
	s.count++
	if len(s.addrs) < 10000 {
		s.addrs[ip] = struct{}{}
	}
	if threshold > 0 && s.count >= threshold && !s.alerted {
		s.alerted = true
		return s.count, len(s.addrs), true
	}
	return s.count, len(s.addrs), false
}

// baseline learns requests per minute (exponential average) and flags a minute far above it.
type baseline struct {
	mu      sync.Mutex
	factor  float64
	minimum int
	minute  int64
	count   int
	ewma    float64
	windows int
	alerted bool
}

var (
	baselineMu  sync.Mutex
	baselineAll = map[string]*baseline{}
)

// WarmupMinutes are needed before spikes are reported.
var WarmupMinutes = 5

func baselineFor(site string, factor float64, minimum int) *baseline {
	baselineMu.Lock()
	defer baselineMu.Unlock()
	if b, ok := baselineAll[site]; ok {
		b.mu.Lock()
		b.factor, b.minimum = factor, minimum
		b.mu.Unlock()
		return b
	}
	b := &baseline{factor: factor, minimum: minimum}
	baselineAll[site] = b
	return b
}

func (b *baseline) threshold() int {
	return int(math.Max(float64(b.minimum), b.factor*b.ewma))
}

// add counts one request; it reports the minute's count, the threshold and whether this request
// crossed it (once per minute).
func (b *baseline) add(now time.Time) (int, int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := now.Unix() / 60
	if m != b.minute {
		if b.minute != 0 {
			// Missing minutes count as zero traffic; spike minutes are capped at the threshold so an
			// attack does not raise the baseline it is measured against.
			c := float64(b.count)
			if b.windows >= WarmupMinutes {
				c = math.Min(c, float64(b.threshold()))
			}
			for i := int64(0); i < min(m-b.minute, 60); i++ {
				if b.windows == 0 {
					b.ewma = c
				} else {
					b.ewma = 0.8*b.ewma + 0.2*c
				}
				b.windows++
				c = 0
			}
		}
		b.minute, b.count, b.alerted = m, 0, false
	}
	b.count++
	limit := b.threshold()
	if b.windows >= WarmupMinutes && !b.alerted && b.count > limit {
		b.alerted = true
		return b.count, limit, true
	}
	return b.count, limit, false
}

var (
	_ caddy.Provisioner           = (*RateLimit)(nil)
	_ caddy.Validator             = (*RateLimit)(nil)
	_ caddyhttp.MiddlewareHandler = (*RateLimit)(nil)
	_ caddyfile.Unmarshaler       = (*RateLimit)(nil)
)
