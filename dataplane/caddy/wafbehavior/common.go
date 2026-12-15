// Package wafbehavior holds the behavioural Caddy handlers (Phase 5, ADR-0012):
//
//	waf_ratelimit  token-bucket rate limits, login brute-force protection, credential-stuffing and
//	               traffic-spike detection
//	waf_bot        bot scoring (User-Agent, headers, velocity, fake crawlers, reputation score)
//
// Both read the site's signed behaviour policy (behavior/<site>.json in the bundle), keep their
// state in memory only, never call another service while serving (ADR-0001) and report decisions
// as redacted security events in the waf_events spool.
package wafbehavior

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
	"github.com/davielsant/waf_teledata/dataplane/caddy/wafevents"
)

// Rule IDs of behavioural events (own range 101000-101099) and their categories.
const (
	RuleRateLimit     = 101000
	RuleBruteForce    = 101010
	RuleLoginRefused  = 101011
	RuleStuffing      = 101020
	RuleTrafficSpike  = 101030
	RuleBotBlocked    = 101040
	RuleBotSuspicious = 101041
	// Phase 7 (ADR-0014).
	RuleChallengeIssued = 101042
	RuleChallengePassed = 101043
	RuleChallengeFailed = 101044
	RuleAPIUndeclared   = 101100 // path or method not in the document
	RuleAPIParameter    = 101101 // path or query parameter violates its schema
	RuleAPIBody         = 101102 // request body missing, not JSON or violating its schema
)

// Spike state shared between handlers of a site: waf_ratelimit marks a spike, waf_bot lowers its
// challenge threshold while it lasts (adaptive challenges, ADR-0014).
var (
	spikeMu    sync.Mutex
	spikeUntil = map[string]time.Time{}
)

// spikeHold keeps a site "under spike" for this long after the last request above the threshold.
const spikeHold = 2 * time.Minute

func markSpike(site string, now time.Time) {
	spikeMu.Lock()
	spikeUntil[site] = now.Add(spikeHold)
	spikeMu.Unlock()
}

func spiking(site string, now time.Time) bool {
	spikeMu.Lock()
	defer spikeMu.Unlock()
	return now.Before(spikeUntil[site])
}

// Request variables shared with waf_intel.
const (
	varCrawler  = "waf_crawler"
	varScore    = "waf_intel_score"
	varBotScore = "waf_bot_score"
)

// common is the configuration shared by the handlers.
type common struct {
	Site   string `json:"site"`
	Policy string `json:"policy"`
	Mode   string `json:"mode"` // block | monitor (detection-mode sites)
	Spool  string `json:"spool"`
}

func (c *common) validate(name string) error {
	switch {
	case c.Site == "" || strings.ContainsAny(c.Site, "/\\ "):
		return fmt.Errorf("%s: invalid site %q", name, c.Site)
	case !strings.HasPrefix(c.Policy, "/"):
		return fmt.Errorf("%s: policy must be an absolute path", name)
	case c.Mode != "block" && c.Mode != "monitor":
		return fmt.Errorf("%s: mode must be block or monitor", name)
	case !strings.HasPrefix(c.Spool, "/"):
		return fmt.Errorf("%s: spool must be an absolute path", name)
	}
	return nil
}

func (c *common) unmarshal(d *caddyfile.Dispenser) error { return c.unmarshalWith(d, nil) }

// unmarshalWith parses the common options; extra handles handler-specific ones.
func (c *common) unmarshalWith(d *caddyfile.Dispenser, extra func(key, val string) error) error {
	for d.Next() {
		for d.NextBlock(0) {
			key := d.Val()
			if !d.NextArg() {
				return d.ArgErr()
			}
			switch key {
			case "site":
				c.Site = d.Val()
			case "policy":
				c.Policy = d.Val()
			case "mode":
				c.Mode = d.Val()
			case "spool":
				c.Spool = d.Val()
			default:
				if extra == nil {
					return d.Errf("unknown option %q", key)
				}
				if err := extra(key, d.Val()); err != nil {
					return d.Err(err.Error())
				}
			}
		}
	}
	return nil
}

// loadPolicy reads and re-validates a behaviour file; a file for another site is refused.
func loadPolicy(path, site string) (*behavior.Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read behaviour policy: %w", err)
	}
	var f behavior.File
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse behaviour policy: %w", err)
	}
	if f.Site != site {
		return nil, fmt.Errorf("behaviour policy is for site %q, not %q", f.Site, site)
	}
	if err := f.Policy.Normalize(); err != nil {
		return nil, err
	}
	return &f.Policy, nil
}

func clientIP(r *http.Request) string {
	ip, _ := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string)
	return ip
}

func strVar(r *http.Request, name string) string {
	v, _ := caddyhttp.GetVar(r.Context(), name).(string)
	return v
}

// hashKey keeps session identifiers out of memory dumps and events.
func hashKey(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

// emitter writes events, at most one per dedupe key and interval (floods produce one event per
// key and minute, not one per request).
type emitter struct {
	site  string
	spool *wafevents.Spooler
	mu    sync.Mutex
	last  map[string]time.Time
}

func newEmitter(site, spool string) (*emitter, error) {
	sp, err := wafevents.SpoolerFor(spool)
	if err != nil {
		return nil, err
	}
	return &emitter{site: site, spool: sp, last: map[string]time.Time{}}, nil
}

func (e *emitter) due(key string, now time.Time, every time.Duration) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t, ok := e.last[key]; ok && now.Sub(t) < every {
		return false
	}
	if len(e.last) >= 50000 {
		e.last = map[string]time.Time{}
	}
	e.last[key] = now
	return true
}

type event struct {
	action, severity, msg, data, category string
	rule, status                          int
}

func (e *emitter) emit(r *http.Request, ip string, now time.Time, dedupe string, every time.Duration, ev event) {
	if !e.due(dedupe, now, every) {
		return
	}
	var id [12]byte
	_, _ = rand.Read(id[:])
	out := wafevents.FromRequest(e.site, ip, r, now, "behav-"+hex.EncodeToString(id[:]))
	out.Action, out.Engine, out.Severity, out.Status = ev.action, "waf_behavior", ev.severity, ev.status
	out.Rules = []wafevents.Rule{wafevents.RuleFor(ev.rule, ev.msg, ev.severity, ev.data, []string{"attack-" + ev.category, "teledata/behavior"})}
	_ = e.spool.EnqueueEvent(out)
}

// statusRecorder captures the response status for login-failure counting.
type statusRecorder struct {
	*caddyhttp.ResponseWriterWrapper
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriterWrapper.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriterWrapper.Write(b)
}

func refuse(w http.ResponseWriter, status int, until, now time.Time) {
	if !until.IsZero() {
		secs := int(until.Sub(now).Seconds() + 0.999)
		w.Header().Set("Retry-After", fmt.Sprint(max(1, secs)))
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(http.StatusText(status) + "\n"))
}
