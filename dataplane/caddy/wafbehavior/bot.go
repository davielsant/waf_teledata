package wafbehavior

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

// Bot is the waf_bot handler of one site. It scores every request 0-100 from cheap local signals,
// stores the score in the waf_bot_score variable, logs suspicious clients and, in block and challenge
// modes, refuses scores at or above the block score with 403. Challenge mode also sends suspicious
// page navigations a proof-of-work challenge (challenge.go).
type Bot struct {
	common

	cfg      behavior.Bot
	velocity *limiter
	em       *emitter
	logger   *zap.Logger
	now      func() time.Time
}

var (
	// Attack and scanning tools announce themselves; legitimate clients never send these.
	scannerUA = regexp.MustCompile(`(?i)(sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|acunetix|nessus|openvas|w3af|havij|hydra|fimap|commix|jaeles|arachni|skipfish)`)
	// Generic automation libraries: common for legitimate integrations too, so only a weak signal.
	automationUA = regexp.MustCompile(`(?i)^(curl|wget|python-requests|python-urllib|python-httpx|aiohttp|go-http-client|java/|okhttp|libwww-perl|lwp::|scrapy|httpclient|node-fetch|axios|php/|ruby|powershell)`)
)

// CaddyModule returns the Caddy module information.
func (Bot) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.waf_bot", New: func() caddy.Module { return new(Bot) }}
}

// UnmarshalCaddyfile parses the directive block.
func (h *Bot) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { return h.common.unmarshal(d) }

// Validate checks the directive.
func (h *Bot) Validate() error { return h.validate("waf_bot") }

// Provision loads the policy.
func (h *Bot) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	return h.setup()
}

func (h *Bot) setup() error {
	if h.now == nil {
		h.now = time.Now
	}
	p, err := loadPolicy(h.Policy, h.Site)
	if err != nil {
		return fmt.Errorf("waf_bot: %w", err)
	}
	h.cfg = *p.Bot
	if h.cfg.Mode == behavior.ModeChallenge {
		if err := loadChallengeKeys(); err != nil {
			return fmt.Errorf("waf_bot: %w", err)
		}
	}
	v := float64(h.cfg.VelocityPerTenSeconds)
	h.velocity = localLimiterFor(fmt.Sprintf("bot|%s|%d", h.Site, h.cfg.VelocityPerTenSeconds), v, v/10)
	if h.em, err = newEmitter(h.Site, h.Spool); err != nil {
		return fmt.Errorf("waf_bot: %w", err)
	}
	return nil
}

// score returns the bot score of a request and the reasons behind it.
func (h *Bot) score(r *http.Request, ip string, now time.Time) (int, []string) {
	crawler := strVar(r, varCrawler)
	if strings.HasPrefix(crawler, "verified:") {
		return 0, nil
	}
	score, reasons := 0, []string{}
	add := func(n int, why string) { score += n; reasons = append(reasons, why) }
	ua := r.UserAgent()
	switch {
	case strings.HasPrefix(crawler, "fake:"):
		add(100, "claims to be "+strings.TrimPrefix(crawler, "fake:")+" from an address outside its published ranges")
	case scannerUA.MatchString(ua):
		add(90, "scanner User-Agent")
	case ua == "":
		add(50, "no User-Agent")
	case automationUA.MatchString(ua):
		add(30, "automation library User-Agent")
	}
	if r.Header.Get("Accept") == "" {
		add(10, "no Accept header")
	}
	if strings.HasPrefix(ua, "Mozilla/") && r.Header.Get("Accept-Language") == "" {
		add(15, "browser User-Agent without Accept-Language")
	}
	if ok, _ := h.velocity.take(ip, now, 0); !ok {
		add(25, fmt.Sprintf("more than %d requests in 10 s", h.cfg.VelocityPerTenSeconds))
	}
	if rep, ok := caddyhttp.GetVar(r.Context(), varScore).(int); ok && rep > 0 {
		add(rep/2, fmt.Sprintf("reputation score %d", rep))
	}
	return min(score, 100), reasons
}

// ServeHTTP scores the request; it never waits on I/O. In challenge mode it also answers the
// challenge endpoint and sends suspicious page navigations a proof-of-work page (ADR-0014).
func (h *Bot) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	now := h.now()
	ip := clientIP(r)
	enforce := h.Mode == "block" && (h.cfg.Mode == behavior.ActionBlock || h.cfg.Mode == behavior.ModeChallenge)
	challenge := h.Mode == "block" && h.cfg.Mode == behavior.ModeChallenge
	if challenge && r.URL.Path == ChallengePath {
		h.verify(w, r, ip, now)
		return nil
	}
	score, reasons := h.score(r, ip, now)
	caddyhttp.SetVar(r.Context(), varBotScore, score)
	data := fmt.Sprintf("score %d: %s", score, strings.Join(reasons, "; "))
	if score >= h.cfg.BlockScore && enforce {
		h.em.emit(r, ip, now, "botb|"+ip, time.Minute, event{action: "blocked", status: http.StatusForbidden, severity: "CRITICAL", rule: RuleBotBlocked,
			category: "bot", msg: "Automated client refused", data: data})
		refuse(w, http.StatusForbidden, time.Time{}, now)
		return nil
	}
	if challenge {
		threshold := h.cfg.Challenge.Score
		if spiking(h.Site, now) {
			threshold = h.cfg.Challenge.SpikeScore
		}
		if stuffingActive(h.Site, now) && !strings.HasPrefix(strVar(r, varCrawler), "verified:") {
			threshold = 0 // credential stuffing: every browser proves itself once before logging in
		}
		ok := cleared(r, h.Site, ip, now)
		stripClearance(r) // the WAF's cookie never reaches the origin
		if score >= threshold && !ok && navigation(r) {
			h.em.emit(r, ip, now, "chi|"+ip, time.Minute, event{action: "blocked", status: http.StatusForbidden, severity: "NOTICE", rule: RuleChallengeIssued,
				category: "bot", msg: "Browser challenge issued", data: fmt.Sprintf("%s; threshold %d", data, threshold)})
			writeChallenge(w, r, h.Site, ip, h.cfg.Challenge.Difficulty, now)
			return nil
		}
		if ok {
			return next.ServeHTTP(w, r) // a solved challenge clears the client below the block score
		}
	}
	if score >= h.cfg.LogScore {
		h.em.emit(r, ip, now, "botl|"+ip, 10*time.Minute, event{action: "detected", severity: "NOTICE", rule: RuleBotSuspicious,
			category: "bot", msg: "Suspicious automated client", data: data})
	}
	return next.ServeHTTP(w, r)
}

var (
	_ caddy.Provisioner           = (*Bot)(nil)
	_ caddy.Validator             = (*Bot)(nil)
	_ caddyhttp.MiddlewareHandler = (*Bot)(nil)
	_ caddyfile.Unmarshaler       = (*Bot)(nil)
)
