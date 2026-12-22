// Package behavior defines the per-site behavioural policy (Phase 5, ADR-0012): rate limits, login
// brute-force and credential-stuffing protection, bot scoring and a traffic baseline. Sites declare
// it in their configuration (validated here); every bundle carries the normalized policy of each
// site as behavior/<site>.json, read by the waf_ratelimit and waf_bot handlers. All state lives in
// the proxy's memory: nothing on the request path calls another service (ADR-0001).
package behavior

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/davielsant/waf_teledata/dataplane/apischema"
)

// Key types of a rate limit.
const (
	KeyIP      = "ip"      // client address (after trusted proxies)
	KeySession = "session" // value of SessionCookie, hashed; falls back to the address without it
	KeySite    = "site"    // one bucket for the whole rule
)

// Actions.
const (
	ActionBlock = "block" // refuse (429)
	ActionLog   = "log"   // record an event and serve
)

// RateLimit is a token bucket: Requests per WindowSeconds with a burst of Requests. When it is
// exhausted the key is refused, and stays refused for BlockSeconds if that is set.
type RateLimit struct {
	Name          string   `json:"name"`
	PathPrefix    string   `json:"path_prefix,omitempty"`
	Methods       []string `json:"methods,omitempty"`
	Key           string   `json:"key,omitempty"`
	SessionCookie string   `json:"session_cookie,omitempty"`
	Requests      int      `json:"requests"`
	WindowSeconds int      `json:"window_seconds"`
	BlockSeconds  int      `json:"block_seconds,omitempty"`
	Action        string   `json:"action,omitempty"`
	// IncludeCrawlers also limits verified crawlers (by default they are exempt from per-address
	// limits, never from site-wide ones).
	IncludeCrawlers bool `json:"include_crawlers,omitempty"`
}

// LoginRule protects a login endpoint. A response with one of FailureStatus counts as a failed
// login. After MaxFailures within WindowSeconds the address is refused for BlockSeconds. When the
// whole site sees StuffingFailuresPerMinute failed logins in a minute (from any number of
// addresses), a credential-stuffing event is raised.
type LoginRule struct {
	Name                      string   `json:"name"`
	Path                      string   `json:"path"`
	Methods                   []string `json:"methods,omitempty"`
	FailureStatus             []int    `json:"failure_status,omitempty"`
	MaxFailures               int      `json:"max_failures"`
	WindowSeconds             int      `json:"window_seconds"`
	BlockSeconds              int      `json:"block_seconds"`
	StuffingFailuresPerMinute int      `json:"stuffing_failures_per_minute,omitempty"`
	Action                    string   `json:"action,omitempty"`
	// Failure detection besides the status (Phase 10, L-036): a redirect (3xx) whose Location
	// contains FailureRedirect, or a response whose first FailureBodyWindow bytes contain FailureBody,
	// is a failed login. The body is only searched, never stored or logged.
	FailureRedirect string `json:"failure_redirect,omitempty"`
	FailureBody     string `json:"failure_body,omitempty"`
	// UsernameField names the form or top-level JSON field holding the account name. With
	// AccountMaxFailures, an account is refused for BlockSeconds after that many failed logins within
	// WindowSeconds, from any number of addresses.
	UsernameField      string `json:"username_field,omitempty"`
	AccountMaxFailures int    `json:"account_max_failures,omitempty"`
	// StuffingAction: log (default) raises the credential-stuffing event; challenge also requires a
	// solved browser challenge for every login attempt during StuffingBlockSeconds (bot mode challenge).
	StuffingAction       string `json:"stuffing_action,omitempty"`
	StuffingBlockSeconds int    `json:"stuffing_block_seconds,omitempty"`
}

// Login failure detection and credential-stuffing settings.
const (
	FailureBodyWindow      = 8 << 10
	StuffingLog            = "log"
	StuffingChallenge      = "challenge"
	DefaultStuffingSeconds = 300
)

var fieldRE = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,64}$`)

// printable reports a non-empty ASCII string without control characters, at most n bytes.
func printable(s string, n int) bool {
	if s == "" || len(s) > n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Bot configures bot scoring. Mode off disables it, log records scores at or above LogScore, block
// also refuses scores at or above BlockScore (403), challenge additionally sends page navigations
// scoring at or above Challenge.Score a proof-of-work challenge (Phase 7, ADR-0014).
type Bot struct {
	Mode       string     `json:"mode"`
	Challenge  *Challenge `json:"challenge,omitempty"`
	LogScore   int        `json:"log_score,omitempty"`
	BlockScore int        `json:"block_score,omitempty"`
	// VelocityPerTenSeconds adds to the score of an address sending more requests than this in 10 s.
	VelocityPerTenSeconds int `json:"velocity_per_10s,omitempty"`
}

// Challenge tunes the proof-of-work challenge. While the site sees a traffic spike, SpikeScore
// replaces Score (adaptive).
type Challenge struct {
	Score      int `json:"score,omitempty"`
	SpikeScore int `json:"spike_score,omitempty"`
	Difficulty int `json:"difficulty,omitempty"` // leading zero bits of SHA-256
	TTLMinutes int `json:"ttl_minutes,omitempty"`
}

// APISchema is one OpenAPI document enforced under PathPrefix. UnknownPaths allow lets undeclared
// paths through (they are still inspected by CRS); the default blocks them.
type APISchema struct {
	PathPrefix   string          `json:"path_prefix"`
	Spec         json.RawMessage `json:"spec"`
	UnknownPaths string          `json:"unknown_paths,omitempty"`
}

// APISecurity is the waf_api policy (Phase 7, ADR-0014). Mode block refuses violations with 400,
// log only records them.
type APISecurity struct {
	Mode    string      `json:"mode,omitempty"`
	Schemas []APISchema `json:"schemas"`
}

// Baseline raises a traffic-spike event when a minute has more than Factor times the learned
// requests per minute (exponential average), and at least MinPerMinute. Detection only.
type Baseline struct {
	Factor       float64 `json:"factor"`
	MinPerMinute int     `json:"min_per_minute"`
}

// Policy is the behavioural part of a site.
type Policy struct {
	RateLimits      []RateLimit  `json:"rate_limits,omitempty"`
	LoginProtection []LoginRule  `json:"login_protection,omitempty"`
	Bot             *Bot         `json:"bot,omitempty"`
	Baseline        *Baseline    `json:"traffic_baseline,omitempty"`
	API             *APISecurity `json:"api_security,omitempty"`
	WebSocket       *WebSocket   `json:"websocket,omitempty"`
}

// WebSocket is the waf_websocket policy (Phase 10, L-004). With it, the WAF proxies WebSocket
// connections itself and inspects every message with the site's CRS rules: in block mode a message
// recognised as an attack closes the connection (1008), in log mode it is recorded and passed. Without
// it, only the upgrade request is inspected (Caddy's own proxy carries the connection).
type WebSocket struct {
	MaxMessageBytes   int  `json:"max_message_bytes,omitempty"`   // a larger message closes the connection (1009)
	MessagesPerSecond int  `json:"messages_per_second,omitempty"` // per connection and direction, burst of the same size
	InspectBinary     bool `json:"inspect_binary,omitempty"`      // binary messages that are valid UTF-8 are inspected as text
	InspectServer     bool `json:"inspect_server,omitempty"`      // inspect the origin's messages too (log only)
	IdleSeconds       int  `json:"idle_seconds,omitempty"`        // a connection without frames is closed
}

// WebSocket defaults and bounds.
const (
	DefaultWSMessageBytes = 64 << 10
	MaxWSMessageBytes     = 1 << 20
	DefaultWSRate         = 50
	DefaultWSIdle         = 300
)

// File is the content of behavior/<site>.json.
type File struct {
	Site   string `json:"site"`
	Policy Policy `json:"policy"`
}

// Defaults.
const (
	DefaultLogScore        = 50
	DefaultBlockScore      = 90
	DefaultVelocity        = 100
	DefaultBaselineFactor  = 5
	DefaultBaselineMinimum = 600
	MaxRules               = 32
	DefaultChallengeScore  = 50
	DefaultSpikeScore      = 20
	DefaultDifficulty      = 14
	DefaultChallengeTTL    = 30
	MaxSchemas             = 16
	MaxSpecBytes           = 512 << 10
)

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	pathRE   = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	cookieRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	methodOK = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}
)

func methods(ms []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		m = strings.ToUpper(m)
		if !methodOK[m] || seen[m] {
			return nil, fmt.Errorf("invalid or duplicate method %q", m)
		}
		seen[m] = true
		out = append(out, m)
	}
	return out, nil
}

func action(a string) (string, error) {
	switch a {
	case "":
		return ActionBlock, nil
	case ActionBlock, ActionLog:
		return a, nil
	}
	return "", fmt.Errorf("action must be block or log")
}

// Normalize validates the policy and applies defaults. A site without a bot or baseline section
// gets bot scoring in log mode and the default baseline (both detection only).
func (p *Policy) Normalize() error {
	if len(p.RateLimits)+len(p.LoginProtection) > MaxRules {
		return fmt.Errorf("more than %d behaviour rules", MaxRules)
	}
	names := map[string]bool{}
	challenges := false // a login rule answers credential stuffing with challenges
	for i := range p.RateLimits {
		r := &p.RateLimits[i]
		if !nameRE.MatchString(r.Name) || names[r.Name] {
			return fmt.Errorf("rate limit %d: invalid or duplicate name %q", i, r.Name)
		}
		names[r.Name] = true
		if r.PathPrefix == "" {
			r.PathPrefix = "/"
		}
		if !pathRE.MatchString(r.PathPrefix) {
			return fmt.Errorf("rate limit %s: invalid path_prefix", r.Name)
		}
		var err error
		if r.Methods, err = methods(r.Methods); err != nil {
			return fmt.Errorf("rate limit %s: %w", r.Name, err)
		}
		switch r.Key {
		case "":
			r.Key = KeyIP
		case KeyIP, KeySite:
		case KeySession:
			if !cookieRE.MatchString(r.SessionCookie) {
				return fmt.Errorf("rate limit %s: key session needs session_cookie", r.Name)
			}
		default:
			return fmt.Errorf("rate limit %s: key must be ip, session or site", r.Name)
		}
		if r.Key != KeySession && r.SessionCookie != "" {
			return fmt.Errorf("rate limit %s: session_cookie only with key session", r.Name)
		}
		if r.Requests < 1 || r.Requests > 1000000 || r.WindowSeconds < 1 || r.WindowSeconds > 86400 || r.BlockSeconds < 0 || r.BlockSeconds > 86400 {
			return fmt.Errorf("rate limit %s: requests 1-1000000, window_seconds 1-86400, block_seconds 0-86400", r.Name)
		}
		if r.Action, err = action(r.Action); err != nil {
			return fmt.Errorf("rate limit %s: %w", r.Name, err)
		}
	}
	for i := range p.LoginProtection {
		l := &p.LoginProtection[i]
		if !nameRE.MatchString(l.Name) || names[l.Name] {
			return fmt.Errorf("login rule %d: invalid or duplicate name %q", i, l.Name)
		}
		names[l.Name] = true
		if !pathRE.MatchString(l.Path) || l.Path == "/" {
			return fmt.Errorf("login rule %s: path must be the login endpoint", l.Name)
		}
		var err error
		if len(l.Methods) == 0 {
			l.Methods = []string{"POST"}
		}
		if l.Methods, err = methods(l.Methods); err != nil {
			return fmt.Errorf("login rule %s: %w", l.Name, err)
		}
		if len(l.FailureStatus) == 0 {
			l.FailureStatus = []int{401}
		}
		for _, s := range l.FailureStatus {
			if s < 300 || s > 599 {
				return fmt.Errorf("login rule %s: failure_status must be 300-599", l.Name)
			}
		}
		if l.MaxFailures < 1 || l.MaxFailures > 10000 || l.WindowSeconds < 1 || l.WindowSeconds > 86400 ||
			l.BlockSeconds < 1 || l.BlockSeconds > 86400 || l.StuffingFailuresPerMinute < 0 || l.StuffingFailuresPerMinute > 1000000 {
			return fmt.Errorf("login rule %s: max_failures 1-10000, window_seconds 1-86400, block_seconds 1-86400", l.Name)
		}
		if l.Action, err = action(l.Action); err != nil {
			return fmt.Errorf("login rule %s: %w", l.Name, err)
		}
		if l.FailureRedirect != "" && !printable(l.FailureRedirect, 256) || l.FailureBody != "" && !printable(l.FailureBody, 256) {
			return fmt.Errorf("login rule %s: failure_redirect and failure_body are printable ASCII, at most 256 bytes", l.Name)
		}
		if l.UsernameField != "" && !fieldRE.MatchString(l.UsernameField) {
			return fmt.Errorf("login rule %s: invalid username_field", l.Name)
		}
		if l.AccountMaxFailures < 0 || l.AccountMaxFailures > 10000 || l.AccountMaxFailures > 0 && l.UsernameField == "" {
			return fmt.Errorf("login rule %s: account_max_failures 0-10000, and it needs username_field", l.Name)
		}
		switch l.StuffingAction {
		case "":
			l.StuffingAction = StuffingLog
		case StuffingLog:
		case StuffingChallenge:
			if l.StuffingFailuresPerMinute == 0 {
				return fmt.Errorf("login rule %s: stuffing_action challenge needs stuffing_failures_per_minute", l.Name)
			}
			challenges = true
		default:
			return fmt.Errorf("login rule %s: stuffing_action must be log or challenge", l.Name)
		}
		if l.StuffingBlockSeconds == 0 && l.StuffingFailuresPerMinute > 0 {
			l.StuffingBlockSeconds = DefaultStuffingSeconds
		}
		if l.StuffingBlockSeconds < 0 || l.StuffingBlockSeconds > 86400 {
			return fmt.Errorf("login rule %s: stuffing_block_seconds 0-86400", l.Name)
		}
	}
	if p.Bot == nil {
		p.Bot = &Bot{Mode: ActionLog}
	}
	switch p.Bot.Mode {
	case "off", ActionLog, ActionBlock:
		if p.Bot.Challenge != nil {
			return fmt.Errorf("bot: challenge settings need mode challenge")
		}
	case ModeChallenge:
		if p.Bot.Challenge == nil {
			p.Bot.Challenge = &Challenge{}
		}
	default:
		return fmt.Errorf("bot mode must be off, log, block or challenge")
	}
	if challenges && p.Bot.Mode != ModeChallenge {
		return fmt.Errorf("stuffing_action challenge needs bot mode challenge")
	}
	if p.Bot.LogScore == 0 {
		p.Bot.LogScore = DefaultLogScore
	}
	if p.Bot.BlockScore == 0 {
		p.Bot.BlockScore = DefaultBlockScore
	}
	if p.Bot.VelocityPerTenSeconds == 0 {
		p.Bot.VelocityPerTenSeconds = DefaultVelocity
	}
	if p.Bot.LogScore < 1 || p.Bot.LogScore > 100 || p.Bot.BlockScore < p.Bot.LogScore || p.Bot.BlockScore > 100 ||
		p.Bot.VelocityPerTenSeconds < 1 || p.Bot.VelocityPerTenSeconds > 100000 {
		return fmt.Errorf("bot: log_score 1-100, block_score log_score-100, velocity_per_10s 1-100000")
	}
	if c := p.Bot.Challenge; c != nil {
		if c.Score == 0 {
			c.Score = DefaultChallengeScore
		}
		if c.SpikeScore == 0 {
			c.SpikeScore = min(DefaultSpikeScore, c.Score)
		}
		if c.Difficulty == 0 {
			c.Difficulty = DefaultDifficulty
		}
		if c.TTLMinutes == 0 {
			c.TTLMinutes = DefaultChallengeTTL
		}
		if c.Score < 1 || c.Score >= p.Bot.BlockScore || c.SpikeScore < 1 || c.SpikeScore > c.Score || c.Difficulty < 8 || c.Difficulty > 24 ||
			c.TTLMinutes < 1 || c.TTLMinutes > 1440 {
			return fmt.Errorf("bot challenge: score 1-(block_score-1), spike_score 1-score, difficulty 8-24, ttl_minutes 1-1440")
		}
	}
	if err := p.API.normalize(); err != nil {
		return err
	}
	if w := p.WebSocket; w != nil {
		if w.MaxMessageBytes == 0 {
			w.MaxMessageBytes = DefaultWSMessageBytes
		}
		if w.MessagesPerSecond == 0 {
			w.MessagesPerSecond = DefaultWSRate
		}
		if w.IdleSeconds == 0 {
			w.IdleSeconds = DefaultWSIdle
		}
		if w.MaxMessageBytes < 125 || w.MaxMessageBytes > MaxWSMessageBytes || w.MessagesPerSecond < 1 || w.MessagesPerSecond > 10000 ||
			w.IdleSeconds < 5 || w.IdleSeconds > 86400 {
			return fmt.Errorf("websocket: max_message_bytes 125-%d, messages_per_second 1-10000, idle_seconds 5-86400", MaxWSMessageBytes)
		}
	}
	if p.Baseline == nil {
		p.Baseline = &Baseline{Factor: DefaultBaselineFactor, MinPerMinute: DefaultBaselineMinimum}
	}
	if p.Baseline.Factor != 0 && (p.Baseline.Factor < 1.5 || p.Baseline.Factor > 100 || p.Baseline.MinPerMinute < 1) {
		return fmt.Errorf("traffic_baseline: factor 1.5-100 (0 disables), min_per_minute >= 1")
	}
	return nil
}

// ModeChallenge is the bot mode that challenges suspicious page navigations.
const ModeChallenge = "challenge"

func (a *APISecurity) normalize() error {
	if a == nil {
		return nil
	}
	if a.Mode == "" {
		a.Mode = ActionBlock
	}
	if a.Mode != ActionBlock && a.Mode != ActionLog {
		return fmt.Errorf("api_security: mode must be block or log")
	}
	if len(a.Schemas) == 0 || len(a.Schemas) > MaxSchemas {
		return fmt.Errorf("api_security: 1-%d schemas", MaxSchemas)
	}
	seen := map[string]bool{}
	for i := range a.Schemas {
		s := &a.Schemas[i]
		s.PathPrefix = strings.TrimSuffix(s.PathPrefix, "/")
		if s.PathPrefix == "" {
			s.PathPrefix = "/"
		}
		if !pathRE.MatchString(s.PathPrefix) || seen[s.PathPrefix] {
			return fmt.Errorf("api_security schema %d: invalid or duplicate path_prefix", i)
		}
		seen[s.PathPrefix] = true
		switch s.UnknownPaths {
		case "":
			s.UnknownPaths = ActionBlock
		case ActionBlock, "allow":
		default:
			return fmt.Errorf("api_security schema %s: unknown_paths must be block or allow", s.PathPrefix)
		}
		if len(s.Spec) > MaxSpecBytes {
			return fmt.Errorf("api_security schema %s: document larger than %d bytes", s.PathPrefix, MaxSpecBytes)
		}
		if _, err := apischema.Compile(s.Spec); err != nil {
			return fmt.Errorf("api_security schema %s: %w", s.PathPrefix, err)
		}
	}
	return nil
}

// MatchMethod reports whether m is allowed by ms (empty = every method).
func MatchMethod(ms []string, m string) bool {
	if len(ms) == 0 {
		return true
	}
	for _, x := range ms {
		if x == m {
			return true
		}
	}
	return false
}
