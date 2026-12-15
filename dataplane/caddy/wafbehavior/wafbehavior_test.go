package wafbehavior

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
	"github.com/davielsant/waf_teledata/dataplane/caddy/wafevents"
)

func TestMain(m *testing.M) {
	wafevents.RotateAge = 100 * time.Millisecond
	os.Exit(m.Run())
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func policyFile(t *testing.T, site string, p behavior.Policy) string {
	t.Helper()
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), site+".json")
	b, _ := json.Marshal(behavior.File{Site: site, Policy: p})
	if err := os.WriteFile(f, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

type origin struct {
	status  int
	reached int
}

func (o *origin) ServeHTTP(w http.ResponseWriter, _ *http.Request) error {
	o.reached++
	w.WriteHeader(o.status)
	return nil
}

func request(method, path, ip string, vars map[string]any, hdr map[string]string) *http.Request {
	r := httptest.NewRequest(method, "https://shop.lab.test"+path, nil)
	v := map[string]any{caddyhttp.ClientIPVarKey: ip}
	for k, x := range vars {
		v[k] = x
	}
	r.Header.Set("Accept", "*/*")
	for k, x := range hdr {
		if x == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, x)
		}
	}
	return r.WithContext(context.WithValue(r.Context(), caddyhttp.VarsCtxKey, v))
}

func serve(t *testing.T, h caddyhttp.MiddlewareHandler, r *http.Request, o *origin) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, o); err != nil {
		t.Fatal(err)
	}
	return w
}

// tempSpoolDir is t.TempDir whose spoolers are stopped before the directory is removed (cleanups
// run last-in first-out), so an asynchronous write cannot race the removal.
func tempSpoolDir(t *testing.T) string {
	dir := t.TempDir()
	t.Cleanup(func() { wafevents.StopSpoolersUnder(dir) })
	return dir
}

func spooled(t *testing.T, dir string) []wafevents.Event {
	t.Helper()
	time.Sleep(400 * time.Millisecond)
	var out []wafevents.Event
	files, _ := filepath.Glob(filepath.Join(dir, "*.ndjson"))
	for _, f := range files {
		fh, _ := os.Open(f)
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			var ev wafevents.Event
			if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
				t.Fatal(err)
			}
			out = append(out, ev)
		}
		fh.Close()
		_ = os.Remove(f)
	}
	return out
}

func byRule(evs []wafevents.Event, id int) []wafevents.Event {
	var out []wafevents.Event
	for _, e := range evs {
		if len(e.Rules) > 0 && e.Rules[0].ID == id {
			out = append(out, e)
		}
	}
	return out
}

func newRL(t *testing.T, site, mode string, p behavior.Policy, c *clock) (*RateLimit, string) {
	t.Helper()
	spool := filepath.Join(tempSpoolDir(t), "spool")
	h := &RateLimit{common: common{Site: site, Policy: policyFile(t, site, p), Mode: mode, Spool: spool}, now: c.now}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := h.setup(); err != nil {
		t.Fatal(err)
	}
	return h, spool
}

func TestRateLimitKeysBlockAndCrawlers(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	p := behavior.Policy{RateLimits: []behavior.RateLimit{
		{Name: "api", PathPrefix: "/api", Requests: 5, WindowSeconds: 10, BlockSeconds: 30},
		{Name: "sess", PathPrefix: "/cart", Key: behavior.KeySession, SessionCookie: "sid", Requests: 2, WindowSeconds: 60},
	}, Baseline: &behavior.Baseline{}}
	h, spool := newRL(t, "rl-site", "block", p, c)
	o := &origin{status: 200}
	for i := 0; i < 5; i++ {
		if w := serve(t, h, request("GET", "/api/x", "198.51.100.1", nil, nil), o); w.Code != 200 {
			t.Fatalf("request %d refused: %d", i, w.Code)
		}
	}
	w := serve(t, h, request("GET", "/api/x", "198.51.100.1", nil, nil), o)
	if w.Code != 429 || w.Header().Get("Retry-After") != "30" {
		t.Fatalf("6th request: %d Retry-After=%q, want 429 / 30", w.Code, w.Header().Get("Retry-After"))
	}
	if w := serve(t, h, request("GET", "/other", "198.51.100.1", nil, nil), o); w.Code != 200 {
		t.Error("rule applied outside its path")
	}
	if w := serve(t, h, request("GET", "/api/x", "198.51.100.2", nil, nil), o); w.Code != 200 {
		t.Error("another address limited")
	}
	// Block continues after the bucket would have refilled, then ends.
	c.add(15 * time.Second)
	if w := serve(t, h, request("GET", "/api/x", "198.51.100.1", nil, nil), o); w.Code != 429 {
		t.Error("block ended early")
	}
	c.add(20 * time.Second)
	if w := serve(t, h, request("GET", "/api/x", "198.51.100.1", nil, nil), o); w.Code != 200 {
		t.Error("block did not end")
	}
	// Verified crawlers are exempt from per-address limits; claimed but fake ones are not.
	for i := 0; i < 8; i++ {
		if w := serve(t, h, request("GET", "/api/x", "66.249.64.1", map[string]any{varCrawler: "verified:googlebot"}, nil), o); w.Code != 200 {
			t.Fatal("verified crawler rate limited")
		}
	}
	// Session key: each session has its own bucket; the cookie value never appears in events.
	for i := 0; i < 2; i++ {
		serve(t, h, request("GET", "/cart", "198.51.100.3", nil, map[string]string{"Cookie": "sid=secret-a"}), o)
	}
	if w := serve(t, h, request("GET", "/cart", "198.51.100.3", nil, map[string]string{"Cookie": "sid=secret-a"}), o); w.Code != 429 {
		t.Error("session limit not applied")
	}
	if w := serve(t, h, request("GET", "/cart", "198.51.100.3", nil, map[string]string{"Cookie": "sid=secret-b"}), o); w.Code != 200 {
		t.Error("other session limited")
	}
	evs := spooled(t, spool)
	rl := byRule(evs, RuleRateLimit)
	if len(rl) != 2 { // one per key and minute, not one per refused request
		t.Fatalf("rate-limit events: %d, want 2: %+v", len(rl), rl)
	}
	for _, e := range rl {
		if e.Action != "blocked" || e.Status != 429 || e.Rules[0].Tags[0] != "attack-rate-limit" || strings.Contains(e.Rules[0].Data, "secret") {
			t.Errorf("event %+v", e)
		}
	}
	// A reload (new handler instance) keeps the counters.
	h2, _ := newRL(t, "rl-site", "block", p, c)
	serve(t, h2, request("GET", "/cart", "198.51.100.3", nil, map[string]string{"Cookie": "sid=secret-a"}), o)
	if w := serve(t, h2, request("GET", "/cart", "198.51.100.3", nil, map[string]string{"Cookie": "sid=secret-a"}), o); w.Code != 429 {
		t.Error("reload reset the counters")
	}
}

func TestMonitorModeOnlyLogs(t *testing.T) {
	c := &clock{t: time.Now()}
	h, spool := newRL(t, "rl-monitor", "monitor", behavior.Policy{RateLimits: []behavior.RateLimit{{Name: "all", Requests: 1, WindowSeconds: 60}}, Baseline: &behavior.Baseline{}}, c)
	o := &origin{status: 200}
	for i := 0; i < 3; i++ {
		if w := serve(t, h, request("GET", "/", "198.51.100.9", nil, nil), o); w.Code != 200 {
			t.Fatal("detection-mode site refused a request")
		}
	}
	if evs := byRule(spooled(t, spool), RuleRateLimit); len(evs) != 1 || evs[0].Action != "detected" {
		t.Fatalf("events %+v", evs)
	}
}

func TestLoginBruteForceAndStuffing(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 15, 11, 0, 5, 0, time.UTC)}
	p := behavior.Policy{LoginProtection: []behavior.LoginRule{{Name: "login", Path: "/rest/user/login", MaxFailures: 3, WindowSeconds: 60,
		BlockSeconds: 120, StuffingFailuresPerMinute: 6}}, Baseline: &behavior.Baseline{}}
	h, spool := newRL(t, "login-site", "block", p, c)
	bad := &origin{status: 401}
	good := &origin{status: 200}
	// Successful logins never count.
	for i := 0; i < 5; i++ {
		serve(t, h, request("POST", "/rest/user/login", "198.51.100.20", nil, nil), good)
	}
	for i := 0; i < 3; i++ {
		if w := serve(t, h, request("POST", "/rest/user/login", "198.51.100.20", nil, nil), bad); w.Code != 401 {
			t.Fatalf("failure %d: %d", i, w.Code)
		}
	}
	w := serve(t, h, request("POST", "/rest/user/login", "198.51.100.20", nil, nil), bad)
	if w.Code != 429 || bad.reached != 3 {
		t.Fatalf("after 3 failures: %d (origin reached %d times), want 429 without reaching the origin", w.Code, bad.reached)
	}
	if w := serve(t, h, request("GET", "/rest/user/login", "198.51.100.20", nil, nil), good); w.Code != 200 {
		t.Error("lock applies to other methods")
	}
	c.add(121 * time.Second)
	if w := serve(t, h, request("POST", "/rest/user/login", "198.51.100.20", nil, nil), bad); w.Code != 401 {
		t.Errorf("lock did not expire: %d", w.Code)
	}
	// Stuffing: 6 failures in a minute from 6 addresses, none of which reaches its own limit.
	c.add(time.Minute)
	for i := 0; i < 6; i++ {
		serve(t, h, request("POST", "/rest/user/login", "203.0.113."+string(rune('1'+i)), nil, nil), bad)
	}
	evs := spooled(t, spool)
	if bf := byRule(evs, RuleBruteForce); len(bf) != 1 || !strings.Contains(bf[0].Rules[0].Data, "3 failed logins") {
		t.Errorf("brute-force events %+v", bf)
	}
	if lr := byRule(evs, RuleLoginRefused); len(lr) != 1 || lr[0].Status != 429 {
		t.Errorf("locked-login events %+v", lr)
	}
	if st := byRule(evs, RuleStuffing); len(st) != 1 || !strings.Contains(st[0].Rules[0].Data, "from 6 addresses") {
		t.Errorf("stuffing events %+v", st)
	}
}

func TestBaselineSpike(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
	h, spool := newRL(t, "spike-site", "block", behavior.Policy{Baseline: &behavior.Baseline{Factor: 3, MinPerMinute: 20}}, c)
	o := &origin{status: 200}
	for m := 0; m < WarmupMinutes+1; m++ { // steady 10 requests per minute
		for i := 0; i < 10; i++ {
			serve(t, h, request("GET", "/", "198.51.100.30", nil, nil), o)
		}
		c.add(time.Minute)
	}
	for i := 0; i < 40; i++ { // threshold max(20, 3*10) = 30
		if w := serve(t, h, request("GET", "/", "198.51.100.30", nil, nil), o); w.Code != 200 {
			t.Fatal("baseline must only detect")
		}
	}
	sp := byRule(spooled(t, spool), RuleTrafficSpike)
	if len(sp) != 1 || sp[0].Action != "detected" || !strings.Contains(sp[0].Rules[0].Data, "threshold 30") {
		t.Fatalf("spike events %+v", sp)
	}
}

func TestBotScoring(t *testing.T) {
	c := &clock{t: time.Now()}
	mk := func(site, mode, botMode string) (*Bot, string) {
		spool := filepath.Join(tempSpoolDir(t), "spool")
		h := &Bot{common: common{Site: site, Policy: policyFile(t, site, behavior.Policy{Bot: &behavior.Bot{Mode: botMode, VelocityPerTenSeconds: 20}}), Mode: mode, Spool: spool}, now: c.now}
		if err := h.setup(); err != nil {
			t.Fatal(err)
		}
		return h, spool
	}
	h, spool := mk("bot-block", "block", "block")
	o := &origin{status: 200}
	cases := []struct {
		ua, ip string
		vars   map[string]any
		hdr    map[string]string
		want   int
	}{
		{"sqlmap/1.8#stable (https://sqlmap.org)", "198.51.100.40", nil, nil, 403},
		{"Mozilla/5.0 (compatible; Googlebot/2.1)", "198.51.100.41", map[string]any{varCrawler: "fake:googlebot"}, nil, 403},
		{"Mozilla/5.0 (compatible; Googlebot/2.1)", "66.249.64.2", map[string]any{varCrawler: "verified:googlebot"}, map[string]string{"Accept": ""}, 200},
		{"curl/8.11.1", "198.51.100.42", nil, nil, 200},
		{"", "198.51.100.43", nil, nil, 200}, // score 50: logged, not blocked
		{"Mozilla/5.0 (Windows NT 10.0; rv:133.0) Firefox/133.0", "198.51.100.44", nil, map[string]string{"Accept-Language": "es"}, 200},
	}
	for _, cs := range cases {
		hdr := map[string]string{"User-Agent": cs.ua}
		for k, v := range cs.hdr {
			hdr[k] = v
		}
		if cs.ua == "" {
			hdr["User-Agent"] = ""
		}
		if w := serve(t, h, request("GET", "/", cs.ip, cs.vars, hdr), o); w.Code != cs.want {
			t.Errorf("%q from %s: %d, want %d", cs.ua, cs.ip, w.Code, cs.want)
		}
	}
	// Velocity plus a reputation signal pushes a plain client over the log score.
	for i := 0; i < 25; i++ {
		serve(t, h, request("GET", "/", "198.51.100.45", map[string]any{varScore: 30}, map[string]string{"User-Agent": "curl/8"}), o)
	}
	evs := spooled(t, spool)
	if b := byRule(evs, RuleBotBlocked); len(b) != 2 {
		t.Errorf("bot blocks %+v", b)
	}
	got := map[string]bool{}
	for _, e := range byRule(evs, RuleBotSuspicious) {
		got[e.ClientIP] = true
	}
	if !got["198.51.100.43"] || !got["198.51.100.45"] || got["198.51.100.42"] || got["198.51.100.44"] || got["66.249.64.2"] {
		t.Errorf("suspicious-client events for %v", got)
	}
	// Log mode and detection-mode sites never refuse.
	for _, m := range [][2]string{{"block", "log"}, {"monitor", "block"}} {
		h2, _ := mk("bot-"+m[0]+"-"+m[1], m[0], m[1])
		if w := serve(t, h2, request("GET", "/", "198.51.100.50", nil, map[string]string{"User-Agent": "nikto/2.5"}), o); w.Code != 200 {
			t.Errorf("site %s bot %s refused: %d", m[0], m[1], w.Code)
		}
	}
}

func TestStoreIsBounded(t *testing.T) {
	old := MaxKeys
	MaxKeys = 64
	defer func() { MaxKeys = old }()
	l := newLimiter(1, 0.001)
	now := time.Now()
	for i := 0; i < 1000; i++ {
		l.take(string(rune(i))+"k", now, time.Hour) // every key exhausted and blocked
		l.take(string(rune(i))+"k", now, time.Hour)
	}
	n := 0
	for i := range l.shards {
		n += len(l.shards[i].m)
	}
	if n > 64 || l.untracked == 0 {
		t.Fatalf("keys %d (max 64), untracked %d", n, l.untracked)
	}
}
