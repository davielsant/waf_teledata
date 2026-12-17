package wafbehavior

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
	"github.com/davielsant/waf_teledata/dataplane/caddy/inspectlimit"
)

const itemsSpec = `{"openapi":"3.0.3","paths":{
  "/items":{"get":{"parameters":[{"name":"limit","in":"query","schema":{"type":"integer","maximum":100}}]},
            "post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["name"],
              "additionalProperties":false,"properties":{"name":{"type":"string","maxLength":20}}}}}}}}}}`

// bodyOrigin records what reached the origin.
type bodyOrigin struct {
	reached int
	body    string
	cookie  string
}

func (o *bodyOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) error {
	o.reached++
	b, _ := io.ReadAll(r.Body)
	o.body, o.cookie = string(b), r.Header.Get("Cookie")
	w.WriteHeader(200)
	return nil
}

func newAPI(t *testing.T, site, mode string, sec behavior.APISecurity) (*API, string) {
	t.Helper()
	spool := filepath.Join(tempSpoolDir(t), "spool")
	h := &API{common: common{Site: site, Policy: policyFile(t, site, behavior.Policy{API: &sec}), Mode: mode, Spool: spool}, MaxBody: 1024}
	if err := h.setup(); err != nil {
		t.Fatal(err)
	}
	return h, spool
}

func apiReq(method, path, body string) *http.Request {
	r := request(method, path, "198.51.100.60", nil, map[string]string{"Content-Type": "application/json"})
	if body != "" {
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	return r
}

func TestAPISchemaEnforcement(t *testing.T) {
	h, spool := newAPI(t, "api-block", "block", behavior.APISecurity{Schemas: []behavior.APISchema{{PathPrefix: "/api", Spec: []byte(itemsSpec)}}})
	cases := []struct {
		method, path, body string
		want, reached      int
	}{
		{"GET", "/api/items?limit=5", "", 200, 1},
		{"POST", "/api/items", `{"name":"ball"}`, 200, 1},
		{"GET", "/api/items?limit=500", "", 400, 0},
		{"GET", "/api/items?limit=1%20OR%201=1", "", 400, 0},
		{"POST", "/api/items", `{"name":"ball","role":"admin"}`, 400, 0},
		{"POST", "/api/items", `{"name":"secret-value-that-is-far-too-long"}`, 400, 0},
		{"POST", "/api/items", `not json`, 400, 0},
		{"DELETE", "/api/items", "", 400, 0},
		{"GET", "/api/admin/users", "", 400, 0},
		{"GET", "/elsewhere?limit=500", "", 200, 1},                                    // outside the schema's prefix
		{"POST", "/api/items", `{"name":"` + strings.Repeat("x", 2000) + `"}`, 200, 1}, // over max_body: left to Coraza
	}
	for _, c := range cases {
		o := &bodyOrigin{}
		w := httptest.NewRecorder()
		if err := h.ServeHTTP(w, apiReq(c.method, c.path, c.body), o); err != nil {
			t.Fatal(err)
		}
		if w.Code != c.want || o.reached != c.reached {
			t.Errorf("%s %s %.40q: status %d reached %d, want %d %d", c.method, c.path, c.body, w.Code, o.reached, c.want, c.reached)
		}
		if c.reached == 1 && o.body != c.body {
			t.Errorf("%s %s: body changed on its way to the origin", c.method, c.path)
		}
	}
	evs := spooled(t, spool)
	rules := map[int]int{}
	for _, e := range evs {
		rules[e.Rules[0].ID]++
		if strings.Contains(e.Rules[0].Data, "secret-value") || strings.Contains(e.Rules[0].Data, "admin\"") {
			t.Errorf("event carries a request value: %q", e.Rules[0].Data)
		}
		if e.Action != "blocked" || !strings.Contains(strings.Join(e.Rules[0].Tags, ","), "attack-api-schema") {
			t.Errorf("event %+v", e)
		}
	}
	if rules[RuleAPIUndeclared] != 2 || rules[RuleAPIParameter] != 2 || rules[RuleAPIBody] != 3 {
		t.Errorf("events by rule: %v", rules)
	}
}

func TestAPISchemaLogModesAndUnknownPaths(t *testing.T) {
	spec := behavior.APISchema{PathPrefix: "/api", Spec: []byte(itemsSpec)}
	for _, c := range []struct {
		site, mode string
		sec        behavior.APISecurity
	}{
		{"api-monitor-site", "monitor", behavior.APISecurity{Schemas: []behavior.APISchema{spec}}},
		{"api-log-mode", "block", behavior.APISecurity{Mode: "log", Schemas: []behavior.APISchema{spec}}},
	} {
		h, spool := newAPI(t, c.site, c.mode, c.sec)
		o := &bodyOrigin{}
		w := httptest.NewRecorder()
		_ = h.ServeHTTP(w, apiReq("GET", "/api/items?limit=500", ""), o)
		if w.Code != 200 || o.reached != 1 {
			t.Errorf("%s: refused (%d)", c.site, w.Code)
		}
		if evs := spooled(t, spool); len(evs) != 1 || evs[0].Action != "detected" {
			t.Errorf("%s: events %+v", c.site, evs)
		}
	}
	spec.UnknownPaths = "allow"
	h, _ := newAPI(t, "api-allow-unknown", "block", behavior.APISecurity{Schemas: []behavior.APISchema{spec}})
	o := &bodyOrigin{}
	w := httptest.NewRecorder()
	_ = h.ServeHTTP(w, apiReq("GET", "/api/health", ""), o)
	if w.Code != 200 {
		t.Errorf("unknown path with unknown_paths allow: %d", w.Code)
	}
	w = httptest.NewRecorder()
	_ = h.ServeHTTP(w, apiReq("GET", "/api/items?limit=500", ""), o)
	if w.Code != 400 {
		t.Errorf("declared path still validated: %d", w.Code)
	}
	// An invalid document never loads.
	bad := behavior.Policy{API: &behavior.APISecurity{Schemas: []behavior.APISchema{{PathPrefix: "/api", Spec: []byte(`{"openapi":"2.0"}`)}}}}
	if err := bad.Normalize(); err == nil {
		t.Fatal("invalid document accepted")
	}
}

func newChallengeBot(t *testing.T, site, mode string, c *clock) (*Bot, string) {
	t.Helper()
	spool := filepath.Join(tempSpoolDir(t), "spool")
	h := &Bot{common: common{Site: site, Policy: policyFile(t, site, behavior.Policy{Bot: &behavior.Bot{Mode: "challenge",
		Challenge: &behavior.Challenge{Difficulty: 8}}}), Mode: mode, Spool: spool}, now: c.now}
	if err := h.setup(); err != nil {
		t.Fatal(err)
	}
	return h, spool
}

var challengeRE = regexp.MustCompile(`const c = "([^"]+)"`)

func solve(c string, d int, fail bool) string {
	for n := 0; ; n++ {
		s := strconv.Itoa(n)
		if (leadingZeroBits(c, s) >= d) != fail {
			return s
		}
	}
}

func TestChallengeFlow(t *testing.T) {
	c := &clock{t: time.Now()}
	h, spool := newChallengeBot(t, "chal-site", "block", c)
	page := map[string]string{"User-Agent": "", "Accept": "text/html,application/xhtml+xml"} // no User-Agent: score 50
	const ip = "198.51.100.70"
	o := &bodyOrigin{}
	w := httptest.NewRecorder()
	_ = h.ServeHTTP(w, request("GET", "/account?tab=1", ip, nil, page), o)
	body := w.Body.String()
	csp := w.Header().Get("Content-Security-Policy")
	m := challengeRE.FindStringSubmatch(body)
	if w.Code != 403 || o.reached != 0 || m == nil || !strings.Contains(csp, "script-src 'nonce-") || strings.Contains(csp, "unsafe-inline") ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("challenge page: %d reached %d csp %q", w.Code, o.reached, csp)
	}
	ch := m[1]
	verify := func(ip, c, n, ret string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		q := url.Values{"c": {c}, "n": {n}, "r": {ret}}
		_ = h.ServeHTTP(w, request("GET", ChallengePath+"?"+q.Encode(), ip, nil, page), o)
		return w
	}
	// Failures: not enough work, tampered, another address.
	if w := verify(ip, ch, solve(ch, 8, true), "/account"); w.Code != 403 {
		t.Errorf("insufficient work accepted: %d", w.Code)
	}
	if w := verify(ip, strings.Replace(ch, ".", ".0", 1), solve(ch, 8, false), "/account"); w.Code != 403 {
		t.Errorf("tampered challenge accepted: %d", w.Code)
	}
	if w := verify("198.51.100.71", ch, solve(ch, 8, false), "/account"); w.Code != 403 {
		t.Errorf("challenge from another address accepted: %d", w.Code)
	}
	if o.reached != 0 {
		t.Fatal("challenge endpoint reached the origin")
	}
	// Success: clearance cookie and a redirect back (only to a local path).
	w = verify(ip, ch, solve(ch, 8, false), "/account?tab=1")
	ck := w.Result().Cookies()
	if w.Code != 303 || w.Header().Get("Location") != "/account?tab=1" || len(ck) != 1 || ck[0].Name != clearanceCookie || !ck[0].HttpOnly ||
		ck[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("verify: %d %q %+v", w.Code, w.Header().Get("Location"), ck)
	}
	if w := verify(ip, ch, solve(ch, 8, false), "//evil.example/x"); w.Header().Get("Location") != "/" {
		t.Errorf("open redirect: %q", w.Header().Get("Location"))
	}
	withCookie := map[string]string{"User-Agent": "", "Accept": "text/html", "Cookie": "theme=dark; " + clearanceCookie + "=" + ck[0].Value}
	w = httptest.NewRecorder()
	_ = h.ServeHTTP(w, request("GET", "/account", ip, nil, withCookie), o)
	if w.Code != 200 || o.reached != 1 || strings.Contains(o.cookie, clearanceCookie) || o.cookie != "theme=dark" {
		t.Fatalf("cleared request: %d reached %d cookie %q", w.Code, o.reached, o.cookie)
	}
	// The clearance is bound to the address and expires.
	w = httptest.NewRecorder()
	_ = h.ServeHTTP(w, request("GET", "/account", "198.51.100.72", nil, withCookie), o)
	if w.Code != 403 {
		t.Errorf("clearance accepted from another address: %d", w.Code)
	}
	c.add(6 * time.Minute)
	if w := verify(ip, ch, solve(ch, 8, false), "/"); w.Code != 403 {
		t.Errorf("expired challenge accepted: %d", w.Code)
	}
	c.add(time.Duration(behavior.DefaultChallengeTTL) * time.Minute)
	w = httptest.NewRecorder()
	_ = h.ServeHTTP(w, request("GET", "/account", ip, nil, withCookie), o)
	if w.Code != 403 {
		t.Errorf("expired clearance accepted: %d", w.Code)
	}
	// Non-navigation requests in the challenge band are logged, not challenged; scanners are refused.
	w = httptest.NewRecorder()
	_ = h.ServeHTTP(w, request("GET", "/api/x", ip, nil, map[string]string{"User-Agent": "", "Accept": "application/json"}), o)
	if w.Code != 200 {
		t.Errorf("API request challenged: %d", w.Code)
	}
	w = httptest.NewRecorder()
	_ = h.ServeHTTP(w, request("GET", "/", "198.51.100.73", nil, map[string]string{"User-Agent": "sqlmap/1.8", "Accept": "text/html"}), o)
	if w.Code != 403 || strings.Contains(w.Body.String(), "<script") {
		t.Errorf("scanner got a challenge instead of a refusal: %d", w.Code)
	}
	rules := map[int]int{}
	for _, e := range spooled(t, spool) {
		rules[e.Rules[0].ID]++
	}
	if rules[RuleChallengeIssued] == 0 || rules[RuleChallengeFailed] == 0 || rules[RuleChallengePassed] != 1 || rules[RuleBotBlocked] != 1 {
		t.Errorf("events by rule: %v", rules)
	}
}

func TestAdaptiveChallengeAndMonitorSites(t *testing.T) {
	c := &clock{t: time.Now()}
	h, _ := newChallengeBot(t, "chal-adaptive", "block", c)
	curl := map[string]string{"User-Agent": "curl/8.11.1", "Accept": "text/html"} // score 30: below 50
	o := &bodyOrigin{}
	w := httptest.NewRecorder()
	_ = h.ServeHTTP(w, request("GET", "/", "198.51.100.80", nil, curl), o)
	if w.Code != 200 {
		t.Fatalf("score 30 challenged without a spike: %d", w.Code)
	}
	markSpike("chal-adaptive", c.now())
	w = httptest.NewRecorder()
	_ = h.ServeHTTP(w, request("GET", "/", "198.51.100.80", nil, curl), o)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "crypto.subtle") {
		t.Fatalf("score 30 not challenged during a spike: %d", w.Code)
	}
	c.add(spikeHold + time.Second)
	w = httptest.NewRecorder()
	_ = h.ServeHTTP(w, request("GET", "/", "198.51.100.80", nil, curl), o)
	if w.Code != 200 {
		t.Fatalf("threshold not restored after the spike: %d", w.Code)
	}
	// Detection-mode sites never challenge, and the endpoint is just a path there.
	m, _ := newChallengeBot(t, "chal-monitor", "monitor", c)
	w = httptest.NewRecorder()
	_ = m.ServeHTTP(w, request("GET", "/", "198.51.100.81", nil, map[string]string{"User-Agent": "", "Accept": "text/html"}), o)
	if w.Code != 200 {
		t.Fatalf("monitor site challenged: %d", w.Code)
	}
	if err := (&behavior.Policy{Bot: &behavior.Bot{Mode: "block", Challenge: &behavior.Challenge{}}}).Normalize(); err == nil {
		t.Error("challenge settings accepted outside challenge mode")
	}
	if err := (&behavior.Policy{Bot: &behavior.Bot{Mode: "challenge", Challenge: &behavior.Challenge{Score: 95}}}).Normalize(); err == nil {
		t.Error("challenge score above the block score accepted")
	}
}

// Phase 9 metering: every request a site receives is counted, and one record per site and minute
// reaches the spool (refused requests included; the counter survives a configuration reload).
func TestUsageMetering(t *testing.T) {
	c := &clock{t: time.Now()}
	p := behavior.Policy{RateLimits: []behavior.RateLimit{{Name: "all", Requests: 2, WindowSeconds: 60}}}
	h, spool := newRL(t, "usage-site", "block", p, c)
	o := &origin{status: 200}
	codes := map[int]int{}
	for i := 0; i < 5; i++ {
		codes[serve(t, h, request("GET", "/", "198.51.100.90", nil, nil), o).Code]++
	}
	h2 := &RateLimit{common: common{Site: "usage-site", Policy: policyFile(t, "usage-site", p), Mode: "block", Spool: spool}, now: c.now}
	if err := h2.setup(); err != nil { // a reload: same site and spool, same counter
		t.Fatal(err)
	}
	if h2.usage != h.usage {
		t.Fatal("usage counter not shared across reloads")
	}
	// The site's inspection load in the same minute travels in the same record.
	lim := &inspectlimit.Handler{MaxConcurrent: 4, Site: "usage-site"}
	if err := lim.Provision(caddy.Context{Context: context.Background()}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = lim.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil }))
	}
	minute := time.Now().UTC().Truncate(time.Minute)
	flushUsage(minute)
	time.Sleep(300 * time.Millisecond)
	var got []UsageRecord
	files, _ := filepath.Glob(filepath.Join(spool, "*.ndjson*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, line := range strings.Split(string(b), "\n") {
			var u UsageRecord
			if json.Unmarshal([]byte(line), &u) == nil && u.Type == "usage" && u.Site == "usage-site" {
				got = append(got, u)
			}
		}
	}
	if len(got) != 1 || got[0].Requests != 5 || !got[0].TS.Equal(minute) || len(got[0].RecordID) != 24 || codes[200] != 2 || codes[429] != 3 ||
		got[0].PeakInflight != 1 || got[0].InspectLimit != 4 {
		t.Fatalf("usage records %+v (codes %v)", got, codes)
	}
}
