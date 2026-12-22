package wafbehavior

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

// setRemote installs a remote view (what waf-agent would write to remote.json) for one test.
func setRemote(t *testing.T, rs behavior.RemoteState, now time.Time) {
	t.Helper()
	raw, _ := json.Marshal(rs)
	view, err := parseRemote(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	remoteView.Store(&view)
	t.Cleanup(func() { remoteView.Store(nil) })
}

func TestSharedStateFromOtherNodes(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}
	p := behavior.Policy{RateLimits: []behavior.RateLimit{{Name: "api", PathPrefix: "/api", Requests: 5, WindowSeconds: 60}},
		LoginProtection: []behavior.LoginRule{{Name: "login", Path: "/login", MaxFailures: 3, WindowSeconds: 60, BlockSeconds: 300}}}
	h, _ := newRL(t, "shared-site", "block", p, c)
	ok := &origin{status: 200}
	const ip = "198.51.100.80"
	// Another node used the whole bucket of this address 0 s ago, and locked another address.
	setRemote(t, behavior.RemoteState{Format: behavior.StateFormat, Limiters: map[string]map[string][3]float64{
		"rl|shared-site|api|ip|5|60":   {ip: {5, 0, float64(c.now().Unix())}},
		"login|shared-site|login|3|60": {"198.51.100.81": {3, float64(c.now().Add(5 * time.Minute).Unix()), float64(c.now().Unix())}},
	}}, c.now())
	if w := serve(t, h, request("GET", "/api/items", ip, nil, nil), ok); w.Code != 429 {
		t.Fatalf("limit used up on another node: %d, want 429", w.Code)
	}
	if w := serve(t, h, request("GET", "/api/items", "198.51.100.82", nil, nil), ok); w.Code != 200 {
		t.Fatalf("other address: %d", w.Code)
	}
	// The other node's use refills at the limiter's rate (5 per 60 s): one request after 12 s.
	c.add(12 * time.Second)
	if w := serve(t, h, request("GET", "/api/items", ip, nil, nil), ok); w.Code != 200 {
		t.Fatalf("after 12 s: %d, want 200", w.Code)
	}
	if w := serve(t, h, request("GET", "/api/items", ip, nil, nil), ok); w.Code != 429 {
		t.Fatalf("second request after 12 s: %d, want 429", w.Code)
	}
	// A lock set on another node applies here.
	if w := serve(t, h, request("POST", "/login", "198.51.100.81", nil, nil), ok); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("address locked on another node: %d", w.Code)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	id := "rl|restart-site|api|ip|10|60"
	l := limiterFor(id, 10, 10.0/60)
	for i := 0; i < 10; i++ {
		l.take("198.51.100.90", now, 0)
	}
	l.take("198.51.100.91", now, time.Hour) // first request of a key: allowed
	for i := 0; i < 10; i++ {
		l.take("198.51.100.91", now, time.Hour) // exhausted: blocked for an hour
	}
	old := state
	s := &stateStore{dir: dir}
	if err := s.save(now); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "local.json"))
	var ls behavior.LocalState
	if err := json.Unmarshal(raw, &ls); err != nil || ls.Validate() != nil {
		t.Fatalf("local.json: %v %v", err, ls.Validate())
	}
	if k := ls.Limiters[id].Keys; k["198.51.100.90"][0] < 9.9 || k["198.51.100.91"][1] == 0 {
		t.Fatalf("exported keys %v", k)
	}
	// A new process: the limiter is rebuilt from the saved state.
	limitersMu.Lock()
	delete(limiters, id)
	limitersMu.Unlock()
	restarted := &stateStore{dir: dir}
	restarted.load()
	restarted.once.Do(func() {}) // no background writer in the test
	state = restarted
	t.Cleanup(func() { state = old })
	l2 := limiterFor(id, 10, 10.0/60)
	if l2 == l {
		t.Fatal("limiter not rebuilt")
	}
	if ok, _ := l2.take("198.51.100.90", time.Now(), 0); ok {
		t.Error("counter lost across the restart")
	}
	if locked, until := l2.blocked("198.51.100.91", time.Now()); !locked || until.Before(now.Add(59*time.Minute)) {
		t.Errorf("block lost across the restart: %v %v", locked, until)
	}
	if ok, _ := l2.take("198.51.100.92", time.Now(), 0); !ok {
		t.Error("unknown key refused")
	}
}

// loginOrigin answers like an application: a redirect, a 200 with an error text, or a success, and
// records the body it received.
type loginOrigin struct {
	reached  int
	body     string
	encoding string
	answer   func(w http.ResponseWriter)
}

func (o *loginOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) error {
	o.reached++
	b, _ := io.ReadAll(r.Body)
	o.body, o.encoding = string(b), r.Header.Get("Accept-Encoding")
	o.answer(w)
	return nil
}

func loginReq(ip, body, ct string) *http.Request {
	r := request("POST", "/login", ip, nil, map[string]string{"Content-Type": ct, "Accept-Encoding": "gzip"})
	r.Body = io.NopCloser(strings.NewReader(body))
	return r
}

func TestLoginFailureDetectionAndAccountLock(t *testing.T) {
	c := &clock{t: time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)}
	p := behavior.Policy{LoginProtection: []behavior.LoginRule{{Name: "login", Path: "/login", MaxFailures: 100, WindowSeconds: 600,
		BlockSeconds: 300, FailureRedirect: "/login?error", FailureBody: "Invalid credentials", UsernameField: "username", AccountMaxFailures: 3}}}
	h, spool := newRL(t, "acct-site", "block", p, c)
	redirect := &loginOrigin{answer: func(w http.ResponseWriter) {
		w.Header().Set("Location", "/login?error=1")
		w.WriteHeader(302)
	}}
	text := &loginOrigin{answer: func(w http.ResponseWriter) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"error":"Invalid credentials"}`))
	}}
	good := &loginOrigin{answer: func(w http.ResponseWriter) { w.WriteHeader(200); _, _ = w.Write([]byte(`{"ok":true}`)) }}
	serveL := func(r *http.Request, o *loginOrigin) int {
		w := httptest.NewRecorder()
		if err := h.ServeHTTP(w, r, o); err != nil {
			t.Fatal(err)
		}
		return w.Code
	}
	// Three failures on alice from three addresses: a redirect, a 200 with the error text, JSON.
	serveL(loginReq("203.0.113.1", "username=Alice&password=x", "application/x-www-form-urlencoded"), redirect)
	if redirect.body != "username=Alice&password=x" {
		t.Fatalf("origin got body %q", redirect.body)
	}
	serveL(loginReq("203.0.113.2", "username=alice&password=y", "application/x-www-form-urlencoded"), text)
	if text.encoding != "" {
		t.Errorf("Accept-Encoding %q reached the origin of a rule with failure_body", text.encoding)
	}
	serveL(loginReq("203.0.113.3", `{"username":"alice","password":"z"}`, "application/json"), text)
	// The account is locked for every address; other accounts are not.
	if code := serveL(loginReq("203.0.113.4", "username=alice&password=right", "application/x-www-form-urlencoded"), good); code != 429 || good.reached != 0 {
		t.Fatalf("locked account: %d (origin reached %d)", code, good.reached)
	}
	if code := serveL(loginReq("203.0.113.4", "username=bob&password=right", "application/x-www-form-urlencoded"), good); code != 200 {
		t.Fatalf("other account: %d", code)
	}
	// A success page and a redirect elsewhere are not failures.
	other := &loginOrigin{answer: func(w http.ResponseWriter) { w.Header().Set("Location", "/home"); w.WriteHeader(302) }}
	for i := 0; i < 5; i++ {
		serveL(loginReq("203.0.113.5", "username=carol&password=right", "application/x-www-form-urlencoded"), other)
	}
	if code := serveL(loginReq("203.0.113.5", "username=carol&password=right", "application/x-www-form-urlencoded"), good); code != 200 {
		t.Errorf("successful logins locked an account: %d", code)
	}
	c.add(301 * time.Second)
	if code := serveL(loginReq("203.0.113.4", "username=alice&password=right", "application/x-www-form-urlencoded"), good); code != 200 {
		t.Errorf("account lock did not expire: %d", code)
	}
	evs := spooled(t, spool)
	al := byRule(evs, RuleAccountLocked)
	if len(al) != 1 || strings.Contains(al[0].Rules[0].Data, "alice") || strings.Contains(strings.ToLower(al[0].Rules[0].Data), "alice") {
		t.Errorf("account-lock events %+v", al)
	}
	if ar := byRule(evs, RuleAccountRefused); len(ar) != 1 || ar[0].Status != 429 {
		t.Errorf("locked-account events %+v", ar)
	}
	for _, e := range evs {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), "password") || strings.Contains(string(raw), "Invalid credentials") {
			t.Errorf("event carries request or response content: %s", raw)
		}
	}
}

func TestStuffingAnsweredWithChallenges(t *testing.T) {
	c := &clock{t: time.Now()}
	p := behavior.Policy{
		LoginProtection: []behavior.LoginRule{{Name: "login", Path: "/login", MaxFailures: 10, WindowSeconds: 60, BlockSeconds: 60,
			StuffingFailuresPerMinute: 3, StuffingAction: behavior.StuffingChallenge, StuffingBlockSeconds: 120}},
		Bot: &behavior.Bot{Mode: behavior.ModeChallenge, Challenge: &behavior.Challenge{Difficulty: 8}}}
	rl, spool := newRL(t, "stuff-site", "block", p, c)
	bot := &Bot{common: common{Site: "stuff-site", Policy: rl.Policy, Mode: "block", Spool: rl.Spool}, now: c.now}
	if err := bot.setup(); err != nil {
		t.Fatal(err)
	}
	bad := &origin{status: 401}
	browser := map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html", "Accept-Language": "en"}
	// Before the attack an ordinary browser is not challenged.
	if w := serve(t, bot, request("GET", "/", "198.51.100.100", nil, browser), &origin{status: 200}); w.Code != 200 {
		t.Fatalf("browser challenged before stuffing: %d", w.Code)
	}
	for i := 0; i < 3; i++ {
		serve(t, rl, request("POST", "/login", "203.0.113."+strconv.Itoa(10+i), nil, nil), bad)
	}
	// Now every login attempt needs a clearance, and every browser navigation gets a challenge.
	if w := serve(t, rl, request("POST", "/login", "203.0.113.20", nil, nil), bad); w.Code != 403 || bad.reached != 3 {
		t.Fatalf("attempt without clearance during stuffing: %d (origin reached %d)", w.Code, bad.reached)
	}
	if w := serve(t, bot, request("GET", "/", "198.51.100.100", nil, browser), &origin{status: 200}); w.Code != 403 ||
		!strings.Contains(w.Body.String(), "One moment") {
		t.Fatalf("browser not challenged during stuffing: %d", w.Code)
	}
	exp := strconv.FormatInt(c.now().Add(time.Hour).Unix(), 10)
	cleared := request("POST", "/login", "198.51.100.100", nil, browser)
	cleared.AddCookie(&http.Cookie{Name: clearanceCookie, Value: exp + "." + clearanceMAC("stuff-site", "198.51.100.100", "Mozilla/5.0", exp)})
	if w := serve(t, rl, cleared, &origin{status: 200}); w.Code != 200 {
		t.Fatalf("attempt with clearance during stuffing: %d", w.Code)
	}
	c.add(121 * time.Second)
	if w := serve(t, rl, request("POST", "/login", "203.0.113.21", nil, nil), &origin{status: 200}); w.Code != 200 {
		t.Fatalf("stuffing mode did not end: %d", w.Code)
	}
	evs := spooled(t, spool)
	if st := byRule(evs, RuleStuffing); len(st) != 1 || !strings.Contains(st[0].Rules[0].Data, "browser check") {
		t.Errorf("stuffing events %+v", st)
	}
	if sc := byRule(evs, RuleStuffingChallenge); len(sc) != 1 || sc[0].Status != 403 {
		t.Errorf("stuffing-challenge events %+v", sc)
	}
}

func TestStuffingChallengeNeedsBotChallenge(t *testing.T) {
	p := behavior.Policy{LoginProtection: []behavior.LoginRule{{Name: "login", Path: "/login", MaxFailures: 3, WindowSeconds: 60, BlockSeconds: 60,
		StuffingFailuresPerMinute: 10, StuffingAction: behavior.StuffingChallenge}}}
	if err := p.Normalize(); err == nil || !strings.Contains(err.Error(), "bot mode challenge") {
		t.Fatalf("stuffing challenge without bot challenge mode: %v", err)
	}
	p = behavior.Policy{LoginProtection: []behavior.LoginRule{{Name: "login", Path: "/login", MaxFailures: 3, WindowSeconds: 60, BlockSeconds: 60,
		AccountMaxFailures: 5}}}
	if err := p.Normalize(); err == nil {
		t.Fatal("account_max_failures without username_field accepted")
	}
	p = behavior.Policy{LoginProtection: []behavior.LoginRule{{Name: "login", Path: "/login", MaxFailures: 3, WindowSeconds: 60, BlockSeconds: 60,
		FailureBody: "bad\ntext"}}}
	if err := p.Normalize(); err == nil {
		t.Fatal("failure_body with a control character accepted")
	}
}

func TestChallengeKeyFileAndRotation(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	cur, prev := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	keys, err := parseChallengeKeys(write("two", cur+"\n"+prev+"\n"))
	if err != nil || len(keys) != 2 {
		t.Fatalf("two keys: %v %d", err, len(keys))
	}
	for name, content := range map[string]string{"short": strings.Repeat("ab", 16), "nothex": strings.Repeat("zz", 32),
		"three": cur + "\n" + prev + "\n" + cur, "empty": "\n"} {
		if _, err := parseChallengeKeys(write(name, content)); err == nil {
			t.Errorf("%s key file accepted", name)
		}
	}
	if err := loadChallengeKeys(); err != nil {
		t.Fatal(err)
	}
	saved := hmacKeys
	t.Cleanup(func() { hmacKeys = saved })
	pk, _ := hex.DecodeString(prev)
	hmacKeys = [][]byte{pk}
	oldMAC := clearanceMAC("site", "198.51.100.1", "UA", "99")
	// Rotation: the new key signs, the previous one still verifies; without it the old MAC fails.
	hmacKeys = keys
	if clearanceMAC("site", "198.51.100.1", "UA", "99") == oldMAC {
		t.Fatal("new key not used for signing")
	}
	if !validMAC(oldMAC, clearanceParts("site", "198.51.100.1", "UA", "99")...) {
		t.Error("MAC of the previous key refused during rotation")
	}
	hmacKeys = keys[:1]
	if validMAC(oldMAC, clearanceParts("site", "198.51.100.1", "UA", "99")...) {
		t.Error("MAC of a retired key accepted")
	}
}
