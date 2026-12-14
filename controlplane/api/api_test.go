package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/davielsant/waf_teledata/controlplane/authn"
	"github.com/davielsant/waf_teledata/dataplane/bundle"
	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
)

// Integration tests: TEST_API_DATABASE_URL (as waf_api) and TEST_ADMIN_DATABASE_URL (as the schema
// owner, used only to seed and to tamper). Run by tests/phase2/db-test.sh.

const orgA = "00000000-0000-0000-0000-000000000001"

type env struct {
	t      *testing.T
	srv    *httptest.Server
	s      *Server
	admin  *pgxpool.Pool
	pub    ed25519.PublicKey
	mu     sync.Mutex
	clock  time.Time
	prefix string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	apiURL, adminURL := os.Getenv("TEST_API_DATABASE_URL"), os.Getenv("TEST_ADMIN_DATABASE_URL")
	if apiURL == "" || adminURL == "" {
		t.Skip("TEST_API_DATABASE_URL / TEST_ADMIN_DATABASE_URL not set")
	}
	ctx := context.Background()
	p, err := pgxpool.New(ctx, apiURL)
	if err != nil {
		t.Fatal(err)
	}
	a, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	sealer, _ := authn.NewSealer(strings.Repeat("11", 32))
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	e := &env{t: t, admin: a, pub: pub, clock: time.Now(), prefix: fmt.Sprintf("t%d", time.Now().UnixNano()%1e9)}
	e.s = &Server{Pool: p, Sealer: sealer, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), BundlesDir: t.TempDir(),
		SigningKey: priv, ACME: sitecfg.ACME{Email: "ops@example.org"}}
	e.s.Now = func() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.clock }
	e.srv = httptest.NewServer(e.s.Handler())
	t.Cleanup(func() { e.srv.Close(); p.Close(); a.Close() })
	return e
}

// advance moves the server clock (each TOTP step may be used once).
func (e *env) advance(d time.Duration) { e.mu.Lock(); e.clock = e.clock.Add(d); e.mu.Unlock() }

func (e *env) asOrg(org string, fn func(pgx.Tx) error) {
	e.t.Helper()
	err := pgx.BeginFunc(context.Background(), e.admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(), "SELECT set_config('app.org_id', $1, true)", org); err != nil {
			return err
		}
		return fn(tx)
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

const pw = "a long enough password 1"

func (e *env) seedUser(org, email string, mustChange bool, roles ...string) {
	e.t.Helper()
	hash, _ := authn.HashPassword(pw)
	e.asOrg(org, func(tx pgx.Tx) error {
		var id string
		if err := tx.QueryRow(context.Background(), `INSERT INTO users (org_id, email, password_hash, must_change_password) VALUES ($1,$2,$3,$4) RETURNING id::text`,
			org, email, hash, mustChange).Scan(&id); err != nil {
			return err
		}
		for _, r := range roles {
			if _, err := tx.Exec(context.Background(), `INSERT INTO user_roles (org_id, user_id, role) VALUES ($1,$2,$3)`, org, id, r); err != nil {
				return err
			}
		}
		return nil
	})
}

type client struct {
	e    *env
	h    *http.Client
	csrf string
	totp string
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{e: e, h: &http.Client{Jar: jar}}
}

func (c *client) do(method, path string, body any, hdr map[string]string) (int, map[string]any, http.Header) {
	c.e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.h.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	out["_raw"] = string(raw)
	return resp.StatusCode, out, resp.Header
}

// login performs password + MFA (enrolling on first use) and returns a fully authenticated client.
func (c *client) login(org, email string) *client {
	c.e.t.Helper()
	slug := "teledata"
	if org != orgA {
		slug = "org-b"
	}
	st, body, _ := c.do("POST", "/api/auth/login", map[string]string{"org": slug, "email": email, "password": pw}, nil)
	if st != 200 {
		c.e.t.Fatalf("login %s: %d %v", email, st, body)
	}
	c.csrf = body["csrf_token"].(string)
	if c.totp == "" {
		st, body, _ = c.do("POST", "/api/auth/mfa/enroll", nil, nil)
		if st != 200 {
			c.e.t.Fatalf("enroll: %d %v", st, body)
		}
		c.totp = body["secret"].(string)
	}
	c.e.advance(31 * time.Second)
	code, _ := authn.TOTPCode(c.totp, c.e.s.now())
	if st, body, _ = c.do("POST", "/api/auth/mfa/verify", map[string]string{"code": code}, nil); st != 200 {
		c.e.t.Fatalf("mfa verify: %d %v", st, body)
	}
	return c
}

func (e *env) user(org string, roles ...string) (*client, string) {
	email := fmt.Sprintf("%s-%s-%d@example.org", e.prefix, strings.Join(roles, "-"), time.Now().UnixNano()%1e6)
	e.seedUser(org, email, false, roles...)
	return e.client().login(org, email), email
}

func TestAuthenticationLockoutMFAAndSessions(t *testing.T) {
	e := newEnv(t)
	email := e.prefix + "-auth@example.org"
	e.seedUser(orgA, email, false, "viewer")
	c := e.client()
	for i := 0; i < MaxFailures; i++ {
		if st, _, _ := c.do("POST", "/api/auth/login", map[string]string{"email": email, "password": "wrong password!!"}, nil); st != 401 {
			t.Fatalf("bad password attempt %d: %d", i, st)
		}
	}
	if st, _, _ := c.do("POST", "/api/auth/login", map[string]string{"email": email, "password": pw}, nil); st != 401 {
		t.Fatal("locked account accepted the correct password")
	}
	e.advance(LockDuration + time.Minute)
	st, body, hdr := c.do("POST", "/api/auth/login", map[string]string{"email": email, "password": pw}, nil)
	if st != 200 {
		t.Fatalf("login after lock expiry: %d %v", st, body)
	}
	ck := hdr.Get("Set-Cookie")
	if !strings.Contains(ck, "HttpOnly") || !strings.Contains(ck, "SameSite=Strict") {
		t.Fatalf("session cookie flags: %s", ck)
	}
	c.csrf = body["csrf_token"].(string)
	if st, _, _ := c.do("GET", "/api/overview", nil, nil); st != 403 {
		t.Fatalf("resource reachable before MFA: %d", st)
	}
	_, enr, _ := c.do("POST", "/api/auth/mfa/enroll", nil, nil)
	c.totp = enr["secret"].(string)
	preCookie := c.h.Jar.Cookies(mustURL(e.srv.URL))[0].Value
	if st, _, _ := c.do("POST", "/api/auth/mfa/verify", map[string]string{"code": "000000"}, nil); st != 401 {
		t.Fatal("wrong TOTP accepted")
	}
	code, _ := authn.TOTPCode(c.totp, e.s.now())
	if st, _, _ := c.do("POST", "/api/auth/mfa/verify", map[string]string{"code": code}, nil); st != 200 {
		t.Fatal("valid TOTP refused")
	}
	if c.h.Jar.Cookies(mustURL(e.srv.URL))[0].Value == preCookie {
		t.Fatal("session token not rotated after MFA")
	}
	old := e.client()
	old.h.Jar.SetCookies(mustURL(e.srv.URL), []*http.Cookie{{Name: "waf_session", Value: preCookie}})
	if st, _, _ := old.do("GET", "/api/auth/me", nil, nil); st != 401 {
		t.Fatal("pre-MFA token still valid after rotation")
	}
	if st, _, _ := c.do("GET", "/api/overview", nil, nil); st != 200 {
		t.Fatal("overview refused after MFA")
	}
	// Replay: the same TOTP code cannot complete another login.
	c2 := e.client()
	_, b2, _ := c2.do("POST", "/api/auth/login", map[string]string{"email": email, "password": pw}, nil)
	c2.csrf = b2["csrf_token"].(string)
	if st, _, _ := c2.do("POST", "/api/auth/mfa/verify", map[string]string{"code": code}, nil); st != 401 {
		t.Fatal("replayed TOTP accepted")
	}
	// Idle timeout and logout.
	e.advance(IdleTimeout + time.Minute)
	if st, _, _ := c.do("GET", "/api/overview", nil, nil); st != 401 {
		t.Fatal("idle session still valid")
	}
	c3 := e.client()
	c3.totp = c.totp // already enrolled: reuse the authenticator secret
	c3.login(orgA, email)
	if st, _, _ := c3.do("POST", "/api/auth/logout", nil, nil); st != 200 {
		t.Fatal("logout failed")
	}
	if st, _, _ := c3.do("GET", "/api/auth/me", nil, map[string]string{}); st != 401 {
		t.Fatal("session valid after logout")
	}
	// Unknown user and unknown organization give the same answer as a bad password.
	_, u1, _ := e.client().do("POST", "/api/auth/login", map[string]string{"email": "nobody@example.org", "password": pw}, nil)
	_, u2, _ := e.client().do("POST", "/api/auth/login", map[string]string{"org": "no-such-org", "email": email, "password": pw}, nil)
	if u1["error"] != u2["error"] || u1["error"] != "invalid organization, email or password" {
		t.Fatalf("login errors differ: %v / %v", u1["error"], u2["error"])
	}
}

func TestPasswordChangeRequired(t *testing.T) {
	e := newEnv(t)
	email := e.prefix + "-mc@example.org"
	e.seedUser(orgA, email, true, "viewer")
	c := e.client().login(orgA, email)
	if st, body, _ := c.do("GET", "/api/overview", nil, nil); st != 403 || body["error"] != "password change required" {
		t.Fatalf("pending password change not enforced: %d %v", st, body)
	}
	if st, _, _ := c.do("POST", "/api/auth/password", map[string]string{"current": pw, "new": "short"}, nil); st != 400 {
		t.Fatal("weak password accepted")
	}
	if st, _, _ := c.do("POST", "/api/auth/password", map[string]string{"current": pw, "new": "another long password 2"}, nil); st != 200 {
		t.Fatal("password change failed")
	}
	if st, _, _ := c.do("GET", "/api/overview", nil, nil); st != 200 {
		t.Fatal("overview refused after password change")
	}
}

func site(name, host string) map[string]any {
	return map[string]any{"name": name, "hosts": []string{host}, "origin": map[string]string{"url": "http://origin:8080"}, "mode": "detect", "tls": "internal"}
}

func TestCSRFProtection(t *testing.T) {
	e := newEnv(t)
	c, _ := e.user(orgA, "operator")
	name := e.prefix + "-csrf"
	body := site(name, name+".lab.test")
	cases := map[string]map[string]string{
		"no token":            {"X-CSRF-Token": ""},
		"wrong token":         {"X-CSRF-Token": "deadbeef"},
		"cross-site fetch":    {"Sec-Fetch-Site": "cross-site"},
		"foreign Origin":      {"Origin": "https://evil.example"},
		"same-site subdomain": {"Sec-Fetch-Site": "same-site"},
	}
	for name, hdr := range cases {
		if st, b, _ := c.do("POST", "/api/sites", body, hdr); st != 403 {
			t.Errorf("%s: status %d %v", name, st, b["error"])
		}
	}
	if st, b, _ := c.do("POST", "/api/sites", body, map[string]string{"Origin": e.srv.URL, "Sec-Fetch-Site": "same-origin"}); st != 200 {
		t.Fatalf("legitimate request refused: %d %v", st, b)
	}
}

func TestRBACMatrix(t *testing.T) {
	e := newEnv(t)
	type route struct {
		method, path string
		body         func(role string) any
		perm         string
	}
	routes := []route{
		{"GET", "/api/overview", nil, PermOverviewRead},
		{"GET", "/api/events", nil, PermEventsRead},
		{"GET", "/api/sites", nil, PermSitesRead},
		{"GET", "/api/bundle/status", nil, PermSitesRead},
		{"POST", "/api/sites", func(r string) any { n := e.prefix + "-rbac-" + r; return site(n, n+".lab.test") }, PermSitesWrite},
		{"PUT", "/api/sites/{site}", func(r string) any { n := e.prefix + "-rbac-" + r; return site(n, n+".lab.test") }, PermSitesWrite},
		{"POST", "/api/publish", nil, PermPublish},
		{"DELETE", "/api/sites/{site}", nil, PermSitesWrite},
		{"GET", "/api/users", nil, PermUsersManage},
		{"POST", "/api/users", func(r string) any {
			return map[string]any{"email": e.prefix + "-new-" + r + "@example.org", "roles": []string{"viewer"}}
		}, PermUsersManage},
		{"GET", "/api/audit", nil, PermAuditRead},
		{"GET", "/api/audit/verify", nil, PermAuditRead},
	}
	for _, role := range Roles {
		c, _ := e.user(orgA, role)
		for _, rt := range routes {
			path := strings.ReplaceAll(rt.path, "{site}", e.prefix+"-rbac-"+role)
			var body any
			if rt.body != nil {
				body = rt.body(role)
			}
			st, b, _ := c.do(rt.method, path, body, nil)
			want := allowed([]string{role}, rt.perm)
			if want && (st == 403 || st == 401 || st >= 500) {
				t.Errorf("%s %s %s: allowed by matrix but got %d %v", role, rt.method, path, st, b["error"])
			}
			if !want && st != 403 {
				t.Errorf("%s %s %s: denied by matrix but got %d", role, rt.method, path, st)
			}
		}
	}
}

func TestTenantIsolation(t *testing.T) {
	e := newEnv(t)
	const orgB = "00000000-0000-0000-0000-0000000000b2"
	ctx := context.Background()
	if _, err := e.admin.Exec(ctx, `INSERT INTO organizations (id,name,slug) VALUES ($1,'Org B','org-b') ON CONFLICT DO NOTHING`, orgB); err != nil {
		t.Fatal(err)
	}
	a, emailA := e.user(orgA, "admin")
	b, _ := e.user(orgB, "admin")
	nameA := e.prefix + "-site-a"
	if st, x, _ := a.do("POST", "/api/sites", site(nameA, nameA+".lab.test"), nil); st != 200 {
		t.Fatalf("create site A: %d %v", st, x)
	}
	marker := e.prefix + "-event-a"
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO security_events (org_id, site_name, ts, event_id, action, uri) VALUES ($1,$2,now(),$3,'blocked','/a')`, orgA, nameA, marker)
		return err
	})
	for _, p := range []string{"/api/sites", "/api/events?site=" + nameA, "/api/events", "/api/users", "/api/audit", "/api/overview"} {
		st, body, _ := b.do("GET", p, nil, nil)
		raw := body["_raw"].(string)
		if st != 200 || strings.Contains(raw, nameA) || strings.Contains(raw, marker) || strings.Contains(raw, emailA) {
			t.Errorf("org B request %s: status %d or org A data visible", p, st)
		}
	}
	if st, _, _ := b.do("PUT", "/api/sites/"+nameA, site(nameA, nameA+".lab.test"), nil); st != 404 {
		t.Errorf("org B modified org A's site: %d", st)
	}
	if st, _, _ := b.do("DELETE", "/api/sites/"+nameA, nil, nil); st != 404 {
		t.Errorf("org B deleted org A's site: %d", st)
	}
	// Tampered cookie: org B's token with org A's id in the scope part finds no session.
	ck := b.h.Jar.Cookies(mustURL(e.srv.URL))[0]
	_, tok, _ := strings.Cut(ck.Value, ".")
	forged := e.client()
	forged.h.Jar.SetCookies(mustURL(e.srv.URL), []*http.Cookie{{Name: "waf_session", Value: orgA + "." + tok}})
	if st, _, _ := forged.do("GET", "/api/sites", nil, nil); st != 401 {
		t.Errorf("forged org scope accepted: %d", st)
	}
	// Node-wide hostname uniqueness still applies across organizations.
	if st, _, _ := b.do("POST", "/api/sites", site(e.prefix+"-site-b", nameA+".lab.test"), nil); st != 422 {
		t.Errorf("duplicate hostname across organizations accepted: %d", st)
	}
}

func TestAuditChainVerificationDetectsTampering(t *testing.T) {
	e := newEnv(t)
	c, _ := e.user(orgA, "admin")
	n := e.prefix + "-audit"
	c.do("POST", "/api/sites", site(n, n+".lab.test"), nil)
	st, res, _ := c.do("GET", "/api/audit/verify", nil, nil)
	if st != 200 || res["ok"] != true {
		t.Fatalf("intact chain does not verify: %d %v", st, res)
	}
	ctx := context.Background()
	var id int64
	e.asOrg(orgA, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT id FROM audit_log WHERE action = 'site.create' AND object_id = $1`, n).Scan(&id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE audit_log SET detail = '{"config":"forged"}' WHERE id = $1`, id)
		return err
	})
	_, res, _ = c.do("GET", "/api/audit/verify", nil, nil)
	if res["ok"] == true || int64(res["broken_at"].(float64)) != id {
		t.Fatalf("tampered record not detected: %v", res)
	}
	// Deleting a record (even the newest, with the chain otherwise intact) is detected through the head.
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM audit_log WHERE id = $1`, id)
		return err
	})
	if _, res, _ = c.do("GET", "/api/audit/verify", nil, nil); res["ok"] == true {
		t.Fatal("deleted record not detected")
	}
	// The API role itself cannot modify or delete audit records.
	err := pgx.BeginFunc(ctx, e.s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM audit_log WHERE id = $1`, id)
		return err
	})
	if err == nil {
		t.Fatal("waf_api could delete audit records")
	}
}

func TestXSSResistanceAndHeaders(t *testing.T) {
	e := newEnv(t)
	c, _ := e.user(orgA, "admin")
	if st, _, _ := c.do("POST", "/api/sites", site("<script>alert(1)</script>", "x.lab.test"), nil); st != 422 {
		t.Errorf("script in site name: %d", st)
	}
	payload := "/search?q=<script>alert('xss')</script>"
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO security_events (org_id, site_name, ts, event_id, action, uri, user_agent) VALUES ($1,'xss',now(),$2,'blocked',$3,$3)`,
			orgA, e.prefix+"-xss", payload)
		return err
	})
	_, body, hdr := c.do("GET", "/api/events?site=xss", nil, nil)
	raw := body["_raw"].(string)
	bs := string([]byte{92}) // a backslash, built so no tool can rewrite the escape below
	if strings.Contains(raw, "<script>") || !strings.Contains(raw, bs+"u003cscript"+bs+"u003e") {
		t.Errorf("event payload not JSON-escaped: %s", raw)
	}
	if !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") || hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("API headers: %v", hdr)
	}
	csp := hdr.Get("Content-Security-Policy")
	for _, d := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, d) {
			t.Errorf("CSP lacks %q: %s", d, csp)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP allows inline or eval: %s", csp)
	}
}

func TestPublishSignedBundle(t *testing.T) {
	e := newEnv(t)
	c, _ := e.user(orgA, "operator")
	n := e.prefix + "-pub"
	if st, b, _ := c.do("POST", "/api/sites", site(n, n+".lab.test"), nil); st != 200 {
		t.Fatalf("create: %d %v", st, b)
	}
	st, b, _ := c.do("POST", "/api/publish", nil, nil)
	if st != 200 {
		t.Fatalf("publish: %d %v", st, b)
	}
	v := b["version"].(string)
	m, err := bundle.Verify(filepath.Join(e.s.BundlesDir, "inbox", v), e.pub)
	if err != nil {
		t.Fatalf("published bundle does not verify: %v", err)
	}
	if m.Version != v {
		t.Fatal("version mismatch")
	}
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }
