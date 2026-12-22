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
	dp "github.com/davielsant/waf_teledata/dataplane/intel"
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
	// Every test signs in from 127.0.0.1: each starts with an empty login throttle (ADR-0020), as it
	// did when the throttle was in each server's memory.
	if _, err := a.Exec(ctx, `DELETE FROM login_throttle`); err != nil {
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
		{"GET", "/api/intel/status", nil, PermIntelRead},
		{"GET", "/api/intel/lookup?ip=198.51.100.200", nil, PermIntelRead},
		{"GET", "/api/intel/entries", nil, PermIntelRead},
		{"POST", "/api/intel/entries", func(r string) any {
			return map[string]any{"cidr": fmt.Sprintf("198.51.100.%d/32", 200+len(r)), "action": "block", "ttl_minutes": 5, "note": "rbac test " + r}
		}, PermIntelManage},
		{"DELETE", "/api/intel/entries/999999999", nil, PermIntelManage},
		{"POST", "/api/intel/publish", nil, PermIntelManage},
		{"POST", "/api/intel/sources", func(r string) any {
			return map[string]any{"name": e.prefix + "-src-" + r, "kind": "feed", "format": "ip-list", "url": "https://feeds.example.org/" + r,
				"reliability": 0.4, "interval_seconds": 3600, "ttl_seconds": 7200, "terms": "test source, no real terms"}
		}, PermIntelSources},
		{"PUT", "/api/intel/sources/tor-exits", func(string) any { return map[string]any{"reliability": 0.3} }, PermIntelSources},
		{"POST", "/api/events/no-such-event/false-positive", func(string) any { return map[string]any{} }, PermEventsReport},
		{"GET", "/api/learning/status", nil, PermLearningRead},
		{"GET", "/api/learning/candidates?state=all", nil, PermLearningRead},
		{"GET", "/api/learning/candidates/999999999", nil, PermLearningRead},
		{"GET", "/api/learning/rules", nil, PermLearningRead},
		{"POST", "/api/learning/jobs", nil, PermLearningRun},
		{"POST", "/api/learning/candidates/999999999/decision", func(string) any { return map[string]any{"decision": "reject", "reason": "rbac test"} }, PermRulesApprove},
		{"POST", "/api/learning/rules/999999999/rollback", func(string) any { return map[string]any{"reason": "rbac test"} }, PermRulesApprove},
		{"PUT", "/api/learning/settings", func(string) any { return map[string]any{"required_approvals": 1, "auto_rollback_reports": 3} }, PermLearningSettings},
		{"GET", "/api/response/status", nil, PermResponseRead},
		{"POST", "/api/response/run", nil, PermResponseManage},
		{"POST", "/api/response/actions/999999999/revoke", func(string) any { return map[string]any{"reason": "rbac test"} }, PermResponseManage},
		{"GET", "/api/usage?days=7", nil, PermUsageRead},
		{"GET", "/api/platform/orgs", nil, PermPlatformOrgs},
		{"POST", "/api/platform/orgs", func(r string) any { return map[string]any{"name": "RBAC " + r, "slug": e.prefix + "-rbac-" + r} }, PermPlatformOrgs},
		{"PUT", "/api/platform/orgs/00000000-0000-0000-0000-0000000000ff", func(string) any { return map[string]any{"status": "suspended", "reason": "rbac test"} }, PermPlatformOrgs},
		{"POST", "/api/platform/orgs/00000000-0000-0000-0000-0000000000ff/admins", func(r string) any { return map[string]any{"email": "rbac-" + r + "@example.org"} }, PermPlatformOrgs},
		{"POST", "/api/openapi/check", func(string) any { return map[string]any{"document": `{"openapi":"3.0.3","paths":{"/a":{"get":{}}}}`} }, PermSitesWrite},
		{"PUT", "/api/platform/orgs/00000000-0000-0000-0000-0000000000ff/limits", func(string) any { return map[string]any{"max_inspections": 4, "reason": "rbac test"} }, PermPlatformOrgs},
		{"GET", "/api/platform/usage", nil, PermPlatformUsage},
		{"GET", "/api/platform/nodes", nil, PermPlatformNodes},
		{"POST", "/api/platform/nodes", func(r string) any { return map[string]any{"name": e.prefix + "-rbac-" + r} }, PermPlatformNodes},
		{"POST", "/api/platform/nodes/00000000-0000-0000-0000-0000000000ff/disable", nil, PermPlatformNodes},
		{"PUT", "/api/response/settings", func(string) any {
			return map[string]any{"mode": "monitor", "block_minutes": 60, "max_blocks_per_hour": 20, "attack_events": 10, "escalate_after": 5, "protected_ranges": []string{}}
		}, PermResponseSettings},
	}
	// Every permission a route needs belongs to admin, and /me reports exactly the role's permissions
	// (the UI shows pages from that list).
	for _, rt := range routes {
		if !allowed(Roles, rt.perm) {
			t.Errorf("no role holds %s", rt.perm)
		}
	}
	// Platform permissions belong to the platform role only (provider organization, ADR-0015).
	for _, role := range []string{"admin", "operator", "analyst", "viewer"} {
		for _, p := range []string{PermPlatformOrgs, PermPlatformNodes, PermPlatformUsage, PermIntelSources} {
			if allowed([]string{role}, p) {
				t.Errorf("%s holds %s", role, p)
			}
		}
	}
	for _, role := range Roles {
		c, _ := e.user(orgA, role)
		_, me, _ := c.do("GET", "/api/auth/me", nil, nil)
		got := fmt.Sprint(me["permissions"])
		if want := fmt.Sprint(RolePermissions[role]); got != want {
			t.Errorf("%s: /me permissions %s, want %s", role, got, want)
		}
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

// intelSnapshot reads and verifies an intel bundle written by the API.
func (e *env) intelSnapshot(version string) map[string]dp.Entry {
	e.t.Helper()
	dir := filepath.Join(e.s.BundlesDir, "intel", "inbox", version)
	m, err := bundle.Verify(dir, e.pub)
	if err != nil || m.Entry != dp.SnapshotFile {
		e.t.Fatalf("intel bundle %s does not verify: %v", version, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, dp.SnapshotFile))
	if _, err := dp.Parse(raw); err != nil {
		e.t.Fatalf("data plane refuses the snapshot: %v", err)
	}
	var s dp.Snapshot
	_ = json.Unmarshal(raw, &s)
	out := map[string]dp.Entry{}
	for _, en := range s.Entries {
		out[en.CIDR] = en
	}
	return out
}

func TestIntelSnapshotCorroborationExpiryAndAudit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c, _ := e.user(orgA, "operator")
	// Two low-reliability feeds (0.5 each) seeded directly, as the worker would store them.
	now := e.s.now()
	for _, src := range []string{e.prefix + "-fa", e.prefix + "-fb"} {
		if _, err := e.admin.Exec(ctx, `INSERT INTO intel_sources (name, kind, format, url, reliability, enabled, terms)
			VALUES ($1,'feed','ip-list','https://feeds.example.org/x',0.5,true,'test feed')`, src); err != nil {
			t.Fatal(err)
		}
	}
	// Feed rows are global: only the feed worker's role writes them (ADR-0015).
	feeds, err := pgxpool.New(ctx, os.Getenv("TEST_INTEL_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer feeds.Close()
	seed := func(src, cidr string) {
		if _, err := feeds.Exec(ctx, `INSERT INTO threat_indicators (source_id, cidr, first_seen, last_seen, expires_at)
			SELECT id, $2::cidr, $3, $3, $4 FROM intel_sources WHERE name = $1`, src, cidr, now, now.Add(6*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	seed(e.prefix+"-fa", "198.51.100.10/32")
	seed(e.prefix+"-fa", "198.51.100.11/32")
	seed(e.prefix+"-fb", "198.51.100.11/32")

	st, b, _ := c.do("POST", "/api/intel/publish", nil, nil)
	if st != 200 || b["changed"] != true {
		t.Fatalf("publish: %d %v", st, b)
	}
	snap := e.intelSnapshot(b["version"].(string))
	if en := snap["198.51.100.10/32"]; en.Action != dp.Score {
		t.Errorf("single low-reliability source must only score: %+v", en)
	}
	if en := snap["198.51.100.11/32"]; en.Action != dp.Block {
		t.Errorf("two sources must block: %+v", en)
	}
	// Unchanged indicators: no new version.
	_, again, _ := c.do("POST", "/api/intel/publish", nil, nil)
	if res, err := e.s.PublishIntel(ctx, false); err != nil || res.Changed || res.Version != again["version"] {
		t.Errorf("unchanged snapshot republished: %+v %v", res, err)
	}

	// Manual entries: limits, protected ranges, allow wins, expiry.
	for _, bad := range []map[string]any{
		{"cidr": "10.0.0.0/8", "action": "block", "ttl_minutes": 5, "note": "too wide"},
		{"cidr": "127.0.0.1", "action": "block", "ttl_minutes": 5, "note": "protected"},
		{"cidr": "198.51.100.12", "action": "block", "ttl_minutes": 0, "note": "no ttl"},
		{"cidr": "198.51.100.12", "action": "drop", "ttl_minutes": 5, "note": "bad action"},
		{"cidr": "198.51.100.12", "action": "block", "ttl_minutes": 5, "note": "<script>"},
	} {
		if st, b, _ := c.do("POST", "/api/intel/entries", bad, nil); st != 422 {
			t.Errorf("%v accepted: %d %v", bad, st, b)
		}
	}
	st, b, _ = c.do("POST", "/api/intel/entries", map[string]any{"cidr": "198.51.100.13", "action": "block", "ttl_minutes": 1, "note": "short block"}, nil)
	if st != 200 {
		t.Fatalf("manual block: %d %v", st, b)
	}
	snapInfo := b["snapshot"].(map[string]any)
	if en := e.intelSnapshot(snapInfo["version"].(string))["198.51.100.13/32"]; en.Action != dp.Block {
		t.Errorf("manual block not in snapshot: %+v", en)
	}
	st, b, _ = c.do("POST", "/api/intel/entries", map[string]any{"cidr": "198.51.100.11", "action": "allow", "ttl_minutes": 60, "note": "known partner"}, nil)
	if st != 200 {
		t.Fatalf("manual allow: %d %v", st, b)
	}
	allowID := int64(b["id"].(float64))
	snap = e.intelSnapshot(b["snapshot"].(map[string]any)["version"].(string))
	if en := snap["198.51.100.11/32"]; en.Action != dp.Allow {
		t.Errorf("allow must win over a corroborated block: %+v", en)
	}
	st, b, _ = c.do("GET", "/api/intel/lookup?ip=198.51.100.11", nil, nil)
	if v, _ := b["verdict"].(map[string]any); st != 200 || v["action"] != "allow" || len(b["matches"].([]any)) != 3 {
		t.Errorf("lookup: %d %v", st, b)
	}
	// Removing the allow entry restores the block.
	if st, b, _ = c.do("DELETE", fmt.Sprintf("/api/intel/entries/%d", allowID), nil, nil); st != 200 {
		t.Fatalf("remove: %d %v", st, b)
	}
	snap = e.intelSnapshot(b["snapshot"].(map[string]any)["version"].(string))
	if en := snap["198.51.100.11/32"]; en.Action != dp.Block {
		t.Errorf("after removing the allow entry: %+v", en)
	}
	// Expiry: two minutes later the 1-minute manual block is gone from the next snapshot.
	e.advance(2 * time.Minute)
	res, err := e.s.PublishIntel(ctx, false)
	if err != nil || !res.Changed {
		t.Fatalf("publish after expiry: %+v %v", res, err)
	}
	if _, still := e.intelSnapshot(res.Version)["198.51.100.13/32"]; still {
		t.Error("expired manual block still in the snapshot")
	}

	// Feed sources are global: managed by the platform role only (ADR-0015), never an organization admin.
	orgAdmin, _ := e.user(orgA, "admin")
	if st, _, _ := orgAdmin.do("PUT", "/api/intel/sources/manual-allow", map[string]any{"enabled": true}, nil); st != 403 {
		t.Errorf("organization admin changed a global source: %d", st)
	}
	// Feed sources: non-public or non-https URLs are refused (SSRF), built-in URLs are fixed.
	admin, _ := e.user(orgA, "platform")
	for _, u := range []string{"http://feeds.example.org/x", "https://169.254.169.254/latest", "https://10.0.0.1/list", "https://[::1]/x"} {
		body := map[string]any{"name": e.prefix + "-ssrf", "kind": "feed", "format": "ip-list", "url": u, "reliability": 0.5,
			"interval_seconds": 3600, "ttl_seconds": 7200, "terms": "test source terms"}
		if st, _, _ := admin.do("POST", "/api/intel/sources", body, nil); st != 422 {
			t.Errorf("feed URL %s accepted: %d", u, st)
		}
	}
	if st, _, _ := admin.do("PUT", "/api/intel/sources/spamhaus-drop-v4", map[string]any{"url": "https://evil.example.org/drop"}, nil); st != 422 {
		t.Errorf("built-in URL changed: %d", st)
	}
	if st, _, _ := admin.do("PUT", "/api/intel/sources/manual-allow", map[string]any{"enabled": false}, nil); st != 422 {
		t.Errorf("manual allowlist disabled: %d", st)
	}

	// Every change is in the audit chain.
	st, b, _ = orgAdmin.do("GET", "/api/audit", nil, nil)
	got := map[string]bool{}
	for _, r := range b["records"].([]any) {
		got[r.(map[string]any)["action"].(string)] = true
	}
	for _, a := range []string{"intel.entry.add", "intel.entry.remove", "intel.publish"} {
		if !got[a] {
			t.Errorf("audit lacks %s", a)
		}
	}
	// (Chain verification is covered by TestAuditChainVerificationDetectsTampering, which leaves this
	// organization's chain deliberately broken.)
}
