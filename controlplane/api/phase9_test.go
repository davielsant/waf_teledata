package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	dp "github.com/davielsant/waf_teledata/dataplane/intel"
)

// Cross-tenant negative test suite (Phase 9, ADR-0015). Organization A is the provider; B is a
// customer. Nothing B does may read or change A's data or traffic, and the platform role is the
// only way across organizations.

const orgB = "00000000-0000-0000-0000-0000000000b2"

func (e *env) ensureOrgB() {
	e.t.Helper()
	if _, err := e.admin.Exec(context.Background(), `INSERT INTO organizations (id, name, slug) VALUES ($1,'Org B','org-b') ON CONFLICT DO NOTHING`, orgB); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.admin.Exec(context.Background(), `UPDATE organizations SET status = 'active' WHERE id = $1`, orgB); err != nil {
		e.t.Fatal(err)
	}
}

func raw(b map[string]any) string { s, _ := b["_raw"].(string); return s }

func TestCrossTenantNegativeSuite(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.ensureOrgB()
	a, _ := e.user(orgA, "admin")
	b, _ := e.user(orgB, "admin")
	platform, _ := e.user(orgA, "platform")

	// ---- organization A's data ----
	siteA := e.prefix + "-xa"
	if st, x, _ := a.do("POST", "/api/sites", site(siteA, siteA+".lab.test"), nil); st != 200 {
		t.Fatalf("site A: %d %v", st, x)
	}
	a.publish(t)
	eventA := e.prefix + "-xevent-a"
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO security_events (org_id, site_name, ts, event_id, action, uri, src_ip, category)
			VALUES ($1,$2,now(),$3,'blocked','/secret-a','198.51.100.230','sqli')`, orgA, siteA, eventA)
		return err
	})
	st, entry, _ := a.do("POST", "/api/intel/entries", map[string]any{"cidr": "198.51.100.231/32", "action": "block", "ttl_minutes": 60, "note": "org A only block"}, nil)
	if st != 200 {
		t.Fatalf("intel entry A: %d %v", st, entry)
	}
	entryA := int64(entry["id"].(float64))
	idRule := e.nextRuleID()
	candA := e.seedCandidate(siteA, "exclusion", "xa-cand", exclusionText(idRule, "q"), idRule)
	var actionA int64
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO response_actions (org_id, trigger, cidr, state, reason, created_at, expires_at)
			VALUES ($1,'attack-burst','198.51.100.232/32','active','x', now() - interval '2 hours', now() + interval '1 hour') RETURNING id`, orgA).Scan(&actionA)
	})
	t.Cleanup(func() { // other tests count organization A's response actions
		e.asOrg(orgA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE response_actions SET state = 'revoked' WHERE id = $1`, actionA)
			return err
		})
	})
	var userA string
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM users WHERE org_id = $1 LIMIT 1`, orgA).Scan(&userA)
	})
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO usage_records (record_id, org_id, site_name, ts, requests) VALUES ($1,$2,$3,now(),1234)`,
			fmt.Sprintf("%024x", time.Now().UnixNano()), orgA, siteA)
		return err
	})

	// ---- 1. B reads nothing of A's ----
	for _, p := range []string{"/api/sites", "/api/events?q=secret-a", "/api/events", "/api/intel/entries", "/api/learning/candidates?state=all",
		"/api/learning/rules", "/api/response/status", "/api/usage?days=2", "/api/users", "/api/audit", "/api/overview"} {
		st, body, _ := b.do("GET", p, nil, nil)
		r := raw(body)
		for _, secret := range []string{siteA, eventA, "198.51.100.231", "198.51.100.232", "secret-a", "1234", userA} {
			if st != 200 || strings.Contains(r, secret) {
				t.Errorf("B GET %s: status %d, or A's %q visible", p, st, secret)
				break
			}
		}
	}
	if st, look, _ := b.do("GET", "/api/intel/lookup?ip=198.51.100.231", nil, nil); st != 200 || strings.Contains(raw(look), "manual") ||
		look["verdict"].(map[string]any)["action"] == "block" {
		t.Errorf("B lookup sees A's manual block: %d %s", st, raw(look))
	}

	// ---- 2. B changes nothing of A's, by name or id ----
	writes := []struct {
		method, path string
		body         any
	}{
		{"PUT", "/api/sites/" + siteA, site(siteA, siteA+".lab.test")},
		{"DELETE", "/api/sites/" + siteA, nil},
		{"DELETE", fmt.Sprintf("/api/intel/entries/%d", entryA), nil},
		{"POST", fmt.Sprintf("/api/learning/candidates/%d/decision", candA), map[string]any{"decision": "reject", "reason": "cross-tenant"}},
		{"POST", fmt.Sprintf("/api/response/actions/%d/revoke", actionA), map[string]any{"reason": "cross-tenant"}},
		{"POST", "/api/events/" + eventA + "/false-positive", map[string]any{"notes": "cross-tenant"}},
		{"PUT", "/api/users/" + userA, map[string]any{"roles": []string{"viewer"}, "status": "disabled"}},
	}
	// A hostname served for A cannot be claimed by B (it would route A's traffic to B's origin).
	if st, _, _ := b.do("POST", "/api/sites", site(e.prefix+"-xsteal", siteA+".lab.test"), nil); st == 200 || st >= 500 {
		t.Errorf("B claimed A's hostname: %d", st)
	}
	for _, w := range writes {
		if st, body, _ := b.do(w.method, w.path, w.body, nil); st == 200 || st == 201 || st >= 500 {
			t.Errorf("B %s %s: %d %v", w.method, w.path, st, body["error"])
		}
	}
	// A's objects are untouched.
	if _, ents, _ := a.do("GET", "/api/intel/entries", nil, nil); !strings.Contains(raw(ents), "198.51.100.231") {
		t.Error("A's intel entry changed")
	}
	var candState, actState, userStatus string
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_ = tx.QueryRow(ctx, `SELECT state FROM candidate_rules WHERE id = $1`, candA).Scan(&candState)
		_ = tx.QueryRow(ctx, `SELECT state FROM response_actions WHERE id = $1`, actionA).Scan(&actState)
		return tx.QueryRow(ctx, `SELECT status FROM users WHERE id = $1`, userA).Scan(&userStatus)
	})
	if candState != "proposed" || actState != "active" || userStatus != "active" {
		t.Errorf("A's objects changed: candidate %s, action %s, user %s", candState, actState, userStatus)
	}

	// ---- 3. platform is the only way across, and only in the provider ----
	for _, p := range []string{"/api/platform/orgs", "/api/platform/usage", "/api/platform/nodes"} {
		if st, _, _ := b.do("GET", p, nil, nil); st != 403 {
			t.Errorf("B GET %s: %d", p, st)
		}
	}
	if st, _, _ := b.do("POST", "/api/users", map[string]any{"email": e.prefix + "-plat@example.org", "roles": []string{"platform"}}, nil); st != 400 {
		t.Errorf("B granted itself the platform role: %d", st)
	}
	err := pgx.BeginFunc(ctx, e.admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgB); err != nil {
			return err
		}
		var uid string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE org_id = $1 LIMIT 1`, orgB).Scan(&uid); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO user_roles (org_id, user_id, role) VALUES ($1,$2,'platform')`, orgB, uid)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "provider organization") {
		t.Errorf("database accepted the platform role outside the provider: %v", err)
	}
	for _, p := range []string{"/api/sites", "/api/events", "/api/audit"} { // platform never reads tenant content
		if st, _, _ := platform.do("GET", p, nil, nil); st != 403 {
			t.Errorf("platform GET %s: %d", p, st)
		}
	}
	_, orgs, _ := platform.do("GET", "/api/platform/orgs", nil, nil)
	if !strings.Contains(raw(orgs), orgB) || strings.Contains(raw(orgs), siteA) {
		t.Errorf("platform organization list: %s", raw(orgs))
	}

	// ---- 4. publication: B's unpublished draft never goes live through A ----
	siteB := e.prefix + "-xb"
	if st, x, _ := b.do("POST", "/api/sites", site(siteB, siteB+".lab.test"), nil); st != 200 {
		t.Fatalf("site B: %d %v", st, x)
	}
	if v := a.publish(t); strings.Contains(e.bundleFile(v, "sites.json"), siteB) {
		t.Fatal("A's publication shipped B's never-published site")
	}
	e.advance(time.Second)
	vb := b.publish(t)
	if !strings.Contains(e.bundleFile(vb, "sites.json"), siteB) {
		t.Fatal("B's publication did not ship B's site")
	}
	// A generated rule B approves waits for B's own publication; A publishing does not ship it.
	idB := e.nextRuleID()
	candB := e.seedCandidateFor(orgB, siteB, "exclusion", "xb-cand", exclusionText(idB, "q"), idB)
	if st, x := decide(b, candB, "approve"); st != 200 || x["state"] != "approved" {
		t.Fatalf("B approval: %d %v", st, x)
	}
	// The version starts in shadow (ADR-0019): its header line ships with the publication either way.
	tagB, ruleFile := fmt.Sprintf("# rule %d version 1", idB), "rules/sites/"+siteB+"/before-crs.conf"
	e.advance(time.Second)
	if strings.Contains(e.bundleFile(a.publish(t), ruleFile), tagB) {
		t.Fatal("A's publication shipped B's rule before B published")
	}
	e.advance(time.Second)
	if !strings.Contains(e.bundleFile(b.publish(t), ruleFile), tagB) {
		t.Fatal("B's publication did not ship B's approved rule")
	}
	e.advance(time.Second)
	if !strings.Contains(e.bundleFile(a.publish(t), ruleFile), tagB) {
		t.Fatal("A's later publication dropped B's published rule")
	}
	draft := site(siteB, siteB+".lab.test")
	draft["mode"] = "block"
	if st, x, _ := b.do("PUT", "/api/sites/"+siteB, draft, nil); st != 200 {
		t.Fatalf("B draft: %d %v", st, x)
	}
	e.advance(time.Second)
	va := a.publish(t)
	var cfg struct {
		Sites []struct {
			Name, Mode, Org string
		} `json:"sites"`
	}
	_ = json.Unmarshal([]byte(e.bundleFile(va, "sites.json")), &cfg)
	for _, s := range cfg.Sites {
		if s.Name == siteB && s.Mode != "detect" {
			t.Fatalf("A's publication shipped B's unpublished draft (mode %s)", s.Mode)
		}
		if (s.Name == siteB && s.Org != orgB) || (s.Name == siteA && s.Org != orgA) {
			t.Fatalf("site %s rendered for org %q", s.Name, s.Org)
		}
	}
	if !strings.Contains(e.bundleFile(va, "Caddyfile"), "org "+orgB) {
		t.Fatal("B's sites lack their organization scope in waf_intel")
	}

	// ---- 5. intel: A's block applies to A's sites only ----
	res, err := e.s.PublishIntel(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := os.ReadFile(filepath.Join(e.s.BundlesDir, "intel", "inbox", res.Version, dp.SnapshotFile))
	if err != nil {
		t.Fatal(err)
	}
	table, err := dp.Parse(snap)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("198.51.100.231")
	if table.LookupOrg(ip, orgA, time.Now()).Action != dp.Block || table.LookupOrg(ip, orgB, time.Now()).Action == dp.Block {
		t.Fatal("A's manual block is not scoped to A's sites")
	}

	// ---- 6. suspension ----
	path := "/api/platform/orgs/" + orgB
	if st, x, _ := platform.do("PUT", path, map[string]any{"status": "suspended", "reason": "unpaid invoice"}, nil); st != 200 {
		t.Fatalf("suspend: %d %v", st, x)
	}
	t.Cleanup(func() { platform.do("PUT", path, map[string]any{"status": "active", "reason": "test cleanup"}, nil) })
	if st, _, _ := b.do("GET", "/api/sites", nil, nil); st != 401 {
		t.Errorf("suspended organization's session still works: %d", st)
	}
	if st, _, _ := e.client().do("POST", "/api/auth/login", map[string]string{"org": "org-b", "email": "x@example.org", "password": pw}, nil); st != 401 {
		t.Errorf("login to a suspended organization: %d", st)
	}
	e.advance(time.Second)
	if strings.Contains(e.bundleFile(a.publish(t), "sites.json"), siteB) {
		t.Error("suspended organization's site still published")
	}
	if st, _, _ := platform.do("PUT", "/api/platform/orgs/"+orgA, map[string]any{"status": "suspended", "reason": "try"}, nil); st != 409 {
		t.Errorf("provider suspended: %d", st)
	}
	platform.do("PUT", path, map[string]any{"status": "active", "reason": "paid"}, nil)
	e.advance(time.Second)
	if !strings.Contains(e.bundleFile(a.publish(t), "sites.json"), siteB) {
		t.Error("reactivated organization's site not back")
	}

	// ---- 7. nodes: token only, never a session ----
	st, node, _ := platform.do("POST", "/api/platform/nodes", map[string]any{"name": e.prefix + "-node2"}, nil)
	if st != 200 {
		t.Fatalf("enrol node: %d %v", st, node)
	}
	token := node["token"].(string)
	nodeGet := func(p, tok string, cookieClient *client) int {
		req, _ := http.NewRequest("GET", e.srv.URL+p, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		h := http.DefaultClient
		if cookieClient != nil {
			h = cookieClient.h
		}
		resp, err := h.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := nodeGet("/api/node/sync", "", nil); c != 401 {
		t.Errorf("node sync without token: %d", c)
	}
	if c := nodeGet("/api/node/sync", "", a); c != 401 {
		t.Errorf("node sync with a dashboard session: %d", c)
	}
	if c := nodeGet("/api/node/sync", strings.Repeat("0", 64), nil); c != 401 {
		t.Errorf("node sync with a wrong token: %d", c)
	}
	if c := nodeGet("/api/node/sync", token, nil); c != 200 {
		t.Errorf("node sync: %d", c)
	}
	if c := nodeGet("/api/node/bundles/"+latestArchive(e.s.archiveDir("bundles")), token, nil); c != 200 {
		t.Errorf("node bundle download: %d", c)
	}
	if c := nodeGet("/api/node/bundles/..%2f..%2fetc", token, nil); c != 404 {
		t.Errorf("node download of an invalid version: %d", c)
	}
	platform.do("POST", "/api/platform/nodes/"+node["id"].(string)+"/disable", nil, nil)
	if c := nodeGet("/api/node/sync", token, nil); c != 401 {
		t.Errorf("disabled node still syncs: %d", c)
	}

	// ---- 8. usage ----
	_, pu, _ := platform.do("GET", "/api/platform/usage?days=2", nil, nil)
	if !strings.Contains(raw(pu), orgA) || !strings.Contains(raw(pu), orgB) {
		t.Errorf("platform usage lacks an organization: %s", raw(pu))
	}
	_, ua, _ := a.do("GET", "/api/usage?days=2", nil, nil)
	if !strings.Contains(raw(ua), siteA) || !strings.Contains(raw(ua), "1234") {
		t.Errorf("A's own usage missing: %s", raw(ua))
	}
}
