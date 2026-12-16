package api

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Response-limit tests against PostgreSQL (ADR-0014). The pure limits are in controlplane/response.

func (e *env) attackEvents(ip string, n int, category string) {
	e.t.Helper()
	for i := 0; i < n; i++ {
		e.asOrg(orgA, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(), `INSERT INTO security_events (org_id, site_name, ts, event_id, src_ip, action, engine, category, uri)
				VALUES ($1, 'resp-site', now(), $2, $3, 'blocked', 'On', $4, '/x')`, orgA, fmt.Sprintf("%s-resp-%s-%d", e.prefix, ip, i), ip, category)
			return err
		})
	}
}

type actionRow struct {
	ID    int64
	CIDR  netip.Prefix
	State string
}

func (e *env) actions() map[string]actionRow {
	out := map[string]actionRow{}
	e.asOrg(orgA, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), `SELECT id, cidr, state FROM response_actions ORDER BY id`)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[actionRow])
		for _, a := range list {
			out[a.CIDR.String()] = a
		}
		return err
	})
	return out
}

func (e *env) indicatorActive(cidr string) bool {
	var n int
	e.asOrg(orgA, func(tx pgx.Tx) error { // organization entries are visible to their organization only
		return tx.QueryRow(context.Background(), `SELECT count(*) FROM threat_indicators ti JOIN intel_sources s ON s.id = ti.source_id
		WHERE s.name = 'auto-response' AND ti.cidr = $1::cidr AND ti.expires_at > $2`, cidr, e.s.now()).Scan(&n) // the server clock (MFA logins move it ahead)
	})
	return n == 1
}

func TestResponseEngineLimits(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.s.TrustedProxies = []string{"10.0.0.220/32"}
	admin, _ := e.user(orgA, "admin")
	operator, _ := e.user(orgA, "operator")
	settings := map[string]any{"mode": "enforce", "block_minutes": 30, "max_blocks_per_hour": 4, "attack_events": 3, "escalate_after": 3,
		"protected_ranges": []string{"192.0.2.0/24"}}
	if st, b, _ := admin.do("PUT", "/api/response/settings", settings, nil); st != 200 {
		t.Fatalf("settings: %d %v", st, b)
	}
	t.Cleanup(func() {
		admin.do("PUT", "/api/response/settings", map[string]any{"mode": "monitor", "block_minutes": 60, "max_blocks_per_hour": 20, "attack_events": 10,
			"escalate_after": 5, "protected_ranges": []string{}}, nil)
	})
	bad := map[string]any{"mode": "enforce", "block_minutes": 3000, "max_blocks_per_hour": 4, "attack_events": 3, "escalate_after": 3, "protected_ranges": []string{}}
	if st, _, _ := admin.do("PUT", "/api/response/settings", bad, nil); st != 422 {
		t.Fatalf("block_minutes above 24 h accepted: %d", st)
	}
	for i := 1; i <= 4; i++ {
		e.attackEvents(fmt.Sprintf("198.51.100.%d", i), 3, "sqli")
	}
	e.attackEvents("198.51.100.9", 2, "sqli") // below the event limit
	e.attackEvents("192.0.2.9", 9, "sqli")    // organization's protected range
	e.attackEvents("10.0.0.220", 9, "sqli")   // trusted proxy
	e.attackEvents("198.51.100.10", 9, "")    // events without an attack category do not count
	e.attackEvents("203.0.113.5", 3, "brute-force")
	// The node's own agent sends a canary attack after every apply: never blocked.
	if err := os.WriteFile(filepath.Join(e.s.BundlesDir, "state.json"), []byte(`{"current":"v","probe_source":"10.0.0.2"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	e.attackEvents("10.0.0.2", 9, "sqli")
	n, err := e.s.RunResponse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	acts := e.actions()
	active, pending := 0, 0
	for _, a := range acts {
		switch a.State {
		case "active":
			active++
			if !e.indicatorActive(a.CIDR.String()) {
				t.Errorf("active action %s has no active indicator", a.CIDR)
			}
		case "pending":
			pending++
			if e.indicatorActive(a.CIDR.String()) {
				t.Errorf("pending action %s is enforced", a.CIDR)
			}
		}
		if a.CIDR.Bits() < 24 {
			t.Fatalf("action wider than /24: %s", a.CIDR)
		}
	}
	// Five candidates (four attackers, one brute force) and one escalation, four blocks per hour.
	if n != 4 || active != 4 || pending != 2 {
		t.Fatalf("blocks %d, active %d, pending %d: %v", n, active, pending, acts)
	}
	for _, ip := range []string{"192.0.2.9/32", "10.0.0.220/32", "10.0.0.2/32", "198.51.100.9/32", "198.51.100.10/32"} {
		if _, ok := acts[ip]; ok {
			t.Errorf("%s got an action", ip)
		}
	}
	esc, ok := acts["198.51.100.0/24"]
	if !ok || esc.State != "pending" {
		t.Fatalf("escalation: %+v", esc)
	}
	// The database refuses anything wider than /24 or longer than 24 hours, whatever the code says.
	for _, q := range []string{
		`INSERT INTO response_actions (org_id, trigger, cidr, state, reason, expires_at) VALUES ($1, 'escalation', '198.51.0.0/16', 'active', 'x', now() + interval '1 hour')`,
		`INSERT INTO response_actions (org_id, trigger, cidr, state, reason, expires_at) VALUES ($1, 'escalation', '2001:db8::/32', 'active', 'x', now() + interval '1 hour')`,
		`INSERT INTO response_actions (org_id, trigger, cidr, state, reason, expires_at) VALUES ($1, 'attack-burst', '198.51.100.77/32', 'active', 'x', now() + interval '25 hours')`,
	} {
		err := pgx.BeginFunc(ctx, e.admin, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgA); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, q, orgA)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "violates check constraint") {
			t.Errorf("database accepted: %s (%v)", q, err)
		}
	}
	// A person approves the escalation: enforced, the same hard limits re-checked.
	path := fmt.Sprintf("/api/response/actions/%d/", esc.ID)
	if st, b, _ := operator.do("POST", path+"approve", map[string]any{"reason": "campaign from one network"}, nil); st != 200 || b["state"] != "active" {
		t.Fatalf("approve: %d %v", st, b)
	}
	if !e.indicatorActive("198.51.100.0/24") {
		t.Fatal("approved escalation not enforced")
	}
	if st, _, _ := operator.do("POST", path+"approve", map[string]any{"reason": "again"}, nil); st != 409 {
		t.Fatalf("second approval: %d", st)
	}
	// Running again proposes nothing new: everything is covered, recent or below the limit.
	if n, err := e.s.RunResponse(ctx); err != nil || n != 0 || len(e.actions()) != len(acts) {
		t.Fatalf("second run: %d %v, %d actions", n, err, len(e.actions()))
	}
	// Revocation ends the block at once.
	if st, b, _ := operator.do("POST", path+"revoke", map[string]any{"reason": "false alarm"}, nil); st != 200 || b["state"] != "revoked" {
		t.Fatalf("revoke: %d %v", st, b)
	}
	if e.indicatorActive("198.51.100.0/24") {
		t.Fatal("revoked block still active")
	}
	if n, err := e.s.RunResponse(ctx); err != nil || n != 0 || e.indicatorActive("198.51.100.0/24") {
		t.Fatalf("revoked block enforced again by the next run: %d %v", n, err)
	}
	// Monitor mode records what would happen and blocks nothing.
	settings["mode"] = "monitor"
	admin.do("PUT", "/api/response/settings", settings, nil)
	e.attackEvents("198.51.102.1", 3, "xss")
	if n, err := e.s.RunResponse(ctx); err != nil || n != 0 {
		t.Fatalf("monitor run: %d %v", n, err)
	}
	if a := e.actions()["198.51.102.1/32"]; a.State != "monitor" || e.indicatorActive("198.51.102.1/32") {
		t.Fatalf("monitor mode: %+v", a)
	}
	if n, err := e.s.RunResponse(ctx); err != nil || n != 0 || len(e.actions()) != len(acts)+1 {
		t.Fatalf("monitor mode recorded the same address twice: %d %v", n, err)
	}
	// Switching to enforce enforces what monitor mode only recorded.
	settings["mode"], settings["max_blocks_per_hour"] = "enforce", 10 // four of the four per hour are used
	admin.do("PUT", "/api/response/settings", settings, nil)
	if n, err := e.s.RunResponse(ctx); err != nil || n != 1 || !e.indicatorActive("198.51.102.1/32") {
		t.Fatalf("enforce after monitor: %d %v", n, err)
	}
	var audited int
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE actor_type = 'system' AND action = 'response.block'`).Scan(&audited)
	})
	if audited < 4 {
		t.Fatalf("automatic blocks not audited: %d", audited)
	}
}
