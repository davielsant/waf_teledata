package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Learning workflow (ADR-0013), against PostgreSQL with the production grants. The candidates are
// seeded as the learning engine would write them; the engine itself is tested in learning/engine.

func exclusionText(id int, arg string) string {
	return fmt.Sprintf(`SecRule REQUEST_FILENAME "@streq /p" "id:%d,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942100;ARGS:%s"`, id, arg)
}

func patchText(id int) string {
	return fmt.Sprintf("SecRule REQUEST_FILENAME \"@streq /s\" \"id:%d,phase:2,deny,status:403,log,t:none,msg:'Generated virtual patch: sqli at ARGS:q',"+
		"tag:'attack-sqli',chain\"", id) + "\n" + `    SecRule ARGS:q "@rx union[^a-z0-9]{1,10}select" "t:none,t:urlDecodeUni,t:lowercase"`
}

func (e *env) nextRuleID() int {
	var id int
	if err := e.admin.QueryRow(context.Background(), `SELECT nextval('generated_rule_id_seq')`).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// seedCandidate writes a proposed candidate that passed lint and replay, as waf-learn does.
func (e *env) seedCandidate(site, kind, fpKey, text string, id int) int64 {
	e.t.Helper()
	return e.seedCandidateFor(orgA, site, kind, fpKey, text, id)
}

func (e *env) seedCandidateFor(org, site, kind, fpKey, text string, id int) int64 {
	e.t.Helper()
	fp := sha256.Sum256([]byte(e.prefix + fpKey))
	tx := sha256.Sum256([]byte(text))
	var cid int64
	e.asOrg(org, func(tx2 pgx.Tx) error {
		var job int64
		if err := tx2.QueryRow(context.Background(), `INSERT INTO learning_jobs (org_id, kind, state) VALUES ($1, 'manual', 'done') RETURNING id`, org).Scan(&job); err != nil {
			return err
		}
		return tx2.QueryRow(context.Background(), `INSERT INTO candidate_rules (org_id, job_id, site_name, kind, fingerprint, seclang_sha256, seclang_id, seclang,
			title, rationale, evidence, metrics, confidence, fp_risk) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'test candidate','seeded by the test','{}',
			'{"gate_passed": true}', 0.9, 'test') RETURNING id`, org, job, site, kind, hex.EncodeToString(fp[:]), hex.EncodeToString(tx[:]), id, text).Scan(&cid)
	})
	return cid
}

func (e *env) bundleFile(version, rel string) string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.s.BundlesDir, "inbox", version, filepath.FromSlash(rel)))
	if err != nil {
		e.t.Fatalf("bundle %s: %v", version, err)
	}
	return string(b)
}

func (c *client) publish(t *testing.T) string {
	t.Helper()
	st, b, _ := c.do("POST", "/api/publish", nil, nil)
	if st != 200 {
		t.Fatalf("publish: %d %v", st, b)
	}
	return b["version"].(string)
}

func decide(c *client, id int64, decision string) (int, map[string]any) {
	st, b, _ := c.do("POST", fmt.Sprintf("/api/learning/candidates/%d/decision", id), map[string]any{"decision": decision, "reason": "reviewed in test"}, nil)
	return st, b
}

func TestLearningApprovalWorkflow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.user(orgA, "admin")
	admin2, _ := e.user(orgA, "admin")
	operator, _ := e.user(orgA, "operator")
	analyst, _ := e.user(orgA, "analyst")
	name := e.prefix + "-learn"
	if st, b, _ := admin.do("POST", "/api/sites", site(name, name+".lab.test"), nil); st != 200 {
		t.Fatalf("site: %d %v", st, b)
	}
	if st, b, _ := admin.do("PUT", "/api/learning/settings", map[string]any{"required_approvals": 2, "auto_rollback_reports": 3,
		"shadow_stage": false}, nil); st != 200 {
		t.Fatalf("settings: %d %v", st, b)
	}
	t.Cleanup(func() {
		admin.do("PUT", "/api/learning/settings", map[string]any{"required_approvals": 1, "auto_rollback_reports": 3}, nil)
	})
	beforeFile := "rules/sites/" + name + "/before-crs.conf"
	afterFile := "rules/sites/" + name + "/after-crs.conf"
	id := e.nextRuleID()
	c1 := e.seedCandidate(name, "exclusion", "excl-comment", exclusionText(id, "comment"), id)
	tag := fmt.Sprintf("id:%d,", id)

	// NEGATIVE: a proposed (unapproved) candidate is not in the bundle.
	v := admin.publish(t)
	if f := e.bundleFile(v, beforeFile); strings.Contains(f, tag) {
		t.Fatalf("unapproved candidate shipped:\n%s", f)
	}
	// NEGATIVE: an analyst cannot approve; one approval of two is not enough; nobody counts twice.
	if st, _ := decide(analyst, c1, "approve"); st != 403 {
		t.Fatalf("analyst approval: %d", st)
	}
	if st, b := decide(operator, c1, "approve"); st != 200 || b["state"] != "proposed" {
		t.Fatalf("first approval: %d %v", st, b)
	}
	if st, _ := decide(operator, c1, "approve"); st != 409 {
		t.Fatalf("second approval by the same person: %d", st)
	}
	v = admin.publish(t)
	if f := e.bundleFile(v, beforeFile); strings.Contains(f, tag) {
		t.Fatalf("candidate with one of two approvals shipped:\n%s", f)
	}
	// Second person: the candidate becomes version 1 of a rule, shipped with the next publication.
	st, b := decide(admin2, c1, "approve")
	if st != 200 || b["state"] != "approved" || b["version"] != float64(1) || b["deployed"] != false {
		t.Fatalf("second approval: %d %v", st, b)
	}
	ruleID := int64(b["rule_id"].(float64))
	v = admin.publish(t)
	if f := e.bundleFile(v, beforeFile); !strings.Contains(f, tag) || !strings.Contains(f, "version 1") {
		t.Fatalf("approved rule missing from before-crs:\n%s", f)
	}
	if f := e.bundleFile(v, afterFile); strings.Contains(f, tag) {
		t.Fatal("exclusion shipped after CRS")
	}
	var deployed int
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM rule_deployments d JOIN rule_versions v ON v.id = d.rule_version_id
			WHERE v.rule_id = $1 AND d.bundle_version = $2`, ruleID, v).Scan(&deployed)
	})
	if deployed != 1 {
		t.Fatalf("deployment not recorded: %d", deployed)
	}
	// Decided candidates cannot be decided again; a rejection is final.
	if st, _ := decide(admin, c1, "reject"); st != 409 {
		t.Fatalf("decision on an approved candidate: %d", st)
	}
	idR := e.nextRuleID()
	cR := e.seedCandidate(name, "exclusion", "excl-rejected", exclusionText(idR, "search"), idR)
	if st, b := decide(operator, cR, "reject"); st != 200 || b["state"] != "rejected" {
		t.Fatalf("reject: %d %v", st, b)
	}
	if st, _ := decide(admin, cR, "approve"); st != 409 {
		t.Fatalf("approval after rejection: %d", st)
	}

	// Versioning: a new SecLang for the same fingerprint becomes version 2 under the same rule id.
	c2 := e.seedCandidate(name, "exclusion", "excl-comment", strings.Replace(exclusionText(id, "comment"), "@streq /p", "@streq /p2", 1), id)
	decide(operator, c2, "approve")
	if st, b := decide(admin2, c2, "approve"); st != 200 || b["version"] != float64(2) || int64(b["rule_id"].(float64)) != ruleID {
		t.Fatalf("version 2: %d %v", st, b)
	}
	v = admin.publish(t)
	if f := e.bundleFile(v, beforeFile); !strings.Contains(f, "version 2") || !strings.Contains(f, "/p2") {
		t.Fatalf("version 2 not effective:\n%s", f)
	}
	// Rollback retires version 2 and publishes at once: version 1 is effective again. Analysts cannot.
	rb := fmt.Sprintf("/api/learning/rules/%d/rollback", ruleID)
	if st, _, _ := analyst.do("POST", rb, map[string]any{"reason": "test"}, nil); st != 403 {
		t.Fatalf("analyst rollback: %d", st)
	}
	st, b, _ = operator.do("POST", rb, map[string]any{"reason": "rollback in test"}, nil)
	if st != 200 || b["retired_version"] != float64(2) {
		t.Fatalf("rollback: %d %v", st, b)
	}
	if f := e.bundleFile(b["bundle"].(string), beforeFile); !strings.Contains(f, "version 1") || strings.Contains(f, "/p2") {
		t.Fatalf("after rollback:\n%s", f)
	}
	st, b, _ = operator.do("POST", rb, map[string]any{"reason": "rollback in test"}, nil)
	if st != 200 || b["retired_version"] != float64(1) {
		t.Fatalf("second rollback: %d %v", st, b)
	}
	if f := e.bundleFile(b["bundle"].(string), beforeFile); strings.Contains(f, tag) {
		t.Fatalf("rule still shipped after retiring every version:\n%s", f)
	}
	if st, _, _ := operator.do("POST", rb, map[string]any{"reason": "again"}, nil); st != 409 {
		t.Fatalf("rollback of a rule without active versions: %d", st)
	}

	// Defence in depth: a candidate whose text violates the policy is refused at approval even if it
	// reached the database as "passed", and a version written directly is refused at bundle build.
	idE := e.nextRuleID()
	evil := fmt.Sprintf(`SecRule REQUEST_FILENAME "@streq /p" "id:%d,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"`, idE)
	cE := e.seedCandidate(name, "exclusion", "excl-evil", evil, idE)
	decide(operator, cE, "approve")
	if st, b := decide(admin2, cE, "approve"); st != 409 || !strings.Contains(fmt.Sprint(b["error"]), "policy") {
		t.Fatalf("policy-violating candidate approved: %d %v", st, b)
	}
	var evilRule int64
	e.asOrg(orgA, func(tx pgx.Tx) error {
		fp := sha256.Sum256([]byte(e.prefix + "evil-direct"))
		if err := tx.QueryRow(ctx, `INSERT INTO rules (org_id, site_name, fingerprint, seclang_id, kind, title) VALUES ($1,$2,$3,$4,'exclusion','evil')
			RETURNING id`, orgA, name, hex.EncodeToString(fp[:]), idE).Scan(&evilRule); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO rule_versions (org_id, rule_id, version, seclang, author_kind, approved_by, mode, enforced_at)
			SELECT $1, $2, 1, $3, 'human', ARRAY[id], 'enforce', now() FROM users WHERE org_id = $1 LIMIT 1`, orgA, evilRule, evil)
		return err
	})
	if st, b, _ := admin.do("POST", "/api/publish", nil, nil); st != 422 || !strings.Contains(fmt.Sprint(b["error"]), "refused") {
		t.Fatalf("bundle with a policy-violating rule: %d %v", st, b)
	}
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE rule_versions SET state = 'retired', retire_reason = 'test cleanup' WHERE rule_id = $1`, evilRule)
		return err
	})

	// Post-deploy monitoring: three false-positive reports on a deployed virtual patch retire it.
	idP := e.nextRuleID()
	cP := e.seedCandidate(name, "virtual-patch", "patch-q", patchText(idP), idP)
	decide(operator, cP, "approve")
	st, b = decide(admin2, cP, "approve")
	if st != 200 {
		t.Fatalf("approve patch: %d %v", st, b)
	}
	patchRule := int64(b["rule_id"].(float64))
	v = admin.publish(t)
	// Virtual patches run before CRS (ADR-0019, L-042).
	if f := e.bundleFile(v, beforeFile); !strings.Contains(f, fmt.Sprintf("id:%d,phase:2,deny", idP)) {
		t.Fatalf("virtual patch missing from before-crs:\n%s", f)
	}
	if f := e.bundleFile(v, afterFile); strings.Contains(f, fmt.Sprintf("id:%d,", idP)) {
		t.Fatalf("virtual patch still after CRS:\n%s", f)
	}
	for i := 0; i < 3; i++ {
		ev := fmt.Sprintf("%s-fp-%d", e.prefix, i)
		e.asOrg(orgA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO security_events (org_id, site_name, ts, event_id, action, uri, rule_ids) VALUES ($1,$2,now(),$3,'blocked','/s?q=x',$4)`,
				orgA, name, ev, []int32{int32(idP)})
			return err
		})
		reporter := []*client{operator, analyst, admin}[i]
		if st, b, _ := reporter.do("POST", "/api/events/"+ev+"/false-positive", map[string]any{"notes": "legitimate search"}, nil); st != 201 {
			t.Fatalf("report: %d %v", st, b)
		}
		if i == 0 {
			if st, _, _ := reporter.do("POST", "/api/events/"+ev+"/false-positive", map[string]any{}, nil); st != 409 {
				t.Fatalf("duplicate report: %d", st)
			}
			if n, err := e.s.MonitorRules(ctx); err != nil || n != 0 {
				t.Fatalf("monitor below threshold: %d %v", n, err)
			}
		}
	}
	if n, err := e.s.MonitorRules(ctx); err != nil || n != 1 {
		t.Fatalf("monitor: %d %v", n, err)
	}
	var state, reason string
	var by *string
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT state, retire_reason, retired_by::text FROM rule_versions WHERE rule_id = $1`, patchRule).Scan(&state, &reason, &by)
	})
	if state != "retired" || by != nil || !strings.HasPrefix(reason, "automatic: 3 false-positive reports") {
		t.Fatalf("auto rollback: %s %q %v", state, reason, by)
	}
	var audited int
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'learning.rule.auto_rollback' AND object_id = $1 AND actor_type = 'system'`,
			fmt.Sprint(patchRule)).Scan(&audited)
	})
	if audited != 1 {
		t.Fatalf("auto rollback not audited: %d", audited)
	}
	if n, err := e.s.MonitorRules(ctx); err != nil || n != 0 {
		t.Fatalf("monitor after rollback: %d %v", n, err)
	}
}

// The API role cannot rewrite what the learning engine tested (ADR-0013 §8).
func TestAPICannotRewriteCandidates(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	err := pgx.BeginFunc(ctx, e.s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE candidate_rules SET seclang = 'x' WHERE false`)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("waf_api may update candidate SecLang: %v", err)
	}
}

// seedEvent writes a Coraza event as the ingestor would: rules is a list of (id, target) matches.
func (e *env) seedEvent(site, id, ip, uri, action, source string, rules ...[2]string) {
	e.t.Helper()
	var ids []int32
	var detail []map[string]any
	for _, r := range rules {
		var n int
		fmt.Sscan(r[0], &n)
		ids = append(ids, int32(n))
		detail = append(detail, map[string]any{"id": n, "msg": "rule", "data": "Matched Data: x found within " + r[1] + ": value"})
	}
	b, _ := json.Marshal(map[string]any{"rules": detail})
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO security_events (org_id, site_name, ts, event_id, src_ip, action, engine, uri, rule_ids,
			status_source, detail) VALUES ($1,$2,now(),$3,$4,$5,'On',$6,$7,nullif($8, ''),$9)`, orgA, site, e.prefix+"-"+id, ip, action, uri, ids, source, b)
		return err
	})
}

func ruleObservation(t *testing.T, c *client, ruleID int64) map[string]any {
	t.Helper()
	st, b, _ := c.do("GET", "/api/learning/rules", nil, nil)
	if st != 200 {
		t.Fatalf("rules: %d %v", st, b)
	}
	for _, r := range b["rules"].([]any) {
		if m := r.(map[string]any); int64(m["id"].(float64)) == ruleID {
			if o, ok := m["observation"].(map[string]any); ok {
				return o
			}
			t.Fatalf("rule %d without observation: %v", ruleID, m)
		}
	}
	t.Fatalf("rule %d not listed", ruleID)
	return nil
}

// ADR-0019: approved rules start in shadow; shadow figures come from real events; a person promotes;
// an enforced exclusion with attack-like traffic at its target retires itself.
func TestShadowStageAndExclusionWatch(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.user(orgA, "admin")
	operator, _ := e.user(orgA, "operator")
	analyst, _ := e.user(orgA, "analyst")
	name := e.prefix + "-shadow"
	if st, b, _ := admin.do("POST", "/api/sites", site(name, name+".lab.test"), nil); st != 200 {
		t.Fatalf("site: %d %v", st, b)
	}
	// Settings: defaults (shadow on, watch 3 sources); per-site thresholds are validated.
	st, b, _ := admin.do("GET", "/api/learning/status", nil, nil)
	if set := b["settings"].(map[string]any); st != 200 || set["shadow_stage"] != true || set["exclusion_watch_sources"] != float64(3) ||
		set["min_sources"] != float64(5) {
		t.Fatalf("default settings: %d %v", st, b["settings"])
	}
	for _, bad := range []map[string]any{
		{"site_thresholds": []map[string]any{{"site": "no-such-site", "min_sources": 2}}},
		{"site_thresholds": []map[string]any{{"site": name, "max_flagged_pct": 0}}},
		{"min_sources": 0},
		{"exclusion_watch_sources": -1},
	} {
		if st, _, _ := admin.do("PUT", "/api/learning/settings", bad, nil); st != 400 {
			t.Fatalf("invalid settings %v accepted: %d", bad, st)
		}
	}
	if st, b, _ := admin.do("PUT", "/api/learning/settings", map[string]any{"site_thresholds": []map[string]any{{"site": name, "min_sources": 8}}}, nil); st != 200 {
		t.Fatalf("site thresholds: %d %v", st, b)
	}
	_, b, _ = admin.do("GET", "/api/learning/status", nil, nil)
	if th := b["settings"].(map[string]any)["site_thresholds"].([]any); len(th) != 1 || th[0].(map[string]any)["min_sources"] != float64(8) {
		t.Fatalf("site thresholds not stored: %v", th)
	}
	t.Cleanup(func() { admin.do("PUT", "/api/learning/settings", map[string]any{}, nil) })
	beforeFile := "rules/sites/" + name + "/before-crs.conf"

	// An approved exclusion starts in shadow: not loaded; skip_shadow is for virtual patches only.
	idX := e.nextRuleID()
	cX := e.seedCandidate(name, "exclusion", "shadow-excl", exclusionText(idX, "comment"), idX)
	if st, _, _ := operator.do("POST", fmt.Sprintf("/api/learning/candidates/%d/decision", cX),
		map[string]any{"decision": "approve", "reason": "reviewed in test", "skip_shadow": true}, nil); st != 400 {
		t.Fatalf("skip_shadow on an exclusion: %d", st)
	}
	st, b = decide(operator, cX, "approve")
	if st != 200 || b["state"] != "approved" || b["mode"] != "shadow" {
		t.Fatalf("approve: %d %v", st, b)
	}
	ruleX := int64(b["rule_id"].(float64))
	v := admin.publish(t)
	if f := e.bundleFile(v, beforeFile); strings.Contains(f, fmt.Sprintf("id:%d,", idX)) || !strings.Contains(f, "is not loaded") {
		t.Fatalf("shadow exclusion loaded:\n%s", f)
	}
	// Real traffic during shadow: CRS 942100 refused three comments at /p, the only match each time.
	for i := 1; i <= 3; i++ {
		e.seedEvent(name, fmt.Sprintf("x%d", i), fmt.Sprintf("198.51.100.%d", i), "/p?comment=v", "blocked", "waf", [2]string{"942100", "ARGS:comment"})
	}
	e.seedEvent(name, "x-out", "198.51.100.9", "/other?comment=v", "blocked", "waf", [2]string{"942100", "ARGS:comment"}) // out of scope
	o := ruleObservation(t, analyst, ruleX)
	if o["mode"] != "shadow" || o["hits"] != float64(3) || o["unblocked"] != float64(3) || o["sources"] != float64(3) || o["attack_like"] != nil {
		t.Fatalf("shadow exclusion observation: %v", o)
	}
	// Promotion: a person with publish rights, with a reason; enforced and published at once.
	pr := fmt.Sprintf("/api/learning/rules/%d/promote", ruleX)
	if st, _, _ := analyst.do("POST", pr, map[string]any{"reason": "looks fine"}, nil); st != 403 {
		t.Fatalf("analyst promotion: %d", st)
	}
	if st, _, _ := operator.do("POST", pr, map[string]any{"reason": ""}, nil); st != 400 {
		t.Fatalf("promotion without a reason: %d", st)
	}
	st, b, _ = operator.do("POST", pr, map[string]any{"reason": "three legitimate comments unblocked, no attack-like traffic"}, nil)
	if st != 200 || b["mode"] != "enforce" {
		t.Fatalf("promote: %d %v", st, b)
	}
	if f := e.bundleFile(b["bundle"].(string), beforeFile); !strings.Contains(f, fmt.Sprintf("id:%d,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById", idX)) {
		t.Fatalf("promoted exclusion not loaded:\n%s", f)
	}
	if st, _, _ := operator.do("POST", pr, map[string]any{"reason": "again please"}, nil); st != 409 {
		t.Fatalf("second promotion: %d", st)
	}
	var audited int
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'learning.rule.promote' AND object_id = $1`, fmt.Sprint(ruleX)).Scan(&audited)
	})
	if audited != 1 {
		t.Fatalf("promotion not audited: %d", audited)
	}

	// Watch: attack-like requests at the excluded target (another CRS rule on ARGS:comment, or a
	// flagged source) from three sources retire the exclusion.
	e.seedEvent(name, "w1", "203.0.113.1", "/p?comment=x", "blocked", "waf", [2]string{"942190", "ARGS:comment"})
	e.seedEvent(name, "w2", "203.0.113.2", "/p?comment=x", "blocked", "waf", [2]string{"942190", "ARGS:comment"})
	e.seedEvent(name, "w-other", "203.0.113.5", "/p?other=x", "blocked", "waf", [2]string{"942190", "ARGS:other"}) // another target
	if n, err := e.s.MonitorRules(ctx); err != nil || n != 0 {
		t.Fatalf("monitor with two attack sources: %d %v", n, err)
	}
	e.seedEvent(name, "w3", "203.0.113.3", "/p?comment=x", "detected", "origin", [2]string{"941100", "ARGS:comment"})
	if n, err := e.s.MonitorRules(ctx); err != nil || n != 1 {
		t.Fatalf("monitor with three attack sources: %d %v", n, err)
	}
	var state, reason string
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT state, retire_reason FROM rule_versions WHERE rule_id = $1`, ruleX).Scan(&state, &reason)
	})
	if state != "retired" || !strings.HasPrefix(reason, "automatic: attack-like requests at the excluded target from 3 sources") {
		t.Fatalf("exclusion watch: %s %q", state, reason)
	}

	// A virtual patch in shadow: loaded log-only, before CRS; its figures tell what it would add.
	idP := e.nextRuleID()
	cP := e.seedCandidate(name, "virtual-patch", "shadow-patch", patchText(idP), idP)
	if st, b = decide(operator, cP, "approve"); st != 200 || b["mode"] != "shadow" {
		t.Fatalf("approve patch: %d %v", st, b)
	}
	ruleP := int64(b["rule_id"].(float64))
	v = admin.publish(t)
	if f := e.bundleFile(v, beforeFile); !strings.Contains(f, fmt.Sprintf("id:%d,phase:2,pass,log", idP)) || !strings.Contains(f, "ctl:auditEngine=On") ||
		strings.Contains(f, fmt.Sprintf("id:%d,phase:2,deny", idP)) {
		t.Fatalf("shadow patch:\n%s", f)
	}
	p := fmt.Sprint(idP)
	e.seedEvent(name, "p1", "192.0.2.1", "/s?q=x", "detected", "origin", [2]string{p, "ARGS:q"})                            // nothing else refused it
	e.seedEvent(name, "p2", "192.0.2.2", "/s?q=x", "detected", "origin", [2]string{p, "ARGS:q"})                            // same, flagged source
	e.seedEvent(name, "p3", "192.0.2.3", "/s?q=x", "blocked", "waf", [2]string{p, "ARGS:q"}, [2]string{"942100", "ARGS:q"}) // CRS refused it
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO security_events (org_id, site_name, ts, event_id, src_ip, action, engine, uri)
			VALUES ($1,$2,now(),$3,'192.0.2.2','blocked','waf_intel','/')`, orgA, name, e.prefix+"-intel")
		return err
	})
	o = ruleObservation(t, analyst, ruleP)
	if o["matches"] != float64(3) || o["sources"] != float64(3) || o["added"] != float64(2) || o["added_unflagged"] != float64(1) {
		t.Fatalf("shadow patch observation: %v", o)
	}
	// An approver may enforce a patch at once.
	idQ := e.nextRuleID()
	cQ := e.seedCandidate(name, "virtual-patch", "urgent-patch", strings.Replace(patchText(idQ), "@streq /s", "@streq /u", 1), idQ)
	st, b, _ = operator.do("POST", fmt.Sprintf("/api/learning/candidates/%d/decision", cQ),
		map[string]any{"decision": "approve", "reason": "campaign in progress", "skip_shadow": true}, nil)
	if st != 200 || b["mode"] != "enforce" {
		t.Fatalf("skip_shadow: %d %v", st, b)
	}
	v = admin.publish(t)
	if f := e.bundleFile(v, beforeFile); !strings.Contains(f, fmt.Sprintf("id:%d,phase:2,deny", idQ)) {
		t.Fatalf("enforced patch:\n%s", f)
	}
}
