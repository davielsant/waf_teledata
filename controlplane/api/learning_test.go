package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	if st, b, _ := admin.do("PUT", "/api/learning/settings", map[string]any{"required_approvals": 2, "auto_rollback_reports": 3}, nil); st != 200 {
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
		_, err := tx.Exec(ctx, `INSERT INTO rule_versions (org_id, rule_id, version, seclang, author_kind, approved_by)
			SELECT $1, $2, 1, $3, 'human', ARRAY[id] FROM users WHERE org_id = $1 LIMIT 1`, orgA, evilRule, evil)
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
	if f := e.bundleFile(v, afterFile); !strings.Contains(f, fmt.Sprintf("id:%d,", idP)) {
		t.Fatalf("virtual patch missing from after-crs:\n%s", f)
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
