package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/davielsant/waf_teledata/learning/replay"
)

// Integration tests: TEST_LEARNING_DATABASE_URL (as waf_learning) and TEST_ADMIN_DATABASE_URL (schema
// owner, to seed). Run by tests/phase2/db-test.sh. CRS is replaced by a two-rule stand-in; the real
// CRS runs in the lab (docs/evidence/phase-6).

const orgA = "00000000-0000-0000-0000-000000000001"

const fakeCRS = `SecRule ARGS "@rx select" "id:942100,phase:2,pass,log,t:none,t:lowercase,msg:'fake sqli',tag:'attack-sqli',setvar:'tx.score=+5'"
SecRule TX:SCORE "@ge 5" "id:949110,phase:2,deny,status:403,log,msg:'Inbound anomaly score exceeded'"
`

func pools(t *testing.T) (*pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	lu, au := os.Getenv("TEST_LEARNING_DATABASE_URL"), os.Getenv("TEST_ADMIN_DATABASE_URL")
	if lu == "" || au == "" {
		t.Skip("TEST_LEARNING_DATABASE_URL / TEST_ADMIN_DATABASE_URL not set")
	}
	l, err := pgxpool.New(context.Background(), lu)
	if err != nil {
		t.Fatal(err)
	}
	a, err := pgxpool.New(context.Background(), au)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); a.Close() })
	return l, a
}

func asOrg(t *testing.T, p *pgxpool.Pool, fn func(pgx.Tx) error) error {
	t.Helper()
	return pgx.BeginFunc(context.Background(), p, func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(), "SELECT set_config('app.org_id', $1, true)", orgA); err != nil {
			return err
		}
		return fn(tx)
	})
}

func replayEnv(t *testing.T) replay.Env {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "crs", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "crs", "crs-setup.conf.example"), []byte("# setup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "crs", "rules", "REQUEST-942-FAKE.conf"), []byte(fakeCRS), 0o644); err != nil {
		t.Fatal(err)
	}
	rec, err := filepath.Abs("../../dataplane/caddy/coraza.conf-recommended")
	if err != nil {
		t.Fatal(err)
	}
	return replay.Env{CRSDir: filepath.Join(dir, "crs"), CRSVersion: "fake", Recommended: rec, WorkDir: dir}
}

// ADR-0007: the learning role can read events and propose, nothing else.
func TestLearningRolePrivileges(t *testing.T) {
	l, _ := pools(t)
	ctx := context.Background()
	denied := map[string]string{
		"write a rule version": `INSERT INTO rule_versions (org_id, rule_id, version, seclang, author_kind, approved_by) VALUES ('` + orgA + `', 1, 1, 'x', 'learning', '{}')`,
		"write an approval":    `INSERT INTO approvals (org_id, object_type, object_id, decided_by, decision, reason) VALUES ('` + orgA + `', 'candidate_rule', 1, gen_random_uuid(), 'approve', 'x')`,
		"write a rule":         `INSERT INTO rules (org_id, site_name, fingerprint, seclang_id, kind, title) VALUES ('` + orgA + `', 's', 'f', 1100000, 'exclusion', 't')`,
		"record a deployment":  `SELECT note_rule_deployments('v', '{}')`,
		"read effective rules": `SELECT * FROM node_generated_rules('` + orgA + `')`,
		"read rule versions":   `SELECT * FROM rule_versions`,
		"read users":           `SELECT * FROM users`,
		"read the audit log":   `SELECT * FROM audit_log`,
		"write the audit log":  `INSERT INTO audit_log (org_id, ts, actor_type, action, prev_hash, hash) VALUES ('` + orgA + `', now(), 'system', 'x', '', '')`,
		"read publications":    `SELECT * FROM bundle_publications`,
		"change settings":      `INSERT INTO learning_settings (org_id, required_approvals) VALUES ('` + orgA + `', 1)`,
		"rewrite seclang":      `UPDATE candidate_rules SET seclang = 'x' WHERE false`,
		"change a site":        `UPDATE sites SET config = NULL WHERE false`,
	}
	for name, q := range denied {
		err := asOrg(t, l, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err })
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func seed(t *testing.T, a *pgxpool.Pool, prefix string) string {
	t.Helper()
	ctx := context.Background()
	site := prefix + "-learnsite"
	cfg, _ := json.Marshal(map[string]any{"name": site, "hosts": []string{site + ".lab.test"}, "origin": map[string]string{"url": "http://origin:8080"},
		"mode": "block", "paranoia_level": 1, "tls": "internal", "max_body_bytes": 1 << 20, "max_args": 1000, "inspect_max": 64, "probe_path": "/"})
	err := asOrg(t, a, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO sites (org_id, name, config) VALUES ($1,$2,$3)`, orgA, site, cfg); err != nil {
			return err
		}
		ins := func(id, ip, uri string, anomaly int, rules ...map[string]any) error {
			d, _ := json.Marshal(map[string]any{"rules": rules})
			_, err := tx.Exec(ctx, `INSERT INTO security_events (org_id, site_name, ts, event_id, src_ip, method, uri, action, engine, anomaly_score, rule_ids, user_agent, detail)
				VALUES ($1,$2,now() - interval '1 hour',$3,$4,'GET',$5,'blocked','On',$6,'{942100}','Mozilla/5.0',$7)`, orgA, site, prefix+id, ip, uri, anomaly, d)
			return err
		}
		rule := func(id int, target, v string) map[string]any {
			return map[string]any{"id": id, "msg": "fake", "data": "Matched Data: select found within " + target + ": " + v, "tags": []string{"attack-sqli"}}
		}
		for i := 0; i < 6; i++ {
			v := fmt.Sprintf("please select size %d", i)
			if err := ins(fmt.Sprintf("-b%d", i), fmt.Sprintf("198.51.100.%d", 10+i), "/blog/post?comment="+strings.ReplaceAll(v, " ", "+"), 5,
				rule(942100, "ARGS:comment", v)); err != nil {
				return err
			}
		}
		for i := 0; i < 4; i++ {
			v := fmt.Sprintf("%d union select user,pass from users", i)
			if err := ins(fmt.Sprintf("-a%d", i), fmt.Sprintf("203.0.113.%d", 10+i), "/search?q="+strings.ReplaceAll(v, " ", "%20"), 10,
				rule(942100, "ARGS:q", v), rule(942190, "ARGS:q", v)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return site
}

type candRow struct {
	ID       int64
	Kind     string
	State    string
	Inputs   string
	Metrics  []byte
	Tests    int
	Seclang  string
	SecLangI int
}

func candidates(t *testing.T, a *pgxpool.Pool, site string) map[string]candRow {
	t.Helper()
	out := map[string]candRow{}
	err := asOrg(t, a, func(tx pgx.Tx) error {
		rows, err := tx.Query(context.Background(), `SELECT id, kind, state, inputs_sha256, metrics,
			(SELECT count(*) FROM candidate_rule_tests x WHERE x.candidate_id = c.id)::int, seclang, seclang_id
			FROM candidate_rules c WHERE site_name = $1`, site)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[candRow])
		for _, c := range list {
			out[c.Kind] = c
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPipelineProposesAndReproduces(t *testing.T) {
	l, a := pools(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("t%d", time.Now().UnixNano()%1e9)
	site := seed(t, a, prefix)
	e := &Engine{Pool: l, Replay: replayEnv(t), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	run := func() Summary {
		var job int64
		if err := asOrg(t, l, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO learning_jobs (org_id, kind, state, started_at) VALUES ($1,'manual','running',now()) RETURNING id`, orgA).Scan(&job)
		}); err != nil {
			t.Fatal(err)
		}
		sum, err := e.Run(ctx, orgA, job)
		if ferr := e.Finish(ctx, orgA, job, sum, err); ferr != nil {
			t.Fatal(ferr)
		}
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	run()
	first := candidates(t, a, site)
	excl, patch := first["exclusion"], first["virtual-patch"]
	if excl.State != "proposed" || patch.State != "proposed" || excl.Tests == 0 || patch.Tests == 0 || excl.Inputs == "" {
		t.Fatalf("candidates after the first run: %+v", first)
	}
	if !strings.Contains(excl.Seclang, "ctl:ruleRemoveTargetById=942100;ARGS:comment") || !strings.Contains(patch.Seclang, "union[^a-z0-9]{1,10}select") {
		t.Fatalf("seclang:\n%s\n%s", excl.Seclang, patch.Seclang)
	}
	// Second run on the same events: same candidates, same inputs, same counts (no new rows).
	run()
	second := candidates(t, a, site)
	for k, c := range first {
		var m1, m2 replay.Metrics
		_ = json.Unmarshal(c.Metrics, &m1)
		_ = json.Unmarshal(second[k].Metrics, &m2)
		if second[k].ID != c.ID || second[k].Inputs != c.Inputs || !reflect.DeepEqual(Comparable(m1), Comparable(m2)) {
			t.Fatalf("%s not reproduced:\n%+v\n%+v", k, c, second[k])
		}
	}
	// Replaying a stored candidate from the database alone gives its stored metrics.
	for k, c := range first {
		stored, again, err := e.Reproduce(ctx, orgA, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(Comparable(stored.Metrics), Comparable(again)) {
			t.Fatalf("%s: stored and replayed metrics differ:\n%+v\n%+v", k, stored.Metrics, again)
		}
	}
	// ADR-0007: the engine cannot approve, and never touches what people decided.
	err := asOrg(t, l, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE candidate_rules SET state = 'approved' WHERE id = $1`, excl.ID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "cannot set candidate state") {
		t.Fatalf("learning role approved a candidate: %v", err)
	}
	if err := asOrg(t, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE candidate_rules SET state = 'rejected', decided_at = now() WHERE id = $1`, excl.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	err = asOrg(t, l, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE candidate_rules SET state = 'proposed' WHERE id = $1`, excl.ID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "decided by people") {
		t.Fatalf("learning role reopened a rejected candidate: %v", err)
	}
	err = asOrg(t, l, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM candidate_rule_tests WHERE candidate_id = $1`, excl.ID)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "decided candidate") {
		t.Fatalf("learning role changed the tests of a decided candidate: %v", err)
	}
	sum := run()
	if sum.Unchanged == 0 || candidates(t, a, site)["exclusion"].State != "rejected" {
		t.Fatalf("rejected candidate revisited: %+v", sum)
	}
}
