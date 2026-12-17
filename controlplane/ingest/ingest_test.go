package ingest

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const sample = `{"ts":"2026-12-14T18:00:00Z","event_id":"ev1","site":"shop","host":"shop.lab.test","client_ip":"203.0.113.7","method":"GET","uri":"/?q=x","action":"blocked","engine":"On","severity":"critical","anomaly_score":5,"rules":[{"id":942100,"msg":"SQLi","severity":"critical","tags":["attack-sqli"]}]}
not json
{"ts":"2026-12-14T18:00:01Z","event_id":"","site":"shop","action":"blocked"}
{"ts":"2026-12-14T18:00:02Z","event_id":"ev2","site":"blog","host":"blog.lab.test","client_ip":"bad-ip","method":"POST","uri":"/x","action":"detected","engine":"DetectionOnly","rules":[]}
`

func TestParseFileSkipsMalformed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.ndjson")
	if err := os.WriteFile(p, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	evs, bad, err := ParseFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || bad != 2 || evs[0].Category() != "sqli" || evs[1].Category() != "" {
		t.Fatalf("evs=%d bad=%d %+v", len(evs), bad, evs)
	}
}

// Integration tests need a migrated database: TEST_DATABASE_URL (as waf_ingestor) and
// TEST_ADMIN_DATABASE_URL (as waf_migrator). They are run in the lab by tests/phase2/db-test.sh.
func pools(t *testing.T) (ing, admin *pgxpool.Pool) {
	t.Helper()
	u, a := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_ADMIN_DATABASE_URL")
	if u == "" || a == "" {
		t.Skip("TEST_DATABASE_URL / TEST_ADMIN_DATABASE_URL not set")
	}
	ctx := context.Background()
	ing, err := pgxpool.New(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	admin, err = pgxpool.New(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ing.Close(); admin.Close() })
	return ing, admin
}

func count(t *testing.T, p *pgxpool.Pool, org, where string) int {
	t.Helper()
	var n int
	err := pgx.BeginFunc(context.Background(), p, func(tx pgx.Tx) error {
		if _, err := tx.Exec(context.Background(), "SELECT set_config('app.org_id', $1, true)", org); err != nil {
			return err
		}
		return tx.QueryRow(context.Background(), "SELECT count(*) FROM security_events WHERE "+where).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIngestIdempotentAndIsolated(t *testing.T) {
	ing, admin := pools(t)
	ctx := context.Background()
	const orgA, orgB = "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-0000000000b2"
	// Second organization owning site "blog" (created as the owner, through RLS with its own org).
	err := pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO organizations (id,name,slug) VALUES ($1,'Org B','org-b') ON CONFLICT DO NOTHING", orgB); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgB); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO sites (org_id,name) VALUES ($1,'blog') ON CONFLICT DO NOTHING", orgB)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := fmt.Sprintf("r%d", time.Now().UnixNano())
	body := fmt.Sprintf(`{"ts":"%[1]s","event_id":"%[2]s-1","site":"shop","host":"shop.lab.test","client_ip":"203.0.113.7","method":"GET","uri":"/","action":"blocked","engine":"On","rules":[{"id":942100,"msg":"x","severity":"critical","tags":["attack-sqli"]}]}
{"ts":"%[1]s","event_id":"%[2]s-2","site":"blog","host":"blog.lab.test","client_ip":"203.0.113.8","method":"GET","uri":"/","action":"detected","engine":"DetectionOnly","rules":[]}
`, time.Now().UTC().Format(time.RFC3339Nano), run)
	in := &Ingestor{Pool: ing, SpoolDir: dir, DefaultOrg: orgA, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for i := 0; i < 2; i++ { // the same file twice: at-least-once delivery must not duplicate
		if err := os.WriteFile(filepath.Join(dir, "events-1.ndjson"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if st, err := in.Step(ctx); err != nil || st.Events != 2 {
			t.Fatalf("step %d: %+v %v", i, st, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Fatalf("ingested files not removed: %v", left)
	}
	like := "event_id LIKE '" + run + "-%'"
	// Read as the schema owner: FORCE ROW LEVEL SECURITY applies to it too, so each org sees only its rows.
	if a, b := count(t, admin, orgA, like), count(t, admin, orgB, like); a != 1 || b != 1 {
		t.Fatalf("org A sees %d, org B sees %d; want 1 and 1 (no duplicates, no cross-tenant rows)", a, b)
	}
	if n := count(t, admin, "00000000-0000-0000-0000-00000000dead", like); n != 0 {
		t.Fatalf("unknown org sees %d rows", n)
	}
	// RLS WITH CHECK: an insert for another organization than the session's must fail.
	err = pgx.BeginFunc(ctx, ing, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO security_events (org_id, site_name, ts, event_id, action) VALUES ($1,'x',now(),$2,'blocked')`, orgB, run+"-x")
		return err
	})
	if err == nil {
		t.Fatal("cross-organization insert was accepted")
	}
	// The ingestor role is insert-only: it can neither read nor delete events.
	if _, err := ing.Exec(ctx, "DELETE FROM security_events WHERE "+like); err == nil {
		t.Fatal("ingestor could delete events")
	}
	if _, err := ing.Exec(ctx, "SELECT count(*) FROM security_events"); err == nil {
		t.Fatal("ingestor could read events")
	}
}

func TestSanitizeRemovesNUL(t *testing.T) {
	e := Event{URI: "/ftp/a.bak\x00.md", Rules: []Rule{{Data: "x\x00y\xff", Tags: []string{"a\x00"}}}}
	e.sanitize()
	for _, s := range []string{e.URI, e.Rules[0].Data, e.Rules[0].Tags[0]} {
		if strings.ContainsRune(s, 0) || !utf8.ValidString(s) {
			t.Fatalf("not sanitized: %q", s)
		}
	}
}

// Retention (TD-20): partitions older than the retention are dropped, recent ones stay, and old
// rows in the catch-all partition are deleted. The ingestor role can do it only through the function.
func TestRetentionDropsOldPartitions(t *testing.T) {
	ing, admin := pools(t)
	ctx := context.Background()
	org := "00000000-0000-0000-0000-000000000001"
	old := time.Now().UTC().AddDate(0, 0, -200).Truncate(24 * time.Hour)
	if _, err := ing.Exec(ctx, "SELECT ensure_security_event_partitions($1::date, 1)", old); err != nil {
		t.Fatal(err)
	}
	if _, err := ing.Exec(ctx, "SELECT ensure_security_event_partitions($1::date, 1)", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	insert := func(ts time.Time, id string) {
		err := pgx.BeginFunc(ctx, ing, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", org); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO security_events (org_id, site_name, ts, event_id, action) VALUES ($1,'retention',$2,$3,'blocked')`, org, ts, id)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	suffix := fmt.Sprint(time.Now().UnixNano())
	insert(old.Add(time.Hour), "ret-old-"+suffix)
	insert(time.Now().UTC(), "ret-new-"+suffix)
	// An old row outside any day partition lands in the catch-all one (here: 400 days ago).
	insert(time.Now().UTC().AddDate(0, 0, -400), "ret-default-"+suffix)
	if _, err := ing.Exec(ctx, "DROP TABLE security_events_"+old.Format("20060102")); err == nil {
		t.Fatal("the ingestor role may drop partitions directly")
	}
	var dropped int
	if err := ing.QueryRow(ctx, "SELECT drop_security_event_partitions(90)").Scan(&dropped); err != nil {
		t.Fatal(err)
	}
	if dropped < 1 {
		t.Fatalf("dropped %d partitions", dropped)
	}
	if n := count(t, admin, org, "event_id LIKE 'ret-%-"+suffix+"'"); n != 1 || count(t, admin, org, "event_id = 'ret-new-"+suffix+"'") != 1 {
		t.Fatalf("after retention %d events remain, want only the recent one", n)
	}
	if err := ing.QueryRow(ctx, "SELECT drop_security_event_partitions(1)").Scan(&dropped); err == nil {
		t.Fatal("retention below 7 days accepted")
	}
}

// Usage records carry the inspection load (L-018); a file read twice stores them once, and an
// invalid figure drops the record (counted as malformed), never the file.
func TestIngestUsageLoad(t *testing.T) {
	ing, admin := pools(t)
	ctx := context.Background()
	const orgA = "00000000-0000-0000-0000-000000000001"
	site := fmt.Sprintf("load%d", time.Now().UnixNano()%1e9)
	err := pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgA); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO sites (org_id,name) VALUES ($1,$2)", orgA, site)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("%024x", time.Now().UnixNano())
	ts := time.Now().UTC().Truncate(time.Minute).Format(time.RFC3339)
	body := fmt.Sprintf(`{"type":"usage","record_id":"%s","site":"%s","ts":"%s","requests":40,"refused_site":3,"refused_org":2,"refused_node":1,"wait_ms":120,"peak_inflight":16,"inspect_limit":16,"events_dropped":7,"events_queued":3,"spool_pct":85}
{"type":"usage","record_id":"%x","site":"%s","ts":"%s","requests":1,"peak_inflight":-5}
`, id, site, ts, time.Now().UnixNano()+1, site, ts)
	dir := t.TempDir()
	in := &Ingestor{Pool: ing, SpoolDir: dir, DefaultOrg: orgA, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for i := 0; i < 2; i++ {
		if err := os.WriteFile(filepath.Join(dir, "events-load.ndjson"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		st, err := in.Step(ctx)
		if err != nil || st.Usage != 1 || st.Malformed != 1 {
			t.Fatalf("step %d: %+v %v", i, st, err)
		}
	}
	var n, rs, ro, rn, wait, peak, lim, dropped, spool int64
	err = pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgA); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*), sum(refused_site), sum(refused_org), sum(refused_node), sum(wait_ms), max(peak_inflight), max(inspect_limit),
			sum(events_dropped), max(spool_pct) FROM usage_records WHERE site_name = $1`, site).Scan(&n, &rs, &ro, &rn, &wait, &peak, &lim, &dropped, &spool)
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 || rs != 3 || ro != 2 || rn != 1 || wait != 120 || peak != 16 || lim != 16 || dropped != 7 || spool != 85 {
		t.Fatalf("stored load: n=%d site=%d org=%d node=%d wait=%d peak=%d limit=%d", n, rs, ro, rn, wait, peak, lim)
	}
}

// A site created after the ingestor loaded its site list is attributed to its own organization,
// never to the default one (found by the Phase 9 lab test: a customer's events stored under the
// provider when the site was newer than the one-minute cache).
func TestIngestNewSiteAttribution(t *testing.T) {
	ing, admin := pools(t)
	ctx := context.Background()
	const orgA, orgB = "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-0000000000b2"
	if _, err := admin.Exec(ctx, "INSERT INTO organizations (id,name,slug) VALUES ($1,'Org B','org-b') ON CONFLICT DO NOTHING", orgB); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in := &Ingestor{Pool: ing, SpoolDir: dir, DefaultOrg: orgA, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := in.resolve(ctx, "warm-up"); err != nil { // the list is loaded now
		t.Fatal(err)
	}
	site := fmt.Sprintf("fresh%d", time.Now().UnixNano()%1e9)
	err := pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgB); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO sites (org_id,name) VALUES ($1,$2)", orgB, site)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // past the miss-reload throttle
	run := fmt.Sprintf("fresh%d", time.Now().UnixNano())
	body := fmt.Sprintf(`{"ts":"%s","event_id":"%s-1","site":"%s","host":"x.lab.test","client_ip":"203.0.113.9","method":"GET","uri":"/","action":"blocked","engine":"On","rules":[]}
`, time.Now().UTC().Format(time.RFC3339Nano), run, site)
	if err := os.WriteFile(filepath.Join(dir, "events-fresh.ndjson"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, err := in.Step(ctx); err != nil || st.Events != 1 {
		t.Fatalf("step: %+v %v", st, err)
	}
	like := "event_id LIKE '" + run + "-%'"
	if a, b := count(t, admin, orgA, like), count(t, admin, orgB, like); a != 0 || b != 1 {
		t.Fatalf("new site's event: default org sees %d, its org sees %d; want 0 and 1", a, b)
	}
}

// The effective status and its source are stored (L-023); an unknown source is stored as unknown,
// never as one of the three.
func TestIngestStatusSource(t *testing.T) {
	ing, admin := pools(t)
	ctx := context.Background()
	const orgA = "00000000-0000-0000-0000-000000000001"
	run := fmt.Sprintf("src%d", time.Now().UnixNano())
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	line := func(n int, status int, source string) string {
		return fmt.Sprintf(`{"ts":"%s","event_id":"%s-%d","site":"shop","host":"shop.lab.test","client_ip":"203.0.113.7","method":"GET","uri":"/","action":"blocked","engine":"On","status":%d,"status_source":"%s","rules":[]}`, ts, run, n, status, source)
	}
	body := strings.Join([]string{line(1, 403, "waf"), line(2, 502, "proxy"), line(3, 200, "origin"), line(4, 403, "guess"), line(5, 0, "waf")}, "\n") + "\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "events-src.ndjson"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	in := &Ingestor{Pool: ing, SpoolDir: dir, DefaultOrg: orgA, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if st, err := in.Step(ctx); err != nil || st.Events != 5 {
		t.Fatalf("step: %+v %v", st, err)
	}
	want := map[string]string{run + "-1": "403/waf", run + "-2": "502/proxy", run + "-3": "200/origin", run + "-4": "403/", run + "-5": "/"}
	err := pgx.BeginFunc(ctx, admin, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgA); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT event_id, coalesce(status::text, ''), coalesce(status_source, '') FROM security_events WHERE event_id LIKE $1`, run+"-%")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, st, src string
			if err := rows.Scan(&id, &st, &src); err != nil {
				return err
			}
			if got := st + "/" + src; got != want[id] {
				t.Errorf("%s: %s, want %s", id, got, want[id])
			}
			delete(want, id)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(want) != 0 {
		t.Fatalf("events not stored: %v", want)
	}
}
