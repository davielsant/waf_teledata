package intel

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Integration test: TEST_INTEL_DATABASE_URL (as waf_intel) and TEST_ADMIN_DATABASE_URL (schema owner,
// seeds the source). Run by tests/phase2/db-test.sh.
func TestWorkerOutageRemovalAndPrivileges(t *testing.T) {
	intelURL, adminURL := os.Getenv("TEST_INTEL_DATABASE_URL"), os.Getenv("TEST_ADMIN_DATABASE_URL")
	if intelURL == "" || adminURL == "" {
		t.Skip("TEST_INTEL_DATABASE_URL / TEST_ADMIN_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, intelURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	admin, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()

	var mu sync.Mutex
	status, body := 200, "198.51.100.1\n198.51.100.2\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	set := func(s int, b string) { mu.Lock(); status, body = s, b; mu.Unlock() }

	name := "wtest-" + strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
	if _, err := admin.Exec(ctx, `INSERT INTO intel_sources (name, kind, format, url, reliability, enabled, interval_seconds, ttl_seconds, terms)
		VALUES ($1,'feed','ip-list',$2,0.5,true,60,3600,'test feed')`, name, srv.URL); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, `DELETE FROM intel_sources WHERE name = $1`, name) //nolint:errcheck

	clock := time.Now()
	w := &Worker{Pool: pool, Fetcher: &Fetcher{AllowPrivate: true, AllowHTTP: true}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return clock }}
	type row struct {
		cidr    string
		expires time.Time
	}
	indicators := func() map[string]time.Time {
		rows, err := admin.Query(ctx, `SELECT i.cidr::text, i.expires_at FROM threat_indicators i JOIN intel_sources s ON s.id = i.source_id WHERE s.name = $1`, name)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]time.Time{}
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.cidr, &r.expires); err != nil {
				t.Fatal(err)
			}
			out[r.cidr] = r.expires
		}
		return out
	}
	sourceState := func() (count *int, lastErr *string) {
		if err := admin.QueryRow(ctx, `SELECT last_count, last_error FROM intel_sources WHERE name = $1`, name).Scan(&count, &lastErr); err != nil {
			t.Fatal(err)
		}
		return
	}

	// 1. First fetch stores both addresses with the source TTL.
	if err := w.Step(ctx); err != nil {
		t.Fatal(err)
	}
	got := indicators()
	if len(got) != 2 || !got["198.51.100.1/32"].Equal(clock.Add(time.Hour).Truncate(time.Microsecond)) {
		t.Fatalf("after first fetch: %v", got)
	}

	// 2. Not due yet: nothing is fetched even if the feed changed.
	set(200, "198.51.100.9\n")
	clock = clock.Add(30 * time.Second)
	_ = w.Step(ctx)
	if _, fetched := indicators()["198.51.100.9/32"]; fetched {
		t.Fatal("source fetched before its interval")
	}

	// 3. Feed outage: the error is recorded, indicators keep their expiry.
	set(503, "unavailable")
	clock = clock.Add(61 * time.Second)
	_ = w.Step(ctx)
	if _, e := sourceState(); e == nil || !strings.Contains(*e, "503") {
		t.Fatalf("outage not recorded: %v", e)
	}
	if after := indicators(); !after["198.51.100.1/32"].Equal(got["198.51.100.1/32"]) || len(after) != 2 {
		t.Fatalf("outage changed indicators: %v", after)
	}

	// 4. An empty feed is a failure too, not a reason to drop everything.
	set(200, "# nothing today\n")
	clock = clock.Add(61 * time.Second)
	_ = w.Step(ctx)
	if after := indicators(); !after["198.51.100.2/32"].After(clock) {
		t.Fatalf("empty feed expired indicators: %v", after)
	}

	// 5. A successful fetch without .2 expires it now; .1 is refreshed.
	set(200, "198.51.100.1\n")
	clock = clock.Add(61 * time.Second)
	_ = w.Step(ctx)
	after := indicators()
	if after["198.51.100.2/32"].After(clock) || !after["198.51.100.1/32"].After(got["198.51.100.1/32"]) {
		t.Fatalf("removal/refresh wrong: %v", after)
	}
	if n, e := sourceState(); n == nil || *n != 1 || e != nil {
		t.Fatalf("source state count=%v err=%v", n, e)
	}

	// 6. The worker role has no access to tenant data or snapshots, and cannot change source settings.
	for _, q := range []string{`SELECT count(*) FROM users`, `SELECT count(*) FROM security_events`, `SELECT count(*) FROM intel_snapshots`,
		`UPDATE intel_sources SET reliability = 1 WHERE name = 'tor-exits'`, `UPDATE intel_sources SET url = 'https://x.example' WHERE name = 'tor-exits'`} {
		if _, err := pool.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: want permission denied, got %v", q, err)
		}
	}
}
