package wafevents

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3"
)

func TestMain(m *testing.M) {
	RotateAge = 200 * time.Millisecond
	os.Exit(m.Run())
}

func waf(t *testing.T, spool, site, engine string) coraza.WAF {
	t.Helper()
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine ` + engine + `
SecRequestBodyAccess On
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:(5|4)(0|1)[0-9])$"
SecAuditLogParts ABFHKZ
SecAuditLogType ` + WriterName + `
SecAuditLog ` + filepath.Join(spool, site) + `
SecRule ARGS "@rx (?i)union\s+select" "id:942100,phase:2,deny,status:403,log,auditlog,msg:'SQLi',tag:'attack-sqli',severity:'CRITICAL'"
SecRule REQUEST_COOKIES "@rx (?i)<script" "id:941100,phase:2,deny,status:403,log,auditlog,msg:'XSS in cookie',tag:'attack-xss'"
`))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func run(t *testing.T, w coraza.WAF, uri string, headers map[string]string, body string) {
	t.Helper()
	tx := w.NewTransaction()
	tx.ProcessConnection("203.0.113.7", 40000, "10.0.0.1", 443)
	tx.ProcessURI(uri, "POST", "HTTP/1.1")
	for k, v := range headers {
		tx.AddRequestHeader(k, v)
	}
	tx.ProcessRequestHeaders()
	if body != "" {
		if _, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.ProcessResponseHeaders(200, "HTTP/1.1")
	tx.ProcessLogging()
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
}

func readEvents(t *testing.T, dir string) []Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		files, _ := filepath.Glob(filepath.Join(dir, "*.ndjson"))
		var evs []Event
		for _, f := range files {
			fh, err := os.Open(f)
			if err != nil {
				t.Fatal(err)
			}
			sc := bufio.NewScanner(fh)
			for sc.Scan() {
				var e Event
				if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
					t.Fatalf("bad line %q: %v", sc.Text(), err)
				}
				evs = append(evs, e)
			}
			fh.Close()
		}
		if len(evs) > 0 || time.Now().After(deadline) {
			return evs
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestBlockedEventIsRedacted(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { StopSpoolersUnder(dir) })
	w := waf(t, dir, "shop", "On")
	secret := "S3cr3tP4ss"
	run(t, w, "/login?user=ana&password="+secret+"&q=1+UNION+SELECT+x&api_key=k123",
		map[string]string{"Host": "Shop.Lab.Test", "User-Agent": "curl/8", "Cookie": "session=abc; theme=<script>",
			"Authorization": "Bearer tok-xyz", "Content-Type": "application/x-www-form-urlencoded"},
		"password="+secret+"&note=hi")
	evs := readEvents(t, dir)
	if len(evs) != 1 {
		t.Fatalf("want 1 event, got %d", len(evs))
	}
	e := evs[0]
	if e.Site != "shop" || e.Host != "shop.lab.test" || e.Action != "blocked" || e.ClientIP != "203.0.113.7" || e.Method != "POST" {
		t.Fatalf("unexpected event %+v", e)
	}
	if len(e.Rules) == 0 || e.Rules[0].ID == 0 {
		t.Fatalf("no rules in event: %+v", e)
	}
	raw, _ := json.Marshal(e)
	for _, leak := range []string{secret, "k123", "tok-xyz", "abc", "theme=<script>", "Bearer"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("event leaks %q: %s", leak, raw)
		}
	}
	if !strings.Contains(e.URI, "password=[REDACTED]") || !strings.Contains(e.URI, "api_key=[REDACTED]") || !strings.Contains(e.URI, "user=ana") {
		t.Errorf("URI not redacted as expected: %s", e.URI)
	}
}

func TestDetectionOnlyEventAndBenignNotLogged(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { StopSpoolersUnder(dir) })
	w := waf(t, dir, "blog", "DetectionOnly")
	run(t, w, "/?q=hello", map[string]string{"Host": "blog.lab.test"}, "")
	run(t, w, "/?q=1+union+select+2", map[string]string{"Host": "blog.lab.test"}, "")
	evs := readEvents(t, dir)
	if len(evs) != 1 || evs[0].Action != "detected" || evs[0].Site != "blog" || evs[0].Engine != "DetectionOnly" {
		t.Fatalf("want one detected event, got %+v", evs)
	}
}

func TestEnqueueNeverBlocksAndCountsDrops(t *testing.T) {
	s := &Spooler{ch: make(chan item, 2)}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			s.Enqueue([]byte("x\n"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Enqueue blocked")
	}
	if _, dropped := s.Stats(); dropped != 98 {
		t.Fatalf("dropped=%d, want 98", dropped)
	}
}

func TestSpoolCapDropsInsteadOfFillingDisk(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { StopSpoolersUnder(dir) })
	if err := os.WriteFile(filepath.Join(dir, "events-old.ndjson"), make([]byte, 2048), 0o640); err != nil {
		t.Fatal(err)
	}
	old := MaxSpoolBytes
	MaxSpoolBytes = 1024
	defer func() { MaxSpoolBytes = old }()
	s := &Spooler{dir: dir}
	s.write(item{line: []byte("{}\n"), site: "shop"})
	if written, dropped := s.Stats(); written != 0 || dropped != 1 || s.TakeSiteDrops("shop") != 1 {
		t.Fatalf("event: written=%d dropped=%d", written, dropped)
	}
	// A node record (usage metering, which reports the drops) still fits in the reserve.
	s.write(item{line: []byte("{}\n")})
	if written, _ := s.Stats(); written != 1 {
		t.Fatalf("node record not written within the reserve: written=%d", written)
	}
	s.complete()
}

func TestRedactHelpers(t *testing.T) {
	if got := redactURI("/a?token=x&b=2&Pass%77ord=y"); got != "/a?token=[REDACTED]&b=2&Pass%77ord=[REDACTED]" {
		t.Errorf("redactURI: %s", got)
	}
	if got := redactData("Matched Data: ' OR 1=1 found within ARGS:password: ' OR 1=1"); strings.Contains(got, "OR 1=1") {
		t.Errorf("redactData leaked: %s", got)
	}
	if got := redactData("Matched Data: union select found within ARGS:q: 1 union select"); !strings.Contains(got, "union select") {
		t.Errorf("redactData removed non-sensitive data: %s", got)
	}
	if got := redactURI("/" + strings.Repeat("a", 5000)); len(got) > maxURI+4 {
		t.Errorf("URI not capped: %d", len(got))
	}
}

func TestCleanRemovesNULAndInvalidUTF8(t *testing.T) {
	got := clean("a\x00b\xffc\x1bd\tok", 100)
	if strings.ContainsAny(got, "\x00\x1b") || !utf8.ValidString(got) || !strings.Contains(got, "\tok") {
		t.Fatalf("clean: %q", got)
	}
	if got := clean(strings.Repeat("é", 300), 11); !utf8.ValidString(got) {
		t.Fatalf("cap split a rune: %q", got)
	}
	if got := redactURI("/ftp/package.json.bak\x00.md"); strings.Contains(got, "\x00") {
		t.Fatalf("URI keeps NUL: %q", got)
	}
}

// Drops are attributed to the event's site, and the backlog is reported (L-024).
func TestDropsPerSiteAndBacklog(t *testing.T) {
	s := &Spooler{ch: make(chan item, 2)}
	for i := 0; i < 5; i++ {
		_ = s.EnqueueEvent(Event{EventID: "e", Site: "shop"})
	}
	_ = s.EnqueueEvent(Event{EventID: "e", Site: "blog"})
	if d := s.TakeSiteDrops("shop"); d != 3 {
		t.Fatalf("shop drops %d, want 3", d)
	}
	if d := s.TakeSiteDrops("blog"); d != 1 {
		t.Fatalf("blog drops %d, want 1", d)
	}
	if d := s.TakeSiteDrops("shop"); d != 0 {
		t.Fatalf("drops not reset: %d", d)
	}
	if q, _ := s.Backlog(); q != 2 {
		t.Fatalf("queued %d, want 2", q)
	}
}
