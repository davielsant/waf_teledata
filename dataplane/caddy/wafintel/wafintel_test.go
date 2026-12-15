package wafintel

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/davielsant/waf_teledata/dataplane/caddy/wafevents"
	"github.com/davielsant/waf_teledata/dataplane/intel"
)

func TestMain(m *testing.M) {
	ReloadInterval = 100 * time.Millisecond
	wafevents.RotateAge = 100 * time.Millisecond
	os.Exit(m.Run())
}

func writeSnapshot(t *testing.T, path, version string, entries ...intel.Entry) {
	t.Helper()
	raw, _ := json.Marshal(intel.Snapshot{Format: intel.Format, Version: version, Entries: entries})
	if err := os.WriteFile(path+".tmp", raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

func newHandler(t *testing.T, snapshot, spool, mode string) *Handler {
	t.Helper()
	h := &Handler{Site: "shop", Snapshot: snapshot, Mode: mode, Spool: spool}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	h.loader = loaderFor(snapshot, zap.NewNop())
	sp, err := wafevents.SpoolerFor(spool)
	if err != nil {
		t.Fatal(err)
	}
	h.spool, h.logger, h.now, h.signals = sp, zap.NewNop(), time.Now, &signalCache{seen: map[string]time.Time{}}
	return h
}

type okNext struct{ reached int }

func (n *okNext) ServeHTTP(w http.ResponseWriter, _ *http.Request) error {
	n.reached++
	w.WriteHeader(http.StatusOK)
	return nil
}

func do(t *testing.T, h *Handler, ip, uri string) (int, *okNext) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "https://shop.lab.test"+uri, nil)
	r = r.WithContext(context.WithValue(r.Context(), caddyhttp.VarsCtxKey, map[string]any{caddyhttp.ClientIPVarKey: ip}))
	w := httptest.NewRecorder()
	next := &okNext{}
	if err := h.ServeHTTP(w, r, next); err != nil {
		t.Fatal(err)
	}
	return w.Code, next
}

func spooled(t *testing.T, dir string) []wafevents.Event {
	t.Helper()
	time.Sleep(400 * time.Millisecond) // let the spooler complete its file
	var out []wafevents.Event
	files, _ := filepath.Glob(filepath.Join(dir, "*.ndjson"))
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			var ev wafevents.Event
			if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
				t.Fatal(err)
			}
			out = append(out, ev)
		}
		fh.Close()
		_ = os.Remove(f)
	}
	return out
}

func TestBlockMonitorSignalAndAllow(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { wafevents.StopSpoolersUnder(dir) })
	snapPath, spool := filepath.Join(dir, "snapshot.json"), filepath.Join(dir, "spool")
	exp := time.Now().Add(time.Hour).UTC()
	writeSnapshot(t, snapPath, "20261214T100000Z-000",
		intel.Entry{CIDR: "203.0.113.0/24", Action: intel.Block, Expires: exp, Sources: []string{"spamhaus-drop"}},
		intel.Entry{CIDR: "203.0.113.7/32", Action: intel.Allow, Expires: exp, Sources: []string{"manual-allow"}},
		intel.Entry{CIDR: "198.51.100.0/24", Action: intel.Score, Score: 30, Expires: exp, Sources: []string{"tor-exits"}},
	)
	block := newHandler(t, snapPath, spool, "block")
	monitor := newHandler(t, snapPath, spool, "monitor")

	if code, next := do(t, block, "203.0.113.5", "/login?password=hunter2&q=1"); code != 403 || next.reached != 0 {
		t.Fatalf("listed address: %d, reached=%d", code, next.reached)
	}
	if code, next := do(t, monitor, "203.0.113.5", "/"); code != 200 || next.reached != 1 {
		t.Fatalf("monitor mode: %d", code)
	}
	if code, next := do(t, block, "203.0.113.7", "/"); code != 200 || next.reached != 1 {
		t.Fatalf("allowlisted address: %d", code)
	}
	for i := 0; i < 3; i++ { // signal logged once, always passed
		if code, _ := do(t, block, "198.51.100.4", "/"); code != 200 {
			t.Fatalf("score entry blocked: %d", code)
		}
	}
	if code, _ := do(t, block, "192.0.2.1", "/"); code != 200 {
		t.Fatal("unlisted address blocked")
	}
	evs := spooled(t, spool)
	if len(evs) != 3 {
		t.Fatalf("got %d events, want 3 (block, monitor, one signal): %+v", len(evs), evs)
	}
	byAction := map[string]wafevents.Event{}
	for _, ev := range evs {
		byAction[ev.Action+"/"+ev.ClientIP] = ev
	}
	b := byAction["blocked/203.0.113.5"]
	if b.Status != 403 || b.Engine != "waf_intel" || b.Rules[0].ID != RuleBlock || b.Rules[0].Tags[0] != "attack-reputation-ip" {
		t.Errorf("block event %+v", b)
	}
	if strings.Contains(b.URI, "hunter2") {
		t.Errorf("secret not redacted: %s", b.URI)
	}
	if _, ok := byAction["detected/203.0.113.5"]; !ok {
		t.Error("no monitor event")
	}
	if s := byAction["detected/198.51.100.4"]; len(s.Rules) == 0 || s.Rules[0].ID != RuleSignal {
		t.Errorf("signal event %+v", s)
	}
}

func TestReloadKeepsLastGoodAndExpiryIsLocal(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { wafevents.StopSpoolersUnder(dir) })
	snapPath, spool := filepath.Join(dir, "snapshot.json"), filepath.Join(dir, "spool")
	h := newHandler(t, snapPath, spool, "block")
	if code, _ := do(t, h, "203.0.113.5", "/"); code != 200 {
		t.Fatal("no snapshot must not block")
	}
	writeSnapshot(t, snapPath, "20261214T100000Z-000",
		intel.Entry{CIDR: "203.0.113.0/24", Action: intel.Block, Expires: time.Now().Add(time.Hour), Sources: []string{"manual"}},
		intel.Entry{CIDR: "198.51.100.0/24", Action: intel.Block, Expires: time.Now().Add(900 * time.Millisecond), Sources: []string{"manual"}})
	time.Sleep(300 * time.Millisecond)
	if code, _ := do(t, h, "203.0.113.5", "/"); code != 403 {
		t.Fatal("new snapshot not loaded")
	}
	if code, _ := do(t, h, "198.51.100.5", "/"); code != 403 {
		t.Fatal("short-lived entry not enforced")
	}
	// A corrupt file is ignored: enforcement continues on the last good table.
	if err := os.WriteFile(snapPath, []byte("{garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	if code, _ := do(t, h, "203.0.113.5", "/"); code != 403 {
		t.Fatal("corrupt snapshot replaced the last good one")
	}
	// The expired entry is no longer enforced although nothing reloaded it.
	if code, _ := do(t, h, "198.51.100.5", "/"); code != 200 {
		t.Fatal("expired entry still enforced")
	}
	_ = spooled(t, spool)
}

func TestCrawlerStates(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { wafevents.StopSpoolersUnder(dir) })
	snapPath := filepath.Join(dir, "snapshot.json")
	writeSnapshot(t, snapPath, "20261215T100000Z-000",
		intel.Entry{CIDR: "10.231.250.210/32", Action: intel.Allow, Expires: time.Now().Add(time.Hour), Sources: []string{"googlebot-lab"}})
	h := newHandler(t, snapPath, filepath.Join(dir, "spool"), "block")
	state := func(ip, ua string) string {
		r := httptest.NewRequest(http.MethodGet, "https://shop.lab.test/", nil)
		r.Header.Set("User-Agent", ua)
		vars := map[string]any{caddyhttp.ClientIPVarKey: ip}
		r = r.WithContext(context.WithValue(r.Context(), caddyhttp.VarsCtxKey, vars))
		if err := h.ServeHTTP(httptest.NewRecorder(), r, &okNext{}); err != nil {
			t.Fatal(err)
		}
		s, _ := vars[VarCrawler].(string)
		return s
	}
	for _, c := range []struct{ ip, ua, want string }{
		{"10.231.250.210", "Mozilla/5.0 (compatible; Googlebot/2.1)", "verified:googlebot"},
		{"10.231.250.211", "Mozilla/5.0 (compatible; Googlebot/2.1)", "fake:googlebot"},
		{"10.231.250.211", "Mozilla/5.0 (compatible; bingbot/2.0)", "unverified:bingbot"}, // no bingbot ranges loaded
		{"10.231.250.211", "Mozilla/5.0 Firefox/133.0", ""},
	} {
		if got := state(c.ip, c.ua); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.ip, c.ua, got, c.want)
		}
	}
}
