package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
)

// fakeCaddy emulates the admin API (/load, /config/) and the proxy the probes reach.
type fakeCaddy struct {
	mu     sync.Mutex
	config string
	loads  int
}

func (f *fakeCaddy) current() string { f.mu.Lock(); defer f.mu.Unlock(); return f.config }

func (f *fakeCaddy) admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/load", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") != "text/caddyfile" || strings.Contains(string(b), "INVALID") {
			http.Error(w, "adapt: bad config", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.config, f.loads = string(b), f.loads+1
		f.mu.Unlock()
	})
	mux.HandleFunc("/config/", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, f.current()) })
	return mux
}

// proxy answers like a WAF: 403 for the SQLi probe, 200 otherwise, 500 when the loaded config says BROKEN.
func (f *fakeCaddy) proxy() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(f.current(), "BROKEN"):
			w.WriteHeader(http.StatusBadGateway)
		case strings.Contains(r.URL.RawQuery, "OR"):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
}

type env struct {
	t     *testing.T
	a     *Agent
	fake  *fakeCaddy
	priv  ed25519.PrivateKey
	inbox string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	sock := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeCaddy{config: string(BootstrapCaddyfile())}
	adminSrv := &http.Server{Handler: fake.admin(), ReadHeaderTimeout: time.Second}
	go func() { _ = adminSrv.Serve(ln) }()
	proxy := httptest.NewTLSServer(fake.proxy())
	t.Cleanup(func() { _ = adminSrv.Close(); proxy.Close() })
	a := &Agent{
		Dir: dir, PublicKey: pub, Admin: NewAdminClient(sock),
		ProbeAddr: strings.TrimPrefix(proxy.URL, "https://"), ProbeTimeout: 2 * time.Second,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return &env{t: t, a: a, fake: fake, priv: priv, inbox: filepath.Join(dir, "inbox")}
}

func (e *env) put(n int, body string) string {
	e.t.Helper()
	v := bundle.NewVersion(time.Date(2026, 12, 14, 16, 0, n, 0, time.UTC), 0)
	if err := os.MkdirAll(e.inbox, 0o755); err != nil {
		e.t.Fatal(err)
	}
	m := bundle.Manifest{Version: v, Entry: "Caddyfile", Probes: []bundle.Probe{
		{Name: "reachable", Host: "a.test", Path: "/", ExpectNot5xx: true},
		{Name: "waf-blocks", Host: "a.test", Path: "/?id=1%27%20OR%20%271%27%3D%271", Expect: []int{403}},
	}}
	files := map[string][]byte{"Caddyfile": []byte(body + "\n# bundle-version:" + v + "\n")}
	if err := bundle.Write(filepath.Join(e.inbox, v), m, files, e.priv); err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (e *env) step() State {
	e.t.Helper()
	if err := e.a.Step(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	st, err := e.a.LoadState()
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func lastAction(st State) string { return st.History[len(st.History)-1].Action }

func TestApplyThenRollbackScenarios(t *testing.T) {
	e := newEnv(t)
	v1 := e.put(1, "good config")
	st := e.step()
	if st.Current != v1 || st.LastGood != v1 || !strings.Contains(e.fake.current(), v1) {
		t.Fatalf("v1 not applied: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(e.a.Dir, "releases", v1, "Caddyfile")); err != nil {
		t.Fatal("release not stored")
	}
	// The probes' source address is recorded for the response engine (ADR-0014).
	if st.ProbeSource != "127.0.0.1" {
		t.Fatalf("probe source %q", st.ProbeSource)
	}

	// Invalid config: Caddy refuses it, the agent keeps v1 and reloads it.
	v2 := e.put(2, "INVALID")
	st = e.step()
	if st.Current != v1 || !strings.Contains(e.fake.current(), v1) {
		t.Fatalf("invalid bundle changed the running config: %+v", st)
	}
	if !hasEvent(st, v2, "rejected") {
		t.Fatal("v2 not recorded as rejected")
	}

	// Loads, but the site breaks: probes fail and the agent rolls back to v1.
	v3 := e.put(3, "BROKEN")
	st = e.step()
	if st.Current != v1 || !strings.Contains(e.fake.current(), v1) || !hasEvent(st, v1, "rolled_back") || !hasEvent(st, v3, "rejected") {
		t.Fatalf("no rollback after failed probes: %+v", st)
	}

	// Older than current: refused without loading.
	loads := e.fake.loads
	e.put(0, "good but old")
	st = e.step()
	if e.fake.loads != loads || lastAction(st) != "rejected" {
		t.Fatalf("downgrade was loaded: %+v", st)
	}

	// Proxy restarted on bootstrap: the agent re-applies the current bundle.
	e.fake.mu.Lock()
	e.fake.config = string(BootstrapCaddyfile())
	e.fake.mu.Unlock()
	st = e.step()
	if !strings.Contains(e.fake.current(), v1) || lastAction(st) != "reapplied" {
		t.Fatalf("not re-applied after proxy restart: %+v", st)
	}
}

func TestTamperedBundleIsNeverLoaded(t *testing.T) {
	e := newEnv(t)
	v := e.put(1, "good config")
	if err := os.WriteFile(filepath.Join(e.inbox, v, "Caddyfile"), []byte("tampered\n# bundle-version:"+v), 0o644); err != nil {
		t.Fatal(err)
	}
	st := e.step()
	if e.fake.loads != 0 || st.Current != "" || lastAction(st) != "rejected" {
		t.Fatalf("tampered bundle loaded: loads=%d state=%+v", e.fake.loads, st)
	}
	if entries, _ := os.ReadDir(filepath.Join(e.a.Dir, "rejected")); len(entries) != 1 {
		t.Fatal("tampered bundle not moved to rejected/")
	}
}

func TestFirstBundleFailingFallsBackToBootstrap(t *testing.T) {
	e := newEnv(t)
	e.put(1, "BROKEN")
	st := e.step()
	if st.Current != "" || !strings.Contains(e.fake.current(), "bundle-version:bootstrap") {
		t.Fatalf("did not fall back to the fail-closed bootstrap: %+v", st)
	}
}

func hasEvent(st State, v, action string) bool {
	for _, ev := range st.History {
		if ev.Version == v && ev.Action == action {
			return true
		}
	}
	return false
}
