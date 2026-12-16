package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type tarEntry struct {
	name string
	body string
	typ  byte
}

func archive(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: typ}
		if typ == tar.TypeSymlink {
			h.Size, h.Linkname = 0, "/etc/passwd"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

type fakeControl struct {
	mu       sync.Mutex
	bundle   string
	archives map[string][]byte
	gets     map[string]int
	reported map[string]string
}

func (f *fakeControl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.gets[r.Method+" "+r.URL.Path]++
	switch {
	case r.URL.Path == "/api/node/sync":
		_ = json.NewEncoder(w).Encode(map[string]string{"bundle": f.bundle, "intel": ""})
	case r.URL.Path == "/api/node/status":
		_ = json.NewDecoder(r.Body).Decode(&f.reported)
		w.WriteHeader(http.StatusNoContent)
	default:
		b, ok := f.archives[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	}
}

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef"

func TestPullModeFetchesOnlyWhatIsNew(t *testing.T) {
	const v1, v2 = "20261216T100000Z-000", "20261216T110000Z-000"
	fc := &fakeControl{bundle: v1, gets: map[string]int{}, archives: map[string][]byte{
		"/api/node/bundles/" + v1: archive(t, tarEntry{name: "manifest.json", body: "{}"}, tarEntry{name: "rules/sites/a/after-crs.conf", body: "# x"}),
		"/api/node/bundles/" + v2: archive(t, tarEntry{name: "../escape", body: "x"}),
	}}
	srv := httptest.NewServer(fc)
	defer srv.Close()
	a := &Agent{Dir: t.TempDir(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Puller: &Puller{URL: srv.URL, Token: testToken}}
	a.Pull(context.Background())
	if b, err := os.ReadFile(filepath.Join(a.Dir, "inbox", v1, "rules", "sites", "a", "after-crs.conf")); err != nil || string(b) != "# x" {
		t.Fatalf("bundle not extracted into the inbox: %v", err)
	}
	a.Pull(context.Background()) // already in the inbox: not downloaded again
	if n := fc.gets["GET /api/node/bundles/"+v1]; n != 1 {
		t.Fatalf("bundle downloaded %d times", n)
	}
	// A hostile archive (path traversal) is refused and leaves nothing behind.
	fc.mu.Lock()
	fc.bundle = v2
	fc.mu.Unlock()
	a.Pull(context.Background())
	if _, err := os.Stat(filepath.Join(a.Dir, "inbox", v2)); err == nil {
		t.Fatal("hostile archive extracted")
	}
	if _, err := os.Stat(filepath.Join(a.Dir, "escape")); err == nil {
		t.Fatal("path traversal wrote outside the inbox")
	}
	// Versions only grow: an older version than the one applied is never fetched.
	if err := a.saveState(State{Current: v2}); err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	fc.bundle = v1
	fc.mu.Unlock()
	_ = os.RemoveAll(filepath.Join(a.Dir, "inbox", v1))
	a.Pull(context.Background())
	if _, err := os.Stat(filepath.Join(a.Dir, "inbox", v1)); err == nil {
		t.Fatal("downgrade fetched")
	}
	// The node reports what it applied.
	a.Report(context.Background())
	if fc.reported["current"] != v2 || fc.reported["agent"] != "waf-agent" {
		t.Fatalf("report %v", fc.reported)
	}
	// A wrong token is refused by the control plane and changes nothing locally.
	bad := &Agent{Dir: t.TempDir(), Logger: a.Logger, Puller: &Puller{URL: srv.URL, Token: "wrong-token-wrong-token-wrong-token"}}
	bad.Pull(context.Background())
	if entries, _ := os.ReadDir(filepath.Join(bad.Dir, "inbox")); len(entries) != 0 {
		t.Fatal("downloaded with a wrong token")
	}
}

func TestExtractRefusesUnsafeEntries(t *testing.T) {
	for name, a := range map[string][]byte{
		"absolute":  archive(t, tarEntry{name: "/etc/cron.d/x", body: "x"}),
		"traversal": archive(t, tarEntry{name: "a/../../x", body: "x"}),
		"symlink":   archive(t, tarEntry{name: "link", typ: tar.TypeSymlink}),
		"backslash": archive(t, tarEntry{name: `a\..\x`, body: "x"}),
	} {
		if err := extract(bytes.NewReader(a), filepath.Join(t.TempDir(), "out")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
