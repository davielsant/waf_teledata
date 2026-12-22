package agent

import (
	"compress/gzip"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Pull-mode nodes upload completed spool files and delete them once accepted (ADR-0020).
func TestUploadEvents(t *testing.T) {
	dir := t.TempDir()
	got := map[string]string{}
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/node/events" || r.Header.Get("Authorization") != "Bearer "+testToken || r.Header.Get("Content-Encoding") != "gzip" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		if fail {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, "gzip", http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(zr)
		got[r.URL.Query().Get("name")] = string(b)
	}))
	defer srv.Close()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("events-100-1.ndjson", `{"event_id":"a"}`+"\n")
	write("events-200-1.ndjson", `{"event_id":"b"}`+"\n")
	write("events-300-1.ndjson.part", `{"event_id":"c"}`+"\n") // still being written: not sent
	a := &Agent{Puller: &Puller{URL: srv.URL, Token: testToken}, SpoolDir: dir, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}

	// The control plane is down: nothing is deleted.
	fail = true
	if n, err := a.UploadEvents(context.Background()); err == nil || n != 0 {
		t.Fatalf("upload while down: %d %v", n, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "events-100-1.ndjson")); err != nil {
		t.Fatal("file deleted although the upload failed")
	}
	fail = false
	if n, err := a.UploadEvents(context.Background()); err != nil || n != 2 {
		t.Fatalf("upload: %d %v", n, err)
	}
	if got["events-100-1.ndjson"] != `{"event_id":"a"}`+"\n" || got["events-200-1.ndjson"] == "" || len(got) != 2 {
		t.Fatalf("received %v", got)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(left) != 1 || !strings.HasSuffix(left[0], ".part") {
		t.Fatalf("left in the spool: %v", left)
	}
	// An oversized file is set aside, not sent, and does not block the others.
	write("events-400-1.ndjson", strings.Repeat("x", MaxEventUpload+1))
	if n, err := a.UploadEvents(context.Background()); err != nil || n != 0 {
		t.Fatalf("oversized: %d %v", n, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "events-400-1.oversize")); err != nil {
		t.Fatal("oversized file not set aside")
	}
	// State-only mode (the control plane's own host): the local ingestor reads the spool.
	write("events-500-1.ndjson", `{"event_id":"e"}`+"\n")
	a.Puller.StateOnly = true
	if n, err := a.UploadEvents(context.Background()); err != nil || n != 0 {
		t.Fatalf("state-only upload: %d %v", n, err)
	}
}
