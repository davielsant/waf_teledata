package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

func TestSyncStateExchangesThroughTheControlPlane(t *testing.T) {
	dir := t.TempDir()
	var got []byte
	answer := `{"format":1,"limiters":{"id":{"k":[2,0,1797900000]}}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/node/state" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+testToken {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		got, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	a := &Agent{Puller: &Puller{URL: srv.URL, Token: testToken}, StateDir: dir}
	// Nothing to send before the proxy writes its state.
	if err := a.SyncState(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "remote.json")); err == nil {
		t.Fatal("remote.json written without a report")
	}
	local := behavior.LocalState{Format: behavior.StateFormat, Limiters: map[string]behavior.LimiterState{}}
	raw, _ := json.Marshal(local)
	if err := os.WriteFile(filepath.Join(dir, "local.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.SyncState(context.Background()); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(raw) {
		t.Errorf("sent %s", got)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "remote.json")); string(b) != answer {
		t.Errorf("remote.json = %s", b)
	}
	// A wrong answer leaves the previous remote.json in place.
	answer = `{"format":7}`
	if err := a.SyncState(context.Background()); err == nil {
		t.Error("unexpected answer accepted")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "remote.json")); string(b) == answer {
		t.Error("remote.json replaced by a bad answer")
	}
}

func TestStateOnlyDoesNotPull(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer srv.Close()
	a := &Agent{Dir: t.TempDir(), Puller: &Puller{URL: srv.URL, Token: testToken, StateOnly: true}}
	a.Pull(context.Background())
	if calls != 0 {
		t.Errorf("state-only node asked for bundles (%d calls)", calls)
	}
}
