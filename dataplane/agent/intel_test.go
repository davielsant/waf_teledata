package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
	"github.com/davielsant/waf_teledata/dataplane/intel"
)

func writeIntel(t *testing.T, a *Agent, priv ed25519.PrivateKey, v, cidr string) {
	t.Helper()
	raw, _ := json.Marshal(intel.Snapshot{Format: intel.Format, Version: v, Generated: time.Now().UTC(),
		Entries: []intel.Entry{{CIDR: cidr, Action: intel.Block, Expires: time.Now().Add(time.Hour).UTC(), Sources: []string{"manual"}}}})
	if err := os.MkdirAll(a.path("intel", "inbox"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := bundle.Manifest{Version: v, Created: time.Now().UTC(), Entry: intel.SnapshotFile}
	if err := bundle.Write(a.path("intel", "inbox", v), m, map[string][]byte{intel.SnapshotFile: raw}, priv); err != nil {
		t.Fatal(err)
	}
}

func installedCIDR(t *testing.T, a *Agent) string {
	t.Helper()
	raw, err := os.ReadFile(a.path("intel", intel.SnapshotFile))
	if err != nil {
		return ""
	}
	var s intel.Snapshot
	if err := json.Unmarshal(raw, &s); err != nil || len(s.Entries) == 0 {
		t.Fatalf("installed snapshot unreadable: %v", err)
	}
	return s.Entries[0].CIDR
}

func TestIntelChannel(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	a := &Agent{Dir: t.TempDir(), PublicKey: pub, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}

	// 1. A valid bundle is installed.
	writeIntel(t, a, priv, "20261214T100000Z-000", "203.0.113.0/24")
	if err := a.stepIntel(); err != nil {
		t.Fatal(err)
	}
	if got := installedCIDR(t, a); got != "203.0.113.0/24" {
		t.Fatalf("installed %q", got)
	}

	// 2. Wrong signature, tampered content and a downgrade are rejected; the snapshot stays.
	writeIntel(t, a, otherPriv, "20261214T100100Z-000", "198.51.100.0/24")
	writeIntel(t, a, priv, "20261214T100200Z-000", "198.51.100.0/24")
	tampered := a.path("intel", "inbox", "20261214T100200Z-000", intel.SnapshotFile)
	b, _ := os.ReadFile(tampered)
	_ = os.WriteFile(tampered, append(b, ' '), 0o644)
	writeIntel(t, a, priv, "20261214T090000Z-000", "198.51.100.0/24")
	if err := a.stepIntel(); err != nil {
		t.Fatal(err)
	}
	if got := installedCIDR(t, a); got != "203.0.113.0/24" {
		t.Fatalf("a rejected bundle replaced the snapshot: %q", got)
	}
	st, _ := a.LoadIntelState()
	if st.Current != "20261214T100000Z-000" || len(st.History) != 4 {
		t.Fatalf("state %+v", st)
	}
	for _, e := range st.History[1:] {
		if e.Action != "rejected" {
			t.Errorf("%s: %s, want rejected", e.Version, e.Action)
		}
	}
	rej, _ := os.ReadDir(a.path("intel", "rejected"))
	inbox, _ := os.ReadDir(a.path("intel", "inbox"))
	if len(rej) != 3 || len(inbox) != 0 {
		t.Fatalf("rejected=%d inbox=%d", len(rej), len(inbox))
	}

	// 3. A site-config bundle dropped into the intel inbox is not an intel bundle.
	v := "20261214T110000Z-000"
	m := bundle.Manifest{Version: v, Created: time.Now().UTC(), Entry: "Caddyfile"}
	if err := bundle.Write(filepath.Join(a.Dir, "intel", "inbox", v), m, map[string][]byte{"Caddyfile": []byte("x")}, priv); err != nil {
		t.Fatal(err)
	}
	_ = a.stepIntel()
	if st, _ := a.LoadIntelState(); st.Current != "20261214T100000Z-000" {
		t.Fatalf("non-intel bundle accepted: %+v", st.Current)
	}

	// 4. A newer valid bundle replaces it.
	writeIntel(t, a, priv, "20261214T120000Z-000", "198.51.100.0/24")
	_ = a.stepIntel()
	if got := installedCIDR(t, a); got != "198.51.100.0/24" {
		t.Fatalf("installed %q", got)
	}
}
