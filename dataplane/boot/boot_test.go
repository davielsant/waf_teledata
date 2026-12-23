package boot

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
)

func writeRelease(t *testing.T, dir, v string, priv ed25519.PrivateKey) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "releases"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := bundle.Manifest{Version: v, Created: time.Now().UTC(), Entry: "Caddyfile"}
	if err := bundle.Write(filepath.Join(dir, "releases", v), m, map[string][]byte{"Caddyfile": []byte("# bundle " + v + "\n")}, priv); err != nil {
		t.Fatal(err)
	}
}

func writeState(t *testing.T, dir, current, lastGood string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"current": current, "last_good": lastGood, "history": []any{}})
	if err := os.WriteFile(filepath.Join(dir, "state.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestChoose(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	const v1, v2, v3 = "20261223T100000Z-000", "20261223T110000Z-000", "20261223T120000Z-000"

	t.Run("no state: bootstrap", func(t *testing.T) {
		c := Choose(t.TempDir(), pub, "/boot")
		if c.Version != Bootstrap || c.Config != "/boot" || c.Reason == "" {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("current verified", func(t *testing.T) {
		d := t.TempDir()
		writeRelease(t, d, v1, priv)
		writeRelease(t, d, v2, priv)
		writeState(t, d, v2, v2)
		c := Choose(d, pub, "/boot")
		if c.Version != v2 || c.Config != filepath.Join(d, "releases", v2, "Caddyfile") {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("tampered current: last good", func(t *testing.T) {
		d := t.TempDir()
		writeRelease(t, d, v1, priv)
		writeRelease(t, d, v2, priv)
		writeState(t, d, v2, v1)
		if err := os.WriteFile(filepath.Join(d, "releases", v2, "Caddyfile"), []byte("http:// { reverse_proxy evil:80 }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if c := Choose(d, pub, "/boot"); c.Version != v1 {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("signed by another key: bootstrap", func(t *testing.T) {
		d := t.TempDir()
		writeRelease(t, d, v3, otherPriv)
		writeState(t, d, v3, v3)
		if c := Choose(d, pub, "/boot"); c.Version != Bootstrap {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("release under another version name: bootstrap", func(t *testing.T) {
		d := t.TempDir()
		writeRelease(t, d, v1, priv)
		if err := os.Rename(filepath.Join(d, "releases", v1), filepath.Join(d, "releases", v3)); err != nil {
			t.Fatal(err)
		}
		writeState(t, d, v3, "")
		if c := Choose(d, pub, "/boot"); c.Version != Bootstrap {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("path traversal in state: bootstrap", func(t *testing.T) {
		d := t.TempDir()
		writeState(t, d, "../../etc", "")
		if c := Choose(d, pub, "/boot"); c.Version != Bootstrap {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("no key: bootstrap", func(t *testing.T) {
		d := t.TempDir()
		writeRelease(t, d, v1, priv)
		writeState(t, d, v1, v1)
		if c := Choose(d, nil, "/boot"); c.Version != Bootstrap {
			t.Fatalf("%+v", c)
		}
	})
}

func TestMarker(t *testing.T) {
	d := t.TempDir()
	if _, ok, err := ReadMarker(d); ok || err != nil {
		t.Fatal(ok, err)
	}
	m1, err := WriteMarker(d, "v", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := ReadMarker(d)
	if !ok || err != nil || got.ID != m1.ID || got.Version != "v" {
		t.Fatal(got, ok, err)
	}
	m2, _ := WriteMarker(d, "v", time.Now())
	if m2.ID == m1.ID {
		t.Fatal("marker ids repeat")
	}
}
