package bundle

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func writeSample(t *testing.T, priv ed25519.PrivateKey) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "b")
	m := Manifest{Version: NewVersion(time.Date(2026, 12, 14, 15, 30, 0, 0, time.UTC), 1), Entry: "Caddyfile",
		Probes: []Probe{{Name: "a", Host: "a.test", Path: "/", ExpectNot5xx: true}}}
	files := map[string][]byte{"Caddyfile": []byte("{\n}\n"), "rules/own.conf": []byte("# rules\n")}
	if err := Write(dir, m, files, priv); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	dir := writeSample(t, priv)
	m, err := Verify(dir, pub)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "20261214T153000Z-001" || len(m.Files) != 2 || m.Entry != "Caddyfile" {
		t.Fatalf("unexpected manifest %+v", m)
	}
}

func TestRejectsTampering(t *testing.T) {
	pub, priv := newKey(t)
	otherPub, _ := newKey(t)
	cases := map[string]func(dir string) error{
		"modified file": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "rules", "own.conf"), []byte("SecRuleEngine Off\n"), 0o644)
		},
		"added file": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "rules", "extra.conf"), []byte("x"), 0o644)
		},
		"removed file": func(dir string) error { return os.Remove(filepath.Join(dir, "rules", "own.conf")) },
		"modified manifest": func(dir string) error {
			b, err := os.ReadFile(filepath.Join(dir, ManifestName))
			if err != nil {
				return err
			}
			b[len(b)-2] = ' '
			return os.WriteFile(filepath.Join(dir, ManifestName), b, 0o644)
		},
		"missing signature": func(dir string) error { return os.Remove(filepath.Join(dir, SignatureName)) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := writeSample(t, priv)
			if err := mutate(dir); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(dir, pub); !errors.Is(err, ErrInvalid) {
				t.Fatalf("want ErrInvalid, got %v", err)
			}
		})
	}
	t.Run("wrong key", func(t *testing.T) {
		if _, err := Verify(writeSample(t, priv), otherPub); !errors.Is(err, ErrInvalid) {
			t.Fatalf("want ErrInvalid, got %v", err)
		}
	})
}

func TestRejectsUnsafePaths(t *testing.T) {
	_, priv := newKey(t)
	for _, p := range []string{"../evil", "/etc/passwd", "a/../../b", `a\b`, ManifestName} {
		dir := filepath.Join(t.TempDir(), "b")
		m := Manifest{Version: "20261214T153000Z-001", Entry: p}
		if err := Write(dir, m, map[string][]byte{p: []byte("x")}, priv); err == nil {
			t.Errorf("path %q accepted", p)
		}
	}
}

func TestVersionFormat(t *testing.T) {
	for v, ok := range map[string]bool{"20261214T153000Z-001": true, "20261214T153000Z-1": false, "../x": false, "": false} {
		if ValidVersion(v) != ok {
			t.Errorf("ValidVersion(%q) != %v", v, ok)
		}
	}
}
