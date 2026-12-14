// Package bundle implements signed, versioned data-plane configuration bundles (ADR-0003).
//
// A bundle is a directory holding its files, a manifest.json listing every file with its SHA-256,
// and manifest.sig, an Ed25519 signature over the exact manifest.json bytes. Verification checks the
// signature first, then that the directory contains exactly the listed files with matching hashes.
package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.sig"
	FormatVersion = 1
)

// File is one bundle file and its SHA-256 (hex).
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Probe is a synthetic request the agent sends after applying a bundle.
// Expect lists acceptable status codes; ExpectNot5xx accepts any status below 500 instead.
type Probe struct {
	Name         string `json:"name"`
	Host         string `json:"host"`
	Path         string `json:"path"`
	Expect       []int  `json:"expect,omitempty"`
	ExpectNot5xx bool   `json:"expect_not_5xx,omitempty"`
}

// Manifest describes a bundle. Entry is the Caddyfile path inside the bundle.
type Manifest struct {
	Format  int       `json:"format"`
	Version string    `json:"version"`
	Created time.Time `json:"created"`
	Entry   string    `json:"entry"`
	Files   []File    `json:"files"`
	Probes  []Probe   `json:"probes"`
}

// versionRE keeps versions sortable and safe as directory names: 20261214T153000Z-001.
var versionRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9]{3}$`)

// ValidVersion reports whether v has the bundle version format.
func ValidVersion(v string) bool { return versionRE.MatchString(v) }

// NewVersion returns a version string for time t and sequence n (0-999).
func NewVersion(t time.Time, n int) string {
	return fmt.Sprintf("%s-%03d", t.UTC().Format("20060102T150405Z"), n%1000)
}

func cleanRel(p string) (string, error) {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return "", fmt.Errorf("invalid bundle path %q", p)
	}
	c := path.Clean(p)
	if c != p || c == "." || strings.HasPrefix(c, "../") || c == ".." {
		return "", fmt.Errorf("invalid bundle path %q", p)
	}
	if c == ManifestName || c == SignatureName {
		return "", fmt.Errorf("reserved bundle path %q", p)
	}
	return c, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Write creates a signed bundle in dir (which must not exist) from files keyed by relative path.
func Write(dir string, m Manifest, files map[string][]byte, priv ed25519.PrivateKey) error {
	if !ValidVersion(m.Version) {
		return fmt.Errorf("invalid bundle version %q", m.Version)
	}
	if _, ok := files[m.Entry]; !ok {
		return fmt.Errorf("entry %q is not in the bundle", m.Entry)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("create bundle dir: %w", err)
	}
	m.Format = FormatVersion
	m.Files = nil
	names := make([]string, 0, len(files))
	for p := range files {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		c, err := cleanRel(p)
		if err != nil {
			return err
		}
		full := filepath.Join(dir, filepath.FromSlash(c))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return fmt.Errorf("create %s: %w", c, err)
		}
		if err := os.WriteFile(full, files[p], 0o644); err != nil {
			return fmt.Errorf("write %s: %w", c, err)
		}
		m.Files = append(m.Files, File{Path: c, SHA256: sum(files[p])})
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestName), raw, 0o644); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	sig := ed25519.Sign(priv, raw)
	if err := os.WriteFile(filepath.Join(dir, SignatureName), []byte(hex.EncodeToString(sig)+"\n"), 0o644); err != nil {
		return fmt.Errorf("write signature: %w", err)
	}
	return nil
}

// ErrInvalid wraps every verification failure.
var ErrInvalid = errors.New("bundle invalid")

// Verify checks the signature and every file of the bundle in dir and returns its manifest.
func Verify(dir string, pub ed25519.PublicKey) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return nil, fmt.Errorf("%w: read manifest: %v", ErrInvalid, err)
	}
	sigHex, err := os.ReadFile(filepath.Join(dir, SignatureName))
	if err != nil {
		return nil, fmt.Errorf("%w: read signature: %v", ErrInvalid, err)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(string(sigHex)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: malformed signature", ErrInvalid)
	}
	if !ed25519.Verify(pub, raw, sig) {
		return nil, fmt.Errorf("%w: signature does not match", ErrInvalid)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: manifest: %v", ErrInvalid, err)
	}
	if m.Format != FormatVersion || !ValidVersion(m.Version) {
		return nil, fmt.Errorf("%w: unsupported format %d or version %q", ErrInvalid, m.Format, m.Version)
	}
	listed := map[string]string{}
	for _, f := range m.Files {
		c, err := cleanRel(f.Path)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		listed[c] = f.SHA256
	}
	if _, ok := listed[m.Entry]; !ok {
		return nil, fmt.Errorf("%w: entry %q not listed", ErrInvalid, m.Entry)
	}
	// Exactly the listed files: nothing missing, modified or added.
	seen := 0
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("symlink %s not allowed", p)
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == ManifestName || rel == SignatureName {
			return nil
		}
		want, ok := listed[rel]
		if !ok {
			return fmt.Errorf("unlisted file %s", rel)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if sum(b) != want {
			return fmt.Errorf("hash mismatch for %s", rel)
		}
		seen++
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if seen != len(listed) {
		return nil, fmt.Errorf("%w: %d listed files missing", ErrInvalid, len(listed)-seen)
	}
	return &m, nil
}

// ReadPublicKey reads a hex-encoded Ed25519 public key file.
func ReadPublicKey(file string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key %s: not a hex Ed25519 key", file)
	}
	return ed25519.PublicKey(k), nil
}

// ReadPrivateKey reads a hex-encoded Ed25519 private key file.
func ReadPrivateKey(file string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key %s: not a hex Ed25519 key", file)
	}
	return ed25519.PrivateKey(k), nil
}
