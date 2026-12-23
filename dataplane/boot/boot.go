// Package boot chooses the configuration the proxy starts with (ADR-0021, L-047). The proxy used to
// start on the fail-closed bootstrap and wait for waf-agent to re-apply the current bundle; now it
// starts on the newest bundle the agent applied whose signature still verifies, and falls back to
// the bootstrap otherwise. The agent then re-runs the bundle's probes for that boot (Marker).
package boot

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
)

// Bootstrap is the version name of the fail-closed bootstrap configuration.
const Bootstrap = "bootstrap"

// Choice is the configuration to start with.
type Choice struct {
	Config  string // Caddyfile path
	Version string // bundle version, or Bootstrap
	Reason  string // why the bootstrap was chosen (empty otherwise)
}

// agentState is the part of waf-agent's state.json the proxy reads.
type agentState struct {
	Current  string `json:"current"`
	LastGood string `json:"last_good"`
}

// Choose returns the current bundle of the agent's state in bundlesDir if it verifies against pub,
// else the last known-good one, else the bootstrap Caddyfile. It never returns an unverified bundle.
func Choose(bundlesDir string, pub ed25519.PublicKey, bootstrap string) Choice {
	fallback := func(reason string) Choice { return Choice{Config: bootstrap, Version: Bootstrap, Reason: reason} }
	if len(pub) != ed25519.PublicKeySize {
		return fallback("no public key")
	}
	raw, err := os.ReadFile(filepath.Join(bundlesDir, "state.json"))
	if err != nil {
		return fallback("no agent state: " + err.Error())
	}
	var st agentState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fallback("unreadable agent state")
	}
	reason := "no applied bundle"
	for _, v := range []string{st.Current, st.LastGood} {
		if v == "" {
			continue
		}
		if !bundle.ValidVersion(v) {
			reason = fmt.Sprintf("invalid version %q in agent state", v)
			continue
		}
		dir := filepath.Join(bundlesDir, "releases", v)
		m, err := bundle.Verify(dir, pub)
		if err != nil {
			reason = fmt.Sprintf("release %s: %v", v, err)
			continue
		}
		if m.Version != v {
			reason = fmt.Sprintf("release %s: manifest version %s", v, m.Version)
			continue
		}
		return Choice{Config: filepath.Join(dir, m.Entry), Version: v}
	}
	return fallback(reason)
}

// Marker records one start of the proxy, so the agent can tell a restart (and re-run the probes of
// the bundle it started on) from a configuration it applied itself.
type Marker struct {
	ID      string    `json:"id"`
	Version string    `json:"version"`
	Time    time.Time `json:"time"`
}

// MarkerName is the marker's file name in the admin socket directory (shared with the agent).
const MarkerName = "boot.json"

// WriteMarker writes a new marker for version into dir.
func WriteMarker(dir, version string, now time.Time) (Marker, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return Marker{}, err
	}
	m := Marker{ID: hex.EncodeToString(b), Version: version, Time: now.UTC()}
	raw, err := json.Marshal(m)
	if err != nil {
		return Marker{}, err
	}
	tmp := filepath.Join(dir, MarkerName+".tmp")
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return Marker{}, err
	}
	return m, os.Rename(tmp, filepath.Join(dir, MarkerName))
}

// ReadMarker reads the marker in dir; a missing marker (an older proxy image) is not an error.
func ReadMarker(dir string) (Marker, bool, error) {
	var m Marker
	raw, err := os.ReadFile(filepath.Join(dir, MarkerName))
	if errors.Is(err, os.ErrNotExist) {
		return m, false, nil
	}
	if err != nil {
		return m, false, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, false, fmt.Errorf("parse boot marker: %w", err)
	}
	return m, m.ID != "", nil
}
