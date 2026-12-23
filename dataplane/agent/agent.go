// Package agent applies signed configuration bundles to the local Caddy through its admin Unix
// socket, verifies them with synthetic probes and rolls back on any failure (ADR-0003).
//
// Layout of the bundles directory (shared volume, read-only for the proxy):
//
//	inbox/<version>/      bundles waiting to be applied (written by the admin side)
//	releases/<version>/   verified copies; the Caddyfile references its own release path
//	rejected/<version>/   bundles that failed verification, loading or probes
//	state.json            current and last known-good versions, history
package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/boot"
	"github.com/davielsant/waf_teledata/dataplane/bundle"
)

//go:embed bootstrap.Caddyfile
var bootstrapCaddyfile []byte

// BootstrapCaddyfile returns the fail-closed configuration (also baked into the proxy image).
func BootstrapCaddyfile() []byte { return append([]byte(nil), bootstrapCaddyfile...) }

// Event is one entry of the apply history.
type Event struct {
	Time    time.Time `json:"time"`
	Version string    `json:"version"`
	Action  string    `json:"action"` // applied, rejected, rolled_back, reapplied
	Reason  string    `json:"reason,omitempty"`
}

// State is persisted in state.json.
type State struct {
	Current  string  `json:"current"`
	LastGood string  `json:"last_good"`
	History  []Event `json:"history"`
	// ProbeSource is the address the agent's probes come from as the proxy sees it. Its canary
	// attack (the waf-blocks probe) is recorded as an attack event, so the control plane's response
	// engine must never block this address (ADR-0014).
	ProbeSource string `json:"probe_source,omitempty"`
	// ProxyBoot is the proxy start (boot marker id, ADR-0021) whose bundle the agent has verified.
	ProxyBoot string `json:"proxy_boot,omitempty"`
}

// Agent holds the configuration of one data-plane node.
type Agent struct {
	Dir          string // bundles directory
	PublicKey    ed25519.PublicKey
	Admin        *http.Client // talks to the admin socket
	ProbeAddr    string       // host:port of the proxy's HTTPS listener as seen by the agent
	ProbeTimeout time.Duration
	Logger       *slog.Logger
	probe        *http.Client

	srcMu       sync.Mutex
	probeSource string

	// Puller, when set, fetches bundles and intel snapshots from the control plane (pull mode,
	// ADR-0015) instead of relying on a shared bundles volume.
	Puller *Puller
	// StateDir is the directory shared with the proxy for behaviour state (WAF_STATE_DIR; state.go).
	StateDir string
	// SpoolDir is the proxy's event spool, uploaded to the control plane in pull mode (SPOOL_DIR;
	// events.go).
	SpoolDir string
	// BootDir holds the proxy's boot marker (the admin socket directory; ADR-0021).
	BootDir string
}

// NewAdminClient returns an HTTP client bound to Caddy's admin Unix socket.
func NewAdminClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}},
	}
}

func (a *Agent) init() {
	if a.probe == nil {
		a.probe = &http.Client{
			Timeout: 5 * time.Second,
			// Probes check routing and WAF behaviour; certificate validity is checked separately
			// (the certificate may still be in issuance during the first seconds).
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}, //nolint:gosec
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if a.ProbeTimeout == 0 {
		a.ProbeTimeout = 90 * time.Second
	}
}

func (a *Agent) path(parts ...string) string {
	return filepath.Join(append([]string{a.Dir}, parts...)...)
}

// LoadState reads state.json (an absent file is an empty state).
func (a *Agent) LoadState() (State, error) {
	var st State
	b, err := os.ReadFile(a.path("state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("read state: %w", err)
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("parse state: %w", err)
	}
	return st, nil
}

func (a *Agent) saveState(st State) error {
	if len(st.History) > 200 {
		st.History = st.History[len(st.History)-200:]
	}
	a.srcMu.Lock()
	if a.probeSource != "" {
		st.ProbeSource = a.probeSource
	}
	a.srcMu.Unlock()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	tmp := a.path("state.json.tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	return os.Rename(tmp, a.path("state.json"))
}

func (st *State) record(version, action, reason string) {
	st.History = append(st.History, Event{Time: time.Now().UTC(), Version: version, Action: action, Reason: reason})
}

// detectProbeSource learns the agent's address as the proxy sees it with a plain TCP connection,
// so it is in state.json from the first pass, before any probe ran (after an upgrade, too).
func (a *Agent) detectProbeSource(ctx context.Context) {
	a.srcMu.Lock()
	known := a.probeSource != ""
	a.srcMu.Unlock()
	if known || a.ProbeAddr == "" {
		return
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "tcp", a.ProbeAddr)
	if err != nil {
		return // the proxy may still be starting; the next pass or the first probe records it
	}
	defer c.Close()
	if host, _, err := net.SplitHostPort(c.LocalAddr().String()); err == nil {
		a.srcMu.Lock()
		a.probeSource = host
		a.srcMu.Unlock()
	}
}

// Step runs one reconciliation pass. Errors are recorded in the state; only state I/O errors are returned.
func (a *Agent) Step(ctx context.Context) error {
	a.init()
	for _, d := range []string{"inbox", "releases", "rejected"} {
		if err := os.MkdirAll(a.path(d), 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}
	st, err := a.LoadState()
	if err != nil {
		return err
	}
	a.detectProbeSource(ctx)
	a.ensureRunning(ctx, &st)
	a.processInbox(ctx, &st)
	if err := a.saveState(st); err != nil {
		return err
	}
	return a.stepIntel()
}

// ensureRunning re-applies the current bundle when the proxy is not running it (e.g. after a restart
// the proxy is back on the fail-closed bootstrap configuration).
func (a *Agent) ensureRunning(ctx context.Context, st *State) {
	if st.Current == "" {
		return
	}
	cfg, err := a.adminGet(ctx, "/config/")
	if err != nil {
		a.Logger.Warn("admin API unreachable", "err", err)
		return
	}
	if noConfig(cfg) {
		// A stopping proxy still answers for a moment with its configuration already unloaded: not
		// a reason to re-apply (and fail, and fall back). Checked again next round.
		a.Logger.Info("proxy has no configuration loaded (starting or stopping)")
		return
	}
	marker, haveMarker, err := a.bootMarker()
	if err != nil {
		a.Logger.Warn("boot marker unreadable", "err", err)
	}
	if strings.Contains(cfg, "bundle-version:"+st.Current) {
		if haveMarker && marker.ID != st.ProxyBoot {
			a.verifyBoot(ctx, st, marker)
		}
		return
	}
	a.Logger.Warn("proxy is not running the current bundle, re-applying", "version", st.Current)
	if haveMarker {
		st.ProxyBoot = marker.ID // apply runs the probes for this start
	}
	if err := a.apply(ctx, st.Current); err != nil {
		if a.proxyGone(ctx) {
			a.Logger.Warn("proxy went away while re-applying; trying again next round", "err", err)
			return
		}
		st.record(st.Current, "reapply_failed", err.Error())
		a.fallback(ctx, st, st.Current)
		return
	}
	st.record(st.Current, "reapplied", "proxy was not running it")
}

// noConfig reports an empty configuration from the admin API (Caddy starting or stopping).
func noConfig(cfg string) bool {
	c := strings.TrimSpace(cfg)
	return c == "" || c == "null" || c == "{}"
}

// proxyGone reports whether the proxy is restarting: its admin API is unreachable or has no
// configuration. A failure seen then says nothing about the bundle.
func (a *Agent) proxyGone(ctx context.Context) bool {
	cfg, err := a.adminGet(ctx, "/config/")
	return err != nil || noConfig(cfg)
}

func (a *Agent) bootMarker() (boot.Marker, bool, error) {
	if a.BootDir == "" {
		return boot.Marker{}, false, nil
	}
	return boot.ReadMarker(a.BootDir)
}

// verifyBoot runs the probes of the bundle the proxy started on by itself (waf-start, ADR-0021),
// once per start: the same checks as after an apply, with the same fallback when they fail.
func (a *Agent) verifyBoot(ctx context.Context, st *State, marker boot.Marker) {
	m, err := bundle.Verify(a.path("releases", st.Current), a.PublicKey)
	if err == nil {
		err = a.runProbes(ctx, m.Probes)
	}
	if err != nil && a.proxyGone(ctx) {
		a.Logger.Warn("proxy went away during the start probes; trying again", "err", err)
		return
	}
	st.ProxyBoot = marker.ID
	if err != nil {
		a.Logger.Error("probes failed on the bundle the proxy started on", "version", st.Current, "err", err)
		st.record(st.Current, "boot_probe_failed", err.Error())
		a.fallback(ctx, st, st.Current)
		return
	}
	st.record(st.Current, "boot_verified", "proxy started on it")
	a.Logger.Info("proxy started on the current bundle, probes passed", "version", st.Current)
}

func (a *Agent) processInbox(ctx context.Context, st *State) {
	entries, err := os.ReadDir(a.path("inbox"))
	if err != nil {
		a.Logger.Error("read inbox", "err", err)
		return
	}
	var versions []string
	for _, e := range entries {
		if e.IsDir() {
			versions = append(versions, e.Name())
		}
	}
	slices.Sort(versions)
	for _, v := range versions {
		if err := a.accept(ctx, st, v); err != nil {
			a.Logger.Error("bundle rejected", "version", v, "err", err)
			st.record(v, "rejected", err.Error())
			a.moveToRejected(v)
			continue
		}
		_ = os.RemoveAll(a.path("inbox", v))
	}
}

func (a *Agent) accept(ctx context.Context, st *State, v string) error {
	if !bundle.ValidVersion(v) {
		return fmt.Errorf("invalid version directory %q", v)
	}
	if st.Current != "" && v <= st.Current {
		return fmt.Errorf("version %s is not newer than current %s (downgrades are refused)", v, st.Current)
	}
	m, err := bundle.Verify(a.path("inbox", v), a.PublicKey)
	if err != nil {
		return err
	}
	if m.Version != v {
		return fmt.Errorf("manifest version %s does not match directory %s", m.Version, v)
	}
	if err := a.release(v); err != nil {
		return err
	}
	if err := a.apply(ctx, v); err != nil {
		a.fallback(ctx, st, v)
		return fmt.Errorf("apply: %w", err)
	}
	st.LastGood, st.Current = v, v
	st.record(v, "applied", "")
	a.Logger.Info("bundle applied", "version", v)
	return nil
}

// fallback restores the last known-good bundle, or the fail-closed bootstrap if there is none.
func (a *Agent) fallback(ctx context.Context, st *State, failed string) {
	if st.LastGood != "" && st.LastGood != failed {
		if err := a.apply(ctx, st.LastGood); err == nil {
			st.Current = st.LastGood
			st.record(st.LastGood, "rolled_back", "after failure of "+failed)
			a.Logger.Warn("rolled back", "to", st.LastGood, "failed", failed)
			return
		}
	}
	if err := a.load(ctx, BootstrapCaddyfile()); err != nil {
		a.Logger.Error("could not load bootstrap configuration", "err", err)
	}
	st.Current = ""
	st.record("bootstrap", "rolled_back", "no usable bundle after failure of "+failed)
	a.Logger.Warn("fell back to fail-closed bootstrap", "failed", failed)
}

// release copies a verified inbox bundle to releases/<v> and verifies the copy.
func (a *Agent) release(v string) error {
	dst := a.path("releases", v)
	if _, err := os.Stat(dst); err == nil {
		return fmt.Errorf("release %s already exists", v)
	}
	tmp := dst + ".tmp"
	_ = os.RemoveAll(tmp)
	if err := copyDir(a.path("inbox", v), tmp); err != nil {
		return fmt.Errorf("copy release: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("publish release: %w", err)
	}
	return nil
}

// apply verifies releases/<v> again (drift detection), loads it and runs its probes.
func (a *Agent) apply(ctx context.Context, v string) error {
	dir := a.path("releases", v)
	m, err := bundle.Verify(dir, a.PublicKey)
	if err != nil {
		return err
	}
	cfg, err := os.ReadFile(filepath.Join(dir, m.Entry))
	if err != nil {
		return fmt.Errorf("read entry: %w", err)
	}
	if err := a.load(ctx, cfg); err != nil {
		return err
	}
	return a.runProbes(ctx, m.Probes)
}

func (a *Agent) load(ctx context.Context, caddyfile []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/load", bytes.NewReader(caddyfile))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/caddyfile")
	resp, err := a.Admin.Do(req)
	if err != nil {
		return fmt.Errorf("admin load: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("admin load: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (a *Agent) adminGet(ctx context.Context, p string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+p, nil)
	if err != nil {
		return "", err
	}
	resp, err := a.Admin.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("admin GET %s: status %d", p, resp.StatusCode)
	}
	return string(b), nil
}

func (a *Agent) runProbes(ctx context.Context, probes []bundle.Probe) error {
	deadline := time.Now().Add(a.ProbeTimeout)
	for _, p := range probes {
		var last error
		for {
			last = a.probeOnce(ctx, p)
			if last == nil || time.Now().After(deadline) {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		if last != nil {
			return fmt.Errorf("probe %s: %w", p.Name, last)
		}
	}
	return nil
}

func (a *Agent) probeOnce(ctx context.Context, p bundle.Probe) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.ProbeAddr+p.Path, nil)
	if err != nil {
		return err
	}
	req.Host = p.Host
	req.Header.Set("User-Agent", "waf-agent-probe")
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if host, _, err := net.SplitHostPort(info.Conn.LocalAddr().String()); err == nil {
			a.srcMu.Lock()
			a.probeSource = host
			a.srcMu.Unlock()
		}
	}}))
	tr := a.probe.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = p.Host
	c := *a.probe
	c.Transport = tr
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	switch {
	case p.ExpectNot5xx && resp.StatusCode < 500:
		return nil
	case slices.Contains(p.Expect, resp.StatusCode):
		return nil
	}
	return fmt.Errorf("status %d, want %v (not5xx=%v)", resp.StatusCode, p.Expect, p.ExpectNot5xx)
}

func (a *Agent) moveToRejected(v string) {
	src := a.path("inbox", v)
	dst := a.path("rejected", fmt.Sprintf("%s-%d", filepath.Base(v), time.Now().Unix()))
	if err := os.Rename(src, dst); err != nil {
		a.Logger.Error("move to rejected", "version", v, "err", err)
		_ = os.RemoveAll(src)
	}
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", rel)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}
