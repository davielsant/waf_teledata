package agent

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
)

// Pull mode (Phase 9, ADR-0015): a node that does not share the control plane's bundles volume
// asks the API for the latest bundle and intel versions, downloads the signed archives it lacks
// into its own inbox, and reports what it applied. Integrity does not depend on the transport:
// every bundle is verified (Ed25519, file hashes) and probed exactly as a local one. Nothing here
// runs on the request path (ADR-0001).

// Puller talks to the control plane on behalf of one node.
type Puller struct {
	URL    string // control plane base URL, e.g. https://waf-control.internal:8443
	Token  string // node token (enrolled by the platform)
	Client *http.Client
	// StateOnly: the node takes its bundles from a shared volume (the control plane's host) and
	// only exchanges behaviour state and status with the control plane.
	StateOnly bool
}

// Limits on what a download may contain.
const (
	maxArchiveBytes = 128 << 20
	maxArchiveFiles = 20000
)

func (p *Puller) do(ctx context.Context, method, rel string, body io.Reader) (*http.Response, error) {
	var hdr map[string]string
	if body != nil {
		hdr = map[string]string{"Content-Type": "application/json"}
	}
	return p.doWith(ctx, method, rel, body, hdr)
}

// doWith is do with explicit request headers.
func (p *Puller) doWith(ctx context.Context, method, rel string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(p.URL, "/")+rel, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	c := p.Client
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	return c.Do(req)
}

// latest returns the control plane's newest bundle and intel versions.
func (p *Puller) latest(ctx context.Context) (string, string, error) {
	resp, err := p.do(ctx, http.MethodGet, "/api/node/sync", nil)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("sync: status %d", resp.StatusCode)
	}
	var v struct {
		Bundle string `json:"bundle"`
		Intel  string `json:"intel"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&v); err != nil {
		return "", "", fmt.Errorf("sync: %w", err)
	}
	for _, x := range []string{v.Bundle, v.Intel} {
		if x != "" && !bundle.ValidVersion(x) {
			return "", "", fmt.Errorf("sync: invalid version %q", x)
		}
	}
	return v.Bundle, v.Intel, nil
}

// fetch downloads one archive and extracts it into dst (created; must not exist).
func (p *Puller) fetch(ctx context.Context, kind, version, dst string) error {
	resp, err := p.do(ctx, http.MethodGet, "/api/node/"+kind+"/"+version, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s %s: status %d", kind, version, resp.StatusCode)
	}
	tmp := dst + ".part"
	_ = os.RemoveAll(tmp)
	if err := extract(io.LimitReader(resp.Body, maxArchiveBytes+1), tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("extract %s %s: %w", kind, version, err)
	}
	// The inbox sees a complete directory or nothing.
	return os.Rename(tmp, dst)
}

// extract unpacks regular files only, with clean relative names, within the size limits.
func extract(r io.Reader, dst string) error {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if n >= maxArchiveFiles {
			return fmt.Errorf("too many files")
		}
		if h.Typeflag != tar.TypeReg {
			return fmt.Errorf("entry %q is not a regular file", h.Name)
		}
		c := path.Clean(h.Name)
		if c != h.Name || c == "." || strings.HasPrefix(c, "/") || strings.HasPrefix(c, "../") || c == ".." || strings.Contains(c, `\`) {
			return fmt.Errorf("unsafe entry name %q", h.Name)
		}
		if total += h.Size; total > maxArchiveBytes {
			return fmt.Errorf("archive larger than %d bytes", maxArchiveBytes)
		}
		f := filepath.Join(dst, filepath.FromSlash(c))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(f, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, io.LimitReader(tr, h.Size))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
}

// have reports whether a version is already known locally (applied, waiting or rejected).
func (a *Agent) have(kind, version, current string) bool {
	if version == "" || version <= current {
		return true // versions only grow: older ones are never fetched
	}
	dirs := []string{a.path("inbox", version), a.path("releases", version)}
	rej := a.path("rejected")
	if kind == "intel" {
		dirs = []string{a.path("intel", "inbox", version)}
		rej = a.path("intel", "rejected")
	}
	for _, d := range dirs {
		if _, err := os.Stat(d); err == nil {
			return true
		}
	}
	matches, _ := filepath.Glob(filepath.Join(rej, version+"*"))
	return len(matches) > 0
}

// Pull fetches what the control plane has and this node lacks; failures are logged, not fatal: the
// node keeps serving its current configuration.
func (a *Agent) Pull(ctx context.Context) {
	if a.Puller == nil || a.Puller.StateOnly {
		return
	}
	bv, iv, err := a.Puller.latest(ctx)
	if err != nil {
		a.Logger.Warn("control plane not reachable; keeping the current configuration", "err", err)
		return
	}
	st, _ := a.LoadState()
	ist, _ := a.LoadIntelState()
	if !a.have("bundles", bv, st.Current) {
		if err := os.MkdirAll(a.path("inbox"), 0o755); err == nil {
			if err := a.Puller.fetch(ctx, "bundles", bv, a.path("inbox", bv)); err != nil {
				a.Logger.Warn("bundle download failed", "version", bv, "err", err)
			} else {
				a.Logger.Info("bundle downloaded", "version", bv)
			}
		}
	}
	if !a.have("intel", iv, ist.Current) {
		if err := os.MkdirAll(a.path("intel", "inbox"), 0o755); err == nil {
			if err := a.Puller.fetch(ctx, "intel", iv, a.path("intel", "inbox", iv)); err != nil {
				a.Logger.Warn("intel download failed", "version", iv, "err", err)
			} else {
				a.Logger.Info("intel snapshot downloaded", "version", iv)
			}
		}
	}
}

// Report sends the node's applied versions to the control plane.
func (a *Agent) Report(ctx context.Context) {
	if a.Puller == nil {
		return
	}
	st, _ := a.LoadState()
	ist, _ := a.LoadIntelState()
	a.srcMu.Lock()
	src := a.probeSource
	a.srcMu.Unlock()
	b, _ := json.Marshal(map[string]string{"current": st.Current, "last_good": st.LastGood, "intel_current": ist.Current,
		"probe_source": src, "agent": "waf-agent"})
	resp, err := a.Puller.do(ctx, http.MethodPost, "/api/node/status", strings.NewReader(string(b)))
	if err != nil {
		a.Logger.Warn("status report failed", "err", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		a.Logger.Warn("status report refused", "status", resp.StatusCode)
	}
}
