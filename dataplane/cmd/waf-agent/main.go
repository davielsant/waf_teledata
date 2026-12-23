// waf-agent applies signed configuration bundles to the local proxy (ADR-0003).
//
//	waf-agent run     reconcile every -interval (default)
//	waf-agent health  exit 0 if the agent loop ran recently (container health check)
//	waf-agent status  print state.json
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/agent"
	"github.com/davielsant/waf_teledata/dataplane/bundle"
)

const aliveFile = "/tmp/waf-agent.alive"

func main() {
	fs := flag.NewFlagSet("waf-agent", flag.ExitOnError)
	dir := fs.String("bundles", "/bundles", "bundles directory")
	pubFile := fs.String("pubkey", "/keys/bundle.pub", "Ed25519 public key (hex)")
	socket := fs.String("admin-socket", "/run/caddy/admin.sock", "Caddy admin Unix socket")
	probeAddr := fs.String("probe-addr", "waf-proxy:443", "proxy HTTPS address for synthetic probes")
	interval := fs.Duration("interval", 5*time.Second, "reconciliation interval")
	cmd := "run"
	args := os.Args[1:]
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	switch cmd {
	case "health":
		fi, err := os.Stat(aliveFile)
		if err != nil || time.Since(fi.ModTime()) > 3**interval+30*time.Second {
			fmt.Fprintln(os.Stderr, "agent loop not running")
			os.Exit(1)
		}
		return
	case "status":
		a := &agent.Agent{Dir: *dir}
		st, err := a.LoadState()
		if err != nil {
			logger.Error("status", "err", err)
			os.Exit(1)
		}
		fmt.Printf("current=%s last_good=%s events=%d\n", st.Current, st.LastGood, len(st.History))
		return
	case "run":
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		os.Exit(2)
	}

	pub, err := bundle.ReadPublicKey(*pubFile)
	if err != nil {
		logger.Error("public key", "err", err)
		os.Exit(1)
	}
	a := &agent.Agent{Dir: *dir, PublicKey: pub, Admin: agent.NewAdminClient(*socket), ProbeAddr: *probeAddr, Logger: logger,
		BootDir: filepath.Dir(*socket)}
	// Pull mode (ADR-0015): CONTROL_URL and NODE_TOKEN_FILE make this node fetch its bundles and
	// report its state; without them it uses the shared bundles volume (single host).
	if u := os.Getenv("CONTROL_URL"); u != "" {
		tok, err := os.ReadFile(os.Getenv("NODE_TOKEN_FILE"))
		if err != nil || len(strings.TrimSpace(string(tok))) < 32 {
			logger.Error("pull mode needs NODE_TOKEN_FILE with the node token", "err", err)
			os.Exit(1)
		}
		// CONTROL_STATE_ONLY=true: bundles still come from the shared volume (the control plane's
		// host); only behaviour state and status go through the API (Phase 10 stage 4).
		a.Puller = &agent.Puller{URL: u, Token: strings.TrimSpace(string(tok)), StateOnly: os.Getenv("CONTROL_STATE_ONLY") == "true"}
		// CONTROL_CA_FILE: the control plane's private CA (PEM) for an https CONTROL_URL.
		if caFile := os.Getenv("CONTROL_CA_FILE"); caFile != "" {
			pem, err := os.ReadFile(caFile)
			pool := x509.NewCertPool()
			if err != nil || !pool.AppendCertsFromPEM(pem) {
				logger.Error("CONTROL_CA_FILE has no usable certificate", "err", err)
				os.Exit(1)
			}
			a.Puller.Client = &http.Client{Timeout: 60 * time.Second,
				Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
		}
		logger.Info("pull mode", "control", u, "state_only", a.Puller.StateOnly)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Shared behaviour state (ADR-0018): exchanged more often than bundles are checked.
	if a.StateDir = os.Getenv("WAF_STATE_DIR"); a.StateDir != "" && a.Puller != nil {
		go func() {
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			failing := false
			for {
				err := a.SyncState(ctx)
				if err != nil && !failing {
					logger.Warn("behaviour state exchange failed; the proxy enforces with its own state", "err", err)
				} else if err == nil && failing {
					logger.Info("behaviour state exchange restored")
				}
				failing = err != nil
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	// Event upload (ADR-0020): a pull-mode node sends its spool to the control plane.
	if a.SpoolDir = os.Getenv("SPOOL_DIR"); a.SpoolDir != "" && a.Puller != nil && !a.Puller.StateOnly {
		go func() {
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			failing := false
			for {
				n, err := a.UploadEvents(ctx)
				if err != nil && !failing {
					logger.Warn("event upload failed; events stay in the local spool", "err", err)
				} else if err == nil && failing {
					logger.Info("event upload restored", "files", n)
				}
				failing = err != nil
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	}
	logger.Info("waf-agent started", "bundles", *dir, "interval", interval.String())
	t := time.NewTicker(*interval)
	defer t.Stop()
	for {
		a.Pull(ctx)
		if err := a.Step(ctx); err != nil {
			logger.Error("reconcile", "err", err)
		} else if err := os.WriteFile(aliveFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o644); err != nil {
			logger.Error("alive file", "err", err)
		}
		a.Report(ctx)
		select {
		case <-ctx.Done():
			logger.Info("waf-agent stopping")
			return
		case <-t.C:
		}
	}
}
