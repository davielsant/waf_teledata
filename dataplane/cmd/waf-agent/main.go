// waf-agent applies signed configuration bundles to the local proxy (ADR-0003).
//
//	waf-agent run     reconcile every -interval (default)
//	waf-agent health  exit 0 if the agent loop ran recently (container health check)
//	waf-agent status  print state.json
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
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
	a := &agent.Agent{Dir: *dir, PublicKey: pub, Admin: agent.NewAdminClient(*socket), ProbeAddr: *probeAddr, Logger: logger}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger.Info("waf-agent started", "bundles", *dir, "interval", interval.String())
	t := time.NewTicker(*interval)
	defer t.Stop()
	for {
		if err := a.Step(ctx); err != nil {
			logger.Error("reconcile", "err", err)
		} else if err := os.WriteFile(aliveFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o644); err != nil {
			logger.Error("alive file", "err", err)
		}
		select {
		case <-ctx.Done():
			logger.Info("waf-agent stopping")
			return
		case <-t.C:
		}
	}
}
