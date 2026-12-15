// intel-worker refreshes threat-intelligence feeds into PostgreSQL (ADR-0011). It needs Internet
// egress and the waf_intel role only: no signing key, no tenant data. Snapshots are built and signed
// by the API, which holds the key.
//
//	intel-worker run      loop every -interval (default)
//	intel-worker health   exit 0 if the loop completed recently
//
// Connection: DATABASE_URL without password, plus DB_PASSWORD_FILE (Docker secret).
// Lab only: INTEL_ALLOW_PRIVATE=true and INTEL_ALLOW_HTTP=true for feeds served inside the lab.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/davielsant/waf_teledata/controlplane/intel"
)

const aliveFile = "/tmp/intel-worker.alive"

func main() {
	fs := flag.NewFlagSet("intel-worker", flag.ExitOnError)
	interval := fs.Duration("interval", 30*time.Second, "how often due sources are checked")
	cmd, args := "run", os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if cmd == "health" {
		fi, err := os.Stat(aliveFile)
		if err != nil || time.Since(fi.ModTime()) > 4**interval+5*time.Minute {
			fmt.Fprintln(os.Stderr, "intel-worker loop not completing")
			os.Exit(1)
		}
		return
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		logger.Error("DATABASE_URL", "err", err)
		os.Exit(1)
	}
	if f := os.Getenv("DB_PASSWORD_FILE"); f != "" {
		pw, err := os.ReadFile(f)
		if err != nil {
			logger.Error("DB_PASSWORD_FILE", "err", err)
			os.Exit(1)
		}
		cfg.ConnConfig.Password = strings.TrimSpace(string(pw))
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		logger.Error("connect", "err", err)
		os.Exit(1)
	}
	defer pool.Close()
	f := &intel.Fetcher{AllowPrivate: os.Getenv("INTEL_ALLOW_PRIVATE") == "true", AllowHTTP: os.Getenv("INTEL_ALLOW_HTTP") == "true"}
	if f.AllowPrivate || f.AllowHTTP {
		logger.Warn("lab settings: feeds from private addresses or plain HTTP allowed", "private", f.AllowPrivate, "http", f.AllowHTTP)
	}
	w := &intel.Worker{Pool: pool, Fetcher: f, Logger: logger}
	logger.Info("intel-worker started", "interval", interval.String())
	for {
		if err := w.Step(ctx); err != nil {
			logger.Error("intel pass failed", "err", err)
		} else if err := os.WriteFile(aliveFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o644); err != nil {
			logger.Error("alive file", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(*interval):
		}
	}
}
