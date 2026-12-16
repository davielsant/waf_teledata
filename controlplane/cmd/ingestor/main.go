// ingestor drains the data plane's security-event spool into PostgreSQL (ADR-0005).
//
//	ingestor run      loop every -interval (default)
//	ingestor health   exit 0 if the loop completed recently
//
// Connection: DATABASE_URL without password, plus DB_PASSWORD_FILE (Docker secret).
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/davielsant/waf_teledata/controlplane/ingest"
)

const aliveFile = "/tmp/ingestor.alive"

func main() {
	fs := flag.NewFlagSet("ingestor", flag.ExitOnError)
	spool := fs.String("spool", "/spool", "spool directory")
	interval := fs.Duration("interval", 2*time.Second, "poll interval")
	defaultOrg := fs.String("default-org", "00000000-0000-0000-0000-000000000001", "organization for unregistered sites")
	cmd, args := "run", os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if cmd == "health" {
		fi, err := os.Stat(aliveFile)
		if err != nil || time.Since(fi.ModTime()) > 10**interval+30*time.Second {
			fmt.Fprintln(os.Stderr, "ingestor loop not completing")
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
	in := &ingest.Ingestor{Pool: pool, SpoolDir: *spool, DefaultOrg: *defaultOrg, Logger: logger}
	if v := os.Getenv("EVENT_RETENTION_DAYS"); v != "" {
		d, err := strconv.Atoi(v)
		if err != nil || d < 7 || d > 3650 {
			logger.Error("EVENT_RETENTION_DAYS must be 7-3650", "value", v)
			os.Exit(2)
		}
		in.RetentionDays = d
	}
	logger.Info("ingestor started", "spool", *spool)
	backoff := *interval
	for {
		st, err := in.Step(ctx)
		switch {
		case err != nil:
			logger.Error("ingest pass failed, files kept", "err", err, "retry_in", backoff.String())
			backoff = min(backoff*2, time.Minute)
		default:
			backoff = *interval
			if st.Files > 0 {
				logger.Info("ingested", "files", st.Files, "events", st.Events, "usage", st.Usage, "malformed", st.Malformed, "quarantined", st.Quarantined)
			}
			if err := os.WriteFile(aliveFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o644); err != nil {
				logger.Error("alive file", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}
