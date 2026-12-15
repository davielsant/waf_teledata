// waf-learn is the learning engine (ADR-0007, ADR-0013). It reads security events and writes
// candidate rules for human review; it holds no signing key and no API credentials, so nothing it
// produces can reach the data plane without approval.
//
//	waf-learn run                          loop: scheduled jobs every -interval, queued jobs every -poll (default)
//	waf-learn once -org <uuid>             queue and run one job now, print its summary
//	waf-learn replay -org <uuid> -candidate <id>
//	                                       replay a stored candidate again and compare with its stored metrics
//	waf-learn health                       exit 0 if the loop is alive
//
// Connection: DATABASE_URL without password, plus DB_PASSWORD_FILE (Docker secret).
// Replay files: CRS_DIR, CRS_VERSION, CORAZA_RECOMMENDED, CUSTOM_RULES_DIR, WORK_DIR.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	_ "github.com/davielsant/waf_teledata/dataplane/caddy/rxengine" // WAF_RX_ENGINE=re2, as in the proxy

	"github.com/davielsant/waf_teledata/learning/engine"
	"github.com/davielsant/waf_teledata/learning/replay"
)

const aliveFile = "/tmp/waf-learn.alive"

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func main() {
	fs := flag.NewFlagSet("waf-learn", flag.ExitOnError)
	interval := fs.Duration("interval", time.Hour, "how often a scheduled job is queued per organization")
	poll := fs.Duration("poll", 10*time.Second, "how often queued jobs are looked for")
	org := fs.String("org", "", "organization id (once, replay)")
	candidate := fs.Int64("candidate", 0, "candidate id (replay)")
	cmd, args := "run", os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if v := os.Getenv("LEARN_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute {
			logger.Error("LEARN_INTERVAL must be a duration of at least 1m", "value", v)
			os.Exit(2)
		}
		*interval = d
	}

	if cmd == "health" {
		fi, err := os.Stat(aliveFile)
		if err != nil || time.Since(fi.ModTime()) > 10**poll+30*time.Minute {
			fmt.Fprintln(os.Stderr, "waf-learn loop not alive")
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
	e := &engine.Engine{Pool: pool, Logger: logger, Replay: replay.Env{
		CRSDir: env("CRS_DIR", "/etc/waf/crs"), CRSVersion: env("CRS_VERSION", "unknown"),
		Recommended: env("CORAZA_RECOMMENDED", "/etc/waf/coraza.conf-recommended"),
		CustomRules: env("CUSTOM_RULES_DIR", "/etc/waf/rules"), WorkDir: env("WORK_DIR", os.TempDir())}}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")

	switch cmd {
	case "run":
		logger.Info("waf-learn started", "interval", interval.String(), "rx_engine", env("WAF_RX_ENGINE", "go"), "crs", e.Replay.CRSVersion)
		go func() {
			for {
				_ = os.WriteFile(aliveFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o644)
				select {
				case <-ctx.Done():
					return
				case <-time.After(*poll):
				}
			}
		}()
		e.Loop(ctx, *interval, *poll)
	case "once":
		if *org == "" {
			logger.Error("once needs -org")
			os.Exit(2)
		}
		var job int64
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", *org); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `INSERT INTO learning_jobs (org_id, kind, state, started_at) VALUES ($1, 'manual', 'running', now()) RETURNING id`, *org).Scan(&job)
		})
		if err != nil {
			logger.Error("create job", "err", err)
			os.Exit(1)
		}
		sum, runErr := e.Run(ctx, *org, job)
		if err := e.Finish(ctx, *org, job, sum, runErr); err != nil {
			logger.Error("finish job", "err", err)
		}
		_ = out.Encode(map[string]any{"job": job, "summary": sum, "error": fmt.Sprint(runErr)})
		if runErr != nil {
			os.Exit(1)
		}
	case "replay":
		if *org == "" || *candidate == 0 {
			logger.Error("replay needs -org and -candidate")
			os.Exit(2)
		}
		stored, again, err := e.Reproduce(ctx, *org, *candidate)
		if err != nil {
			logger.Error("replay", "err", err)
			os.Exit(1)
		}
		a, b := engine.Comparable(stored.Metrics), engine.Comparable(again)
		same := reflect.DeepEqual(a, b)
		_ = out.Encode(map[string]any{"candidate": stored.ID, "identical": same, "stored": a, "replayed": b, "replayed_cost_measured": again.CostMeasured})
		if !same {
			os.Exit(3)
		}
	default:
		logger.Error("unknown command", "cmd", cmd)
		os.Exit(2)
	}
}
