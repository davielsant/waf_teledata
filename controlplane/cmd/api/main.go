// api serves the dashboard (Phase 3): the JSON API under /api/ and the built web UI.
//
//	api serve                                   (default)
//	api create-admin -org teledata -email a@b   first administrator; prints a one-time password
//
// Configuration (environment; secrets as files):
//
//	DATABASE_URL, DB_PASSWORD_FILE      PostgreSQL as waf_api
//	MFA_KEY_FILE                        32-byte hex key encrypting TOTP secrets
//	SIGNING_KEY_FILE                    Ed25519 bundle signing key (hex); without it publishing is disabled
//	BUNDLES_DIR                         shared bundles volume (inbox/ written, state.json read)
//	RULES_DIR, STATIC_DIR               own rule files; built web UI
//	ACME_EMAIL, ACME_CA, ACME_CA_ROOT_FILE  ACME settings put into every bundle
//	LISTEN (default :8443), TLS_CERT_FILE/TLS_KEY_FILE (optional), SECURE_COOKIES=true behind TLS
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/davielsant/waf_teledata/controlplane/api"
	"github.com/davielsant/waf_teledata/controlplane/audit"
	"github.com/davielsant/waf_teledata/controlplane/authn"
	"github.com/davielsant/waf_teledata/controlplane/intel"
	"github.com/davielsant/waf_teledata/dataplane/bundle"
	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cmd, args := "serve", os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(logger)
	case "create-admin":
		err = createAdmin(args)
	case "health":
		err = health()
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		logger.Error("api", "err", err)
		os.Exit(1)
	}
}

func readSecret(env string) (string, error) {
	f := os.Getenv(env)
	if f == "" {
		return "", nil
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return "", fmt.Errorf("%s: %w", env, err)
	}
	return strings.TrimSpace(string(b)), nil
}

func pool(ctx context.Context) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		return nil, fmt.Errorf("DATABASE_URL: %w", err)
	}
	pw, err := readSecret("DB_PASSWORD_FILE")
	if err != nil {
		return nil, err
	}
	if pw != "" {
		cfg.ConnConfig.Password = pw
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}

func serve(logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	p, err := pool(ctx)
	if err != nil {
		return err
	}
	defer p.Close()
	mfaKey, err := readSecret("MFA_KEY_FILE")
	if err != nil {
		return err
	}
	sealer, err := authn.NewSealer(mfaKey)
	if err != nil {
		return err
	}
	s := &api.Server{Pool: p, Sealer: sealer, Logger: logger, BundlesDir: os.Getenv("BUNDLES_DIR"), RulesDir: os.Getenv("RULES_DIR"),
		StaticDir: os.Getenv("STATIC_DIR"), SecureCookies: os.Getenv("SECURE_COOKIES") == "true",
		SpoolDir: os.Getenv("SPOOL_DIR"), ControlOnly: os.Getenv("CONTROL_ONLY") == "true",
		ACME:      sitecfg.ACME{Email: os.Getenv("ACME_EMAIL"), CA: os.Getenv("ACME_CA")},
		IntelURLs: &intel.Fetcher{AllowPrivate: os.Getenv("INTEL_ALLOW_PRIVATE") == "true", AllowHTTP: os.Getenv("INTEL_ALLOW_HTTP") == "true"}}
	if f := os.Getenv("SIGNING_KEY_FILE"); f != "" {
		if s.SigningKey, err = bundle.ReadPrivateKey(f); err != nil {
			return err
		}
	}
	if f := os.Getenv("ACME_CA_ROOT_FILE"); f != "" {
		if s.ACMECARoot, err = os.ReadFile(f); err != nil {
			return fmt.Errorf("ACME_CA_ROOT_FILE: %w", err)
		}
	}
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = ":8443"
	}
	// Security keys (ADR-0020): the relying party is the dashboard's host name as the browser sees
	// it; "localhost" matches the SSH-tunnel access (L-027). WEBAUTHN_RP_ID=off disables them.
	if rp := os.Getenv("WEBAUTHN_RP_ID"); rp != "off" {
		if rp == "" {
			rp = "localhost"
		}
		var origins []string
		for _, o := range strings.Split(os.Getenv("WEBAUTHN_ORIGINS"), ",") {
			if o = strings.TrimSpace(o); o != "" {
				origins = append(origins, o)
			}
		}
		if len(origins) == 0 {
			_, port, _ := strings.Cut(addr, ":")
			origins = []string{"http://" + rp + ":" + port}
		}
		if s.WebAuthn, err = api.NewWebAuthn(rp, origins); err != nil {
			return fmt.Errorf("WEBAUTHN_RP_ID / WEBAUTHN_ORIGINS: %w", err)
		}
	}
	srv := &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	for _, p := range strings.Split(os.Getenv("TRUSTED_PROXIES"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			s.TrustedProxies = append(s.TrustedProxies, p)
		}
	}
	if s.SigningKey != nil && s.BundlesDir != "" {
		go s.RunIntelPublisher(ctx, time.Minute)
		go s.RunRuleMonitor(ctx, time.Minute)
		go s.RunResponseEngine(ctx, time.Minute)
	}
	logger.Info("api listening", "addr", addr, "tls", os.Getenv("TLS_CERT_FILE") != "", "publishing", s.SigningKey != nil)
	if cert := os.Getenv("TLS_CERT_FILE"); cert != "" {
		err = srv.ListenAndServeTLS(cert, os.Getenv("TLS_KEY_FILE"))
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// health is the container health check (distroless: no curl).
func health() error {
	addr := os.Getenv("LISTEN")
	if addr == "" || strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
		if addr == "127.0.0.1" {
			addr = "127.0.0.1:8443"
		}
	}
	scheme := "http"
	if os.Getenv("TLS_CERT_FILE") != "" {
		scheme = "https"
	}
	c := &http.Client{Timeout: 3 * time.Second}
	if scheme == "https" {
		c.Transport = &http.Transport{TLSClientConfig: insecureLocal()}
	}
	resp, err := c.Get(scheme + "://" + addr + "/api/auth/me")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func createAdmin(args []string) error {
	fs := flag.NewFlagSet("create-admin", flag.ExitOnError)
	org := fs.String("org", "teledata", "organization slug")
	email := fs.String("email", "", "administrator email")
	name := fs.String("name", "", "display name")
	_ = fs.Parse(args)
	addr := strings.ToLower(strings.TrimSpace(*email))
	if addr == "" {
		return errors.New("-email is required")
	}
	ctx := context.Background()
	p, err := pool(ctx)
	if err != nil {
		return err
	}
	defer p.Close()
	var orgID string
	if err := p.QueryRow(ctx, `SELECT id::text FROM organizations WHERE slug = $1`, *org).Scan(&orgID); err != nil {
		return fmt.Errorf("organization %q: %w", *org, err)
	}
	temp, err := authn.Token(12)
	if err != nil {
		return err
	}
	hash, err := authn.HashPassword(temp)
	if err != nil {
		return err
	}
	err = pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgID); err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO users (org_id, email, display_name, password_hash) VALUES ($1,$2,$3,$4) RETURNING id::text`,
			orgID, addr, *name, hash).Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_roles (org_id, user_id, role) VALUES ($1,$2,'admin')`, orgID, id); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Record{OrgID: orgID, ActorType: "system", ActorEmail: "create-admin",
			Action: "user.create", ObjectType: "user", ObjectID: id, Detail: map[string]any{"email": addr, "roles": "admin"}})
	})
	if err != nil {
		return err
	}
	fmt.Printf("administrator %s created in %s\ntemporary password (shown once, must be changed at first login): %s\n", addr, *org, temp)
	return nil
}
