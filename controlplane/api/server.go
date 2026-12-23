// Package api is the dashboard's HTTP API (Phase 3). Every request that touches tenant data runs in
// a transaction with app.org_id taken from the authenticated session (RLS forced on every table),
// every privileged action is written to the hash-chained audit log in the same transaction, and every
// state-changing request needs the session's CSRF token.
package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/davielsant/waf_teledata/controlplane/authn"
	"github.com/davielsant/waf_teledata/controlplane/intel"
	"github.com/davielsant/waf_teledata/dataplane/agent"
	"github.com/davielsant/waf_teledata/dataplane/behavior"
	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
)

// Session lifetimes.
const (
	IdleTimeout     = 30 * time.Minute
	AbsoluteTimeout = 12 * time.Hour
	MaxFailures     = 5
	LockDuration    = 15 * time.Minute
	maxBody         = 1 << 20
)

// Server holds the API dependencies.
type Server struct {
	Pool           *pgxpool.Pool
	Sealer         *authn.Sealer
	Logger         *slog.Logger
	BundlesDir     string // shared bundles volume: inbox/ is written, state.json is read
	SpoolDir       string // ingestor spool: pull-mode nodes upload their events into it (ADR-0020)
	ControlOnly    bool   // no waf-agent on this host (control-only layout): bundles are only archived for nodes
	SigningKey     ed25519.PrivateKey
	ACME           sitecfg.ACME
	ACMECARoot     []byte
	RulesDir       string         // own rule files shipped in every bundle
	StaticDir      string         // built SPA (web/dist)
	SecureCookies  bool           // true behind TLS: __Host- prefix and Secure flag
	TrustedProxies []string       // node-wide CDN / load-balancer ranges rendered into every bundle
	IntelURLs      *intel.Fetcher // URL policy for feed sources added in the dashboard (lab: private/http allowed)
	Now            func() time.Time

	states nodeStates
	// WebAuthn is the relying party for security keys (ADR-0020); nil disables them.
	WebAuthn *webauthn.WebAuthn
	pubMu    sync.Mutex
	intelMu  sync.Mutex
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) cookieName() string {
	if s.SecureCookies {
		return "__Host-waf_session"
	}
	return "waf_session"
}

// Handler returns the routed handler with security middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Authentication (no permission needed beyond the stated session state).
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.Handle("GET /api/auth/me", s.auth(stagePreMFA, "", s.handleMe))
	mux.Handle("POST /api/auth/mfa/enroll", s.auth(stagePreMFA, "", s.handleMFAEnroll))
	mux.Handle("POST /api/auth/mfa/verify", s.auth(stagePreMFA, "", s.handleMFAVerify))
	mux.Handle("POST /api/auth/logout", s.auth(stagePreMFA, "", s.handleLogout))
	mux.Handle("POST /api/auth/password", s.auth(stagePasswordChange, "", s.handlePassword))
	mux.Handle("POST /api/auth/webauthn/register/begin", s.auth(stagePreMFA, "", s.handleWebAuthnRegisterBegin))
	mux.Handle("POST /api/auth/webauthn/register/finish", s.auth(stagePreMFA, "", s.handleWebAuthnRegisterFinish))
	mux.Handle("POST /api/auth/webauthn/login/begin", s.auth(stagePreMFA, "", s.handleWebAuthnLoginBegin))
	mux.Handle("POST /api/auth/webauthn/login/finish", s.auth(stagePreMFA, "", s.handleWebAuthnLoginFinish))
	mux.Handle("GET /api/auth/webauthn/keys", s.auth(stageFull, "", s.handleWebAuthnList))
	mux.Handle("DELETE /api/auth/webauthn/keys/{id}", s.auth(stageFull, "", s.handleWebAuthnDelete))
	// Resources.
	mux.Handle("GET /api/overview", s.auth(stageFull, PermOverviewRead, s.handleOverview))
	mux.Handle("GET /api/events", s.auth(stageFull, PermEventsRead, s.handleEvents))
	mux.Handle("GET /api/sites", s.auth(stageFull, PermSitesRead, s.handleSitesList))
	mux.Handle("POST /api/sites", s.auth(stageFull, PermSitesWrite, s.handleSiteCreate))
	mux.Handle("POST /api/openapi/check", s.auth(stageFull, PermSitesWrite, s.handleOpenAPICheck))
	mux.Handle("PUT /api/sites/{name}", s.auth(stageFull, PermSitesWrite, s.handleSiteUpdate))
	mux.Handle("DELETE /api/sites/{name}", s.auth(stageFull, PermSitesWrite, s.handleSiteDelete))
	mux.Handle("POST /api/publish", s.auth(stageFull, PermPublish, s.handlePublish))
	mux.Handle("GET /api/bundle/status", s.auth(stageFull, PermSitesRead, s.handleBundleStatus))
	mux.Handle("GET /api/users", s.auth(stageFull, PermUsersManage, s.handleUsersList))
	mux.Handle("POST /api/users", s.auth(stageFull, PermUsersManage, s.handleUserCreate))
	mux.Handle("PUT /api/users/{id}", s.auth(stageFull, PermUsersManage, s.handleUserUpdate))
	mux.Handle("POST /api/users/{id}/reset", s.auth(stageFull, PermUsersManage, s.handleUserReset))
	mux.Handle("GET /api/audit", s.auth(stageFull, PermAuditRead, s.handleAuditList))
	mux.Handle("GET /api/audit/verify", s.auth(stageFull, PermAuditRead, s.handleAuditVerify))
	mux.Handle("GET /api/intel/status", s.auth(stageFull, PermIntelRead, s.handleIntelStatus))
	mux.Handle("GET /api/intel/lookup", s.auth(stageFull, PermIntelRead, s.handleIntelLookup))
	mux.Handle("GET /api/intel/entries", s.auth(stageFull, PermIntelRead, s.handleIntelEntries))
	mux.Handle("POST /api/intel/entries", s.auth(stageFull, PermIntelManage, s.handleIntelEntryAdd))
	mux.Handle("DELETE /api/intel/entries/{id}", s.auth(stageFull, PermIntelManage, s.handleIntelEntryRemove))
	mux.Handle("POST /api/intel/publish", s.auth(stageFull, PermIntelManage, s.handleIntelPublish))
	mux.Handle("POST /api/intel/sources", s.auth(stageFull, PermIntelSources, s.handleIntelSourceCreate))
	mux.Handle("PUT /api/intel/sources/{name}", s.auth(stageFull, PermIntelSources, s.handleIntelSourceUpdate))
	mux.Handle("POST /api/events/{id}/false-positive", s.auth(stageFull, PermEventsReport, s.handleFalsePositive))
	mux.Handle("GET /api/learning/status", s.auth(stageFull, PermLearningRead, s.handleLearningStatus))
	mux.Handle("POST /api/learning/jobs", s.auth(stageFull, PermLearningRun, s.handleLearningJob))
	mux.Handle("PUT /api/learning/settings", s.auth(stageFull, PermLearningSettings, s.handleLearningSettings))
	mux.Handle("GET /api/learning/candidates", s.auth(stageFull, PermLearningRead, s.handleCandidates))
	mux.Handle("GET /api/learning/candidates/{id}", s.auth(stageFull, PermLearningRead, s.handleCandidate))
	mux.Handle("POST /api/learning/candidates/{id}/decision", s.auth(stageFull, PermRulesApprove, s.handleCandidateDecision))
	mux.Handle("GET /api/learning/rules", s.auth(stageFull, PermLearningRead, s.handleRules))
	mux.Handle("POST /api/learning/rules/{id}/rollback", s.auth(stageFull, PermRulesApprove, s.handleRuleRollback))
	mux.Handle("POST /api/learning/rules/{id}/promote", s.auth(stageFull, PermRulesApprove, s.handleRulePromote))
	mux.Handle("GET /api/response/status", s.auth(stageFull, PermResponseRead, s.handleResponseStatus))
	mux.Handle("PUT /api/response/settings", s.auth(stageFull, PermResponseSettings, s.handleResponseSettings))
	mux.Handle("POST /api/response/run", s.auth(stageFull, PermResponseManage, s.handleResponseRun))
	mux.Handle("POST /api/response/actions/{id}/{verb}", s.auth(stageFull, PermResponseManage, s.handleResponseDecision))
	mux.Handle("GET /api/usage", s.auth(stageFull, PermUsageRead, s.handleUsage))
	// Platform administration (provider organization only, ADR-0015).
	mux.Handle("GET /api/platform/orgs", s.auth(stageFull, PermPlatformOrgs, s.handlePlatformOrgs))
	mux.Handle("POST /api/platform/orgs", s.auth(stageFull, PermPlatformOrgs, s.handlePlatformOrgCreate))
	mux.Handle("PUT /api/platform/orgs/{id}", s.auth(stageFull, PermPlatformOrgs, s.handlePlatformOrgUpdate))
	mux.Handle("POST /api/platform/orgs/{id}/admins", s.auth(stageFull, PermPlatformOrgs, s.handlePlatformOrgAdmin))
	mux.Handle("PUT /api/platform/orgs/{id}/limits", s.auth(stageFull, PermPlatformOrgs, s.handlePlatformOrgLimits))
	mux.Handle("PUT /api/platform/orgs/{id}/pool", s.auth(stageFull, PermPlatformOrgs, s.handlePlatformOrgPool))
	mux.Handle("GET /api/platform/usage", s.auth(stageFull, PermPlatformUsage, s.handlePlatformUsage))
	mux.Handle("GET /api/platform/nodes", s.auth(stageFull, PermPlatformNodes, s.handleNodes))
	mux.Handle("POST /api/platform/nodes", s.auth(stageFull, PermPlatformNodes, s.handleNodeCreate))
	mux.Handle("POST /api/platform/nodes/{id}/disable", s.auth(stageFull, PermPlatformNodes, s.handleNodeDisable))
	mux.Handle("PUT /api/platform/nodes/{id}/pool", s.auth(stageFull, PermPlatformNodes, s.handleNodePool))
	// Data-plane nodes in pull mode: bearer token, no session (ADR-0015).
	mux.Handle("GET /api/node/sync", s.nodeAuth(s.handleNodeSync))
	mux.Handle("GET /api/node/bundles/{version}", s.nodeAuth(s.nodeDownload("bundles")))
	mux.Handle("GET /api/node/intel/{version}", s.nodeAuth(s.nodeDownload("intel")))
	mux.Handle("POST /api/node/status", s.nodeAuth(s.handleNodeStatus))
	mux.Handle("POST /api/node/events", s.nodeAuth(s.handleNodeEvents))
	mux.Handle("POST /api/node/state", s.nodeAuth(s.handleNodeState))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "not found") })
	mux.HandleFunc("/", s.handleStatic)
	return s.securityHeaders(mux)
}

// securityHeaders applies to every response. The CSP forbids inline scripts and any foreign origin,
// so injected markup cannot execute even if it reached the page (XSS defence in depth).
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
			"connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Embedder-Policy", "require-corp") // every resource is same-origin
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		if s.SecureCookies {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		limit := int64(maxBody)
		switch r.URL.Path {
		case "/api/node/state":
			limit = behavior.MaxStateBytes // a node's behaviour state report (ADR-0018)
		case "/api/node/events":
			limit = agent.MaxEventUpload // a node's spool file, compressed (ADR-0020)
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.StaticDir == "" {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	p := filepath.Clean("/" + r.URL.Path)
	full := filepath.Join(s.StaticDir, filepath.FromSlash(p))
	if fi, err := os.Stat(full); err != nil || fi.IsDir() {
		full = filepath.Join(s.StaticDir, "index.html") // SPA fallback
	}
	http.ServeFile(w, r, full)
}

// withOrg runs fn in a transaction scoped to orgID for RLS.
func (s *Server) withOrg(ctx context.Context, orgID string, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.org_id', $1, true)", orgID); err != nil {
			return err
		}
		return fn(tx)
	})
}

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func errf(status int, format string, a ...any) error {
	return &apiError{status: status, msg: fmt.Sprintf(format, a...)}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // encoding/json escapes <, > and & (no HTML injection)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// fail maps an error to a response; unexpected errors are logged and hidden from the client.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	if errors.As(err, &ae) {
		writeErr(w, ae.status, ae.msg)
		return
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	s.Logger.Error("request failed", "path", r.URL.Path, "err", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return errf(http.StatusBadRequest, "invalid JSON body")
	}
	return nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return host
}

// Login attempts per client address (in addition to per-account lockout), counted in PostgreSQL so
// every API instance shares them (ADR-0020, L-029): at most loginAttempts in loginWindow.
const (
	loginAttempts = 30
	loginWindow   = 5 * time.Minute
)

// allowLogin counts one attempt from client and reports whether it is within the limit. Buckets are
// one minute long; buckets older than the window are deleted on the way.
func (s *Server) allowLogin(ctx context.Context, client string, now time.Time) (bool, error) {
	bucket := now.UTC().Truncate(time.Minute)
	var total int
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO login_throttle (client, window_start, attempts) VALUES ($1, $2, 1)
			ON CONFLICT (client, window_start) DO UPDATE SET attempts = login_throttle.attempts + 1`, capStr(client, 64), bucket); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(attempts), 0)::int FROM login_throttle WHERE client = $1 AND window_start > $2`,
			capStr(client, 64), bucket.Add(-loginWindow)).Scan(&total); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM login_throttle WHERE window_start <= $1`, bucket.Add(-loginWindow))
		return err
	})
	return total <= loginAttempts, err
}
