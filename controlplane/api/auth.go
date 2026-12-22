package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/davielsant/waf_teledata/controlplane/audit"
	"github.com/davielsant/waf_teledata/controlplane/authn"
)

// Permissions and the built-in role matrix (doc 05 §2 roles, Stage 1).
const (
	PermOverviewRead = "overview:read"
	PermEventsRead   = "events:read"
	PermSitesRead    = "sites:read"
	PermSitesWrite   = "sites:write"
	PermPublish      = "bundle:publish"
	PermUsersManage  = "users:manage"
	PermAuditRead    = "audit:read"
	PermIntelRead    = "intel:read"
	PermIntelManage  = "intel:manage"  // manual block/allow entries, publication
	PermIntelSources = "intel:sources" // feed sources (URLs, reliability)
	// Continuous learning (ADR-0013).
	PermEventsReport     = "events:report"     // report an event as a false positive
	PermLearningRead     = "learning:read"     // candidates, tests, rules and versions
	PermLearningRun      = "learning:run"      // queue an analysis now
	PermRulesApprove     = "rules:approve"     // approve or reject candidates, roll rules back
	PermLearningSettings = "learning:settings" // two-person rule, automatic rollback threshold
	// Automatic response (ADR-0014).
	PermResponseRead     = "response:read"     // actions and limits
	PermResponseManage   = "response:manage"   // run now, approve, reject, revoke
	PermResponseSettings = "response:settings" // mode and limits
	// Usage and platform administration (ADR-0015). Platform permissions exist only in the provider
	// organization's "platform" role.
	PermUsageRead     = "usage:read"     // the organization's own metered usage
	PermPlatformOrgs  = "platform:orgs"  // create, suspend organizations; create their first admin
	PermPlatformNodes = "platform:nodes" // enrol and disable data-plane nodes
	PermPlatformUsage = "platform:usage" // usage totals of every organization
)

// RolePermissions is the RBAC matrix; tests enumerate it against every route.
var RolePermissions = map[string][]string{
	"admin": {PermOverviewRead, PermEventsRead, PermSitesRead, PermSitesWrite, PermPublish, PermUsersManage, PermAuditRead, PermIntelRead, PermIntelManage,
		PermEventsReport, PermLearningRead, PermLearningRun, PermRulesApprove, PermLearningSettings, PermResponseRead, PermResponseManage, PermResponseSettings,
		PermUsageRead},
	"operator": {PermOverviewRead, PermEventsRead, PermSitesRead, PermSitesWrite, PermPublish, PermIntelRead, PermIntelManage,
		PermEventsReport, PermLearningRead, PermLearningRun, PermRulesApprove, PermResponseRead, PermResponseManage, PermUsageRead},
	"analyst": {PermOverviewRead, PermEventsRead, PermSitesRead, PermIntelRead, PermEventsReport, PermLearningRead, PermResponseRead, PermUsageRead},
	"viewer":  {PermOverviewRead, PermSitesRead},
	// The provider's operators: feeds apply to everyone, so their sources are managed here.
	"platform": {PermIntelRead, PermPlatformOrgs, PermPlatformNodes, PermPlatformUsage, PermIntelSources},
}

// Roles lists the valid role names.
var Roles = []string{"admin", "operator", "analyst", "viewer", "platform"}

func allowed(roles []string, perm string) bool {
	for _, r := range roles {
		if slices.Contains(RolePermissions[r], perm) {
			return true
		}
	}
	return false
}

type stage int

const (
	stagePreMFA         stage = iota // password verified; MFA pending (me, enroll, verify, logout)
	stagePasswordChange              // MFA passed; password change allowed even if it must be changed
	stageFull                        // MFA passed and password not pending
)

// Session is the authenticated request context.
type Session struct {
	TokenHash  []byte
	OrgID      string
	UserID     string
	Email      string
	Roles      []string
	CSRF       string
	MFAPassed  bool
	MFAEnabled bool
	MustChange bool
	IP         string
	UserAgent  string
}

type ctxKey struct{}

func sessionFrom(r *http.Request) *Session { return r.Context().Value(ctxKey{}).(*Session) }

// auth authenticates the session cookie, enforces the session stage, CSRF for state-changing
// methods and the permission, then calls h.
func (s *Server) auth(min stage, perm string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(s.cookieName())
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		sess, err := s.loadSession(r.Context(), c.Value)
		if err != nil {
			s.clearCookie(w)
			writeErr(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		sess.IP, sess.UserAgent = clientIP(r), capStr(r.UserAgent(), 256)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !sameOrigin(r) {
				writeErr(w, http.StatusForbidden, "cross-site request refused")
				return
			}
			tok := r.Header.Get("X-CSRF-Token")
			if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(sess.CSRF)) != 1 {
				writeErr(w, http.StatusForbidden, "missing or invalid CSRF token")
				return
			}
		}
		switch {
		case min >= stagePasswordChange && !sess.MFAPassed:
			writeErr(w, http.StatusForbidden, "multi-factor authentication required")
			return
		case min >= stageFull && sess.MustChange:
			writeErr(w, http.StatusForbidden, "password change required")
			return
		case perm != "" && !allowed(sess.Roles, perm):
			writeErr(w, http.StatusForbidden, "permission denied")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)))
	})
}

// sameOrigin rejects browser requests coming from another site (in addition to the CSRF token).
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		return o == "http://"+r.Host || o == "https://"+r.Host
	}
	return true
}

// Cookie value: "<org uuid>.<random token>". The org part only selects the RLS scope for the lookup;
// the session is found by the SHA-256 of the whole value, so tampering with it finds nothing.
func splitToken(v string) (org string, ok bool) {
	org, _, ok = strings.Cut(v, ".")
	return org, ok && len(org) == 36
}

func (s *Server) loadSession(ctx context.Context, cookie string) (*Session, error) {
	org, ok := splitToken(cookie)
	if !ok {
		return nil, errors.New("malformed session")
	}
	sess := &Session{TokenHash: authn.HashToken(cookie), OrgID: org}
	now := s.now()
	err := s.withOrg(ctx, org, func(tx pgx.Tx) error {
		var created, lastSeen, expires time.Time
		var revoked *time.Time
		var status string
		err := tx.QueryRow(ctx, `SELECT s.user_id::text, s.csrf_token, s.mfa_passed, s.created_at, s.last_seen, s.expires_at, s.revoked_at,
			u.email, u.status, u.mfa_enabled, u.must_change_password
			FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1`, sess.TokenHash).
			Scan(&sess.UserID, &sess.CSRF, &sess.MFAPassed, &created, &lastSeen, &expires, &revoked, &sess.Email, &status, &sess.MFAEnabled, &sess.MustChange)
		if err != nil {
			return err
		}
		if revoked != nil || now.After(expires) || now.Sub(lastSeen) > IdleTimeout || now.Sub(created) > AbsoluteTimeout || status != "active" {
			return errors.New("session expired or revoked")
		}
		rows, err := tx.Query(ctx, `SELECT role FROM user_roles WHERE user_id = $1 ORDER BY role`, sess.UserID)
		if err != nil {
			return err
		}
		sess.Roles, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE sessions SET last_seen = $2 WHERE token_hash = $1`, sess.TokenHash, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return sess, nil
}

func (s *Server) setCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: value, Path: "/", HttpOnly: true,
		Secure: s.SecureCookies, SameSite: http.SameSiteStrictMode, MaxAge: int(AbsoluteTimeout.Seconds())})
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: "", Path: "/", HttpOnly: true,
		Secure: s.SecureCookies, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func (s *Server) record(ctx context.Context, tx pgx.Tx, sess *Session, action, objType, objID string, detail map[string]any) error {
	return audit.Append(ctx, tx, audit.Record{OrgID: sess.OrgID, ActorType: "user", ActorID: sess.UserID, ActorEmail: sess.Email,
		Action: action, ObjectType: objType, ObjectID: objID, Detail: detail, IP: sess.IP, UserAgent: sess.UserAgent})
}

type loginReq struct {
	Org      string `json:"org"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	now := s.now()
	if ok, err := s.allowLogin(r.Context(), ip, now); err != nil {
		s.fail(w, r, err)
		return
	} else if !ok {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts, try again later")
		return
	}
	var req loginReq
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	slug := strings.ToLower(strings.TrimSpace(req.Org))
	if slug == "" {
		slug = "teledata"
	}
	const generic = "invalid organization, email or password"
	var orgID string
	if err := s.Pool.QueryRow(r.Context(), `SELECT id::text FROM organizations WHERE slug = $1 AND status = 'active'`, slug).Scan(&orgID); err != nil {
		authn.VerifyDummy(req.Password)
		writeErr(w, http.StatusUnauthorized, generic)
		return
	}
	var cookie, csrf string
	var mfaEnabled, mustChange, failed bool // failed: commit the counter and audit record, then refuse
	err := s.withOrg(r.Context(), orgID, func(tx pgx.Tx) error {
		var userID, hash, status string
		var failures int
		var locked *time.Time
		err := tx.QueryRow(r.Context(), `SELECT id::text, password_hash, status, failed_logins, locked_until, mfa_enabled, must_change_password
			FROM users WHERE email = $1 FOR UPDATE`, email).Scan(&userID, &hash, &status, &failures, &locked, &mfaEnabled, &mustChange)
		if errors.Is(err, pgx.ErrNoRows) {
			authn.VerifyDummy(req.Password)
			failed = true
			return audit.Append(r.Context(), tx, audit.Record{OrgID: orgID, ActorType: "anonymous", ActorEmail: capStr(email, 254),
				Action: "auth.login.failure", Detail: map[string]any{"reason": "unknown user"}, IP: ip, UserAgent: capStr(r.UserAgent(), 256)})
		}
		if err != nil {
			return err
		}
		sess := &Session{OrgID: orgID, UserID: userID, Email: email, IP: ip, UserAgent: capStr(r.UserAgent(), 256)}
		if locked != nil && now.Before(*locked) {
			authn.VerifyDummy(req.Password)
			failed = true
			return s.record(r.Context(), tx, sess, "auth.login.failure", "user", userID, map[string]any{"reason": "locked"})
		}
		if status != "active" || !authn.VerifyPassword(req.Password, hash) {
			failed = true
			failures++
			var lockUntil *time.Time
			if failures >= MaxFailures {
				t := now.Add(LockDuration)
				lockUntil, failures = &t, 0
			}
			if _, err := tx.Exec(r.Context(), `UPDATE users SET failed_logins = $2, locked_until = $3 WHERE id = $1`, userID, failures, lockUntil); err != nil {
				return err
			}
			reason := map[string]any{"reason": "bad password"}
			if lockUntil != nil {
				reason["locked_until"] = lockUntil.UTC().Format(time.RFC3339)
			}
			return s.record(r.Context(), tx, sess, "auth.login.failure", "user", userID, reason)
		}
		tok, err := authn.Token(32)
		if err != nil {
			return err
		}
		cookie = orgID + "." + tok
		if csrf, err = authn.Token(32); err != nil {
			return err
		}
		// One clock (the application's) for every session timestamp, never the database's now().
		_, err = tx.Exec(r.Context(), `INSERT INTO sessions (token_hash, org_id, user_id, csrf_token, created_at, last_seen, expires_at, ip, user_agent)
			VALUES ($1,$2,$3,$4,$5,$5,$6,$7,$8)`, authn.HashToken(cookie), orgID, userID, csrf, now, now.Add(AbsoluteTimeout), nullIP(ip), sess.UserAgent)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1`, userID); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "auth.password.verified", "user", userID, nil)
	})
	switch {
	case err != nil:
		s.fail(w, r, err)
		return
	case failed:
		writeErr(w, http.StatusUnauthorized, generic)
		return
	}
	s.setCookie(w, cookie)
	writeJSON(w, http.StatusOK, map[string]any{"mfa_enrolled": mfaEnabled, "must_change_password": mustChange, "csrf_token": csrf})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var totp bool
	var keys int
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT u.mfa_enabled AND u.totp_secret_enc IS NOT NULL,
			(SELECT count(*) FROM webauthn_credentials w WHERE w.user_id = u.id)::int FROM users u WHERE u.id = $1`, sess.UserID).Scan(&totp, &keys)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": sess.UserID, "email": sess.Email, "org_id": sess.OrgID, "roles": sess.Roles,
		"mfa_enrolled": sess.MFAEnabled, "mfa_passed": sess.MFAPassed, "must_change_password": sess.MustChange, "csrf_token": sess.CSRF,
		"permissions": permissionsOf(sess.Roles), "factors": map[string]any{"totp": totp, "security_keys": keys, "webauthn": s.WebAuthn != nil}})
}

func permissionsOf(roles []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, role := range Roles { // every permission once, in the order of the role table
		for _, p := range RolePermissions[role] {
			if !seen[p] && allowed(roles, p) {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

func (s *Server) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess.MFAEnabled {
		writeErr(w, http.StatusConflict, "MFA already enrolled")
		return
	}
	secret, err := authn.NewTOTPSecret()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sealed, err := s.Sealer.Seal(secret, sess.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `UPDATE users SET totp_secret_enc = $2 WHERE id = $1 AND NOT mfa_enabled`, sess.UserID, sealed)
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": secret, "otpauth_uri": authn.TOTPURI("WAF Teledata", sess.Email, secret)})
}

func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var req struct {
		Code string `json:"code"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	now := s.now()
	var badCode bool // commit the failure counter and audit record, then refuse
	var newCookie string
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var sealed []byte
		var lastStep int64
		var failed int
		if err := tx.QueryRow(r.Context(), `SELECT totp_secret_enc, totp_last_step, failed_logins FROM users WHERE id = $1 FOR UPDATE`, sess.UserID).
			Scan(&sealed, &lastStep, &failed); err != nil {
			return err
		}
		if sealed == nil {
			return errf(http.StatusConflict, "MFA not enrolled")
		}
		secret, err := s.Sealer.Open(sealed, sess.UserID)
		if err != nil {
			return err
		}
		step, ok := authn.VerifyTOTP(secret, strings.TrimSpace(req.Code), now, lastStep)
		if !ok {
			failed++
			lock := failed >= MaxFailures
			var lockUntil *time.Time
			if lock {
				t := now.Add(LockDuration)
				lockUntil, failed = &t, 0
				// A locked account loses its pending session too.
				if _, err := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`, sess.UserID, now); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(r.Context(), `UPDATE users SET failed_logins = $2, locked_until = $3 WHERE id = $1`, sess.UserID, failed, lockUntil); err != nil {
				return err
			}
			badCode = true
			return s.record(r.Context(), tx, sess, "auth.mfa.failure", "user", sess.UserID, map[string]any{"locked": lock})
		}
		if _, err := tx.Exec(r.Context(), `UPDATE users SET totp_last_step = $2, mfa_enabled = true, failed_logins = 0, last_login_at = $3 WHERE id = $1`,
			sess.UserID, step, now); err != nil {
			return err
		}
		// New session token after the privilege change (prevents session fixation).
		tok, err := authn.Token(32)
		if err != nil {
			return err
		}
		newCookie = sess.OrgID + "." + tok
		if _, err := tx.Exec(r.Context(), `UPDATE sessions SET mfa_passed = true, token_hash = $2 WHERE token_hash = $1`,
			sess.TokenHash, authn.HashToken(newCookie)); err != nil {
			return err
		}
		action := "auth.login.success"
		if !sess.MFAEnabled {
			action = "auth.mfa.enrolled"
		}
		return s.record(r.Context(), tx, sess, action, "user", sess.UserID, nil)
	})
	switch {
	case err != nil:
		s.fail(w, r, err)
	case badCode:
		writeErr(w, http.StatusUnauthorized, "invalid code")
	default:
		s.setCookie(w, newCookie)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "must_change_password": sess.MustChange})
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = $2 WHERE token_hash = $1`, sess.TokenHash, s.now()); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "auth.logout", "user", sess.UserID, nil)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.clearCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := authn.ValidatePassword(req.New); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.New == req.Current {
		writeErr(w, http.StatusBadRequest, "the new password must differ from the current one")
		return
	}
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var hash string
		if err := tx.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id = $1 FOR UPDATE`, sess.UserID).Scan(&hash); err != nil {
			return err
		}
		if !authn.VerifyPassword(req.Current, hash) {
			return errf(http.StatusUnauthorized, "current password is wrong")
		}
		nh, err := authn.HashPassword(req.New)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE users SET password_hash = $2, must_change_password = false WHERE id = $1`, sess.UserID, nh); err != nil {
			return err
		}
		// Every other session of the user ends.
		if _, err := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND token_hash <> $2 AND revoked_at IS NULL`,
			sess.UserID, sess.TokenHash, s.now()); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "auth.password.changed", "user", sess.UserID, nil)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func capStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func nullIP(ip string) *string {
	if ip == "" {
		return nil
	}
	return &ip
}
