package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"

	"github.com/davielsant/waf_teledata/controlplane/authn"
)

// WebAuthn security keys and passkeys as a second factor next to TOTP, and administrator recovery
// of a user's password and second factors (ADR-0020 §1, L-028). Ceremonies run in the session that
// verified the password; the challenge is kept on the session row until it is used.

const maxCredentialBody = 64 << 10

var keyNameRE = regexp.MustCompile(`^[\p{L}\p{N} ._()'-]{1,64}$`)

// NewWebAuthn configures the relying party. rpID is the dashboard's host name ("localhost" for the
// SSH-tunnel access of L-027); origins are the exact origins the browser shows.
func NewWebAuthn(rpID string, origins []string) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: "WAF Teledata", RPOrigins: origins,
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 2 * time.Minute},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute},
		}})
}

// waUser adapts a dashboard user to the library: the user handle is the user's UUID.
type waUser struct {
	id    []byte
	email string
	creds []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.email }
func (u *waUser) WebAuthnDisplayName() string                { return u.email }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *Server) loadWAUser(ctx context.Context, tx pgx.Tx, sess *Session) (*waUser, error) {
	u := &waUser{email: sess.Email}
	if err := tx.QueryRow(ctx, `SELECT uuid_send(id) FROM users WHERE id = $1`, sess.UserID).Scan(&u.id); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT credential_id, public_key, attestation, coalesce(aaguid, ''::bytea), sign_count, transports, flags
		FROM webauthn_credentials WHERE user_id = $1 ORDER BY id`, sess.UserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c webauthn.Credential
		var count int64
		var transports []string
		var flags []byte
		if err := rows.Scan(&c.ID, &c.PublicKey, &c.AttestationType, &c.Authenticator.AAGUID, &count, &transports, &flags); err != nil {
			return nil, err
		}
		c.Authenticator.SignCount = uint32(count)
		for _, t := range transports {
			c.Transport = append(c.Transport, protocol.AuthenticatorTransport(t))
		}
		if err := json.Unmarshal(flags, &c.Flags); err != nil {
			return nil, err
		}
		u.creds = append(u.creds, c)
	}
	return u, rows.Err()
}

// ceremony is what a session remembers between the two steps of a WebAuthn ceremony.
type ceremony struct {
	Kind string               `json:"kind"` // register | login
	Data webauthn.SessionData `json:"data"`
}

func saveCeremony(ctx context.Context, tx pgx.Tx, sess *Session, c ceremony) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE sessions SET webauthn_challenge = $2 WHERE token_hash = $1`, sess.TokenHash, b)
	return err
}

// takeCeremony returns and clears the session's ceremony: a challenge is answered at most once.
func takeCeremony(ctx context.Context, tx pgx.Tx, sess *Session, kind string) (ceremony, error) {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT webauthn_challenge FROM sessions WHERE token_hash = $1 FOR UPDATE`, sess.TokenHash).Scan(&raw); err != nil {
		return ceremony{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET webauthn_challenge = NULL WHERE token_hash = $1`, sess.TokenHash); err != nil {
		return ceremony{}, err
	}
	var c ceremony
	if raw == nil || json.Unmarshal(raw, &c) != nil || c.Kind != kind {
		return ceremony{}, errf(http.StatusConflict, "no %s ceremony in progress", kind)
	}
	return c, nil
}

// passFactor marks the session as having passed its second factor and replaces its token
// (session fixation), as a TOTP code does.
func (s *Server) passFactor(ctx context.Context, tx pgx.Tx, sess *Session) (string, error) {
	tok, err := authn.Token(32)
	if err != nil {
		return "", err
	}
	cookie := sess.OrgID + "." + tok
	_, err = tx.Exec(ctx, `UPDATE sessions SET mfa_passed = true, token_hash = $2 WHERE token_hash = $1`, sess.TokenHash, authn.HashToken(cookie))
	return cookie, err
}

func (s *Server) webAuthnReady(w http.ResponseWriter) bool {
	if s.WebAuthn == nil {
		writeErr(w, http.StatusServiceUnavailable, "security keys are not configured (WEBAUTHN_RP_ID)")
		return false
	}
	return true
}

// handleWebAuthnRegisterBegin starts adding a key: as the first factor of a user without MFA, or
// as another factor once the session has passed MFA (never with a password alone).
func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if !s.webAuthnReady(w) {
		return
	}
	if sess.MFAEnabled && !sess.MFAPassed {
		writeErr(w, http.StatusForbidden, "multi-factor authentication required")
		return
	}
	var options *protocol.CredentialCreation
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		u, err := s.loadWAUser(r.Context(), tx, sess)
		if err != nil {
			return err
		}
		exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
		for _, c := range u.creds {
			exclude = append(exclude, c.Descriptor())
		}
		var data *webauthn.SessionData
		options, data, err = s.WebAuthn.BeginRegistration(u, webauthn.WithExclusions(exclude),
			webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementDiscouraged),
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationPreferred}))
		if err != nil {
			return err
		}
		return saveCeremony(r.Context(), tx, sess, ceremony{Kind: "register", Data: *data})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, options)
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if !s.webAuthnReady(w) {
		return
	}
	if sess.MFAEnabled && !sess.MFAPassed {
		writeErr(w, http.StatusForbidden, "multi-factor authentication required")
		return
	}
	var req struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCredentialBody)
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !keyNameRE.MatchString(req.Name) {
		writeErr(w, http.StatusBadRequest, "a key name of 1-64 letters, digits and spaces is required")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(req.Credential))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "malformed credential")
		return
	}
	var cookie string
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		c, err := takeCeremony(r.Context(), tx, sess, "register")
		if err != nil {
			return err
		}
		u, err := s.loadWAUser(r.Context(), tx, sess)
		if err != nil {
			return err
		}
		cred, err := s.WebAuthn.CreateCredential(u, c.Data, parsed)
		if err != nil {
			return errf(http.StatusBadRequest, "the key's response was refused: %s", protocolReason(err))
		}
		flags, _ := json.Marshal(cred.Flags)
		transports := make([]string, 0, len(cred.Transport))
		for _, t := range cred.Transport {
			transports = append(transports, string(t))
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO webauthn_credentials (org_id, user_id, credential_id, public_key, attestation, aaguid, sign_count,
			transports, flags, name) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, sess.OrgID, sess.UserID, cred.ID, cred.PublicKey, cred.AttestationType,
			cred.Authenticator.AAGUID, int64(cred.Authenticator.SignCount), transports, flags, req.Name); err != nil {
			return err
		}
		detail := map[string]any{"name": req.Name, "attestation": cred.AttestationType}
		if sess.MFAEnabled {
			return s.record(r.Context(), tx, sess, "auth.webauthn.added", "user", sess.UserID, detail)
		}
		// First factor: MFA is now enrolled with this key; an unconfirmed TOTP secret is dropped.
		if _, err := tx.Exec(r.Context(), `UPDATE users SET mfa_enabled = true, totp_secret_enc = NULL, failed_logins = 0, last_login_at = $2 WHERE id = $1`,
			sess.UserID, s.now()); err != nil {
			return err
		}
		if cookie, err = s.passFactor(r.Context(), tx, sess); err != nil {
			return err
		}
		detail["factor"] = "webauthn"
		return s.record(r.Context(), tx, sess, "auth.mfa.enrolled", "user", sess.UserID, detail)
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if cookie != "" {
		s.setCookie(w, cookie)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "must_change_password": sess.MustChange})
}

// protocolReason is the library's short reason, without the request contents.
func protocolReason(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		return capStr(pe.Type, 64)
	}
	return "verification failed"
}

// handleWebAuthnLoginBegin issues an assertion challenge for the user's keys, after the password.
func (s *Server) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if !s.webAuthnReady(w) {
		return
	}
	if !sess.MFAEnabled || sess.MFAPassed {
		writeErr(w, http.StatusConflict, "no second factor is pending")
		return
	}
	var options *protocol.CredentialAssertion
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		u, err := s.loadWAUser(r.Context(), tx, sess)
		if err != nil {
			return err
		}
		if len(u.creds) == 0 {
			return errf(http.StatusConflict, "no security key enrolled")
		}
		var data *webauthn.SessionData
		if options, data, err = s.WebAuthn.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationPreferred)); err != nil {
			return err
		}
		return saveCeremony(r.Context(), tx, sess, ceremony{Kind: "login", Data: *data})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, options)
}

// handleWebAuthnLoginFinish verifies the assertion. A failure counts towards the lockout like a
// wrong TOTP code; a signature counter that went backwards (a cloned key) is refused.
func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if !s.webAuthnReady(w) {
		return
	}
	if !sess.MFAEnabled || sess.MFAPassed {
		writeErr(w, http.StatusConflict, "no second factor is pending")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCredentialBody)
	parsed, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "malformed assertion")
		return
	}
	now := s.now()
	var cookie string
	var refused bool
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var failed int
		if err := tx.QueryRow(r.Context(), `SELECT failed_logins FROM users WHERE id = $1 FOR UPDATE`, sess.UserID).Scan(&failed); err != nil {
			return err
		}
		c, err := takeCeremony(r.Context(), tx, sess, "login")
		if err != nil {
			return err
		}
		u, err := s.loadWAUser(r.Context(), tx, sess)
		if err != nil {
			return err
		}
		cred, verr := s.WebAuthn.ValidateLogin(u, c.Data, parsed)
		reason := ""
		switch {
		case verr != nil:
			reason = protocolReason(verr)
		case cred.Authenticator.CloneWarning:
			reason = "signature counter went backwards (possible cloned key)"
		}
		if reason != "" {
			refused = true
			failed++
			lock := failed >= MaxFailures
			var lockUntil *time.Time
			if lock {
				t := now.Add(LockDuration)
				lockUntil, failed = &t, 0
				if _, err := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`, sess.UserID, now); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(r.Context(), `UPDATE users SET failed_logins = $2, locked_until = $3 WHERE id = $1`, sess.UserID, failed, lockUntil); err != nil {
				return err
			}
			return s.record(r.Context(), tx, sess, "auth.mfa.failure", "user", sess.UserID, map[string]any{"factor": "webauthn", "reason": reason, "locked": lock})
		}
		if _, err := tx.Exec(r.Context(), `UPDATE webauthn_credentials SET sign_count = $2, last_used_at = $3 WHERE credential_id = $1`,
			cred.ID, int64(cred.Authenticator.SignCount), now); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE users SET failed_logins = 0, last_login_at = $2 WHERE id = $1`, sess.UserID, now); err != nil {
			return err
		}
		if cookie, err = s.passFactor(r.Context(), tx, sess); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "auth.login.success", "user", sess.UserID, map[string]any{"factor": "webauthn"})
	})
	switch {
	case err != nil:
		s.fail(w, r, err)
	case refused:
		writeErr(w, http.StatusUnauthorized, "security key not accepted")
	default:
		s.setCookie(w, cookie)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "must_change_password": sess.MustChange})
	}
}

type keyRow struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

func (s *Server) handleWebAuthnList(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var keys []keyRow
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT id, name, created_at, last_used_at FROM webauthn_credentials WHERE user_id = $1 ORDER BY id`, sess.UserID)
		if err != nil {
			return err
		}
		keys, err = pgx.CollectRows(rows, pgx.RowToStructByPos[keyRow])
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if keys == nil {
		keys = []keyRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys, "configured": s.WebAuthn != nil})
}

// handleWebAuthnDelete removes one of the user's own keys, never the last second factor.
func (s *Server) handleWebAuthnDelete(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid key id")
		return
	}
	err = s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var keys int
		var totp bool
		if err := tx.QueryRow(r.Context(), `SELECT (SELECT count(*) FROM webauthn_credentials WHERE user_id = u.id)::int, u.totp_secret_enc IS NOT NULL
			FROM users u WHERE u.id = $1 FOR UPDATE`, sess.UserID).Scan(&keys, &totp); err != nil {
			return err
		}
		var name string
		err := tx.QueryRow(r.Context(), `SELECT name FROM webauthn_credentials WHERE id = $1 AND user_id = $2`, id, sess.UserID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusNotFound, "key not found")
		}
		if err != nil {
			return err
		}
		if keys == 1 && !totp {
			return errf(http.StatusConflict, "this is your only second factor: add another key first")
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2`, id, sess.UserID); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "auth.webauthn.removed", "user", sess.UserID, map[string]any{"name": name})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleUserReset is an administrator's recovery of another user of the organization: a new
// temporary password (changed at the next sign-in) and/or removal of every second factor (TOTP
// and keys; the user enrols again). Every session of the user ends.
func (s *Server) handleUserReset(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id := r.PathValue("id")
	var req struct {
		Password bool   `json:"password"`
		MFA      bool   `json:"mfa"`
		Reason   string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	switch {
	case !req.Password && !req.MFA:
		writeErr(w, http.StatusBadRequest, "choose password, mfa or both")
		return
	case !reasonRE.MatchString(req.Reason):
		writeErr(w, http.StatusBadRequest, "a reason of 3-500 characters is required")
		return
	case id == sess.UserID:
		writeErr(w, http.StatusBadRequest, "you cannot reset your own account; ask another administrator")
		return
	}
	var temp string
	err := s.withOrg(r.Context(), sess.OrgID, func(tx pgx.Tx) error {
		var email string
		err := tx.QueryRow(r.Context(), `SELECT email FROM users WHERE id::text = $1 FOR UPDATE`, id).Scan(&email)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusNotFound, "user not found")
		}
		if err != nil {
			return err
		}
		if req.Password {
			if temp, err = authn.Token(12); err != nil { // as for a new user
				return err
			}
			hash, err := authn.HashPassword(temp)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `UPDATE users SET password_hash = $2, must_change_password = true, failed_logins = 0, locked_until = NULL
				WHERE id::text = $1`, id, hash); err != nil {
				return err
			}
		}
		if req.MFA {
			if _, err := tx.Exec(r.Context(), `UPDATE users SET mfa_enabled = false, totp_secret_enc = NULL, totp_last_step = 0, failed_logins = 0,
				locked_until = NULL WHERE id::text = $1`, id); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `DELETE FROM webauthn_credentials WHERE user_id::text = $1`, id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = $2 WHERE user_id::text = $1 AND revoked_at IS NULL`, id, s.now()); err != nil {
			return err
		}
		return s.record(r.Context(), tx, sess, "user.reset", "user", id, map[string]any{"email": email, "password": req.Password, "mfa": req.MFA,
			"reason": req.Reason})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := map[string]any{"ok": true, "sessions_ended": true}
	if temp != "" {
		out["temporary_password"] = temp // shown once to the administrator, never logged
	}
	writeJSON(w, http.StatusOK, out)
}
