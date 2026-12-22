package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Security keys (ADR-0020), against PostgreSQL with the production grants. softKey is a software
// authenticator: a P-256 key, "none" attestation, as a security key without attestation would answer.

const waOrigin = "http://localhost:8443"

type softKey struct {
	id    []byte
	key   *ecdsa.PrivateKey
	count uint32
}

func newSoftKey(t *testing.T) *softKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	return &softKey{id: id, key: k}
}

var b64 = base64.RawURLEncoding

// Minimal CBOR (RFC 8949) for the attestation object and the COSE key.
func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}
func cborInt(v int) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }

func (k *softKey) coseKey() []byte {
	x, y := make([]byte, 32), make([]byte, 32)
	k.key.PublicKey.X.FillBytes(x)
	k.key.PublicKey.Y.FillBytes(y)
	out := cborHead(5, 5)
	for _, kv := range [][2][]byte{{cborInt(1), cborInt(2)}, {cborInt(3), cborInt(-7)}, {cborInt(-1), cborInt(1)}, {cborInt(-2), cborBytes(x)}, {cborInt(-3), cborBytes(y)}} {
		out = append(append(out, kv[0]...), kv[1]...)
	}
	return out
}

func (k *softKey) authData(rpID string, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, h[:]...)
	flags := byte(0x01 | 0x04) // UP, UV
	if attested {
		flags |= 0x40 // AT
	}
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, k.count)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(k.id)))
		out = append(append(out, k.id...), k.coseKey()...)
	}
	return out
}

// options extracts the challenge and RP ID from a creation or request options document.
func waOptions(t *testing.T, body map[string]any) (challenge, rpID string) {
	t.Helper()
	pk, ok := body["publicKey"].(map[string]any)
	if !ok {
		t.Fatalf("no publicKey in options: %v", body["_raw"])
	}
	challenge, _ = pk["challenge"].(string)
	if rp, ok := pk["rp"].(map[string]any); ok {
		rpID, _ = rp["id"].(string)
	} else {
		rpID, _ = pk["rpId"].(string)
	}
	return challenge, rpID
}

func clientData(kind, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": waOrigin, "crossOrigin": false})
	return b
}

// register answers navigator.credentials.create().
func (k *softKey) register(challenge, rpID string) map[string]any {
	cd := clientData("webauthn.create", challenge)
	att := cborHead(5, 3)
	att = append(append(att, cborText("fmt")...), cborText("none")...)
	att = append(append(att, cborText("attStmt")...), cborHead(5, 0)...)
	att = append(append(att, cborText("authData")...), cborBytes(k.authData(rpID, true))...)
	return map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att), "transports": []string{"usb"}}}
}

// assert answers navigator.credentials.get(), signing with key (normally k.key).
func (k *softKey) assert(t *testing.T, challenge, rpID string, signer *ecdsa.PrivateKey) map[string]any {
	k.count++
	cd := clientData("webauthn.get", challenge)
	ad := k.authData(rpID, false)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, signer, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig)}}
}

// passwordOnly signs in with the password and stops before the second factor.
func (c *client) passwordOnly(org, email, password string) {
	c.e.t.Helper()
	slug := "teledata"
	if org != orgA {
		slug = "org-b"
	}
	st, body, _ := c.do("POST", "/api/auth/login", map[string]string{"org": slug, "email": email, "password": password}, nil)
	if st != 200 {
		c.e.t.Fatalf("login %s: %d %v", email, st, body)
	}
	c.csrf = body["csrf_token"].(string)
}

func (c *client) addKey(k *softKey, name string) (int, map[string]any) {
	c.e.t.Helper()
	st, opt, _ := c.do("POST", "/api/auth/webauthn/register/begin", nil, nil)
	if st != 200 {
		return st, opt
	}
	ch, rp := waOptions(c.e.t, opt)
	st, b, _ := c.do("POST", "/api/auth/webauthn/register/finish", map[string]any{"name": name, "credential": k.register(ch, rp)}, nil)
	return st, b
}

func (c *client) useKey(k *softKey, signer *ecdsa.PrivateKey) (int, map[string]any) {
	c.e.t.Helper()
	st, opt, _ := c.do("POST", "/api/auth/webauthn/login/begin", nil, nil)
	if st != 200 {
		return st, opt
	}
	ch, rp := waOptions(c.e.t, opt)
	if signer == nil {
		signer = k.key
	}
	st, b, _ := c.do("POST", "/api/auth/webauthn/login/finish", k.assert(c.e.t, ch, rp, signer), nil)
	return st, b
}

func TestSecurityKeysAndAdminReset(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var err error
	if e.s.WebAuthn, err = NewWebAuthn("localhost", []string{waOrigin}); err != nil {
		t.Fatal(err)
	}
	admin, _ := e.user(orgA, "admin")
	analyst, _ := e.user(orgA, "analyst")

	// A new user enrols a security key as the first factor instead of TOTP.
	email := e.prefix + "-key@example.org"
	e.seedUser(orgA, email, false, "operator")
	u := e.client()
	u.passwordOnly(orgA, email, pw)
	if st, _, _ := u.do("GET", "/api/sites", nil, nil); st != 403 {
		t.Fatalf("sites before the second factor: %d", st)
	}
	k1 := newSoftKey(t)
	if st, b := u.addKey(k1, "desk key"); st != 200 {
		t.Fatalf("first key: %d %v", st, b)
	}
	if st, _, _ := u.do("GET", "/api/sites", nil, nil); st != 200 {
		t.Fatalf("sites after enrolling a key: %d", st)
	}
	st, me, _ := u.do("GET", "/api/auth/me", nil, nil)
	if f := me["factors"].(map[string]any); st != 200 || me["mfa_enrolled"] != true || f["security_keys"] != float64(1) || f["totp"] != false {
		t.Fatalf("me: %d %v", st, me)
	}

	// Next sign-in: password, then the key; a challenge answers only once.
	u = e.client()
	u.passwordOnly(orgA, email, pw)
	if st, _ := u.addKey(newSoftKey(t), "sneaky"); st != 403 {
		t.Fatalf("adding a key with the password alone: %d", st)
	}
	if st, _, _ := u.do("POST", "/api/auth/webauthn/login/finish", k1.assert(t, "bm90LWEtY2hhbGxlbmdl", "localhost", k1.key), nil); st != 409 {
		t.Fatalf("assertion without a ceremony: %d", st)
	}
	if st, b := u.useKey(k1, newSoftKey(t).key); st != 401 { // signed with another key
		t.Fatalf("forged assertion: %d %v", st, b)
	}
	if st, _, _ := u.do("GET", "/api/sites", nil, nil); st != 403 {
		t.Fatalf("sites after a refused assertion: %d", st)
	}
	if st, b := u.useKey(k1, nil); st != 200 {
		t.Fatalf("key sign-in: %d %v", st, b)
	}
	if st, _, _ := u.do("GET", "/api/sites", nil, nil); st != 200 {
		t.Fatalf("sites after the key: %d", st)
	}
	var count int64
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT sign_count FROM webauthn_credentials WHERE credential_id = $1`, k1.id).Scan(&count)
	})
	if count != int64(k1.count) {
		t.Fatalf("sign count %d, want %d", count, k1.count)
	}

	// A cloned key (its counter behind the stored one) is refused.
	clone := &softKey{id: k1.id, key: k1.key, count: 0}
	u2 := e.client()
	u2.passwordOnly(orgA, email, pw)
	if st, _ := u2.useKey(clone, nil); st != 401 {
		t.Fatalf("cloned key accepted: %d", st)
	}

	// Keys: the only factor cannot be removed; a second key can be added, then the first removed.
	_, keys, _ := u.do("GET", "/api/auth/webauthn/keys", nil, nil)
	first := int64(keys["keys"].([]any)[0].(map[string]any)["id"].(float64))
	if st, _, _ := u.do("DELETE", fmt.Sprintf("/api/auth/webauthn/keys/%d", first), nil, nil); st != 409 {
		t.Fatalf("removing the only factor: %d", st)
	}
	k2 := newSoftKey(t)
	if st, b := u.addKey(k2, "backup key"); st != 200 {
		t.Fatalf("second key: %d %v", st, b)
	}
	if st, _, _ := u.do("DELETE", fmt.Sprintf("/api/auth/webauthn/keys/%d", first), nil, nil); st != 200 {
		t.Fatalf("removing the first key: %d", st)
	}
	if st, _, _ := analyst.do("DELETE", fmt.Sprintf("/api/auth/webauthn/keys/%d", first+1), nil, nil); st != 404 {
		t.Fatalf("someone else's key: %d", st)
	}

	// A TOTP user may add a key and then use either factor.
	if st, b := admin.addKey(newSoftKey(t), "admin key"); st != 200 {
		t.Fatalf("TOTP user adds a key: %d %v", st, b)
	}

	// Administrator reset: not of oneself, not by an analyst, with a reason; sessions end.
	var userID string
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM users WHERE email = $1`, email).Scan(&userID)
	})
	reset := "/api/users/" + userID + "/reset"
	if st, _, _ := analyst.do("POST", reset, map[string]any{"mfa": true, "reason": "lost key"}, nil); st != 403 {
		t.Fatalf("analyst reset: %d", st)
	}
	var adminID string
	_, am, _ := admin.do("GET", "/api/auth/me", nil, nil)
	adminID = am["user_id"].(string)
	if st, _, _ := admin.do("POST", "/api/users/"+adminID+"/reset", map[string]any{"mfa": true, "reason": "test"}, nil); st != 400 {
		t.Fatalf("self reset: %d", st)
	}
	if st, _, _ := admin.do("POST", reset, map[string]any{"reason": "nothing chosen"}, nil); st != 400 {
		t.Fatalf("empty reset: %d", st)
	}
	st, b, _ := admin.do("POST", reset, map[string]any{"mfa": true, "password": true, "reason": "lost laptop with key"}, nil)
	temp, _ := b["temporary_password"].(string)
	if st != 200 || len(temp) < 12 {
		t.Fatalf("reset: %d %v", st, b)
	}
	if st, _, _ := u.do("GET", "/api/sites", nil, nil); st != 401 {
		t.Fatalf("session after reset: %d", st)
	}
	var mfa, must bool
	var nkeys int
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT mfa_enabled, must_change_password, (SELECT count(*) FROM webauthn_credentials WHERE user_id = u.id)::int
			FROM users u WHERE id = $1`, userID).Scan(&mfa, &must, &nkeys)
	})
	if mfa || !must || nkeys != 0 {
		t.Fatalf("after reset: mfa %v must_change %v keys %d", mfa, must, nkeys)
	}
	// The old password no longer works; the temporary one leads to a new enrolment.
	if st, _, _ := e.client().do("POST", "/api/auth/login", map[string]string{"org": "teledata", "email": email, "password": pw}, nil); st != 401 {
		t.Fatalf("old password after reset: %d", st)
	}
	u3 := e.client()
	u3.passwordOnly(orgA, email, temp)
	if st, b := u3.addKey(newSoftKey(t), "new key"); st != 200 {
		t.Fatalf("enrolment after reset: %d %v", st, b)
	}
	var audited int
	e.asOrg(orgA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'user.reset' AND object_id = $1`, userID).Scan(&audited)
	})
	if audited != 1 {
		t.Fatalf("reset audited %d times", audited)
	}
}

// The login throttle is shared through PostgreSQL by every API instance (ADR-0020, L-029).
func TestLoginThrottleShared(t *testing.T) {
	e := newEnv(t)
	other := &Server{Pool: e.s.Pool, Sealer: e.s.Sealer, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: e.s.Now}
	srv2 := httptest.NewServer(other.Handler())
	t.Cleanup(srv2.Close)
	first := e.client()
	login := func(c *client, url string) int {
		req := map[string]string{"org": "teledata", "email": "nobody@example.org", "password": "wrong password here"}
		if url == "" {
			st, _, _ := c.do("POST", "/api/auth/login", req, nil)
			return st
		}
		b, _ := json.Marshal(req)
		resp, err := c.h.Post(url+"/api/auth/login", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < loginAttempts; i++ {
		url := ""
		if i%2 == 1 {
			url = srv2.URL
		}
		if st := login(first, url); st != 401 {
			t.Fatalf("attempt %d: %d", i+1, st)
		}
	}
	// The 31st attempt is refused by either instance.
	if st := login(first, srv2.URL); st != 429 {
		t.Fatalf("31st attempt on the second instance: %d", st)
	}
	if st := login(first, ""); st != 429 {
		t.Fatalf("32nd attempt on the first instance: %d", st)
	}
	// Five minutes later the address may try again.
	e.advance(5*time.Minute + time.Second)
	if st := login(first, ""); st != 401 {
		t.Fatalf("after the window: %d", st)
	}
}
