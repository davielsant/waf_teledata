// Command softkey drives the dashboard's security-key ceremonies against a running API as a software
// authenticator would (P-256 key, "none" attestation), for the Phase 10 stage 6 lab test (ADR-0020).
// Lab use only: it prints one JSON object with the status of every step.
//
//	go run . -api http://api:8443 -org teledata -email a@b -password <temporary> -new <new password>
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
)

const origin = "http://localhost:8443" // the API's default relying-party origin (WEBAUTHN_RP_ID=localhost)

var b64 = base64.RawURLEncoding

type client struct {
	base string
	h    *http.Client
	csrf string
}

func (c *client) do(method, path string, body any) (int, map[string]any) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.h.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func newClient(base string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{base: base, h: &http.Client{Jar: jar}}
}

func (c *client) login(org, email, password string) int {
	st, b := c.do("POST", "/api/auth/login", map[string]string{"org": org, "email": email, "password": password})
	if tok, ok := b["csrf_token"].(string); ok {
		c.csrf = tok
	}
	return st
}

type key struct {
	id    []byte
	priv  *ecdsa.PrivateKey
	count uint32
}

func cborHead(major byte, n int) []byte {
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
		return cborHead(0, v)
	}
	return cborHead(1, -1-v)
}
func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }

func (k *key) authData(rpID string, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, h[:]...)
	flags := byte(0x05) // UP, UV
	if attested {
		flags |= 0x40
	}
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, k.count)
	if attested {
		x, y := make([]byte, 32), make([]byte, 32)
		k.priv.PublicKey.X.FillBytes(x)
		k.priv.PublicKey.Y.FillBytes(y)
		cose := cborHead(5, 5)
		for _, kv := range [][2][]byte{{cborInt(1), cborInt(2)}, {cborInt(3), cborInt(-7)}, {cborInt(-1), cborInt(1)}, {cborInt(-2), cborBytes(x)}, {cborInt(-3), cborBytes(y)}} {
			cose = append(append(cose, kv[0]...), kv[1]...)
		}
		out = append(out, make([]byte, 16)...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(k.id)))
		out = append(append(out, k.id...), cose...)
	}
	return out
}

func options(b map[string]any) (challenge, rpID string) {
	pk, _ := b["publicKey"].(map[string]any)
	challenge, _ = pk["challenge"].(string)
	if rp, ok := pk["rp"].(map[string]any); ok {
		rpID, _ = rp["id"].(string)
	} else {
		rpID, _ = pk["rpId"].(string)
	}
	return challenge, rpID
}

func clientData(kind, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

func (c *client) register(k *key, name string) int {
	st, opt := c.do("POST", "/api/auth/webauthn/register/begin", nil)
	if st != 200 {
		return st
	}
	ch, rp := options(opt)
	att := cborHead(5, 3)
	att = append(append(att, cborText("fmt")...), cborText("none")...)
	att = append(append(att, cborText("attStmt")...), cborHead(5, 0)...)
	att = append(append(att, cborText("authData")...), cborBytes(k.authData(rp, true))...)
	cred := map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(clientData("webauthn.create", ch)), "attestationObject": b64.EncodeToString(att)}}
	st, _ = c.do("POST", "/api/auth/webauthn/register/finish", map[string]any{"name": name, "credential": cred})
	return st
}

func (c *client) assert(k *key, signer *ecdsa.PrivateKey) int {
	st, opt := c.do("POST", "/api/auth/webauthn/login/begin", nil)
	if st != 200 {
		return st
	}
	ch, rp := options(opt)
	k.count++
	cd := clientData("webauthn.get", ch)
	ad := k.authData(rp, false)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, signer, digest[:])
	st, _ = c.do("POST", "/api/auth/webauthn/login/finish", map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id),
		"type": "public-key", "response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(ad),
			"signature": b64.EncodeToString(sig)}})
	return st
}

func main() {
	api := flag.String("api", "http://api:8443", "API base URL")
	org := flag.String("org", "teledata", "organization")
	email := flag.String("email", "", "user")
	password := flag.String("password", "", "temporary password")
	newPassword := flag.String("new", "", "new password")
	flag.Parse()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	k := &key{id: id, priv: priv}
	out := map[string]any{}

	// First sign-in: the temporary password, a key as the first factor, then the new password.
	c := newClient(*api)
	out["login_temporary"] = c.login(*org, *email, *password)
	out["sites_before_factor"], _ = c.do("GET", "/api/sites", nil)
	out["enrol_key"] = c.register(k, "lab software key")
	out["change_password"], _ = c.do("POST", "/api/auth/password", map[string]string{"current": *password, "new": *newPassword})
	out["sites_after_enrol"], _ = c.do("GET", "/api/sites", nil)
	c.do("POST", "/api/auth/logout", nil)

	// Second sign-in: password, then the key; a forged assertion first.
	c = newClient(*api)
	out["login_password"] = c.login(*org, *email, *newPassword)
	out["add_key_with_password_only"] = c.register(&key{id: []byte("0123456789abcdef0123456789abcdef"), priv: other}, "sneaky")
	out["forged_assertion"] = c.assert(k, other)
	out["sites_after_forged"], _ = c.do("GET", "/api/sites", nil)
	out["key_assertion"] = c.assert(k, priv)
	out["sites_after_key"], _ = c.do("GET", "/api/sites", nil)
	_, me := c.do("GET", "/api/auth/me", nil)
	out["factors"] = me["factors"]
	json.NewEncoder(os.Stdout).Encode(out)
}
