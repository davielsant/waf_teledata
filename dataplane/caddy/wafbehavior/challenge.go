package wafbehavior

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Proof-of-work challenges (ADR-0014). Self-hosted: no third-party service, nothing on the request
// path calls another service. The HMAC key is random per proxy process, so a restart only costs
// clients one more challenge.

// ChallengePath is answered by the WAF itself and never reaches the origin.
const ChallengePath = "/.well-known/waf-challenge"

const (
	clearanceCookie = "__waf_clearance"
	challengeTTL    = 5 * time.Minute
)

// hmacKey is generated when the proxy starts, never on the request path.
var hmacKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("waf_bot: no randomness for the challenge key: " + err.Error())
	}
	return k
}()

func sign(parts ...string) string {
	m := hmac.New(sha256.New, hmacKey)
	m.Write([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// newChallenge binds the site, the client address (hashed), the issue time and the difficulty.
func newChallenge(site, ip string, difficulty int, now time.Time) string {
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	payload := strings.Join([]string{site, hashKey(ip), strconv.FormatInt(now.Unix(), 10), strconv.Itoa(difficulty), hex.EncodeToString(nonce[:])}, "|")
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sign("challenge", payload)
}

// leadingZeroBits of SHA-256(challenge ":" n).
func leadingZeroBits(challenge, n string) int {
	sum := sha256.Sum256([]byte(challenge + ":" + n))
	z := 0
	for _, b := range sum {
		if b == 0 {
			z += 8
			continue
		}
		return z + bits.LeadingZeros8(b)
	}
	return z
}

// checkChallenge verifies a solved challenge; it returns why it fails ("" when valid).
func checkChallenge(c, n, site, ip string, now time.Time) string {
	enc, mac, ok := strings.Cut(c, ".")
	if !ok || len(c) > 512 || len(n) == 0 || len(n) > 20 {
		return "malformed"
	}
	if _, err := strconv.ParseUint(n, 10, 64); err != nil {
		return "malformed"
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || !hmac.Equal([]byte(mac), []byte(sign("challenge", string(raw)))) {
		return "bad signature"
	}
	f := strings.Split(string(raw), "|")
	if len(f) != 5 || f[0] != site {
		return "other site"
	}
	if f[1] != hashKey(ip) {
		return "other address"
	}
	issued, err1 := strconv.ParseInt(f[2], 10, 64)
	diff, err2 := strconv.Atoi(f[3])
	if err1 != nil || err2 != nil {
		return "malformed"
	}
	age := now.Sub(time.Unix(issued, 0))
	if age > challengeTTL || age < -time.Minute {
		return "expired"
	}
	if leadingZeroBits(c, n) < diff {
		return "insufficient work"
	}
	return ""
}

func clearanceMAC(site, ip, ua, exp string) string {
	return sign("clearance", site, hashKey(ip), hashKey(ua), exp)
}

// cleared reports whether the request carries a valid clearance for this site, address and agent.
func cleared(r *http.Request, site, ip string, now time.Time) bool {
	ck, err := r.Cookie(clearanceCookie)
	if err != nil {
		return false
	}
	exp, mac, ok := strings.Cut(ck.Value, ".")
	if !ok {
		return false
	}
	t, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || now.Unix() >= t {
		return false
	}
	return hmac.Equal([]byte(mac), []byte(clearanceMAC(site, ip, r.UserAgent(), exp)))
}

// stripClearance removes the WAF's cookie before the request reaches the origin.
func stripClearance(r *http.Request) {
	cs := r.Cookies()
	keep := make([]string, 0, len(cs))
	found := false
	for _, c := range cs {
		if c.Name == clearanceCookie {
			found = true
			continue
		}
		keep = append(keep, c.Name+"="+c.Value)
	}
	if !found {
		return
	}
	r.Header.Del("Cookie")
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
	}
}

// navigation reports a page load that can run the challenge page.
func navigation(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html")
}

// safeReturn accepts only a local path, so the endpoint is not an open redirect.
func safeReturn(p string) string {
	if p == "" || len(p) > 2000 || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n\t") ||
		strings.HasPrefix(p, ChallengePath) {
		return "/"
	}
	return p
}

const challengePage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Checking your browser</title>
<style nonce="%[1]s">body{font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#1d2733}</style></head>
<body><h1>One moment&hellip;</h1><p>This site checks that you are using a browser. It takes a few seconds and happens once.</p>
<noscript><p>The check needs JavaScript.</p></noscript>
<script nonce="%[1]s">
(async () => {
  const c = %[2]s, d = %[3]d, r = %[4]s, e = new TextEncoder();
  for (let n = 0; ; n++) {
    const h = new Uint8Array(await crypto.subtle.digest('SHA-256', e.encode(c + ':' + n)));
    let z = 0;
    for (const b of h) { if (b === 0) { z += 8; continue; } z += Math.clz32(b) - 24; break; }
    if (z >= d) { location.replace('%[5]s?c=' + encodeURIComponent(c) + '&n=' + n + '&r=' + encodeURIComponent(r)); return; }
  }
})();
</script></body></html>
`

// writeChallenge serves the challenge page (403, not cacheable, strict CSP with a per-response nonce).
func writeChallenge(w http.ResponseWriter, r *http.Request, site, ip string, difficulty int, now time.Time) {
	var nb [12]byte
	_, _ = rand.Read(nb[:])
	nonce := base64.RawStdEncoding.EncodeToString(nb[:])
	c, _ := json.Marshal(newChallenge(site, ip, difficulty, now)) // JSON strings are safe inside <script>
	ret, _ := json.Marshal(safeReturn(r.URL.RequestURI()))
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", nonce, nonce))
	w.WriteHeader(http.StatusForbidden)
	if r.Method != http.MethodHead {
		_, _ = fmt.Fprintf(w, challengePage, nonce, c, difficulty, ret, ChallengePath)
	}
}

// verify answers ChallengePath: a solved challenge earns the clearance cookie and a redirect back.
func (h *Bot) verify(w http.ResponseWriter, r *http.Request, ip string, now time.Time) {
	q := r.URL.Query()
	if why := checkChallenge(q.Get("c"), q.Get("n"), h.Site, ip, now); why != "" {
		h.em.emit(r, ip, now, "chf|"+ip, time.Minute, event{action: "blocked", status: http.StatusForbidden, severity: "WARNING", rule: RuleChallengeFailed,
			category: "bot", msg: "Challenge failed", data: why})
		refuse(w, http.StatusForbidden, time.Time{}, now)
		return
	}
	exp := strconv.FormatInt(now.Add(time.Duration(h.cfg.Challenge.TTLMinutes)*time.Minute).Unix(), 10)
	http.SetCookie(w, &http.Cookie{Name: clearanceCookie, Value: exp + "." + clearanceMAC(h.Site, ip, r.UserAgent(), exp), Path: "/",
		MaxAge: h.cfg.Challenge.TTLMinutes * 60, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode})
	h.em.emit(r, ip, now, "chp|"+ip, time.Minute, event{action: "detected", severity: "NOTICE", rule: RuleChallengePassed,
		category: "bot", msg: "Challenge passed", data: "clearance issued"})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, safeReturn(q.Get("r")), http.StatusSeeOther)
}
