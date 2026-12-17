// Package wafevents is a Coraza audit-log writer that turns relevant transactions (blocked, or
// blocked-in-detection-mode) into redacted security events and spools them as NDJSON (ADR-0005).
//
// Use in a site's directives:
//
//	SecAuditEngine RelevantOnly
//	SecAuditLogParts ABFHKZ   (K is required: matched-rule data)
//	SecAuditLogType teledata_events
//	SecAuditLog /spool/<site-name>
//
// Redaction happens here, at the source (CLAUDE.md rule 10): request bodies, cookies and the
// Authorization header are never read; values of sensitive parameters are masked in the URI and in
// matched data; every string is length-capped.
package wafevents

import (
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Event is one spooled security event. Field names are the spool/ingestor contract.
type Event struct {
	TS       time.Time `json:"ts"`
	EventID  string    `json:"event_id"`
	Site     string    `json:"site"`
	Host     string    `json:"host"`
	ClientIP string    `json:"client_ip"`
	Method   string    `json:"method"`
	URI      string    `json:"uri"`
	Status   int       `json:"status,omitempty"` // effective response status when known (waf_events_tx), never guessed
	// StatusSource says where Status came from: waf (refusal by the WAF), proxy (no response from
	// the origin) or origin (the origin's own response).
	StatusSource string `json:"status_source,omitempty"`
	Action       string `json:"action"` // blocked | detected
	Engine       string `json:"engine"` // On | DetectionOnly
	Severity     string `json:"severity,omitempty"`
	Anomaly      int    `json:"anomaly_score,omitempty"`
	UserAgent    string `json:"user_agent,omitempty"`
	Rules        []Rule `json:"rules"`
}

// Rule is one matched rule of an event.
type Rule struct {
	ID       int      `json:"id"`
	Msg      string   `json:"msg"`
	Severity string   `json:"severity"`
	Data     string   `json:"data,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

const (
	maxURI   = 2048
	maxUA    = 256
	maxMsg   = 256
	maxData  = 256
	maxRules = 40
	redacted = "[REDACTED]"
)

// sensitiveName matches parameter names whose values must never be stored.
var sensitiveName = regexp.MustCompile(`(?i)(pass(word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|auth|session|sess(id)?|cookie|jwt|bearer|credential|card|cc[_-]?num|cvv|cvc|pin|ssn|otp)`)

// sensitiveRef finds "ARGS:<name>" / "ARGS_GET:<name>" / "REQUEST_COOKIES:<name>" references in matched data.
var sensitiveRef = regexp.MustCompile(`(?i)(ARGS(?:_GET|_POST)?|REQUEST_COOKIES|REQUEST_HEADERS):([^\s:]+)`)

var anomalyRE = regexp.MustCompile(`Total Score: (\d+)`)

// clean makes a string safe to store anywhere downstream: invalid UTF-8 and control characters
// (NUL in particular, which PostgreSQL rejects in text/jsonb) are replaced, then the length is capped.
// Attack payloads routinely contain such bytes, so this is not optional.
func clean(s string, n int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' || r == 0x7f {
			return '�'
		}
		return r
	}, s)
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func capStr(s string, n int) string { return clean(s, n) }

// redactURI masks the values of sensitive query parameters and caps the length.
func redactURI(raw string) string {
	path, query, found := strings.Cut(raw, "?")
	if !found {
		return capStr(path, maxURI)
	}
	parts := strings.Split(query, "&")
	for i, p := range parts {
		name, _, hasValue := strings.Cut(p, "=")
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			decoded = name
		}
		if hasValue && sensitiveName.MatchString(decoded) {
			parts[i] = name + "=" + redacted
		}
	}
	return capStr(path+"?"+strings.Join(parts, "&"), maxURI)
}

// redactData drops matched data that refers to a sensitive variable or any cookie/header value.
func redactData(d string) string {
	for _, m := range sensitiveRef.FindAllStringSubmatch(d, -1) {
		coll, name := strings.ToUpper(m[1]), m[2]
		if coll == "REQUEST_COOKIES" || coll == "REQUEST_HEADERS" || sensitiveName.MatchString(name) {
			return m[1] + ":" + name + " " + redacted
		}
	}
	return capStr(d, maxData)
}

// isNil reports nil interfaces and interfaces holding a nil pointer (Coraza returns the latter for
// messages without rule data).
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

func header(h map[string][]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9.\-]{1,253}(:[0-9]{1,5})?$`)

// FromAuditLog builds a redacted event. site comes from the writer's target, never from the request.
func FromAuditLog(site string, al plugintypes.AuditLog, now time.Time) Event {
	tx := al.Transaction()
	ev := Event{TS: now.UTC(), EventID: clean(tx.ID(), 64), Site: site, ClientIP: clean(tx.ClientIP(), 64), Severity: clean(tx.HighestSeverity(), 32)}
	if ts := tx.UnixTimestamp(); ts > 0 {
		ev.TS = time.Unix(0, ts).UTC()
	}
	ev.Engine = clean(tx.Producer().RuleEngine(), 32)
	if tx.HasRequest() {
		req := tx.Request()
		ev.Method = capStr(req.Method(), 16)
		ev.URI = redactURI(req.URI())
		if h := header(req.Headers(), "Host"); hostRE.MatchString(h) {
			ev.Host = strings.ToLower(h)
		}
		ev.UserAgent = capStr(header(req.Headers(), "User-Agent"), maxUA)
	}
	if tx.HasResponse() {
		ev.Status = tx.Response().Status()
	}
	ev.Action = "detected"
	if tx.IsInterrupted() {
		ev.Action = "blocked"
	}
	for _, m := range al.Messages() {
		d := m.Data()
		if isNil(d) || d.ID() == 0 {
			continue
		}
		if am := anomalyRE.FindStringSubmatch(d.Data() + " " + d.Msg()); am != nil {
			if n, err := strconv.Atoi(am[1]); err == nil && n > ev.Anomaly {
				ev.Anomaly = n
			}
		}
		if len(ev.Rules) >= maxRules {
			continue
		}
		var tags []string
		for _, t := range d.Tags() {
			if strings.HasPrefix(t, "attack-") || strings.HasPrefix(t, "paranoia-level/") || strings.HasPrefix(t, "teledata/") {
				tags = append(tags, clean(t, 64))
			}
		}
		ev.Rules = append(ev.Rules, Rule{
			ID: d.ID(), Msg: capStr(d.Msg(), maxMsg), Severity: clean(d.Severity().String(), 32),
			Data: redactData(d.Data()), Tags: tags,
		})
	}
	return ev
}

// FromRequest builds a redacted event for a decision taken outside Coraza (waf_intel). The same
// redaction rules apply: no body, no cookies, no Authorization header, sensitive query values masked.
func FromRequest(site, clientIP string, r *http.Request, now time.Time, eventID string) Event {
	ev := Event{TS: now.UTC(), EventID: clean(eventID, 64), Site: site, ClientIP: clean(clientIP, 64),
		Method: capStr(r.Method, 16), URI: redactURI(r.RequestURI), UserAgent: capStr(r.UserAgent(), maxUA)}
	if hostRE.MatchString(r.Host) {
		ev.Host = strings.ToLower(r.Host)
	}
	return ev
}

// RuleFor builds a rule entry with the same sanitization as Coraza matches.
func RuleFor(id int, msg, severity, data string, tags []string) Rule {
	clean := make([]string, 0, len(tags))
	for _, t := range tags {
		clean = append(clean, capStr(t, 64))
	}
	return Rule{ID: id, Msg: capStr(msg, maxMsg), Severity: capStr(severity, 32), Data: capStr(data, maxData), Tags: clean}
}
