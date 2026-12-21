package wafbehavior

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/corazawaf/coraza/v3"
	"go.uber.org/zap"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

// WebSocket is the waf_websocket handler (Phase 10, L-004). For a site with a websocket policy it
// proxies WebSocket connections itself, after Coraza has inspected the upgrade request, and inspects
// every complete message with the site's own CRS rules:
//
//   - The upgrade request goes to the origin without Sec-WebSocket-Extensions, so no compression is
//     negotiated: a compressed message could not be inspected.
//   - Frames are parsed in both directions (RFC 6455): client frames must be masked and origin frames
//     not; control frames must be short and unfragmented; reserved bits must be zero; fragments are
//     reassembled up to max_message_bytes (1009 beyond); text must be UTF-8 (1007); messages per
//     second per direction are bounded (1008); an idle connection is closed.
//   - A complete client message is evaluated as a synthetic Coraza transaction (POST to the upgrade
//     path; JSON messages with the JSON processor, others as the form field "message"), so the
//     site's CRS rules, paranoia level and exclusions apply. In block mode an attack closes the
//     connection with 1008 and the message never reaches the origin; in monitor mode it is recorded
//     and passed. Binary messages are inspected when inspect_binary is set and they are UTF-8.
//   - Origin messages are inspected the same way when inspect_server is set, and only recorded.
//
// After the handshake the connection is served outside the request, so a long-lived connection
// does not hold one of the site's inspection slots; connections per site are bounded instead.
// Events name the rule, the direction and the message number, never the content.
type WebSocket struct {
	common
	Origin        string `json:"origin"`
	TLSServerName string `json:"tls_server_name,omitempty"`
	TLSInsecure   bool   `json:"tls_insecure_skip_verify,omitempty"`
	Directives    string `json:"directives"`
	MaxConns      int    `json:"max_connections,omitempty"`

	policy *behavior.WebSocket
	waf    coraza.WAF
	em     *emitter
	logger *zap.Logger
	now    func() time.Time
	conns  *atomic.Int64
	dial   func(ctx context.Context) (net.Conn, error)
}

// Rule IDs of waf_websocket events.
const (
	RuleWSAttack     = 101200 // client message matched the site's CRS rules
	RuleWSProtocol   = 101201 // protocol violation (masking, reserved bits, control frames, UTF-8)
	RuleWSLimit      = 101202 // message size, message rate or connection limit
	RuleWSServerSide = 101203 // origin message matched CRS rules (inspect_server, log only)
)

// Close codes (RFC 6455 §7.4.1).
const (
	closeNormal    = 1000
	closeProtocol  = 1002
	closeInvalid   = 1007
	closePolicy    = 1008
	closeTooBig    = 1009
	closeInternal  = 1011
	defaultMaxConn = 1000
)

var wsConns sync.Map // site -> *atomic.Int64, survives reloads

// CaddyModule returns the Caddy module information.
func (WebSocket) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.waf_websocket", New: func() caddy.Module { return new(WebSocket) }}
}

// UnmarshalCaddyfile parses the common options plus origin, tls_server_name,
// tls_insecure_skip_verify, max_connections and directives (a backquoted block).
func (h *WebSocket) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	return h.common.unmarshalWith(d, func(key, val string) error {
		switch key {
		case "origin":
			h.Origin = val
		case "tls_server_name":
			h.TLSServerName = val
		case "tls_insecure_skip_verify":
			h.TLSInsecure = val == "true"
		case "directives":
			h.Directives = val
		case "max_connections":
			n, err := strconv.Atoi(val)
			if err != nil {
				return err
			}
			h.MaxConns = n
		default:
			return fmt.Errorf("unknown option %q", key)
		}
		return nil
	})
}

// Validate checks the directive.
func (h *WebSocket) Validate() error {
	u, err := url.Parse(h.Origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("waf_websocket: origin must be an http or https URL")
	}
	if h.Directives == "" {
		return fmt.Errorf("waf_websocket: directives required")
	}
	if h.MaxConns < 0 {
		return fmt.Errorf("waf_websocket: negative max_connections")
	}
	return h.validate("waf_websocket")
}

// Provision compiles the site's rules for message inspection; an error fails the configuration
// (the agent keeps the last good bundle).
func (h *WebSocket) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	return h.setup()
}

// Cleanup releases the WAF's share of Coraza's compiled-pattern cache when the configuration is
// replaced. Connections still open keep inspecting: their rules hold their own references.
func (h *WebSocket) Cleanup() error {
	if c, ok := h.waf.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (h *WebSocket) setup() error {
	if h.now == nil {
		h.now = time.Now
	}
	p, err := loadPolicy(h.Policy, h.Site)
	if err != nil {
		return fmt.Errorf("waf_websocket: %w", err)
	}
	if p.WebSocket == nil {
		return fmt.Errorf("waf_websocket: site %s has no websocket policy", h.Site)
	}
	h.policy = p.WebSocket
	if h.MaxConns == 0 {
		h.MaxConns = defaultMaxConn
	}
	if h.waf, err = coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(h.Directives)); err != nil {
		return fmt.Errorf("waf_websocket: site rules: %w", err)
	}
	if h.em, err = newEmitter(h.Site, h.Spool); err != nil {
		return fmt.Errorf("waf_websocket: %w", err)
	}
	c, _ := wsConns.LoadOrStore(h.Site, new(atomic.Int64))
	h.conns = c.(*atomic.Int64)
	if h.dial == nil {
		u, _ := url.Parse(h.Origin)
		host := u.Host
		if u.Port() == "" {
			if u.Scheme == "https" {
				host += ":443"
			} else {
				host += ":80"
			}
		}
		d := &net.Dialer{Timeout: 10 * time.Second}
		if u.Scheme == "https" {
			name := h.TLSServerName
			if name == "" {
				name = u.Hostname()
			}
			cfg := &tls.Config{ServerName: name, InsecureSkipVerify: h.TLSInsecure, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}} //nolint:gosec // explicit, per-site origin setting
			h.dial = func(ctx context.Context) (net.Conn, error) {
				return (&tls.Dialer{NetDialer: d, Config: cfg}).DialContext(ctx, "tcp", host)
			}
		} else {
			h.dial = func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, "tcp", host) }
		}
	}
	return nil
}

func isUpgrade(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

// hopHeaders are not forwarded to the origin (RFC 9110 §7.6.1), plus the extensions offer.
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer",
	"Transfer-Encoding", "Upgrade", "Sec-Websocket-Extensions"}

// ServeHTTP proxies a WebSocket upgrade; any other request goes on to the next handler.
func (h *WebSocket) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if !isUpgrade(r) {
		return next.ServeHTTP(w, r)
	}
	now := h.now()
	ip := clientIP(r)
	if key, err := base64.StdEncoding.DecodeString(r.Header.Get("Sec-WebSocket-Key")); err != nil || len(key) != 16 || r.Header.Get("Sec-WebSocket-Version") != "13" {
		h.em.emit(r, ip, now, "ws|proto|"+ip, time.Minute, event{action: "blocked", status: 400, severity: "WARNING", rule: RuleWSProtocol,
			category: "protocol", msg: "Invalid WebSocket handshake", data: "handshake"})
		return caddyhttp.Error(http.StatusBadRequest, fmt.Errorf("invalid WebSocket handshake"))
	}
	if n := h.conns.Add(1); n > int64(h.MaxConns) {
		h.conns.Add(-1)
		h.em.emit(r, ip, now, "ws|conns", time.Minute, event{action: "blocked", status: 503, severity: "WARNING", rule: RuleWSLimit,
			category: "dos", msg: "WebSocket connection limit reached", data: fmt.Sprintf("max_connections %d", h.MaxConns)})
		w.Header().Set("Retry-After", "5")
		return caddyhttp.Error(http.StatusServiceUnavailable, fmt.Errorf("websocket connection limit"))
	}
	release := func() { h.conns.Add(-1) }
	up, err := h.dial(r.Context())
	if err != nil {
		release()
		return caddyhttp.Error(http.StatusBadGateway, fmt.Errorf("websocket origin: %w", err))
	}
	out := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: r.URL.Path, RawQuery: r.URL.RawQuery}, Host: r.Host,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: r.Header.Clone()}
	for _, k := range hopHeaders {
		out.Header.Del(k)
	}
	out.Header.Set("Connection", "Upgrade")
	out.Header.Set("Upgrade", "websocket")
	if ip != "" {
		out.Header.Set("X-Forwarded-For", ip)
	}
	out.Header.Set("X-Forwarded-Proto", "https")
	out.Header.Set("X-Forwarded-Host", r.Host)
	_ = up.SetDeadline(time.Now().Add(15 * time.Second))
	if err := out.Write(up); err != nil {
		up.Close()
		release()
		return caddyhttp.Error(http.StatusBadGateway, fmt.Errorf("websocket origin: %w", err))
	}
	upr := bufio.NewReader(up)
	resp, err := http.ReadResponse(upr, out)
	if err != nil {
		up.Close()
		release()
		return caddyhttp.Error(http.StatusBadGateway, fmt.Errorf("websocket origin: %w", err))
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		// The origin refused the upgrade: relay its answer as an ordinary response.
		defer resp.Body.Close()
		defer up.Close()
		defer release()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
		return nil
	}
	if resp.Header.Get("Sec-WebSocket-Extensions") != "" {
		up.Close()
		release()
		return caddyhttp.Error(http.StatusBadGateway, fmt.Errorf("websocket origin negotiated an extension that was not offered"))
	}
	_ = up.SetDeadline(time.Time{})
	client, crw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		up.Close()
		release()
		return caddyhttp.Error(http.StatusInternalServerError, fmt.Errorf("websocket hijack: %w", err))
	}
	if err := resp.Write(client); err != nil {
		client.Close()
		up.Close()
		release()
		return nil
	}
	c := &wsConn{h: h, r: r.Clone(context.Background()), ip: ip, client: client, origin: up}
	go func() {
		defer release()
		c.serve(crw.Reader, upr)
	}()
	return nil
}

// ---- frames ----

type frame struct {
	fin     bool
	rsv     byte
	op      byte
	masked  bool
	payload []byte // unmasked
	raw     []byte // the frame as received, forwarded unchanged
}

const (
	opCont   = 0x0
	opText   = 0x1
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA
)

var errTooBig = errors.New("frame larger than the message limit")

// readFrame reads one frame; a payload over max is refused before it is read.
func readFrame(r *bufio.Reader, max int) (frame, error) {
	var hdr [14]byte
	if _, err := io.ReadFull(r, hdr[:2]); err != nil {
		return frame{}, err
	}
	f := frame{fin: hdr[0]&0x80 != 0, rsv: hdr[0] & 0x70, op: hdr[0] & 0x0f, masked: hdr[1]&0x80 != 0}
	n := int(hdr[1] & 0x7f)
	hl := 2
	switch n {
	case 126:
		if _, err := io.ReadFull(r, hdr[2:4]); err != nil {
			return frame{}, err
		}
		n, hl = int(binary.BigEndian.Uint16(hdr[2:4])), 4
	case 127:
		if _, err := io.ReadFull(r, hdr[2:10]); err != nil {
			return frame{}, err
		}
		l := binary.BigEndian.Uint64(hdr[2:10])
		if l > uint64(max) {
			return frame{}, errTooBig
		}
		n, hl = int(l), 10
	}
	if n > max {
		return frame{}, errTooBig
	}
	var mask [4]byte
	if f.masked {
		if _, err := io.ReadFull(r, hdr[hl:hl+4]); err != nil {
			return frame{}, err
		}
		copy(mask[:], hdr[hl:hl+4])
		hl += 4
	}
	f.raw = make([]byte, hl+n)
	copy(f.raw, hdr[:hl])
	if _, err := io.ReadFull(r, f.raw[hl:]); err != nil {
		return frame{}, err
	}
	f.payload = make([]byte, n)
	copy(f.payload, f.raw[hl:])
	if f.masked {
		for i := range f.payload {
			f.payload[i] ^= mask[i%4]
		}
	}
	return f, nil
}

// closeFrame builds an unmasked close frame (sent to the client) or a masked one (to the origin).
func closeFrame(code int, masked bool) []byte {
	payload := []byte{byte(code >> 8), byte(code)}
	if !masked {
		return append([]byte{0x80 | opClose, byte(len(payload))}, payload...)
	}
	key := [4]byte{0x5a, 0x17, 0xc3, 0x9e}
	out := []byte{0x80 | opClose, 0x80 | byte(len(payload)), key[0], key[1], key[2], key[3]}
	for i, b := range payload {
		out = append(out, b^key[i%4])
	}
	return out
}

// ---- connection ----

type wsConn struct {
	h              *WebSocket
	r              *http.Request
	ip             string
	client, origin net.Conn
	once           sync.Once
	msgs           atomic.Int64
}

// shutdown sends close frames with code to both sides (best effort) and closes the connections.
func (c *wsConn) shutdown(code int) {
	c.once.Do(func() {
		_ = c.client.SetWriteDeadline(time.Now().Add(time.Second))
		_ = c.origin.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = c.client.Write(closeFrame(code, false))
		_, _ = c.origin.Write(closeFrame(closeNormal, true))
		c.client.Close()
		c.origin.Close()
	})
}

func (c *wsConn) serve(clientR, originR *bufio.Reader) {
	done := make(chan struct{}, 2)
	go func() { c.pump(clientR, c.client, c.origin, true); done <- struct{}{} }()
	go func() { c.pump(originR, c.origin, c.client, false); done <- struct{}{} }()
	<-done
	c.shutdown(closeNormal)
	<-done
}

// pump reads frames from src (fromClient: the client side) and forwards complete, inspected
// messages and control frames to dst.
func (c *wsConn) pump(r *bufio.Reader, src, dst net.Conn, fromClient bool) {
	p := c.h.policy
	idle := time.Duration(p.IdleSeconds) * time.Second
	tokens, last := float64(p.MessagesPerSecond), c.h.now()
	var msg []frame
	size := 0
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		f, err := readFrame(r, p.MaxMessageBytes)
		if err != nil {
			if errors.Is(err, errTooBig) {
				c.violation(fromClient, RuleWSLimit, "dos", "WebSocket message larger than max_message_bytes", closeTooBig)
			}
			return
		}
		switch {
		case f.rsv != 0:
			c.violation(fromClient, RuleWSProtocol, "protocol", "WebSocket frame with reserved bits (no extension negotiated)", closeProtocol)
			return
		case f.masked != fromClient:
			c.violation(fromClient, RuleWSProtocol, "protocol", "WebSocket frame masking violates RFC 6455", closeProtocol)
			return
		case f.op >= 0x8 && (!f.fin || len(f.payload) > 125):
			c.violation(fromClient, RuleWSProtocol, "protocol", "Fragmented or oversized WebSocket control frame", closeProtocol)
			return
		case f.op != opCont && f.op != opText && f.op != opBinary && f.op != opClose && f.op != opPing && f.op != opPong:
			c.violation(fromClient, RuleWSProtocol, "protocol", "Unknown WebSocket opcode", closeProtocol)
			return
		}
		// Message rate (data messages and control frames), token bucket per direction.
		now := c.h.now()
		tokens += now.Sub(last).Seconds() * float64(p.MessagesPerSecond)
		if max := float64(p.MessagesPerSecond); tokens > max {
			tokens = max
		}
		last = now
		if f.op >= 0x8 || f.fin {
			if tokens < 1 {
				c.violation(fromClient, RuleWSLimit, "dos", "WebSocket message rate above messages_per_second", closePolicy)
				return
			}
			tokens--
		}
		if f.op >= 0x8 { // control frames may come between fragments and are forwarded at once
			if _, err := dst.Write(f.raw); err != nil || f.op == opClose {
				return
			}
			continue
		}
		if (f.op == opCont) != (len(msg) > 0) {
			c.violation(fromClient, RuleWSProtocol, "protocol", "WebSocket continuation frame out of sequence", closeProtocol)
			return
		}
		if size += len(f.payload); size > p.MaxMessageBytes {
			c.violation(fromClient, RuleWSLimit, "dos", "WebSocket message larger than max_message_bytes", closeTooBig)
			return
		}
		msg = append(msg, f)
		if !f.fin {
			continue
		}
		data := make([]byte, 0, size)
		for _, m := range msg {
			data = append(data, m.payload...)
		}
		text := msg[0].op == opText
		if text && !utf8.Valid(data) {
			c.violation(fromClient, RuleWSProtocol, "protocol", "WebSocket text message is not UTF-8", closeInvalid)
			return
		}
		if (text || (p.InspectBinary && utf8.Valid(data))) && (fromClient || p.InspectServer) {
			if !c.inspect(data, fromClient) {
				return
			}
		}
		for _, m := range msg {
			if _, err := dst.Write(m.raw); err != nil {
				return
			}
		}
		msg, size = msg[:0], 0
	}
}

func (c *wsConn) direction(fromClient bool) string {
	if fromClient {
		return "client"
	}
	return "origin"
}

// violation records a protocol or limit violation and closes the connection.
func (c *wsConn) violation(fromClient bool, rule int, category, msg string, code int) {
	block := c.h.Mode == "block"
	action, status := "detected", 0
	if block || rule != RuleWSAttack {
		action, status = "blocked", code // protocol and limit violations always close: they are not inspectable
	}
	c.h.em.emit(c.r, c.ip, c.h.now(), fmt.Sprintf("ws|%d|%s|%s", rule, c.ip, c.direction(fromClient)), time.Minute,
		event{action: action, status: status, severity: "WARNING", rule: rule, category: category, msg: msg,
			data: fmt.Sprintf("%s side, close %d", c.direction(fromClient), code)})
	c.shutdown(code)
}

// inspect evaluates one message with the site's rules and returns false when the connection must
// close. Inspection that cannot run closes the connection (fail closed, 1011).
func (c *wsConn) inspect(data []byte, fromClient bool) bool {
	n := c.msgs.Add(1)
	rules, interrupted, err := evaluateMessage(c.h.waf, c.r, c.ip, data)
	if err != nil {
		c.h.logger.Warn("websocket message inspection failed", zap.String("site", c.h.Site), zap.Error(err))
		c.shutdown(closeInternal)
		return false
	}
	if !interrupted {
		return true
	}
	ids := make([]string, len(rules))
	for i, id := range rules {
		ids[i] = strconv.Itoa(id)
	}
	data2 := fmt.Sprintf("%s message %d, rules %s", c.direction(fromClient), n, strings.Join(ids, ","))
	if !fromClient {
		c.h.em.emit(c.r, c.ip, c.h.now(), "ws|server|"+c.ip, time.Minute, event{action: "detected", severity: "WARNING",
			rule: RuleWSServerSide, category: "disclosure", msg: "WebSocket message from the origin matched the site's rules", data: data2})
		return true
	}
	block := c.h.Mode == "block"
	action, severity, status := "detected", "WARNING", 0
	if block {
		action, severity, status = "blocked", "CRITICAL", closePolicy
	}
	c.h.em.emit(c.r, c.ip, c.h.now(), fmt.Sprintf("ws|attack|%s|%d", c.ip, n), 0, event{action: action, status: status, severity: severity,
		rule: RuleWSAttack, category: "websocket", msg: "WebSocket message matched the site's rules", data: data2})
	if block {
		c.shutdown(closePolicy)
		return false
	}
	return true
}

// evaluateMessage runs one message through the site's Coraza rules as a POST to the upgrade path.
// It returns the matched rule IDs that carry an attack tag, and whether the rules interrupted.
func evaluateMessage(waf coraza.WAF, r *http.Request, ip string, data []byte) ([]int, bool, error) {
	tx := waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	tx.ProcessConnection(ip, 0, "", 0)
	tx.ProcessURI(r.URL.RequestURI(), http.MethodPost, "HTTP/1.1")
	tx.AddRequestHeader("Host", r.Host)
	tx.AddRequestHeader("User-Agent", r.UserAgent())
	body := data
	trimmed := strings.TrimSpace(string(data))
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid(data) {
		tx.AddRequestHeader("Content-Type", "application/json")
	} else {
		tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
		body = []byte("message=" + url.QueryEscape(string(data)))
	}
	tx.AddRequestHeader("Content-Length", strconv.Itoa(len(body)))
	collect := func() []int {
		var ids []int
		for _, m := range tx.MatchedRules() {
			for _, tag := range m.Rule().Tags() {
				if strings.HasPrefix(tag, "attack-") || strings.HasPrefix(tag, "teledata/") {
					ids = append(ids, m.Rule().ID())
					break
				}
			}
		}
		sort.Ints(ids)
		return ids
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return collect(), true, nil
	}
	if it, _, err := tx.WriteRequestBody(body); err != nil {
		return nil, false, err
	} else if it != nil {
		return collect(), true, nil
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return nil, false, err
	}
	return collect(), it != nil, nil
}

var (
	_ caddy.Provisioner           = (*WebSocket)(nil)
	_ caddy.CleanerUpper          = (*WebSocket)(nil)
	_ caddy.Validator             = (*WebSocket)(nil)
	_ caddyhttp.MiddlewareHandler = (*WebSocket)(nil)
	_ caddyfile.Unmarshaler       = (*WebSocket)(nil)
)
