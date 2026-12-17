package wafbehavior

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

// Minimal site rules: the JSON processor, and one "attack" rule on every argument.
const wsDirectives = `SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON"
SecRule ARGS "@contains attack-marker" "id:942999,phase:2,deny,status:403,log,tag:'attack-sqli'"`

// wsOrigin is an echo WebSocket server: it answers the handshake and echoes every data frame
// (unmasked), and records the messages and the extensions offer it received.
type wsOrigin struct {
	mu         sync.Mutex
	messages   []string
	extensions []string
}

func (o *wsOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.extensions = append(o.extensions, r.Header.Get("Sec-WebSocket-Extensions"))
	o.mu.Unlock()
	h := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		base64.StdEncoding.EncodeToString(h[:]))
	_ = rw.Flush()
	for {
		f, err := readFrame(rw.Reader, 1<<20)
		if err != nil || f.op == opClose {
			return
		}
		if f.op == opText || f.op == opBinary {
			o.mu.Lock()
			o.messages = append(o.messages, string(f.payload))
			o.mu.Unlock()
			_, _ = conn.Write(encodeFrame(f.op, f.payload, false, true))
		}
	}
}

func encodeFrame(op byte, payload []byte, masked, fin bool) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	out := []byte{b0}
	m := byte(0)
	if masked {
		m = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		out = append(out, m|byte(n))
	case n < 65536:
		out = append(out, m|126, byte(n>>8), byte(n))
	default:
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(n))
		out = append(append(out, m|127), l[:]...)
	}
	if !masked {
		return append(out, payload...)
	}
	key := [4]byte{1, 2, 3, 4}
	out = append(out, key[:]...)
	for i, c := range payload {
		out = append(out, c^key[i%4])
	}
	return out
}

type wsClient struct {
	conn net.Conn
	r    *bufio.Reader
}

func dialWS(t *testing.T, addr, extensions string) (*wsClient, int) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	req := "GET /ws?room=1 HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	if extensions != "" {
		req += "Sec-WebSocket-Extensions: " + extensions + "\r\n"
	}
	if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &wsClient{conn: conn, r: r}, resp.StatusCode
}

func (c *wsClient) send(t *testing.T, b []byte) {
	t.Helper()
	_, _ = c.conn.Write(b)
}

// next returns the next frame from the WAF (or an error when the connection closed).
func (c *wsClient) next() (frame, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	return readFrame(c.r, 1<<20)
}

func closeCode(f frame) int {
	if f.op != opClose || len(f.payload) < 2 {
		return 0
	}
	return int(f.payload[0])<<8 | int(f.payload[1])
}

type wsEnv struct {
	origin *wsOrigin
	waf    *httptest.Server
	spool  string
	h      *WebSocket
	nexts  int
}

func newWSEnv(t *testing.T, mode string, p behavior.WebSocket, maxConns int) *wsEnv {
	t.Helper()
	e := &wsEnv{origin: &wsOrigin{}}
	org := httptest.NewServer(e.origin)
	t.Cleanup(org.Close)
	e.spool = filepath.Join(tempSpoolDir(t), "spool")
	site := "ws-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	e.h = &WebSocket{common: common{Site: site, Policy: policyFile(t, site, behavior.Policy{WebSocket: &p}), Mode: mode, Spool: e.spool},
		Origin: org.URL, Directives: wsDirectives, MaxConns: maxConns, logger: zap.NewNop()}
	if err := e.h.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := e.h.setup(); err != nil {
		t.Fatal(err)
	}
	e.waf = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := e.h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			e.nexts++
			w.WriteHeader(http.StatusTeapot)
			return nil
		}))
		var he caddyhttp.HandlerError
		if err != nil {
			if ok := asHandlerError(err, &he); ok {
				w.WriteHeader(he.StatusCode)
			}
		}
	}))
	t.Cleanup(e.waf.Close)
	return e
}

func asHandlerError(err error, he *caddyhttp.HandlerError) bool {
	if h, ok := err.(caddyhttp.HandlerError); ok {
		*he = h
		return true
	}
	return false
}

func (e *wsEnv) addr() string { return strings.TrimPrefix(e.waf.URL, "http://") }

func (e *wsEnv) events(t *testing.T, rule int) int {
	t.Helper()
	time.Sleep(300 * time.Millisecond)
	n := 0
	files, _ := filepath.Glob(filepath.Join(e.spool, "*.ndjson*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		n += strings.Count(string(b), fmt.Sprintf(`"id":%d`, rule))
		if strings.Contains(string(b), "attack-marker") {
			t.Errorf("an event carries the message content")
		}
	}
	return n
}

var wsPolicy = behavior.WebSocket{MaxMessageBytes: 200, MessagesPerSecond: 20, IdleSeconds: 30}

func TestWebSocketBenignAndAttack(t *testing.T) {
	e := newWSEnv(t, "block", wsPolicy, 0)
	c, st := dialWS(t, e.addr(), "permessage-deflate; client_max_window_bits")
	if st != http.StatusSwitchingProtocols {
		t.Fatalf("handshake: %d", st)
	}
	c.send(t, encodeFrame(opText, []byte("hello"), true, true))
	if f, err := c.next(); err != nil || string(f.payload) != "hello" {
		t.Fatalf("benign message not echoed: %v %q", err, f.payload)
	}
	c.send(t, encodeFrame(opText, []byte(`{"q":"attack-marker"}`), true, true))
	if f, err := c.next(); err != nil || closeCode(f) != closePolicy {
		t.Fatalf("attack: want close 1008, got %v %d", err, closeCode(f))
	}
	time.Sleep(100 * time.Millisecond)
	e.origin.mu.Lock()
	defer e.origin.mu.Unlock()
	if len(e.origin.messages) != 1 {
		t.Fatalf("the origin received %v; the attack must not reach it", e.origin.messages)
	}
	if e.origin.extensions[0] != "" {
		t.Fatalf("extensions offer forwarded: %q", e.origin.extensions[0])
	}
	if n := e.events(t, RuleWSAttack); n != 1 {
		t.Fatalf("attack events: %d", n)
	}
}

func TestWebSocketMonitorModeRecordsAndPasses(t *testing.T) {
	e := newWSEnv(t, "monitor", wsPolicy, 0)
	c, _ := dialWS(t, e.addr(), "")
	c.send(t, encodeFrame(opText, []byte("q=attack-marker"), true, true))
	if f, err := c.next(); err != nil || string(f.payload) != "q=attack-marker" {
		t.Fatalf("monitor mode must pass the message: %v %q", err, f.payload)
	}
	if n := e.events(t, RuleWSAttack); n != 1 {
		t.Fatalf("attack events: %d", n)
	}
}

// Splitting an attack into fragments, with a ping in between, does not hide it.
func TestWebSocketFragmentedAttack(t *testing.T) {
	e := newWSEnv(t, "block", wsPolicy, 0)
	c, _ := dialWS(t, e.addr(), "")
	c.send(t, encodeFrame(opText, []byte("x attack-"), true, false))
	c.send(t, encodeFrame(opPing, []byte("p"), true, true))
	c.send(t, encodeFrame(opCont, []byte("marker"), true, true))
	f, err := c.next() // the ping is forwarded, the origin answers nothing to it
	for err == nil && f.op != opClose {
		f, err = c.next()
	}
	if closeCode(f) != closePolicy {
		t.Fatalf("fragmented attack: close %d (%v)", closeCode(f), err)
	}
}

func TestWebSocketLimitsAndProtocol(t *testing.T) {
	cases := map[string]struct {
		frames [][]byte
		code   int
	}{
		"message too large":    {[][]byte{encodeFrame(opText, []byte(strings.Repeat("a", 201)), true, true)}, closeTooBig},
		"fragments too large":  {[][]byte{encodeFrame(opText, []byte(strings.Repeat("a", 150)), true, false), encodeFrame(opCont, []byte(strings.Repeat("a", 60)), true, true)}, closeTooBig},
		"unmasked client":      {[][]byte{encodeFrame(opText, []byte("hi"), false, true)}, closeProtocol},
		"invalid UTF-8":        {[][]byte{encodeFrame(opText, []byte{0xff, 0xfe}, true, true)}, closeInvalid},
		"stray continuation":   {[][]byte{encodeFrame(opCont, []byte("x"), true, true)}, closeProtocol},
		"fragmented control":   {[][]byte{encodeFrame(opPing, []byte("x"), true, false)}, closeProtocol},
		"reserved bits (rsv1)": {[][]byte{append([]byte{0xC1}, encodeFrame(opText, []byte("x"), true, true)[1:]...)}, closeProtocol},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newWSEnv(t, "block", wsPolicy, 0)
			c, _ := dialWS(t, e.addr(), "")
			for _, b := range tc.frames {
				c.send(t, b)
			}
			f, err := c.next()
			if closeCode(f) != tc.code {
				t.Fatalf("close %d, want %d (%v)", closeCode(f), tc.code, err)
			}
		})
	}
	t.Run("message rate", func(t *testing.T) {
		e := newWSEnv(t, "block", behavior.WebSocket{MaxMessageBytes: 200, MessagesPerSecond: 5, IdleSeconds: 30}, 0)
		c, _ := dialWS(t, e.addr(), "")
		for i := 0; i < 30; i++ {
			c.send(t, encodeFrame(opText, []byte("m"), true, true))
		}
		var f frame
		var err error
		for err == nil && f.op != opClose {
			f, err = c.next()
		}
		if closeCode(f) != closePolicy {
			t.Fatalf("rate: close %d (%v)", closeCode(f), err)
		}
	})
}

func TestWebSocketConnectionLimitAndPlainRequests(t *testing.T) {
	e := newWSEnv(t, "block", wsPolicy, 1)
	c1, st := dialWS(t, e.addr(), "")
	if st != http.StatusSwitchingProtocols {
		t.Fatalf("first connection: %d", st)
	}
	if _, st := dialWS(t, e.addr(), ""); st != http.StatusServiceUnavailable {
		t.Fatalf("second connection over the limit: %d", st)
	}
	c1.conn.Close()
	time.Sleep(200 * time.Millisecond)
	if _, st := dialWS(t, e.addr(), ""); st != http.StatusSwitchingProtocols {
		t.Fatalf("connection slot not released: %d", st)
	}
	resp, err := http.Get(e.waf.URL + "/plain")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot || e.nexts != 1 {
		t.Fatalf("plain request not handed on: %d", resp.StatusCode)
	}
}
