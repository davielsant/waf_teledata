package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Lab-only responses for the response-inspection tests (L-014): what a vulnerable or misconfigured
// origin might send back. Never part of the product.
//
//	/lab/sql-error      text/html with a MySQL error (CRS 951xxx)
//	/lab/java-error     text/html with a Java stack trace (CRS 952xxx)
//	/lab/php-error      text/html with a PHP warning (CRS 953xxx)
//	/lab/clean          text/html without anything to detect
//	/lab/big?kb=N       text/plain of N KiB, SQL error after the first 600 KiB
//	/lab/stream         text/event-stream, 5 events 200 ms apart
//	/lab/binary         image/png bytes with an SQL error string inside
//	/lab/gzip-error     the SQL error page gzip-encoded, whatever the request asked for
//	/lab/encoding       reports the Accept-Encoding the origin received
//	/lab/close          closes the connection without answering (the proxy answers 502)
//	/lab/ws             WebSocket echo (text and binary messages echoed; reports the extensions offer)
//	/lab/login-redirect login form (password "right" succeeds): 302 to /home, or to /login?error=1
//	/lab/login-text     login form or JSON: always 200, {"ok":true} or {"error":"Invalid credentials"}
//	/lab/headers        an application's own headers: X-Powered-By, Server and its own X-Frame-Options DENY
var sqlError = "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '1'' at line 1</body></html>"

func labResponse(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/lab/sql-error":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, sqlError)
	case "/lab/java-error":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<pre>java.lang.NullPointerException\n\tat com.example.OrderService.find(OrderService.java:42)\n\tat java.base/java.lang.Thread.run(Thread.java:833)</pre>")
	case "/lab/php-error":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<b>Warning</b>:  mysql_fetch_array() expects parameter 1 to be resource, boolean given in <b>/var/www/html/index.php</b> on line <b>12</b>")
	case "/lab/clean":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body>Your order has been placed.</body></html>")
	case "/lab/big":
		kb := 1024
		_, _ = fmt.Sscanf(r.URL.Query().Get("kb"), "%d", &kb)
		if kb < 1 || kb > 8192 {
			kb = 1024
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		line := strings.Repeat("all good here ", 73) + "\n" // 1023 bytes
		for i := 0; i < kb; i++ {
			if i == 600 {
				fmt.Fprint(w, sqlError+"\n")
			}
			fmt.Fprint(w, line)
		}
	case "/lab/stream":
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		f, _ := w.(http.Flusher)
		for i := 0; i < 5; i++ {
			fmt.Fprintf(w, "data: tick %d %d\n\n", i, time.Now().UnixMilli())
			if f != nil {
				f.Flush()
			}
			time.Sleep(200 * time.Millisecond)
		}
	case "/lab/binary":
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(append([]byte("\x89PNG\r\n\x1a\n"), []byte(sqlError)...))
	case "/lab/gzip-error":
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		_, _ = zw.Write([]byte(sqlError))
		_ = zw.Close()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(b.Bytes())
	case "/lab/close":
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = conn.Close()
		}
	case "/lab/ws":
		wsEcho(w, r)
	case "/lab/login-redirect":
		if labPassword(r) == "right" {
			http.Redirect(w, r, "/home", http.StatusFound)
		} else {
			http.Redirect(w, r, "/login?error=1", http.StatusFound)
		}
	case "/lab/login-text":
		w.Header().Set("Content-Type", "application/json")
		if labPassword(r) == "right" {
			fmt.Fprint(w, `{"ok":true}`)
		} else {
			fmt.Fprint(w, `{"error":"Invalid credentials"}`)
		}
	case "/lab/headers":
		w.Header().Set("X-Powered-By", "PHP/8.3.0")
		w.Header().Set("Server", "Apache/2.4.62")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "headers\n")
	case "/lab/encoding":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "accept-encoding=%q\n", r.Header.Get("Accept-Encoding"))
	default:
		return false
	}
	return true
}

// labPassword returns the "password" field of a form or JSON body.
func labPassword(r *http.Request) string {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil {
			p, _ := m["password"].(string)
			return p
		}
		return ""
	}
	q, _ := url.ParseQuery(string(b))
	return q.Get("password")
}

// wsEcho answers a WebSocket handshake and echoes data messages; its first message reports the
// Sec-WebSocket-Extensions header it received (the WAF must not forward a compression offer).
func wsEcho(w http.ResponseWriter, r *http.Request) {
	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		base64.StdEncoding.EncodeToString(sum[:]))
	_ = rw.Flush()
	_, _ = conn.Write(wsFrame(0x1, []byte(fmt.Sprintf("extensions=%q", r.Header.Get("Sec-WebSocket-Extensions")))))
	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		op, payload, err := wsRead(rw.Reader)
		if err != nil || op == 0x8 {
			return
		}
		if op == 0x1 || op == 0x2 {
			_, _ = conn.Write(wsFrame(op, payload))
		}
	}
}

func wsFrame(op byte, p []byte) []byte {
	out := []byte{0x80 | op}
	switch n := len(p); {
	case n < 126:
		out = append(out, byte(n))
	case n < 65536:
		out = append(out, 126, byte(n>>8), byte(n))
	default:
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(n))
		out = append(append(out, 127), l[:]...)
	}
	return append(out, p...)
}

// wsRead reads one (masked, unfragmented) client frame of at most 1 MiB.
func wsRead(r *bufio.Reader) (byte, []byte, error) {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:2]); err != nil {
		return 0, nil, err
	}
	op, n := h[0]&0x0f, int(h[1]&0x7f)
	switch n {
	case 126:
		if _, err := io.ReadFull(r, h[:2]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(h[:2]))
	case 127:
		if _, err := io.ReadFull(r, h[:8]); err != nil {
			return 0, nil, err
		}
		n = int(binary.BigEndian.Uint64(h[:8]))
	}
	if n > 1<<20 {
		return 0, nil, fmt.Errorf("frame too large")
	}
	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return 0, nil, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return op, p, nil
}
