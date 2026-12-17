package wafevents

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Effective status of security events (L-023).
//
// Coraza's audit log does not carry the status of an interruption. waf_events_tx runs just before
// coraza_waf: it gives the request its own ID, which Coraza takes as the transaction ID through
// tx_id_req_header (an ID sent by the client is discarded), and holds the transaction's events
// until the request is over. Then it records the status the client actually received and where it
// came from:
//
//	waf     the WAF refused the request or the response (Coraza interruption)
//	proxy   the proxy failed to get a response (for example 502, 504)
//	origin  the origin's own response (detection-mode events)
//
// No status is invented: when none is known the field stays empty. The ID is returned to the
// client in X-Request-Id and passed to the origin in X-Waf-Request-Id, so a refusal page, the
// origin's logs and the event can be matched.

// TxHeader carries the request ID to Coraza and the origin.
const TxHeader = "X-Waf-Request-Id"

// Status sources.
const (
	SourceWAF    = "waf"
	SourceProxy  = "proxy"
	SourceOrigin = "origin"
)

func init() {
	caddy.RegisterModule(TxStatus{})
	httpcaddyfile.RegisterHandlerDirective("waf_events_tx", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		m := new(TxStatus)
		return m, m.UnmarshalCaddyfile(h.Dispenser)
	})
}

// TxStatus is the waf_events_tx handler.
type TxStatus struct{}

// CaddyModule returns the Caddy module information.
func (TxStatus) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.waf_events_tx", New: func() caddy.Module { return new(TxStatus) }}
}

// UnmarshalCaddyfile accepts the bare directive.
func (h *TxStatus) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() || d.NextBlock(0) {
			return d.Err("waf_events_tx takes no options")
		}
	}
	return nil
}

type pendingTx struct {
	mu     sync.Mutex
	events []pendingEvent
}

type pendingEvent struct {
	ev Event
	sp *Spooler
}

var pending sync.Map // request ID -> *pendingTx

// hold keeps an event of a transaction whose request is still being served; false when no
// waf_events_tx handler is waiting for it.
func hold(ev Event, sp *Spooler) bool {
	v, ok := pending.Load(ev.EventID)
	if !ok {
		return false
	}
	p := v.(*pendingTx)
	p.mu.Lock()
	p.events = append(p.events, pendingEvent{ev, sp})
	p.mu.Unlock()
	return true
}

type recorder struct {
	*caddyhttp.ResponseWriterWrapper
	status int
	wrote  bool
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 && code >= 200 {
		r.status = code
	}
	r.ResponseWriterWrapper.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriterWrapper.Write(b)
}

func newRequestID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ServeHTTP assigns the request ID, serves the request, then completes and spools its events.
func (h TxStatus) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	id := newRequestID()
	r.Header.Del(TxHeader)
	r.Header.Set(TxHeader, id)
	w.Header().Set("X-Request-Id", id)
	p := &pendingTx{}
	pending.Store(id, p)
	rec := &recorder{ResponseWriterWrapper: &caddyhttp.ResponseWriterWrapper{ResponseWriter: w}}
	var err error
	defer func() {
		pending.Delete(id)
		status, proxyErr := rec.status, false
		var he caddyhttp.HandlerError
		if errors.As(err, &he) {
			status, proxyErr = he.StatusCode, true
			if status == 0 {
				status = http.StatusInternalServerError
			}
		} else if status == 0 && rec.wrote {
			status = http.StatusOK
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, pe := range p.events {
			ev := pe.ev
			switch {
			case ev.Action == "blocked":
				ev.StatusSource = SourceWAF
			case proxyErr:
				ev.StatusSource = SourceProxy
			case status != 0:
				ev.StatusSource = SourceOrigin
			}
			if status != 0 {
				ev.Status = status
			}
			_ = pe.sp.EnqueueEvent(ev)
		}
	}()
	err = next.ServeHTTP(rec, r)
	return err
}

var (
	_ caddyhttp.MiddlewareHandler = TxStatus{}
	_ caddyfile.Unmarshaler       = (*TxStatus)(nil)
)
