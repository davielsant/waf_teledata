package inspectlimit

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func newHandler(t *testing.T, max int, wait time.Duration) *Handler {
	t.Helper()
	return newSiteHandler(t, &Handler{MaxConcurrent: max, WaitTimeout: caddy.Duration(wait), Site: t.Name()})
}

func newSiteHandler(t *testing.T, h *Handler) *Handler {
	t.Helper()
	h.logger = zap.NewNop()
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	h.setup()
	return h
}

// blockingNext holds every request until release is closed, and counts how many reached it.
type blockingNext struct {
	mu      sync.Mutex
	reached int
	entered chan struct{}
	release chan struct{}
}

func (b *blockingNext) ServeHTTP(w http.ResponseWriter, r *http.Request) error {
	b.mu.Lock()
	b.reached++
	b.mu.Unlock()
	b.entered <- struct{}{}
	<-b.release
	w.WriteHeader(http.StatusOK)
	return nil
}

func statusOf(err error) int {
	var he caddyhttp.HandlerError
	if errors.As(err, &he) {
		return he.StatusCode
	}
	if err != nil {
		return -1
	}
	return http.StatusOK
}

func TestRefusesWhenFullAndNeverCallsNext(t *testing.T) {
	h := newHandler(t, 1, 50*time.Millisecond)
	next := &blockingNext{entered: make(chan struct{}, 4), release: make(chan struct{})}

	first := make(chan error, 1)
	go func() {
		first <- h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil), next)
	}()
	<-next.entered

	rec := httptest.NewRecorder()
	err := h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil), next)
	if got := statusOf(err); got != http.StatusServiceUnavailable {
		t.Fatalf("second request: status %d, want 503", got)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("missing Retry-After")
	}
	next.mu.Lock()
	reached := next.reached
	next.mu.Unlock()
	if reached != 1 {
		t.Fatalf("refused request reached the next handler (reached=%d)", reached)
	}

	close(next.release)
	if err := <-first; err != nil {
		t.Fatalf("first request: %v", err)
	}
	// The slot is free again.
	next2 := &blockingNext{entered: make(chan struct{}, 1), release: make(chan struct{})}
	close(next2.release)
	if err := h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil), next2); err != nil {
		t.Fatalf("after release: %v", err)
	}
}

func TestConcurrencyNeverExceedsLimit(t *testing.T) {
	const max, total = 3, 40
	h := newHandler(t, max, 2*time.Second)
	var mu sync.Mutex
	inFlight, peak := 0, 0
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		mu.Lock()
		inFlight++
		if inFlight > peak {
			peak = inFlight
		}
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return nil
	})
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), next); err != nil {
				t.Errorf("unexpected refusal: %v", err)
			}
		}()
	}
	wg.Wait()
	if peak > max {
		t.Fatalf("peak concurrency %d exceeds limit %d", peak, max)
	}
}

func TestValidateRejectsMissingLimit(t *testing.T) {
	if err := (&Handler{}).Validate(); err == nil {
		t.Fatal("max_concurrent 0 must be rejected")
	}
}

// hold sends one request through h and keeps it in inspection until the returned func is called.
func hold(t *testing.T, h *Handler) func() {
	t.Helper()
	next := &blockingNext{entered: make(chan struct{}, 1), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil), next)
	}()
	<-next.entered
	return func() {
		close(next.release)
		if err := <-done; err != nil {
			t.Errorf("held request: %v", err)
		}
	}
}

func free() caddyhttp.Handler {
	return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })
}

// One organization's sites share its bound; another organization is not affected by it.
func TestOrganizationBoundIsSharedAndIsolated(t *testing.T) {
	TakeStats()
	w := caddy.Duration(30 * time.Millisecond)
	a1 := newSiteHandler(t, &Handler{MaxConcurrent: 4, WaitTimeout: w, Site: "org1-a", Org: "org-1", OrgMaxConcurrent: 1})
	a2 := newSiteHandler(t, &Handler{MaxConcurrent: 4, WaitTimeout: w, Site: "org1-b", Org: "org-1", OrgMaxConcurrent: 1})
	b1 := newSiteHandler(t, &Handler{MaxConcurrent: 4, WaitTimeout: w, Site: "org2-a", Org: "org-2", OrgMaxConcurrent: 1})
	release := hold(t, a1)
	if got := statusOf(a2.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), free())); got != http.StatusServiceUnavailable {
		t.Fatalf("second site of the same organization: %d, want 503", got)
	}
	if got := statusOf(b1.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), free())); got != http.StatusOK {
		t.Fatalf("another organization was affected: %d", got)
	}
	release()
	st := TakeStats()
	if st["org1-b"].RefusedOrg != 1 || st["org1-a"].Admitted != 1 || st["org2-a"].Admitted != 1 {
		t.Fatalf("stats %+v", st)
	}
	if st["org1-a"].PeakInflight != 1 || st["org1-a"].Limit != 4 {
		t.Fatalf("peak/limit %+v", st["org1-a"])
	}
}

// The node bound applies across organizations.
func TestNodeBound(t *testing.T) {
	TakeStats()
	w := caddy.Duration(30 * time.Millisecond)
	a := newSiteHandler(t, &Handler{MaxConcurrent: 4, WaitTimeout: w, Site: "node-a", NodeMaxConcurrent: 1})
	b := newSiteHandler(t, &Handler{MaxConcurrent: 4, WaitTimeout: w, Site: "node-b", Org: "x", OrgMaxConcurrent: 4, NodeMaxConcurrent: 1})
	release := hold(t, a)
	if got := statusOf(b.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), free())); got != http.StatusServiceUnavailable {
		t.Fatalf("node bound not applied: %d", got)
	}
	release()
	// The refused request released the site and organization slots it had taken: b admits again.
	if got := statusOf(b.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), free())); got != http.StatusOK {
		t.Fatalf("slots leaked after a node refusal: %d", got)
	}
	if st := TakeStats()["node-b"]; st.RefusedNode != 1 || st.Admitted != 1 {
		t.Fatalf("stats %+v", st)
	}
}
