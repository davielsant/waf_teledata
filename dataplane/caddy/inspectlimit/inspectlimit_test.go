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
	h := &Handler{MaxConcurrent: max, WaitTimeout: caddy.Duration(wait), logger: zap.NewNop()}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	h.slots = make(chan struct{}, h.MaxConcurrent)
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
