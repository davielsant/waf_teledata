// lab-origin is a minimal origin server for lab and end-to-end tests only. It answers every request
// with its name, so tests can prove which origin a host was routed to.
package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"
)

func main() {
	name := os.Getenv("ORIGIN_NAME")
	addr := os.Getenv("ORIGIN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := &http.Server{
		Addr:              addr,
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprintf(w, "origin=%s host=%s path=%s\n", name, r.Host, r.URL.Path)
		}),
	}
	logger.Info("lab origin listening", "name", name, "addr", addr)
	if err := srv.ListenAndServe(); err != nil {
		logger.Error("listen", "err", err)
		os.Exit(1)
	}
}
