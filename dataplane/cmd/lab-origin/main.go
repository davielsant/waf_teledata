// lab-origin is a minimal origin server for lab and end-to-end tests only. It answers every request
// with its name, so tests can prove which origin a host was routed to. With FEEDS_DIR set it serves
// that directory instead (threat-intel feed fixtures).
package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	name := os.Getenv("ORIGIN_NAME")
	addr := os.Getenv("ORIGIN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if dir := os.Getenv("FEEDS_DIR"); dir != "" {
		srv := &http.Server{Addr: addr, ReadHeaderTimeout: 5 * time.Second, Handler: http.FileServer(http.Dir(dir))}
		logger.Info("lab feeds listening", "dir", dir, "addr", addr)
		if err := srv.ListenAndServe(); err != nil {
			logger.Error("listen", "err", err)
			os.Exit(1)
		}
		return
	}
	srv := &http.Server{
		Addr:              addr,
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if labResponse(w, r) {
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			// Cookie names only (never values): lets the lab verify what reaches an origin.
			var cookies []string
			for _, c := range r.Cookies() {
				cookies = append(cookies, c.Name)
			}
			fmt.Fprintf(w, "origin=%s host=%s path=%s cookies=%s\n", name, r.Host, r.URL.Path, strings.Join(cookies, ","))
		}),
	}
	logger.Info("lab origin listening", "name", name, "addr", addr)
	if err := srv.ListenAndServe(); err != nil {
		logger.Error("listen", "err", err)
		os.Exit(1)
	}
}
