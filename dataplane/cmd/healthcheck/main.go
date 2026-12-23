// healthcheck is the proxy container's health check: the image is distroless (no shell or curl).
// It requests the container-internal health endpoint and exits 0 on HTTP 200.
//
// With -bundle it also requires a signed bundle to be running (not the fail-closed bootstrap): the
// readiness check of a node holding the shared address (deploy/ha, ADR-0021).
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	url, needBundle := "http://127.0.0.1:8081/healthz", false
	for _, a := range os.Args[1:] {
		if a == "-bundle" {
			needBundle = true
		} else {
			url = a
		}
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "status", resp.StatusCode)
		os.Exit(1)
	}
	if needBundle && (!strings.Contains(string(body), "bundle-version:") || strings.Contains(string(body), "bundle-version:bootstrap")) {
		fmt.Fprintln(os.Stderr, "no bundle running:", strings.TrimSpace(string(body)))
		os.Exit(1)
	}
}
