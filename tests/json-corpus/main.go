// json-corpus sends the project's own JSON test corpus to a WAF and checks every verdict.
// Engine-agnostic (plain HTTP), so the same corpus runs against Caddy+Coraza and NGINX+ModSecurity.
//
// Expectations per case: block (403), pass (2xx), reject (an explicit limit: 400 or 413),
// deny (any of 403/400/413: the request must not reach the origin, either verdict is acceptable),
// observe (known limitation: recorded and reported, never counted as a pass).
// Exit status 1 if any block/pass/reject/deny expectation fails.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"
)

type tcase struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Expect      string `json:"expect"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Note        string `json:"note,omitempty"`
}

type outcome struct {
	tcase
	Status int    `json:"status"`
	Ms     int64  `json:"ms"`
	OK     bool   `json:"ok"`
	Err    string `json:"error,omitempty"`
}

func ok(expect string, status int) bool {
	switch expect {
	case "block":
		return status == http.StatusForbidden
	case "pass":
		return status >= 200 && status < 300
	case "reject":
		return status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge
	case "deny":
		return status == http.StatusForbidden || status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge
	case "observe":
		return true
	}
	return false
}

func main() {
	target := flag.String("target", "http://127.0.0.1:8080/api/orders", "URL to POST to")
	host := flag.String("host", "block.test", "Host header")
	casesPath := flag.String("cases", "cases.json", "corpus file (built with gen-cases)")
	timeout := flag.Duration("timeout", 30*time.Second, "per-request timeout")
	insecure := flag.Bool("insecure", false, "skip TLS verification (lab targets with a test CA)")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	raw, err := os.ReadFile(*casesPath)
	if err != nil {
		logger.Error("read cases", "err", err)
		os.Exit(2)
	}
	var cases []tcase
	if err := json.Unmarshal(raw, &cases); err != nil {
		logger.Error("parse cases", "err", err)
		os.Exit(2)
	}
	client := &http.Client{Timeout: *timeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: *insecure, ServerName: *host}}} //nolint:gosec
	enc := json.NewEncoder(os.Stdout)
	failed, observed := 0, 0
	for _, c := range cases {
		o := outcome{tcase: c}
		req, err := http.NewRequest(http.MethodPost, *target, bytes.NewReader([]byte(c.Body)))
		if err != nil {
			logger.Error("build request", "id", c.ID, "err", err)
			os.Exit(2)
		}
		req.Host = *host
		if c.ContentType != "" {
			req.Header.Set("Content-Type", c.ContentType)
		}
		start := time.Now()
		resp, err := client.Do(req)
		o.Ms = time.Since(start).Milliseconds()
		if err != nil {
			o.Err = err.Error()
		} else {
			o.Status = resp.StatusCode
			resp.Body.Close()
		}
		o.OK = o.Err == "" && ok(c.Expect, o.Status)
		if !o.OK {
			failed++
		}
		if c.Expect == "observe" {
			observed++
		}
		o.Body = summarize(c.Body)
		if err := enc.Encode(o); err != nil {
			logger.Error("encode", "err", err)
		}
	}
	fmt.Fprintf(os.Stderr, "cases=%d failed=%d observe=%d\n", len(cases), failed, observed)
	if failed > 0 {
		os.Exit(1)
	}
}

// summarize keeps result files small: long bodies are shortened.
func summarize(b string) string {
	if len(b) <= 200 {
		return b
	}
	return b[:120] + fmt.Sprintf("…[%d bytes]…", len(b)) + b[len(b)-60:]
}
