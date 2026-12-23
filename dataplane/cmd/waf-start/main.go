// waf-start is the proxy container's entry point (ADR-0021, L-047). It starts Caddy on the newest
// bundle waf-agent applied whose signature still verifies, or on the fail-closed bootstrap, so a
// restarted proxy serves again without waiting for the agent. It records the start (boot marker) for
// the agent, which re-runs the bundle's probes and falls back if they fail.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/boot"
	"github.com/davielsant/waf_teledata/dataplane/bundle"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func logJSON(level, msg string, kv map[string]any) {
	kv["time"], kv["level"], kv["msg"], kv["logger"] = time.Now().UTC().Format(time.RFC3339Nano), level, msg, "waf-start"
	b, _ := json.Marshal(kv)
	fmt.Fprintln(os.Stderr, string(b))
}

func main() {
	caddy := env("WAF_CADDY", "/caddy")
	bootstrap := env("WAF_BOOTSTRAP_CONFIG", "/etc/caddy/Caddyfile")
	dir := env("WAF_BUNDLES_DIR", "/bundles")
	pubFile := env("WAF_BUNDLE_PUBKEY", "/keys/bundle.pub")
	markerDir := env("WAF_BOOT_MARKER_DIR", "/run/caddy")

	pub, err := bundle.ReadPublicKey(pubFile)
	if err != nil {
		pub = nil // Choose falls back to the bootstrap
	}
	c := boot.Choose(dir, pub, bootstrap)
	if c.Version == boot.Bootstrap {
		logJSON("WARN", "starting on the fail-closed bootstrap", map[string]any{"reason": c.Reason})
	} else {
		logJSON("INFO", "starting on the last verified bundle", map[string]any{"version": c.Version})
	}
	if _, err := boot.WriteMarker(markerDir, c.Version, time.Now()); err != nil {
		logJSON("WARN", "boot marker not written", map[string]any{"err": err.Error()})
	}
	args := []string{caddy, "run", "--config", c.Config, "--adapter", "caddyfile"}
	if err := syscall.Exec(caddy, args, os.Environ()); err != nil {
		logJSON("ERROR", "exec caddy", map[string]any{"err": err.Error()})
		os.Exit(1)
	}
}
