package main

import "crypto/tls"

// insecureLocal is used only by the container health check against 127.0.0.1, whose certificate is
// issued for the management hostname, not for the loopback address.
func insecureLocal() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // loopback health check only
}
