// waf-bundle creates the signing key pair and builds signed configuration bundles from a site list.
//
//	waf-bundle keygen -out /secrets/bundle            # writes bundle.key (0400) and bundle.pub
//	waf-bundle build -sites sites.json -rules dir -key bundle.key -out /bundles/inbox [-ca-root pebble.pem]
//
// In Phase 1 it runs on the admin side by hand; from Phase 3 the API builds bundles the same way.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
	"github.com/davielsant/waf_teledata/dataplane/publish"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: waf-bundle keygen|build [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "build":
		err = build(os.Args[2:], logger)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		logger.Error("waf-bundle failed", "err", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "bundle", "output path prefix (.key and .pub are appended)")
	_ = fs.Parse(args)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	if _, err := os.Stat(*out + ".key"); err == nil {
		return fmt.Errorf("%s.key exists: refusing to overwrite a signing key", *out)
	}
	if err := os.WriteFile(*out+".key", []byte(hex.EncodeToString(priv)+"\n"), 0o400); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	if err := os.WriteFile(*out+".pub", []byte(hex.EncodeToString(pub)+"\n"), 0o444); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}
	return nil
}

func build(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	sitesFile := fs.String("sites", "sites.json", "site configuration (JSON)")
	rulesDir := fs.String("rules", "", "directory of own .conf rule files to ship (optional)")
	keyFile := fs.String("key", "bundle.key", "Ed25519 private key (hex)")
	outDir := fs.String("out", "inbox", "directory where the bundle directory is created")
	caRoot := fs.String("ca-root", "", "PEM file trusted for the ACME server's TLS (lab CAs); shipped in the bundle")
	seq := fs.Int("seq", 0, "sequence number for bundles built in the same second")
	releases := fs.String("releases-dir", "/bundles/releases", "where the agent stores verified bundles on the node")
	_ = fs.Parse(args)

	raw, err := os.ReadFile(*sitesFile)
	if err != nil {
		return fmt.Errorf("read sites: %w", err)
	}
	priv, err := bundle.ReadPrivateKey(*keyFile)
	if err != nil {
		return err
	}
	in := publish.Input{SitesJSON: raw, Rules: map[string][]byte{}, Key: priv, OutDir: *outDir, ReleasesDir: *releases, Seq: *seq}
	if *caRoot != "" {
		if in.ACMECARoot, err = os.ReadFile(*caRoot); err != nil {
			return fmt.Errorf("read ca root: %w", err)
		}
	}
	if *rulesDir != "" {
		entries, err := os.ReadDir(*rulesDir)
		if err != nil {
			return fmt.Errorf("read rules dir: %w", err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(*rulesDir, e.Name()))
			if err != nil {
				return fmt.Errorf("read rule file: %w", err)
			}
			in.Rules[e.Name()] = b
		}
	}
	version, err := publish.Build(in)
	if err != nil {
		return err
	}
	logger.Info("bundle built", "version", version, "dir", filepath.Join(*outDir, version), "rule_files", len(in.Rules))
	fmt.Println(version)
	return nil
}
