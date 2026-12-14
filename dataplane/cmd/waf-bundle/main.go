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
	"sort"
	"strings"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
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
	cfg, err := sitecfg.Parse(raw)
	if err != nil {
		return err
	}
	priv, err := bundle.ReadPrivateKey(*keyFile)
	if err != nil {
		return err
	}
	version := bundle.NewVersion(time.Now(), *seq)
	files := map[string][]byte{"sites.json": raw}
	if *caRoot != "" {
		pem, err := os.ReadFile(*caRoot)
		if err != nil {
			return fmt.Errorf("read ca root: %w", err)
		}
		cfg.ACME.CARootFile = "acme-ca-root.pem"
		files["acme-ca-root.pem"] = pem
	}
	ruleCount := 0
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
			files["rules/"+e.Name()] = b
			ruleCount++
		}
	}
	if ruleCount == 0 {
		// The Caddyfile includes rules/*.conf; an empty placeholder keeps the include valid.
		files["rules/000-empty.conf"] = []byte("# no own rules in this bundle\n")
	}
	caddyfile, err := sitecfg.Render(sitecfg.RenderInput{Version: version, BundleDir: *releases + "/" + version, Config: cfg})
	if err != nil {
		return err
	}
	files["Caddyfile"] = caddyfile
	m := bundle.Manifest{Version: version, Created: time.Now().UTC(), Entry: "Caddyfile", Probes: probes(cfg)}
	dir := filepath.Join(*outDir, version)
	if err := bundle.Write(dir, m, files, priv); err != nil {
		return err
	}
	logger.Info("bundle built", "version", version, "dir", dir, "sites", len(cfg.Sites), "rule_files", ruleCount)
	fmt.Println(version)
	return nil
}

// probes: per site, the probe path must not fail (503 expected in maintenance), and a blocking site
// must block a classic SQLi probe: proof that inspection is active after every apply (fail closed).
func probes(cfg *sitecfg.Config) []bundle.Probe {
	var ps []bundle.Probe
	for _, s := range cfg.Sites {
		h := s.Hosts[0]
		switch s.Mode {
		case sitecfg.ModeMaintenance:
			ps = append(ps, bundle.Probe{Name: s.Name + "-maintenance", Host: h, Path: s.ProbePath, Expect: []int{503}})
		case sitecfg.ModeBlock:
			ps = append(ps, bundle.Probe{Name: s.Name + "-reachable", Host: h, Path: s.ProbePath, ExpectNot5xx: true},
				bundle.Probe{Name: s.Name + "-waf-blocks", Host: h, Path: "/?id=1%27%20OR%20%271%27%3D%271", Expect: []int{403}})
		default:
			ps = append(ps, bundle.Probe{Name: s.Name + "-reachable", Host: h, Path: s.ProbePath, ExpectNot5xx: true})
		}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
	return ps
}
