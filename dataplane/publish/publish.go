// Package publish builds a signed bundle from a site configuration. Shared by the waf-bundle CLI and
// the dashboard API, so both produce identical bundles (ADR-0003).
package publish

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/davielsant/waf_teledata/dataplane/bundle"
	"github.com/davielsant/waf_teledata/dataplane/rulelint"
	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
)

// Input is everything a bundle is built from.
type Input struct {
	SitesJSON   []byte            // sitecfg.Config as JSON (validated again here)
	Rules       map[string][]byte // own rule files by name (*.conf)
	ACMECARoot  []byte            // optional PEM trusted for the ACME server's TLS (lab CAs)
	Generated   []GeneratedRule   // approved, effective learning-generated rules (ADR-0013)
	Key         ed25519.PrivateKey
	OutDir      string // e.g. /bundles/inbox
	ReleasesDir string // where the agent stores releases on the node, e.g. /bundles/releases
	Seq         int
	// AllowEmpty accepts a configuration without sites: a node pool with no organization (ADR-0021).
	AllowEmpty bool
	Now        time.Time
}

// GeneratedRule is the effective (approved, not retired) version of a learning-generated rule.
type GeneratedRule struct {
	Site    string
	ID      int    // SecLang rule id, 1,100,000-1,199,999
	Kind    string // rulelint.KindExclusion or rulelint.KindVirtualPatch, both loaded before CRS (ADR-0019)
	Version int
	SecLang string
	Mode    string // ModeEnforce ("" means enforce) or ModeShadow
}

// Modes of a generated rule version (ADR-0019).
const (
	ModeEnforce = "enforce"
	ModeShadow  = "shadow"
)

// SiteRuleFiles renders rules/sites/<site>/{before,after}-crs.conf for every site that inspects
// traffic. Both files always exist (possibly only a comment), so the Coraza includes stay valid.
// Every generated rule goes before CRS: exclusions at phase 1, virtual patches at the start of
// phase 2, so a patch decides (and is recorded) before CRS's own blocking (ADR-0019, L-042). In
// shadow a patch is loaded in its log-only form and an exclusion is not loaded at all.
func SiteRuleFiles(cfg *sitecfg.Config, gen []GeneratedRule) (map[string][]byte, error) {
	bySite := map[string][]GeneratedRule{}
	for _, g := range gen {
		// Checked again here, before signing: a rule that does not satisfy the policy never ships,
		// however it reached the database.
		if errs := rulelint.Lint(g.Kind, g.SecLang, g.ID); len(errs) > 0 {
			return nil, fmt.Errorf("generated rule %d refused: %s", g.ID, strings.Join(errs, "; "))
		}
		switch g.Mode {
		case "", ModeEnforce:
			g.Mode = ModeEnforce
		case ModeShadow:
			if g.Kind == rulelint.KindVirtualPatch {
				text, err := rulelint.Shadow(g.SecLang, g.ID)
				if err != nil {
					return nil, fmt.Errorf("generated rule %d: %w", g.ID, err)
				}
				g.SecLang = text
			} else {
				g.SecLang = fmt.Sprintf("# shadow stage (ADR-0019): exclusion %d is not loaded; its effect is measured from events", g.ID)
			}
		default:
			return nil, fmt.Errorf("generated rule %d: unknown mode %q", g.ID, g.Mode)
		}
		bySite[g.Site] = append(bySite[g.Site], g)
	}
	files := map[string][]byte{}
	for _, s := range cfg.Sites {
		if s.Mode == sitecfg.ModeMaintenance {
			continue
		}
		rules := bySite[s.Name]
		sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
		before, after := sitecfg.SiteRuleFiles(s.Name)
		for _, f := range []struct {
			name      string
			beforeCRS bool
		}{{before, true}, {after, false}} {
			b := []byte(fmt.Sprintf("# Approved learning-generated rules for site %s (ADR-0013, ADR-0019). Do not edit.\n", s.Name))
			for _, g := range rules {
				if f.beforeCRS {
					b = append(b, fmt.Sprintf("\n# rule %d version %d (%s)\n%s\n", g.ID, g.Version, g.Mode, g.SecLang)...)
				}
			}
			files[f.name] = b
		}
	}
	return files, nil
}

// Build writes a signed bundle directory under OutDir and returns its version.
func Build(in Input) (string, error) {
	parse := sitecfg.Parse
	if in.AllowEmpty {
		parse = sitecfg.ParsePool
	}
	cfg, err := parse(in.SitesJSON)
	if err != nil {
		return "", err
	}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	version := bundle.NewVersion(in.Now, in.Seq)
	files := map[string][]byte{"sites.json": in.SitesJSON}
	if len(in.ACMECARoot) > 0 {
		cfg.ACME.CARootFile = "acme-ca-root.pem"
		files["acme-ca-root.pem"] = in.ACMECARoot
	}
	for name, b := range in.Rules {
		if filepath.Ext(name) != ".conf" || filepath.Base(name) != name {
			return "", fmt.Errorf("invalid rule file name %q", name)
		}
		files["rules/"+name] = b
	}
	if len(in.Rules) == 0 {
		// The Caddyfile includes rules/*.conf; an empty placeholder keeps the include valid.
		files["rules/000-empty.conf"] = []byte("# no own rules in this bundle\n")
	}
	caddyfile, err := sitecfg.Render(sitecfg.RenderInput{Version: version, BundleDir: in.ReleasesDir + "/" + version, Config: cfg})
	if err != nil {
		return "", err
	}
	files["Caddyfile"] = caddyfile
	siteRules, err := SiteRuleFiles(cfg, in.Generated)
	if err != nil {
		return "", err
	}
	for name, b := range siteRules {
		files[name] = b
	}
	behaviorFiles, err := sitecfg.BehaviorFiles(cfg)
	if err != nil {
		return "", err
	}
	for name, b := range behaviorFiles {
		files[name] = b
	}
	m := bundle.Manifest{Version: version, Created: in.Now.UTC(), Entry: "Caddyfile", Probes: Probes(cfg)}
	if err := bundle.Write(filepath.Join(in.OutDir, version), m, files, in.Key); err != nil {
		return "", err
	}
	return version, nil
}

// Probes: per site, the probe path must not fail (503 expected in maintenance), and a blocking site
// must block a classic SQLi probe: proof that inspection is active after every apply (fail closed).
func Probes(cfg *sitecfg.Config) []bundle.Probe {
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

// MarshalConfig serialises a configuration for Build. trustedProxies are the node's CDN / load
// balancer ranges (may be empty).
func MarshalConfig(acme sitecfg.ACME, trustedProxies []string, sites []sitecfg.Site) ([]byte, error) {
	return json.Marshal(sitecfg.Config{ACME: acme, Sites: sites, TrustedProxies: trustedProxies})
}
