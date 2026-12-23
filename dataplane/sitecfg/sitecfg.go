// Package sitecfg turns the declarative list of protected sites into the Caddyfile shipped inside a
// signed bundle. Every value is validated against a strict grammar before rendering, so a site
// definition cannot inject Caddyfile or SecLang directives.
package sitecfg

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"github.com/davielsant/waf_teledata/dataplane/behavior"
)

// Mode is the protection mode of a site.
type Mode string

const (
	ModeBlock       Mode = "block"       // CRS blocking
	ModeDetect      Mode = "detect"      // CRS DetectionOnly: logged, passed
	ModeMaintenance Mode = "maintenance" // 503 for every request, nothing proxied
)

// TLSMode selects how the site's certificate is obtained.
type TLSMode string

const (
	TLSACME     TLSMode = "acme"     // ACME CA from Config.ACME
	TLSInternal TLSMode = "internal" // Caddy's internal CA (lab / private sites)
)

// Origin is the upstream server of a site.
type Origin struct {
	URL string `json:"url"` // http://host:port or https://host:port
	// TLSServerName overrides SNI towards an https origin.
	TLSServerName string `json:"tls_server_name,omitempty"`
	// TLSInsecureSkipVerify disables origin certificate verification (explicit, discouraged).
	TLSInsecureSkipVerify bool `json:"tls_insecure_skip_verify,omitempty"`
}

// Site is one protected site.
type Site struct {
	Name          string   `json:"name"`
	Hosts         []string `json:"hosts"`
	Origin        Origin   `json:"origin"`
	Mode          Mode     `json:"mode"`
	ParanoiaLevel int      `json:"paranoia_level"`
	TLS           TLSMode  `json:"tls"`
	MaxBodyBytes  int64    `json:"max_body_bytes"`
	MaxArgs       int      `json:"max_args"`
	InspectMax    int      `json:"inspect_max"`
	// ProbePath is requested after every apply; the result must not be 5xx (503 in maintenance).
	ProbePath string `json:"probe_path"`
	// AllowedMethods overrides CRS tx.allowed_methods (rule 911100) for APIs that use PUT, PATCH or
	// DELETE. Empty keeps the CRS default (GET HEAD POST OPTIONS).
	AllowedMethods []string `json:"allowed_methods,omitempty"`
	// Exclusions are narrowly scoped CRS false-positive fixes (CLAUDE.md rule 9).
	Exclusions []Exclusion `json:"exclusions,omitempty"`
	// Intel selects threat-intelligence enforcement (ADR-0011): "" follows the site mode (block sites
	// refuse listed sources, detect sites log them), "monitor" only logs, "off" disables it.
	Intel string `json:"intel,omitempty"`
	// Org is the owning organization, filled in by the control plane at publication from its
	// database (never from the site's configuration as entered): waf_intel applies that
	// organization's entries to the site (ADR-0015).
	Org string `json:"org,omitempty"`
	// JSONCrossField controls the check for injections split across adjacent JSON fields (rules
	// 100110/100111, L-017): "log" (default) records them, "block" refuses them, "off" disables it.
	JSONCrossField string `json:"json_cross_field,omitempty"`
	// OrgMaxInspect is the owning organization's share of the node: requests in inspection across
	// all its sites (L-050). Filled in by the control plane at publication, like Org; 0: no bound.
	OrgMaxInspect int `json:"org_max_inspect,omitempty"`
	// ResponseInspection enables CRS response rules (950-956: SQL, Java, PHP, IIS errors, web shells,
	// data leakage) for this site (L-014). nil or disabled: response bodies are not inspected.
	ResponseInspection *ResponseInspection `json:"response_inspection,omitempty"`
	// ResponseHeaders adds security headers to every response of the site and removes
	// fingerprinting headers (L-048, headers.go). nil: responses keep the origin's headers.
	ResponseHeaders *HeaderPolicy `json:"response_headers,omitempty"`
	// Behavioural policy (Phase 5): rate_limits, login_protection, bot, traffic_baseline.
	behavior.Policy
}

// Exclusion removes one CRS rule's inspection of one target (site-wide), or one rule or one rule's
// target for requests under one path. Whole rules can only be removed under a path, and the
// anomaly-evaluation rules can never be removed.
type Exclusion struct {
	RuleID     int    `json:"rule_id"`
	Target     string `json:"target,omitempty"`      // e.g. ARGS:search, REQUEST_COOKIES:session
	PathPrefix string `json:"path_prefix,omitempty"` // limits the exclusion to these request paths
	Note       string `json:"note"`                  // mandatory justification (audit)
}

var (
	targetRE = regexp.MustCompile(`^(ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS):[A-Za-z0-9_.-]{1,64}$`)
	noteRE   = regexp.MustCompile(`^[\p{L}\p{N} .,:;()/_#'-]{8,200}$`)
)

// allowedMethodSet is what a site may allow; TRACE, CONNECT and arbitrary methods stay refused.
var allowedMethodSet = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}

// MaxJSONDepth is the JSON nesting depth every site accepts (deeper bodies are refused with 400).
// coraza.conf-recommended allows 1024, which only adds parsing cost for attackers.
const MaxJSONDepth = 64

// ResponseInspection is a site's response body policy. Only the listed media types are buffered
// and inspected, up to MaxBytes; beyond that the first MaxBytes are inspected and the rest passes
// (ProcessPartial: no unbounded buffering). Streams (text/event-stream) and binary types are never
// buffered unless listed. The client's Accept-Encoding is not forwarded: the proxy's transport then
// asks the origin for gzip only and decodes it before inspection (a brotli or zstd body could not be
// inspected).
type ResponseInspection struct {
	Enabled   bool     `json:"enabled"`
	MaxBytes  int      `json:"max_bytes,omitempty"`
	MimeTypes []string `json:"mime_types,omitempty"`
}

// Response inspection defaults and bounds.
const (
	DefaultResponseMaxBytes = 524288
	MaxResponseMaxBytes     = 4 << 20
)

// DefaultResponseMimeTypes are the textual types CRS response rules are written for.
var DefaultResponseMimeTypes = []string{"text/html", "text/plain", "text/xml", "application/json", "application/xml"}

var mimeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$`)

// Values of Site.JSONCrossField.
const (
	CrossFieldLog   = "log"
	CrossFieldBlock = "block"
	CrossFieldOff   = "off"
)

// MaxExclusions bounds the exclusions of one site.
const MaxExclusions = 200

func (e Exclusion) validate() error {
	switch {
	case e.RuleID < 911000 || e.RuleID > 944999:
		// Detection rules only: never initialisation (901), anomaly evaluation (949/959) or reporting (980).
		return fmt.Errorf("rule_id %d: only CRS detection rules 911000-944999 can be excluded", e.RuleID)
	case e.Target != "" && !targetRE.MatchString(e.Target):
		return fmt.Errorf("rule %d: invalid target %q", e.RuleID, e.Target)
	case e.Target == "" && e.PathPrefix == "":
		return fmt.Errorf("rule %d: removing a whole rule site-wide is not allowed; give a target or a path_prefix", e.RuleID)
	case e.PathPrefix != "" && (!pathRE.MatchString(e.PathPrefix) || e.PathPrefix == "/"):
		return fmt.Errorf("rule %d: invalid path_prefix %q", e.RuleID, e.PathPrefix)
	case !noteRE.MatchString(e.Note):
		return fmt.Errorf("rule %d: a note of 8-200 plain characters is required", e.RuleID)
	}
	return nil
}

// ACME configures certificate issuance for TLSACME sites.
type ACME struct {
	Email string `json:"email"`
	CA    string `json:"ca,omitempty"` // directory URL; empty = Caddy default (Let's Encrypt)
	// CARootFile is a bundle-relative PEM file trusted for the ACME server's own TLS (lab CAs).
	CARootFile string `json:"ca_root_file,omitempty"`
}

// Config is the whole data-plane configuration of one node.
type Config struct {
	ACME  ACME   `json:"acme"`
	Sites []Site `json:"sites"`
	// TrustedProxies are the CDN / load-balancer ranges whose X-Forwarded-For is believed for the
	// client address (reputation, rate limits, events). Empty: the connection address is used.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// NodeMaxInspect bounds the requests in inspection on the whole node (all sites), which also
	// bounds the memory held by inspections (L-018). 0: DefaultNodeMaxInspect.
	NodeMaxInspect int `json:"node_max_inspect,omitempty"`
}

var (
	nameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	hostRE  = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	emailRE = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$`)
	pathRE  = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	fileRE  = regexp.MustCompile(`^[a-z0-9._-]+\.pem$`)
	orgRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Limits applied when a site leaves them at zero, and the hard maximums accepted.
const (
	DefaultMaxBody    = 1 << 20
	MaxMaxBody        = 64 << 20
	DefaultMaxArgs    = 1000
	MaxMaxArgs        = 5000
	DefaultInspectMax = 16
	MaxInspectMax     = 1024
	// DefaultNodeMaxInspect bounds inspections in progress on one node when the configuration sets
	// no other value. Each costs CPU and memory (up to tens of MB for very large JSON bodies).
	DefaultNodeMaxInspect = 64
	MaxNodeMaxInspect     = 4096
)

// Parse decodes and validates a configuration, applying defaults.
func Parse(raw []byte) (*Config, error) { return parse(raw, false) }

// ParsePool is Parse for one node pool's bundle (ADR-0021), which may have no sites: its nodes then
// serve only the health endpoint and refuse every host.
func ParsePool(raw []byte) (*Config, error) { return parse(raw, true) }

func parse(raw []byte, allowEmpty bool) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse site config: %w", err)
	}
	if len(c.Sites) == 0 && !allowEmpty {
		return nil, fmt.Errorf("no sites")
	}
	if err := c.normalize(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) normalize() error {
	if c.NodeMaxInspect == 0 {
		c.NodeMaxInspect = DefaultNodeMaxInspect
	}
	if c.NodeMaxInspect < 1 || c.NodeMaxInspect > MaxNodeMaxInspect {
		return fmt.Errorf("node_max_inspect must be 1-%d", MaxNodeMaxInspect)
	}
	usesACME := false
	names, hosts := map[string]bool{}, map[string]string{}
	for i := range c.Sites {
		s := &c.Sites[i]
		if !nameRE.MatchString(s.Name) || names[s.Name] {
			return fmt.Errorf("site %d: invalid or duplicate name %q", i, s.Name)
		}
		names[s.Name] = true
		if len(s.Hosts) == 0 {
			return fmt.Errorf("site %s: no hosts", s.Name)
		}
		for j, h := range s.Hosts {
			h = strings.ToLower(h)
			if !hostRE.MatchString(h) || len(h) > 253 {
				return fmt.Errorf("site %s: invalid host %q", s.Name, h)
			}
			if other, dup := hosts[h]; dup {
				return fmt.Errorf("host %s used by sites %s and %s", h, other, s.Name)
			}
			hosts[h] = s.Name
			s.Hosts[j] = h
		}
		if err := s.Origin.validate(); err != nil {
			return fmt.Errorf("site %s: %w", s.Name, err)
		}
		if s.Org != "" && !orgRE.MatchString(s.Org) {
			return fmt.Errorf("site %s: invalid org", s.Name)
		}
		if s.OrgMaxInspect < 0 || s.OrgMaxInspect > MaxNodeMaxInspect || (s.OrgMaxInspect > 0 && s.Org == "") {
			return fmt.Errorf("site %s: invalid org_max_inspect", s.Name)
		}
		switch s.Mode {
		case ModeBlock, ModeDetect, ModeMaintenance:
		default:
			return fmt.Errorf("site %s: invalid mode %q", s.Name, s.Mode)
		}
		if s.ParanoiaLevel == 0 {
			s.ParanoiaLevel = 1
		}
		if s.ParanoiaLevel < 1 || s.ParanoiaLevel > 4 {
			return fmt.Errorf("site %s: paranoia_level must be 1-4", s.Name)
		}
		switch s.TLS {
		case TLSACME:
			usesACME = true
		case TLSInternal:
		default:
			return fmt.Errorf("site %s: invalid tls %q", s.Name, s.TLS)
		}
		if s.MaxBodyBytes == 0 {
			s.MaxBodyBytes = DefaultMaxBody
		}
		if s.MaxArgs == 0 {
			s.MaxArgs = DefaultMaxArgs
		}
		if s.InspectMax == 0 {
			s.InspectMax = DefaultInspectMax
		}
		if s.MaxBodyBytes < 1024 || s.MaxBodyBytes > MaxMaxBody || s.MaxArgs < 1 || s.MaxArgs > MaxMaxArgs ||
			s.InspectMax < 1 || s.InspectMax > MaxInspectMax {
			return fmt.Errorf("site %s: limits out of range", s.Name)
		}
		if hp := s.ResponseHeaders; hp != nil {
			if err := hp.validate(); err != nil {
				return fmt.Errorf("site %s: %w", s.Name, err)
			}
		}
		if ri := s.ResponseInspection; ri != nil {
			if ri.MaxBytes == 0 {
				ri.MaxBytes = DefaultResponseMaxBytes
			}
			if ri.MaxBytes < 1024 || ri.MaxBytes > MaxResponseMaxBytes {
				return fmt.Errorf("site %s: response_inspection.max_bytes must be 1024-%d", s.Name, MaxResponseMaxBytes)
			}
			if len(ri.MimeTypes) == 0 {
				ri.MimeTypes = append([]string(nil), DefaultResponseMimeTypes...)
			}
			if len(ri.MimeTypes) > 16 {
				return fmt.Errorf("site %s: response_inspection: at most 16 mime_types", s.Name)
			}
			for i, m := range ri.MimeTypes {
				m = strings.ToLower(strings.TrimSpace(m))
				if !mimeRE.MatchString(m) || m == "text/event-stream" {
					return fmt.Errorf("site %s: response_inspection: invalid or streaming mime type %q", s.Name, m)
				}
				ri.MimeTypes[i] = m
			}
		}
		switch s.JSONCrossField {
		case "":
			s.JSONCrossField = CrossFieldLog
		case CrossFieldLog, CrossFieldBlock, CrossFieldOff:
		default:
			return fmt.Errorf("site %s: json_cross_field must be log, block or off", s.Name)
		}
		if s.ProbePath == "" {
			s.ProbePath = "/"
		}
		if !pathRE.MatchString(s.ProbePath) {
			return fmt.Errorf("site %s: invalid probe_path", s.Name)
		}
		seen := map[string]bool{}
		for i, m := range s.AllowedMethods {
			m = strings.ToUpper(m)
			if !allowedMethodSet[m] || seen[m] {
				return fmt.Errorf("site %s: allowed_methods: invalid or duplicate %q", s.Name, m)
			}
			seen[m] = true
			s.AllowedMethods[i] = m
		}
		switch s.Intel {
		case "", "monitor", "off":
		default:
			return fmt.Errorf("site %s: intel must be monitor or off", s.Name)
		}
		if err := s.Policy.Normalize(); err != nil {
			return fmt.Errorf("site %s: %w", s.Name, err)
		}
		if len(s.Exclusions) > MaxExclusions {
			return fmt.Errorf("site %s: more than %d exclusions", s.Name, MaxExclusions)
		}
		for _, e := range s.Exclusions {
			if err := e.validate(); err != nil {
				return fmt.Errorf("site %s: exclusion: %w", s.Name, err)
			}
		}
	}
	for i, tp := range c.TrustedProxies {
		p, err := netip.ParsePrefix(tp)
		if err != nil {
			a, aerr := netip.ParseAddr(tp)
			if aerr != nil {
				return fmt.Errorf("trusted_proxies: invalid %q", tp)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
			return fmt.Errorf("trusted_proxies: %s is too wide (anyone could forge client addresses)", tp)
		}
		c.TrustedProxies[i] = p.Masked().String()
	}
	if usesACME {
		if !emailRE.MatchString(c.ACME.Email) {
			return fmt.Errorf("acme: invalid email")
		}
		if c.ACME.CA != "" {
			u, err := url.Parse(c.ACME.CA)
			if err != nil || u.Scheme != "https" || u.Host == "" || strings.ContainsAny(c.ACME.CA, " \t\n{}`\"") {
				return fmt.Errorf("acme: ca must be an https URL")
			}
		}
		if c.ACME.CARootFile != "" && !fileRE.MatchString(c.ACME.CARootFile) {
			return fmt.Errorf("acme: invalid ca_root_file")
		}
	}
	return nil
}

func (o *Origin) validate() error {
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("origin url must be http(s)://host:port")
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		return fmt.Errorf("origin url needs an explicit port")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("origin port invalid")
	}
	if net.ParseIP(host) == nil && !hostRE.MatchString(strings.ToLower(host)) && !nameRE.MatchString(host) {
		return fmt.Errorf("origin host invalid")
	}
	o.URL = u.Scheme + "://" + u.Host
	if o.TLSServerName != "" && !hostRE.MatchString(o.TLSServerName) {
		return fmt.Errorf("origin tls_server_name invalid")
	}
	if u.Scheme == "http" && (o.TLSServerName != "" || o.TLSInsecureSkipVerify) {
		return fmt.Errorf("origin TLS options need an https origin")
	}
	return nil
}

// RenderInput holds what the Caddyfile template needs.
type RenderInput struct {
	Version   string
	BundleDir string // absolute path of the bundle on the proxy, e.g. /bundles/releases/<version>
	Config    *Config
	// IntelSnapshot is the snapshot file waf-agent maintains (default /bundles/intel/snapshot.json).
	IntelSnapshot string
}

var funcs = template.FuncMap{
	"join": strings.Join,
	"add":  func(a, b int) int { return a + b },
	"engine": func(m Mode) string {
		if m == ModeDetect {
			return "DetectionOnly"
		}
		return "On"
	},
	"intelMode": func(s Site) string {
		if s.Intel == "monitor" || s.Mode == ModeDetect {
			return "monitor"
		}
		return "block"
	},
	"jsonDepth": func() int { return MaxJSONDepth },
	"respOn":    func(s Site) bool { return s.ResponseInspection != nil && s.ResponseInspection.Enabled },
	"headerLines": func(s Site) []string {
		if s.ResponseHeaders == nil {
			return nil
		}
		return s.ResponseHeaders.caddyLines()
	},
	"errorHeaderLines": func(s Site) []string {
		if s.ResponseHeaders == nil {
			return nil
		}
		return s.ResponseHeaders.errorLines()
	},
	// Coraza refuses a body limit below the in-memory limit (128 KiB in coraza.conf-recommended).
	"memLimit": func(maxBody int64) int64 { return min(maxBody, 131072) },
	"crossField": func(s Site) string {
		if s.JSONCrossField == "" {
			return CrossFieldLog
		}
		return s.JSONCrossField
	},
	"siteMode": func(s Site) string {
		if s.Mode == ModeDetect {
			return "monitor"
		}
		return "block"
	},
}

var (
	tmpl       = template.Must(template.New("caddyfile").Funcs(funcs).Parse(caddyfileTemplate))
	corazaTmpl = template.Must(template.New("coraza").Funcs(funcs).Parse(corazaTemplate))
)

// Default locations of the Coraza files inside the proxy image.
const (
	DefaultRecommended = "/etc/caddy/coraza.conf-recommended"
	DefaultCRSDir      = "/etc/caddy/crs"
)

// DirectiveOptions selects where CorazaDirectives points its includes.
type DirectiveOptions struct {
	BundleDir   string // own rules: <BundleDir>/rules/*.conf and rules/sites/<site>/{before,after}-crs.conf
	Recommended string // coraza.conf-recommended
	CRSDir      string // CRS root (crs-setup.conf.example, rules/)
	// Replay renders the directives for the learning replay harness (ADR-0013): engine On whatever
	// the site mode (to measure what would be blocked) and no audit log.
	Replay bool
}

// SiteRuleFiles are the per-site files of generated rules in a bundle, included before and after CRS.
func SiteRuleFiles(site string) (before, after string) {
	return "rules/sites/" + site + "/before-crs.conf", "rules/sites/" + site + "/after-crs.conf"
}

// CorazaDirectives returns a site's Coraza directives, one per line, indented for the Caddyfile. The
// bundle and the replay harness both use it, so replay evaluates exactly what the proxy loads.
func CorazaDirectives(s Site, o DirectiveOptions) (string, error) {
	for _, p := range []string{o.BundleDir, o.Recommended, o.CRSDir} {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\n{}`\"") {
			return "", fmt.Errorf("invalid directive path %q", p)
		}
	}
	if !nameRE.MatchString(s.Name) {
		return "", fmt.Errorf("invalid site name %q", s.Name)
	}
	var b bytes.Buffer
	if err := corazaTmpl.Execute(&b, struct {
		DirectiveOptions
		Site Site
	}{o, s}); err != nil {
		return "", fmt.Errorf("render coraza directives: %w", err)
	}
	return b.String(), nil
}

// Render returns the Caddyfile for the bundle.
func Render(in RenderInput) ([]byte, error) {
	if !strings.HasPrefix(in.BundleDir, "/") || strings.ContainsAny(in.BundleDir, " \t\n{}`\"") {
		return nil, fmt.Errorf("invalid bundle dir %q", in.BundleDir)
	}
	if in.IntelSnapshot == "" {
		in.IntelSnapshot = DefaultIntelSnapshot
	}
	if !strings.HasPrefix(in.IntelSnapshot, "/") || strings.ContainsAny(in.IntelSnapshot, " \t\n{}`\"") {
		return nil, fmt.Errorf("invalid intel snapshot path %q", in.IntelSnapshot)
	}
	sites := append([]Site(nil), in.Config.Sites...)
	sort.Slice(sites, func(i, j int) bool { return sites[i].Name < sites[j].Name })
	directives, wsDirectives := map[string]string{}, map[string]string{}
	for _, st := range sites {
		if st.Mode == ModeMaintenance {
			continue
		}
		d, err := CorazaDirectives(st, DirectiveOptions{BundleDir: in.BundleDir, Recommended: DefaultRecommended, CRSDir: DefaultCRSDir})
		if err != nil {
			return nil, err
		}
		directives[st.Name] = d
		if st.WebSocket != nil { // messages are evaluated with the site's rules, engine on, no audit log
			w, err := CorazaDirectives(st, DirectiveOptions{BundleDir: in.BundleDir, Recommended: DefaultRecommended, CRSDir: DefaultCRSDir, Replay: true})
			if err != nil {
				return nil, err
			}
			wsDirectives[st.Name] = w
		}
	}
	var b bytes.Buffer
	err := tmpl.Execute(&b, struct {
		RenderInput
		Sites        []Site
		Directives   map[string]string
		WSDirectives map[string]string
		NodeMax      int
	}{in, sites, directives, wsDirectives, nodeMax(in.Config)})
	if err != nil {
		return nil, fmt.Errorf("render caddyfile: %w", err)
	}
	return b.Bytes(), nil
}

// nodeMax is the node bound to render (configurations not normalized by Parse get the default).
func nodeMax(c *Config) int {
	if c == nil || c.NodeMaxInspect == 0 {
		return DefaultNodeMaxInspect
	}
	return c.NodeMaxInspect
}

// BehaviorFiles returns behavior/<site>.json for every site that inspects traffic (the normalized
// policy, read by waf_ratelimit and waf_bot).
func BehaviorFiles(c *Config) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, s := range c.Sites {
		if s.Mode == ModeMaintenance {
			continue
		}
		b, err := json.MarshalIndent(behavior.File{Site: s.Name, Policy: s.Policy}, "", "  ")
		if err != nil {
			return nil, err
		}
		out["behavior/"+s.Name+".json"] = b
	}
	return out, nil
}

// DefaultIntelSnapshot is where waf-agent installs the verified intel snapshot (ADR-0011).
const DefaultIntelSnapshot = "/bundles/intel/snapshot.json"

// HealthPort is the container-internal port of the health endpoint (never published).
const HealthPort = 8081

const corazaTemplate = `			Include {{.Recommended}}
			SecRuleEngine {{if .Replay}}On{{else}}{{engine .Site.Mode}}{{end}}
{{- if respOn .Site}}
			SecResponseBodyAccess On
			SecResponseBodyMimeType {{join .Site.ResponseInspection.MimeTypes " "}}
			SecResponseBodyLimit {{.Site.ResponseInspection.MaxBytes}}
			SecResponseBodyLimitAction ProcessPartial
{{- else}}
			SecResponseBodyAccess Off
{{- end}}
{{- if .Replay}}
			SecAuditEngine Off
{{- else}}
			SecAuditEngine RelevantOnly
			SecAuditLogRelevantStatus "^(?:(5|4)(0|1)[0-9])$"
			SecAuditLogParts ABFHKZ
			SecAuditLogType teledata_events
			SecAuditLog /spool/{{.Site.Name}}
{{- end}}
{{- range $i, $e := .Site.Exclusions}}{{if $e.PathPrefix}}
			SecRule REQUEST_FILENAME "@beginsWith {{$e.PathPrefix}}" "id:{{add 100500 $i}},phase:1,pass,nolog,t:none,ctl:{{if $e.Target}}ruleRemoveTargetById={{$e.RuleID}};{{$e.Target}}{{else}}ruleRemoveById={{$e.RuleID}}{{end}}"{{end}}{{end}}
			Include {{.BundleDir}}/rules/sites/{{.Site.Name}}/before-crs.conf
			SecRequestBodyLimit {{.Site.MaxBodyBytes}}
			SecRequestBodyInMemoryLimit {{memLimit .Site.MaxBodyBytes}}
			SecArgumentsLimit {{.Site.MaxArgs}}
			SecRequestBodyJsonDepthLimit {{jsonDepth}}
			SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level={{.Site.ParanoiaLevel}}"
			SecAction "id:900510,phase:1,pass,t:none,nolog,setvar:tx.crs_xml_attr_inspect=1"
			SecAction "id:100109,phase:1,pass,t:none,nolog,setvar:tx.teledata_cross_field={{crossField .Site}}"
{{- if .Site.AllowedMethods}}
			SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods={{join .Site.AllowedMethods " "}}'"
{{- end}}
			Include {{.CRSDir}}/crs-setup.conf.example
			Include {{.CRSDir}}/rules/*.conf
{{- range .Site.Exclusions}}{{if not .PathPrefix}}
			SecRuleUpdateTargetById {{.RuleID}} "!{{.Target}}"{{end}}{{end}}
			Include {{.BundleDir}}/rules/*.conf
			Include {{.BundleDir}}/rules/sites/{{.Site.Name}}/after-crs.conf`

const caddyfileTemplate = `# Generated by waf-bundle for bundle {{.Version}}. Do not edit: changes ship only as signed bundles (ADR-0003).
{
	admin unix//run/caddy/admin.sock
	persist_config off
	# Coraza's own error log repeats URIs and matched data unredacted: security events come only from
	# the redacted waf_events spool (CLAUDE.md rule 10).
	log default {
		output stdout
		format json
		exclude http.handlers.waf
	}
	order coraza_waf first
	order inspect_limit before coraza_waf
	order waf_events_tx before coraza_waf
	order waf_intel before inspect_limit
	order waf_ratelimit after waf_intel
	order waf_bot after waf_ratelimit
	order waf_api after waf_bot
	order waf_websocket before reverse_proxy
{{- with .Config.ACME}}{{if .Email}}
	email {{.Email}}{{end}}{{if .CA}}
	acme_ca {{.CA}}{{end}}{{end}}{{if .Config.ACME.CARootFile}}
	acme_ca_root {{.BundleDir}}/{{.Config.ACME.CARootFile}}{{end}}
	servers {
{{- if .Config.TrustedProxies}}
		trusted_proxies static {{join .Config.TrustedProxies " "}}
		client_ip_headers X-Forwarded-For
{{- end}}
		timeouts {
			read_header 10s
			read_body 30s
			idle 2m
		}
	}
}

# Health endpoint for the container health check and the agent (container-internal port).
http://:8081 {
	respond /healthz "ok bundle-version:{{.Version}}" 200
	respond 404
}
{{range .Sites}}
# site {{.Name}} mode={{.Mode}} pl={{.ParanoiaLevel}}
{{join .Hosts ", "}} {
{{- if eq .TLS "internal"}}
	tls internal
{{- end}}
{{- with headerLines .}}
	header {
{{- range .}}
		{{.}}
{{- end}}
	}
{{- end}}
{{- with errorHeaderLines .}}
	handle_errors {
		header {
{{- range .}}
			{{.}}
{{- end}}
		}
	}
{{- end}}
{{- if eq .Mode "maintenance"}}
	respond "site in maintenance" 503
{{- else}}
{{- if ne .Intel "off"}}
	waf_intel {
		site {{.Name}}
		snapshot {{$.IntelSnapshot}}
		mode {{intelMode .}}
		spool /spool
{{- if .Org}}
		org {{.Org}}
{{- end}}
	}
{{- end}}
	waf_ratelimit {
		site {{.Name}}
		policy {{$.BundleDir}}/behavior/{{.Name}}.json
		mode {{siteMode .}}
		spool /spool
	}
{{- if ne .Bot.Mode "off"}}
	waf_bot {
		site {{.Name}}
		policy {{$.BundleDir}}/behavior/{{.Name}}.json
		mode {{siteMode .}}
		spool /spool
	}
{{- end}}
{{- if .API}}
	waf_api {
		site {{.Name}}
		policy {{$.BundleDir}}/behavior/{{.Name}}.json
		mode {{siteMode .}}
		spool /spool
		max_body {{.MaxBodyBytes}}
	}
{{- end}}
{{- if .WebSocket}}
	waf_websocket {
		site {{.Name}}
		policy {{$.BundleDir}}/behavior/{{.Name}}.json
		mode {{siteMode .}}
		spool /spool
		origin {{.Origin.URL}}
{{- if .Origin.TLSServerName}}
		tls_server_name {{.Origin.TLSServerName}}
{{- end}}
{{- if .Origin.TLSInsecureSkipVerify}}
		tls_insecure_skip_verify true
{{- end}}
		directives ` + "`" + `
{{index $.WSDirectives .Name}}
		` + "`" + `
	}
{{- end}}
	inspect_limit {
		site {{.Name}}
		max_concurrent {{.InspectMax}}
		node_max_concurrent {{$.NodeMax}}
{{- if and .Org .OrgMaxInspect}}
		org {{.Org}}
		org_max_concurrent {{.OrgMaxInspect}}
{{- end}}
		wait_timeout 1s
	}
	waf_events_tx
	coraza_waf {
		tx_id_req_header X-Waf-Request-Id
		directives ` + "`" + `
{{index $.Directives .Name}}
		` + "`" + `
	}
	reverse_proxy {{.Origin.URL}}{{if or .Origin.TLSServerName .Origin.TLSInsecureSkipVerify (respOn .)}} {
{{- if respOn .}}
		# response inspection: only gzip, which the proxy decodes before inspection
		header_up -Accept-Encoding
{{- end}}
{{- if or .Origin.TLSServerName .Origin.TLSInsecureSkipVerify}}
		transport http {
			tls{{if .Origin.TLSServerName}}
			tls_server_name {{.Origin.TLSServerName}}{{end}}{{if .Origin.TLSInsecureSkipVerify}}
			tls_insecure_skip_verify{{end}}
		}
{{- end}}
	}{{end}}
{{- end}}
}
{{end}}
# Unknown hosts are refused, never proxied (fail closed).
http:// {
	respond "unknown host" 421
}
`
