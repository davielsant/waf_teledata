package sitecfg

import (
	"fmt"
	"strings"
	"testing"
)

const valid = `{
  "acme": {"email": "ops@example.org", "ca": "https://pebble:14000/dir", "ca_root_file": "acme-ca-root.pem"},
  "sites": [
    {"name": "shop", "hosts": ["Shop.Lab.Test", "www.shop.lab.test"], "origin": {"url": "http://origin-a:8080"},
     "mode": "block", "tls": "acme", "max_args": 300},
    {"name": "blog", "hosts": ["blog.lab.test"], "origin": {"url": "https://origin-b:8443", "tls_server_name": "blog.internal.test"},
     "mode": "detect", "paranoia_level": 2, "tls": "internal"},
    {"name": "old", "hosts": ["old.lab.test"], "origin": {"url": "http://10.0.0.5:80"}, "mode": "maintenance", "tls": "internal"}
  ]
}`

func TestParseAppliesDefaultsAndRenders(t *testing.T) {
	c, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	shop := c.Sites[0]
	if shop.Hosts[0] != "shop.lab.test" || shop.ParanoiaLevel != 1 || shop.MaxBodyBytes != DefaultMaxBody || shop.MaxArgs != 300 || shop.InspectMax != DefaultInspectMax {
		t.Fatalf("defaults not applied: %+v", shop)
	}
	out, err := Render(RenderInput{Version: "20261214T153000Z-001", BundleDir: "/bundles/releases/20261214T153000Z-001", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{
		"admin unix//run/caddy/admin.sock",
		"acme_ca https://pebble:14000/dir",
		"acme_ca_root /bundles/releases/20261214T153000Z-001/acme-ca-root.pem",
		"shop.lab.test, www.shop.lab.test {",
		"SecRuleEngine On",
		"SecRuleEngine DetectionOnly",
		"SecArgumentsLimit 300",
		"tx.blocking_paranoia_level=2",
		"tls_server_name blog.internal.test",
		`respond "site in maintenance" 503`,
		"Include /bundles/releases/20261214T153000Z-001/rules/*.conf",
		`respond "unknown host" 421`,
		"bundle-version:20261214T153000Z-001",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rendered Caddyfile lacks %q", want)
		}
	}
	// A maintenance site must not proxy anything.
	oldBlock := s[strings.Index(s, "old.lab.test {"):]
	oldBlock = oldBlock[:strings.Index(oldBlock, "\n}\n")]
	if strings.Contains(oldBlock, "reverse_proxy") {
		t.Error("maintenance site proxies traffic")
	}
}

func TestRejectsInjectionAndBadValues(t *testing.T) {
	bad := map[string]string{
		"host with brace":    `{"sites":[{"name":"a","hosts":["a.test {\n respond 200"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal"}]}`,
		"host wildcard":      `{"sites":[{"name":"a","hosts":["*.a.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal"}]}`,
		"origin path":        `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80/x"},"mode":"block","tls":"internal"}]}`,
		"origin no port":     `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o"},"mode":"block","tls":"internal"}]}`,
		"origin newline":     `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80\n}"},"mode":"block","tls":"internal"}]}`,
		"mode off":           `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80"},"mode":"off","tls":"internal"}]}`,
		"pl 5":               `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80"},"mode":"block","paranoia_level":5,"tls":"internal"}]}`,
		"duplicate host":     `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal"},{"name":"b","hosts":["A.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal"}]}`,
		"unknown field":      `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal","waf":"off"}]}`,
		"acme without email": `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"acme"}]}`,
		"acme http ca":       `{"acme":{"email":"a@b.org","ca":"http://ca/dir"},"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"acme"}]}`,
		"probe path quote":   `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal","probe_path":"/\" 200"}]}`,
		"body too large":     `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal","max_body_bytes":999999999}]}`,
		"insecure on http":   `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80","tls_insecure_skip_verify":true},"mode":"block","tls":"internal"}]}`,
		"no sites":           `{"sites":[]}`,
	}
	for name, raw := range bad {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExclusionsAndEventsRender(t *testing.T) {
	c, err := Parse([]byte(`{"sites":[{"name":"shop","hosts":["shop.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal",
	  "exclusions":[
	    {"rule_id":942100,"target":"ARGS:search","note":"product search accepts SQL keywords"},
	    {"rule_id":932236,"path_prefix":"/rest/products/search","note":"FP on plain words, ticket 12"},
	    {"rule_id":941100,"target":"ARGS:comment","path_prefix":"/api/review","note":"rich text editor field"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Render(RenderInput{Version: "20261214T153000Z-001", BundleDir: "/bundles/releases/20261214T153000Z-001", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{
		`SecRuleUpdateTargetById 942100 "!ARGS:search"`,
		`SecRule REQUEST_FILENAME "@beginsWith /rest/products/search" "id:100501,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=932236"`,
		`SecRule REQUEST_FILENAME "@beginsWith /api/review" "id:100502,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=941100;ARGS:comment"`,
		"SecAuditLogType teledata_events",
		"SecAuditLog /spool/shop",
		"SecAuditLogParts ABFHKZ",
		"exclude http.handlers.waf",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rendered Caddyfile lacks %q", want)
		}
	}
	// Path-scoped exclusions must come before CRS; site-wide target updates after it.
	crs := strings.Index(s, "Include /etc/caddy/crs/rules/*.conf")
	if strings.Index(s, "ctl:ruleRemoveById=932236") > crs || strings.Index(s, "SecRuleUpdateTargetById 942100") < crs {
		t.Error("exclusions in the wrong position relative to CRS")
	}
}

func TestRejectsUnsafeExclusions(t *testing.T) {
	site := func(excl string) string {
		return `{"sites":[{"name":"a","hosts":["a.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal","exclusions":[` + excl + `]}]}`
	}
	bad := map[string]string{
		"whole rule site-wide":   `{"rule_id":942100,"note":"too broad exclusion"}`,
		"anomaly evaluation":     `{"rule_id":949110,"path_prefix":"/x","note":"never allowed here"}`,
		"initialisation rule":    `{"rule_id":901100,"target":"ARGS:x","note":"never allowed here"}`,
		"own rule":               `{"rule_id":100100,"target":"ARGS:x","note":"never allowed here"}`,
		"path is root":           `{"rule_id":942100,"path_prefix":"/","note":"whole site by path"}`,
		"target injection":       `{"rule_id":942100,"target":"ARGS:x\" \"id:1,ctl:ruleEngine=Off","note":"injection attempt"}`,
		"path injection":         `{"rule_id":942100,"path_prefix":"/x\" \"ctl:ruleEngine=Off","note":"injection attempt"}`,
		"unsupported collection": `{"rule_id":942100,"target":"REQUEST_BODY","note":"body exclusion"}`,
		"missing note":           `{"rule_id":942100,"target":"ARGS:x"}`,
		"note injection":         `{"rule_id":942100,"target":"ARGS:x","note":"ok note\n SecRuleEngine Off"}`,
	}
	for name, e := range bad {
		if _, err := Parse([]byte(site(e))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAllowedMethods(t *testing.T) {
	c, err := Parse([]byte(`{"sites":[{"name":"api","hosts":["api.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal","allowed_methods":["get","HEAD","POST","OPTIONS","PUT","PATCH","DELETE"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Render(RenderInput{Version: "20261214T153000Z-001", BundleDir: "/b", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'`) {
		t.Errorf("allowed methods not rendered: %s", out)
	}
	for _, bad := range []string{`["TRACE"]`, `["CONNECT"]`, `["GET","GET"]`, `["GET' setvar:x"]`} {
		raw := `{"sites":[{"name":"api","hosts":["api.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal","allowed_methods":` + bad + `}]}`
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("allowed_methods %s accepted", bad)
		}
	}
}

func TestIntelDirective(t *testing.T) {
	raw := `{"sites": [
	  {"name": "shop", "hosts": ["shop.lab.test"], "origin": {"url": "http://origin-a:8080"}, "mode": "block", "tls": "internal"},
	  {"name": "blog", "hosts": ["blog.lab.test"], "origin": {"url": "http://origin-b:8080"}, "mode": "detect", "tls": "internal"},
	  {"name": "api", "hosts": ["api.lab.test"], "origin": {"url": "http://origin-b:8080"}, "mode": "block", "tls": "internal", "intel": "monitor"},
	  {"name": "int", "hosts": ["int.lab.test"], "origin": {"url": "http://origin-b:8080"}, "mode": "block", "tls": "internal", "intel": "off"}]}`
	c, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Render(RenderInput{Version: "20261214T153000Z-001", BundleDir: "/bundles/releases/x", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	block := func(name string) string {
		b := s[strings.Index(s, "# site "+name+" "):]
		return b[:strings.Index(b, "\n}\n")]
	}
	if !strings.Contains(s, "order waf_intel before inspect_limit") {
		t.Error("waf_intel not ordered first")
	}
	for name, want := range map[string]string{"shop": "mode block", "blog": "mode monitor", "api": "mode monitor"} {
		b := block(name)
		if !strings.Contains(b, "waf_intel {") || !strings.Contains(b, want) || !strings.Contains(b, "snapshot "+DefaultIntelSnapshot) {
			t.Errorf("site %s: waf_intel with %q missing:\n%s", name, want, b)
		}
	}
	if strings.Contains(block("int"), "waf_intel") {
		t.Error("intel off still renders waf_intel")
	}
	c.Sites[0].Intel = "block"
	if _, err := Parse([]byte(strings.Replace(raw, `"intel": "off"`, `"intel": "block"`, 1))); err == nil {
		t.Error("invalid intel value accepted")
	}
}

func TestBehaviorPolicyAndTrustedProxies(t *testing.T) {
	raw := `{"trusted_proxies": ["203.0.113.0/24", "2001:db8::1"], "sites": [
	  {"name": "shop", "hosts": ["shop.lab.test"], "origin": {"url": "http://origin-a:8080"}, "mode": "block", "tls": "internal",
	   "rate_limits": [{"name": "api", "path_prefix": "/api", "requests": 100, "window_seconds": 60, "block_seconds": 30}],
	   "login_protection": [{"name": "login", "path": "/rest/user/login", "max_failures": 5, "window_seconds": 300, "block_seconds": 900}],
	   "bot": {"mode": "block"}},
	  {"name": "blog", "hosts": ["blog.lab.test"], "origin": {"url": "http://origin-b:8080"}, "mode": "detect", "tls": "internal", "bot": {"mode": "off"}},
	  {"name": "old", "hosts": ["old.lab.test"], "origin": {"url": "http://origin-b:8080"}, "mode": "maintenance", "tls": "internal"}]}`
	c, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	shop := c.Sites[0]
	if shop.LoginProtection[0].Methods[0] != "POST" || shop.LoginProtection[0].FailureStatus[0] != 401 || shop.RateLimits[0].Key != "ip" ||
		shop.Bot.BlockScore != 90 || shop.Baseline.Factor != 5 {
		t.Fatalf("defaults not applied: %+v", shop.Policy)
	}
	out, err := Render(RenderInput{Version: "20261215T100000Z-000", BundleDir: "/bundles/releases/x", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"trusted_proxies static 203.0.113.0/24 2001:db8::1/128", "client_ip_headers X-Forwarded-For",
		"order waf_ratelimit after waf_intel", "order waf_bot after waf_ratelimit", "policy /bundles/releases/x/behavior/shop.json"} {
		if !strings.Contains(s, want) {
			t.Errorf("rendered Caddyfile lacks %q", want)
		}
	}
	blog := s[strings.Index(s, "# site blog "):]
	blog = blog[:strings.Index(blog, "\n}\n")]
	if !strings.Contains(blog, "waf_ratelimit {") || strings.Contains(blog, "waf_bot {") || !strings.Contains(blog, "mode monitor") {
		t.Errorf("blog block:\n%s", blog)
	}
	files, err := BehaviorFiles(c)
	if err != nil || len(files) != 2 || files["behavior/old.json"] != nil {
		t.Fatalf("behaviour files: %v %v", len(files), err)
	}
	for name, bad := range map[string]string{
		"wide proxy":        `"trusted_proxies": ["0.0.0.0/0"], "sites": [{"name": "a", "hosts": ["a.lab.test"], "origin": {"url": "http://o:80"}, "mode": "block", "tls": "internal"}]`,
		"session no cookie": `"sites": [{"name": "a", "hosts": ["a.lab.test"], "origin": {"url": "http://o:80"}, "mode": "block", "tls": "internal", "rate_limits": [{"name": "s", "key": "session", "requests": 1, "window_seconds": 1}]}]`,
		"zero requests":     `"sites": [{"name": "a", "hosts": ["a.lab.test"], "origin": {"url": "http://o:80"}, "mode": "block", "tls": "internal", "rate_limits": [{"name": "s", "requests": 0, "window_seconds": 1}]}]`,
		"login on /":        `"sites": [{"name": "a", "hosts": ["a.lab.test"], "origin": {"url": "http://o:80"}, "mode": "block", "tls": "internal", "login_protection": [{"name": "l", "path": "/", "max_failures": 3, "window_seconds": 60, "block_seconds": 60}]}]`,
		"bad bot mode":      `"sites": [{"name": "a", "hosts": ["a.lab.test"], "origin": {"url": "http://o:80"}, "mode": "block", "tls": "internal", "bot": {"mode": "captcha"}}]`,
		"injection in path": `"sites": [{"name": "a", "hosts": ["a.lab.test"], "origin": {"url": "http://o:80"}, "mode": "block", "tls": "internal", "rate_limits": [{"name": "s", "path_prefix": "/x }\n respond 200", "requests": 1, "window_seconds": 1}]}]`,
	} {
		if _, err := Parse([]byte("{" + bad + "}")); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Generated rules are included per site, before and after CRS, and the replay harness renders the
// same directives with the engine forced on and no audit log (ADR-0013).
func TestCorazaDirectivesPerSiteRulesAndReplay(t *testing.T) {
	c, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Render(RenderInput{Version: "20261214T153000Z-001", BundleDir: "/bundles/releases/20261214T153000Z-001", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	before := strings.Index(s, "Include /bundles/releases/20261214T153000Z-001/rules/sites/shop/before-crs.conf")
	after := strings.Index(s, "Include /bundles/releases/20261214T153000Z-001/rules/sites/shop/after-crs.conf")
	if before < 0 || after < 0 || !strings.Contains(s[before:after], "Include /etc/caddy/crs/rules/*.conf") {
		t.Fatalf("per-site includes missing or not around CRS: %d %d", before, after)
	}
	if strings.Contains(s, "rules/sites/old/") {
		t.Fatal("maintenance site has rule includes")
	}
	blog := c.Sites[1]
	d, err := CorazaDirectives(blog, DirectiveOptions{BundleDir: "/replay", Recommended: "/r.conf", CRSDir: "/crs", Replay: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SecRuleEngine On", "SecAuditEngine Off", "Include /crs/rules/*.conf", "Include /replay/rules/sites/blog/after-crs.conf",
		"tx.blocking_paranoia_level=2"} {
		if !strings.Contains(d, want) {
			t.Errorf("replay directives lack %q", want)
		}
	}
	if strings.Contains(d, "DetectionOnly") || strings.Contains(d, "SecAuditLog ") {
		t.Errorf("replay directives keep the detection engine or the audit log:\n%s", d)
	}
	if _, err := CorazaDirectives(blog, DirectiveOptions{BundleDir: "relative", Recommended: "/r", CRSDir: "/c"}); err == nil {
		t.Error("relative bundle dir accepted")
	}
}

// Phase 7: waf_api is rendered after waf_bot only for sites with an API policy, with the site's
// body limit; an invalid OpenAPI document is refused when the configuration is parsed.
func TestAPISecurityRendering(t *testing.T) {
	spec := `{"openapi":"3.0.3","paths":{"/items":{"get":{}}}}`
	cfg := `{"acme":{"email":"ops@example.org"},"sites":[
	  {"name":"a","hosts":["a.lab.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal","max_body_bytes":4096,
	   "api_security":{"schemas":[{"path_prefix":"/api/","spec":` + spec + `}]}, "bot":{"mode":"challenge"}},
	  {"name":"b","hosts":["b.lab.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal"}]}`
	c, err := Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Sites[0].API.Schemas[0]; p.PathPrefix != "/api" || p.UnknownPaths != "block" || c.Sites[0].API.Mode != "block" {
		t.Fatalf("api policy not normalized: %+v", c.Sites[0].API)
	}
	out, err := Render(RenderInput{Version: "v", BundleDir: "/bundles/releases/v", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, "order waf_api after waf_bot") || strings.Count(s, "waf_api {") != 1 || !strings.Contains(s, "max_body 4096") {
		t.Fatalf("waf_api not rendered as expected:\n%s", s)
	}
	bad := strings.Replace(cfg, `"openapi":"3.0.3"`, `"swagger":"2.0"`, 1)
	if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "api_security") {
		t.Fatalf("invalid OpenAPI document accepted: %v", err)
	}
}

// Phase 9: the site's organization reaches waf_intel, and only a well-formed one is accepted.
func TestOrgScope(t *testing.T) {
	org := "00000000-0000-0000-0000-0000000000b2"
	cfg := `{"acme":{"email":"ops@example.org"},"sites":[{"name":"a","hosts":["a.lab.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal","org":"` + org + `"}]}`
	c, err := Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Render(RenderInput{Version: "v", BundleDir: "/bundles/releases/v", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "org "+org) {
		t.Fatal("org not rendered into waf_intel")
	}
	if _, err := Parse([]byte(strings.Replace(cfg, org, "x; respond 200", 1))); err == nil {
		t.Fatal("invalid org accepted")
	}
}

func TestCrossFieldPolicy(t *testing.T) {
	base := `{"acme":{"email":"ops@example.org"},"sites":[{"name":"a","hosts":["a.lab.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal"%s}]}`
	for extra, want := range map[string]string{"": "log", `,"json_cross_field":"block"`: "block", `,"json_cross_field":"off"`: "off"} {
		c, err := Parse([]byte(fmt.Sprintf(base, extra)))
		if err != nil {
			t.Fatal(err)
		}
		d, err := CorazaDirectives(c.Sites[0], DirectiveOptions{BundleDir: "/b", Recommended: "/r.conf", CRSDir: "/crs"})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(d, "setvar:tx.teledata_cross_field="+want+`"`) {
			t.Errorf("%q: cross-field mode %s not rendered", extra, want)
		}
	}
	if _, err := Parse([]byte(fmt.Sprintf(base, `,"json_cross_field":"block\" ; x"`))); err == nil {
		t.Fatal("invalid json_cross_field accepted")
	}
}

func TestInspectLimitBounds(t *testing.T) {
	org := "00000000-0000-0000-0000-0000000000b2"
	cfg := `{"acme":{"email":"ops@example.org"},"node_max_inspect":32,"sites":[{"name":"a","hosts":["a.lab.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal","org":"` + org + `","org_max_inspect":8}]}`
	c, err := Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Render(RenderInput{Version: "v", BundleDir: "/bundles/releases/v", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"site a", "node_max_concurrent 32", "org " + org, "org_max_concurrent 8"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("inspect_limit lacks %q", want)
		}
	}
	for _, bad := range []string{`"node_max_inspect":99999,`, `"node_max_inspect":-1,`} {
		if _, err := Parse([]byte(strings.Replace(cfg, `"node_max_inspect":32,`, bad, 1))); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := Parse([]byte(strings.Replace(cfg, `"org":"`+org+`",`, "", 1))); err == nil {
		t.Error("org_max_inspect without org accepted")
	}
}

func TestResponseInspectionPolicy(t *testing.T) {
	base := `{"acme":{"email":"ops@example.org"},"sites":[{"name":"a","hosts":["a.lab.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal"%s}]}`
	render := func(extra string) (string, error) {
		c, err := Parse([]byte(fmt.Sprintf(base, extra)))
		if err != nil {
			return "", err
		}
		out, err := Render(RenderInput{Version: "v", BundleDir: "/bundles/releases/v", Config: c})
		return string(out), err
	}
	off, err := render("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(off, "SecResponseBodyAccess Off") || strings.Contains(off, "Accept-Encoding") {
		t.Error("response inspection must be off by default")
	}
	on, err := render(`,"response_inspection":{"enabled":true}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SecResponseBodyAccess On", "SecResponseBodyMimeType text/html text/plain text/xml application/json application/xml",
		"SecResponseBodyLimit 524288", "SecResponseBodyLimitAction ProcessPartial", "header_up -Accept-Encoding"} {
		if !strings.Contains(on, want) {
			t.Errorf("enabled policy lacks %q", want)
		}
	}
	custom, err := render(`,"response_inspection":{"enabled":true,"max_bytes":2048,"mime_types":["Text/HTML"]}`)
	if err != nil || !strings.Contains(custom, "SecResponseBodyMimeType text/html\n") || !strings.Contains(custom, "SecResponseBodyLimit 2048") {
		t.Errorf("custom policy: %v", err)
	}
	for _, bad := range []string{`{"enabled":true,"max_bytes":10}`, `{"enabled":true,"max_bytes":99999999}`,
		`{"enabled":true,"mime_types":["text/event-stream"]}`, `{"enabled":true,"mime_types":["text/html\nSecRuleEngine Off"]}`} {
		if _, err := render(`,"response_inspection":` + bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestWebSocketRendering(t *testing.T) {
	cfg := `{"acme":{"email":"ops@example.org"},"sites":[{"name":"chat","hosts":["chat.lab.test"],"origin":{"url":"https://o:8443","tls_server_name":"o.internal"},"mode":"block","tls":"internal","websocket":{"max_message_bytes":4096}},
	{"name":"plain","hosts":["plain.lab.test"],"origin":{"url":"http://p:80"},"mode":"detect","tls":"internal"}]}`
	c, err := Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Render(RenderInput{Version: "v", BundleDir: "/bundles/releases/v", Config: c})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Count(s, "waf_websocket {") != 1 || !strings.Contains(s, "order waf_websocket before reverse_proxy") {
		t.Fatal("waf_websocket must be rendered for the site with a websocket policy only")
	}
	block := s[strings.Index(s, "waf_websocket {"):]
	block = block[:strings.Index(block, "inspect_limit {")]
	for _, want := range []string{"site chat", "origin https://o:8443", "tls_server_name o.internal", "SecRuleEngine On", "SecAuditEngine Off", "crs-setup.conf.example"} {
		if !strings.Contains(block, want) {
			t.Errorf("waf_websocket block lacks %q", want)
		}
	}
	if c.Sites[0].WebSocket.MessagesPerSecond != 50 || c.Sites[0].WebSocket.IdleSeconds != 300 {
		t.Errorf("websocket defaults not applied: %+v", c.Sites[0].WebSocket)
	}
	if _, err := Parse([]byte(strings.Replace(cfg, `"max_message_bytes":4096`, `"max_message_bytes":10`, 1))); err == nil {
		t.Error("invalid websocket policy accepted")
	}
}

// Per-site response header policy (L-048, ADR-0020): allow-listed headers with checked values,
// rendered as a deferred header block; nothing can reach the Caddyfile unchecked.
func TestResponseHeaderPolicy(t *testing.T) {
	base := `{"acme":{"email":"ops@example.org"},"sites":[{"name":"a","hosts":["a.lab.test"],"origin":{"url":"http://o:80"},"mode":"block","tls":"internal"%s}]}`
	render := func(extra string) (string, error) {
		c, err := Parse([]byte(fmt.Sprintf(base, extra)))
		if err != nil {
			return "", err
		}
		out, err := Render(RenderInput{Version: "v", BundleDir: "/bundles/releases/v", Config: c})
		return string(out), err
	}
	none, err := render("")
	if err != nil || strings.Contains(none, "\theader {") {
		t.Fatalf("header block without a policy: %v", err)
	}
	out, err := render(`,"response_headers":{"set":{"strict-transport-security":"max-age=31536000; includeSubDomains","x-content-type-options":"nosniff",` +
		`"Content-Security-Policy":"default-src 'self'; img-src 'self' data:"},"remove":["server","X-Powered-By"]}`)
	if err != nil {
		t.Fatal(err)
	}
	want := "\theader {\n\t\t?Content-Security-Policy `default-src 'self'; img-src 'self' data:`\n\t\t?Strict-Transport-Security `max-age=31536000; includeSubDomains`\n" +
		"\t\t?X-Content-Type-Options `nosniff`\n\t\t-Server\n\t\t-X-Powered-By\n\t\tdefer\n\t}\n"
	if !strings.Contains(out, want) {
		t.Fatalf("header block:\n%s", out[strings.Index(out, "a.lab.test {"):])
	}
	// The WAF's own refusals (handler errors) carry the policy too.
	if !strings.Contains(out, "\thandle_errors {\n\t\theader {\n\t\t\t?Content-Security-Policy") || strings.Count(out, "defer") != 1 {
		t.Fatalf("error path:\n%s", out[strings.Index(out, "a.lab.test {"):])
	}
	over, err := render(`,"response_headers":{"set":{"X-Frame-Options":"DENY"},"override":true}`)
	if err != nil || !strings.Contains(over, "\t\tX-Frame-Options `DENY`\n") {
		t.Fatalf("override: %v", err)
	}
	rec := RecommendedHeaders()
	if err := rec.validate(); err != nil {
		t.Fatalf("recommended policy invalid: %v", err)
	}
	for _, bad := range []string{
		`{}`,
		`{"set":{"Set-Cookie":"a=b"}}`, // not a security header
		`{"set":{"X-Frame-Options":"ALLOW-FROM x"}}`,                            // value outside the list
		`{"set":{"Strict-Transport-Security":"max-age=1; x"}}`,                  // malformed
		`{"set":{"Content-Security-Policy":"default-src {http.request.host}"}}`, // placeholder
		"{\"set\":{\"Content-Security-Policy\":\"a`\n}\nrespond 200\"}}",        // breaks out of the block
		`{"set":{"Content-Security-Policy":"a\"b"}}`,
		`{"remove":["Content-Security-Policy"]}`, // the origin's own security headers stay
		`{"remove":["Set-Cookie"]}`,
		`{"set":{"X-Content-Type-Options":"nosniff"},"remove":["Server","server"]}`,
	} {
		if _, err := render(`,"response_headers":` + bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
