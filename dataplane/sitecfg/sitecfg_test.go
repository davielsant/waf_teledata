package sitecfg

import (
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
