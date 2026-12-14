// gen writes cases.json, the project's own JSON corpus. Cases are generated so large and deeply
// nested bodies stay reproducible without storing megabytes in the repository.
// All payloads are classic test strings for a lab WAF; targets are lab hosts only.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type tcase struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Expect      string `json:"expect"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Note        string `json:"note,omitempty"`
}

const ctJSON = "application/json"

func obj(fields int, val func(i int) string) string {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < fields; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "%q:%q", fmt.Sprintf("f%d", i), val(i))
	}
	b.WriteString("}")
	return b.String()
}

func nested(depth int, leaf string) string {
	return strings.Repeat(`{"n":`, depth) + leaf + strings.Repeat("}", depth)
}

func items(n int, attackAt int, attack string) string {
	var b strings.Builder
	b.WriteString(`{"items":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		sku := fmt.Sprintf("SKU-%d", 1000+i)
		if i == attackAt {
			sku = attack
		}
		fmt.Fprintf(&b, `{"sku":%q,"qty":%d,"price":9.99}`, sku, i+1)
	}
	b.WriteString("]}")
	return b.String()
}

func main() {
	pad := strings.Repeat(" leave it with the neighbour", 600) // ~16.8 KB of plain text
	c := []tcase{
		// --- benign ---
		{"ok-small", "benign", "pass", ctJSON, `{"customer":{"id":4821,"name":"Ana Perez","email":"ana@example.org"},"note":"Please deliver after 5pm"}`, ""},
		{"ok-unicode", "benign", "pass", ctJSON, `{"name":"José Ñúñez","city":"São Paulo","msg":"日本語のテキスト","emoji":"🙂👍"}`, ""},
		{"ok-special-chars", "benign", "pass", ctJSON, `{"name":"O'Brien & Sons","note":"Price: 5 < 10 > 3, 50% off; see #12"}`, "apostrophes and symbols in ordinary text"},
		{"ok-nested-20", "benign", "pass", ctJSON, nested(20, `"plain value"`), ""},
		{"ok-array-300", "benign", "pass", ctJSON, items(300, -1, ""), "904 fields"},
		{"ok-long-field", "benign", "pass", ctJSON, `{"note":"Please deliver after 5pm` + pad + `"}`, "one ~16.8 KB text field"},
		{"ok-vnd-json", "benign", "pass", "application/vnd.api+json", `{"data":{"type":"orders","id":"1"}}`, "+json content type"},
		// --- attacks: plain, nested, arrays, keys ---
		{"sqli-plain", "sqli", "block", ctJSON, `{"q":"1' OR '1'='1"}`, ""},
		{"sqli-union-array", "sqli", "block", ctJSON, `{"ids":[1,2,"3 UNION SELECT password FROM users--"]}`, ""},
		{"sqli-nested-10", "sqli", "block", ctJSON, nested(10, `"1' OR 1=1--"`), ""},
		{"sqli-in-key", "sqli", "block", ctJSON, `{"1' OR '1'='1":"x"}`, "attack in a key name (ARGS_NAMES)"},
		{"sqli-dup-key", "sqli", "block", ctJSON, `{"q":"safe","q":"1' OR 1=1--"}`, "duplicate key, attack in the second"},
		{"xss-plain", "xss", "block", ctJSON, `{"comment":"<script>alert(1)</script>"}`, ""},
		{"xss-nested-30", "xss", "block", ctJSON, nested(30, `"<img src=x onerror=alert(1)>"`), ""},
		{"cmdi", "rce", "block", ctJSON, `{"host":"8.8.8.8; cat /etc/passwd"}`, ""},
		{"rce-php", "rce", "block", ctJSON, `{"code":"<?php system($_GET['c']); ?>"}`, ""},
		{"traversal", "lfi", "block", ctJSON, `{"file":"../../../../etc/passwd"}`, ""},
		{"ssrf-metadata", "ssrf", "observe", ctJSON, `{"url":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}`, "CRS PL1 coverage of SSRF is limited; recorded, not assumed"},
		{"sqli-in-item-150-of-300", "sqli", "block", ctJSON, items(300, 150, "x' UNION SELECT username,password FROM users--"), "attack hidden among 904 fields"},
		{"sqli-after-16kb", "sqli", "block", ctJSON, `{"note":"Please deliver` + pad + ` ' UNION SELECT password FROM users--"}`, "attack at the end of a long value"},
		// --- encodings and obfuscation ---
		{"sqli-json-unicode-escape", "evasion", "block", ctJSON, `{"q":"1' OR '1'='1"}`, "JSON \\u escapes decode to quotes"},
		{"sqli-urlencoded-value", "evasion", "block", ctJSON, `{"q":"1%27%20OR%20%271%27%3D%271"}`, "URL-encoded inside JSON"},
		{"xss-html-entities", "evasion", "block", ctJSON, `{"c":"&lt;script&gt;alert(1)&lt;/script&gt;"}`, ""},
		{"sqli-comment-obfuscation", "evasion", "block", ctJSON, `{"q":"1'/**/UNION/**/SELECT/**/password/**/FROM/**/users--"}`, ""},
		{"xss-case-mix", "evasion", "block", ctJSON, `{"c":"<ScRiPt>alert(1)</sCrIpT>"}`, ""},
		{"sqli-split-two-fields", "evasion", "observe", ctJSON, `{"a":"1' OR","b":"'1'='1"}`, "payload split across fields; CRS evaluates fields separately (known limitation)"},
		// --- content-type variations (no silent bypass allowed) ---
		{"ct-uppercase", "content-type", "block", "APPLICATION/JSON", `{"q":"1' OR '1'='1"}`, ""},
		{"ct-charset", "content-type", "block", "application/json; charset=utf-8", `{"q":"1' OR '1'='1"}`, ""},
		{"ct-text-plain", "content-type", "block", "text/plain", `{"q":"1' OR '1'='1"}`, "JSON sent as text/plain must not pass"},
		{"ct-missing", "content-type", "block", "", `{"q":"1' OR '1'='1"}`, "no Content-Type"},
		{"ct-form-json-body", "content-type", "reject", "application/x-www-form-urlencoded", `{"q":"1' OR '1'='1"}`, "JSON body declared as a form: rule 100100 (was a bypass)"},
		{"ct-form-json-array-body", "content-type", "deny", "application/x-www-form-urlencoded", ` [{"q":"<script>alert(1)</script>"}]`, "JSON array declared as a form, leading space"},
		{"ct-form-benign", "benign", "pass", "application/x-www-form-urlencoded", `name=Ana&city=Lima&note=deliver+after+5pm`, "ordinary form must still pass"},
		{"ct-multipart-json-body", "content-type", "deny", "multipart/form-data; boundary=x", `{"q":"1' OR '1'='1"}`, "JSON declared as multipart: body parse error"},
		{"ct-xml-json-body", "content-type", "deny", "application/xml", `{"q":"1' OR '1'='1"}`, "JSON declared as XML: body parse error"},
		// --- explicit limits (fail closed) ---
		{"limit-depth-1100", "limits", "reject", ctJSON, nested(1100, `"x"`), "SecRequestBodyJsonDepthLimit 1024"},
		{"limit-args-1200", "limits", "reject", ctJSON, obj(1200, func(i int) string { return "v" }), "SecArgumentsLimit 1000"},
		{"limit-args-1200-attack-last", "limits", "reject", ctJSON, obj(1200, func(i int) string {
			if i == 1199 {
				return "1' OR '1'='1"
			}
			return "v"
		}), "attack beyond the argument limit must not pass"},
		{"malformed-json-attack", "limits", "reject", ctJSON, `{"q":"1' OR '1'='1"`, "unparseable body: REQBODY_ERROR"},
		{"limit-body-1.2mb", "limits", "reject", ctJSON, `{"note":"` + strings.Repeat("a", 1200*1024) + `"}`, "over the per-site body limit (1 MB in Caddyfile.rx, 13 MB in the reference Caddyfile)"},
	}
	out, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile("cases.json", out, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d cases\n", len(c))
}
