#!/usr/bin/env python3
"""Phase 3 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    python3 ../tests/phase3/e2e.py

Drives the real dashboard API on 127.0.0.1:8443 the way the UI does: first administrator, MFA
enrollment, forced password change, site creation, publication of a signed bundle applied by the
agent, real attack traffic through the WAF, events and overview in the dashboard, a restricted
viewer account, the audit hash chain, security headers and signing-key placement.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.request, urllib.error

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
results = []


def check(desc, ok, got=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + desc + (f" -> {got}" if got != "" else ""))


def totp(secret, t=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    step = int((t or time.time()) // 30)
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


class Client:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""

    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(API + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.csrf and method != "GET":
            req.add_header("X-CSRF-Token", self.csrf)
        try:
            with self.op.open(req, timeout=30) as r:
                return r.status, json.loads(r.read() or b"{}"), r.headers
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw), e.headers
            except ValueError:
                return e.code, {"raw": raw.decode(errors="replace")}, e.headers

    def login(self, email, password, new_password=None, secret=None):
        st, b, _ = self.call("POST", "/api/auth/login", {"org": "teledata", "email": email, "password": password})
        assert st == 200, (st, b)
        self.csrf = b["csrf_token"]
        if not b["mfa_enrolled"]:
            st, enr, _ = self.call("POST", "/api/auth/mfa/enroll")
            secret = enr["secret"]
        time.sleep(max(0, 31 - time.time() % 30))  # a fresh TOTP step (codes are single-use)
        st, b2, _ = self.call("POST", "/api/auth/mfa/verify", {"code": totp(secret)})
        assert st == 200, (st, b2)
        if b2.get("must_change_password") and new_password:
            st, b3, _ = self.call("POST", "/api/auth/password", {"current": password, "new": new_password})
            assert st == 200, (st, b3)
        return secret


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


def waf(host, path):
    return sh(f"docker run --rm --network {P}_edge curlimages/curl:8.11.1 -sk -o /dev/null -w '%{{http_code}}' "
              f"--resolve {host}:443:10.231.250.10 'https://{host}{path}'")


# 1. First administrator (CLI, as the installer prints), MFA enrollment and forced password change.
email = f"admin-{int(time.time())}@teledata.test"
out = sh(f"docker compose -f compose.yaml -f lab/compose.lab.yaml exec -T api /usr/local/bin/api create-admin -email {email}")
m = re.search(r"temporary password .*: (\S+)", out)
check("first administrator created by the CLI", bool(m), out.strip().splitlines()[0] if out else "")
temp = m.group(1)
admin = Client()
st, b, _ = admin.call("GET", "/api/overview")
check("dashboard refuses anonymous access", st == 401, st)
admin.login(email, temp, new_password="Lab admin password 2026!")
st, me, _ = admin.call("GET", "/api/auth/me")
check("admin session after MFA and password change", st == 200 and me["mfa_passed"] and not me["must_change_password"], me.get("roles"))

# 2. Sites from the lab configuration, then a signed publication applied by the agent.
sites = json.load(open("lab/sites.json"))["sites"]
for s in sites:
    st, b, _ = admin.call("POST", "/api/sites", s)
    check(f"site {s['name']} created via the dashboard", st == 200, st if st != 200 else "")
st, pub, _ = admin.call("POST", "/api/publish")
check("signed bundle published from the dashboard", st == 200, pub.get("version", pub))
version = pub.get("version")
for _ in range(60):
    _, bs, _ = admin.call("GET", "/api/bundle/status")
    if bs.get("current") == version:
        break
    time.sleep(3)
check("agent applied the published bundle", bs.get("current") == version, bs.get("current"))

# 3. Real traffic through the WAF, visible in the dashboard.
check("juice: SQLi blocked", waf("juice.lab.test", "/rest/products/search?q=%27))%20UNION%20SELECT%201--") == "403")
check("shop: XSS blocked", waf("shop.lab.test", "/?q=%3Cscript%3Ealert(1)%3C/script%3E") == "403")
check("juice: legitimate request served", waf("juice.lab.test", "/rest/products/search?q=apple") == "200")
found = False
for _ in range(20):
    st, ev, _ = admin.call("GET", "/api/events?site=juice&category=sqli")
    if st == 200 and ev["events"]:
        found = True
        break
    time.sleep(2)
check("events searchable in the dashboard (site + category filter)", found, len(ev.get("events", [])))
st, ov, _ = admin.call("GET", "/api/overview")
blocked = next((c["count"] for c in ov.get("by_action", []) if c["key"] == "blocked"), 0)
check("overview counts real events", st == 200 and blocked >= 2 and ov["sites"] == len(sites), f"blocked={blocked} sites={ov.get('sites')}")

# 4. Restricted account: a viewer can read the overview but not publish, read events or manage users.
v_email = f"viewer-{int(time.time())}@teledata.test"
st, vu, _ = admin.call("POST", "/api/users", {"email": v_email, "roles": ["viewer"]})
check("viewer account created by the admin", st == 200, st)
viewer = Client()
viewer.login(v_email, vu["temporary_password"], new_password="Viewer password 2026!")
for method, path, want in [("GET", "/api/overview", 200), ("GET", "/api/sites", 200), ("GET", "/api/events", 403),
                           ("POST", "/api/publish", 403), ("GET", "/api/users", 403), ("GET", "/api/audit", 403)]:
    st, _, _ = viewer.call(method, path)
    check(f"viewer {method} {path}", st == want, st)

# 5. Audit: every action recorded, chain verifies.
st, au, _ = admin.call("GET", "/api/audit")
actions = {r["action"] for r in au.get("records", [])}
for a in ["user.create", "auth.mfa.enrolled", "auth.password.changed", "site.create", "bundle.publish"]:
    check(f"audit records {a}", a in actions)
st, vr, _ = admin.call("GET", "/api/audit/verify")
check("audit hash chain verifies", st == 200 and vr.get("ok") is True, vr)

# 6. Security headers on the UI and the API.
req = urllib.request.Request(API + "/")
with urllib.request.urlopen(req, timeout=10) as r:
    h, page = r.headers, r.read().decode()
csp = h.get("Content-Security-Policy", "")
check("UI served with strict CSP", "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp)
check("UI has no inline script", not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", page))
check("nosniff and DENY framing", h.get("X-Content-Type-Options") == "nosniff" and h.get("X-Frame-Options") == "DENY")

# 7. Key placement and management isolation.
mounts = sh(f"docker inspect -f '{{{{range .Mounts}}}}{{{{.Source}}}} {{{{end}}}}' {P}-waf-agent-1 {P}-waf-proxy-1")
check("signing key not mounted in the data plane", "bundle.key" not in mounts)
check("dashboard bound to loopback only", "127.0.0.1:8443" in sh(f"docker port {P}-api-1") and "0.0.0.0" not in sh(f"docker port {P}-api-1"))

print(f"TOTAL: PASS={sum(results)} FAIL={len(results) - sum(results)}")
sys.exit(0 if all(results) else 1)
