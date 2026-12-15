#!/usr/bin/env python3
"""Phase 7 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    python3 ../tests/phase7/e2e.py

Applies lab/sites.json (shop: OpenAPI schema under /api, bot mode challenge) through the dashboard
and sends real traffic through waf-proxy from fixed edge addresses:
  - schema violations: undeclared paths and methods, out-of-range and mistyped parameters, extra
    properties (mass assignment), invalid JSON; valid calls served; events carry no values;
  - challenges: a suspicious page load gets the proof-of-work page (strict CSP); the work is done
    here as a browser would; the clearance is bound to the address, and the WAF's cookie never
    reaches the origin; scanners are still refused;
  - automatic response through the trusted proxy (X-Forwarded-For addresses): attack bursts block
    single addresses, escalation blocks a /24 and never wider, the hourly limit makes the rest wait
    for a person, protected ranges are never blocked, revocation ends a block.
"""
import base64, collections, datetime, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.parse, urllib.request, urllib.error

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
NET = "10.231.250."
CURL = "curlimages/curl:8.11.1"
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
results = []


def check(desc, ok, got=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + desc + (f" -> {got}" if got != "" else ""), flush=True)


def totp(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


class Client:
    def __init__(self):
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ""

    def call(self, method, path, body=None):
        req = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(), method=method)
        req.add_header("Content-Type", "application/json")
        if self.csrf and method != "GET":
            req.add_header("X-CSRF-Token", self.csrf)
        try:
            with self.op.open(req, timeout=120) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw.decode(errors="replace")}


def web(octet, host, path, method="GET", ua=BROWSER, accept="text/html", headers=(), data=None):
    """One request from a fixed edge address; returns (status, headers dict, body)."""
    args = ["-sk", "-i", "-X", method, "--resolve", f"{host}:443:{NET}10", "-H", f"Accept: {accept}", "-H", "Accept-Language: es"]
    args += ["-A", ua] if ua else ["-H", "User-Agent:"]
    for h in headers:
        args += ["-H", h]
    if data is not None:
        args += ["-H", "Content-Type: application/json", "--data-binary", data]
    args.append(f"https://{host}{path}")
    out = subprocess.run(["docker", "run", "--rm", "--network", f"{P}_edge", "--ip", f"{NET}{octet}", CURL] + args,
                         capture_output=True, text=True).stdout
    # text=True turns CRLF into LF (universal newlines): headers end at the first blank line.
    head, _, body = out.partition("\n\n")
    lines = head.split("\n")
    status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 0
    hdrs = {}
    for l in lines[1:]:
        k, _, v = l.partition(":")
        hdrs.setdefault(k.strip().lower(), []).append(v.strip())
    return status, hdrs, body


def wait_for(fn, timeout=150, step=3):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


# 0. Administrator; lab policy published through the dashboard.
email = f"phase7-admin-{int(time.time())}@teledata.test"
temp = re.search(r"temporary password .*: (\S+)", sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout).group(1)
a = Client()
_, b = a.call("POST", "/api/auth/login", {"org": "teledata", "email": email, "password": temp})
a.csrf = b["csrf_token"]
_, enr = a.call("POST", "/api/auth/mfa/enroll")
time.sleep(max(0, 31 - time.time() % 30))
a.call("POST", "/api/auth/mfa/verify", {"code": totp(enr["secret"])})
a.call("POST", "/api/auth/password", {"current": temp, "new": "Phase 7 lab admin password 2026!"})
sites = json.load(open("lab/sites.json"))["sites"]
for s in sites:
    st, b = a.call("PUT", f"/api/sites/{s['name']}", s)
    check(f"site {s['name']} accepted by the dashboard", st == 200, st if st != 200 else "")
bad = json.loads(json.dumps(sites[0]))
bad["api_security"]["schemas"][0]["spec"]["openapi"] = "2.0"
st, b = a.call("PUT", "/api/sites/shop", bad)
check("an invalid OpenAPI document is refused (422)", st == 422 and "api_security" in b.get("error", ""), b.get("error"))


def publish():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


version = publish()
check("bundle with waf_api and challenge mode published and applied", version, version)
caddyfile = sh(f"docker run --rm -v {P}_bundles:/b:ro --entrypoint cat {CURL} /b/releases/{version}/Caddyfile").stdout
check("waf_api rendered for shop only, after waf_bot", caddyfile.count("waf_api {") == 1 and "order waf_api after waf_bot" in caddyfile)
time.sleep(3)


def events(q):
    return a.call("GET", f"/api/events?{q}&limit=200")[1].get("events", [])


# 1. API schema validation (shop, blocking).
J = "application/json"
cases = [
    ("GET", "/api/items?limit=5&sort=price", None, 200, "declared call with valid parameters is served"),
    ("GET", "/api/items/42", None, 200, "declared path parameter is served"),
    ("POST", "/api/items", '{"name":"ball","price":3.5,"tags":["toy"]}', 200, "valid JSON body is served"),
    ("GET", "/api/items?limit=500", None, 400, "parameter above its maximum refused (400)"),
    ("GET", "/api/items?sort=drop", None, 400, "parameter outside its enum refused"),
    ("GET", "/api/items/abc", None, 400, "path parameter of the wrong type refused"),
    ("POST", "/api/items", '{"name":"ball","price":3,"isAdmin":true}', 400, "mass assignment (undeclared property) refused"),
    ("POST", "/api/items", '{"name":"ball","price":"free"}', 400, "property of the wrong type refused"),
    ("POST", "/api/items", '{"name":"ball"', 400, "invalid JSON refused"),
    ("DELETE", "/api/items/1", None, 400, "undeclared method refused"),
    ("GET", "/api/admin/users", None, 400, "undeclared path refused"),
]
for i, (method, path, data, want, desc) in enumerate(cases):  # one address per case: the /api rate limit stays out of the way
    st, h, body = web(150 + i, "shop.lab.test", path, method=method, accept=J, data=data)
    check(f"API: {desc}", st == want, f"{method} {path} -> {st}")
st, h, body = web(190, "shop.lab.test", "/api/items?limit=500", accept=J)
check("API refusal is a JSON error that names no value", st == 400 and "does not match the API schema" in body and "500" not in body, body.strip())
check("the mass-assignment body passes CRS: only the schema stops it", web(191, "shop.lab.test", "/elsewhere", method="POST", accept=J,
      data='{"name":"ball","price":3,"isAdmin":true}')[0] == 200)
web(190, "shop.lab.test", "/api/items", method="POST", accept=J, data='{"name":"tok-SECRET-123","price":"x"}')
api_ev = wait_for(lambda: (lambda ev: ev if len(ev) >= 8 else None)(events("site=shop&category=api-schema")), timeout=60)
check("schema violations recorded as api-schema events", api_ev, api_ev and len(api_ev))
check("events name the location and keyword, never the value", api_ev and all("SECRET" not in json.dumps(e) and "isAdmin\":true" not in json.dumps(e) for e in api_ev)
      and any("body/price: type" in e["detail"]["rules"][0]["data"] for e in api_ev), api_ev and api_ev[0]["detail"]["rules"][0]["data"])

# 2. Challenges (shop, bot mode challenge). No User-Agent scores 50 = the challenge threshold.
st, h, page = web(200, "shop.lab.test", "/account?tab=orders", ua="")
csp = (h.get("content-security-policy") or [""])[0]
m = re.search(r'const c = ("[^"]+"), d = (\d+), r = ("[^"]*")', page)
check("suspicious page load gets the challenge page (403, strict CSP with nonce, not cacheable)",
      st == 403 and m and "script-src 'nonce-" in csp and "unsafe" not in csp and (h.get("cache-control") or [""])[0] == "no-store", f"{st} {csp[:60]}")
check("API calls in the challenge band are not challenged (logged)", web(200, "shop.lab.test", "/api/items?limit=1", ua="", accept=J)[0] == 200)
check("scanners are refused, not challenged", (lambda r: r[0] == 403 and "<script" not in r[2])(web(201, "shop.lab.test", "/", ua="sqlmap/1.8")))
c, d, ret = json.loads(m.group(1)), int(m.group(2)), json.loads(m.group(3))
t0 = time.time()
n = 0
while True:
    hsh = hashlib.sha256(f"{c}:{n}".encode()).digest()
    z = 0
    for byte in hsh:
        if byte == 0:
            z += 8
            continue
        z += 8 - byte.bit_length()
        break
    if z >= d:
        break
    n += 1
print(f"proof of work: difficulty {d}, n={n}, {time.time() - t0:.2f} s", flush=True)
q = urllib.parse.urlencode({"c": c, "n": str(n), "r": ret})
st, h, _ = web(200, "shop.lab.test", f"/.well-known/waf-challenge?{q}", ua="")
cookie = next((v for v in h.get("set-cookie", []) if v.startswith("__waf_clearance=")), "")
check("solved challenge: clearance cookie (HttpOnly, Secure, SameSite=Lax) and redirect back", st == 303 and h.get("location") == ["/account?tab=orders"]
      and "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Lax" in cookie, f"{st} {h.get('location')}")
clear = cookie.split(";")[0]
st, _, body = web(200, "shop.lab.test", "/account?tab=orders", ua="", headers=[f"Cookie: theme=dark; {clear}"])
check("with the clearance the page is served, and the origin never sees the WAF's cookie", st == 200 and "cookies=theme\n" in body, body.strip())
check("the clearance does not work from another address", web(202, "shop.lab.test", "/account", ua="", headers=[f"Cookie: {clear}"])[0] == 403)
st, _, _ = web(200, "shop.lab.test", f"/.well-known/waf-challenge?{urllib.parse.urlencode({'c': c, 'n': '0', 'r': '/'})}", ua="")
check("insufficient work refused", st == 403)
q = urllib.parse.urlencode({"c": c, "n": str(n), "r": "//evil.example/"})
check("the return path cannot leave the site (no open redirect)", web(200, "shop.lab.test", f"/.well-known/waf-challenge?{q}", ua="")[1].get("location") == ["/"])
ch_ev = wait_for(lambda: (lambda ev: ev if {e["rule_ids"][0] for e in ev} >= {101042, 101043, 101044} else None)(events("site=shop&category=bot")), timeout=60)
check("challenge issued, passed and failed are recorded", ch_ev, ch_ev and sorted({e["rule_ids"][0] for e in ch_ev}))

# 3. Automatic response, through the trusted proxy (10.231.250.220) with forwarded addresses.
# Per-run networks in the benchmarking range 198.18.0.0/15: a rerun inside the block period of an
# earlier run must not meet that run's blocks (still active, correctly not proposed again).
_k = (int(time.time()) // 60 % 80) * 3
NA, NB, NC = (f"198.{18 + (_k + j) // 256}.{(_k + j) % 256}" for j in range(3))
# Automatic blocks of the last hour (earlier runs) count against the hourly limit: leave room for 10.
_, prev = a.call("GET", "/api/response/status")
hour_ago = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
used = len([x for x in prev["actions"] if x["decided_by"] is None and x["state"] in ("active", "expired", "revoked")
            and datetime.datetime.fromisoformat(x["created_at"].replace("Z", "+00:00")) > hour_ago])
settings = {"mode": "off", "block_minutes": 15, "max_blocks_per_hour": used + 10, "attack_events": 5, "escalate_after": 4, "protected_ranges": [f"{NC}.0/24"]}
st, _ = a.call("PUT", "/api/response/settings", settings)  # off while the traffic is generated: one evaluation sees all of it
check("response limits saved", st == 200, st)
SQLI = "/search?id=1%27%20OR%20%271%27%3D%271"
# Only this run's events and actions count: earlier runs (same addresses) must not satisfy the waits.
run_start = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
since = run_start.strftime("%Y-%m-%dT%H:%M:%SZ")
attackers = [f"{NA}.{i}" for i in range(1, 6)] + [f"{NB}.{i}" for i in range(1, 5)] + [f"{NC}.7"]
codes = [web(220, "shop.lab.test", SQLI, headers=[f"X-Forwarded-For: {ip}"])[0] for ip in attackers for _ in range(6)]
check("attack bursts refused by CRS (60 requests from 10 forwarded addresses)", codes.count(403) == 60, sorted(set(codes)))
wait_for(lambda: len([e for e in events(f"site=shop&category=sqli&from={since}") if e["src_ip"] in attackers]) >= 60, timeout=90)
# Other addresses that attacked in the last 10 minutes (earlier runs) are candidates too: leave room.
behavioural = {"rate-limit", "bot", "brute-force", "credential-stuffing", "traffic-spike", "reputation-ip", "api-schema"}
recent = a.call("GET", "/api/events?limit=500&from=" + (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"))[1]["events"]
others = collections.Counter(e["src_ip"] for e in recent if e["category"] and e["category"] not in behavioural and e["src_ip"] not in attackers)
lingering = sorted(ip for ip, n in others.items() if n >= settings["attack_events"])
extra = len(lingering)
settings["protected_ranges"] = settings["protected_ranges"] + [f"{ip}/32" for ip in lingering][:150]  # out of this run's measurement
settings["mode"] = "enforce"
st, _ = a.call("PUT", "/api/response/settings", settings)
check("response engine switched to enforce", st == 200, st)
st, run = a.call("POST", "/api/response/run")
check("engine evaluated from the dashboard", st == 200, run)
_, rs = a.call("GET", "/api/response/status")
acts = {x["cidr"]: x for x in rs["actions"] if datetime.datetime.fromisoformat(x["created_at"].replace("Z", "+00:00")) >= run_start}
active = sorted(k for k, x in acts.items() if x["state"] == "active")
pending = sorted(k for k, x in acts.items() if x["state"] == "pending")
check(f"nine attackers blocked as single addresses, one /24 escalation within the hourly room of 10 ({used} used earlier this hour, {extra} other recent attackers set aside)",
      len([k for k in active if k.endswith("/32") and k.split("/")[0] in attackers]) == 9 and active.count(f"{NA}.0/24") == 1, active)
check("the second escalation is over the hourly limit: pending, not enforced", pending == [f"{NB}.0/24"], pending)
check("never wider than /24", all(int(k.split("/")[1]) >= 24 for k in acts), sorted(acts))
check("the protected range is never blocked", not any(k.startswith(f"{NC}.") for k in acts) and not any(k.split("/")[0] in lingering for k in acts))
check("the trusted proxy itself is never blocked", not any(k.startswith("10.231.250.") for k in acts))
st, snap = a.call("POST", "/api/intel/publish")
wait_for(lambda: a.call("GET", "/api/intel/status")[1]["agent"].get("current", "") >= snap.get("version", "~"), timeout=90)
time.sleep(7)
check("an attacker's later harmless request is refused by the intel block (403)",
      web(220, "shop.lab.test", "/", headers=[f"X-Forwarded-For: {NA}.3"])[0] == 403)
check("a new address inside the escalated /24 is refused", web(220, "shop.lab.test", "/", headers=[f"X-Forwarded-For: {NA}.250"])[0] == 403)
check("the pending /24 is not enforced yet", web(220, "shop.lab.test", "/", headers=[f"X-Forwarded-For: {NB}.250"])[0] == 200)
check("addresses in the protected range are served", web(220, "shop.lab.test", "/", headers=[f"X-Forwarded-For: {NC}.7"])[0] == 200)
pid = acts[f"{NB}.0/24"]["id"]
st, r1 = a.call("POST", f"/api/response/actions/{pid}/approve", {"reason": "same campaign from the neighbouring network"})
check("a person approves the pending /24", st == 200 and r1.get("state") == "active", r1)
wait_for(lambda: a.call("GET", "/api/intel/status")[1]["agent"].get("current", "") >= (r1.get("snapshot") or "~"), timeout=90)
time.sleep(7)
check("the approved /24 is enforced", web(220, "shop.lab.test", "/", headers=[f"X-Forwarded-For: {NB}.250"])[0] == 403)
eid = acts[f"{NA}.0/24"]["id"]
st, r2 = a.call("POST", f"/api/response/actions/{eid}/revoke", {"reason": "lab: verify revocation"})
check("revocation recorded", st == 200 and r2.get("state") == "revoked", r2)
wait_for(lambda: a.call("GET", "/api/intel/status")[1]["agent"].get("current", "") >= (r2.get("snapshot") or "~"), timeout=90)
time.sleep(7)
check("after revocation a new address in that /24 is served again", web(220, "shop.lab.test", "/", headers=[f"X-Forwarded-For: {NA}.250"])[0] == 200)
check("single-address blocks inside it stay in force", web(220, "shop.lab.test", "/", headers=[f"X-Forwarded-For: {NA}.3"])[0] == 403)
st, again = a.call("POST", "/api/response/run")
check("the revoked /24 is not blocked again by the next run", st == 200 and again.get("blocks") == 0, again)
st, _ = a.call("PUT", "/api/response/settings", dict(settings, mode="monitor", protected_ranges=[]))
_, au = a.call("GET", "/api/audit?limit=200")
check("automatic blocks and human decisions are audited", all(x in json.dumps(au) for x in ("response.block", "response.action.approve", "response.action.revoke")))
st, vr = a.call("GET", "/api/audit/verify")
check("audit hash chain verifies", vr.get("ok") is True, vr)

print(f"TOTAL: PASS={sum(results)} FAIL={len(results) - sum(results)}")
sys.exit(0 if all(results) else 1)
