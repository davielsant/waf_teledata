#!/usr/bin/env python3
"""Phase 5 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    python3 ../tests/phase5/e2e.py

Applies the behaviour policy of lab/sites.json through the dashboard, then sends real traffic
through waf-proxy from fixed addresses on the edge network:
  - crawler allowlist: a Googlebot User-Agent from the (lab) published range is exempt from the
    per-address limit and never scored; the same User-Agent from elsewhere is refused;
  - trusted proxies: X-Forwarded-For is believed only from the configured proxy;
  - login brute force (lock after 5 failures, kept across a configuration reload) and credential
    stuffing across addresses;
  - traffic baseline: a spike on the detection-mode site is reported after 5 minutes of learning;
  - every decision is a security event in the dashboard.
The k6 scenarios (tests/phase5/k6) cover the load-generator side.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.request, urllib.error

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
NET = "10.231.250."
CURL = "curlimages/curl:8.11.1"
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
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
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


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
            with self.op.open(req, timeout=60) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"raw": raw.decode(errors="replace")}


def statuses(octet, host, path, n=1, ua=BROWSER, extra="", method="GET", data=None):
    """n requests from one fixed edge address in a single container; returns the status codes."""
    body = f"-X POST -H 'Content-Type: application/json' --data '{data}'" if data else f"-X {method}"
    script = (f"for i in \\$(seq {n}); do curl -sk -o /dev/null -w '%{{http_code}} ' {body} -A '{ua}' "
              f"-H 'Accept: text/html' -H 'Accept-Language: es' {extra} --resolve {host}:443:{NET}10 'https://{host}{path}'; done")
    out = sh(f"docker run --rm --network {P}_edge --ip {NET}{octet} --entrypoint sh {CURL} -c \"{script}\"")
    return out.split()


def wait_for(fn, timeout=150, step=3):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


# 0. Administrator and the lab behaviour policy, published through the dashboard.
email = f"behaviour-admin-{int(time.time())}@teledata.test"
temp = re.search(r"temporary password .*: (\S+)", sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}")).group(1)
a = Client()
st, b = a.call("POST", "/api/auth/login", {"org": "teledata", "email": email, "password": temp})
a.csrf = b["csrf_token"]
_, enr = a.call("POST", "/api/auth/mfa/enroll")
time.sleep(max(0, 31 - time.time() % 30))
a.call("POST", "/api/auth/mfa/verify", {"code": totp(enr["secret"])})
a.call("POST", "/api/auth/password", {"current": temp, "new": "Behaviour lab admin password 2026!"})
for s in json.load(open("lab/sites.json"))["sites"]:
    st, b = a.call("PUT", f"/api/sites/{s['name']}", s)
    check(f"site {s['name']} behaviour policy accepted by the dashboard", st == 200, st if st != 200 else "")
st, bad = a.call("PUT", "/api/sites/shop", dict(json.load(open("lab/sites.json"))["sites"][0], rate_limits=[{"name": "x", "requests": 0, "window_seconds": 1}]))
check("invalid behaviour policy refused (422)", st == 422, bad.get("error"))


def publish():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    return v if wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None
version = publish()
check("bundle with waf_ratelimit / waf_bot published and applied", version, version)
caddyfile = sh(f"docker run --rm -v {P}_bundles:/b:ro --entrypoint cat {CURL} /b/releases/{version}/Caddyfile")
check("trusted proxy rendered from TRUSTED_PROXIES", f"trusted_proxies static {NET}220/32" in caddyfile)
check("behaviour handlers rendered", caddyfile.count("waf_ratelimit {") == 3 and caddyfile.count("waf_bot {") == 3)

# 1. Crawler allowlist: a lab range published like Google's, served by lab-feeds.
with open("lab/feeds/googlebot.json", "w") as f:
    json.dump({"creationTime": "lab", "prefixes": [{"ipv4Prefix": f"{NET}210/32"}]}, f)
st, b = a.call("POST", "/api/intel/sources", {"name": "googlebot-lab", "kind": "allow", "format": "prefixes-json", "url": "http://lab-feeds:8080/googlebot.json",
                                              "reliability": 1, "interval_seconds": 60, "ttl_seconds": 3600, "terms": "Lab fixture in the format of Google's googlebot.json"})
check("crawler range source created", st in (200, 409), b)
check("crawler range fetched", wait_for(lambda: a.call("GET", f"/api/intel/lookup?ip={NET}210")[1].get("verdict", {}).get("action") == "allow"))
st, snap = a.call("POST", "/api/intel/publish")
wait_for(lambda: a.call("GET", "/api/intel/status")[1]["agent"].get("current", "") >= snap["version"], timeout=60)
time.sleep(7)
codes = statuses(210, "shop.lab.test", "/api/items", n=40, ua=GOOGLEBOT)
check("verified crawler: 40 requests on a 20/10 s limit all served", codes.count("200") == 40, " ".join(sorted(set(codes))))
codes = statuses(211, "shop.lab.test", "/products", n=3, ua=GOOGLEBOT)
check("Googlebot User-Agent from outside the published range refused (403)", codes == ["403"] * 3, codes)

# 2. Trusted proxies: X-Forwarded-For believed only from the configured proxy.
codes = statuses(220, "shop.lab.test", "/api/items", n=25, extra="-H 'X-Forwarded-For: 198.51.100.77'")
check("behind the trusted proxy, client 198.51.100.77 is limited", codes.count("429") >= 4, codes.count("429"))
check("another client behind the same proxy is not affected", statuses(220, "shop.lab.test", "/api/items", extra="-H 'X-Forwarded-For: 198.51.100.78'") == ["200"])
check("a forged X-Forwarded-For from an untrusted address is ignored",
      statuses(221, "shop.lab.test", "/api/items", extra="-H 'X-Forwarded-For: 198.51.100.77'") == ["200"])

# 3. Login brute force (5 failures -> locked 60 s), kept across a configuration reload.
LOGIN = '{\\"email\\":\\"e2e-bruteforce@juice-sh.op\\",\\"password\\":\\"wrong-password\\"}'
codes = statuses(230, "juice.lab.test", "/rest/user/login", n=7, data=LOGIN)
check("5 failed logins reach the application, then the address is locked (429)", codes == ["401"] * 5 + ["429"] * 2, codes)
check("lock kept across a new configuration bundle", publish() and statuses(230, "juice.lab.test", "/rest/user/login", data=LOGIN) == ["429"])
check("other addresses can still log in (not locked)", statuses(236, "juice.lab.test", "/rest/user/login", data=LOGIN) == ["401"])

# 4. Credential stuffing: 5 addresses x 4 failures (none locked) in the same minute.
time.sleep(max(0, 61 - time.time() % 60))  # start of a minute
stuffing_codes = [c for o in range(231, 236) for c in statuses(o, "juice.lab.test", "/rest/user/login", n=4, data=LOGIN)]
check("stuffing addresses stay below the per-address lock", stuffing_codes.count("401") == 20, " ".join(sorted(set(stuffing_codes))))


def events(q):
    return a.call("GET", f"/api/events?{q}&limit=200")[1].get("events", [])
st_ev = wait_for(lambda: events("site=juice&category=credential-stuffing"), timeout=60)
check("credential stuffing event raised", st_ev, st_ev and st_ev[0]["detail"]["rules"][0]["data"])

# 5. Traffic baseline on the detection-mode blog: 6 minutes at ~20/min, then 300 requests in a minute.
print("learning the baseline for 6 minutes", flush=True)
statuses(240, "blog.lab.test", "/", n=1)  # warm the image
learn = f"for i in \\$(seq 120); do curl -sk -o /dev/null -A '{BROWSER}' -H 'Accept: text/html' -H 'Accept-Language: es' --resolve blog.lab.test:443:{NET}10 https://blog.lab.test/; sleep 3; done"
sh(f"docker run --rm --network {P}_edge --ip {NET}240 --entrypoint sh {CURL} -c \"{learn}\"")
spike = statuses(240, "blog.lab.test", "/", n=300)
check("detection-mode site served the whole spike", spike.count("200") == 300, spike.count("200"))
sp = wait_for(lambda: events("site=blog&category=traffic-spike"), timeout=60)
check("traffic spike above the learned baseline reported", sp, sp and sp[0]["detail"]["rules"][0]["data"])

# 6. Events in the dashboard (redacted, one per key and minute).
rl = events("site=shop&category=rate-limit")
check("rate-limit events recorded with the forwarded client address", any(e["src_ip"] == "198.51.100.77" for e in rl), len(rl))
check("rate-limit events are summarized (one per key and minute, not per request)", 0 < len([e for e in rl if e["src_ip"] == "198.51.100.77"]) <= 2)
bf = events("site=juice&category=brute-force")
check("brute-force events recorded", any(e["src_ip"] == f"{NET}230" for e in bf), len(bf))
bot = events("site=shop&category=bot&action=blocked")
check("fake crawler refusal recorded as a bot event", any(e["src_ip"] == f"{NET}211" for e in bot), len(bot))
check("verified crawler never scored", not events(f"ip={NET}210&category=bot") and not events(f"ip={NET}210&category=rate-limit"))
st, ov = a.call("GET", "/api/overview")
cats = {c["key"] for c in ov.get("by_category", [])}
check("overview shows the behavioural categories", {"rate-limit", "brute-force", "credential-stuffing", "bot", "traffic-spike"} <= cats, sorted(cats))
st, vr = a.call("GET", "/api/audit/verify")
check("audit hash chain verifies", vr.get("ok") is True, vr)

print(f"TOTAL: PASS={sum(results)} FAIL={len(results) - sum(results)}")
sys.exit(0 if all(results) else 1)
