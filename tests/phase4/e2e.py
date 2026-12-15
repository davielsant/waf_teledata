#!/usr/bin/env python3
"""Phase 4 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    python3 ../tests/phase4/e2e.py

Drives the dashboard API on 127.0.0.1:8443 and sends real traffic through waf-proxy from fixed
addresses on the edge network (10.231.250.201-205). Feeds come from the lab-feeds service
(files in lab/feeds/). Covers the roadmap evidence for Phase 4: corroboration rule, feed outage
(enforcement unaffected, even with the whole control plane stopped) and expiry enforced by the data
plane itself; plus manual block/allow, detection-mode sites, events, audit and service isolation.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.request, urllib.error

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
NET = "10.231.250."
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
        except (urllib.error.URLError, ConnectionError) as e:
            return 0, {"error": str(e)}


def wait_api():
    for _ in range(60):
        try:
            urllib.request.urlopen(API + "/", timeout=3)
            return True
        except Exception:
            time.sleep(2)
    return False


def from_ip(last_octet, host, path="/"):
    """Request through the WAF from a fixed client address on the edge network."""
    return sh(f"docker run --rm --network {P}_edge --ip {NET}{last_octet} curlimages/curl:8.11.1 -sk -o /dev/null "
              f"-w '%{{http_code}}' --resolve {host}:443:{NET}10 'https://{host}{path}'")


def wait_for(fn, timeout=150, step=3):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


def write_feed(name, ips):
    with open(f"lab/feeds/{name}", "w") as f:
        f.write("# lab feed\n" + "".join(f"{NET}{i}\n" for i in ips))


# 0. Administrator (as the installer prints) and a publication so every site renders waf_intel.
email = f"intel-admin-{int(time.time())}@teledata.test"
out = sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}")
temp = re.search(r"temporary password .*: (\S+)", out).group(1)
a = Client()
st, b = a.call("POST", "/api/auth/login", {"org": "teledata", "email": email, "password": temp})
a.csrf = b["csrf_token"]
_, enr = a.call("POST", "/api/auth/mfa/enroll")
time.sleep(max(0, 31 - time.time() % 30))
a.call("POST", "/api/auth/mfa/verify", {"code": totp(enr["secret"])})
st, _ = a.call("POST", "/api/auth/password", {"current": temp, "new": "Intel lab admin password 2026!"})
check("administrator signed in with MFA", st == 200, st)
st, pub = a.call("POST", "/api/publish")
version = pub.get("version")
applied = wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == version)
check("site bundle with waf_intel published and applied", st == 200 and applied, version)
caddyfile = sh(f"docker run --rm -v {P}_bundles:/b:ro --entrypoint cat curlimages/curl:8.11.1 /b/releases/{version}/Caddyfile")
check("rendered configuration has waf_intel in every non-maintenance site", caddyfile.count("waf_intel {") >= 3, caddyfile.count("waf_intel {"))

# 1. Two low-reliability lab feeds: .201 listed by one, .202 and .204 by both.
os.makedirs("lab/feeds", exist_ok=True)
write_feed("a.txt", [201, 202, 204])
write_feed("b.txt", [202, 204])
for name, f in (("lab-feed-a", "a.txt"), ("lab-feed-b", "b.txt")):
    st, b = a.call("POST", "/api/intel/sources", {"name": name, "kind": "feed", "format": "ip-list", "url": f"http://lab-feeds:8080/{f}",
                                                  "reliability": 0.5, "interval_seconds": 60, "ttl_seconds": 900,
                                                  "terms": "Lab fixture written by tests/phase4/e2e.py"})
    check(f"source {name} created (reliability 0.5)", st in (200, 409), b)


def verdict(ip):
    return a.call("GET", f"/api/intel/lookup?ip={NET}{ip}")[1].get("verdict", {}).get("action")


def agent_in_sync():
    s = a.call("GET", "/api/intel/status")[1]
    return s.get("snapshot") and s["agent"].get("current") == s["snapshot"]["version"] and s
st_ok = wait_for(lambda: verdict(202) == "block" and verdict(201) == "score")
check("worker fetched both feeds; corroborated address blocks, single-source address scores", st_ok, (verdict(201), verdict(202)))
st, snap = a.call("POST", "/api/intel/publish")  # do not wait for the 1-minute publisher
s = wait_for(lambda: (x := agent_in_sync()) and x["snapshot"]["version"] >= snap.get("version", "~") and x, timeout=120)
check("agent applied the signed intel snapshot holding the lab feeds", bool(s), s and s["snapshot"]["version"])
time.sleep(7)  # proxy reload interval (5 s)

# 2. Corroboration rule on real traffic (shop is in block mode).
check("one 0.5 source: request served (score signal only)", from_ip(201, "shop.lab.test") == "200")
check("two 0.5 sources: request refused 403", from_ip(202, "shop.lab.test") == "403")
check("unlisted address served", from_ip(205, "shop.lab.test") == "200")

# 3. Manual block and allow.
st, b = a.call("POST", "/api/intel/entries", {"cidr": f"{NET}203", "action": "block", "ttl_minutes": 2, "note": "e2e manual block"})
check("manual block (2 minutes) accepted", st == 200, b.get("snapshot"))
st, b = a.call("POST", "/api/intel/entries", {"cidr": f"{NET}204", "action": "allow", "ttl_minutes": 60, "note": "e2e partner allow"})
check("manual allow accepted", st == 200)
wait_for(lambda: (x := agent_in_sync()) and x["snapshot"]["version"] >= b.get("snapshot", {}).get("version", "~") and x, timeout=60)
time.sleep(7)
check("manually blocked address refused", from_ip(203, "shop.lab.test") == "403")
check("allowlisted address served although two feeds list it", from_ip(204, "shop.lab.test") == "200")
check("detection-mode site (blog) logs but serves a blocked address", from_ip(202, "blog.lab.test") == "200")

# 4. Events in the dashboard.
def events(q):
    return a.call("GET", f"/api/events?{q}")[1].get("events", [])
ev = wait_for(lambda: events(f"ip={NET}202&category=reputation-ip&action=blocked"), timeout=60)
check("blocked intel events searchable (category reputation-ip)", ev, len(ev or []))
check("detection-mode intel event recorded", wait_for(lambda: events(f"ip={NET}202&site=blog&action=detected"), timeout=30))
check("score signal recorded as detected event", wait_for(lambda: events(f"ip={NET}201&category=reputation-ip"), timeout=30))

# 5. Feed outage and control-plane outage: enforcement unaffected; expiry enforced by the data plane.
sh(f"{DC} stop lab-feeds api intel-worker ingestor postgres")
check("control plane and feeds stopped", "Up" not in sh(f"docker ps --filter name={P}-api-1 --format '{{{{.Status}}}}'"))
check("feed + control-plane outage: corroborated address still refused", from_ip(202, "shop.lab.test") == "403")
print(f"waiting for the 2-minute manual block to expire with the control plane down", flush=True)
ok_exp = wait_for(lambda: from_ip(203, "shop.lab.test") == "200", timeout=150, step=10)
check("expired manual block lifted by the data plane itself (control plane down)", ok_exp)
check("allowlisted and scored addresses unaffected by the outage", from_ip(204, "shop.lab.test") == "200" and from_ip(201, "shop.lab.test") == "200")
sh(f"{DC} up -d postgres ingestor intel-worker api")
check("control plane restarted", wait_api())
def feed_error():
    s = a.call("GET", "/api/intel/status")[1]
    src = {x["name"]: x for x in s.get("sources", [])}
    e = src.get("lab-feed-a", {}).get("last_error")
    return e and src
src = wait_for(feed_error, timeout=150, step=5)
check("worker records the feed outage", src, src and src["lab-feed-a"]["last_error"])
check("outage keeps the feed's indicators (still active)", src and src["lab-feed-a"]["active"] >= 3, src and src["lab-feed-a"]["active"])
check("corroborated address still refused after the feed outage", from_ip(202, "shop.lab.test") == "403")
sh(f"{DC} up -d lab-feeds")

# 6. Real feeds fetched by this installation (Internet egress only on intel_egress).
srcs = {x["name"]: x for x in a.call("GET", "/api/intel/status")[1].get("sources", [])}
for n in ("spamhaus-drop-v4", "tor-exits"):
    x = srcs.get(n, {})
    check(f"real feed {n} fetched", (x.get("last_count") or 0) > 0 and not x.get("last_error"), f"count={x.get('last_count')} error={x.get('last_error')}")

# 7. Isolation and audit.
nets = sh(f"docker inspect -f '{{{{range $k, $v := .NetworkSettings.Networks}}}}{{{{$k}}}} {{{{end}}}}' {P}-intel-worker-1 {P}-api-1").split("\n")
check("intel-worker is the only control-plane service with Internet egress", "intel_egress" in nets[0] and "intel_egress" not in nets[1], nets)
mounts = sh(f"docker inspect -f '{{{{range .Mounts}}}}{{{{.Source}}}} {{{{end}}}}' {P}-intel-worker-1")
check("intel-worker has no bundles volume and no signing key", "bundles" not in mounts and "bundle.key" not in mounts, mounts.strip())
st, au = a.call("GET", "/api/audit")
acts = {r["action"] for r in au.get("records", [])}
for act in ("intel.source.create", "intel.entry.add"):
    check(f"audit records {act}", act in acts)
st, vr = a.call("GET", "/api/audit/verify")
check("audit hash chain verifies", vr.get("ok") is True, vr)

print(f"TOTAL: PASS={sum(results)} FAIL={len(results) - sum(results)}")
sys.exit(0 if all(results) else 1)
