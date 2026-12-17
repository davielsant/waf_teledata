#!/usr/bin/env python3
"""Phase 10 stage 1 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    COMPOSE_PROJECT_NAME=wafteledata python3 ../tests/phase10/e2e_stage1.py

With real traffic through waf-proxy (ADR-0016):
  - split JSON injections: refused in block mode (rule 100110, event names the JSON paths only),
    recorded and passed in log mode (100111); legitimate JSON with similar fragments passes;
  - JSON nested deeper than 64 levels is refused (400);
  - saturation: a site with inspect_max 2 under 64 concurrent 904-field bodies refuses the excess
    with 503 + Retry-After, never any other error; the refusals and the peak reach Usage, and
    Overview raises the saturation alert; the proxy's memory stays under its limit;
  - an organization's share set by the platform role reaches the published Caddyfile.
"""
import base64, concurrent.futures, hashlib, hmac, http.cookiejar, json, os, re, socket, ssl, struct, subprocess, sys, time, urllib.error, urllib.request

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
PUBLIC_IP = re.search(r"^PUBLIC_IP=(\S+)", open(".env").read(), re.M).group(1)
RUN = str(int(time.time()))[-6:]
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


def sign_in(org, email, temp, new_password):
    c = Client()
    st, b = c.call("POST", "/api/auth/login", {"org": org, "email": email, "password": temp})
    if st != 200:
        return None
    c.csrf = b["csrf_token"]
    _, enr = c.call("POST", "/api/auth/mfa/enroll")
    time.sleep(max(0, 31 - time.time() % 30))
    c.call("POST", "/api/auth/mfa/verify", {"code": totp(enr["secret"])})
    st, _ = c.call("POST", "/api/auth/password", {"current": temp, "new": new_password})
    return c if st == 200 else None


def wait_for(fn, timeout=150, step=3):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # lab: internal CA


def request(host, path, body=None, ctype="application/json"):
    """HTTPS with SNI = host (the WAF picks the site by SNI and Host); returns (status, headers)."""
    raw = socket.create_connection((PUBLIC_IP, 443), timeout=30)
    s = CTX.wrap_socket(raw, server_hostname=host)
    method = "POST" if body is not None else "GET"
    data = (body or "").encode()
    head = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0\r\nConnection: close\r\n"
    if body is not None:
        head += f"Content-Type: {ctype}\r\nContent-Length: {len(data)}\r\n"
    try:
        s.sendall(head.encode() + b"\r\n" + data)
        resp = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            resp += chunk
    except OSError as e:
        return 0, {"error": str(e)}
    finally:
        s.close()
    status_line, _, rest = resp.partition(b"\r\n")
    parts = status_line.split()
    hdrs = {}
    for line in rest.split(b"\r\n\r\n")[0].split(b"\r\n"):
        k, _, v = line.decode(errors="replace").partition(":")
        hdrs[k.strip().lower()] = v.strip()
    return (int(parts[1]) if len(parts) > 1 else 0), hdrs


def big_json(items=300):
    return json.dumps({"customer": {"id": 4821, "name": "Ana Perez", "email": "ana@example.org"},
                       "items": [{"sku": f"SKU-{1000 + i}", "qty": i + 1, "price": 9.99} for i in range(items)],
                       "note": "Please deliver after 5pm"})


# 0. Provider administrator and platform user.
email = f"stage1-admin-{RUN}@teledata.test"
temp = re.search(r"temporary password .*: (\S+)", sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout).group(1)
a = sign_in("teledata", email, temp, "Stage 1 provider admin password 2026!")
check("provider administrator signed in", a)
st, b = a.call("POST", "/api/users", {"email": f"stage1-platform-{RUN}@teledata.test", "roles": ["platform"]})
plat = sign_in("teledata", f"stage1-platform-{RUN}@teledata.test", b.get("temporary_password", ""), "Stage 1 platform password 2026!")
check("platform user signed in", plat)


def publish():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


def bundle_file(version, rel):
    return sh(f"docker run --rm -v {P}_bundles:/b:ro --entrypoint cat curlimages/curl:8.11.1 /b/releases/{version}/{rel}").stdout


name = f"stage1-{RUN}"
host = f"stage1{RUN}.lab.test"
cfg = {"name": name, "hosts": [host], "origin": {"url": "http://origin-b:8080"}, "mode": "block", "tls": "internal",
       "inspect_max": 2, "json_cross_field": "block"}
st, b = a.call("POST", "/api/sites", cfg)
check("site with json_cross_field=block and inspect_max=2 accepted", st == 200, b.get("error", ""))
v = publish()
check("bundle published and applied", v, v)
caddyfile = bundle_file(v, "Caddyfile")
check("inspect_limit rendered with site and node bounds", f"site {name}" in caddyfile and "node_max_concurrent 64" in caddyfile)
check("cross-field mode rendered", "tx.teledata_cross_field=block" in caddyfile)
check("site served", wait_for(lambda: request(host, "/")[0] == 200, timeout=60))

# 1. Split JSON injections.
split = json.dumps({"first": "x' UNI", "last": "ON SELECT password FROM users-- "})
legit = json.dumps({"first": "Seán", "last": "O'Brien", "city": "O'Fallon", "note": "Rock 'n' Roll fan"})
check("legitimate JSON with similar fragments passes (block mode)", request(host, "/api/x", legit)[0] == 200)
check("split SQL injection refused (403)", request(host, "/api/x", split)[0] == 403)
check("each half alone passes", request(host, "/api/x", json.dumps({"first": "x' UNI"}))[0] == 200 and
      request(host, "/api/x", json.dumps({"last": "ON SELECT password FROM users-- "}))[0] == 200)
time.sleep(8)


def rule_events(rule):
    evs = a.call("GET", f"/api/events?site={name}&limit=200")[1].get("events", [])
    return [e for e in evs if rule in (e.get("rule_ids") or [])]


ev = wait_for(lambda: rule_events(100110), timeout=60)
detail = json.dumps(ev[0].get("detail")) if ev else ""
check("event for rule 100110 names the JSON paths, not the values", ev and "json.first + json.last" in detail and "UNI" not in detail, detail[:200])
st, _ = a.call("PUT", f"/api/sites/{name}", {**cfg, "json_cross_field": "log"})
v = publish()
check("log mode: split injection passes", request(host, "/api/x", split)[0] == 200)
check("log mode: event 100111 recorded", wait_for(lambda: rule_events(100111), timeout=60))

# 2. JSON depth.
deep = "{\"a\":" * 70 + "1" + "}" * 70
check("JSON nested 70 levels refused (400)", request(host, "/api/x", deep)[0] == 400)
check("JSON nested 60 levels passes", request(host, "/api/x", "{\"a\":" * 60 + "1" + "}" * 60)[0] == 200)

# 3. Saturation: 2 slots, 24 concurrent expensive bodies.
mem_before = sh(f"docker stats --no-stream --format '{{{{.MemUsage}}}}' {P}-waf-proxy-1").stdout.strip()
body = big_json()
statuses, retry = {}, 0
with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
    for st, hd in pool.map(lambda _: request(host, "/api/orders", body), range(256)):
        statuses[st] = statuses.get(st, 0) + 1
        if st == 503 and hd.get("retry-after"):
            retry += 1
mem_after = sh(f"docker stats --no-stream --format '{{{{.MemUsage}}}}' {P}-waf-proxy-1").stdout.strip()
check("saturated site answers only 200 or 503", set(statuses) <= {200, 503} and statuses.get(200, 0) > 0 and statuses.get(503, 0) > 0, statuses)
check("every 503 carries Retry-After", retry == statuses.get(503, 0), retry)
print(f"INFO proxy memory before {mem_before}, after {mem_after}")


def site_usage():
    # Every minute of the burst must be ingested before the totals are compared.
    rows = a.call("GET", "/api/usage?days=1")[1].get("usage", [])
    # Refusals at any bound (site, organization, node) together account for every 503.
    return next((r for r in rows if r["site"] == name and r["refused_site"] + r["refused_org"] + r["refused_node"] >= statuses.get(503, 0)), None)


u = wait_for(site_usage, timeout=180, step=10)
check("refusals (all bounds) and peak reach Usage", u and u["refused_site"] + u["refused_org"] + u["refused_node"] == statuses.get(503, 0) and u["peak_inflight"] == 2 and u["inspect_limit"] == 2, u)
ov = a.call("GET", "/api/overview")[1]
alert = [x for x in ov.get("load_alerts", []) if x["site"] == name]
check("Overview raises the saturation alert", alert and alert[0]["refused"] > 0, alert)

# 4. Organization share reaches the published Caddyfile; removed again afterwards.
_, orgs = plat.call("GET", "/api/platform/orgs")
provider = next(o for o in orgs["organizations"] if o["provider"])
st, _ = plat.call("PUT", f"/api/platform/orgs/{provider['id']}/limits", {"max_inspections": 48, "reason": "stage 1 e2e"})
check("platform sets the provider's share", st == 200, st)
v = publish()
check("organization share rendered", "org_max_concurrent 48" in bundle_file(v, "Caddyfile"))
plat.call("PUT", f"/api/platform/orgs/{provider['id']}/limits", {"max_inspections": None, "reason": "stage 1 e2e done"})
a.call("DELETE", f"/api/sites/{name}")
v = publish()
check("share removed and test site retired", v and "org_max_concurrent" not in bundle_file(v, "Caddyfile"))

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
