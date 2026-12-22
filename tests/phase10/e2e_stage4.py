#!/usr/bin/env python3
"""Phase 10 stage 4 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    COMPOSE_PROJECT_NAME=wafteledata python3 ../tests/phase10/e2e_stage4.py

Two data-plane nodes serve the same site: node 1 (the control plane's host, its agent enrolled in
state-only mode with multinode.yaml) and node 2 (pull mode, deploy/node/compose.yaml as project
wafnode2). Node 2's proxy is also attached to the lab edge network (lab/node2-shared.lab.yaml), so the
same client address can reach both nodes.

  - L-035 shared state: a rate limit used on node 1 is counted on node 2; an address locked on node 1
    is refused on node 2; a lock survives a proxy restart; nodes keep serving when the API is down.
  - L-036 login protection: failures recognised by redirect and by response text; an account attacked
    from several addresses on both nodes is locked on both, other accounts are not; distributed
    credential stuffing switches both nodes to browser checks: logins without a clearance are refused
    and page loads are challenged, a solved challenge lets a browser log in.
  - L-044 challenge key: a clearance issued by node 1 is accepted by node 2, and still after node 2's
    proxy restarts.
At the end node 2 is stopped and node 1's agent returns to its single-host configuration.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
DC_MULTI = DC + " -f multinode.yaml"
N2 = "docker compose -p wafnode2 --env-file node/.env -f node/compose.yaml -f lab/node2.lab.yaml -f lab/node2-shared.lab.yaml"
NET = "10.231.250."
NODE1, NODE2 = NET + "10", NET + "20"
CURL = "curlimages/curl:8.11.1"
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
RUN = str(int(time.time()))[-6:]
SYNC = 10  # seconds for a figure to travel proxy -> agent -> API -> other agent -> other proxy (2 s steps)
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
        except OSError as e:
            return 0, {"error": str(e)}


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


def web(octet, node, path, method="GET", data=None, ctype=None, headers=(), host=None):
    """One HTTPS request from NET<octet> on the lab edge network to a node; returns (status, headers, body)."""
    host = host or HOST
    args = ["-sk", "-i", "--max-time", "15", "--resolve", f"{host}:443:{node}", "-A", BROWSER, "-X", method]
    for h in headers:
        args += ["-H", h]
    if data is not None:
        args += ["-H", f"Content-Type: {ctype}", "--data-binary", data]
    out = subprocess.run(["docker", "run", "--rm", "--network", f"{P}_edge", "--ip", f"{NET}{octet}", CURL] + args + [f"https://{host}{path}"],
                         capture_output=True).stdout.decode(errors="replace")
    head, _, body = out.partition("\r\n\r\n")
    lines = head.split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return 0, {}, ""
    hdrs = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        hdrs.setdefault(k.strip().lower(), v.strip())
    return status, hdrs, body


def login(octet, node, path, user, password, ctype="application/x-www-form-urlencoded", headers=()):
    data = urllib.parse.urlencode({"username": user, "password": password}) if ctype.startswith("application/x-www") else \
        json.dumps({"username": user, "password": password})
    return web(octet, node, path, "POST", data, ctype, headers)


BURSTER = f"stage4-burst-{RUN}"
BURST_OCTETS = list(range(110, 119)) + list(range(150, 159))


def start_burster():
    """One client container holding every stuffing address (added inside its own network namespace):
    a burst is then one docker exec with parallel curls, seconds instead of minutes of docker run."""
    sh(f"docker run -d --rm --name {BURSTER} --user 0 --cap-add NET_ADMIN --network {P}_edge --ip {NET}{BURST_OCTETS[0]} "
       f"--entrypoint sleep {CURL} 3600")
    for o in BURST_OCTETS[1:]:
        sh(f"docker exec {BURSTER} ip addr add {NET}{o}/24 dev eth0")  # /32 answers ARP late (seconds)


def burst(node, octets, path, users, password):
    """Failed JSON logins from several addresses at once through the burster; returns the statuses."""
    cmds = []
    for o, u in zip(octets, users):
        body = json.dumps({"username": u, "password": password})
        cmds.append(f"curl -sk -o /dev/null -w '%{{http_code}}\\n' --max-time 15 --interface {NET}{o} "
                    f"--resolve {HOST}:443:{node} -A '{BROWSER}' -H 'Content-Type: application/json' "
                    f"--data-binary '{body}' https://{HOST}{path} &")
    out = subprocess.run(["docker", "exec", "-i", BURSTER, "sh"], input="\n".join(cmds + ["wait"]) + "\n",
                         capture_output=True, text=True).stdout
    return sorted(int(x) for x in out.split() if x.isdigit())


def healthy(node):
    return web(250, node, "/lab/clean")[0] == 200


# 0. Administrator and platform user (provider organization).
email = f"stage4-admin-{RUN}@teledata.test"
temp = re.search(r"temporary password .*: (\S+)", sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout).group(1)
a = sign_in("teledata", email, temp, "Stage 4 provider admin password 2026!")
check("administrator signed in", a)
st, b = a.call("POST", "/api/users", {"email": f"stage4-platform-{RUN}@teledata.test", "roles": ["platform"]})
plat = sign_in("teledata", f"stage4-platform-{RUN}@teledata.test", b.get("temporary_password", ""), "Stage 4 platform operator password 2026!")
check("platform user signed in", plat)


def publish():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


def node_current(name):
    _, n = plat.call("GET", "/api/platform/nodes")
    for x in n.get("nodes", []):
        if x["name"] == name:
            return (x.get("reported") or {}).get("current", "")
    return ""


# 1. Site with every stage 4 protection.
SITE = f"s4-{RUN}"
HOST = f"s4{RUN}.lab.test"
cfg = {"origin": {"url": "http://origin-b:8080"}, "mode": "block", "tls": "internal",
       "rate_limits": [{"name": "api", "path_prefix": "/api", "requests": 10, "window_seconds": 86400}],
       "login_protection": [
           {"name": "form", "path": "/lab/login-redirect", "max_failures": 50, "window_seconds": 600, "block_seconds": 300,
            "failure_redirect": "/login?error", "username_field": "username", "account_max_failures": 3},
           {"name": "json", "path": "/lab/login-text", "max_failures": 3, "window_seconds": 600, "block_seconds": 1800,
            "failure_body": "Invalid credentials", "stuffing_failures_per_minute": 10, "stuffing_action": "challenge",
            "stuffing_block_seconds": 900}],
       "bot": {"mode": "challenge", "challenge": {"difficulty": 8}}}
st, b = a.call("POST", "/api/sites", {"name": SITE, "hosts": [HOST], **cfg})
check("site with shared limits, account lock and stuffing challenges accepted", st == 200, b.get("error", ""))
bad = {**cfg, "bot": {"mode": "block"}}
st, b = a.call("POST", "/api/sites", {"name": SITE + "-x", "hosts": ["x" + HOST], **bad})
check("stuffing challenges without bot challenge mode refused", st in (400, 422) and "challenge" in b.get("error", ""), b.get("error", ""))
v = publish()
check("bundle published and applied on node 1", v, v)

# 2. Node 1 joins the state exchange (state-only agent); node 2 starts in pull mode.
st, n1 = plat.call("POST", "/api/platform/nodes", {"name": f"s4-node1-{RUN}"})
st2, n2 = plat.call("POST", "/api/platform/nodes", {"name": f"s4-node2-{RUN}"})
check("platform enrols both nodes", st == 200 and st2 == 200)
with open("secrets/node_token", "w") as f:
    f.write(n1.get("token", ""))
os.chmod("secrets/node_token", 0o644)  # read by the agent's non-root user; lab only
os.makedirs("node/secrets", exist_ok=True)
for f in ("bundle.pub", "challenge_key"):
    open(f"node/secrets/{f}", "w").write(open(f"secrets/{f}").read())
    os.chmod(f"node/secrets/{f}", 0o644)
with open("node/secrets/node_token", "w") as f:
    f.write(n2.get("token", ""))
os.chmod("node/secrets/node_token", 0o644)
with open("node/.env", "w") as f:
    f.write("PUBLIC_IP=127.0.0.2\nCONTROL_URL=http://api:8443\n")
up1 = sh(f"{DC_MULTI} up -d --no-deps --force-recreate waf-agent")
check("node 1 agent enrolled in state-only mode", up1.returncode == 0, up1.stderr.strip()[-300:])
up2 = sh(f"{N2} up -d --force-recreate")
check("node 2 started", up2.returncode == 0, up2.stderr.strip()[-300:])
check("node 2 applied the latest bundle", wait_for(lambda: node_current(f"s4-node2-{RUN}") == v, timeout=180))
check("node 1 reports through the API (state-only)", wait_for(lambda: node_current(f"s4-node1-{RUN}") == v, timeout=60))
check("site served by both nodes", wait_for(lambda: healthy(NODE1) and healthy(NODE2), timeout=90))
time.sleep(SYNC)

# 3. L-035: one rate limit across nodes (10 requests per day per address: the bucket hardly refills
#    while the test runs, so the count is exact).
codes1 = [web(101, NODE1, f"/api/items?i={i}")[0] for i in range(5)]
time.sleep(SYNC)
codes2 = [web(101, NODE2, f"/api/items?i={i}")[0] for i in range(5)]
check("10 requests from one address served across the two nodes", codes1 + codes2 == [200] * 10, codes1 + codes2)
time.sleep(SYNC)
c11, h11, _ = web(101, NODE2, "/api/items?i=11")
c12 = web(101, NODE1, "/api/items?i=12")[0]
check("the 11th request is refused on both nodes (one limit, not one per node)", c11 == 429 and c12 == 429 and h11.get("retry-after"), (c11, c12))
check("another address is not affected", web(109, NODE2, "/api/items")[0] == 200)

# 4. L-036: failure by response text; per-address lock shared between nodes.
codes = [login(102, NODE1, "/lab/login-text", "erin", "wrong", "application/json")[0] for _ in range(3)]
check("failed logins answered 200 by the application (text) reach it", codes == [200, 200, 200], codes)
check("the address is locked on node 1 after 3 failures recognised by text", login(102, NODE1, "/lab/login-text", "erin", "right", "application/json")[0] == 429)
time.sleep(SYNC)
check("the address locked on node 1 is refused on node 2",
      login(102, NODE2, "/lab/login-text", "erin", "right", "application/json")[0] == 429)

# 5. L-035: the lock survives a restart of node 1's proxy.
sh(f"docker restart {P}-waf-proxy-1")
check("node 1 back after the restart", wait_for(lambda: healthy(NODE1), timeout=120, step=2))
check("the lock is still in force on node 1 after the restart",
      login(102, NODE1, "/lab/login-text", "erin", "right", "application/json")[0] == 429)

# 6. L-036: one account attacked from several addresses on both nodes (failure by redirect).
s1, h1, _ = login(103, NODE1, "/lab/login-redirect", "alice", "x1")
check("a failed login is a redirect to /login?error (passed to the client)", s1 == 302 and "error" in h1.get("location", ""), (s1, h1.get("location")))
login(104, NODE2, "/lab/login-redirect", "Alice", "x2")
time.sleep(SYNC)
login(105, NODE1, "/lab/login-redirect", "alice", "x3")
time.sleep(SYNC)
s4 = login(106, NODE2, "/lab/login-redirect", "alice", "right")[0]
s5 = login(107, NODE1, "/lab/login-redirect", "alice", "right")[0]
check("the account is refused from new addresses on both nodes", s4 == 429 and s5 == 429, (s4, s5))
sb, hb, _ = login(106, NODE2, "/lab/login-redirect", "bob", "right")
check("another account logs in from the same address", sb == 302 and hb.get("location") == "/home", (sb, hb.get("location")))

# 7. L-036 / L-044: distributed credential stuffing answered with browser checks on both nodes.
# Threshold 10 per minute across nodes; 9 failures per node, each burst sent at once: neither node
# reaches it alone, together they do even after the bucket refills (10 per minute) during the exchange.
start_burster()
t0 = time.time()
r1 = burst(NODE1, BURST_OCTETS[:9], "/lab/login-text", [f"user{i}" for i in range(9)], "wrong")
t1 = time.time()
time.sleep(SYNC)
r2 = burst(NODE2, BURST_OCTETS[9:], "/lab/login-text", [f"user{20 + i}" for i in range(9)], "wrong")
print(f"  stuffing bursts: node 1 {t1 - t0:.1f} s {r1}, node 2 ended at +{time.time() - t0:.1f} s {r2}", flush=True)
sh(f"docker rm -f {BURSTER}")
time.sleep(SYNC)
s1 = login(130, NODE1, "/lab/login-text", "user20", "right", "application/json")[0]
s2 = login(131, NODE2, "/lab/login-text", "user21", "right", "application/json")[0]
check("18 failures from 18 addresses (9 per node, under the threshold of 10 on each): logins without a clearance refused on both nodes", s1 == 403 and s2 == 403, (s1, s2))
ps, _, page = web(140, NODE2, "/", headers=("Accept: text/html", "Accept-Language: en"))
check("an ordinary browser page load is challenged during stuffing", ps == 403 and "One moment" in page, ps)
# Solve the challenge served by node 1, then log in through node 2 with node 1's clearance.
ps, _, page = web(140, NODE1, "/", headers=("Accept: text/html", "Accept-Language: en"))
m = re.search(r'const c = ("[^"]+"), d = (\d+)', page)
cookie = ""
if m:
    c, d = json.loads(m.group(1)), int(m.group(2))
    n = 0
    while True:
        h = hashlib.sha256(f"{c}:{n}".encode()).digest()
        z = 0
        for byte in h:
            if byte == 0:
                z += 8
                continue
            z += 8 - byte.bit_length()
            break
        if z >= d:
            break
        n += 1
    vs, vh, _ = web(140, NODE1, "/.well-known/waf-challenge?" + urllib.parse.urlencode({"c": c, "n": n, "r": "/"}),
                    headers=("Accept: text/html", "Accept-Language: en"))
    cookie = vh.get("set-cookie", "").split(";")[0]
check("challenge solved on node 1 (clearance issued)", cookie.startswith("__waf_clearance="), cookie[:30])
ok2 = login(140, NODE2, "/lab/login-text", "carol", "right", "application/json", headers=(f"Cookie: {cookie}",))
check("node 2 accepts node 1's clearance: the browser logs in during stuffing", ok2[0] == 200 and '"ok":true' in ok2[2], ok2[0])
sh(f"docker restart wafnode2-waf-proxy-1")
check("node 2 back after a restart", wait_for(lambda: healthy(NODE2), timeout=120, step=2))
pr, _, _ = web(140, NODE2, "/", headers=("Accept: text/html", "Accept-Language: en", f"Cookie: {cookie}"))
check("the clearance is still valid on node 2 after its restart (shared key)", pr == 200, pr)
check("stuffing mode still in force on node 2 after its restart",
      login(132, NODE2, "/lab/login-text", "user22", "right", "application/json")[0] == 403)

# 8. Control plane down: both nodes keep serving and enforcing locally.
sh(f"{DC} stop api")
time.sleep(6)
check("with the API stopped both nodes serve", healthy(NODE1) and healthy(NODE2))
# (the login lock of .102 now answers 403: stuffing is still in force and is checked first)
check("and both nodes still refuse the address over its rate limit",
      web(101, NODE1, "/api/items?i=13")[0] == 429 and web(101, NODE2, "/api/items?i=14")[0] == 429)
sh(f"{DC} start api")
check("API back", wait_for(lambda: a.call("GET", "/api/bundle/status")[0] in (200, 401), timeout=90))
def agent_logged():
    logs = sh(f"{DC_MULTI} logs --since 5m waf-agent").stdout
    return "behaviour state exchange failed" in logs and "behaviour state exchange restored" in logs


check("node 1's agent reported the failed exchange and its recovery", wait_for(agent_logged, timeout=60, step=5))

# 9. Events: the new rules, without account names, passwords or response text. (Sessions are stored
#    in PostgreSQL, so the dashboard session survived the API restart.)


def rules_seen():
    evs = a.call("GET", f"/api/events?site={SITE}&limit=500")[1].get("events", [])
    ids = set()
    for e in evs:
        ids.update(e.get("rule_ids") or [])
    return ids, evs


ids, evs = wait_for(lambda: (r := rules_seen()) and {101000, 101011, 101012, 101013, 101020, 101021} <= r[0] and r, timeout=90) or rules_seen()
check("events: rate limit, locked address, account locked and refused, stuffing, stuffing challenge",
      {101000, 101011, 101012, 101013, 101020, 101021} <= ids, sorted(i for i in ids if 101000 <= i < 101100))
dump = json.dumps(evs).lower()
check("no account name, password or response text in the events",
      "alice" not in dump and "wrong" not in dump and "invalid credentials" not in dump)

# 10. Back to the single-host lab: node 2 stopped, node 1's agent without the node token.
for name in (f"s4-node1-{RUN}", f"s4-node2-{RUN}"):
    for x in plat.call("GET", "/api/platform/nodes")[1].get("nodes", []):
        if x["name"] == name:
            plat.call("POST", f"/api/platform/nodes/{x['id']}/disable")
sh(f"{N2} down")
sh(f"{DC} up -d --no-deps --force-recreate waf-agent")
a.call("DELETE", f"/api/sites/{SITE}")
check("lab back to one node and the test site retired", publish())

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
