#!/usr/bin/env python3
"""Phase 10 stage 7 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    COMPOSE_PROJECT_NAME=wafteledata python3 ../tests/phase10/e2e_stage7.py

Availability (ADR-0021):
  - L-047 proxy start: the proxy starts on the last verified bundle (waf-start) and the agent runs
    that bundle's probes once; restart gaps measured with restart_gap.py (before/after figures from
    ~/s7/before-*.json if present). A tampered release is never started (fail closed).
  - L-047 shared address: keepalived (dataplane/ha) on both lab nodes moves 10.231.250.100 between
    them, inside the lab's own Docker bridge: node failure, a node on the fail-closed bootstrap
    (running but not serving), and planned maintenance. No attack ever passes uninspected.
  - L-050 node pools: an organization placed on a dedicated pool is served by that pool's node only
    and disappears from the shared node; back on the shared pool, the dedicated node serves nothing.
"""
import base64, glob, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.error, urllib.request

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
N2 = ("docker compose -p wafnode2 --env-file node/.env -f node/compose.yaml -f lab/node2.lab.yaml -f lab/node2-shared.lab.yaml "
      "-f lab/node2-upload.lab.yaml")
NET = "10.231.250."
NODE1, NODE2, VIP = NET + "10", NET + "20", NET + "100"
PROXY1, PROXY2 = f"{P}-waf-proxy-1", "wafnode2-waf-proxy-1"
HA_IMAGE = "waf-teledata/keepalived:phase10"
CURL = "curlimages/curl:8.11.1"
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
SITE_HOST = "shop.lab.test"  # a blocking lab site
GAP = "python3 ../tests/phase10/restart_gap.py"
EVID = os.path.expanduser("~/s7")
RUN = str(int(time.time()))[-6:]
results = []
os.makedirs(EVID, exist_ok=True)


def check(desc, ok, got=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + desc + (f" -> {got}" if got != "" else ""), flush=True)


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def totp(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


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


def wait_for(fn, timeout=150, step=2):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


def web(octet, addr, path, host):
    """One HTTPS request from NET<octet> on the lab edge network; returns the status (0: no answer)."""
    out = subprocess.run(["docker", "run", "--rm", "--network", f"{P}_edge", "--ip", f"{NET}{octet}", CURL, "-sk", "-o", "/dev/null",
                          "-w", "%{http_code}", "--max-time", "10", "--resolve", f"{host}:443:{addr}", "-A", BROWSER, f"https://{host}{path}"],
                         capture_output=True).stdout.decode(errors="replace").strip()
    return int(out) if out.isdigit() else 0


def gap(name, addr, cmd, after=20):
    out = f"{EVID}/{name}.json"
    sh(f"{GAP} --addr {addr} --host {SITE_HOST} --restart '{cmd}' --after {after} --json {out}")
    try:
        return json.load(open(out))
    except (OSError, ValueError):
        return {}


def summary(r):
    return {k: r.get(k) for k in ("gap_s", "unexpected", "codes_unexpected", "attack_passes", "requests", "restart_command_s")}


def holder():
    """Which keepalived container holds the shared address."""
    on = [k for k in ("s7-ka1", "s7-ka2") if VIP + "/" in sh(f"docker exec {k} ip -o -4 addr show").stdout]
    return on


def start_ka(name, proxy, peer, prio):
    sh(f"docker rm -f {name}")
    return sh(f"docker run -d --name {name} --network container:{proxy} --read-only --tmpfs /run --cap-drop ALL "
              f"--cap-add NET_ADMIN --cap-add NET_RAW --cap-add NET_BROADCAST --cap-add SETUID --cap-add SETGID "
              f"-e HA_VIP={VIP}/24 -e HA_PEERS={peer} -e HA_PRIORITY={prio} -e HA_ROUTER_ID=77 {HA_IMAGE}")


def healthy(container):
    return sh(f"docker inspect -f '{{{{.State.Health.Status}}}}' {container}").stdout.strip() == "healthy"


email = f"stage7-admin-{RUN}@teledata.test"
temp = re.search(r"temporary password .*: (\S+)", sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout).group(1)
a = sign_in("teledata", email, temp, "Stage 7 provider admin password 2026!")
check("administrator signed in", a)
st, b = a.call("POST", "/api/users", {"email": f"stage7-platform-{RUN}@teledata.test", "roles": ["platform"]})
plat = sign_in("teledata", f"stage7-platform-{RUN}@teledata.test", b.get("temporary_password", ""), "Stage 7 platform operator password 2026!")
check("platform user signed in", plat)


def publish(client=None):
    st, pub = (client or a).call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


def node_info(name):
    for x in plat.call("GET", "/api/platform/nodes")[1].get("nodes", []):
        if x["name"] == name:
            return x
    return {}


def history():
    return a.call("GET", "/api/bundle/status")[1].get("history", [])


# ---- 1. L-047: the proxy starts on the last verified bundle ----
check("schema at migration 12", sh(f"{DC} exec -T postgres psql -U postgres -d waf -Atc 'SELECT version, dirty FROM schema_migrations'").stdout.strip() == "12|f")
v0 = publish()
check("bundle published and applied", v0, v0)
sh(f"docker restart {PROXY1}")
check("proxy healthy after a restart", wait_for(lambda: healthy(PROXY1), timeout=90))
log = sh(f"docker logs --since 2m {PROXY1} 2>&1 | grep waf-start").stdout
check("waf-start chose the current bundle (signature verified), not the bootstrap", f'"version":"{v0}"' in log and "last verified bundle" in log,
      log.strip()[-200:])
check("the agent ran the bundle's probes once for that start (boot_verified), without reloading it",
      wait_for(lambda: next((h for h in history() if h["action"] == "boot_verified" and h["version"] == v0), None), timeout=60),
      [h["action"] for h in history()[:4]])

before = [json.load(open(f)) for f in sorted(glob.glob(f"{EVID}/before-*.json"))]
after = [gap(f"after-{i}", "172.30.200.182", f"docker restart {PROXY1}") for i in (1, 2, 3)]
for i, r in enumerate(after, 1):
    print(f"  restart {i} after: {summary(r)}", flush=True)
    time.sleep(10)
for i, r in enumerate(before, 1):
    print(f"  restart {i} before: {summary(r)}", flush=True)
check("NEGATIVE: no attack answered without a 403 during any restart", after and all(r.get("attack_passes") == 0 for r in after))
check("no fail-closed 503 window after a restart (the proxy serves the bundle as soon as it listens)",
      after and all("503" not in r.get("codes_unexpected", {}) for r in after), [r.get("codes_unexpected") for r in after])
if before:
    # Reported, not a criterion: run 1 showed Docker's stop/start (about 13 s on the bench VM) dominates
    # the gap, while Caddy loads the verified bundle in under a second (docs/phase10/stage-7.md).
    mb = sorted(r["gap_s"] for r in before)[len(before) // 2]
    ma = sorted(r["gap_s"] for r in after)[len(after) // 2]
    print(f"  median restart gap: before {mb} s, after {ma} s", flush=True)

# What waf-start guarantees: a proxy restarted while its agent is down serves the bundle (before this
# stage it stayed on the fail-closed bootstrap until the agent came back).
sh(f"{DC} stop waf-agent")
sh(f"docker restart {PROXY1}")
wait_for(lambda: healthy(PROXY1), timeout=90)
s_ok, s_atk = web(115, NODE1, "/", SITE_HOST), web(116, NODE1, "/?id=1%27%20OR%20%271%27%3D%271", SITE_HOST)
check("with the agent stopped, a restarted proxy serves the verified bundle and still blocks", s_ok == 200 and s_atk == 403, (s_ok, s_atk))
sh(f"{DC} start waf-agent")
check("the agent, back, verifies that start (boot_verified)",
      wait_for(lambda: history() and history()[0]["action"] == "boot_verified", timeout=60), [h["action"] for h in history()[:3]])

# ---- 2. L-047: shared address across two nodes (keepalived) ----
st, n2 = plat.call("POST", "/api/platform/nodes", {"name": f"s7-node2-{RUN}"})
N2NAME = f"s7-node2-{RUN}"
os.makedirs("node/secrets", exist_ok=True)
for f in ("bundle.pub", "challenge_key"):
    open(f"node/secrets/{f}", "w").write(open(f"secrets/{f}").read())
    os.chmod(f"node/secrets/{f}", 0o644)
with open("node/secrets/node_token", "w") as f:
    f.write(n2.get("token", ""))
os.chmod("node/secrets/node_token", 0o644)
with open("node/.env", "w") as f:
    f.write("PUBLIC_IP=127.0.0.2\nCONTROL_URL=http://api:8443\n")
r = sh(f"{N2} up -d --force-recreate")
check("node 2 started (pull mode, shared pool)", r.returncode == 0, r.stderr.strip()[-300:])
v1 = publish()
check("node 2 applied the publication", wait_for(lambda: (node_info(N2NAME).get("reported") or {}).get("current") == v1, timeout=180), v1)
check("both nodes serve the site directly", web(101, NODE1, "/", SITE_HOST) == 200 and web(102, NODE2, "/", SITE_HOST) == 200)

r1, r2 = start_ka("s7-ka1", PROXY1, NODE2, 110), start_ka("s7-ka2", PROXY2, NODE1, 100)
check("keepalived started on both nodes", r1.returncode == 0 and r2.returncode == 0, (r1.stderr + r2.stderr).strip()[-200:])
time.sleep(3)
kalog = sh("docker logs s7-ka1 2>&1; docker logs s7-ka2 2>&1").stdout
check("the readiness check is active on both nodes (not disabled by keepalived)", "isabling" not in kalog and "insecure" not in kalog,
      [l for l in kalog.splitlines() if "isabl" in l][:2])
check("the shared address is held by exactly one node (the higher priority)", wait_for(lambda: holder() == ["s7-ka1"], timeout=30), holder())
check("the site answers on the shared address", web(103, VIP, "/", SITE_HOST) == 200)
check("an attack on the shared address is refused (403)", web(104, VIP, "/?id=1%27%20OR%20%271%27%3D%271", SITE_HOST) == 403)

# 2a. Node failure: node 1's proxy is killed; node 2 takes the address.
fail = gap("ha-node-failure", VIP, f"docker kill {PROXY1}", after=15)
print(f"  node failure: {summary(fail)}", flush=True)
check("node failure: node 2 holds the address", holder() == ["s7-ka2"], holder())
check("node failure: service back within 10 s, no attack passed", fail.get("attack_passes") == 0 and fail.get("unexpected", 1) > 0 and fail.get("gap_s", 99) < 10,
      summary(fail))
sh(f"docker start {PROXY1}")
check("node 1 back and healthy", wait_for(lambda: healthy(PROXY1), timeout=120))
start_ka("s7-ka1", PROXY1, NODE2, 110)
time.sleep(8)
check("no preemption: node 2 keeps the address after node 1 recovers", holder() == ["s7-ka2"], holder())

# 2b. A node that runs but serves nothing (fail-closed bootstrap) gives up the address.
sh(f"{N2} stop waf-agent")
load = (f"docker run --rm --user 65532 -v wafnode2_admin_sock:/run/caddy -v $PWD/../dataplane/agent/bootstrap.Caddyfile:/b:ro {CURL} "
        f"-s -o /dev/null -w %{{http_code}} --unix-socket /run/caddy/admin.sock -H Content-Type:text/caddyfile --data-binary @/b http://localhost/load")
boot = gap("ha-bootstrap", VIP, load, after=15)
print(f"  node on bootstrap: {summary(boot)}", flush=True)
check("a node on the bootstrap configuration gives the address up (node 1 holds it)", holder() == ["s7-ka1"], holder())
check("bootstrap failover: service back within 10 s, no attack passed", boot.get("attack_passes") == 0 and boot.get("gap_s", 99) < 10, summary(boot))
sh(f"{N2} start waf-agent")
check("node 2's agent re-applies the bundle", wait_for(lambda: web(105, NODE2, "/", SITE_HOST) == 200, timeout=90))

# 2c. Planned maintenance: the holder's keepalived stops first, then its proxy restarts.
maint = gap("ha-maintenance", VIP, f"docker stop s7-ka1 && docker restart {PROXY1}", after=15)
print(f"  planned maintenance: {summary(maint)}", flush=True)
check("planned maintenance: node 2 took the address", holder() == ["s7-ka2"], holder())
check("planned maintenance: at most 1 s without service, no attack passed", maint.get("attack_passes") == 0 and maint.get("gap_s", 99) <= 1.0,
      summary(maint))
wait_for(lambda: healthy(PROXY1), timeout=120)
start_ka("s7-ka1", PROXY1, NODE2, 110)
ha_logs = sh("docker logs s7-ka2 2>&1 | tail -40").stdout
open(f"{EVID}/keepalived-node2.log", "w").write(ha_logs)
sh("docker rm -f s7-ka1 s7-ka2")
check("keepalived removed; the lab's networks are as before", not holder() and VIP not in sh(f"docker network inspect {P}_edge").stdout)

# ---- 3. L-050: node pools ----
POOL = f"s7-{RUN}"
st, org = plat.call("POST", "/api/platform/orgs", {"name": f"Stage seven {RUN}", "slug": f"s7c-{RUN}"})
org_id = org.get("id", "")
st, adm = plat.call("POST", f"/api/platform/orgs/{org_id}/admins", {"email": f"s7c-{RUN}@customer.test"})
cust = sign_in(f"s7c-{RUN}", f"s7c-{RUN}@customer.test", adm.get("temporary_password", ""), "Stage 7 customer admin password 2026!")
check("customer organization and administrator created", cust)
CSITE, CHOST = f"s7c-{RUN}", f"s7c{RUN}.lab.test"
st, x = cust.call("POST", "/api/sites", {"name": CSITE, "hosts": [CHOST], "origin": {"url": "http://origin-b:8080"}, "mode": "block", "tls": "internal"})
check("customer site created", st == 200, x.get("error", ""))
st, _ = cust.call("POST", "/api/publish")
check("customer published", st == 200)
st, x = plat.call("PUT", f"/api/platform/orgs/{org_id}/pool", {"pool": POOL, "reason": "stage 7: dedicated node"})
check("NEGATIVE: placement on a pool without nodes refused (409)", st == 409, (st, x.get("error")))
st, x = cust.call("PUT", f"/api/platform/orgs/{org_id}/pool", {"pool": POOL, "reason": "self service"})
check("NEGATIVE: the organization cannot place itself (403)", st == 403, st)
nid = node_info(N2NAME).get("id", "")
st, x = plat.call("PUT", f"/api/platform/nodes/{nid}/pool", {"pool": POOL, "reason": "stage 7: dedicated node"})
check("node 2 moved to the dedicated pool", st == 200, (st, x.get("error")))
st, x = plat.call("PUT", f"/api/platform/orgs/{org_id}/pool", {"pool": POOL, "reason": "stage 7: dedicated node"})
check("customer placed on the dedicated pool", st == 200 and x.get("publish_required"), (st, x.get("error")))
v2 = publish()
check("node 2 applied its pool's bundle", wait_for(lambda: (node_info(N2NAME).get("reported") or {}).get("current") == v2, timeout=180), v2)
check("customer site served by the dedicated node", wait_for(lambda: web(106, NODE2, "/", CHOST) == 200, timeout=60))
check("customer attack refused on the dedicated node (403)", web(107, NODE2, "/?id=1%27%20OR%20%271%27%3D%271", CHOST) == 403)
c1 = web(108, NODE1, "/", CHOST)
check("customer site no longer served by the shared node", c1 in (0, 421), c1)
p2 = web(109, NODE2, "/", SITE_HOST)
check("the provider's site is not served by the dedicated node", p2 in (0, 421), p2)
check("the provider's site still served by the shared node", web(110, NODE1, "/", SITE_HOST) == 200)

st, x = plat.call("PUT", f"/api/platform/nodes/{nid}/pool", {"pool": "shared", "reason": "try"})
check("NEGATIVE: the last node of a pool in use cannot leave it (409)", st == 409, st)
st, x = plat.call("PUT", f"/api/platform/orgs/{org_id}/pool", {"pool": None, "reason": "stage 7: back to shared"})
check("customer back on the shared pool", st == 200)
v3 = publish()
check("node 2 applied the pool's empty bundle", wait_for(lambda: (node_info(N2NAME).get("reported") or {}).get("current") == v3, timeout=180), v3)
check("customer site served by the shared node again", wait_for(lambda: web(111, NODE1, "/", CHOST) == 200, timeout=60))
e2 = web(112, NODE2, "/", CHOST)
check("the dedicated node serves no site (empty bundle, fail closed)", e2 in (0, 421), e2)
hz = sh(f"docker run --rm --network container:{PROXY2} {CURL} -s http://127.0.0.1:8081/healthz").stdout
check("the dedicated node is healthy on its signed empty bundle", f"bundle-version:{v3}" in hz, hz)
pools = sh(f"{DC} exec -T postgres psql -U postgres -d waf -Atc \"SELECT pools::text FROM bundle_publications WHERE version = '{v2}'\"").stdout.strip()
check("publication records sites per pool", f'"{POOL}": 1' in pools, pools)
aud = sh(f"{DC} exec -T postgres psql -U postgres -d waf -Atc \"SELECT count(*) FROM audit_log WHERE action IN ('platform.org.pool','platform.node.pool')\"").stdout.strip()
check("pool changes audited", aud.isdigit() and int(aud) >= 4, aud)

# Cleanup of node 2 and the customer site.
cust.call("DELETE", f"/api/sites/{CSITE}")
cust.call("POST", "/api/publish")
plat.call("POST", f"/api/platform/nodes/{nid}/disable")
sh(f"{N2} down")

# ---- 4. NEGATIVE: a tampered release is never started ----
v4 = publish()
t = sh(f"docker run --rm --user 65532 -v {P}_bundles:/b --entrypoint sh {CURL} -c 'echo \"# tampered\" >> /b/releases/{v4}/Caddyfile && echo done'")
check("release file tampered (test setup)", "done" in t.stdout, t.stderr.strip()[-120:])
sh(f"docker restart {PROXY1}")
time.sleep(12)
log = sh(f"docker logs --since 30s {PROXY1} 2>&1 | grep waf-start").stdout
check("NEGATIVE: tampered release refused at start, fail-closed bootstrap", "fail-closed bootstrap" in log and "hash mismatch for Caddyfile" in log,
      log.strip()[-220:])
atk = web(113, NODE1, "/?id=1%27%20OR%20%271%27%3D%271", SITE_HOST)
check("NEGATIVE: nothing is served uninspected meanwhile", atk in (0, 403, 503), atk)
v5 = publish()
check("a new publication restores service", v5 and wait_for(lambda: web(114, NODE1, "/", SITE_HOST) == 200, timeout=90), v5)

st, vr = a.call("GET", "/api/audit/verify")
check("audit hash chain verifies", vr.get("ok") is True, vr)
print(f"\n{sum(results)}/{len(results)} checks passed", flush=True)
sys.exit(0 if all(results) else 1)
