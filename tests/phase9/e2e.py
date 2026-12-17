#!/usr/bin/env python3
"""Phase 9 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    COMPOSE_PROJECT_NAME=wafteledata python3 ../tests/phase9/e2e.py

Commercial readiness with real traffic (ADR-0015):
  - the provider's platform user creates a customer organization and its first administrator, who
    signs in (MFA) and manages it alone (delegated administration);
  - the customer's site is not served until the customer publishes; the provider's publications
    never ship the customer's drafts; neither organization sees the other's sites or events;
  - the customer's manual intel block applies to the customer's sites only;
  - a second data-plane node (separate compose project, pull mode, own token) converges on the same
    signed bundle as the first and serves the same traffic; a publication reaches both nodes;
  - usage metering: requests counted by both nodes reach the customer's usage, the platform sees
    per-organization totals only;
  - suspension: sessions end, the customer's site leaves both nodes; reactivation brings it back;
  - node tokens: unknown or disabled tokens are refused.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.error, urllib.request

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
N2 = "docker compose -p wafnode2 --env-file node/.env -f node/compose.yaml -f lab/node2.lab.yaml"
NET = "10.231.250."
CURL = "curlimages/curl:8.11.1"
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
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

    def call(self, method, path, body=None, token=None):
        req = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(), method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", "Bearer " + token)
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
    """First sign-in: password, MFA enrolment, password change."""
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


def web(octet, host, path, target=f"{NET}10", network=f"{P}_edge", headers=()):
    """One HTTPS request from a fixed address on the edge network to a node; returns the status."""
    args = ["-sk", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "10", "--resolve", f"{host}:443:{target}", "-A", BROWSER, "-H", "Accept: text/html"]
    for h in headers:
        args += ["-H", h]
    net = ["--network", network] + (["--ip", f"{NET}{octet}"] if octet else [])
    out = subprocess.run(["docker", "run", "--rm"] + net + [CURL] + args + [f"https://{host}{path}"], capture_output=True, text=True).stdout
    return int(out) if out.isdigit() else 0


def node2(host, path):
    """A request to the second node (its own edge network, the proxy's service name)."""
    return web(None, host, path, target=node2_ip(), network="wafnode2_edge")


def node2_ip():
    out = sh("docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' wafnode2-waf-proxy-1").stdout.split()
    return out[0] if out else "0.0.0.0"


def wait_for(fn, timeout=150, step=3):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


def bundle_file(version, rel):
    return sh(f"docker run --rm -v {P}_bundles:/b:ro --entrypoint cat {CURL} /b/releases/{version}/{rel}").stdout


# 0. Provider administrator and platform user (both in the provider organization "teledata").
email = f"phase9-admin-{RUN}@teledata.test"
temp = re.search(r"temporary password .*: (\S+)", sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout).group(1)
prov = sign_in("teledata", email, temp, "Phase 9 provider admin password 2026!")
check("provider administrator signed in with MFA", prov)
st, b = prov.call("POST", "/api/users", {"email": f"phase9-platform-{RUN}@teledata.test", "roles": ["platform"]})
check("provider admin creates a platform user", st == 200, st)
plat = sign_in("teledata", f"phase9-platform-{RUN}@teledata.test", b.get("temporary_password", ""), "Phase 9 platform operator password 2026!")
check("platform user signed in with MFA", plat)
st, _ = plat.call("GET", "/api/sites")
check("the platform role reads no tenant content (sites 403)", st == 403, st)

# 1. Customer organization and delegated administration.
slug = f"acme-{RUN}"
st, org = plat.call("POST", "/api/platform/orgs", {"name": f"Acme {RUN}", "slug": slug})
check("platform creates a customer organization", st == 200, org.get("id"))
acme_id = org.get("id", "")
st, b = plat.call("POST", f"/api/platform/orgs/{acme_id}/admins", {"email": f"admin@{slug}.test"})
check("platform creates its first administrator (temporary password)", st == 200 and b.get("temporary_password"))
acme = sign_in(slug, f"admin@{slug}.test", b.get("temporary_password", ""), "Acme customer admin password 2026!")
check("customer administrator signs in with MFA", acme)
st, b = acme.call("POST", "/api/users", {"email": f"analyst@{slug}.test", "roles": ["analyst"]})
check("customer administrator manages its own users", st == 200, st)
st, b = acme.call("POST", "/api/users", {"email": f"op@{slug}.test", "roles": ["platform"]})
check("customer administrator cannot grant the platform role (400)", st == 400, st)

# 2. Customer site: served only once the customer publishes.
host = f"acme{RUN}.lab.test"
asite = f"acme-{RUN}"
cfg = {"name": asite, "hosts": [host], "origin": {"url": "http://origin-b:8080"}, "mode": "block", "tls": "internal"}
st, b = acme.call("POST", "/api/sites", cfg)
check("customer creates its site", st == 200, b.get("error", ""))
st, b = acme.call("POST", "/api/sites", {**cfg, "name": f"steal-{RUN}", "hosts": ["shop.lab.test"]})
check("customer cannot claim the provider's hostname", st in (409, 422), st)
_, s = prov.call("GET", "/api/sites")
check("provider does not see the customer's site", all(x["name"] != asite for x in s.get("sites", [])))
_, s = acme.call("GET", "/api/sites")
check("customer sees only its own site", [x["name"] for x in s.get("sites", [])] == [asite], [x["name"] for x in s.get("sites", [])])


def publish(c):
    st, pub = c.call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: c.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


v = publish(prov)
check("provider publication applied", v, v)
check("provider publication does not ship the customer's unpublished site", asite not in bundle_file(v, "sites.json"))
v = publish(acme)
check("customer publication applied", v, v)
sj = json.loads(bundle_file(v, "sites.json") or "{}")
mine = [x for x in sj.get("sites", []) if x["name"] == asite]
check("customer site rendered with its organization scope", mine and mine[0].get("org") == acme_id, mine and mine[0].get("org"))
check("customer site served by node 1 (origin-b)", wait_for(lambda: web(60, host, "/") == 200, timeout=60))
check("attack on the customer site blocked by node 1", web(60, host, "/?id=1%27%20OR%20%271%27=%271") == 403)

# 3. Events are the customer's alone.
time.sleep(8)
_, ev = acme.call("GET", f"/api/events?site={asite}&limit=50")
check("customer sees the attack on its site", any(e.get("site") == asite for e in ev.get("events", [])), len(ev.get("events", [])))
_, ev = prov.call("GET", f"/api/events?site={asite}&limit=50")
check("provider does not see the customer's events", not ev.get("events"), len(ev.get("events", [])))

# 4. Intel: the customer's manual block applies to the customer's sites only.
blocked = 61
st, b = acme.call("POST", "/api/intel/entries", {"cidr": f"{NET}{blocked}/32", "action": "block", "ttl_minutes": 30, "note": "phase 9 e2e"})
check("customer adds a manual block", st == 200, b.get("error", ""))
snap = (b.get("snapshot") or {}).get("version", "")
wait_for(lambda: (s := acme.call("GET", "/api/intel/status")[1]) and s.get("agent", {}).get("current", "") >= snap and s, timeout=90)
check("blocked address refused on the customer's site", wait_for(lambda: web(blocked, host, "/") == 403, timeout=30))
check("same address still served on the provider's site (blog)", web(blocked, "blog.lab.test", "/") == 200)
_, ents = prov.call("GET", "/api/intel/entries")
check("provider does not see the customer's entry", f"{NET}{blocked}/32" not in json.dumps(ents))

# 5. Second node: enrol, start in pull mode, converge.
st, nb = plat.call("POST", "/api/platform/nodes", {"name": f"node2-{RUN}"})
check("platform enrols node 2 (token shown once)", st == 200 and len(nb.get("token", "")) >= 32)
os.makedirs("node/secrets", exist_ok=True)
for f in ("bundle.pub",):
    open(f"node/secrets/{f}", "w").write(open(f"secrets/{f}").read())
with open("node/secrets/node_token", "w") as f:
    f.write(nb.get("token", ""))
os.chmod("node/secrets/node_token", 0o644)  # read by the agent's non-root user; lab only
with open("node/.env", "w") as f:
    f.write("PUBLIC_IP=127.0.0.2\nCONTROL_URL=http://api:8443\n")
up = sh(f"{N2} up -d --force-recreate")  # the agent reads its token at start: a new token needs a new container
check("node 2 started (separate compose project)", up.returncode == 0, "" if up.returncode == 0 else up.stderr.strip()[-300:])


def node_state(name):
    _, n = plat.call("GET", "/api/platform/nodes")
    for x in n.get("nodes", []):
        if x["name"] == name:
            return (x.get("reported") or {}).get("current", ""), n.get("latest_bundle", "")
    return "", ""


cur = wait_for(lambda: (s := node_state(f"node2-{RUN}")) and s[0] and s[0] == s[1] and s, timeout=180)
check("node 2 applied the latest signed bundle (reported)", cur, cur)
check("node 1 runs the same version", cur and prov.call("GET", "/api/bundle/status")[1].get("current") == cur[0])
check("customer site served by node 2", wait_for(lambda: node2(host, "/") == 200, timeout=60))
check("attack blocked by node 2", node2(host, "/?id=1%27%20OR%20%271%27=%271") == 403)
check("provider site served by node 2", node2("blog.lab.test", "/") == 200)

# A new publication reaches both nodes.
st, _ = acme.call("PUT", f"/api/sites/{asite}", {**cfg, "mode": "detect"})
t0 = time.time()
v = publish(acme)
both = wait_for(lambda: node_state(f"node2-{RUN}")[0] == v, timeout=120)
check("a publication reaches both nodes", v and both, f"{v} in {time.time() - t0:.0f}s")
check("node 2 now only detects on the customer site", node2(host, "/?id=1%27%20OR%20%271%27=%271") == 200)

# 6. Usage metering (records flushed every minute, then ingested).
sent = 10
for _ in range(sent):
    web(62, host, "/usage")
    node2(host, "/usage")


def usage_total():
    _, u = acme.call("GET", "/api/usage?days=1")
    return sum(r["requests"] for r in u.get("usage", []) if r["site"] == asite)


total = wait_for(lambda: (n := usage_total()) >= 2 * sent and n, timeout=180, step=10)
check("customer usage counts the requests of both nodes", total, total)
_, pu = plat.call("GET", "/api/platform/usage?days=1")
row = [x for x in pu.get("usage", []) if x["org_id"] == acme_id]
check("platform sees the customer's totals", row and row[0]["requests"] >= 2 * sent, row and row[0])

# 7. Suspension.
st, _ = plat.call("PUT", f"/api/platform/orgs/{acme_id}", {"status": "suspended", "reason": "phase 9 e2e"})
check("platform suspends the customer", st == 200, st)
st, _ = acme.call("GET", "/api/sites")
check("customer session ended (401)", st == 401, st)
v = publish(prov)
wait_for(lambda: node_state(f"node2-{RUN}")[0] == v, timeout=120)
check("suspended customer's site no longer served by node 1", web(60, host, "/") != 200)
check("suspended customer's site no longer served by node 2", node2(host, "/") != 200)
st, _ = plat.call("PUT", f"/api/platform/orgs/{acme_id}", {"status": "active", "reason": "phase 9 e2e done"})
v = publish(prov)
wait_for(lambda: node_state(f"node2-{RUN}")[0] == v, timeout=120)
check("reactivated customer's site served again on both nodes", wait_for(lambda: web(60, host, "/") == 200 and node2(host, "/") == 200, timeout=60))

# 8. Node tokens.
anon = Client()
check("node API without a token refused", anon.call("GET", "/api/node/sync")[0] == 401)
check("node API with an unknown token refused", anon.call("GET", "/api/node/sync", token="0" * 64)[0] == 401)
st, nx = plat.call("POST", "/api/platform/nodes", {"name": f"nodex-{RUN}"})
check("enrolled token syncs", anon.call("GET", "/api/node/sync", token=nx.get("token"))[0] == 200)
plat.call("POST", f"/api/platform/nodes/{nx.get('id')}/disable")
check("disabled token refused", anon.call("GET", "/api/node/sync", token=nx.get("token"))[0] == 401)
_, al = prov.call("GET", "/api/audit")
acts = {r["action"] for r in al.get("records", [])}
want = {"platform.org.create", "platform.org.admin.create", "platform.org.suspended", "platform.org.active", "platform.node.create", "platform.node.disable"}
check("platform actions are in the provider's audit chain", want <= acts, sorted(want - acts))

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
