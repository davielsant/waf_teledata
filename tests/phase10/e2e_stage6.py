#!/usr/bin/env python3
"""Phase 10 stage 6 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    COMPOSE_PROJECT_NAME=wafteledata python3 ../tests/phase10/e2e_stage6.py

Platform security (ADR-0020):
  - L-025 PostgreSQL: every service connection uses TLS 1.3; a connection without TLS and the
    superuser over the network are refused; verify-full against the lab CA works.
  - L-048 response headers: a site's policy adds security headers to origin responses and to the
    WAF's own refusals, keeps a header the origin already sends, removes fingerprinting headers;
    an unsafe policy is refused.
  - L-028 second factors: a new user enrols a security key (software authenticator, tests/phase10/
    softkey) as the first factor; signs in with password + key; a password alone cannot add a key;
    a forged assertion is refused; an administrator resets the user.
  - L-020 management host without a data plane: the lab switches to control-only.yaml (no local
    proxy or agent); node 2 alone serves traffic, uploads its events to the API (its own spool) and
    applies bundles; only the API container holds the signing key. The lab is then restored.
  - L-029 login throttle: attempts counted in PostgreSQL survive an API restart.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.error, urllib.request

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
N2 = ("docker compose -p wafnode2 --env-file node/.env -f node/compose.yaml -f lab/node2.lab.yaml -f lab/node2-shared.lab.yaml "
      "-f lab/node2-upload.lab.yaml")
PG_IMAGE = "postgres@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7"
NET = "10.231.250."
NODE1, NODE2 = NET + "10", NET + "20"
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


def web(octet, node, path, host):
    """One HTTPS request from NET<octet> on the lab edge network; returns (status, headers)."""
    out = subprocess.run(["docker", "run", "--rm", "--network", f"{P}_edge", "--ip", f"{NET}{octet}", CURL, "-sk", "-o", "/dev/null", "-D", "-",
                          "--max-time", "15", "--resolve", f"{host}:443:{node}", "-A", BROWSER, f"https://{host}{path}"],
                         capture_output=True).stdout.decode(errors="replace")
    lines = out.split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return 0, {}
    hdrs = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        if k:
            hdrs.setdefault(k.strip().lower(), v.strip())
    return status, hdrs


def psql(sql):
    return sh(f"{DC} exec -T postgres psql -U postgres -d waf -Atc \"{sql}\"").stdout.strip()


def pg_client(url):
    """psql from another container on the ctrl network, as a service would connect."""
    return sh(f"docker run --rm --network {P}_ctrl -v $PWD/secrets/pg_ca.crt:/ca.crt:ro {PG_IMAGE} psql '{url}' -Atc 'select 1'")


email = f"stage6-admin-{RUN}@teledata.test"
temp = re.search(r"temporary password .*: (\S+)", sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout).group(1)
a = sign_in("teledata", email, temp, "Stage 6 provider admin password 2026!")
check("administrator signed in", a)
st, b = a.call("POST", "/api/users", {"email": f"stage6-platform-{RUN}@teledata.test", "roles": ["platform"]})
plat = sign_in("teledata", f"stage6-platform-{RUN}@teledata.test", b.get("temporary_password", ""), "Stage 6 platform operator password 2026!")
check("platform user signed in", plat)


def publish_local():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


def node_current(name):
    for x in plat.call("GET", "/api/platform/nodes")[1].get("nodes", []):
        if x["name"] == name:
            return (x.get("reported") or {}).get("current", "")
    return ""


# 1. L-025: PostgreSQL over TLS only.
rows = psql("SELECT a.usename || ':' || s.ssl || ':' || coalesce(s.version, '') FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) "
            "WHERE a.backend_type = 'client backend' AND a.usename LIKE 'waf_%' ORDER BY 1").split("\n")
roles = sorted({r.split(":")[0] for r in rows if r})
check("every service connection uses TLS 1.3", rows and all(r.endswith(":true:TLSv1.3") for r in rows if r) and len(roles) >= 3, (roles, rows[:6]))
api_pw = open("secrets/pg_api_password").read().strip()
su_pw = open("secrets/pg_superuser_password").read().strip()
r = pg_client(f"postgresql://waf_api:{api_pw}@postgres:5432/waf?sslmode=disable")
check("a connection without TLS is refused", r.returncode != 0 and "no encryption" in r.stderr, r.stderr.strip()[-120:])
r = pg_client(f"postgresql://postgres:{su_pw}@postgres:5432/waf?sslmode=require")
check("the superuser is refused over the network (even with TLS)", r.returncode != 0 and "pg_hba.conf" in r.stderr, r.stderr.strip()[-120:])
r = pg_client(f"postgresql://waf_api:{api_pw}@postgres:5432/waf?sslmode=verify-full&sslrootcert=/ca.crt")
check("a service role connects with verify-full against the lab CA", r.returncode == 0 and r.stdout.strip() == "1", r.stderr.strip()[-120:])
r = pg_client(f"postgresql://waf_api:{api_pw}@postgres:5432/waf?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt")
check("verify-full fails against another CA (the server certificate is the lab CA's)", r.returncode != 0, r.stderr.strip()[-100:])

# 2. L-048: response header policy.
SITE, HOST = f"s6-{RUN}", f"s6{RUN}.lab.test"
policy = {"set": {"Strict-Transport-Security": "max-age=31536000; includeSubDomains", "X-Content-Type-Options": "nosniff",
                  "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "strict-origin-when-cross-origin"},
          "remove": ["Server", "X-Powered-By"]}
cfg = {"origin": {"url": "http://origin-b:8080"}, "mode": "block", "tls": "internal", "response_headers": policy}
st, b = a.call("POST", "/api/sites", {"name": SITE + "-bad", "hosts": ["bad" + HOST], **cfg, "response_headers": {"remove": ["Set-Cookie"]}})
check("a policy removing a header outside the allow-list is refused", st in (400, 422), b.get("error", ""))
st, b = a.call("POST", "/api/sites", {"name": SITE, "hosts": [HOST], **cfg})
check("site with a response header policy accepted", st == 200, b.get("error", ""))
v = publish_local()
check("bundle published and applied", v, v)
s1, h1 = web(101, NODE1, "/lab/headers", HOST)
check("security headers added to the origin's response",
      s1 == 200 and h1.get("strict-transport-security") == "max-age=31536000; includeSubDomains" and h1.get("x-content-type-options") == "nosniff"
      and h1.get("referrer-policy") == "strict-origin-when-cross-origin", (s1, {k: v for k, v in h1.items() if k in ("strict-transport-security", "x-content-type-options", "referrer-policy")}))
check("the origin's own X-Frame-Options (DENY) is kept (no override)", h1.get("x-frame-options") == "DENY", h1.get("x-frame-options"))
check("fingerprinting headers removed (Server, X-Powered-By)", "x-powered-by" not in h1 and "server" not in h1, (h1.get("server"), h1.get("x-powered-by")))
s2, h2 = web(102, NODE1, "/lab/clean?q=1%27%20union%20select%20password%20from%20users--", HOST)
check("the WAF's own refusal carries the policy too", s2 == 403 and h2.get("strict-transport-security", "").startswith("max-age=31536000"), (s2, h2.get("strict-transport-security")))

# 3. L-028: security key as first factor, password + key, administrator reset.
uemail = f"stage6-key-{RUN}@teledata.test"
st, u = a.call("POST", "/api/users", {"email": uemail, "roles": ["operator"]})
check("operator created with a temporary password", st == 200 and u.get("temporary_password"), st)
out = sh(f"docker run --rm --network {P}_mgmt -v $PWD/../tests/phase10/softkey:/src:ro -w /src -e GOFLAGS=-mod=mod -e GOCACHE=/tmp/gocache "
         f"waf-perf:local go run . -api http://api:8443 -email {uemail} -password '{u.get('temporary_password', '')}' -new 'Stage six key user password 2026!'")
try:
    k = json.loads(out.stdout.strip().splitlines()[-1])
except (ValueError, IndexError):
    k = {"error": out.stderr[-300:]}
check("password alone does not reach the dashboard", k.get("login_temporary") == 200 and k.get("sites_before_factor") == 403, k)
check("a security key enrolled as the first factor", k.get("enrol_key") == 200 and k.get("change_password") == 200 and k.get("sites_after_enrol") == 200)
check("NEGATIVE: with the password alone no key can be added", k.get("login_password") == 200 and k.get("add_key_with_password_only") == 403)
check("NEGATIVE: an assertion signed by another key is refused", k.get("forged_assertion") == 401 and k.get("sites_after_forged") == 403)
check("password + security key signs in", k.get("key_assertion") == 200 and k.get("sites_after_key") == 200
      and (k.get("factors") or {}).get("security_keys") == 1, k.get("factors"))
st, r = a.call("POST", f"/api/users/{u.get('id')}/reset", {"mfa": True, "password": True, "reason": "stage 6 lab: lost key"})
keys = psql(f"SELECT count(*) FROM webauthn_credentials w JOIN users u ON u.id = w.user_id WHERE u.email = '{uemail}'")
mfa = psql(f"SELECT mfa_enabled FROM users WHERE email = '{uemail}'")
check("administrator reset: new temporary password, second factors removed", st == 200 and r.get("temporary_password") and keys == "0" and mfa == "f", (st, keys, mfa))

# 4. L-020: control plane alone; node 2 serves, uploads events, applies bundles.
st, n2 = plat.call("POST", "/api/platform/nodes", {"name": f"s6-node2-{RUN}"})
os.makedirs("node/secrets", exist_ok=True)
for f in ("bundle.pub", "challenge_key"):
    open(f"node/secrets/{f}", "w").write(open(f"secrets/{f}").read())
    os.chmod(f"node/secrets/{f}", 0o644)
with open("node/secrets/node_token", "w") as f:
    f.write(n2.get("token", ""))
os.chmod("node/secrets/node_token", 0o644)
with open("node/.env", "w") as f:
    f.write("PUBLIC_IP=127.0.0.2\nCONTROL_URL=http://api:8443\n")
sh(f"{DC} stop waf-proxy waf-agent")
r = sh(f"{DC} -f control-only.yaml up -d --no-deps --force-recreate api")
check("lab switched to the control-only layout (no local proxy or agent)", r.returncode == 0 and not sh(f"{DC} ps -q waf-proxy waf-agent").stdout.strip(),
      r.stderr.strip()[-200:])
check("API back in control-only mode", wait_for(lambda: a.call("GET", "/api/auth/me")[0] == 200, timeout=90))
r = sh(f"{N2} up -d --force-recreate")
check("node 2 started with its own spool", r.returncode == 0, r.stderr.strip()[-300:])
st, pub = a.call("POST", "/api/publish")
v2 = pub.get("version")
check("publication archived for the nodes (no local inbox)", st == 200 and v2 and not sh(
    f"docker run --rm -v {P}_bundles:/b:ro --entrypoint ls {CURL} /b/inbox").stdout.strip().count(v2 or "none"), v2)
check("node 2 applied the publication", wait_for(lambda: node_current(f"s6-node2-{RUN}") == v2, timeout=180), v2)
check("site served by node 2", wait_for(lambda: web(103, NODE2, "/lab/headers", HOST)[0] == 200, timeout=90))
check("nothing answers on node 1's address (no data plane on the management host)", web(104, NODE1, "/lab/headers", HOST)[0] == 0)
probe = f"/s6probe{RUN}?q=1%27%20union%20select%20password%20from%20users--"
check("an attack on node 2 is refused (403)", web(105, NODE2, probe, HOST)[0] == 403)
ev = wait_for(lambda: next(iter(a.call("GET", f"/api/events?site={SITE}&q=s6probe{RUN}&limit=5")[1].get("events", [])), None), timeout=120)
check("the event reached the control plane through node 2's upload", ev and ev.get("status") == 403, ev and (ev.get("status"), ev.get("rule_ids")))
left = wait_for(lambda: (lambda n: [n] if n <= 2 else None)(len([x for x in sh(
    f"docker run --rm -v wafnode2_spool:/s:ro --entrypoint find {CURL} /s -name '*.ndjson' -mmin +1").stdout.split() if x])), timeout=60)
check("node 2's spool does not keep uploaded files", left is not None, left)
holders = []
for cid in sh("docker ps -q").stdout.split():
    info = json.loads(sh(f"docker inspect {cid}").stdout)[0]
    if any(m.get("Destination", "").endswith("bundle_signing_key") or m.get("Source", "").endswith("bundle.key") for m in info.get("Mounts", [])):
        holders.append(info["Name"].lstrip("/"))
check("only the API container holds the signing key; node 2 has the public key only", holders == [f"{P}-api-1"], holders)

# Restore the lab: node 2 stopped, the first node back, a publication applied locally.
for x in plat.call("GET", "/api/platform/nodes")[1].get("nodes", []):
    if x["name"] == f"s6-node2-{RUN}":
        plat.call("POST", f"/api/platform/nodes/{x['id']}/disable")
sh(f"{N2} down")
r = sh(f"{DC} up -d --force-recreate api waf-proxy waf-agent")
check("lab restored (local proxy and agent, API not control-only)", r.returncode == 0 and wait_for(lambda: a.call("GET", "/api/auth/me")[0] == 200, timeout=120),
      r.stderr.strip()[-200:])
v3 = publish_local()
check("local node applies publications again", v3, v3)

# 5. L-029: login attempts counted in PostgreSQL survive an API restart.
def bad_login():
    return Client().call("POST", "/api/auth/login", {"org": "teledata", "email": f"nobody-{RUN}@teledata.test", "password": "wrong password here"})[0]


psql("DELETE FROM login_throttle")
first = [bad_login() for _ in range(20)]
sh(f"{DC} restart api")
wait_for(lambda: a.call("GET", "/api/auth/me")[0] == 200, timeout=90)
second = [bad_login() for _ in range(10)]
check("30 failed attempts across an API restart are answered 401", first == [401] * 20 and second == [401] * 10, (first.count(401), second.count(401)))
check("the 31st attempt is refused (429): the count survived the restart", bad_login() == 429)
check("attempts are stored per client and minute in login_throttle", int(psql("SELECT coalesce(sum(attempts), 0) FROM login_throttle") or 0) >= 31)
psql("DELETE FROM login_throttle")

# Cleanup.
st, _ = a.call("DELETE", f"/api/sites/{SITE}")
publish_local()
st, vr = a.call("GET", "/api/audit/verify")
check("audit hash chain verifies", vr.get("ok") is True, vr)
print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
