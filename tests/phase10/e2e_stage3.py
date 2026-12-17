#!/usr/bin/env python3
"""Phase 10 stage 3 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    COMPOSE_PROJECT_NAME=wafteledata python3 ../tests/phase10/e2e_stage3.py

  - L-023 effective status: a WAF refusal is recorded with 403 and source waf, a detection-mode
    event with the origin's status and source origin, an attack whose origin drops the connection
    with 502 and source proxy; the response's X-Request-Id is the event ID; a client-chosen request ID is
    ignored.
  - L-024 event drops: with the spool bound lowered to 1 MiB and the ingestor stopped, a flood of
    attack events fills the spool; the proxy keeps answering every request; the drops are counted
    for the site, reach Usage once the ingestor is back, and raise the Overview alert; the spool
    and the proxy return to their normal configuration afterwards.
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


CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # lab: internal CA


def request(host, path, headers=None):
    """One HTTPS GET; returns (status, headers)."""
    try:
        s = CTX.wrap_socket(socket.create_connection((PUBLIC_IP, 443), timeout=30), server_hostname=host)
    except OSError:
        return 0, {}
    head = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0\r\nConnection: close\r\n"
    for k, v in (headers or {}).items():
        head += f"{k}: {v}\r\n"
    resp = b""
    try:
        s.sendall(head.encode() + b"\r\n")
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            resp += chunk
    except OSError:
        pass
    finally:
        s.close()
    lines = resp.split(b"\r\n\r\n")[0].split(b"\r\n")
    status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 0
    hdrs = {}
    for line in lines[1:]:
        k, _, v = line.decode(errors="replace").partition(":")
        hdrs[k.strip().lower()] = v.strip()
    return status, hdrs


email = f"stage3-admin-{RUN}@teledata.test"
temp = re.search(r"temporary password .*: (\S+)", sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout).group(1)
a = sign_in("teledata", email, temp, "Stage 3 provider admin password 2026!")
check("administrator signed in", a)


def publish():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


def event(site, event_id):
    for e in a.call("GET", f"/api/events?site={site}&limit=200")[1].get("events", []):
        if e.get("event_id") == event_id:
            return e
    return None


attack = "/?id=1%27%20OR%20%271%27%3D%271"
blk, det, down = f"blk-{RUN}", f"det-{RUN}", f"down-{RUN}"
sites = {blk: ("block", "http://origin-b:8080"), det: ("detect", "http://origin-b:8080"), down: ("detect", "http://origin-b:8080")}
for n, (mode, origin) in sites.items():
    st, b = a.call("POST", "/api/sites", {"name": n, "hosts": [f"{n.replace('-', '')}.lab.test"], "origin": {"url": origin}, "mode": mode, "tls": "internal"})
    check(f"site {n} ({mode}) accepted", st == 200, b.get("error", ""))
check("bundle published", publish())
host = lambda n: f"{n.replace('-', '')}.lab.test"
wait_for(lambda: request(host(blk), "/")[0] == 200, timeout=60)

# 1. Effective status (L-023).
# /lab/close drops the connection: the proxy answers 502 (the site stays healthy for the agent probe).
cases = [(blk, 403, "waf", attack), (det, 200, "origin", attack), (down, 502, "proxy", "/lab/close" + attack[1:])]
ids = {}
for n, want_status, want_src, path in cases:
    st, hd = request(host(n), path, headers={"X-Waf-Request-Id": "client-chosen-id-0001"})
    ids[n] = hd.get("x-request-id", "")
    check(f"{n}: response {want_status} with X-Request-Id", st == want_status and len(ids[n]) == 24, f"{st} {ids[n]}")
for n, want_status, want_src, _ in cases:
    ev = wait_for(lambda: event(n, ids[n]), timeout=60)
    check(f"{n}: event {ids[n]} recorded with status {want_status} from {want_src}",
          ev and ev.get("status") == want_status and ev.get("status_source") == want_src,
          ev and (ev.get("status"), ev.get("status_source")))
check("a client-chosen request ID is not used", not event(blk, "client-chosen-id-0001"))

# 2. Event drops (L-024): 1 MiB spool, ingestor stopped, flood of attack events.
sh(f"{DC} stop ingestor")
up = sh(f"WAF_SPOOL_MAX_MB=1 {DC} up -d --no-deps waf-proxy")
check("proxy restarted with a 1 MiB spool bound", up.returncode == 0, up.stderr.strip()[-200:])
check("proxy serving again", wait_for(lambda: request(host(blk), "/")[0] == 200, timeout=120))
long_attack = attack + "&q=" + "x" * 900
statuses = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
    for st, _ in pool.map(lambda _: request(host(blk), long_attack), range(2500)):
        statuses[st] = statuses.get(st, 0) + 1
check("every flood request answered by the WAF (403), none failed", statuses == {403: 2500}, statuses)
spool_files = sh(f"docker run --rm -v {P}_spool:/s:ro alpine:3.24 du -sk /s").stdout.split()
check("spool stayed near its bound (1 MiB + the reserve for usage records)", spool_files and int(spool_files[0]) <= 2600, spool_files and spool_files[0] + " KiB")
time.sleep(75)  # the usage record of the flood's minutes is written by the proxy
sh(f"{DC} up -d --no-deps waf-proxy")  # back to the configured bound
sh(f"{DC} start ingestor")
check("proxy back to its normal configuration", wait_for(lambda: request(host(blk), "/")[0] == 200, timeout=120))


def dropped():
    rows = a.call("GET", "/api/usage?days=1")[1].get("usage", [])
    r = next((r for r in rows if r["site"] == blk), None)
    return r if r and r.get("events_dropped", 0) > 0 else None


u = wait_for(dropped, timeout=240, step=10)
check("dropped events counted for the site and shown in Usage", u, u and u.get("events_dropped"))
ov = a.call("GET", "/api/overview")[1]
alert = [x for x in ov.get("load_alerts", []) if x["site"] == blk]
check("Overview alert for dropped events", alert and alert[0].get("events_dropped", 0) > 0, alert)
stored = len(a.call("GET", f"/api/events?site={blk}&limit=5000")[1].get("events", []))
check("the events that fitted were ingested after the restart (no duplicates)", 0 < stored < 2504, stored)

for n in sites:
    a.call("DELETE", f"/api/sites/{n}")
check("test sites retired", publish())

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
