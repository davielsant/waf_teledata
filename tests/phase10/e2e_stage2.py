#!/usr/bin/env python3
"""Phase 10 stage 2 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    COMPOSE_PROJECT_NAME=wafteledata python3 ../tests/phase10/e2e_stage2.py

With real traffic through waf-proxy and the lab origin's test responses (dataplane/cmd/lab-origin):
  - L-014 response inspection: an SQL error page is refused on a site with response_inspection and
    passes on one without; clean pages, binary bodies and event streams pass (the stream unbuffered);
    the client's encodings never reach the origin and a gzip body is decoded and inspected; the
    documented limit is measured, not hidden (a leak past the inspected size);
  - L-043 OpenAPI: a YAML document is converted (aliases refused) and enforced, header, form and
    format violations are refused, valid requests pass;
  - L-004 WebSocket: messages are echoed, an attack message closes the connection with 1008 and is
    recorded without its content, an oversized message closes with 1009, a compression offer never
    reaches the origin.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, socket, ssl, struct, subprocess, sys, time, urllib.error, urllib.request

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


def connect(host):
    raw = socket.create_connection((PUBLIC_IP, 443), timeout=30)
    return CTX.wrap_socket(raw, server_hostname=host)


def request(host, path, body=None, ctype=None, headers=None, method=None):
    """One HTTPS request; returns (status, headers, body bytes, seconds to the first body byte)."""
    s = connect(host)
    method = method or ("POST" if body is not None else "GET")
    data = body.encode() if isinstance(body, str) else (body or b"")
    head = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0\r\nConnection: close\r\n"
    headers = {"Accept-Encoding": "gzip", **(headers or {})}
    for k, v in headers.items():
        head += f"{k}: {v}\r\n"
    if body is not None:
        head += f"Content-Type: {ctype}\r\nContent-Length: {len(data)}\r\n"
    t0 = time.time()
    first = None
    resp = b""
    try:
        s.sendall(head.encode() + b"\r\n" + data)
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            resp += chunk
            if first is None and b"\r\n\r\n" in resp and len(resp.split(b"\r\n\r\n", 1)[1]) > 0:
                first = time.time() - t0
    except OSError:
        pass
    finally:
        s.close()
    head_raw, _, payload = resp.partition(b"\r\n\r\n")
    lines = head_raw.split(b"\r\n")
    status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 0
    hdrs = {}
    for line in lines[1:]:
        k, _, v = line.decode(errors="replace").partition(":")
        hdrs[k.strip().lower()] = v.strip()
    if hdrs.get("transfer-encoding", "").lower() == "chunked":
        out, rest = b"", payload
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            try:
                n = int(size_line.split(b";")[0], 16)
            except ValueError:
                break
            if n == 0:
                break
            out, rest = out + rest[:n], rest[n + 2:]
        payload = out
    return status, hdrs, payload, first


# ---- WebSocket client ----
def ws_frame(op, payload, fin=True):
    b0 = (0x80 if fin else 0) | op
    n = len(payload)
    hdr = bytes([b0, 0x80 | n]) if n < 126 else (bytes([b0, 0x80 | 126]) + struct.pack(">H", n) if n < 65536 else bytes([b0, 0x80 | 127]) + struct.pack(">Q", n))
    key = os.urandom(4)
    return hdr + key + bytes(c ^ key[i % 4] for i, c in enumerate(payload))


def ws_read(s):
    def take(n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf
    b0, b1 = take(2)
    n = b1 & 0x7F
    if n == 126:
        n = struct.unpack(">H", take(2))[0]
    elif n == 127:
        n = struct.unpack(">Q", take(8))[0]
    return b0 & 0x0F, take(n)


def ws_open(host, path, extensions=None):
    s = connect(host)
    key = base64.b64encode(os.urandom(16)).decode()
    req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\nUser-Agent: Mozilla/5.0\r\n"
    if extensions:
        req += f"Sec-WebSocket-Extensions: {extensions}\r\n"
    s.sendall((req + "\r\n").encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = s.recv(1)
        if not chunk:
            break
        head += chunk
    status = int(head.split(b"\r\n")[0].split()[1]) if head else 0
    return s, status


def close_code(s):
    try:
        while True:
            op, p = ws_read(s)
            if op == 8:
                return struct.unpack(">H", p[:2])[0] if len(p) >= 2 else 0
    except (EOFError, OSError):
        return 0


# 0. Administrator.
email = f"stage2-admin-{RUN}@teledata.test"
temp = re.search(r"temporary password .*: (\S+)", sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout).group(1)
a = sign_in("teledata", email, temp, "Stage 2 provider admin password 2026!")
check("administrator signed in", a)


def publish():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


def events(site, rule):
    evs = a.call("GET", f"/api/events?site={site}&limit=200")[1].get("events", [])
    return [e for e in evs if rule is None or rule(e.get("rule_ids") or [])]


base = {"origin": {"url": "http://origin-b:8080"}, "mode": "block", "tls": "internal"}
resp_site, plain_site, api_site, ws_site = f"resp-{RUN}", f"noresp-{RUN}", f"oas-{RUN}", f"wss-{RUN}"
hosts = {n: f"{n.replace('-', '')}.lab.test" for n in (resp_site, plain_site, api_site, ws_site)}

# 1. OpenAPI document from YAML (L-043).
yaml_doc = """openapi: 3.0.3
paths:
  /items:
    get:
      parameters:
        - name: limit
          in: query
          schema: {type: integer, maximum: 100}
        - name: X-Trace
          in: header
          required: true
          schema: {type: string, format: uuid}
    post:
      requestBody:
        required: true
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              required: [qty, email]
              additionalProperties: false
              properties:
                qty: {type: integer, minimum: 1, multipleOf: 1}
                email: {type: string, format: email}
"""
st, conv = a.call("POST", "/api/openapi/check", {"document": yaml_doc})
check("YAML OpenAPI document converted and compiled", st == 200 and conv.get("spec", {}).get("openapi") == "3.0.3", conv.get("warnings"))
st, _ = a.call("POST", "/api/openapi/check", {"document": "a: &x [1]\nb: *x\n"})
check("YAML with anchors refused (422)", st == 422, st)

sites = {
    resp_site: {**base, "response_inspection": {"enabled": True}},
    plain_site: dict(base),
    api_site: {**base, "api_security": {"mode": "block", "schemas": [{"path_prefix": "/api", "spec": conv.get("spec")}]}},
    ws_site: {**base, "websocket": {"max_message_bytes": 1024, "messages_per_second": 20}},
}
for n, cfg in sites.items():
    st, b = a.call("POST", "/api/sites", {"name": n, "hosts": [hosts[n]], **cfg})
    check(f"site {n} accepted", st == 200, b.get("error", ""))
v = publish()
check("bundle published and applied", v, v)
check("sites served", wait_for(lambda: all(request(hosts[n], "/lab/clean")[0] == 200 for n in (resp_site, plain_site)), timeout=60))

# 2. Response inspection (L-014).
st, _, body, _ = request(hosts[resp_site], "/lab/sql-error")
check("SQL error page refused on the inspecting site", st == 403, st)
st, _, body, _ = request(hosts[plain_site], "/lab/sql-error")
check("same page served where response inspection is off", st == 200 and b"SQL syntax" in body, st)
st, _, body, _ = request(hosts[resp_site], "/lab/clean")
check("clean page served", st == 200 and b"order has been placed" in body, st)
for path in ("/lab/java-error", "/lab/php-error"):
    st, _, _, _ = request(hosts[resp_site], path)
    check(f"{path} refused", st == 403, st)
st, _, body, _ = request(hosts[resp_site], "/lab/encoding", headers={"Accept-Encoding": "br, zstd"})
check("the client's encodings never reach the origin (only gzip, decoded by the proxy before inspection)",
      st == 200 and b'accept-encoding="gzip"' in body, body[:60])
st, _, body, _ = request(hosts[resp_site], "/lab/binary")
check("binary body (image/png) passes uninspected", st == 200 and body.startswith(b"\x89PNG"), st)
st, _, body, first = request(hosts[resp_site], "/lab/stream")
check("event stream served unbuffered (first event before the stream ends)", st == 200 and first is not None and first < 0.8 and body.count(b"data:") == 5, f"first byte {first and round(first, 2)} s")
st, _, _, _ = request(hosts[resp_site], "/lab/gzip-error")
check("a gzip body from the origin is decoded and inspected (refused)", st == 403, st)
st, _, body, _ = request(hosts[resp_site], "/lab/big?kb=1024")
check("LIMIT measured: a leak after the first 512 KiB passes (ProcessPartial)", st == 200 and len(body) > 1000000, f"{st}, {len(body)} bytes")
time.sleep(8)
evs = wait_for(lambda: events(resp_site, lambda ids: any(950000 <= i < 957000 for i in ids)), timeout=60)
check("response events recorded with CRS 95x rules", evs, evs and evs[0].get("rule_ids"))

# 3. OpenAPI enforcement (L-043).
api_host = hosts[api_site]
ok_hdr = {"X-Trace": "123e4567-e89b-42d3-a456-426614174000"}
check("valid GET with the declared header served", request(api_host, "/api/items?limit=5", headers=ok_hdr)[0] == 200)
check("missing required header refused (400)", request(api_host, "/api/items?limit=5")[0] == 400)
check("header with an invalid uuid refused (400)", request(api_host, "/api/items", headers={"X-Trace": "nope"})[0] == 400)
form = "application/x-www-form-urlencoded"
check("valid form served", request(api_host, "/api/items", "qty=2&email=ana%40example.org", form)[0] == 200)
check("form with an invalid email refused (400)", request(api_host, "/api/items", "qty=2&email=nope", form)[0] == 400)
check("form with an undeclared field refused (400)", request(api_host, "/api/items", "qty=2&email=a%40b.org&admin=1", form)[0] == 400)

# 4. WebSocket (L-004).
ws_host = hosts[ws_site]
s, st = ws_open(ws_host, "/lab/ws", "permessage-deflate; client_max_window_bits")
check("WebSocket handshake accepted (101)", st == 101, st)
op, p = ws_read(s)
check("compression offer removed before the origin", p == b'extensions=""', p)
s.sendall(ws_frame(1, b"hello"))
op, p = ws_read(s)
check("benign message echoed", op == 1 and p == b"hello", p)
s.sendall(ws_frame(1, json.dumps({"q": "1' UNION SELECT password FROM users--"}).encode()))
check("attack message closes the connection with 1008", close_code(s) == 1008)
s.close()
s, _ = ws_open(ws_host, "/lab/ws")
ws_read(s)
s.sendall(ws_frame(1, b"<scr", fin=False))
s.sendall(ws_frame(9, b"p"))
s.sendall(ws_frame(0, b"ipt>alert(document.cookie)</script>"))
check("attack split across fragments (ping between) closes with 1008", close_code(s) == 1008)
s.close()
s, _ = ws_open(ws_host, "/lab/ws")
ws_read(s)
s.sendall(ws_frame(1, b"x" * 2000))
check("oversized message closes with 1009", close_code(s) == 1009)
s.close()
time.sleep(8)
wsev = wait_for(lambda: events(ws_site, lambda ids: 101200 in ids), timeout=60)
check("WebSocket attack events recorded without the message content",
      wsev and "UNION" not in json.dumps(wsev) and "script" not in json.dumps(wsev).lower().replace("websocket", ""), wsev and wsev[0].get("detail"))

# Clean up the test sites.
for n in sites:
    a.call("DELETE", f"/api/sites/{n}")
check("test sites retired", publish())

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
