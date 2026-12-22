#!/usr/bin/env python3
"""Phase 10 stage 5 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    COMPOSE_PROJECT_NAME=wafteledata python3 ../tests/phase10/e2e_stage5.py

Real traffic through waf-proxy (real CRS) on the lab sites shop (block) and blog (detection), the
learning service and the dashboard API (ADR-0019):
  - L-040 per-site thresholds: four sources are enough on shop (site threshold 4), not on blog
    (organization threshold 5); a value that trips two CRS rules on one argument becomes an
    exclusion of both rules only after an operator reports one of its events as a false positive;
  - L-038 shadow stage: an approved exclusion is not loaded until promoted, while its effect is
    measured from real events; a person promotes it;
  - L-041 exclusion watch: attack-like requests at the excluded target from three sources retire
    the exclusion automatically, and CRS refuses the false positive again;
  - L-042 virtual patch before CRS: in shadow it logs the requests it matches and shows what it
    would add; once promoted it refuses first, and its events carry its rule alone.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.parse, urllib.request, urllib.error

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
NET = "10.231.250."
CURL = "curlimages/curl:8.11.1"
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
results = []
RUN = str(int(time.time()) % 100000)  # varies the paths per run, so earlier runs' events form other clusters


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


def admin(tag):
    email = f"stage5-{tag}-{int(time.time())}@teledata.test"
    out = sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout
    temp = re.search(r"temporary password .*: (\S+)", out).group(1)
    c = Client()
    _, b = c.call("POST", "/api/auth/login", {"org": "teledata", "email": email, "password": temp})
    c.csrf = b["csrf_token"]
    _, enr = c.call("POST", "/api/auth/mfa/enroll")
    time.sleep(max(0, 31 - time.time() % 30))
    c.call("POST", "/api/auth/mfa/verify", {"code": totp(enr["secret"])})
    c.call("POST", "/api/auth/password", {"current": temp, "new": f"Stage five {tag} password 2026!"})
    return c


def status(octet, host, path):
    """One request from a fixed edge address with ordinary browser headers; returns the status code."""
    out = sh(f"docker run --rm --network {P}_edge --ip {NET}{octet} {CURL} -sk -o /dev/null -w '%{{http_code}}' -A '{BROWSER}' "
             f"-H 'Accept: text/html' -H 'Accept-Language: es' --resolve {host}:443:{NET}10 'https://{host}{path}'").stdout
    return out.strip()


def q(v):
    return urllib.parse.quote(v, safe="")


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


a = admin("a")


def publish():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


def applied(version):
    return wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == version, timeout=120)


def events(query):
    return a.call("GET", f"/api/events?{query}&limit=200")[1].get("events", [])


def run_job():
    st, job = a.call("POST", "/api/learning/jobs")
    done = wait_for(lambda: next((j for j in a.call("GET", "/api/learning/status")[1]["jobs"]
                                  if j["id"] == job.get("id") and j["state"] in ("done", "failed")), None), timeout=600, step=5)
    return st, done


def candidates():
    return a.call("GET", "/api/learning/candidates?state=all")[1]["candidates"]


def rule(rule_id):
    return next((r for r in a.call("GET", "/api/learning/rules")[1]["rules"] if r["id"] == rule_id), None)


def approve(cand, **extra):
    return a.call("POST", f"/api/learning/candidates/{cand['id']}/decision", {"decision": "approve", "reason": "stage 5 lab review", **extra})


# 0. Settings: one approver, shadow stage, exclusion watch at 3 sources, shop needs only 4 sources.
st, b = a.call("PUT", "/api/learning/settings", {"required_approvals": 1, "auto_rollback_reports": 3, "shadow_stage": True,
                                                 "exclusion_watch_sources": 3, "site_thresholds": [{"site": "shop", "min_sources": 4}]})
check("settings: shadow stage, exclusion watch (3 sources), site threshold shop = 4 sources", st == 200 and b.get("site_thresholds"), b)

# 1. Traffic.
FORUM = f"/forum{RUN}/reply"
comments = ["my .bashrc tips for beginners", "editing the /etc/hosts file safely", "keep a copy of your .bashrc", "why /etc/hosts beats DNS for testing"]
shop_fp = [status(160 + i, "shop.lab.test", f"{FORUM}?message={q(c)}") for i, c in enumerate(comments)]
blog_fp = [status(160 + i, "blog.lab.test", f"{FORUM}?message={q(c)}") for i, c in enumerate(comments)]
check("four forum comments refused on shop (403), detected on blog (200)", shop_fp == ["403"] * 4 and blog_fp == ["200"] * 4, (shop_fp, blog_fp))
MULTI = f"/union{RUN}/post"
multi = [f"the union selected; then select from list {i}" for i in range(5)]
multi_codes = [status(190 + i, "shop.lab.test", f"{MULTI}?message={q(v)}") for i, v in enumerate(multi)]
check("five posts about a union election refused on shop (403)", multi_codes == ["403"] * 5, multi_codes)
SEARCH = f"/search{RUN}"
attack_codes = [status(170 + i, "shop.lab.test", f"{SEARCH}?q={q(f'{i} union select user,pass from users')}") for i in range(4)]
check("UNION campaign from four addresses refused by CRS on shop (403)", attack_codes == ["403"] * 4, attack_codes)
check("the traffic is recorded as events", wait_for(lambda: len(events(f"site=shop&q={q(MULTI)}")) >= 5 and len(events(f"site=shop&q={q(SEARCH)}")) >= 4
                                                    and len(events(f"site=blog&q={q(FORUM)}")) >= 4, timeout=90))
multi_rules = sorted({tuple(e["rule_ids"]) for e in events(f"site=shop&q={q(MULTI)}")})
check("each union post matched two CRS rules on the same argument (942190, 942270)", multi_rules == [(942190, 942270, 949110)], multi_rules)

# 2. First analysis: per-site thresholds; no multi-rule exclusion without a human judgement.
st, done = run_job()
check("analysis 1 finished", done and done["state"] == "done", done)
cands = candidates()
shop_x = next((c for c in cands if c["site"] == "shop" and c["kind"] == "exclusion" and f"forum{RUN}" in c["title"]), None)
blog_x = next((c for c in cands if c["site"] == "blog" and c["kind"] == "exclusion" and f"forum{RUN}" in c["title"]), None)
multi_x = next((c for c in cands if c["kind"] == "exclusion" and f"union{RUN}" in c["title"]), None)
patch = next((c for c in cands if c["site"] == "shop" and c["kind"] == "virtual-patch" and f"search{RUN}" in c["title"]), None)
check("L-040: shop exclusion proposed with 4 sources (site threshold 4)", shop_x and shop_x["state"] == "proposed",
      shop_x and (shop_x["title"], shop_x["state"], shop_x["metrics"].get("gate_reasons")))
check("L-040: no blog exclusion with 4 sources (organization threshold 5)", blog_x is None, blog_x and blog_x["title"])
check("L-040: no exclusion for the two-rule posts without a false-positive report", multi_x is None, multi_x and multi_x["title"])
check("virtual-patch candidate proposed for the UNION campaign", patch and patch["state"] == "proposed",
      patch and (patch["title"], patch["state"], patch["metrics"].get("gate_reasons")))

# 3. An operator reports one union post as a false positive; the next analysis proposes one
#    exclusion of both rules on that argument.
ev = next(iter(events(f"site=shop&q={q(MULTI)}")), None)
st, _ = a.call("POST", f"/api/events/{urllib.parse.quote(ev['event_id'])}/false-positive", {"notes": "a post about a union election"})
check("false-positive report on one union post", st == 201, st)
st, done = run_job()
check("analysis 2 finished", done and done["state"] == "done", done)
multi_x = next((c for c in candidates() if c["kind"] == "exclusion" and f"union{RUN}" in c["title"]), None)
check("L-040: multi-rule exclusion proposed (942190+942270 on ARGS:message)",
      multi_x and multi_x["state"] == "proposed" and "942190+942270" in multi_x["title"] and "ARGS:message" in multi_x["title"],
      multi_x and (multi_x["title"], multi_x["state"], multi_x["metrics"].get("gate_reasons")))
if multi_x:
    mm = multi_x["metrics"]
    check("replay: the multi-rule exclusion unblocks every observed post", mm["cluster"]["before"] == mm["cluster"]["total"] and mm["cluster"]["after"] == 0,
          mm["cluster"])
if not (shop_x and patch and shop_x["state"] == "proposed" and patch["state"] == "proposed"):
    print(f"{sum(results)}/{len(results)} checks passed (stopped: missing candidates)")
    sys.exit(1)
eid, pid = shop_x["seclang_id"], patch["seclang_id"]

# 4. L-038: the approved exclusion starts in shadow: not loaded, measured from events.
st, r = approve(shop_x, skip_shadow=True)
check("skip_shadow refused for an exclusion", st == 400, r)
st, r = approve(shop_x)
check("exclusion approved in shadow", st == 200 and r.get("mode") == "shadow", r)
x_rule = r.get("rule_id")
v = publish()
before = bundle_file(v, "rules/sites/shop/before-crs.conf")
check("shadow exclusion not loaded in the bundle", f"id:{eid}," not in before and f"exclusion {eid} is not loaded" in before, v)
check("in shadow the comment is still refused (403)", status(164, "shop.lab.test", f"{FORUM}?message={q('my .bashrc has 300 lines')}") == "403")
obs = wait_for(lambda: (lambda r: r["observation"] if r and r.get("observation", {}).get("hits", 0) >= 1 else None)(rule(x_rule)), timeout=90)
check("shadow figures from real traffic: the refused comment counts as a match it would unblock", obs and obs.get("unblocked", 0) >= 1 and not obs.get("attack_like"),
      obs)

# 5. A person promotes it: enforced and published.
st, r = a.call("POST", f"/api/learning/rules/{x_rule}/promote", {"reason": "shadow: only forum comments matched, none attack-like"})
check("exclusion promoted (enforced, published)", st == 200 and r.get("mode") == "enforce", r)
applied(r.get("bundle"))
time.sleep(3)
check("the comment is now served (200)", status(160, "shop.lab.test", f"{FORUM}?message={q(comments[0])}") == "200")

# 6. L-041: attack-like requests at the excluded target from three sources retire it.
watch = [status(200 + i, "shop.lab.test", f"{FORUM}?message={q(f'{i} union select password from users')}") for i in range(3)]
check("SQL injection at the excluded argument from three sources is still refused by other CRS rules (403)", watch == ["403"] * 3, watch)
rolled = wait_for(lambda: (lambda r: r if r and r["effective_version"] is None else None)(rule(x_rule)), timeout=240, step=10)
reason = rolled and rolled["versions"][0].get("retire_reason") or ""
check("L-041: the monitor retired the exclusion (attack-like requests from 3 sources)",
      reason.startswith("automatic: attack-like requests at the excluded target from 3 sources"), reason)
cur = wait_for(lambda: (lambda s: s.get("current") if s.get("current", "") > r.get("bundle", "") else None)(a.call("GET", "/api/bundle/status")[1]),
               timeout=120)
time.sleep(3)
check("after the automatic rollback the comment is refused again (403)", status(160, "shop.lab.test", f"{FORUM}?message={q(comments[0])}") == "403", cur)
_, au = a.call("GET", "/api/audit?limit=200")
check("promotion and automatic rollback audited", "learning.rule.promote" in json.dumps(au) and "learning.rule.auto_rollback" in json.dumps(au))

# 7. L-042 / L-038: the virtual patch in shadow logs what it matches and what it would add.
st, r = approve(patch)
check("virtual patch approved in shadow", st == 200 and r.get("mode") == "shadow", r)
p_rule = r.get("rule_id")
v = publish()
before = bundle_file(v, "rules/sites/shop/before-crs.conf")
check("shadow patch loaded before CRS, log-only", f"id:{pid},phase:2,pass,log" in before and "ctl:auditEngine=On" in before, v)
time.sleep(3)
codes = [status(175 + i, "shop.lab.test", f"{SEARCH}?q={q(f'{20 + i} UNION SELECT user, pass FROM users')}") for i in range(2)]
check("in shadow the attacks are refused by CRS as before (403)", codes == ["403"] * 2, codes)
obs = wait_for(lambda: (lambda r: r["observation"] if r and r.get("observation", {}).get("matches", 0) >= 2 else None)(rule(p_rule)), timeout=90)
check("shadow figures: the patch matched both, adds nothing CRS did not already refuse", obs and obs.get("sources") == 2 and not obs.get("added"), obs)

# 8. Promoted, the patch refuses first: its event carries its rule alone (CRS did not run).
st, r = a.call("POST", f"/api/learning/rules/{p_rule}/promote", {"reason": "pin the UNION campaign"})
check("virtual patch promoted", st == 200, r)
applied(r.get("bundle"))
time.sleep(3)
check("an attack of the campaign is refused (403)", status(177, "shop.lab.test", f"{SEARCH}?q={q('30 UNION SELECT user, pass FROM users')}") == "403")
hit = wait_for(lambda: next((e for e in events(f"site=shop&rule={pid}") if "30%20UNION" in e["uri"] or "30+UNION" in e["uri"]), None), timeout=90)
# A chained rule is logged once per link (chain start and chained rule), with the same id.
check("L-042: the refusal is the patch's own event, ahead of CRS (only the patch's rule id)", hit and set(hit["rule_ids"]) == {pid} and hit.get("status") == 403,
      hit and (hit["rule_ids"], hit.get("status"), hit.get("status_source")))

# 9. The multi-rule exclusion, promoted: the posts are served, an injection at that argument is not.
if multi_x and multi_x["state"] == "proposed":
    st, r = approve(multi_x)
    m_rule = r.get("rule_id")
    st, r = a.call("POST", f"/api/learning/rules/{m_rule}/promote", {"reason": "posts about a union election"})
    check("multi-rule exclusion approved and promoted", st == 200, r)
    applied(r.get("bundle"))
    time.sleep(3)
    check("a new union post is served (200)", status(195, "shop.lab.test", f"{MULTI}?message={q('the union selected; then select from list 9')}") == "200")
    check("SQL injection at that argument is still refused (403)",
          status(196, "shop.lab.test", f"{MULTI}?message={q('1 union select password from users')}") == "403")
    a.call("POST", f"/api/learning/rules/{m_rule}/rollback", {"reason": "stage 5 lab cleanup"})

# 10. Cleanup: retire the patch, settings back to the defaults.
st, rb = a.call("POST", f"/api/learning/rules/{p_rule}/rollback", {"reason": "stage 5 lab cleanup"})
applied(rb.get("bundle"))
st, s = a.call("PUT", "/api/learning/settings", {})
check("lab back to the default settings, generated rules of this run retired", st == 200 and s.get("site_thresholds") == [], s)
st, vr = a.call("GET", "/api/audit/verify")
check("audit hash chain verifies", vr.get("ok") is True, vr)

print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
