#!/usr/bin/env python3
"""Phase 6 acceptance on a lab installation (run on the WAF host, in deploy/, standard library only).

    python3 ../tests/phase6/e2e.py

Sends real traffic through waf-proxy (real CRS) from fixed addresses on the edge network, lets the
learning service analyse the recorded events, and drives the review workflow through the dashboard API:
  - false positives: comments on a Linux-tips forum that mention config files (.bashrc, /etc/hosts)
    trip one CRS rule on the blocking site -> an exclusion candidate;
  - an attack campaign (UNION-based injection from four addresses) on the detection-mode site -> a
    virtual-patch candidate;
  - NEGATIVE: nothing proposed reaches the bundle or changes traffic without approval (one of two
    approvals is not enough; the learning service holds no key, no bundles, no rights to approve);
  - two-person approval, publication, live effect, narrow scope, reproducible replay from the database;
  - post-deploy monitoring: false-positive reports on the deployed virtual patch roll it back
    automatically; a manual rollback restores the previous behaviour.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, struct, subprocess, sys, time, urllib.parse, urllib.request, urllib.error

API = "http://127.0.0.1:8443"
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
DC = "docker compose -f compose.yaml -f lab/compose.lab.yaml"
NET = "10.231.250."
CURL = "curlimages/curl:8.11.1"
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
ORG = "00000000-0000-0000-0000-000000000001"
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
    email = f"learning-{tag}-{int(time.time())}@teledata.test"
    out = sh(f"{DC} exec -T api /usr/local/bin/api create-admin -email {email}").stdout
    temp = re.search(r"temporary password .*: (\S+)", out).group(1)
    c = Client()
    _, b = c.call("POST", "/api/auth/login", {"org": "teledata", "email": email, "password": temp})
    c.csrf = b["csrf_token"]
    _, enr = c.call("POST", "/api/auth/mfa/enroll")
    time.sleep(max(0, 31 - time.time() % 30))
    c.call("POST", "/api/auth/mfa/verify", {"code": totp(enr["secret"])})
    c.call("POST", "/api/auth/password", {"current": temp, "new": f"Learning lab {tag} password 2026!"})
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


a, b = admin("a"), admin("b")
# The shadow stage (Phase 10 stage 5, ADR-0019) is tested in tests/phase10/e2e_stage5.py; this test
# keeps checking the direct approval flow of ADR-0013.
st, _ = a.call("PUT", "/api/learning/settings", {"required_approvals": 2, "auto_rollback_reports": 3, "shadow_stage": False})
check("two-person rule and automatic rollback (3 reports) configured, shadow stage off", st == 200, st)


def publish():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    return v if v and wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=120) else None


# 1. Traffic. False positives: six readers of a Linux-tips forum quote config files in comments.
FORUM = f"/forum{RUN}/reply"
comments = ["my .bashrc tips for beginners", "editing the /etc/hosts file safely", "keep a copy of your .bashrc",
            "why /etc/hosts beats DNS for testing", "my .bashrc has 300 lines", "/etc/hosts entries for the lab"]
fp_codes = [status(160 + i, "shop.lab.test", f"{FORUM}?message={q(c)}") for i, c in enumerate(comments)]
check("six legitimate forum comments are refused by CRS on the blocking site (403)", fp_codes == ["403"] * 6, fp_codes)
# Attack campaign: four addresses, UNION-based injection, on the detection-mode blog.
SEARCH = f"/search{RUN}"
attack_codes = [status(170 + i, "blog.lab.test", f"{SEARCH}?q={q(f'{i} union select user,pass from users')}") for i in range(4)]
check("attack campaign logged by the detection-mode site (served, detected)", attack_codes == ["200"] * 4, attack_codes)


def events(query):
    return a.call("GET", f"/api/events?{query}&limit=200")[1].get("events", [])


check("the comments and attacks are recorded as events", wait_for(lambda: len(events(f"q={q(FORUM)}")) >= 6 and len(events(f"q={q(SEARCH)}")) >= 4, timeout=90))
fp_rules = sorted({tuple(e["rule_ids"]) for e in events(f"q={q(FORUM)}")})
check("each comment matched a single CRS detection rule (930120) plus the anomaly evaluation", fp_rules == [(930120, 949110)], fp_rules)

# 2. Analysis by the learning service (queued from the dashboard).
st, job = a.call("POST", "/api/learning/jobs")
check("analysis queued from the dashboard", st == 202, job)
done = wait_for(lambda: next((j for j in a.call("GET", "/api/learning/status")[1]["jobs"] if j["id"] == job.get("id") and j["state"] in ("done", "failed")), None),
                timeout=600, step=5)
check("analysis finished", done and done["state"] == "done", done)
_, cl = a.call("GET", "/api/learning/candidates?state=all")
cands = cl["candidates"]
excl = next((c for c in cands if c["site"] == "shop" and c["kind"] == "exclusion" and f"forum{RUN}" in c["title"]), None)
patch = next((c for c in cands if c["site"] == "blog" and c["kind"] == "virtual-patch" and f"search{RUN}" in c["title"]), None)
check("exclusion candidate proposed for the forum comments", excl and excl["state"] == "proposed" and "930120" in excl["title"] and "ARGS:message" in excl["title"],
      excl and (excl["title"], excl["state"], excl["metrics"].get("gate_reasons")))
check("virtual-patch candidate proposed for the attack campaign", patch and patch["state"] == "proposed",
      patch and (patch["title"], patch["state"], patch["metrics"].get("gate_reasons")))
if not (excl and patch and excl["state"] == "proposed" and patch["state"] == "proposed"):
    print(json.dumps(cands[:10], indent=1))
    print(f"TOTAL: PASS={sum(results)} FAIL={len(results) - sum(results) + 1}")
    sys.exit(1)
em, pm = excl["metrics"], patch["metrics"]
check("replay (real CRS 4.25.2, RE2): the exclusion unblocks every observed comment", em["cluster"]["before"] == em["cluster"]["total"] and em["cluster"]["after"] == 0,
      em["cluster"])
check("replay reports the exclusion's security cost (corpus attacks no longer blocked at that target)", "attack_regressions" in em and em.get("attack"),
      f"{em['attack_regressions']} of {em['attack']['before']}: {excl['fp_risk']}")
check("replay: the virtual patch matches every observed attack and no legitimate corpus request", pm["cluster"]["after"] == pm["cluster"]["total"] and pm["legit"]["after"] == 0,
      f"cluster {pm['cluster']}, legit {pm['legit']}")
_, dx = a.call("GET", f"/api/learning/candidates/{excl['id']}")
_, dp = a.call("GET", f"/api/learning/candidates/{patch['id']}")
print("exclusion SecLang:\n" + dx["seclang"] + "\nvirtual patch SecLang:\n" + dp["seclang"], flush=True)
eid, pid = excl["seclang_id"], patch["seclang_id"]

# 3. Reproducibility: replaying the stored candidates from the database alone gives the stored counts.
for c in (excl, patch):
    runs = [sh(f"{DC} exec -T learning /usr/local/bin/waf-learn replay -org {ORG} -candidate {c['id']}") for _ in range(2)]
    outs = [json.loads(r.stdout) if r.returncode == 0 else {"error": r.stderr[-300:]} for r in runs]
    check(f"candidate {c['id']} ({c['kind']}): two replays from the database reproduce the stored metrics",
          all(o.get("identical") is True for o in outs) and outs[0].get("replayed", {}).get("inputs_sha256") == c["metrics"]["inputs_sha256"],
          [o.get("identical", o.get("error")) for o in outs])

# 4. NEGATIVE: the learning service cannot deploy or approve anything.
cid = sh(f"{DC} ps -q learning").stdout.strip()
ins = json.loads(sh(f"docker inspect {cid}").stdout or "[]")
mounts = [m.get("Destination") for m in ins[0]["Mounts"]] if ins else ["?"]
nets = sorted(ins[0]["NetworkSettings"]["Networks"]) if ins else ["?"]
check("learning container: no bundles volume and no signing key mounted", "/bundles" not in mounts and not any("bundle_signing_key" in (m or "") for m in mounts), mounts)
check("learning container: control network only (no edge, no Internet egress)", nets == [f"{P}_ctrl"], nets)
lpw = open("secrets/pg_learning_password").read().strip()
psql = f"{DC} exec -T postgres psql -v ON_ERROR_STOP=1 'postgresql://waf_learning:{lpw}@localhost:5432/waf'"
r = sh(f"{psql} -c \"SELECT set_config('app.org_id','{ORG}',false); INSERT INTO rule_versions (org_id, rule_id, version, seclang, author_kind, approved_by) "
       f"VALUES ('{ORG}', 1, 99, 'x', 'learning', '{{}}')\"")
check("waf_learning cannot write a rule version", r.returncode != 0 and "permission denied" in r.stderr, r.stderr.strip()[-80:])
r = sh(f"{psql} -c \"SELECT set_config('app.org_id','{ORG}',false); UPDATE candidate_rules SET state = 'approved' WHERE id = {excl['id']}\"")
check("waf_learning cannot approve a candidate", r.returncode != 0 and "cannot set candidate state" in r.stderr, r.stderr.strip()[-80:])
v0 = publish()
before0, after0 = bundle_file(v0, "rules/sites/shop/before-crs.conf"), bundle_file(v0, "rules/sites/blog/before-crs.conf")
check("NEGATIVE: proposed candidates are not in the published bundle", before0.startswith("# Approved") and f"id:{eid}," not in before0 and f"id:{pid}," not in after0, v0)
check("NEGATIVE: the comment is still refused (403)", status(160, "shop.lab.test", f"{FORUM}?message={q(comments[0])}") == "403")
st, r1 = a.call("POST", f"/api/learning/candidates/{excl['id']}/decision", {"decision": "approve", "reason": "Linux-tips forum: config file names are content"})
check("first approval recorded, candidate still proposed (1 of 2)", st == 200 and r1.get("state") == "proposed", r1)
st, r2 = a.call("POST", f"/api/learning/candidates/{excl['id']}/decision", {"decision": "approve", "reason": "again"})
check("NEGATIVE: the same person cannot approve twice (409)", st == 409, r2)
v1 = publish()
check("NEGATIVE: with one of two approvals the rule is still not shipped", f"id:{eid}," not in bundle_file(v1, "rules/sites/shop/before-crs.conf"), v1)

# 5. Second approval -> rule version 1 -> publication -> live effect, narrowly scoped.
st, r3 = b.call("POST", f"/api/learning/candidates/{excl['id']}/decision", {"decision": "approve", "reason": "second reviewer agrees"})
check("second person approves: rule version 1 created (not yet deployed)", st == 200 and r3.get("state") == "approved" and r3.get("version") == 1, r3)
excl_rule = r3.get("rule_id")
v2 = publish()
check("approved exclusion shipped before CRS in the next bundle", f"id:{eid}," in bundle_file(v2, "rules/sites/shop/before-crs.conf"), v2)
time.sleep(3)
check("the forum comment is now served (200)", status(160, "shop.lab.test", f"{FORUM}?message={q(comments[0])}") == "200")
check("a new comment of the same kind is served (200)", status(166, "shop.lab.test", f"{FORUM}?message={q('restore .bashrc from backup')}") == "200")
check("scope: the same text in another argument is still refused (403)", status(166, "shop.lab.test", f"{FORUM}?subject={q(comments[0])}") == "403")
check("scope: the same text on another path is still refused (403)", status(166, "shop.lab.test", f"/contact{RUN}?message={q(comments[0])}") == "403")
check("scope: path traversal in the excluded argument is still refused (403)",
      status(166, "shop.lab.test", f"{FORUM}?message={q('../../../../etc/passwd')}") == "403")

# 6. Virtual patch: approve, publish; the live WAF reports it on the detection-mode site.
a.call("POST", f"/api/learning/candidates/{patch['id']}/decision", {"decision": "approve", "reason": "pin the UNION campaign"})
st, r4 = b.call("POST", f"/api/learning/candidates/{patch['id']}/decision", {"decision": "approve", "reason": "agreed"})
check("virtual patch approved by two people", st == 200 and r4.get("state") == "approved", r4)
patch_rule = r4.get("rule_id")
v3 = publish()
check("virtual patch shipped before CRS in the next bundle (ADR-0019)", f"id:{pid}," in bundle_file(v3, "rules/sites/blog/before-crs.conf"), v3)
time.sleep(3)
for i in range(3):
    status(180 + i, "blog.lab.test", f"{SEARCH}?q={q(f'{10 + i} UNION SELECT user, pass FROM users')}")
hits = wait_for(lambda: [e for e in events(f"site=blog&rule={pid}") if SEARCH in e["uri"]] if len([e for e in events(f"site=blog&rule={pid}") if SEARCH in e["uri"]]) >= 3 else None,
                timeout=90)
check("the deployed virtual patch matches new requests in the live WAF (events carry its rule id)", hits, hits and len(hits))

# 7. Post-deploy monitoring: three false-positive reports retire the patch automatically.
for e in (hits or [])[:3]:
    st, _ = a.call("POST", f"/api/events/{urllib.parse.quote(e['event_id'])}/false-positive", {"notes": "lab: reported to exercise the monitor"})
rolled = wait_for(lambda: next((r for r in a.call("GET", "/api/learning/rules")[1]["rules"] if r["id"] == patch_rule and r["effective_version"] is None), None),
                  timeout=150, step=5)
check("monitor retired the virtual patch after 3 reports", rolled and (rolled["versions"][0].get("retire_reason") or "").startswith("automatic: 3"),
      rolled and rolled["versions"][0].get("retire_reason"))
cur = wait_for(lambda: (lambda s: s.get("current") if s.get("current", "") > v3 else None)(a.call("GET", "/api/bundle/status")[1]), timeout=120)
check("a new bundle without the patch is applied", cur and f"id:{pid}," not in bundle_file(cur, "rules/sites/blog/before-crs.conf"), cur)
_, au = a.call("GET", "/api/audit?limit=200")
check("automatic rollback audited as a system action", "learning.rule.auto_rollback" in json.dumps(au))

# 8. Manual rollback of the exclusion: the comment is refused again.
st, rb = a.call("POST", f"/api/learning/rules/{excl_rule}/rollback", {"reason": "lab: verify rollback"})
check("manual rollback retires version 1 and publishes", st == 200 and rb.get("retired_version") == 1, rb)
wait_for(lambda: a.call("GET", "/api/bundle/status")[1].get("current") == rb.get("bundle"), timeout=120)
time.sleep(3)
check("after the rollback the comment is refused again (403)", status(160, "shop.lab.test", f"{FORUM}?message={q(comments[0])}") == "403")
st, vr = a.call("GET", "/api/audit/verify")
check("audit hash chain verifies", vr.get("ok") is True, vr)
a.call("PUT", "/api/learning/settings", {})  # back to the defaults

print(f"TOTAL: PASS={sum(results)} FAIL={len(results) - sum(results)}")
sys.exit(0 if all(results) else 1)
