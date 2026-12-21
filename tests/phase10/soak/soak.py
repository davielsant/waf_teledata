#!/usr/bin/env python3
"""Phase 10 proxy memory soak on a lab installation (run on the WAF host, in deploy/, standard library only).

    COMPOSE_PROJECT_NAME=wafteledata SOAK_LOAD_MIN=240 python3 ../tests/phase10/soak/soak.py <out dir>

Creates two sites (response inspection with split-JSON blocking; WebSocket), publishes, then samples
the proxy for BASELINE_MIN idle minutes, SOAK_LOAD_MIN minutes of traffic (tests/phase10/soak/soak.js
on the load generator, started for the time written to <out>/start) and COOLDOWN_MIN idle minutes.

Every minute: container memory (cgroup), the Go runtime figures from the proxy's /metrics, free disk.
Every PROFILE_MIN minutes: a heap profile taken after a forced collection (live heap) and the runtime
figures right after it. During the traffic, a configuration reload every RELOAD_MIN minutes (a site
change and a publish, which the agent applies as a new Caddy configuration).
The admin socket is read from a throwaway curl container sharing its volume; nothing is exposed.
"""
import csv, os, re, subprocess, sys, time

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
P = os.environ.get("COMPOSE_PROJECT_NAME", "wafteledata")
BASELINE_MIN = int(os.environ.get("SOAK_BASELINE_MIN", "10"))
LOAD_MIN = int(os.environ.get("SOAK_LOAD_MIN", "240"))
COOLDOWN_MIN = int(os.environ.get("SOAK_COOLDOWN_MIN", "30"))
PROFILE_MIN = int(os.environ.get("SOAK_PROFILE_MIN", "30"))
RELOAD_MIN = int(os.environ.get("SOAK_RELOAD_MIN", "30"))
MIN_FREE_MB = 1500
PROXY = f"{P}-waf-proxy-1"
CURL = f"docker run --rm --user 0 -v {P}_admin_sock:/run/caddy curlimages/curl:8.11.1 -sS --max-time 60 --unix-socket /run/caddy/admin.sock"
METRICS = ["go_memstats_heap_alloc_bytes", "go_memstats_heap_inuse_bytes", "go_memstats_heap_idle_bytes",
           "go_memstats_heap_released_bytes", "go_memstats_sys_bytes", "go_memstats_stack_inuse_bytes",
           "process_resident_memory_bytes", "go_goroutines", "go_threads"]


def log(msg):
    line = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + " " + msg
    print(line, flush=True)
    with open(os.path.join(OUT, "soak.log"), "a") as f:
        f.write(line + "\n")


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def runtime():
    text = sh(f"{CURL} http://localhost/metrics").stdout
    vals = {}
    for m in METRICS:
        r = re.search(rf"^{m} (\S+)$", text, re.M)
        vals[m] = float(r.group(1)) if r else ""
    r = re.search(r'^go_gc_duration_seconds_count (\S+)$', text, re.M)
    vals["gc_count"] = float(r.group(1)) if r else ""
    return vals


def cgroup_mib():
    s = sh(f"docker stats --no-stream --format '{{{{.MemUsage}}}}' {PROXY}").stdout.split("/")[0].strip()
    r = re.match(r"([\d.]+)\s*(\w+)", s)
    if not r:
        return ""
    return round(float(r.group(1)) * {"KiB": 1 / 1024, "MiB": 1, "GiB": 1024}.get(r.group(2), 0), 1)


def free_mb():
    st = os.statvfs("/")
    return st.f_bavail * st.f_frsize // (1024 * 1024)


# Setup: administrator and sites, reusing the stage 2 client helpers without running that test.
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e_stage2.py")).read()
helpers = src.split("# 0. Administrator.")[0]
ns = {"__name__": "soak_helpers"}
exec(compile(helpers, "e2e_stage2_helpers", "exec"), ns)
RUN = ns["RUN"]
email = f"soak-admin-{RUN}@teledata.test"
out = sh(f"{ns['DC']} exec -T api /usr/local/bin/api create-admin -email {email}").stdout
temp = re.search(r"temporary password .*: (\S+)", out).group(1)
a = ns["sign_in"]("teledata", email, temp, "Soak provider admin password 2026!")
if not a:
    log("sign-in failed")
    sys.exit(1)

base = {"origin": {"url": "http://origin-b:8080"}, "mode": "block", "tls": "internal", "max_args": 1000}
SITES = {
    "soak-resp": {**base, "response_inspection": {"enabled": True}, "json_cross_field": "block"},
    "soak-ws": {**base, "websocket": {"max_message_bytes": 4096, "messages_per_second": 50}},
}


def put_site(name, cfg, method="POST"):
    path = "/api/sites" if method == "POST" else f"/api/sites/{name}"
    st, b = a.call(method, path, {"name": name, "hosts": [name.replace("-", "") + ".lab.test"], **cfg})
    return st == 200 or log(f"site {name}: {st} {b}")


def publish():
    st, pub = a.call("POST", "/api/publish")
    v = pub.get("version")
    ok = v and ns["wait_for"](lambda: a.call("GET", "/api/bundle/status")[1].get("current") == v, timeout=180)
    log(f"publish {v} applied={bool(ok)}")
    return ok


for n, cfg in SITES.items():
    put_site(n, cfg)
if not publish():
    sys.exit(1)

start = int(time.time()) + BASELINE_MIN * 60
load_end = start + LOAD_MIN * 60
end = load_end + COOLDOWN_MIN * 60
open(os.path.join(OUT, "start"), "w").write(str(start))
log(f"ready; traffic window {start}..{load_end}, end {end}")

fields = ["t", "phase", "kind", "cgroup_mib"] + METRICS + ["gc_count", "free_mb"]
f = open(os.path.join(OUT, "samples.csv"), "a", newline="")
w = csv.writer(f)
if f.tell() == 0:
    w.writerow(fields)
next_profile = time.time()
next_reload = start + RELOAD_MIN * 60
reloads = 0
while True:
    now = time.time()
    if now >= end:
        break
    phase = "baseline" if now < start else ("load" if now < load_end else "cooldown")
    kind = "sample"
    if now >= next_profile:
        name = time.strftime("heap-%H%M.pb.gz", time.gmtime())
        sh(f"{CURL} -o /dev/stdout 'http://localhost/debug/pprof/heap?gc=1' > {OUT}/{name}")
        kind = "after_gc"
        next_profile += PROFILE_MIN * 60
    a.call("GET", "/api/bundle/status")  # keeps the session from expiring when idle (30 minutes)
    rt = runtime()
    fm = free_mb()
    w.writerow([int(now), phase, kind, cgroup_mib()] + [rt.get(m, "") for m in METRICS] + [rt.get("gc_count", ""), fm])
    f.flush()
    if fm < MIN_FREE_MB:
        log(f"free disk {fm} MiB below {MIN_FREE_MB}: stopping")
        break
    if phase == "load" and now >= next_reload:
        reloads += 1
        SITES["soak-resp"]["max_args"] = 1000 + reloads % 2
        if not (put_site("soak-resp", SITES["soak-resp"], "PUT") and publish()):
            log("reload failed")
        next_reload += RELOAD_MIN * 60
    time.sleep(max(1, 60 - (time.time() - now)))

sh(f"{CURL} -o /dev/stdout 'http://localhost/debug/pprof/heap?gc=1' > {OUT}/heap-final.pb.gz")
sh(f"{CURL} 'http://localhost/debug/pprof/goroutine?debug=1' > {OUT}/goroutines-final.txt")
rt = runtime()
w.writerow([int(time.time()), "end", "after_gc", cgroup_mib()] + [rt.get(m, "") for m in METRICS] + [rt.get("gc_count", ""), free_mb()])
f.close()
log(f"done; {reloads} reloads attempted")
open(os.path.join(OUT, "done"), "w").write("ok\n")
