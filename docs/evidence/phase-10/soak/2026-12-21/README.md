# Proxy memory soak — 2026-12-21

Lab: bench 172.30.200.182 (proxy and control plane, `deploy/compose.yaml` + `lab/compose.lab.yaml`), loadgen 172.30.200.183 (k6 2.4.0 in `grafana/k6:2.4.0`). Scripts: `tests/phase10/soak/soak.py` (WAF host: sites, reloads, samples, heap profiles) and `tests/phase10/soak/soak.js` (traffic).

Traffic: 30 requests/s mixed over four sites (response inspection with 200 KB, streamed, gzip and error bodies; 300-field JSON; split-JSON and query SQL injection; a detect-mode site; Juice Shop), plus 8 WebSocket clients (40 messages each, 5 % sending an attack that must close with 1008). Every request and message has an expected outcome; `k6-summary.txt` has no `unexpected` counter in any run (k6 prints only counters that were incremented).

Heap profiles are `/debug/pprof/heap?gc=1` through the admin socket (a GC runs first, so `inuse_space` is the live heap). `*-top.txt` are `go tool pprof -top -inuse_space`. `samples.csv` is one row per minute: container memory (cgroup), Go memstats, RSS, GC count, free disk.

| Run | Directory | Proxy image | Load | Reloads applied | Result |
|---|---|---|---|---|---|
| Smoke | `soak-smoke` | before fix | 3 min | 1 | 5,401 requests, 163 WS sessions, all expected |
| Reloads without traffic | `soak-reload` | before fix | none | 10 (1/min) | live heap 141 → 201 MB during the burst, 141 MB after |
| Long | `soak-long` | before fix | 4 h | 0 (see below) | 432,001 requests, 12,766 WS sessions (510,386 messages), all expected; p95 41.7 ms |
| Reloads under load | `soak-reload2` | before fix | 1 h | 11 (1/5 min) | 108,001 requests, 3,195 WS sessions, all expected; p95 42.4 ms |
| After fix | `soak-after-fix` | shared prefilters + WebSocket cleanup | 25 min | 4 (1/5 min) | 45,000 requests, 1,334 WS sessions, all expected; p95 42.3 ms |

The long run's reloads all failed with 401: the admin session expired after 30 idle minutes. `soak.py` now keeps the session alive and logs each failed reload; the 1 h run measured reloads under load.

## Live heap (pprof `inuse_space` after GC)

| Run | Start | During load | End |
|---|---|---|---|
| Long, before fix | 122 MB | 133–134 MB | 121 MB |
| Reloads under load, before fix | 138 MB | 128–162 MB | 136 MB |
| After fix | 80 MB | 87–139 MB | 76 MB |

Before the fix the largest live item was `rxengine.newPrefilter` (48–56 MB): a prefilter was built per rule and per site, each with a 6 KB table. After the fix prefilters are memoized like the compiled RE2 patterns and the table exists only for large literal sets; `newPrefilter` is no longer in the top of the profile.

## Container memory (cgroup)

| Run | Under load | Cooldown |
|---|---|---|
| Long, before fix | 730–842 MiB | 259 MiB |
| Reloads under load, before fix | 641–1,088 MiB (mostly 850–960) | 348 MiB |
| After fix | 529–599 MiB | 200 MiB |

## Conclusion

No leak: the live heap is flat over 4 h of traffic and over 11 reloads under load. The 1.52 GiB seen in stage 3 is heap growth allowed by `GOGC=400` under saturation, plus the old and new WAF sets overlapping during reloads. Before the fix one extra set stayed reachable after the first reload (fresh 83 MB → about 141 MB); after the fix the end-of-run live heap (76 MB) is below the fresh one (80 MB).
