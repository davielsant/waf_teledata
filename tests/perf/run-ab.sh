#!/usr/bin/env bash
# A/B benchmark of in-process inspection (tests/perf/inspect) on a Linux host with Docker.
# Builds the harness twice (Coraza from go.mod, and the Phase 9 baseline from go.mod.381), downloads
# CRS 4.25.2 with its checksum, then runs every configuration in alternating rounds on 1 CPU, and a
# parallel throughput run on 4 CPUs. Results: one JSON report per run in $OUT.
#   bash tests/perf/run-ab.sh [rounds] [n]      (from the repository root)
set -euo pipefail
cd "$(dirname "$0")/../.."
ROUNDS=${1:-3}
N=${2:-60}
OUT=${OUT:-tests/perf/out/$(date -u +%Y%m%dT%H%M%SZ)}
IMG=waf-perf:local
mkdir -p "$OUT"
# Go toolchain + libre2 (native RE2 through cgo, as in the proxy image).
printf 'FROM golang:1.27.5-trixie
RUN apt-get update -qq && apt-get install -y -qq libre2-dev pkg-config && rm -rf /var/lib/apt/lists/*
' | docker build -q -t "$IMG" - >/dev/null
docker run --rm -v "$PWD:/repo" -v wafgomod:/go/pkg/mod -v wafgocache:/root/.cache/go-build -v wafcrs:/crs -v "$PWD/$OUT:/out" -w /repo "$IMG" bash -c '
set -euo pipefail
if [ ! -f /crs/crs-setup.conf.example ]; then
  curl -sSL -o /tmp/crs.tgz https://github.com/coreruleset/coreruleset/releases/download/v4.25.2/coreruleset-4.25.2-minimal.tar.gz
  echo "a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e  /tmp/crs.tgz" | sha256sum -c -
  tar -xzf /tmp/crs.tgz -C /crs --strip-components 1
fi
cd tests/perf
go build -tags re2_cgo -o /out/inspect-new ./inspect
go build -tags re2_cgo -modfile=go.381.mod -o /out/inspect-381 ./inspect
{ go version; uname -a; nproc; grep -m1 "model name" /proc/cpuinfo; } > /out/env.txt'
# label|binary|environment
CONFIGS=(
  "baseline-phase9|inspect-381|WAF_RX_PREFILTER=off"
  "coraza381-prefilter|inspect-381|WAF_RX_PREFILTER=on"
  "coraza382|inspect-new|WAF_RX_PREFILTER=off"
  "coraza382-prefilter|inspect-new|WAF_RX_PREFILTER=on"
  "coraza382-prefilter-gogc400|inspect-new|WAF_RX_PREFILTER=on GOGC=400 GOMEMLIMIT=1600MiB"
)
for r in $(seq "$ROUNDS"); do
  for c in "${CONFIGS[@]}"; do
    IFS='|' read -r label bin envs <<<"$c"
    envargs=(); for e in $envs; do envargs+=(-e "$e"); done
    docker run --rm --cpus 1 -m 2g "${envargs[@]}" -e WAF_RX_ENGINE=re2 -v "$PWD:/repo:ro" -v wafcrs:/crs:ro -v "$PWD/$OUT:/out" -w /repo "$IMG" \
      bash -c "/out/$bin -n $N -warmup 10 -par 1 -out /out/$label-r$r.json" | sed "s/^/[$label r$r] /"
  done
done
for c in "${CONFIGS[@]}"; do
  IFS='|' read -r label bin envs <<<"$c"
  envargs=(); for e in $envs; do envargs+=(-e "$e"); done
  docker run --rm --cpus 4 -m 2g "${envargs[@]}" -e WAF_RX_ENGINE=re2 -v "$PWD:/repo:ro" -v wafcrs:/crs:ro -v "$PWD/$OUT:/out" -w /repo "$IMG" \
    bash -c "/out/$bin -n $((N*4)) -warmup 10 -par 4 -shapes 10:0,300:0 -out /out/$label-par4.json" | sed "s/^/[$label par4] /"
done
echo "results in $OUT"
