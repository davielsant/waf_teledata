#!/usr/bin/env bash
# Engine A/B inside one container (same Go, same CPU limit, same data), alternating variants every round.
# Usage: WORK=<dir with crs/ and coraza.conf-recommended> [ROUNDS=3] [N=30] [CPUS=1] [SHAPES=...] [VARIANTS=...] bash run-ab.sh > out.jsonl
# VARIANTS: "label|binary|flags;label|binary|flags;..." where binary is prof (pure Go, WASM for wasilibs)
# or prof-cgo (wasilibs RE2 linked natively with -tags re2_cgo); prof-tx / prof-tx-cgo add the
# per-argument transformation cache (needs /work/coraza-txcache from txcache/apply.sh).
set -euo pipefail
export MSYS_NO_PATHCONV=1
src=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:?set WORK}
ROUNDS=${ROUNDS:-3}; N=${N:-30}; CPUS=${CPUS:-1}
SHAPES=${SHAPES:-get,10:0,300:0,10:16000}
VARIANTS=${VARIANTS:-"goregexp|prof|;wasm-rx|prof|-wasilibs -rx-only;cgo-rx|prof-cgo|-wasilibs -rx-only;cgo-all|prof-cgo|-wasilibs"}
GO_IMAGE=${GO_IMAGE:-golang:1.27.5-bookworm}
docker run --rm --cpus "$CPUS" -e ROUNDS="$ROUNDS" -e N="$N" -e SHAPES="$SHAPES" -e VARIANTS="$VARIANTS" \
  -v gomodcache:/go/pkg/mod -v "$src:/src:ro" -v "$WORK:/work" -w /src "$GO_IMAGE" bash -c '
set -euo pipefail
apt-get -qq update >/dev/null && apt-get -qq install -y libre2-dev pkg-config >/dev/null 2>&1
CGO_ENABLED=0 go build -o /tmp/prof . && CGO_ENABLED=1 go build -tags re2_cgo -o /tmp/prof-cgo .
if [ -d /work/coraza-txcache ]; then
  CGO_ENABLED=0 go build -modfile=go.txcache.mod -o /tmp/prof-tx . && CGO_ENABLED=1 go build -modfile=go.txcache.mod -tags re2_cgo -o /tmp/prof-tx-cgo .
fi
for r in $(seq "$ROUNDS"); do
  IFS=";" read -r -a list <<< "$VARIANTS"
  for v in "${list[@]}"; do
    IFS="|" read -r label bin flags <<< "$v"
    /tmp/$bin -conf /work -crs /work/crs -n "$N" -warmup 5 -shapes "$SHAPES" $flags \
      | sed "s/^{/{\"variant\":\"$label\",\"round\":$r,/"
  done
done'
