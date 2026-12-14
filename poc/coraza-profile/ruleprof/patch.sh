#!/usr/bin/env bash
# Builds a profiling-only copy of Coraza that records wall time per rule (whole evaluation, and
# the operator alone). Used through go.ruleprof.mod; never used by the PoC or any product build.
# Usage (inside the golang container): bash ruleprof/patch.sh /work/coraza-ruleprof
set -euo pipefail
dst=${1:?destination directory}
src=$(go list -m -f '{{.Dir}}' github.com/corazawaf/coraza/v3)
rm -rf "$dst" && cp -r "$src" "$dst" && chmod -R u+w "$dst"
here=$(cd "$(dirname "$0")" && pwd)
cp "$here/ruleprof_internal.go.txt" "$dst/internal/corazawaf/ruleprof.go"
cp "$here/ruleprof_export.go.txt" "$dst/ruleprof.go"
rule="$dst/internal/corazawaf/rule.go"
export old1='r.doEvaluate(logger, phase, tx.(*Transaction), &collectiveMatchedValues, chainLevelZero, cache)'
export new1='profStart := time.Now(); r.doEvaluate(logger, phase, tx.(*Transaction), &collectiveMatchedValues, chainLevelZero, cache); profAdd(profTotal, r, time.Since(profStart))'
export old2='result = r.operator.Operator.Evaluate(tx, data)'
export new2='profStart := time.Now(); result = r.operator.Operator.Evaluate(tx, data); profAdd(profOp, r, time.Since(profStart))'
grep -qF "$old1" "$rule" && grep -qF "$old2" "$rule" || { echo "patch anchors not found: Coraza version changed" >&2; exit 1; }
perl -pi -e 's/\Q$ENV{old1}\E/$ENV{new1}/; s/\Q$ENV{old2}\E/$ENV{new2}/' "$rule"
grep -q 'profAdd(profTotal' "$rule" && grep -q 'profAdd(profOp' "$rule" || { echo "patch not applied" >&2; exit 1; }
grep -q '^	"time"$' "$rule" || perl -0pi -e 's/^import \(/import (\n\t"time"/m' "$rule"
echo "patched $dst"
