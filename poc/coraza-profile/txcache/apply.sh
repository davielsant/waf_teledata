#!/usr/bin/env bash
# Applies the "per-argument transformation cache" change to a copy of Coraza v3.8.1.
# Same cache semantics (key = argument identity + transformation-chain prefix, cleared every phase,
# never shared between transactions); different layout: one small entry list per argument instead of
# one global map entry per (argument, chain prefix).
# Usage (inside the golang container): bash txcache/apply.sh <src-coraza-dir> <dst-dir>
set -euo pipefail
src=${1:?coraza source dir}; dst=${2:?destination}
rm -rf "$dst" && cp -r "$src" "$dst" && chmod -R u+w "$dst"
here=$(cd "$(dirname "$0")" && pwd)
d="$dst/internal/corazawaf"
grep -q 'func (r \*Rule) transformArg(arg types.MatchData, argIdx int, cache map\[transformationKey\]transformationValue)' "$d/rule.go" \
  || { echo "anchor not found: Coraza version changed" >&2; exit 1; }
# 1. New cache types next to the old ones (the old key type stays for upstream tests that reference it).
cat "$here/types.go.txt" >> "$d/rulegroup.go"
# 2. Switch the cache type everywhere it is declared or passed.
for f in rule.go transaction.go waf.go rule_test.go; do
  perl -pi -e 's/map\[transformationKey\]transformationValue/map[transformationArgKey][]transformationEntry/g' "$d/$f"
done
# 3. Replace transformArg with the per-argument lookup.
export NEWFN; NEWFN=$(cat "$here/transformarg.go.txt")
perl -0pi -e 's/func \(r \*Rule\) transformArg\(.*?\n}\n(?=\nfunc \(r \*Rule\) matchVariable)/$ENV{NEWFN}/s' "$d/rule.go"
grep -q 'transformationEntry{id:' "$d/rule.go" || { echo "transformArg not replaced" >&2; exit 1; }
# 4. Upstream white-box tests count cache entries with len(map); count chain entries instead,
#    so they keep asserting the same thing (one cached value per transformation step).
perl -pi -e 's/len\(transformationCache\)/cachedSteps(transformationCache)/g' "$d/rule_test.go"
cat >> "$d/rule_test.go" <<'EOF'

// cachedSteps counts cached transformation steps across all arguments (waf_teledata txcache).
func cachedSteps(c map[transformationArgKey][]transformationEntry) int {
	n := 0
	for _, e := range c {
		n += len(e)
	}
	return n
}
EOF
echo "txcache applied to $dst"
