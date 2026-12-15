#!/usr/bin/env bash
# Phase 8 backup/restore drill with measured RTO and RPO (lab; run in deploy/ on the WAF host).
#   bash ../tests/phase8/restore-drill.sh [--lab]
#
# 1. Counts the stored data and takes a backup (scripts/backup.sh).
# 2. Writes data after the backup (attack events with a marker): what a real failure would lose.
# 3. Disaster: every container, network and volume of the project is removed (docker compose down -v)
#    and secrets/ and .env are moved away (host configuration lost). Images are kept.
# 4. Restore (scripts/restore.sh) from the archive alone; RTO = time from the start of the restore
#    until the WAF serves a site, blocks an attack, the dashboard API answers and the data matches.
# RPO = age of the backup when the disaster happened; the post-backup writes show what it costs.
set -euo pipefail
cd "$(dirname "$0")/../../deploy"
lab=""; files=(-f compose.yaml); [ "${1:-}" = "--lab" ] && { lab="--lab"; files+=(-f lab/compose.lab.yaml); }
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-wafteledata}
dc() { docker compose "${files[@]}" "$@"; }
now() { date +%s%N; }
secs() { local d=$(($2 - $1)); printf '%d.%d' $((d / 1000000000)) $(((d / 100000000) % 10)); }
psqlc() { dc exec -T postgres psql -U postgres -d waf -tAc "$1"; }
NET=10.231.250.
curl_edge() { docker run --rm --network "${COMPOSE_PROJECT_NAME}_edge" --ip "${NET}$1" curlimages/curl:8.11.1 -sk -o /dev/null -w '%{http_code}' \
  -A 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0' -H 'Accept: */*' -H 'Accept-Language: es' \
  --resolve "shop.lab.test:443:${NET}10" "https://shop.lab.test$2"; }
TABLES="organizations users sites security_events audit_log bundle_publications intel_sources threat_indicators candidate_rules rule_versions response_actions"
# Rows that existed before the backup: after a restore the agent probes again (new events) and
# feeds may refresh, so time-stamped tables are compared up to the cutoff.
declare -A STAMP=([security_events]=ts [audit_log]=ts [bundle_publications]=created_at [threat_indicators]=first_seen [candidate_rules]=created_at [rule_versions]=created_at [response_actions]=created_at)
counts() {
  for t in $TABLES; do
    if [ -n "${STAMP[$t]:-}" ]; then printf '%s=%s ' "$t" "$(psqlc "SELECT count(*) FROM $t WHERE ${STAMP[$t]} < '$cutoff'")"
    else printf '%s=%s ' "$t" "$(psqlc "SELECT count(*) FROM $t")"; fi
  done; echo
}

echo "== 1. before the backup"
cutoff=$(psqlc "SELECT now()"); sleep 1
before=$(counts); echo "$before (rows stamped before $cutoff)"
current=$(docker run --rm -v "${COMPOSE_PROJECT_NAME}_bundles:/b:ro" --entrypoint cat curlimages/curl:8.11.1 /b/state.json | grep -o '"current": "[^"]*"')
echo "bundle $current"
t_b0=$(now); archive=$(bash scripts/backup.sh); t_b1=$(now)
echo "backup $archive: $(du -h "$archive" | cut -f1), took $(secs "$t_b0" "$t_b1") s"
mkdir -p ~/drill-safety && cp "$archive" "$archive.sha256" ~/drill-safety/   # independent copy, outside deploy/

echo "== 2. writes after the backup (lost by design)"
for i in 1 2 3 4 5; do curl_edge 30 "/drill-after-backup?i=$i&id=1%27%20OR%20%271%27%3D%271" >/dev/null; done
for _ in $(seq 60); do [ "$(psqlc "SELECT count(*) FROM security_events WHERE uri LIKE '/drill-after-backup%'")" -ge 5 ] && break; sleep 2; done
echo "events after the backup: $(psqlc "SELECT count(*) FROM security_events WHERE uri LIKE '/drill-after-backup%'")"

echo "== 3. disaster"
t_d=$(now)
dc down -v --remove-orphans >/dev/null 2>&1
lost=$(mktemp -d ~/drill-lost-XXXX); mv secrets "$lost/"; [ -f .env ] && mv .env "$lost/"
echo "volumes left: $(docker volume ls -q --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" | wc -l); secrets/ and .env moved to $lost"
echo "RPO (age of the backup at the disaster): $(secs "$t_b1" "$t_d") s"

echo "== 4. restore"
t_r0=$(now)
bash scripts/restore.sh "$archive" $lab
ok=""
for _ in $(seq 300); do
  if [ "$(docker run --rm -v "${COMPOSE_PROJECT_NAME}_bundles:/b:ro" --entrypoint cat curlimages/curl:8.11.1 /b/state.json 2>/dev/null | grep -o '"current": "[^"]*"')" = "$current" ] &&
     [ "$(curl_edge 31 /)" = 200 ] && [ "$(curl_edge 31 '/?id=1%27%20OR%20%271%27%3D%271')" = 403 ] &&
     [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8443/api/auth/me)" = 401 ]; then ok=1; break; fi
  sleep 1
done
t_r1=$(now)
[ -n "$ok" ] || { echo "RESTORE NOT READY after 300 s"; exit 1; }
echo "ready: same bundle ($current) applied, site served (200), attack refused (403), dashboard API up (401 without a session)"
echo "RTO (restore start to ready): $(secs "$t_r0" "$t_r1") s"
after=$(counts)
echo "$after"
fail=0
for t in $TABLES; do
  b=$(echo "$before" | grep -o "$t=[0-9]*" | cut -d= -f2); a=$(echo "$after" | grep -o "$t=[0-9]*" | cut -d= -f2)
  if [ "$b" != "$a" ]; then echo "MISMATCH $t: before $b, after $a"; fail=1; fi
done
[ "$(psqlc "SELECT count(*) FROM security_events WHERE uri LIKE '/drill-after-backup%'")" = 0 ] && echo "post-backup events absent (as expected for RPO)" || { echo "UNEXPECTED post-backup events"; fail=1; }
[ -f secrets/bundle.key ] && [ -f .env ] && echo "secrets/ and .env restored from the archive" || { echo "secrets or .env missing"; fail=1; }
[ "$fail" = 0 ] && echo "DRILL PASSED" || { echo "DRILL FAILED"; exit 1; }
