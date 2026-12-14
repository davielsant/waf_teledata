#!/usr/bin/env bash
# shellcheck disable=SC2053,SC2046  # "want" values are intentional glob patterns; r() emits curl --resolve arguments meant to be split.
# Phase 1 acceptance, client side (run from a separate machine, e.g. the lab load generator).
#   TARGET=<waf public ip> CA=<pebble root pem> [ORIGIN_IPS="ip ip"] bash tests/phase1/e2e-client.sh
# Checks multi-domain routing, ACME-issued certificates, WAF behaviour per site, fail-closed unknown
# hosts, published ports (nmap) and that origin addresses are not reachable from outside.
set -uo pipefail
shopt -s extglob
T=${TARGET:?TARGET required}; CA=${CA:?CA (ACME root pem) required}
pass=0; fail=0
ok()  { echo "PASS $*"; pass=$((pass+1)); }
bad() { echo "FAIL $*"; fail=$((fail+1)); }
check() { local desc=$1 got=$2 want=$3; if [[ "$got" == $want ]]; then ok "$desc -> $got"; else bad "$desc -> got '$got' want '$want'"; fi; }
r() { echo "--resolve $1:443:$T --resolve $1:80:$T"; }

# 1. Multi-domain routing over TLS with certificates verified against the ACME CA (no -k).
check "shop.lab.test routes to origin-a (verified TLS)" "$(curl -s --cacert "$CA" $(r shop.lab.test) https://shop.lab.test/hello | cut -d' ' -f1)" "origin=origin-a"
check "blog.lab.test routes to origin-b (verified TLS)" "$(curl -s --cacert "$CA" $(r blog.lab.test) https://blog.lab.test/hello | cut -d' ' -f1)" "origin=origin-b"
check "certificate issuer of shop.lab.test" "$(echo | openssl s_client -connect "$T:443" -servername shop.lab.test 2>/dev/null | openssl x509 -noout -issuer)" "*Pebble*"
check "HTTP redirects to HTTPS" "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' $(r shop.lab.test) http://shop.lab.test/x)" "308 https://shop.lab.test/x"
# 2. WAF per site: blocking vs detection-only, own rule shipped in the bundle.
check "shop (block) SQLi" "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" $(r shop.lab.test) "https://shop.lab.test/?id=1%27%20OR%20%271%27%3D%271")" "403"
check "blog (detect) SQLi passes and is logged" "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" $(r blog.lab.test) "https://blog.lab.test/?id=1%27%20OR%20%271%27%3D%271")" "200"
check "own rule 100100 (JSON declared as form)" "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CA" $(r shop.lab.test) -H 'Content-Type: application/x-www-form-urlencoded' --data '{"q":"1 OR 1=1"}' https://shop.lab.test/api)" "400"
# 3. Fail closed for unknown hosts.
check "unknown host over HTTP" "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: unknown.lab.test' "http://$T/")" "421"
check "unknown SNI over HTTPS (handshake refused)" "$(curl -s -o /dev/null -w '%{http_code}' -k --resolve unknown.lab.test:443:$T https://unknown.lab.test/ ; echo " rc=$?")" "000 rc=35"
# 4. Published ports: only SSH and the WAF. No admin API, no health port, no origin.
if command -v nmap >/dev/null; then
  tcp=$(nmap -Pn -sT -p- --min-rate 2000 "$T" -oG - | grep -o '[0-9]*/open/tcp' | cut -d/ -f1 | sort -n | tr '\n' ' ')
  check "open TCP ports (full scan)" "$tcp" "22 80 443 "
  for p in 2019 8081 8080 14000 15000; do
    check "port $p closed or filtered" "$(nmap -Pn -sT -p $p "$T" -oG - | grep -o "$p/[a-z]*" | cut -d/ -f2)" "@(closed|filtered)"
  done
else
  bad "nmap not installed"
fi
# 5. Origins are not reachable from outside (their addresses exist only on an internal network).
for ip in ${ORIGIN_IPS:-}; do
  check "origin $ip:8080 unreachable from client" "$(curl -s -o /dev/null -m 5 -w '%{http_code}' "http://$ip:8080/"; echo " rc=$?")" "000 rc=@(7|28)"
done
echo "TOTAL: PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
