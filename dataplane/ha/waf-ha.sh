#!/bin/sh
# Renders keepalived's configuration from the environment and runs it in the foreground (ADR-0021).
#
#   HA_VIP         shared service address with prefix, e.g. 192.0.2.10/24 (required)
#   HA_PEERS       the other nodes' addresses, space separated (required; unicast VRRP, only these
#                  sources are accepted)
#   HA_PRIORITY    1-254, the highest healthy node takes the address first (default 100)
#   HA_ROUTER_ID   VRRP router id 1-255, the same on every node of the group (default 51)
#   HA_INTERFACE   interface carrying the address (default: the one that routes to the first peer)
#   HA_SRC_IP      this node's address on it (default: the source of that route)
#   HA_HEALTH_URL  the proxy's health endpoint (default http://127.0.0.1:8081/healthz)
#
# A node holds the address only while its proxy runs a signed bundle. nopreempt: a recovered node
# does not take the address back from a healthy one (no second interruption).
set -eu

: "${HA_VIP:?HA_VIP is required, as address/prefix}"
: "${HA_PEERS:?HA_PEERS is required, the addresses of the other nodes}"
HA_PRIORITY=${HA_PRIORITY:-100}
HA_ROUTER_ID=${HA_ROUTER_ID:-51}
HA_HEALTH_URL=${HA_HEALTH_URL:-http://127.0.0.1:8081/healthz}

ipv4='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
fail() { echo "waf-ha: $*" >&2; exit 2; }
echo "$HA_VIP" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$' || fail "HA_VIP must be address/prefix"
for p in $HA_PEERS; do echo "$p" | grep -Eq "$ipv4" || fail "invalid peer $p"; done
echo "$HA_PRIORITY" | grep -Eq '^[0-9]{1,3}$' && [ "$HA_PRIORITY" -ge 1 ] && [ "$HA_PRIORITY" -le 254 ] || fail "HA_PRIORITY must be 1-254"
echo "$HA_ROUTER_ID" | grep -Eq '^[0-9]{1,3}$' && [ "$HA_ROUTER_ID" -ge 1 ] && [ "$HA_ROUTER_ID" -le 255 ] || fail "HA_ROUTER_ID must be 1-255"
echo "$HA_HEALTH_URL" | grep -Eq '^http://[A-Za-z0-9.:-]+(/[A-Za-z0-9._/-]*)?$' || fail "invalid HA_HEALTH_URL"

# keepalived runs the readiness check as "nobody" and silently disables it when it cannot switch to
# that user (missing SETUID/SETGID): the node would then hold the address even while serving nothing.
setpriv --reuid=65534 --regid=65534 --clear-groups true 2>/dev/null ||
  fail "cannot run the readiness check as nobody (add the SETUID and SETGID capabilities)"

first=${HA_PEERS%% *}
route=$(ip -o route get "$first")
HA_INTERFACE=${HA_INTERFACE:-$(echo "$route" | sed -n 's/.* dev \([^ ]*\).*/\1/p')}
HA_SRC_IP=${HA_SRC_IP:-$(echo "$route" | sed -n 's/.* src \([^ ]*\).*/\1/p')}
echo "$HA_INTERFACE" | grep -Eq '^[A-Za-z0-9@._-]{1,15}$' || fail "no interface towards $first"
echo "$HA_SRC_IP" | grep -Eq "$ipv4" || fail "no source address towards $first"

conf=/run/keepalived/keepalived.conf
mkdir -p /run/keepalived
{
  echo "global_defs {"
  echo "    enable_script_security"
  echo "    script_user nobody"
  echo "}"
  echo "vrrp_script waf_ready {"
  echo "    script \"/usr/local/bin/waf-ready -bundle $HA_HEALTH_URL\""
  echo "    interval 1"
  echo "    timeout 2"
  echo "    fall 2"
  echo "    rise 2"
  echo "}"
  echo "vrrp_instance WAF {"
  echo "    state BACKUP"
  echo "    nopreempt"
  echo "    interface $HA_INTERFACE"
  echo "    virtual_router_id $HA_ROUTER_ID"
  echo "    priority $HA_PRIORITY"
  echo "    advert_int 1"
  echo "    unicast_src_ip $HA_SRC_IP"
  echo "    check_unicast_src"
  echo "    unicast_peer {"
  for p in $HA_PEERS; do echo "        $p"; done
  echo "    }"
  echo "    virtual_ipaddress {"
  echo "        $HA_VIP dev $HA_INTERFACE"
  echo "    }"
  echo "    track_script {"
  echo "        waf_ready"
  echo "    }"
  echo "}"
} > "$conf"
echo "waf-ha: $HA_VIP on $HA_INTERFACE ($HA_SRC_IP), peers $HA_PEERS, priority $HA_PRIORITY"
exec keepalived --dont-fork --log-console --vrrp --use-file "$conf" \
  --pid /run/keepalived/keepalived.pid --vrrp_pid /run/keepalived/vrrp.pid
