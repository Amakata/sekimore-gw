#!/usr/bin/env bash
# The properties the gateway keeps (0.3.0 plan, "守る性質"), observed on the built image with the
# Rust core: what compare-cores.sh does not already show. Each prints what it saw; the PR's table
# is made from this output.
#
#   IMAGE=sekimore-gw:local relay/tests/image/s-properties.sh [out-dir]
#
# Three gateways, one after the other, each removed before the next (no `pid: host`; networks
# 10.241.N.0/24 and 10.242.N.0/24, N = $SUBNET_OCTET (78); everything named prop-*):
#   prop-s1slow  `iptables-legacy -P FORWARD DROP` takes 6 s: no DNS answer before it is in place
#   prop-s1fail  it fails: DNS never answers, and the container stops
#   prop-main    a relayed name, `direct_egress: deny`, a credential with a marker, Squid's rules,
#                the Web UI with the relay misconfigured
set -euo pipefail

IMAGE=${IMAGE:-sekimore-gw:local}
OUT=${1:-$(mktemp -d)}
N=${SUBNET_OCTET:-78}
LAN=10.241.$N
WAN=10.242.$N
EXT=10.243.$N
GW_LAN=$LAN.2
GW_WAN=$WAN.2
MARKER=MARKER-pw-7f3a9c
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
mkdir -p "$OUT"
echo "results in $OUT"

cleanup() {
    docker rm -f "$1-gw" "$1-client" "$1-web" >/dev/null 2>&1 || true
    docker network rm "${1}_internal-net" "${1}_internet" >/dev/null 2>&1 || true
}

dns() {
    docker exec -i "$1-client" python - "$GW_LAN" "${@:2}" <<'PY'
import sys
import dns.message, dns.query, dns.rcode
for spec in sys.argv[2:]:
    name, kind = spec.split("/")
    try:
        r = dns.query.udp(dns.message.make_query(name, kind), sys.argv[1], timeout=1)
        print(spec, dns.rcode.to_text(r.rcode()), sorted(str(x) for rr in r.answer for x in rr))
    except Exception as e:
        print(spec, "no answer:", type(e).__name__)
PY
}

# networks, a target (web, at a non-Docker address), the gateway (created, not started), a client
setup() {
    local p=$1 config=$2
    cleanup "$p"
    docker network create --subnet "$LAN.0/24" --gateway "$LAN.1" "${p}_internal-net" >/dev/null
    docker network create --subnet "$WAN.0/24" --gateway "$WAN.1" "${p}_internet" >/dev/null
    docker run -d --name "$p-web" --cap-add NET_ADMIN --network "${p}_internet" --ip "$WAN.10" \
        --entrypoint sh "$IMAGE" -c "ip addr add $EXT.10/32 dev eth0 && exec python -m http.server 80" >/dev/null
    docker create --name "$p-gw" --privileged --sysctl net.ipv4.ip_forward=1 \
        --add-host "web:$EXT.10" --add-host "forge.example:$EXT.12" --add-host "proxy.example:$EXT.13" \
        -e "PROJECT_NAME=$p" -v /var/run/docker.sock:/var/run/docker.sock:ro \
        --network "${p}_internal-net" --ip "$GW_LAN" "$IMAGE" >/dev/null
    docker network connect --ip "$GW_WAN" "${p}_internet" "$p-gw"
    printf '%s\n' "$config" >"$OUT/$p.config.yml"
    docker cp "$OUT/$p.config.yml" "$p-gw:/etc/sekimore/config.yml"
    docker cp "$ROOT/relay/templates/devcontainer/.devcontainer/config/squid/." "$p-gw:/etc/squid/templates/"
    docker run -d --name "$p-client" --cap-add NET_ADMIN --network "${p}_internal-net" \
        --ip "$LAN.20" --entrypoint sleep "$IMAGE" infinity >/dev/null
    docker exec "$p-client" ip route add "$EXT.0/24" via "$GW_LAN"
}

# `iptables-legacy` that does $2 for `-P FORWARD DROP`, first on PATH (/usr/local/sbin)
wrap_iptables() {
    printf '#!/bin/sh\ncase "$*" in "-P FORWARD DROP") %s ;; esac\nexec /usr/sbin/iptables-legacy "$@"\n' "$2" >"$OUT/iptables-legacy"
    chmod +x "$OUT/iptables-legacy"
    docker cp "$OUT/iptables-legacy" "$1-gw:/usr/local/sbin/iptables-legacy"
}

BASE="allow_domains: [web]
resolve_allow_cidrs: [$EXT.0/24]
proxy:
  enabled: true
network:
  lan_subnets: [$LAN.0/24]
  host_enforcement: false"

# ---- S1: no DNS answer before the default deny --------------------------------------------------
p=prop-s1slow
setup "$p" "$BASE"
wrap_iptables "$p" "sleep 6"
docker start "$p-gw" >/dev/null
{
    unanswered=0
    for _ in $(seq 1 120); do
        if dns "$p" web/A | grep -q NOERROR; then
            echo "first DNS answer after $unanswered unanswered probes (1 s timeout each)"
            echo "the gateway's FORWARD policy at that moment: $(docker exec "$p-gw" /usr/sbin/iptables-legacy -S FORWARD | head -1)"
            echo "the INPUT policy: $(docker exec "$p-gw" /usr/sbin/iptables-legacy -S INPUT | head -1)"
            break
        fi
        unanswered=$((unanswered + 1))
    done
    echo "order in the log:"
    docker logs "$p-gw" 2>&1 | grep -E "Initializing firewall|Firewall initialized|DNS server started" | sed -E 's/^\[[^]]*\] *//'
} >"$OUT/s1-slow.out"
cleanup "$p"

p=prop-s1fail
setup "$p" "$BASE"
wrap_iptables "$p" "echo 'iptables: Permission denied (test).' >&2; exit 1"
docker start "$p-gw" >/dev/null
{
    answered=0
    for _ in $(seq 1 20); do
        dns "$p" web/A | grep -q NOERROR && answered=$((answered + 1))
        [ "$(docker inspect -f '{{.State.Running}}' "$p-gw")" = true ] || break
    done
    echo "DNS answers: $answered"
    echo "container: $(docker inspect -f 'running={{.State.Running}} exit={{.State.ExitCode}}' "$p-gw")"
    docker logs "$p-gw" 2>&1 | grep -E "Required firewall command failed|Initialization failed|default deny|exited" | sed -E 's/^\[[^]]*\] *//'
} >"$OUT/s1-fail.out"
cleanup "$p"

# ---- S2, S4, S5, S6, S9 ----------------------------------------------------------------------
p=prop-main
setup "$p" "allow_domains: [web, forge.example]
block_domains: [blocked.example]
resolve_allow_cidrs: [$EXT.0/24]
domain_handlers:
  forge.example: {handler: github}
relay:
  project: {name: demo, repos: []}
proxy:
  enabled: true
  upstream_proxy: proxy.example:3128
  upstream_proxy_username: marker-user
  upstream_proxy_password: $MARKER
  direct_egress: deny
network:
  lan_subnets: [$LAN.0/24]
  host_enforcement: false"
docker start "$p-gw" >/dev/null
for _ in $(seq 1 60); do dns "$p" web/A | grep -q NOERROR && break; sleep 1; done
sleep 3
{
    echo "== S2: a relayed name"
    dns "$p" forge.example/A forge.example/AAAA
    echo "(the gateway's internal address is $GW_LAN)"
    echo "ipset sets: $(docker exec "$p-gw" ipset list -n | tr '\n' ' ')"
    docker logs "$p-gw" 2>&1 | grep -E "forge.example" | sed -E 's/^\[[^]]*\] *//' | sort -u

    echo "== S4: direct_egress: deny"
    dns "$p" web/A
    echo "ipset sets: $(docker exec "$p-gw" ipset list -n | tr '\n' ' ')"
    docker exec "$p-client" python -c '
import socket, sys
try:
    socket.create_connection((sys.argv[1], 80), timeout=3); print("direct connection: connected")
except OSError as e:
    print("direct connection:", type(e).__name__)' "$EXT.10"

    echo "== S6: Squid's rules"
    docker exec "$p-gw" grep -nE "^http_access|^acl (relayed_domains|allowed_domains|denied_destinations|allowed_destinations)" /etc/squid/squid.conf | sed "s/$MARKER/<marker>/g"
    echo "the marker in squid.conf (where the credential belongs): $(docker exec "$p-gw" grep -c "$MARKER" /etc/squid/squid.conf)"

    echo "== S5: the Web UI shows no secret"
    docker exec -i "$p-client" python - "$GW_LAN" "$MARKER" <<'PY'
import sys, urllib.request
gw, marker = sys.argv[1], sys.argv[2]
paths = ["/", "/api/config", "/api/relay/config", "/api/relay/stats", "/api/relay/audit",
         "/api/relay/tokens", "/api/proxy-env", "/api/stats", "/api/logs?limit=500",
         "/api/proxy-logs", "/api/proxy-blocks", "/api/firewall-blocks", "/api/gateway-info",
         "/api/domains/allowed", "/api/domains/unique", "/api/cache-stats", "/api/blocked-ips"]
hits = 0
for path in paths:
    try:
        body = urllib.request.urlopen(f"http://{gw}:8080{path}", timeout=5).read().decode("utf-8", "replace")
    except Exception as e:
        body = str(e)
    found = body.count(marker)
    hits += found
    print(f"{path}: {len(body)} bytes, marker {found}")
print("marker in any response:", hits)
PY
    echo "marker in the gateway's log: $(docker logs "$p-gw" 2>&1 | grep -c "$MARKER" || true)"

    echo "== S9: the relay misconfigured; serve started again (as after a crash) runs the Web UI alone"
    docker exec "$p-gw" sed -i 's/repos: \[\]/repos: [{name: noslash}]/' /etc/sekimore/config.yml
    rc=0; docker exec "$p-gw" sekimore-relay needs-relay >/dev/null 2>&1 || rc=$?
    echo "needs-relay: rc=$rc"
    docker exec "$p-gw" pkill -f "sekimore-relay --config /etc/sekimore/config.yml serve" || true
    sleep 5
    rc=0; docker exec "$p-gw" sekimore-relay ready >/dev/null 2>&1 || rc=$?
    echo "ready: rc=$rc"
    docker logs "$p-gw" 2>&1 | grep -E "serving the Web UI only|serve exited" | sed -E 's/^\[[^]]*\] *//' | tail -2
    dns "$p" web/A
} >"$OUT/main.out" 2>&1
docker logs "$p-gw" >"$OUT/main.log" 2>&1 || true
cleanup "$p"
echo done
