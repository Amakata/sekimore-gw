#!/usr/bin/env bash
# A gateway started the way the project template starts it, and its Squid against real
# destinations (#558, #178, #557). Was tests/integration/test_template_gateway_squid.py and
# tests/integration/test_squid_real_destinations.py, which needed Python in the image; now the
# client and the listeners are busybox, and the gateway generates squid.conf itself.
#
#   IMAGE=sekimore-gw:local relay/tests/image/template-squid.sh
#
# The template's compose mounts `config/squid` as a directory at /etc/squid/templates, where the
# repository's own compose mounts one file at /etc/squid/squid.conf.template. A gateway that reads
# only the second path finds no template in a project made from the template, generates nothing,
# and leaves Squid on the distribution's configuration, which refuses every request (#558).
# A mocked Squid cannot show what `http_access` actually decides: #557 was a config that read right
# and served every name at an allowed address (#178: an allowed name is not an allowed
# destination).
#
# As the template's compose has it, less `pid: host` (`network.host_enforcement: false`). The
# mounts are copied in: the Docker daemon may not see this filesystem. Networks LAN/WAN from
# TEMPLATE_SQUID_SUBNETS (default 10.231.8.0/24,10.232.8.0/24); every container and network is
# named tsq-* and removed afterwards, also on failure. Prints one line per check and exits 1 if
# any failed.
set -euo pipefail

IMAGE=${IMAGE:-sekimore-gw:local}
BUSYBOX=busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
IFS=, read -r LAN WAN <<<"${TEMPLATE_SQUID_SUBNETS:-10.231.8.0/24,10.232.8.0/24}"
LAN_P=${LAN%.*}
WAN_P=${WAN%.*}
GW_LAN=$LAN_P.2
GW_WAN=$WAN_P.2
CLIENT=$LAN_P.20
INSIDE=$WAN_P.10   # inside the exception (the lower /25 of WAN)
OUTSIDE=$WAN_P.200 # outside it: an allowed name pointed at a denied range
EXCEPTION=$WAN_P.0/25
P=tsq
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
TEMPLATE_CONFIG=$ROOT/relay/templates/devcontainer/.devcontainer/config

ALLOWED=allowed.squid-test.example
NOT_ALLOWED=files.squid-test.example
ALLOWED_BUT_DENIED=denied.squid-test.example

cleanup() {
    docker rm -f "$P-gw" "$P-client" "$P-inside" "$P-outside" >/dev/null 2>&1 || true
    docker network rm "${P}_internal-net" "${P}_internet" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fails=0
check() { # check NAME CONDITION-RESULT(0/1) DETAIL
    if [ "$2" = 0 ]; then echo "ok    $1"; else echo "FAIL  $1: $3"; fails=$((fails + 1)); fi
}

# The status Squid answers `url` with, asked from the client through the gateway's Squid; 0 when
# no HTTP answer came back.
status() {
    local out code
    # wget exits non-zero on a 4xx: its output is what counts
    out=$(docker exec -e "http_proxy=http://$GW_LAN:3128" "$P-client" wget -S -q -T 5 -O /dev/null "$1" 2>&1 || true)
    code=$(sed -n 's/^ *HTTP\/1\.[01] \([0-9][0-9][0-9]\).*/\1/p' <<<"$out" | head -1)
    echo "${code:-0}"
}

listener() { # listener NAME IP ALIAS...
    local name=$1 ip=$2
    shift 2
    local aliases=()
    for a in "$@"; do aliases+=(--network-alias "$a"); done
    docker run -d --name "$name" --network "${P}_internet" --ip "$ip" "${aliases[@]}" \
        --entrypoint sh "$BUSYBOX" -c 'mkdir -p /www && echo ok >/www/index.html && exec httpd -f -p 80 -h /www' >/dev/null
}

cleanup
tmp=$(mktemp -d)
cat >"$tmp/config.yml" <<EOF
name: template-squid
allow_domains: [web, $ALLOWED, $ALLOWED_BUT_DENIED]
resolve_allow_cidrs: [$EXCEPTION]
resolve_deny_cidrs: [10.0.0.0/8, 169.254.169.254/32]
proxy:
  enabled: true
network:
  lan_subnets: [$LAN]
  host_enforcement: false
EOF

# #793: the gateway runs only a configuration approved on the host, from its database. A test
# approves the file it means: a database with it as version 1 (the signature is checked by sgw on
# the host, never by the gateway), put in the created gateway's /data
seed_config() {
    local gw=$1 file=$2 d
    d=$(mktemp -d)
    docker run --rm -i --user "$(id -u):$(id -g)" -v "$d:/data" --entrypoint sekimore-relay "$IMAGE" \
        config-approvals add --version 1 --sha256 "$(sha256sum <"$file" | cut -d' ' -f1)" \
        --mac "$(printf '0%.0s' $(seq 64))" --by test --project "$gw" --audit /data/audit.jsonl <"$file" >/dev/null
    docker cp "$d/security_gateway.db" "$gw:/data/security_gateway.db"
    rm -rf "$d"
}

docker network create --subnet "$LAN" "${P}_internal-net" >/dev/null
docker network create --subnet "$WAN" "${P}_internet" >/dev/null
listener "$P-inside" "$INSIDE" web "$ALLOWED" "$NOT_ALLOWED"
listener "$P-outside" "$OUTSIDE" "$ALLOWED_BUT_DENIED"
# ./config is /etc/sekimore and ./config/squid is /etc/squid/templates; nothing is at
# /etc/squid/squid.conf.template
docker create --name "$P-gw" --privileged --sysctl net.ipv4.ip_forward=1 \
    -e "PROJECT_NAME=$P" -e INTERNAL_NETWORK_NAME=internal-net -e INTERNET_NETWORK_NAME=internet \
    -v /var/run/docker.sock:/var/run/docker.sock:ro \
    --network "${P}_internal-net" --ip "$GW_LAN" "$IMAGE" >/dev/null
docker network connect --ip "$GW_WAN" "${P}_internet" "$P-gw"
docker cp "$tmp/config.yml" "$P-gw:/etc/sekimore/config.yml"
seed_config "$P-gw" "$tmp/config.yml"
docker cp "$TEMPLATE_CONFIG/squid" "$P-gw:/etc/sekimore/squid"
docker cp "$TEMPLATE_CONFIG/squid" "$P-gw:/etc/squid/templates"
docker start "$P-gw" >/dev/null
docker run -d --name "$P-client" --network "${P}_internal-net" --ip "$CLIENT" \
    --entrypoint sleep "$BUSYBOX" infinity >/dev/null
rm -rf "$tmp"

logs() { docker logs "$P-gw" 2>&1; }
for _ in $(seq 1 90); do
    logs | grep -qE "Squid config generated|Template not found" && break
    sleep 1
done
for _ in $(seq 1 30); do # Squid's start after the config is written
    [ "$(status "http://web/")" = 200 ] && break
    sleep 1
done

# ---- the template's mounts (#558) ---------------------------------------------------------------
l=$(logs)
r=0; grep -q "Template not found" <<<"$l" && r=1
check "the template the directory mount provides is found" $r "$(grep "Template not found" <<<"$l" | head -1)"
r=0; grep -q "Squid config generated" <<<"$l" || r=1
check "the Squid config is generated" $r "no 'Squid config generated' in the log"
conf=$(docker exec "$P-gw" cat /etc/squid/squid.conf)
r=0; grep -qE "^acl allowed_domains dstdomain( .*)? web( |$)" <<<"$conf" || r=1
check "squid.conf allows the allow list" $r "$(grep '^acl allowed_domains' <<<"$conf")"
r=0; grep -qx "http_access allow allowed_domains" <<<"$conf" || r=1
check "squid.conf has 'http_access allow allowed_domains'" $r "missing"
# `sgw verify` (squid_generated) decides from /api/config, as dev sees it
api=$(docker exec "$P-client" wget -q -T 5 -O- "http://$GW_LAN:8080/api/config" 2>&1 || true)
r=0; grep -qE '"proxy":\{[^}]*"enabled":true' <<<"$api" || r=1
check "/api/config: proxy enabled" $r "${api:0:200}"
r=0; grep -qF 'http_access allow allowed_domains\n' <<<"$api" || r=1
check "/api/config: the generated config_text" $r "no 'http_access allow allowed_domains' line in config_text"

# ---- what Squid decides (#178, #557) ------------------------------------------------------------
expect() { # expect WHAT URL STATUS
    local got
    got=$(status "$2")
    r=0; [ "$got" = "$3" ] || r=1
    check "$1: $2 -> $3" $r "got $got"
}
expect "an allowed name is served (the distribution's config refuses it)" "http://web/" 200
expect "an allowed name in the allowed range passes" "http://$ALLOWED/" 200
expect "a name outside the allow list in the allowed range is refused (#557)" "http://$NOT_ALLOWED/" 403
expect "an address literal in the allowed range is refused (#557)" "http://$INSIDE/" 403
expect "an allowed name resolving into a denied range is refused (#178)" "http://$ALLOWED_BUT_DENIED/" 403

# ---- a request writes no log line of its own (#597) ---------------------------------------------
# The proxy follower ends a line at a lone CR (as Python's universal newlines did). Squid ends the
# URL at a CR and the request line at an LF, so neither reaches access.log from a request, and a
# client cannot add a row for a request that never happened. A Squid that starts to log them
# raw fails here.
FORGED="1700000000.000      0 192.0.2.99 TCP_MISS/200 1 GET http://forged.squid-test.example/ - HIER_DIRECT/192.0.2.1 text/html"
raw() { # raw REQUEST: sent to Squid as written, \r and \n as the bytes
    docker exec "$P-client" sh -c 'printf "%b" "$1" | nc -w 3 "$2" 3128 >/dev/null 2>&1' _ "$1" "$GW_LAN" || true
}
raw "GET http://web/line-end-cr\r$FORGED HTTP/1.1\r\nHost: web\r\n\r\n"
raw "GET http://web/line-end-lf\n$FORGED HTTP/1.1\r\nHost: web\r\n\r\n"
raw "CONNECT web:443\r$FORGED HTTP/1.1\r\n\r\n"
proxy_logs=
for _ in $(seq 1 20); do # the follower's rows
    proxy_logs=$(docker exec "$P-client" wget -q -T 5 -O- "http://$GW_LAN:8080/api/proxy-logs?limit=1000" 2>&1 || true)
    grep -q "line-end-cr" <<<"$proxy_logs" && grep -q "line-end-lf" <<<"$proxy_logs" && break
    sleep 1
done
access_log=$(docker exec "$P-gw" cat /var/log/squid/access.log | od -An -c)
r=0; grep -qF '\r' <<<"$access_log" && r=1
check "access.log holds no CR from a request" $r "$(grep -F '\r' <<<"$access_log" | head -3)"
r=0; grep -q "line-end-cr" <<<"$proxy_logs" && grep -q "line-end-lf" <<<"$proxy_logs" || r=1
check "the requests carrying CR and LF are rows" $r "${proxy_logs:0:300}"
r=0; grep -qF '"src_ip":"192.0.2.99"' <<<"$proxy_logs" && r=1
check "no row for the request written after the CR or LF" $r "$(grep -oF '"src_ip":"192.0.2.99"' <<<"$proxy_logs" | head -1)"

# ---- a URL holding U+00A0 is recorded whole (#607) ----------------------------------------------
# Squid writes a U+00A0 from a request's path raw (NEL, U+2028, U+3000 and the rest of Unicode's
# whitespace it percent-encodes). The follower splits a line only at the ASCII space between its
# fields, so the row holds the whole URL; one that splits at Unicode's whitespace records
# `http://web/nbsp-a` and drops the rest. A Squid that starts to encode it fails the first check.
raw "GET http://web/nbsp-a\0302\0240-\0302\0240nbsp-tail HTTP/1.1\r\nHost: web\r\n\r\n"
nbsp=$(printf 'nbsp-a\302\240-\302\240nbsp-tail')
nbsp_json='nbsp-a\u00a0-\u00a0nbsp-tail'
for _ in $(seq 1 20); do
    proxy_logs=$(docker exec "$P-client" wget -q -T 5 -O- "http://$GW_LAN:8080/api/proxy-logs?limit=1000" 2>&1 || true)
    grep -q "nbsp-a" <<<"$proxy_logs" && break
    sleep 1
done
r=0; docker exec "$P-gw" cat /var/log/squid/access.log | grep -qF "http://web/$nbsp " || r=1
check "access.log holds the U+00A0 of a request's path raw" $r "$(docker exec "$P-gw" grep -a nbsp-a /var/log/squid/access.log | od -An -c | head -3)"
r=0; grep -qF "\"http://web/$nbsp\"" <<<"$proxy_logs" || grep -qF "\"http://web/$nbsp_json\"" <<<"$proxy_logs" || r=1
check "the row of a URL holding U+00A0 has the whole URL" $r "$(grep -o '"domain":"[^"]*nbsp-a[^"]*"' <<<"$proxy_logs" | head -1)"

if [ "$fails" -gt 0 ]; then
    echo "--- the gateway's log"
    logs | tail -40
    echo "template-squid.sh: $fails failed"
    exit 1
fi
echo "template-squid.sh: ok"
