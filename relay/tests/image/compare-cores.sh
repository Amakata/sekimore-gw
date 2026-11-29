#!/usr/bin/env bash
# The whole gateway, both cores, compared in containers (0.3.0 plan, "α6"; Issue #547).
#
# Starts the image twice, one after the other, from the same neutral config.yml, on the same
# networks and addresses: once with the Rust core (SEKIMORE_CORE unset) and once with the Python
# core (SEKIMORE_CORE=python). Drives both with the same script from a client container on the
# internal network: DNS queries, an allowed and a blocked connection, requests through Squid, a
# reload, saves while the reload window is frozen and while it is open (in place and by rename),
# the `docker exec` commands `sgw` runs, and `docker stop` with traffic still flowing. After each
# step it records `iptables-legacy -S` (filter and nat), `ipset list` (without ipset's random
# initval), `squid.conf`, the database rows, and the Web UI's JSON; then it prints the differences.
#
#   IMAGE=sekimore-gw:local relay/tests/image/compare-cores.sh [out-dir]
#
# Needs a Docker daemon that allows privileged containers, and nothing else: the client and the
# two targets run the same image. No `pid: host` (network.host_enforcement is off). The networks
# are 10.231.N.0/24 (internal) and 10.232.N.0/24 (internet), N = $SUBNET_OCTET (77); every
# container and network it creates is named cmp-<core>-* and removed at the end of its run.
#
# Exit status 0 when the only differences are the expected ones (listed in EXPECTED below), 1
# otherwise. The first difference expected by design: a save by rename while the window is open is
# applied by the Rust core and not by the Python one (difference ledger O1).
set -euo pipefail

IMAGE=${IMAGE:-sekimore-gw:local}
OUT=${1:-$(mktemp -d)}
N=${SUBNET_OCTET:-77}
LAN=10.231.$N
WAN=10.232.$N
GW_LAN=$LAN.2
GW_WAN=$WAN.2
# The targets: containers on the internet network, reached at addresses Docker does not manage
# (10.233.N.x, a secondary address on each), because Docker drops traffic routed to a container's
# own address from another bridge. The gateway knows them by name from /etc/hosts (--add-host),
# and routes to them through their Docker address.
EXT=10.233.$N
WEB=$EXT.10
FILES=$EXT.11
WEB_DOCKER=$WAN.10
FILES_DOCKER=$WAN.11
CLIENT=$LAN.20
DB=/data/security_gateway.db
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
CORES=${CORES:-rust python}

mkdir -p "$OUT"
echo "results in $OUT"

config() { # the allow list; padded to one length, see save_in_place
    local raw n
    raw=$(raw_config "$1")
    n=$((600 - ${#raw} - 4))
    printf '%s\n# %s\n' "$raw" "$(printf '%*s' "$n" '' | tr ' ' .)"
}

raw_config() {
    cat <<EOF
name: compare
allow_domains: [$1]
block_domains: [blocked.example]
resolve_allow_cidrs: [$EXT.0/24]
proxy:
  enabled: true
network:
  lan_subnets: [$LAN.0/24]
  host_enforcement: false
reload: auto
EOF
}

cleanup() {
    local p=$1
    docker rm -f "$p-gw" "$p-client" "$p-web" "$p-files" >/dev/null 2>&1 || true
    docker network rm "${p}_internal-net" "${p}_internet" >/dev/null 2>&1 || true
}

# DNS queries from the client, to the gateway: rcode and answers, one line each
dns() {
    docker exec -i "$1-client" python - "$GW_LAN" "${@:2}" <<'PY'
import sys
import dns.message, dns.query, dns.rcode, dns.rdatatype
gw = sys.argv[1]
for spec in sys.argv[2:]:
    name, kind = spec.split("/")
    try:
        r = dns.query.udp(dns.message.make_query(name, kind), gw, timeout=3)
    except Exception as e:
        print(spec, "no answer:", type(e).__name__)
        continue
    answers = sorted(
        f"{rr.ttl} {dns.rdatatype.to_text(rr.rdtype)} {' '.join(sorted(map(str, rr)))}"
        for rr in r.answer
    )
    print(spec, dns.rcode.to_text(r.rcode()), answers)
PY
}

# A TCP connection from the client: connected / refused / timed out
connect() {
    docker exec "$1-client" python -c '
import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3).close()
    print(sys.argv[1], sys.argv[2], "connected")
except OSError as e:
    print(sys.argv[1], sys.argv[2], type(e).__name__)
' "$2" "$3"
}

# An HTTP request through Squid: the status, or the error
proxied() {
    docker exec "$1-client" python -c '
import sys, urllib.request, urllib.error
o = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://{sys.argv[1]}:3128"}))
try:
    print(sys.argv[2], o.open(sys.argv[2], timeout=5).status)
except urllib.error.HTTPError as e:
    print(sys.argv[2], e.code)
except Exception as e:
    print(sys.argv[2], type(e).__name__)
' "$GW_LAN" "$2"
}

# What the gateway holds now, into $2/<label>.*. Docker numbers the interfaces in either order from
# one start to the next, so they are written as <lan> and <wan>.
snap() {
    local p=$1 dir=$2 label=$3 lan wan
    lan=$(docker exec "$p-gw" ip -o -4 addr show | awk -v ip="$GW_LAN/" 'index($4, ip) == 1 {print $2}')
    wan=$(docker exec "$p-gw" ip -o -4 addr show | awk -v ip="$GW_WAN/" 'index($4, ip) == 1 {print $2}')
    local ifs="s/\b$lan\b/<lan>/g; s/\b$wan\b/<wan>/g"
    docker exec "$p-gw" iptables-legacy -S | sed -E "$ifs" >"$dir/$label.filter"
    docker exec "$p-gw" iptables-legacy -t nat -S | sed -E "$ifs" >"$dir/$label.nat"
    docker exec "$p-gw" ipset list | sed -E 's/ initval 0x[0-9a-f]+//; /^Size in memory:/d' >"$dir/$label.ipset"
    docker exec "$p-gw" sh -c 'cat /etc/squid/squid.conf 2>/dev/null || echo "(no squid.conf)"' >"$dir/$label.squid"
    docker exec -i "$p-gw" python - "$DB" >"$dir/$label.rows" <<'PY'
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
for table in ("dns_queries", "firewall_blocks", "proxy_logs"):
    try:
        cur = c.execute(f"SELECT * FROM {table}")
    except sqlite3.Error as e:
        print(table, "-", e)
        continue
    cols = [d[0] for d in cur.description]
    keep = [i for i, n in enumerate(cols) if n not in ("timestamp", "id")]
    rows = sorted(repr(tuple(r[i] for i in keep)) for r in cur.fetchall())
    print(table, [cols[i] for i in keep])
    for r in rows:
        print("  ", r)
PY
    docker exec -i "$p-gw" python - >"$dir/$label.webui" <<'PY'
import json, urllib.request
TIME = {"timestamp", "time", "uptime", "uptime_seconds", "started_at", "generated_at", "last_seen",
        "first_seen", "hostname", "container_id", "duration"}
import re
COUNTERS = re.compile(r"^(\s*)\d+[KMG]?\s+\d+[KMG]?(\s)", re.M)
def clean(v):
    if isinstance(v, dict):
        return {k: clean(x) for k, x in sorted(v.items()) if k not in TIME}
    if isinstance(v, list):
        return [clean(x) for x in v]
    if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 1.5e9:
        return "<t>"  # a time
    if isinstance(v, str):
        # iptables -L -v: the packet and byte counters
        v = COUNTERS.sub(r"\1<n> <n>\2", v)
        return re.sub(r"\d+ packets, \d+[KMG]? bytes", "<n> packets, <n> bytes", v)
    return v
for path in ("/api/config", "/api/stats", "/api/domains/allowed", "/api/domains/blocked",
             "/api/domains/unique", "/api/blocked-ips", "/api/firewall-blocks", "/api/proxy-logs",
             "/api/proxy-blocks", "/api/proxy-env", "/api/cache-stats", "/api/logs?limit=200"):
    try:
        body = json.load(urllib.request.urlopen(f"http://127.0.0.1:8080{path}", timeout=5))
        print(path, json.dumps(clean(body), sort_keys=True))
    except Exception as e:
        print(path, "error:", e)
PY
    sed -i -E "$ifs" "$dir/$label.webui"
}

# An in-place save in one write, without truncating first: every config is padded to the same
# length. `cat >` truncates, then writes, and the Python core's file watcher can read the file in
# between (empty) and apply that (difference ledger O14); this comparison is about the cores, not
# about that race.
save_in_place() { docker exec -i "$1-gw" dd of=/etc/sekimore/config.yml conv=notrunc bs=4096 status=none; }
save_by_rename() {
    docker exec -i "$1-gw" sh -c 'cat > /etc/sekimore/.config.yml.new && mv /etc/sekimore/.config.yml.new /etc/sekimore/config.yml'
}

core_pid() { docker exec "$1-gw" pgrep -f "sekimore-relay -v --config /etc/sekimore/config.yml gateway --core"; }
squids() { docker exec "$1-gw" sh -c 'pgrep -x squid | sort | tr "\n" " "'; }

# What the Rust core adds and the Python one cannot show the same way (written to
# 10-rust-only.out, not compared): the core restarted after a kill (no second Squid, none on the old
# configuration), the tables after its cleanup on SIGTERM, the core apart from serve (S8), one
# process touching the firewall (S3).
rust_only() {
    local p=$1 dir=$2
    {
        echo "== S3: the processes"
        docker exec "$p-gw" sh -c 'ps -eo pid,args | grep -E "src.main|sekimore-relay|squid -N" | grep -v grep | sed -E "s/^ *[0-9]+ //" | sort'
        echo "threads of the core: $(docker exec "$p-gw" sh -c "cat /proc/$(core_pid "$p")/task/*/comm | sort | uniq -c | tr -s ' ' | tr '\n' ';'")"

        echo "== S8: serve killed, DNS still answers"
        docker exec "$p-gw" pkill -f "sekimore-relay --config /etc/sekimore/config.yml serve" || true
        dns "$p" files/A
        echo "the core's open files under /data/relay: $(docker exec "$p-gw" sh -c "ls -l /proc/$(core_pid "$p")/fd 2>/dev/null | grep -c /data/relay" || true)"

        echo "== item 2: the core killed (no cleanup), config.yml changed meanwhile"
        local before
        before=$(squids "$p")
        echo "Squid before: $before"
        docker exec "$p-gw" kill -KILL "$(core_pid "$p")"
        config "files, restarted.example" | save_in_place "$p"
        for _ in $(seq 1 40); do
            sleep 0.5
            [ -n "$(core_pid "$p" 2>/dev/null)" ] && dns "$p" files/A 2>/dev/null | grep -q NOERROR && break
        done
        sleep 3
        local after
        after=$(squids "$p")
        echo "Squid after: $after"
        echo "a Squid from before still running: $(for x in $before; do case " $after " in *" $x "*) echo "$x";; esac; done)"
        echo "Squid processes now: $(echo "$after" | wc -w)"
        echo "squid.conf names the new entry: $(docker exec "$p-gw" grep -c 'dstdomain restarted.example' /etc/squid/squid.conf)"
        echo "squid.conf written before the running Squid started: $(docker exec "$p-gw" sh -c 'p=$(pgrep -x squid | head -1); [ /etc/squid/squid.conf -ot /proc/$p ] && echo yes || echo no')"
        docker logs "$p-gw" 2>&1 | grep -E "^\[gateway\]" | sed -E 's/pid [0-9 ]+/pid N/'

        echo "== SIGTERM to the core: the tables after its cleanup (before the loop starts it again)"
        local pid
        pid=$(core_pid "$p")
        docker exec "$p-gw" kill -TERM "$pid"
        for _ in $(seq 1 50); do
            docker exec "$p-gw" test -d "/proc/$pid" || break
            sleep 0.1
        done
        docker exec "$p-gw" iptables-legacy -S
        docker exec "$p-gw" iptables-legacy -t nat -S
        echo "ipset: $(docker exec "$p-gw" ipset list -n | tr '\n' ' ')"
        echo "Squid: $(squids "$p")"
        for _ in $(seq 1 40); do
            sleep 0.5
            dns "$p" files/A 2>/dev/null | grep -q NOERROR && break
        done
        echo "back: $(dns "$p" files/A)"
    } >"$dir/10-rust-only.out" 2>&1
}

run() {
    local core=$1 p="cmp-$1" dir="$OUT/$1"
    mkdir -p "$dir"
    cleanup "$p"
    docker network create --subnet "$LAN.0/24" --gateway "$LAN.1" "${p}_internal-net" >/dev/null
    docker network create --subnet "$WAN.0/24" --gateway "$WAN.1" "${p}_internet" >/dev/null
    for t in web:$WEB_DOCKER:$WEB files:$FILES_DOCKER:$FILES; do
        IFS=: read -r name docker_ip ext_ip <<<"$t"
        docker run -d --name "$p-$name" --cap-add NET_ADMIN --network "${p}_internet" \
            --ip "$docker_ip" --entrypoint sh "$IMAGE" \
            -c "ip addr add $ext_ip/32 dev eth0 && exec python -m http.server 80" >/dev/null
    done
    local env=()
    [ "$core" = python ] && env=(-e SEKIMORE_CORE=python)
    docker create --name "$p-gw" --privileged --sysctl net.ipv4.ip_forward=1 \
        --add-host "web:$WEB" --add-host "files:$FILES" \
        -e "PROJECT_NAME=$p" "${env[@]}" -v /var/run/docker.sock:/var/run/docker.sock:ro \
        --network "${p}_internal-net" --ip "$GW_LAN" "$IMAGE" >/dev/null
    docker network connect --ip "$GW_WAN" "${p}_internet" "$p-gw"
    config "web" >"$dir/config.yml"
    docker cp "$dir/config.yml" "$p-gw:/etc/sekimore/config.yml"
    # Squid's template where the project template's compose mounts it (the gateway reads it from
    # there when /etc/squid/squid.conf.template is absent: #558)
    docker exec "$p-web" true # (the targets are up)
    docker cp "$ROOT/relay/templates/devcontainer/.devcontainer/config/squid/." "$p-gw:/etc/squid/templates/"
    docker start "$p-gw" >/dev/null
    docker exec "$p-gw" ip route add "$WEB/32" via "$WEB_DOCKER"
    docker exec "$p-gw" ip route add "$FILES/32" via "$FILES_DOCKER"
    docker run -d --name "$p-client" --cap-add NET_ADMIN --network "${p}_internal-net" \
        --ip "$CLIENT" --entrypoint sleep "$IMAGE" infinity >/dev/null
    docker exec "$p-client" ip route add "$EXT.0/24" via "$GW_LAN"

    for _ in $(seq 1 60); do
        dns "$p" web/A 2>/dev/null | grep -q NOERROR && break
        sleep 1
    done
    sleep 3 # the seeding, the followers
    snap "$p" "$dir" 01-start

    {
        dns "$p" web/A web/AAAA files/A blocked.example/A nothing.invalid/A web/MX
        connect "$p" "$WEB" 80
        connect "$p" "$FILES" 80
        proxied "$p" http://web/
        proxied "$p" http://files/
    } >"$dir/02-traffic.out"
    sleep 6 # ulogd and Squid's access log, into the database
    snap "$p" "$dir" 02-traffic

    config "web, files" | save_in_place "$p"
    sleep 4
    { dns "$p" files/A; connect "$p" "$FILES" 80; proxied "$p" http://files/; } >"$dir/03-reload.out"
    sleep 6
    snap "$p" "$dir" 03-reload

    # S7: with the window frozen, no save is applied, however it is written
    docker exec "$p-gw" sekimore-relay maint reload-freeze >"$dir/04-freeze.out" 2>&1
    config "files" | save_by_rename "$p"
    sleep 4
    snap "$p" "$dir" 04-frozen-rename
    config "files, frozen.example" | save_in_place "$p"
    sleep 4
    snap "$p" "$dir" 05-frozen-in-place

    # the window open again: a save by rename (Rust applies it, Python does not: ledger O1), then
    # one in place (both apply it)
    docker exec "$p-gw" sekimore-relay maint reload-follow 10m >"$dir/06-follow.out" 2>&1
    config "files" | save_by_rename "$p"
    sleep 4
    snap "$p" "$dir" 06-open-rename
    config "files, open.example" | save_in_place "$p"
    sleep 4
    snap "$p" "$dir" 07-open-in-place

    [ "$core" = rust ] && rust_only "$p" "$dir"

    # what `sgw` (current and older) runs in the gateway
    {
        local probe="import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/config', timeout=3)"
        while IFS='|' read -r -a cmd; do
            echo "\$ ${cmd[*]}"
            local rc=0 got
            got=$(docker exec "$p-gw" "${cmd[@]}" 2>&1) || rc=$?
            echo "$got" | sed -E 's/[0-9]+(\.[0-9]+)? ?(KB|MB|KiB|MiB|B|bytes)/<size>/g; s/[0-9]{10}\.[0-9]+/<t>/g'
            echo "rc=$rc"
        done <<EOF
sekimore-relay|ready
python|-c|$probe
sekimore-relay|maint|db-stats|--json
python|-m|src.maint|db-stats|--json
sekimore-relay|maint|reload-status
python|-m|src.maint|reload-status
sekimore-relay|config
sekimore-relay|store-status
sekimore-relay|needs-relay
EOF
        echo "\$ sgw verify: squid_generated (/api/config from the client)"
        docker exec -i "$p-client" python - "$GW_LAN" <<'PY'
import json, sys, urllib.request
c = json.load(urllib.request.urlopen(f"http://{sys.argv[1]}:8080/api/config", timeout=5))
text = (c.get("squid") or {}).get("config_text") or ""
enabled = (c.get("proxy") or {}).get("enabled")
print("proxy.enabled", enabled, "generated", "http_access allow allowed_domains" in text)
PY
        echo "\$ sh -c cat config.yml"
        docker exec "$p-gw" sh -c 'f="${SEKIMORE_CONFIG_PATH:-/etc/sekimore/config.yml}"; [ -e "$f" ] || exit 0; cat "$f"'
        echo "\$ processes"
        docker exec "$p-gw" sh -c 'ps -eo args | grep -E "src.main|sekimore-relay|squid|ulogd" | grep -v grep | sed -E "s/ +$//" | sort'
    } >"$dir/08-sgw.out" 2>&1

    docker logs "$p-gw" >"$dir/gateway.log" 2>&1 || true

    # docker stop with a connection attempted every 0.2 s: how long it takes, and whether anything
    # was forwarded once the stop began
    docker exec -d "$p-client" sh -c "while true; do python -c 'import socket;socket.create_connection((\"$FILES\",80),timeout=0.5).close()' 2>/dev/null && date +%s.%N >>/tmp/ok; sleep 0.2; done"
    sleep 1
    local t0 t1
    t0=$(date +%s.%N)
    docker stop "$p-gw" >/dev/null
    t1=$(date +%s.%N)
    sleep 1
    {
        echo "docker stop took $(awk "BEGIN { printf \"%.0f\", $t1 - $t0 }")s"
        echo "connections that succeeded after the stop began: $(docker exec "$p-client" sh -c "awk -v t=$t0 '\$1 > t' /tmp/ok 2>/dev/null | wc -l")"
    } >"$dir/09-stop.out"
    docker logs "$p-gw" >"$dir/gateway.log" 2>&1 || true
    [ -n "${KEEP:-}" ] || cleanup "$p"
    echo "$core: done"
}

for core in $CORES; do run "$core"; done
[ "$CORES" = "rust python" ] || exit 0

# What is expected to differ, by file: the Rust core applies a save by rename (ledger O1), stops
# faster and forwards nothing during the stop (O5), and starts a different process tree.
EXPECTED="06-open-rename 08-sgw.out 09-stop.out gateway.log 10-rust-only.out"
status=0
for f in "$OUT/rust"/*; do
    name=$(basename "$f")
    [ "$name" = config.yml ] && continue
    if ! diff -u "$OUT/python/$name" "$f" >"$OUT/$name.diff"; then
        case " $EXPECTED " in
            *" ${name%%.*} "* | *" $name "*) echo "== $name differs (expected; see $OUT/$name.diff)" ;;
            *)
                echo "== $name differs:"
                cat "$OUT/$name.diff"
                status=1
                ;;
        esac
    else
        rm "$OUT/$name.diff"
    fi
done
exit $status
