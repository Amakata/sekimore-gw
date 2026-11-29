#!/bin/bash
# Runs sekimore-relay gateway, the gateway's own process. Started by entrypoint.sh.
#
#   start-gateway.sh --core   the log followers and the core (DNS, the firewall, Squid's management,
#                             start-up and reload): what the image runs by default. entrypoint.sh
#                             exec's this, so it is PID 1.
#   start-gateway.sh          the log followers alone, in the background, beside the Python core
#                             (SEKIMORE_CORE=python).
#
#   gateway is started again if it ever exits — a panic aborts it (panic = "abort"), and with
#   --core a start that cannot put the default deny in place exits 1 before DNS opens — with a line
#   on stderr naming the exit code. The delay before a restart is 2s; after a run shorter than 10s
#   it doubles up to 60s, so a gateway that cannot start (an unreadable config.yml, a firewall it
#   cannot program) logs two lines a minute rather than one a second, and a run of 10s or more
#   resets it to 2s. Every start begins with the default deny, and DNS opens only after it.
#
#   With --core, after the gateway exits the policies of INPUT and FORWARD are set to DROP again
#   (they are DROP already unless the core could not set them). If even that fails, this script
#   exits 1 and the container stops, as it did when the Python core could not set its default
#   deny: a loop must never keep a gateway up that forwards with no default deny.
#
#   With --core, a Squid the last run left behind is stopped before the next start: the core
#   starts Squid, and one that outlived its core (an abort, a kill) would keep serving an old
#   configuration, and make the new core's Squid fail to start.
#
#   SIGTERM / SIGINT stop the loop and the gateway with it, and nothing is started again. The
#   gateway is waited for: with --core, its cleanup (rules flushed, the policies left DROP) runs
#   before this script — and with it the container — ends.
BIN=${SEKIMORE_RELAY_BIN:-/usr/local/bin/sekimore-relay}
CFG=/etc/sekimore/config.yml

core=""
if [ "${1:-}" = "--core" ]; then
    core="--core"
fi

if [ ! -x "$BIN" ]; then
    echo "[gateway] binary $BIN missing, skipping"
    exit 0
fi

child=""
trap 'if [ -n "$child" ]; then kill -TERM "$child" 2>/dev/null; wait "$child"; fi; exit 0' TERM INT

# A Squid left running by a core that is gone: stopped, and waited for, before the next start.
stop_stray_squid() {
    local pids
    pids=$(pgrep -x squid || true)
    [ -n "$pids" ] || return 0
    echo "[gateway] stopping the Squid the last run left (pid $(echo $pids)); the next run starts its own" >&2
    pkill -KILL -x squid || true
    for _ in $(seq 1 50); do
        pgrep -x squid >/dev/null || break
        sleep 0.1
    done
    rm -f /run/squid.pid
}

# After the core is gone: the default deny, whatever the core managed (see above).
hold_default_deny() {
    iptables-legacy -P INPUT DROP && iptables-legacy -P FORWARD DROP && return 0
    echo "[gateway] cannot set the default deny (iptables-legacy -P FORWARD DROP failed); stopping the gateway" >&2
    exit 1
}

delay=2
first=1
while true; do
    # not before the first start: entrypoint.sh's `squid -z` may still be at work
    [ -n "$core" ] && [ -z "$first" ] && stop_stray_squid
    first=""
    started=$SECONDS
    "$BIN" -v --config "$CFG" gateway $core &
    child=$!
    wait "$child"
    rc=$?
    child=""
    [ -n "$core" ] && hold_default_deny
    lived=$((SECONDS - started))
    [ "$lived" -ge 10 ] && delay=2
    if [ -n "$core" ]; then
        echo "[gateway] sekimore-relay gateway --core exited (rc=$rc); DNS does not answer, nothing new is admitted and reloads are not applied until it is back (the default deny stays); starting it again in ${delay}s" >&2
    else
        echo "[gateway] sekimore-relay gateway exited (rc=$rc); firewall blocks and proxy requests are not recorded until it is back; starting it again in ${delay}s" >&2
    fi
    sleep "$delay" &
    wait $!
    [ "$lived" -lt 10 ] && delay=$((delay * 2 > 60 ? 60 : delay * 2))
done
