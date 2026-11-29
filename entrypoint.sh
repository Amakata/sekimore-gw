#!/bin/bash
set -e

# Which core runs: DNS, the firewall, Squid's management, start-up and reload.
#
#   SEKIMORE_CORE unset, empty or "rust": the Rust core, inside `sekimore-relay gateway --core`
#     (0.3.0-alpha.7). It is the default.
#   SEKIMORE_CORE=python: the Python orchestrator (`python -m src.main`), as in 0.3.0-alpha.6 and
#     before, with `sekimore-relay gateway` holding the log followers alone. The fallback for this
#     one version; the next one removes it.
#
# Set it in the compose file's environment for the gateway service (the host's side), never in
# config.yml: the dev container can write config.yml, and must not choose which core holds it.
# Exactly one core runs: the other is not started at all. Anything else refuses to start, so a
# typo does not quietly pick one.
APP=${SEKIMORE_APP_DIR:-/app}
case "${SEKIMORE_CORE:-rust}" in
    rust) core=rust ;;
    python) core=python ;;
    *)
        echo "[entrypoint] SEKIMORE_CORE=${SEKIMORE_CORE} is neither \"rust\" nor \"python\"; not starting" >&2
        exit 1
        ;;
esac

# Use iptables-legacy (to avoid compatibility issues with Docker's nf_tables)
update-alternatives --set iptables /usr/sbin/iptables-legacy
update-alternatives --set ip6tables /usr/sbin/ip6tables-legacy

# DNS configuration uses Docker's default (127.0.0.11)
# sekimore-gw itself uses 127.0.0.11 for external domain + service name resolution
# ai-agent uses sekimore-gw's DNS server (e.g., 10.100.0.2)

# The default route is set by the core, from the Docker API

# Start ulogd2 (foreground → backgrounded)
echo "Starting ulogd2..."
"${SEKIMORE_ULOGD_BIN:-/usr/sbin/ulogd}" -c /etc/ulogd.conf &

# Wait for startup
sleep 1

# Cleanup Squid PID file (if left over)
rm -f /run/squid.pid

# Initialize Squid cache directories (only if proxy is enabled)
if [ -f "/etc/squid/squid.conf" ]; then
    echo "Initializing Squid cache directories..."
    squid -z 2>/dev/null || true
fi

# Start sekimore-relay serve: the Web UI always (:8080), and the relay when config.yml declares a
# git-relay handler (see scripts/start-relay.sh). Same background pattern as ulogd; nothing it does
# stops the gateway.
"$APP/scripts/start-relay.sh" &

if [ "$core" = rust ]; then
    # sekimore-relay gateway --core: the log followers and the core, in one process, kept running
    # by scripts/start-gateway.sh, which takes this shell's place (PID 1). `docker stop`'s SIGTERM
    # reaches it, and it waits for the core's cleanup before the container ends.
    echo "Starting the gateway (Rust core)..."
    exec "$APP/scripts/start-gateway.sh" --core
fi

# SEKIMORE_CORE=python: sekimore-relay gateway holds the log followers alone (see
# scripts/start-gateway.sh), and the Python orchestrator is the core.
"$APP/scripts/start-gateway.sh" &

echo "Starting applications (Python core)..."
python -m src.main
