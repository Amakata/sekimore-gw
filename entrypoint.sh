#!/bin/bash
set -e

# The gateway's core (DNS, the firewall, Squid's management, start-up and reload) is Rust, inside
# `sekimore-relay gateway --core`. The Python core that 0.3.0-alpha.7 kept as a fallback
# (SEKIMORE_CORE=python) was removed in 0.3.0-alpha.8: the image has no Python. SEKIMORE_CORE
# unset, empty or "rust" starts the gateway; "python" refuses to start and says why, rather than
# quietly running the Rust core in its place; anything else refuses too, so a typo is not ignored.
APP=${SEKIMORE_APP_DIR:-/app}
case "${SEKIMORE_CORE:-rust}" in
    rust) ;;
    python)
        echo "[entrypoint] SEKIMORE_CORE=python: the Python core was removed in sekimore-gw 0.3.0-alpha.8 and this image has no Python; remove SEKIMORE_CORE from the gateway's environment in the compose file (the Rust core is the only one). Not starting" >&2
        exit 1
        ;;
    *)
        echo "[entrypoint] SEKIMORE_CORE=${SEKIMORE_CORE} is not \"rust\" (the only core since 0.3.0-alpha.8); remove it from the gateway's environment. Not starting" >&2
        exit 1
        ;;
esac

# #793: config.yml (/etc/sekimore/config.yml, in the workspace) is a request. What runs is the
# configuration the host approved, kept in the gateway's database: written here to
# /var/lib/sekimore/config.yml, the file every reader below reads, before any of them starts.
# The one a previous run left is removed first. None approved: the file is empty (no domain
# allowed, no relay) and the log says how to approve one.
rm -f /var/lib/sekimore/config.yml /var/lib/sekimore/config.state.json
"${SEKIMORE_RELAY_BIN:-/usr/local/bin/sekimore-relay}" config-approvals materialize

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

# sekimore-relay gateway --core: the log followers and the core, in one process, kept running by
# scripts/start-gateway.sh, which takes this shell's place (PID 1). `docker stop`'s SIGTERM reaches
# it, and it waits for the core's cleanup before the container ends.
echo "Starting the gateway (Rust core)..."
exec "$APP/scripts/start-gateway.sh" --core
