"""Shared constants.

Centralizes the settings that can be overridden through environment variables.
"""

import os

# Database path
DB_PATH = os.getenv("SEKIMORE_DB_PATH", "/data/security_gateway.db")

# Configuration file path
CONFIG_PATH = os.getenv("SEKIMORE_CONFIG_PATH", "/etc/sekimore/config.yml")

# ulogd's log (SEKIMORE_ULOG_PATH) is followed by sekimore-relay gateway (relay/src/gateway/) since
# 0.3.0-alpha.5.

# Squid configuration paths
SQUID_CONFIG_PATH = os.getenv("SEKIMORE_SQUID_CONFIG", "/etc/squid/squid.conf")
SQUID_TEMPLATE_PATH = os.getenv("SEKIMORE_SQUID_TEMPLATE", "/etc/squid/squid.conf.template")
# #558: the project template's compose mounts `config/squid` as a directory here, not the file at
# SQUID_TEMPLATE_PATH. Looked at when nothing is there, and only when SEKIMORE_SQUID_TEMPLATE is
# unset: a path named explicitly is the one place.
SQUID_TEMPLATE_FALLBACK: str | None = (
    None if "SEKIMORE_SQUID_TEMPLATE" in os.environ else "/etc/squid/templates/squid.conf.template"
)
# #275: where Squid looks for an error page no language directory has (Debian's squid-common)
SQUID_ERROR_TEMPLATE_DIR = os.getenv(
    "SEKIMORE_SQUID_ERROR_TEMPLATES", "/usr/share/squid/errors/templates"
)
# #456: read for Squid losing its upstream proxy (a failed lookup of the cache_peer name)
SQUID_CACHE_LOG_PATH = os.getenv("SEKIMORE_SQUID_CACHE_LOG", "/var/log/squid/cache.log")

# Default network settings
DEFAULT_LAN_SUBNETS = ["172.20.0.0/16", "192.168.0.0/16", "10.0.0.0/8"]

# DNS settings
DEFAULT_DNS_PORT = int(os.getenv("SEKIMORE_DNS_PORT", "53"))
DEFAULT_UPSTREAM_DNS = os.getenv("SEKIMORE_UPSTREAM_DNS", "127.0.0.11")

# The Web UI's SEKIMORE_WEB_HOST / SEKIMORE_WEB_PORT are read by sekimore-relay serve
# (relay/src/webui/) since 0.3.0-alpha.4.

# Cache settings
DNS_CACHE_ENABLED = os.getenv("SEKIMORE_DNS_CACHE_ENABLED", "true").lower() == "true"
DNS_CACHE_REFRESH_INTERVAL = int(os.getenv("SEKIMORE_DNS_CACHE_REFRESH", "30"))

# 0.2.13: where the reload window's state lives. On the gateway's own volume, which the dev
# container does not mount — the point of the window is that the agent cannot reopen it.
RELOAD_STATE_PATH = os.getenv("SEKIMORE_RELOAD_STATE", "/data/reload-window.json")

# 0.2.22: the relay's control socket. Only the relay holds the secret store's key, so reading a
# secret from Python means asking over this. Same volume as the rest of the relay's state, which
# the dev container does not mount; the path matches `Paths::control_sock` in relay/src/config.rs.
CONTROL_SOCK_PATH = os.getenv("SEKIMORE_CONTROL_SOCK", "/data/relay/control.sock")
