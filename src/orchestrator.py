"""Orchestrator - ties together the DNS, IP management and firewall layers."""

import asyncio
import contextlib
import ipaddress
import json
import os
import socket
import subprocess
import threading
import time
from collections.abc import Awaitable, Callable
from concurrent.futures import Executor, ThreadPoolExecutor
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from . import constants
from .config import Config, load_config
from .dns_server import DNSServer
from .domains import domain_matches
from .firewall import FirewallManager
from .host_enforcement import HostEnforcement
from .ip_manager import StaticIPManager
from .logger import ComponentType, log_error, log_system_event, log_warning, setup_logging
from .proxy_manager import ProxyManager
from .secret_store import (
    SecretStoreError,
    literal,
    read_proxy_credential,
)

# How long the watcher thread waits for a reload it handed to the main loop. Bounded so a reload
# that never returns cannot pin a watchdog thread for the life of the process.
RELOAD_TIMEOUT_SECONDS = 120.0

# #481: the allow list is resolved after DNS is up, a few names at a time, each lookup bounded.
# A resolver that cannot reach upstream takes about 8s a name to fail; one at a time, a long
# list kept port 53 shut for minutes. The bound is how long a lookup is waited for, not how long
# its thread lives: getaddrinfo cannot be interrupted.
SEED_CONCURRENCY = 8
SEED_LOOKUP_TIMEOUT_SECONDS = 15.0


class ReloadWindow:
    """Whether a change to config.yml is applied when it is saved.

    The config file is writable from the dev container, and the gateway applies it on save,
    so an agent that has read a hostile prompt can rewrite the rules it is held by. Closing
    the window leaves the gateway on the configuration it already had, where a human can see
    the change and undo it.

    `auto` keeps the old behaviour, `manual` never applies on save, and a duration opens the
    window for that long after start-up. The duration is the one to reach for: debugging a
    policy needs saves to take effect, and a window that expires does not depend on anyone
    remembering to close it again.

    Only the operator can reopen it, from inside the gateway
    (`docker compose exec … sekimore-relay reload --follow`), which the agent cannot run.
    """

    def __init__(self, mode: str, window_seconds: int | None, state_path: str | Path | None = None):
        self.mode = mode
        self.window_seconds = window_seconds
        self._opened_at: float | None = time.time() if window_seconds else None
        self._frozen = False
        self._lock = threading.Lock()
        # The operator reopens the window with a separate command, in a separate process, so
        # the two sides meet in a file on the gateway's own volume.
        self._state_path = Path(state_path) if state_path else Path(constants.RELOAD_STATE_PATH)
        self._state_mtime: float | None = None
        with self._lock:
            self._refresh_locked()

    def _refresh_locked(self) -> None:
        """Pick up an override written by `sekimore-relay maint reload-*`.

        The operator's command runs in its own process, so the running gateway only learns
        about a freeze by reading the file. Checked on every read rather than at start-up:
        `reload-freeze` is run to shut the window *now*, before handing the session over, and
        a freeze that waited for a restart would be worse than useless.

        Caller holds the lock. Stats the file first so a closed window costs one stat.
        """
        try:
            mtime = self._state_path.stat().st_mtime
        except OSError:
            return
        if mtime == self._state_mtime:
            return
        self._state_mtime = mtime
        try:
            raw = json.loads(self._state_path.read_text())
        except (OSError, ValueError) as e:
            # Not fatal, but the operator's intent is being ignored, so say so.
            log_error(ComponentType.ORCHESTRATOR, f"Cannot read the reload window state: {e}")
            return
        if not isinstance(raw, dict):
            log_error(
                ComponentType.ORCHESTRATOR,
                f"Reload window state is not an object: {self._state_path}",
            )
            return
        if raw.get("frozen"):
            self._frozen = True
            return
        try:
            until = float(raw["until"])
        except (KeyError, TypeError, ValueError):
            log_error(
                ComponentType.ORCHESTRATOR,
                f"Reload window state has no usable 'until': {self._state_path}",
            )
            return
        left = until - time.time()
        if left > 0:
            self._frozen = False
            self.window_seconds = int(left)
            self._opened_at = time.time()
            # An override outlives a restart, and it also narrows an `auto` config: `follow`
            # means "open until this runs out", which is not the same as "always open".
            self.mode = "windowed"

    def _write_state(self, payload: dict[str, object]) -> bool:
        """Persist an override. False when it could not be written.

        The caller has to surface a failure: `reload-freeze` reporting success while the
        window stayed open would send the operator off to start an agent believing the
        config is protected.
        """
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload))
            tmp.replace(self._state_path)
        except OSError as e:
            log_error(ComponentType.ORCHESTRATOR, f"Cannot record the reload window: {e}")
            return False
        self._state_mtime = None  # force the next read to pick this up
        return True

    def is_open(self) -> bool:
        """True when a save should be applied."""
        with self._lock:
            self._refresh_locked()
            if self._frozen:
                return False
            if self.mode == "auto":
                return True
            if self.mode == "manual":
                return False
            if self._opened_at is None or self.window_seconds is None:
                return False
            return (time.time() - self._opened_at) < self.window_seconds

    def seconds_left(self) -> int | None:
        """Seconds until the window closes; None when it is not time-limited."""
        with self._lock:
            self._refresh_locked()
            if self._frozen:
                return None
            if self._opened_at is None or self.window_seconds is None:
                return None
            left = self.window_seconds - (time.time() - self._opened_at)
            return max(0, int(left))

    def follow(self, seconds: int) -> bool:
        """Reopen the window for `seconds` from now. False when it could not be recorded."""
        with self._lock:
            self._frozen = False
            self.window_seconds = seconds
            self._opened_at = time.time()
            if self.mode == "manual":
                self.mode = "windowed"
            return self._write_state({"until": time.time() + seconds})

    def freeze(self) -> bool:
        """Close the window now, whatever the mode. False when it could not be recorded.

        Run before handing the session to an agent, so a silent failure here is the one that
        matters most.
        """
        with self._lock:
            self._frozen = True
            return self._write_state({"frozen": True})

    def describe(self) -> str:
        """One line for `check` and `whoami`. Says whether a save would be applied right now.

        Reads the same state as is_open(), so the two cannot disagree — a line saying the
        window is open while saves are being dropped would send someone looking in the wrong
        place.
        """
        open_now = self.is_open()
        with self._lock:
            frozen, mode, window = self._frozen, self.mode, self.window_seconds
        if mode == "auto" and not frozen:
            return "auto (applies on save)"
        if frozen:
            return "frozen (does not apply on save; reload-follow to reopen)"
        if window is None:
            return "manual (does not apply on save)"
        left = self.seconds_left() or 0
        if not open_now or left <= 0:
            return "window closed (does not apply on save; reload-follow to reopen)"
        return f"open for {left // 60}m {left % 60}s (applies on save)"


class ConfigFileEventHandler(FileSystemEventHandler):
    """Event handler that watches the configuration file for changes."""

    def __init__(self, orchestrator: "SecurityGatewayOrchestrator", config_path: Path):
        """Initialize.

        Args:
            orchestrator: The orchestrator instance
            config_path: Path of the configuration file to watch
        """
        self.orchestrator = orchestrator
        self.config_path = config_path
        self._reload_lock = threading.Lock()
        self._last_reload_time = 0.0

    def on_modified(self, event: FileSystemEvent) -> None:
        """Handle a file modification event.

        Args:
            event: The filesystem event
        """
        # Ignore directory changes
        if event.is_directory:
            return

        # Only handle the config.yml we are watching
        if Path(str(event.src_path)).resolve() != self.config_path.resolve():
            return

        # Debounce, so a burst of events triggers only one reload
        current_time = time.time()
        with self._reload_lock:
            if current_time - self._last_reload_time < 1.0:  # ignore within 1 second
                return
            self._last_reload_time = current_time

        # 0.2.13: apply only while the reload window is open. The file is writable from dev,
        # so a change arriving here is not necessarily the operator's.
        window = getattr(self.orchestrator, "reload_window", None)
        if window is not None and not window.is_open():
            log_system_event(
                "Configuration file modified but not applied",
                reason="reload window closed",
                reload=window.describe(),
            )
            self.orchestrator.note_unapplied_change()
            return

        log_system_event("Configuration file modified, reloading...")

        # watchdog calls this on a plain thread. Hand the reload to the main loop rather than
        # running it on a loop of our own: reload_config touches the firewall, and so does the
        # DNS handler for a query arriving at the same moment. On one loop they take turns.
        loop = self.orchestrator._main_loop
        if loop is None or loop.is_closed():
            log_error(
                ComponentType.ORCHESTRATOR,
                "Auto-reload skipped: the main loop is not running",
            )
            return
        try:
            future = asyncio.run_coroutine_threadsafe(self.orchestrator.reload_config(), loop)
            # Bounded so a reload that never returns cannot pin a watchdog thread for good
            success = future.result(timeout=RELOAD_TIMEOUT_SECONDS)
            if success:
                log_system_event("Configuration reloaded automatically")
            else:
                log_error(ComponentType.ORCHESTRATOR, "Auto-reload failed")
        except TimeoutError:
            log_error(
                ComponentType.ORCHESTRATOR,
                f"Auto-reload did not finish within {RELOAD_TIMEOUT_SECONDS}s",
            )
        except Exception as e:
            log_error(ComponentType.ORCHESTRATOR, f"Auto-reload error: {e}")


def _domain_handlers_of(config: object) -> dict[str, str]:
    """Flatten config.domain_handlers into {domain: handler name}, tolerating mock configs."""
    handlers = getattr(config, "domain_handlers", None)
    if not isinstance(handlers, dict):
        return {}
    out: dict[str, str] = {}
    for domain, h in handlers.items():
        name = getattr(h, "handler", h)
        if isinstance(name, str):
            out[str(domain)] = name
    return out


def _upstream_proxy_host_to_watch(upstream_proxy: str | None) -> str | None:
    """#456: the upstream proxy's host when it is a name Squid has to resolve, else None.

    Parsed the way `ProxyManager._generate_upstream_proxy_config` parses it, so a value that
    produces no `cache_peer` produces no watcher either. An IP literal never needs resolving.
    """
    if not upstream_proxy:
        return None
    parts = upstream_proxy.split(":")
    if len(parts) != 2 or not parts[0]:
        return None
    host = parts[0]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    return None


async def _resolve_host(host: str) -> frozenset[str]:
    """The addresses `host` resolves to, off the event loop. Raises OSError when it does not."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return frozenset(str(info[4][0]) for info in infos)


class _SquidPeerLog:
    """#456: whether Squid has lost the upstream proxy, as its cache.log tells.

    Squid re-resolves the `cache_peer` name on its own (hourly, and on every reconfigure). A
    failure there empties the peer even when the name resolved at the watcher's last look, so
    the watcher's own lookups alone can miss it. A start or reconfigure clears the state; a
    `DNS lookup for '<host>' failed` after it sets it. Reads only what was appended.
    """

    _CLEARS = ("Starting Squid Cache", "Reconfiguring Squid Cache")

    def __init__(self, host: str, path: str | Path | None = None) -> None:
        self._failed = f"DNS lookup for '{host}' failed"
        self._path = Path(path or constants.SQUID_CACHE_LOG_PATH)
        self._offset = 0
        self.lost = False

    def read(self) -> bool:
        """Read what was appended since the last call; return whether the peer is lost."""
        try:
            with self._path.open("rb") as f:
                size = f.seek(0, os.SEEK_END)
                if size < self._offset:  # rotated or truncated
                    self._offset = 0
                f.seek(self._offset)
                data = f.read()
        except OSError:
            return self.lost
        # Only whole lines: a line Squid is still writing is read on the next call
        end = data.rfind(b"\n") + 1
        self._offset += end
        for line in data[:end].decode("utf-8", "replace").splitlines():
            if any(marker in line for marker in self._CLEARS):
                self.lost = False
            elif self._failed in line:
                self.lost = True
        return self.lost


def _relay_ports_of(config: object) -> list[int]:
    """Ports to open in INPUT for the relay; empty when git-relay is not configured."""
    fn = getattr(config, "relay_input_ports", None)
    ports = fn() if callable(fn) else []
    if not isinstance(ports, list):
        return []
    return [p for p in ports if isinstance(p, int)]


def _allowed_ports_of(config: object) -> list[int]:
    """Destination ports allowed towards allowed domains / IPs (network.allowed_ports; empty = every port)."""
    network = getattr(config, "network", None)
    ports = getattr(network, "allowed_ports", None)
    if not isinstance(ports, list):
        return []
    return [p for p in ports if isinstance(p, int) and not isinstance(p, bool)]


# #530: what a reload does with each key of config.yml. Every field of `Config` is in exactly
# one of the two lists — a section either whole or key by key — and a unit test holds them to
# the model, so a key added later cannot be forgotten. A reload that used to apply part of the
# file and silently ignore the rest left a tightening (a denied range, `direct_egress: deny`)
# looking applied while it was not.
#
# Applied by a reload: handed to the component that enforces it, or read from config.yml by
# whoever needs it each time.
RELOAD_APPLIES: tuple[str, ...] = (
    "name",  # read from config.yml by the Web UI
    "description",  # likewise
    "allow_domains",  # DNS, Squid, and the withdrawal of what DNS no longer admits
    "block_domains",  # likewise
    "ignore_domains",  # DNS, and the withdrawal
    "allow_ips",  # the static ipsets, refilled
    "block_ips",  # likewise
    "resolve_deny_cidrs",  # DNS's address filter and Squid's destination ACLs, and the withdrawal
    "resolve_allow_cidrs",  # likewise
    "dns",  # no keys: every DNS setting is fixed in code
    "proxy.direct_egress",  # DNS, and the withdrawal of everything admitted on a switch to deny
    "proxy.no_proxy",  # read from config.yml by /api/proxy-env; dev takes it at its own start
    "ui",  # read from config.yml by the Web UI
)
# Needs a restart: decided once, when the component that uses it is built or started. A reload
# that sees one changed logs it by name and keeps the old value everywhere, the orchestrator's
# own config included, so no component runs half on the new value.
RELOAD_NEEDS_RESTART: tuple[str, ...] = (
    "proxy.enabled",  # ProxyManager is built, or not, in __init__
    "proxy.port",
    "proxy.cache_enabled",
    "proxy.cache_size_mb",
    "proxy.upstream_proxy",  # also the #456 watcher and the #275 hold
    "proxy.upstream_proxy_tls",
    "proxy.upstream_proxy_username",  # also names the store key the credential watcher reads
    "proxy.upstream_proxy_password",
    "network.lan_subnets",  # interface detection and the DNS bind address
    "network.allowed_ports",  # the FORWARD rules, written per port at start
    "network.host_enforcement",  # the host's DOCKER-USER rules, inserted at start
    "database_path",  # opened at start by DNS, and by `sekimore-relay gateway` for the logs
    "reload",  # the reload window is built at start
    "domain_handlers",  # the relay process and its INPUT rules
    "relay",
    "relay_fingerprint",  # the relay's own keys, which the model does not keep
)

_MISSING = object()


def _config_value(config: object, path: str) -> object:
    """The value at a dotted path of the config (`proxy.port`), or a sentinel when absent."""
    value: object = config
    for part in path.split("."):
        value = getattr(value, part, _MISSING)
        if value is _MISSING:
            return _MISSING
    return value


def _changed_restart_keys(old: object, new: object) -> list[str]:
    """The RELOAD_NEEDS_RESTART keys whose values differ between `old` and `new`."""
    return [p for p in RELOAD_NEEDS_RESTART if _config_value(old, p) != _config_value(new, p)]


def _restart_needed_changes(old: object, new: object) -> list[str]:
    """The keys a reload cannot apply that differ between `old` and `new`, as the log names them.

    `relay_fingerprint` is derived from `relay` / `domain_handlers`; it is named as `relay`, and
    only when neither of those differs through the model (a change to the relay's own keys,
    such as a repository the agent may now write to).
    """
    changed = _changed_restart_keys(old, new)
    if "relay_fingerprint" in changed:
        changed.remove("relay_fingerprint")
        if "relay" not in changed and "domain_handlers" not in changed:
            changed.append("relay")
    return changed


def _relay_settings_changed(old: object, new: object) -> bool:
    """Whether a key that needs a restart differs between `old` and `new` (RELOAD_NEEDS_RESTART)."""
    return bool(_changed_restart_keys(old, new))


def _keep_restart_values(old: Config, new: Config) -> tuple[Config, list[str]]:
    """`new` with every needs-a-restart key put back to its value in `old`, and the changed keys.

    What the running gateway is built from stays what the orchestrator's config says, so a
    later reader of `self.config` (the credential watcher, apply_domain_rule, the next reload's
    comparison) sees the value in force, not the one waiting for a restart.
    """
    changed = _changed_restart_keys(old, new)
    if not changed:
        return new, []
    top: dict[str, object] = {}
    sections: dict[str, dict[str, object]] = {}
    for path in changed:
        section, _, key = path.partition(".")
        if key:
            sections.setdefault(section, {})[key] = _config_value(old, path)
        else:
            top[path] = getattr(old, path)
    for section, values in sections.items():
        top[section] = getattr(new, section).model_copy(update=values)
    return new.model_copy(update=top), _restart_needed_changes(old, new)


class SecurityGatewayOrchestrator:
    """Top-level management of the security gateway."""

    @staticmethod
    def _detect_network_interfaces_from_docker_api() -> tuple[str, str, str, str, str, str] | None:
        """Detect the network interfaces through the Docker API (the poc1 approach).

        Reads PROJECT_NAME, INTERNAL_NETWORK_NAME and INTERNET_NETWORK_NAME from the
        environment, looks up the container's IP addresses via the Docker API, and works
        out which interface is which.

        Returns:
            A tuple of (internet_interface, internal_interface, internal_ip, internet_ip,
            internet_gw, internal_subnet), or None if detection fails
        """
        try:
            # Environment variables
            project_name = os.getenv("PROJECT_NAME")
            internal_network_name = os.getenv("INTERNAL_NETWORK_NAME", "internal-net")
            internet_network_name = os.getenv("INTERNET_NETWORK_NAME", "internet")

            if not project_name:
                log_system_event("PROJECT_NAME not set, falling back to static subnet detection")
                return None

            # Wait for the interfaces to come up
            time.sleep(2)

            # Container ID
            container_id = subprocess.run(
                ["hostname"],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            ).stdout.strip()

            log_system_event(
                "Docker API detection started",
                container_id=container_id,
                project_name=project_name,
            )

            # Build the fully qualified network names
            internal_network_full = f"{project_name}_{internal_network_name}"
            internet_network_full = f"{project_name}_{internet_network_name}"

            # IP addresses from the Docker API
            inspect_result = subprocess.run(
                ["docker", "inspect", container_id],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )

            inspect_data = json.loads(inspect_result.stdout)
            networks = inspect_data[0]["NetworkSettings"]["Networks"]

            internal_network_info = networks.get(internal_network_full, {})
            internal_ip = internal_network_info.get("IPAddress")
            internal_prefix_len = internal_network_info.get("IPPrefixLen", 16)  # default 16

            internet_ip = networks.get(internet_network_full, {}).get("IPAddress")

            log_system_event(
                "Docker API IPs detected",
                internal_ip=internal_ip or "null",
                internal_prefix_len=str(internal_prefix_len),
                internet_ip=internet_ip or "null",
            )

            if not internal_ip or not internet_ip:
                log_error(
                    ComponentType.ORCHESTRATOR,
                    f"Failed to get IPs from Docker API: internal={internal_ip}, internet={internet_ip}",
                )
                return None

            # Derive the subnet from internal_ip and prefix_len
            internal_network = ipaddress.ip_network(
                f"{internal_ip}/{internal_prefix_len}", strict=False
            )
            internal_subnet = str(internal_network)

            # Identify the interfaces by IP
            internal_if = None
            internet_if = None

            for iface in ["eth0", "eth1", "eth2", "eth3"]:
                result = subprocess.run(
                    ["ip", "addr", "show", iface],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )

                if result.returncode == 0:
                    if f"{internal_ip}/" in result.stdout:
                        internal_if = iface
                    if f"{internet_ip}/" in result.stdout:
                        internet_if = iface

            if not internal_if or not internet_if:
                log_error(
                    ComponentType.ORCHESTRATOR,
                    f"Failed to detect interfaces: internal={internal_if}, internet={internet_if}",
                )
                return None

            # Derive the internet-side gateway IP (.1)
            internet_gw = ".".join(internet_ip.split(".")[:-1]) + ".1"

            log_system_event(
                "Docker API detection successful",
                internet_interface=internet_if,
                internet_ip=internet_ip,
                internet_gw=internet_gw,
                internal_interface=internal_if,
                internal_ip=internal_ip,
                internal_subnet=internal_subnet,
            )

            return (
                internet_if,
                internal_if,
                internal_ip,
                internet_ip,
                internet_gw,
                internal_subnet,
            )

        except Exception as e:
            log_error(
                ComponentType.ORCHESTRATOR,
                f"Docker API detection failed: {e}",
            )
            return None

    @staticmethod
    def _setup_default_route(internet_gw: str, internet_if: str) -> bool:
        """Set the default route.

        Args:
            internet_gw: Internet-side gateway IP
            internet_if: Internet-side interface

        Returns:
            True on success
        """
        try:
            # Drop the existing default route
            subprocess.run(
                ["ip", "route", "del", "default"],
                capture_output=True,
                timeout=5,
            )

            # Add the new default route
            subprocess.run(
                ["ip", "route", "add", "default", "via", internet_gw, "dev", internet_if],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )

            log_system_event(
                "Default route set",
                gateway=internet_gw,
                interface=internet_if,
            )
            return True

        except subprocess.CalledProcessError as e:
            log_error(
                ComponentType.ORCHESTRATOR,
                f"Failed to set default route: {e.stderr}",
            )
            return False
        except Exception as e:
            log_error(
                ComponentType.ORCHESTRATOR,
                f"Failed to set default route: {e}",
            )
            return False

    @staticmethod
    def _detect_network_interfaces(lan_subnets: list[str]) -> tuple[str, str, str]:
        """Auto-detect the network interfaces.

        An interface whose IP falls inside lan_subnets is the LAN side; anything else is
        the WAN side.

        Args:
            lan_subnets: LAN-side network subnets (e.g. ["10.100.0.0/16"])

        Returns:
            A tuple of (wan_interface, lan_interface, lan_ip)
        """
        try:
            result = subprocess.run(
                ["ip", "-4", "addr", "show"],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )

            lan_if = None
            wan_if = None
            lan_ip = None

            # Parse interface names and IPs
            current_if = None
            for line in result.stdout.split("\n"):
                # Interface line: "2: eth0@if194: <BROADCAST,MULTICAST,UP,LOWER_UP>..."
                if ":" in line and "<" in line:
                    parts = line.split(":")
                    if len(parts) >= 2:
                        # eth0@if194 -> eth0 (strip the peer interface index)
                        if_name = parts[1].strip()
                        current_if = if_name.split("@")[0]

                # IP line: "    inet 10.100.0.2/16 brd ... scope global eth0"
                elif "inet " in line and "scope global" in line and current_if:
                    ip_with_prefix = line.strip().split()[1]
                    ip_str = ip_with_prefix.split("/")[0]

                    # Check whether it falls inside lan_subnets
                    ip_addr = ipaddress.ip_address(ip_str)
                    is_lan_net = False

                    for subnet_str in lan_subnets:
                        subnet = ipaddress.ip_network(subnet_str)
                        if ip_addr in subnet:
                            is_lan_net = True
                            # Use only the first LAN interface found
                            if lan_if is None:
                                lan_if = current_if
                                lan_ip = ip_str
                                log_system_event(
                                    "LAN interface detected",
                                    interface=current_if,
                                    ip=ip_str,
                                    subnet=subnet_str,
                                )
                            else:
                                # Warn when more than one LAN interface is detected
                                log_system_event(
                                    "Multiple LAN interfaces detected, using first one",
                                    first_interface=lan_if,
                                    first_ip=lan_ip or "",
                                    additional_interface=current_if,
                                    additional_ip=ip_str,
                                )
                            break

                    # Outside lan_subnets means the WAN side; use only the first WAN
                    # interface found
                    if not is_lan_net and current_if != "lo":
                        if wan_if is None:
                            wan_if = current_if
                            log_system_event(
                                "WAN interface detected",
                                interface=current_if,
                                ip=ip_str,
                            )
                        else:
                            # Warn when more than one WAN interface is detected
                            log_system_event(
                                "Multiple WAN interfaces detected, using first one",
                                first_interface=wan_if,
                                additional_interface=current_if,
                                additional_ip=ip_str,
                            )

            if not lan_if or not wan_if or not lan_ip:
                raise RuntimeError(
                    f"Failed to detect interfaces: lan={lan_if}, wan={wan_if}, lan_ip={lan_ip}"
                )

            return (wan_if, lan_if, lan_ip)

        except Exception as e:
            log_error(
                ComponentType.ORCHESTRATOR,
                f"Interface detection failed: {e}, using defaults",
            )
            # Fall back to the legacy behaviour: guess the .2 address from the first
            # subnet in lan_subnets
            default_lan_ip = "10.100.0.2"
            if lan_subnets:
                try:
                    subnet = ipaddress.ip_network(lan_subnets[0])
                    # Use the second address in the subnet (.0 is the network and .1 is
                    # conventionally the gateway)
                    default_lan_ip = str(list(subnet.hosts())[0])
                except Exception:
                    pass

            return ("eth0", "eth1", default_lan_ip)

    def __init__(
        self,
        config_path: Path | None = None,
    ):
        """Initialize.

        Args:
            config_path: Path to the configuration file
        """
        # Keep the config path around for reloads
        self.config_path = config_path

        # Load the configuration
        self.config = load_config(config_path)

        # Detect the interface names and the LAN-side IP address, preferring Docker API
        # detection and falling back to static subnet detection
        docker_api_result = self._detect_network_interfaces_from_docker_api()

        if docker_api_result:
            # Docker API detection succeeded (the poc1 approach)
            internet_if, internal_if, internal_ip, internet_ip, internet_gw, internal_subnet = (
                docker_api_result
            )

            # Set the default route
            self._setup_default_route(internet_gw, internet_if)

            # WAN = internet, LAN = internal
            wan_interface = internet_if
            lan_interface = internal_if
            lan_ip = internal_ip
            # Prefer the subnet detected through the Docker API over config.yml
            detected_lan_subnets = [internal_subnet]

            log_system_event(
                "Using Docker API detection",
                wan_interface=wan_interface,
                lan_interface=lan_interface,
                lan_ip=lan_ip,
                lan_subnet=internal_subnet,
            )
        else:
            # Fall back to static subnet detection (the legacy approach)
            wan_interface, lan_interface, lan_ip = self._detect_network_interfaces(
                self.config.network.lan_subnets
            )
            # Use the subnets from config.yml
            detected_lan_subnets = self.config.network.lan_subnets

            log_system_event(
                "Using static subnet detection",
                wan_interface=wan_interface,
                lan_interface=lan_interface,
                lan_ip=lan_ip,
            )

        # Squid's destination exceptions include it; a reload recomputes them (#530)
        self._lan_subnets: list[str] = list(detected_lan_subnets or [])

        # Initialize the components
        self.firewall = FirewallManager(
            wan_interface=wan_interface,
            lan_interface=lan_interface,
            relay_ports=_relay_ports_of(self.config),
            allowed_ports=_allowed_ports_of(self.config),
        )
        self.ip_manager = StaticIPManager()

        # Set of blocked domains
        blocked_domains = set(self.config.block_domains)

        # DNS server. It gets a reference to the firewall so it can register rules
        # dynamically, which is why the firewall is constructed first.
        # upstream_dns is pinned to Docker's embedded DNS (127.0.0.11) and port to the
        # standard DNS port (53); lan_subnets comes from Docker API detection, or from
        # config.yml when that is unavailable.
        self.dns_server = DNSServer(
            upstream_dns="127.0.0.11",  # Docker's embedded DNS (fixed)
            port=53,  # standard DNS port (fixed)
            blocked_domains=blocked_domains,
            allowed_domains=self.config.allow_domains,
            db_path=self.config.database_path,
            firewall_manager=self.firewall,
            lan_subnets=detected_lan_subnets,
            ignored_domains=self.config.ignore_domains,
            domain_handlers=_domain_handlers_of(self.config),
            resolve_deny_cidrs=self.config.resolve_deny_cidrs,
            resolve_allow_cidrs=self.config.resolve_allow_cidrs,
            direct_egress_denied=self.config.proxy.direct_egress_denied(),
        )

        # The firewall and proxy logs are followed by `sekimore-relay gateway`, a process of its
        # own started by entrypoint.sh (0.3.0-alpha.5)

        # Host-side FORWARD enforcement (#186), set up in initialize()
        self.host_enforcement: HostEnforcement | None = None

        # Proxy manager (Squid)
        # #193: what the store last said (`unreachable` / `locked` / `none` / `set`), and the
        # credential Squid's config was last written with. The watcher compares against both so it
        # logs and reloads on a change, not on every tick.
        self._proxy_credential_state = "unknown"
        self._proxy_credential_applied: tuple[str, str] | None = None
        self._proxy_credential_unusable_logged = False
        self.proxy_manager: ProxyManager | None = None
        if self.config.proxy.enabled:
            username, password, from_store = self._upstream_proxy_credential()
            if from_store and username and password:
                # Squid starts with this, so the watcher's first tick must not count it as a
                # change and reload for nothing.
                self._proxy_credential_state = "set"
                self._proxy_credential_applied = (username, password)
            # #275: with the credential sealed in a store nobody has unlocked, Squid starts
            # holding every request rather than relaying the upstream's 407
            hold = self._store_holds_the_credential()
            if hold:
                log_system_event(self._hold_message())
            denied_destinations, allowed_destinations = self._squid_destinations(self.config)
            self.proxy_manager = ProxyManager(
                hold_for_store=hold,
                cache_enabled=self.config.proxy.cache_enabled,
                cache_size_mb=self.config.proxy.cache_size_mb,
                upstream_proxy=self.config.proxy.upstream_proxy,
                upstream_proxy_tls=self.config.proxy.upstream_proxy_tls,
                upstream_dns="127.0.0.11",  # Docker's embedded DNS; squid runs inside the gateway, so it needs no filtering
                upstream_proxy_username=username,
                upstream_proxy_password=password,
                # #178: Squid resolves names itself, so the DNS filter's refusals do not reach
                # it. It has to be told the same ranges, or it becomes the way around them.
                denied_destinations=denied_destinations,
                allowed_destinations=allowed_destinations,
            )

        # 0.2.13: whether a save is applied (see ReloadWindow)
        self.reload_window = ReloadWindow(
            "windowed" if self.config.reload_is_windowed() else self.config.reload,
            self.config.reload_window_seconds(),
        )
        self._unapplied_changes = 0

        # File watcher that reloads automatically when config.yml changes
        self.config_observer: Observer | None = None  # type: ignore[valid-type]
        # Task checking that the relay is listening (only when git-relay is configured)
        self._relay_check_task: asyncio.Task[bool] | None = None
        # 0.2.22 (#53), #193: watches the secret store for the whole run and puts the upstream
        # proxy credential into Squid's config whenever it changes. Kept so shutdown can cancel it.
        self._proxy_credential_task: asyncio.Task[None] | None = None
        # #456: re-resolves the upstream proxy's name and reconfigures Squid when it recovers
        self._upstream_dns_task: asyncio.Task[None] | None = None
        # #481: resolves the allow list into the ipsets once DNS is up
        self._seed_task: asyncio.Task[None] | None = None
        # The loop reload_config runs on. Set when start() is running; the watcher thread reads it
        self._main_loop: asyncio.AbstractEventLoop | None = None
        if self.config_path:
            # Watch the directory containing the configuration file
            config_dir = Path(self.config_path).parent
            event_handler = ConfigFileEventHandler(self, Path(self.config_path))
            self.config_observer = Observer()
            self.config_observer.schedule(event_handler, str(config_dir), recursive=False)

    def _squid_destinations(self, config: Config) -> tuple[list[str], list[str]]:
        """Squid's denied destinations and their exceptions under `config`.

        The gateway's own network is RFC1918, so it has to be an exception or the deny would
        refuse Squid's own side of the house.
        """
        return list(config.resolve_deny_cidrs), list(config.resolve_allow_cidrs) + list(
            self._lan_subnets
        )

    def _apply_to_dns(self, config: Config) -> None:
        """Hand the DNS server everything a reload applies to it.

        #530: the address filter and `direct_egress` used to be set only when the server was
        built, so a reload that denied a range or switched to `direct_egress: deny` left DNS
        answering with, and admitting, what the file no longer allowed.
        """
        self.dns_server.allowed_domains = config.allow_domains
        self.dns_server.blocked_domains = set(config.block_domains)
        self.dns_server.ignored_domains = config.ignore_domains
        self.dns_server.set_address_filter(config.resolve_deny_cidrs, config.resolve_allow_cidrs)
        self.dns_server.direct_egress_denied = config.proxy.direct_egress_denied()

    def _match_allowed_domain(self, domain: str) -> bool:
        """Whether a domain is on the allow list.

        Defers to the DNS server's matcher. This used to be a third implementation, with its
        own reading of a wildcard — it accepted `*.x` where DNS did not, and rejected what
        DNS accepted. Nothing called it, so the disagreement was invisible; the next caller
        would have inherited it.
        """
        return domain_matches(domain, self.config.allow_domains)

    def _is_relayed(self, domain: str) -> bool:
        """Whether the relay answers for `domain` (DNS hands out the gateway's address for it)."""
        name = domain.lower().rstrip(".")
        return name in {d.lower().rstrip(".") for d in self.config.relay_domains()}

    def _admission_refused(self, domain: str) -> tuple[str, bool] | None:
        """Why `domain`'s addresses may not enter the allow ipset now, or None if they may.

        Returns (reason, in force): `in force` is True when "no entry" is the rule working, as
        for a relayed domain or `direct_egress: deny`, and False when the rule cannot be applied.
        Reads only the live config, so a caller that awaited in between asks again.
        """
        # A domain the relay answers for keeps its real address out of the allow ipset,
        # whichever path got here. Reachable by address, it would bypass the relay entirely.
        if self._is_relayed(domain):
            return ("Domain rule refused: the relay answers for it", True)
        # #212: `proxy.direct_egress: deny` keeps every allow_domains address out of the ipset,
        # so dev's only route out is Squid and its upstream. DNS still answers, so the name
        # resolves and a client that honours HTTP_PROXY works unchanged. Nothing to resolve or
        # program here, and success is the honest answer: the rule is in force, as "no entry".
        if self.config.proxy.direct_egress_denied():
            return ("Domain rule skipped: direct egress denied", True)
        # #481: the same list the DNS path admits by. A reload can drop the name while its
        # start-up lookup is still out; programming the answer then would re-admit it.
        if not self.dns_server._is_allowed(domain):
            return ("Domain rule refused: not on the allow list", False)
        return None

    async def apply_domain_rule(
        self, domain: str, action: str = "allow", *, executor: Executor | None = None
    ) -> bool:
        """Apply a single domain rule across all three layers.

        Args:
            domain: The domain name
            action: 'allow' or 'block'
            executor: Where the lookup runs (see DNSServer._resolve_domain)

        Returns:
            True on success
        """
        if action == "block":
            # Add it to the block list
            self.dns_server.blocked_domains.add(domain)
            log_system_event("Domain blocked", domain=domain)
            return True

        refused = self._admission_refused(domain)
        if refused:
            log_system_event(refused[0], domain=domain)
            return refused[1]

        # Allowed domain
        # 1. Resolve the domain over DNS
        result = await self.dns_server._resolve_domain(domain, "A", executor=executor)

        if not result:
            log_error(
                ComponentType.ORCHESTRATOR,
                f"Failed to resolve domain: {domain}",
            )
            return False

        # The lookup awaited, and a reload may have run meanwhile. Nothing awaits from here to
        # setup_domain, so this check and the ipset write see the same config.
        refused = self._admission_refused(domain)
        if refused:
            log_system_event(refused[0], domain=domain)
            return refused[1]

        ips, ttl = result

        # 2. Keep only IPv4 addresses (the ipset uses family inet, IPv4 only)
        ipv4_ips = []
        for ip in ips:
            try:
                ip_obj = ipaddress.ip_address(ip)
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    ipv4_ips.append(ip)
            except ValueError:
                log_error(ComponentType.ORCHESTRATOR, f"Invalid IP address: {ip}")
                continue

        if not ipv4_ips:
            log_error(
                ComponentType.ORCHESTRATOR,
                f"No IPv4 addresses found for domain: {domain}",
            )
            return False

        # 3. Set up the iptables/ipset rules (IPv4 only)
        if not self.firewall.setup_domain(domain, ipv4_ips):
            log_error(
                ComponentType.ORCHESTRATOR,
                f"Failed to setup firewall rules for domain: {domain}",
            )
            return False

        log_system_event(
            "Domain rule applied",
            domain=domain,
            action=action,
            ip_count=str(len(ipv4_ips)),
        )

        return True

    async def _warn_if_relay_not_listening(self, port: int, delay: float = 10.0) -> bool:
        """Check with `ss -tln` that the relay is listening; log an ERROR if not.

        Otherwise agents would hit a silent connection refused.
        """
        await asyncio.sleep(delay)
        try:
            result = subprocess.run(["ss", "-tln"], capture_output=True, text=True, check=False)
            listening = f":{port} " in result.stdout or result.stdout.rstrip().endswith(f":{port}")
        except (FileNotFoundError, OSError) as e:
            log_error(ComponentType.ORCHESTRATOR, f"cannot check relay listener: {e}")
            return False
        if not listening:
            log_error(
                ComponentType.ORCHESTRATOR,
                f"domain_handlers has git-relay but sekimore-relay is not listening on :{port}; "
                "agents will get connection refused for git. Check `sekimore-relay needs-relay` and the container log.",
            )
        return listening

    def _upstream_proxy_credential(self) -> tuple[str | None, str | None, bool]:
        """The upstream proxy's username and password, and whether they came from the store.

        The third value matters to the caller that runs after an unlock: rewriting Squid's config
        with the values it already has from `config.yml` is pointless work, and worse, it would
        report "applied after unlock" when nothing was applied.

        0.2.22 (#53): the secret store first. The two documented alternatives put the credential
        where the agent can read it — `.devcontainer/.env` becomes an environment variable in the
        agent's own process, and `config.yml` sits in the worktree. Both still work, because
        removing them strands every deployment behind a corporate proxy, and because the store
        cannot bootstrap itself where the proxy is what makes the network reachable.

        A locked store is the normal answer at start-up, not a failure: nobody has typed a
        passphrase yet. Squid comes up without upstream authentication and
        `_watch_proxy_credential` puts the stored credential in whenever it becomes readable.
        """
        # #334: a field that is `{key}` names a per-person value in the store; it is never the
        # credential itself
        configured = (
            literal(self.config.proxy.upstream_proxy_username),
            literal(self.config.proxy.upstream_proxy_password),
            False,
        )
        # #533: the same reading the watcher makes on every tick, so an unusable stored
        # credential holds from the first moment rather than from the first tick
        state, credential = self._read_proxy_credential_state(at_start=True)
        self._proxy_credential_state = state
        if state == "unreachable":
            return configured
        if state == "set" and credential is not None:
            log_system_event("Upstream proxy credential read from the secret store")
            return credential[0], credential[1], True
        if state == "locked":
            if any(configured[:2]):
                # Configured both ways. The store is the one that will win once it opens, so say
                # which is in force now rather than let the swap look like a change nobody made.
                log_system_event(
                    "Secret store locked; using the configured upstream proxy credential for now"
                )
        # Nothing stored. Only worth a word when the alternative is the readable one.
        elif configured[1]:
            log_system_event(
                "The upstream proxy password comes from config.yml, which the dev container "
                "can read. `sgw var set proxy_password` (or `sgw proxy-credential set`) moves it "
                "into the store"
            )
        return configured

    async def _watch_proxy_credential(self, poll_seconds: float = 5.0) -> None:
        """Keep Squid's upstream credential in step with the secret store, for the whole run.

        0.2.x (#193): this used to be a one-shot. It polled for `is_unlocked()`, read the store
        once, and returned for good — including when that single read found nothing. A store that
        answers `not_found` at that instant (what the reporter's gateway did, 65 s after start)
        left Squid without `login=` until someone restarted the gateway, while `store-status` said
        unlocked and nothing in the log pointed at it.

        So: no exit. The store's state is not a one-time question — it is locked at start-up,
        unlocked later, and `gw:proxy-credential set` can put a new value in at any time. The relay
        side already got this right (`relay/src/proxy_credential.rs::spawn_refresher`); this is the
        same thing on the Python side, at the same 5 s.

        A failed read is a retry on the next tick, never an exit, and a locked or empty store never
        removes a credential Squid already has: a lock is transient and the proxy is the only way
        out, so availability wins over tracking the store exactly.
        """
        while True:
            await asyncio.sleep(poll_seconds)
            try:
                self._proxy_credential_tick()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 — the watcher must outlive any single failure
                log_error(ComponentType.PROXY, f"upstream proxy credential watcher: {e}")

    async def _watch_upstream_proxy_dns(
        self,
        host: str,
        poll_seconds: float = 5.0,
        resolve: Callable[[str], Awaitable[frozenset[str]]] = _resolve_host,
        squid_log: _SquidPeerLog | None = None,
        log_reload_interval: float = 60.0,
    ) -> None:
        """#456: reconfigure Squid when the upstream proxy's name starts resolving again.

        The upstream proxy can be a split-DNS name that only resolves while a VPN is up. Squid
        resolves a `cache_peer` once, and a failed lookup leaves the peer without an address:
        every request ends `HIER_NONE/500` while `getent hosts` in the gateway answers fine.

        The first lookup is the baseline Squid started with, and only a transition reloads:
        unresolvable -> resolvable, or a different set of addresses. A reload restarts Squid's
        listeners and cuts in-flight CONNECTs, so it is never done on a timer.

        Squid can also lose the peer to a lookup of its own (its hourly re-resolve while the VPN
        is down). When cache.log says so and the name resolves here, Squid is reconfigured too,
        at most once per `log_reload_interval`, so a name Squid still cannot resolve does not
        turn into a reconfigure every tick.
        """
        squid_log = squid_log or _SquidPeerLog(host)
        last_reload: float | None = None
        # Squid 6 re-resolves cache_peer names by itself only hourly (neighbors.cc
        # peerRefreshDNS); this brings a peer back within seconds of its name resolving.
        addresses = await self._resolve_upstream(host, resolve)
        if addresses is None:
            log_warning(
                ComponentType.PROXY,
                f"Upstream proxy {host} does not resolve; Squid is reconfigured once it does",
            )
        while True:
            await asyncio.sleep(poll_seconds)
            try:
                current = await self._resolve_upstream(host, resolve)
                squid_lost = squid_log.read()
                if current == addresses:
                    if current is None or not squid_lost:
                        continue
                    # Counted from any reload: Squid's lookup in the reload a transition just
                    # ran can still fail if its DNS lags the gateway's
                    if (
                        last_reload is not None
                        and time.monotonic() - last_reload < log_reload_interval
                    ):
                        continue
                    log_system_event(
                        f"Squid lost upstream proxy {host}, which resolves now; reconfiguring Squid",
                        addresses=",".join(sorted(current)),
                    )
                else:
                    previous, addresses = addresses, current
                    if current is None:
                        # Nothing to gain from a reload while the name does not resolve
                        log_warning(ComponentType.PROXY, f"Upstream proxy {host} stopped resolving")
                        continue
                    log_system_event(
                        f"Upstream proxy {host} resolves"
                        + ("" if previous is None else " to different addresses")
                        + "; reconfiguring Squid",
                        addresses=",".join(sorted(current)),
                    )
                # One attempt per transition (or per log_reload_interval). A failed reload is
                # logged by reload_config and not retried on later ticks, which would make it
                # periodic.
                last_reload = time.monotonic()
                if self.proxy_manager:
                    self.proxy_manager.reload_config()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 — the watcher must outlive any single failure
                log_error(ComponentType.PROXY, f"upstream proxy DNS watcher: {e}")

    @staticmethod
    async def _resolve_upstream(
        host: str, resolve: Callable[[str], Awaitable[frozenset[str]]]
    ) -> frozenset[str] | None:
        """The addresses `host` resolves to, or None when it does not resolve."""
        try:
            return await resolve(host) or None
        except OSError:
            return None

    def _proxy_credential_tick(self) -> None:
        """One look at the store: classify it, and apply the credential when it changed."""
        state, credential = self._read_proxy_credential_state()
        if state != self._proxy_credential_state:
            # Once per transition, not once per tick: at 5 s the log would be unreadable.
            log_system_event(
                f"Upstream proxy credential: {self._proxy_credential_state} -> {state}"
            )
            self._proxy_credential_state = state
        # #275: the hold follows the store. A credential about to be applied lifts it in the
        # same reload; anything else is a reload of its own.
        applying = state == "set" and credential is not None
        applying = applying and credential != self._proxy_credential_applied
        self._follow_store_hold(reload=not applying)
        if state != "set" or credential is None:
            # `locked` and `none` say nothing about what Squid should present. Leaving the
            # running config alone is deliberate — see the docstring.
            return
        if credential == self._proxy_credential_applied:
            return
        if not self._apply_proxy_credential(credential):
            return
        self._proxy_credential_applied = credential
        log_system_event("Upstream proxy credential applied to Squid")

    def _store_holds_the_credential(self) -> bool:
        """#275: whether Squid should refuse everything until the store opens.

        True when an upstream proxy is configured, no credential is readable outside the store
        (both fields literal in config.yml / the environment; a `{key}` field names a value in
        the store, #533), none has been applied to Squid yet, and the store is
        locked — or not reachable while a git-relay handler is declared, which is the few
        seconds before the relay binds its socket. A store that answers `none` releases the
        hold: nothing stored anywhere is how an upstream without authentication is configured.
        "None applied yet" is what keeps the #193 rule: a working Squid is never flipped into
        the hold by a relay restart.
        """
        proxy = self.config.proxy
        if not proxy.upstream_proxy:
            return False
        # The same test `_upstream_proxy_credential` uses for what Squid is given
        if literal(proxy.upstream_proxy_username) and literal(proxy.upstream_proxy_password):
            return False
        if self._proxy_credential_applied is not None:
            return False
        if self._proxy_credential_state == "locked":
            return True
        if self._proxy_credential_unusable_logged:
            # a value is there, so the operator meant the store to hold it; forwarding without
            # it would relay exactly the 407 the hold exists to stop
            return True
        return self._proxy_credential_state == "unreachable" and self.config.has_git_relay()

    def _hold_message(self) -> str:
        """What the log says when Squid goes into the hold, by why it does."""
        if self._proxy_credential_unusable_logged:
            why = "the stored one cannot be used (see the error above)"
        elif self._proxy_credential_state == "unreachable":
            why = "the secret store is not reachable yet"
        else:
            why = "the secret store is locked"
        return (
            f"Upstream proxy credential: {why}, so Squid answers 503 "
            "(the store is locked; sgw unlock) instead of relaying the upstream's 407"
        )

    def _follow_store_hold(self, *, reload: bool) -> None:
        """Put Squid into the hold, or take it out, when the store's state says so (#275)."""
        pm = self.proxy_manager
        if pm is None:
            return
        want = self._store_holds_the_credential()
        if want == pm.hold_for_store:
            return
        pm.hold_for_store = want
        if not reload:
            # the credential being applied right after regenerates and reloads
            return
        if not self._regenerate_squid():
            # so the next tick tries again
            pm.hold_for_store = not want
            return
        if want:
            log_system_event(self._hold_message())
        else:
            log_system_event("Upstream proxy credential: the hold is lifted; Squid forwards again")

    def _read_proxy_credential_state(
        self, *, at_start: bool = False
    ) -> tuple[str, tuple[str, str] | None]:
        """The store's state now: `unreachable` / `locked` / `none` / `set`, and the credential.

        Four states rather than a bool because the operator's next step differs for each
        (#194): unlock, `gw:proxy-credential set`, or nothing at all. Start-up and the watcher
        both read through here (#533).
        """
        try:
            state, value = read_proxy_credential(
                self.config.proxy.upstream_proxy_username,
                self.config.proxy.upstream_proxy_password,
            )
        except SecretStoreError as e:
            # Either there is no relay at all — `config.yml` need not declare a git-relay handler,
            # and then there is no store and never will be — or the relay has not finished
            # starting (entrypoint.sh launches it and the Python side together), or it was
            # restarted under us. Whether to look again is decided by the config, not by this
            # error. Said once at start; on a tick it is not worth a log line.
            if at_start:
                log_system_event(
                    f"Secret store not reachable ({e}); using the configured credential"
                )
            return "unreachable", None
        if state == "unusable":
            # Its own flag rather than a state: the state it reports is `none`, so tracking it
            # there would flap between the two and say this on every tick.
            if not self._proxy_credential_unusable_logged:
                # #533: what is wrong, never the value
                log_error(
                    ComponentType.PROXY,
                    f"the stored upstream proxy credential is not usable: {value}; "
                    "re-run `sgw proxy-credential set`",
                )
                self._proxy_credential_unusable_logged = True
            # Unusable is not a credential. Treated as `none`, so Squid keeps what it has.
            return "none", None
        self._proxy_credential_unusable_logged = False
        return state, value if isinstance(value, tuple) else None

    def _apply_proxy_credential(self, credential: tuple[str, str]) -> bool:
        """Write the credential into Squid's config and reload it. True when Squid took it."""
        if self.proxy_manager is None:
            return False
        username, password = credential
        self.proxy_manager.upstream_proxy_username = username
        self.proxy_manager.upstream_proxy_password = password
        return self._regenerate_squid()

    def _regenerate_squid(self) -> bool:
        """Write Squid's config from the current settings and reload it. True when Squid took it."""
        if self.proxy_manager is None:
            return False
        if not self.proxy_manager.generate_config(
            self.config.proxy_allow_domains(), self.config.proxy_denied_domains()
        ):
            log_error(ComponentType.PROXY, "could not regenerate Squid's config")
            return False
        if not self.proxy_manager.reload_config():
            log_error(ComponentType.PROXY, "Squid did not reload")
            return False
        return True

    def _warn_if_upstream_proxy_is_shadowed(self) -> str | None:
        """Warn when proxy.upstream_proxy sits inside one of our own Docker subnets.

        Docker picks the bridge subnets, and it can land on a range the site already uses —
        192.168.0.0/20 here. An upstream proxy inside that range then looks to the container
        like a neighbour on the same link: it ARPs, nothing answers, and the connection times
        out. Nothing is dropped by a rule, the proxy logs nothing because no packet reaches
        it, and the docker host can talk to the same address perfectly well.

        That combination reads as a firewall problem and sends people to widen allow_ips or
        allowed_ports, which hands the agent a route to the proxy and does not fix anything.
        Returns the warning text, so a caller can show it too.
        """
        upstream = getattr(self.config.proxy, "upstream_proxy", None)
        if not upstream:
            return None
        host = str(upstream).rsplit(":", 1)[0].strip("[]")
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            try:
                addr = ipaddress.ip_address(socket.gethostbyname(host))
            except (OSError, ValueError):
                return None

        for iface, cidr in self._own_subnets():
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if addr in net:
                msg = (
                    f"proxy.upstream_proxy ({upstream}) resolves to {addr}, which is inside "
                    f"this container's own {iface} subnet {net}. Connections to it will time "
                    "out: the address looks like a neighbour on the bridge, so nothing is "
                    "routed and the proxy never sees a packet. This is not a firewall rule "
                    "and widening allow_ips or network.allowed_ports will not help — point "
                    "docker at a range that does not overlap the site's, with "
                    "`default-address-pools` in the daemon's /etc/docker/daemon.json, e.g. "
                    '[{"base": "172.31.0.0/16", "size": 24}]. Naming a subnet per network '
                    "works too but leaves you allocating addresses by hand."
                )
                log_error(ComponentType.ORCHESTRATOR, msg)
                return msg
        return None

    def _own_subnets(self) -> list[tuple[str, str]]:
        """This container's interface subnets, as (interface, cidr)."""
        out: list[tuple[str, str]] = []
        try:
            result = subprocess.run(
                ["ip", "-o", "-4", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return out
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[2] != "inet":
                continue
            iface, cidr = parts[1], parts[3]
            if iface == "lo":
                continue
            out.append((iface, cidr))
        return out

    def _setup_host_enforcement(self) -> None:
        """Insert the DOCKER-USER rules for this project's internal bridge (#186)."""
        if not self.config.network.host_enforcement:
            log_system_event("Host-side FORWARD enforcement disabled by network.host_enforcement")
            return
        project_name = os.getenv("PROJECT_NAME")
        if not project_name:
            log_system_event("Host-side FORWARD enforcement skipped: PROJECT_NAME is not set")
            return
        self.host_enforcement = HostEnforcement(
            project_name, os.getenv("INTERNAL_NETWORK_NAME", "internal-net")
        )
        if not self.host_enforcement.apply():
            log_error(
                ComponentType.ORCHESTRATOR,
                "Host-side FORWARD enforcement is NOT in place: a root process in an agent "
                "container can route past the gateway (#186)",
            )

    def _log_egress_mode(self) -> None:
        """Say which egress mode is in force, once, at start-up (#212).

        Three cases:
          - no upstream proxy: nothing to bypass, nothing to say.
          - upstream proxy + `direct_egress: allow` (the default): WARN. Only the relay's
            handler paths and clients that name Squid explicitly use the upstream; everything
            else leaves directly, and no log anywhere records that it did.
          - upstream proxy + `direct_egress: deny`: INFO. allow_domains addresses stay out of
            the firewall, so Squid is the only way out.
        """
        proxy = self.config.proxy
        if not proxy.uses_upstream():
            return
        if proxy.direct_egress == "deny":
            log_system_event(
                "Egress: direct egress denied; dev reaches allow_domains only through the "
                "upstream proxy",
                upstream_proxy=str(proxy.upstream_proxy),
            )
            return
        log_warning(
            ComponentType.ORCHESTRATOR,
            "direct egress is allowed: dev's traffic to allow_domains bypasses the upstream "
            "proxy; set proxy.direct_egress: deny to force it through Squid",
            upstream_proxy=str(proxy.upstream_proxy),
        )

    def _domains_to_seed(self) -> list[str]:
        """The allow_domains entries resolved at start-up: exact names the relay does not serve.

        A wildcard (leading ".") names no host to resolve; it is admitted when a query arrives.
        """
        out: list[str] = []
        for domain in self.config.allow_domains:
            if domain.startswith("."):
                continue
            # A domain the relay answers for must not have its real address in the allow
            # ipset. DNS hands out the gateway's address for these and deliberately skips
            # setup_domain; seeding the upstream's address here would undo that, and the
            # agent could reach it by address and miss the relay altogether.
            if self._is_relayed(domain):
                log_system_event("Domain rule skipped: the relay answers for it", domain=domain)
                continue
            out.append(domain)
        return out

    async def _seed_allow_list(self, timeout: float = SEED_LOOKUP_TIMEOUT_SECONDS) -> None:
        """#481: resolve the allow list into the ipsets, in the background, after DNS is up.

        Seeding only saves the first connection to a name a DNS round trip: until a name is
        seeded, a query for it is admitted on the DNS path exactly as a seeded one is. So it
        need not finish before port 53 opens, and a lookup that fails or times out admits
        nothing — the name waits for its first query, as it did before.

        Runs on the main loop, like reload_config and the DNS handler, so the three take turns
        at the firewall (#54); apply_domain_rule re-reads the config after its lookup.
        """
        domains = self._domains_to_seed()
        if not domains:
            return
        if self.config.proxy.direct_egress_denied():
            # #212: nothing enters the ipset in this mode, so there is nothing to resolve
            log_system_event(
                "Allow list not seeded: direct egress denied", domains=str(len(domains))
            )
            return

        log_system_event(
            "Seeding the allow list in the background",
            domains=str(len(domains)),
            concurrency=str(SEED_CONCURRENCY),
            lookup_timeout=f"{timeout:g}s",
        )
        started = time.monotonic()
        semaphore = asyncio.Semaphore(SEED_CONCURRENCY)
        # Its own threads, sized to the semaphore. A lookup that outlives its timeout keeps its
        # thread until getaddrinfo returns, so the next name may queue for one and time out
        # too; that only delays seeding, never a DNS answer on the default executor.
        executor = ThreadPoolExecutor(max_workers=SEED_CONCURRENCY, thread_name_prefix="seed-dns")

        async def seed(domain: str) -> str:
            async with semaphore:
                log_system_event(f"Applying domain rule for: {domain}")
                try:
                    applied = await asyncio.wait_for(
                        self.apply_domain_rule(domain, action="allow", executor=executor),
                        timeout,
                    )
                except TimeoutError:
                    log_warning(
                        ComponentType.ORCHESTRATOR,
                        f"Resolving {domain} timed out after {timeout:g}s; "
                        "it is admitted on its first DNS query instead",
                    )
                    return "timed_out"
                except Exception as e:
                    log_error(ComponentType.ORCHESTRATOR, f"Seeding {domain} failed: {e}")
                    return "failed"
                return "applied" if applied else "failed"

        try:
            outcomes = await asyncio.gather(*(seed(d) for d in domains))
        finally:
            # A thread still inside getaddrinfo finishes on its own; nothing waits for it.
            executor.shutdown(wait=False, cancel_futures=True)

        counts = {k: outcomes.count(k) for k in ("applied", "failed", "timed_out")}
        summary = {
            "domains": str(len(domains)),
            "applied": str(counts["applied"]),
            "failed": str(counts["failed"]),
            "timed_out": str(counts["timed_out"]),
            "seconds": f"{time.monotonic() - started:.1f}",
        }
        if counts["failed"] or counts["timed_out"]:
            log_warning(
                ComponentType.ORCHESTRATOR,
                "Allow list seeded with failures: those names are admitted on their first "
                "DNS query; check the gateway's resolver (127.0.0.11) if many failed",
                **summary,
            )
        else:
            log_system_event("Allow list seeded", **summary)

    async def initialize(self) -> bool:
        """Initialize the security gateway.

        Returns:
            True on success
        """
        log_system_event("Initializing Security Gateway...")

        # Before anything else: an upstream proxy inside our own bridge subnet fails in a way
        # that looks like a firewall problem and is not one.
        self._warn_if_upstream_proxy_is_shadowed()

        # 1. Initialize the firewall
        if not self.firewall.initialize_firewall():
            log_error(ComponentType.ORCHESTRATOR, "Firewall initialization failed")
            return False

        # 1b. Host-side FORWARD enforcement (#186): the one rule the agent cannot route around
        # lives in the host's DOCKER-USER chain, not in this container. A failure is logged
        # loudly but does not stop the gateway: the other layers still work, and the log is
        # how an operator learns that `pid: host` is missing.
        self._setup_host_enforcement()

        # 2. Configure the static IPs
        if not self.ip_manager.setup_static_ips(
            allow_ips=self.config.allow_ips,
            block_ips=self.config.block_ips,
        ):
            log_error(ComponentType.ORCHESTRATOR, "Static IP setup failed")
            return False

        # 3. Add the iptables rules for the static IPs
        if not self.firewall.setup_static_ip_rules(
            allow_ipset_name=self.ip_manager.allow_ipset_name,
            block_ipset_name=self.ip_manager.block_ipset_name,
        ):
            log_error(ComponentType.ORCHESTRATOR, "Static IP firewall rules setup failed")
            return False

        # 3b. #212: say once which egress mode is in force. With an upstream proxy configured
        # and direct egress allowed, dev's ordinary traffic to allow_domains never reaches Squid
        # — it is admitted into the ipset by its DNS answer and NATed straight out — so whatever
        # the upstream fixes (egress IP, logging, filtering) does not apply to it. Nothing used
        # to say so; it took comparing egress IPs to notice.
        self._log_egress_mode()

        # 4. The allow list's addresses are seeded in the background once DNS is up (start(),
        # #481). Until a name is seeded, a query for it is admitted on the DNS path the same way.

        # 5. Enable block logging after the static ACCEPT rules, so the LOG rule lands last and
        # only blocked packets get logged. setup_domain keeps it last for the rules added later.
        if not self.firewall.enable_block_logging():
            log_error(ComponentType.ORCHESTRATOR, "Failed to enable block logging")
            # Carry on if logging fails; the firewall itself still works

        # 6. Configure the Squid proxy, when enabled
        if self.proxy_manager:
            if not self.proxy_manager.generate_config(
                self.config.proxy_allow_domains(), self.config.proxy_denied_domains()
            ):
                log_error(ComponentType.ORCHESTRATOR, "Failed to generate Squid config")
                # Carry on if the proxy config fails; DNS and the firewall still work
            else:
                log_system_event("Squid proxy config generated")

        # 6b. 0.2.22 (#53): the upstream proxy credential lives in the secret store, which is
        # locked at start-up, so Squid came up without upstream authentication. Redo it when
        # someone unlocks rather than making them restart the gateway.
        #
        # #193: started whenever there could be a store at all, not only when the first read said
        # "pending". A store that opens later, or gets its credential later, has to be caught too,
        # and the first read cannot tell that case from a settled one. No relay in `config.yml`
        # means no store will ever appear, and then polling for one is waste.
        if self.proxy_manager and _relay_ports_of(self.config):
            self._proxy_credential_task = asyncio.create_task(self._watch_proxy_credential())

        # 6c. #456: a split-DNS upstream proxy name that failed to resolve when Squid looked it
        # up (a VPN not back yet after sleep) leaves Squid without a peer. Watch the name.
        upstream_host = _upstream_proxy_host_to_watch(
            self.config.proxy.upstream_proxy if self.config.proxy.enabled else None
        )
        if self.proxy_manager and upstream_host:
            self._upstream_dns_task = asyncio.create_task(
                self._watch_upstream_proxy_dns(upstream_host)
            )

        # 7. The relay: log an ERROR when git-relay is configured but nothing is listening
        relay_ports = _relay_ports_of(self.config)
        if relay_ports:
            self._relay_check_task = asyncio.create_task(
                self._warn_if_relay_not_listening(relay_ports[0])
            )

        log_system_event(
            "Security Gateway initialized",
            allowed_domains=str(len(self.config.allow_domains)),
            blocked_domains=str(len(self.config.block_domains)),
            allowed_ips=str(len(self.config.allow_ips)),
            blocked_ips=str(len(self.config.block_ips)),
            proxy_enabled=str(self.config.proxy.enabled),
            git_relay_domains=str(_domain_handlers_of(self.config)),
            relay_ports=str(relay_ports),
        )

        return True

    async def start(self) -> None:
        """Start the security gateway."""
        # Initialize logging
        setup_logging()

        # Initialize
        if not await self.initialize():
            log_error(ComponentType.ORCHESTRATOR, "Initialization failed, exiting")
            # Exit non-zero before DNS or anything else opens, so the container stops as failed
            # rather than as finished.
            raise SystemExit(1)

        # Start the Squid proxy, when enabled
        if self.proxy_manager and not self.proxy_manager.start():
            log_error(ComponentType.ORCHESTRATOR, "Failed to start Squid proxy")
            # Carry on if the proxy fails to start; DNS and the firewall still work

        # Keep the host-side FORWARD rules in place (#186)
        host_enforcement_task = None
        if self.host_enforcement:
            host_enforcement_task = asyncio.create_task(self.host_enforcement.watch())

        # Start watching the file, to reload automatically when config.yml changes.
        # 0.2.15: the handler runs on a watchdog thread and needs this loop to hand the reload
        # back to, so it is captured before the observer can deliver anything.
        self._main_loop = asyncio.get_running_loop()
        if self.config_observer:
            self.config_observer.start()  # type: ignore[attr-defined]
            log_system_event("Configuration file monitoring started")

        # #481: seed the allow list behind DNS, not in front of it. The firewall's default deny
        # is in place since initialize(), and a query for a name not yet seeded is admitted on
        # the DNS path, so port 53 has no reason to wait for a resolver that may be slow.
        self._seed_task = asyncio.create_task(self._seed_allow_list())

        # Start the DNS server (the main loop)
        try:
            await self.dns_server.start()
        except KeyboardInterrupt:
            log_system_event("Shutdown signal received")
        except Exception as e:
            log_error(ComponentType.ORCHESTRATOR, f"Fatal error: {e}")
        finally:
            if host_enforcement_task:
                host_enforcement_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await host_enforcement_task

            await self.cleanup()

    async def cleanup(self) -> None:
        """Release resources."""
        log_system_event("Cleaning up...")

        # It runs for the life of the gateway, so shutdown has to cancel it or the process hangs
        # on a task that is doing nothing.
        if self._proxy_credential_task:
            self._proxy_credential_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._proxy_credential_task
        if self._upstream_dns_task:
            self._upstream_dns_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._upstream_dns_task
        if self._seed_task:
            self._seed_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._seed_task

        # Stop the file watcher
        if self.config_observer:
            self.config_observer.stop()  # type: ignore[attr-defined]
            if self.config_observer.is_alive():  # type: ignore[attr-defined]
                self.config_observer.join()  # type: ignore[attr-defined]
            log_system_event("Configuration file monitoring stopped")

        # Stop the DNS server
        await self.dns_server.stop()

        # Stop the Squid proxy
        if self.proxy_manager:
            self.proxy_manager.stop()

        # Clean up the firewall
        self.firewall.cleanup()

        # Clean up the static IPs
        self.ip_manager.cleanup()

        log_system_event("Cleanup complete")

    def note_unapplied_change(self) -> None:
        """Record that config.yml changed while the window was closed.

        The count is what `check` reports; the audit line is written by the caller. A change
        nobody applied is still worth seeing — it is how an attempt to widen the rules shows up.
        """
        self._unapplied_changes += 1

    def has_unapplied_changes(self) -> bool:
        return self._unapplied_changes > 0

    def _withdraw_refused_admissions(self) -> None:
        """Remove every admitted domain that a query would no longer admit.

        Asks the DNS server's own question rather than diffing allow_domains: a diff misses the
        subdomains admitted under a dropped wildcard and a name a new block entry covers, and it
        would remove an exact name that a remaining wildcard still allows. A removal that fails
        keeps the domain tracked (remove_domain logs it), so the next reload tries it again.

        #530: the addresses the domain was admitted with are asked about too. One of them in a
        range denied now removes the whole domain; its next query admits what is still allowed.
        """
        for domain in self.firewall.tracked_domains():
            refused = self.dns_server._not_admitted_because(
                domain, self.firewall.admitted_addresses(domain)
            )
            if refused and self.firewall.remove_domain(domain):
                log_system_event("Domain admission withdrawn", domain=domain, reason=refused)

    async def reload_config(self) -> bool:
        """Reload the configuration file and apply the differences, without downtime.

        Applies the keys in RELOAD_APPLIES. A changed key in RELOAD_NEEDS_RESTART is logged by
        name and keeps its old value (#530).

        Returns:
            True on success
        """
        try:
            log_system_event("Reloading configuration...")

            # Load the new configuration
            new_config = load_config(self.config_path)

            # domain_handlers / relay / the proxy / ... are fixed at startup (the relay process,
            # the INPUT rules, Squid). Switching only part of the gateway here would create a
            # silent hang, so keep the old values and ask for a restart instead.
            new_config, needs_restart = _keep_restart_values(self.config, new_config)
            if needs_restart:
                log_error(
                    ComponentType.ORCHESTRATOR,
                    f"{' / '.join(needs_restart)} changed in config.yml; restart the container to "
                    "apply (decided at startup, not by a reload). Keeping the old values.",
                )

            # Compute the differences
            old_allow_domains = set(self.config.allow_domains)
            new_allow_domains = set(new_config.allow_domains)
            old_block_domains = set(self.config.block_domains)
            new_block_domains = set(new_config.block_domains)

            added_allow_domains = new_allow_domains - old_allow_domains
            removed_allow_domains = old_allow_domains - new_allow_domains
            added_block_domains = new_block_domains - old_block_domains
            removed_block_domains = old_block_domains - new_block_domains

            # Generate the new Squid configuration before changing anything. It is the step
            # most likely to be refused — Squid has constraints of its own — and the updates
            # below are not undoable, so a failure here used to leave DNS and the firewall on
            # the new config while Squid and self.config stayed on the old one, with the next
            # reload's diff computed from a state that never existed.
            if self.proxy_manager:
                # domain_handlers changes need a restart, so the relay may still be running with
                # the old set. Take both: a domain either side relays must not be served here.
                denied = sorted(
                    set(self.config.proxy_denied_domains()) | set(new_config.proxy_denied_domains())
                )
                allowed = [
                    d for d in new_config.allow_domains if d.lower().rstrip(".") not in set(denied)
                ]
                # #530: Squid's destination ACLs follow resolve_deny_cidrs / resolve_allow_cidrs
                pm = self.proxy_manager
                kept = (pm.denied_destinations, pm.allowed_destinations)
                pm.denied_destinations, pm.allowed_destinations = self._squid_destinations(
                    new_config
                )
                if not pm.generate_config(allowed, denied):
                    pm.denied_destinations, pm.allowed_destinations = kept
                    log_error(ComponentType.ORCHESTRATOR, "Failed to regenerate Squid config")
                    return False

            # Update the DNS server
            self._apply_to_dns(new_config)

            # Withdraw what DNS would no longer admit, now that it has the new lists
            self._withdraw_refused_admissions()

            # Re-apply allow_ips / block_ips. These used to be read only at start-up, so
            # adding an address to block_ips did nothing until the container was restarted —
            # and nothing said so, which is the wrong way round for a blocklist.
            if not self.ip_manager.setup_static_ips(
                allow_ips=new_config.allow_ips,
                block_ips=new_config.block_ips,
            ):
                log_error(ComponentType.ORCHESTRATOR, "Static IP reload failed")
                return False

            # Tell Squid to read what was written above.
            if self.proxy_manager and not self.proxy_manager.reload_config():
                log_error(ComponentType.ORCHESTRATOR, "Failed to reload Squid config")
                return False

            # Swap in the new configuration
            egress_switched = (
                self.config.proxy.direct_egress_denied() != new_config.proxy.direct_egress_denied()
            )
            self.config = new_config
            if egress_switched:
                self._log_egress_mode()

            outcome = {
                "added_allow_domains": str(len(added_allow_domains)),
                "removed_allow_domains": str(len(removed_allow_domains)),
                "added_block_domains": str(len(added_block_domains)),
                "removed_block_domains": str(len(removed_block_domains)),
            }
            if needs_restart:
                log_warning(
                    ComponentType.ORCHESTRATOR,
                    "Configuration reloaded; applied, but these need a restart: "
                    + ", ".join(needs_restart),
                    **outcome,
                )
            else:
                log_system_event("Configuration reloaded successfully", **outcome)

            return True

        except Exception as e:
            log_error(ComponentType.ORCHESTRATOR, f"Failed to reload configuration: {e}")
            return False

    async def restart_services(self) -> bool:
        """Restart the services, with a few seconds of downtime.

        Returns:
            True on success
        """
        try:
            log_system_event("Restarting services...")

            # 1. Stop the DNS server
            await self.dns_server.stop()
            log_system_event("DNS server stopped")

            # 2. Stop the proxy, when enabled
            if self.proxy_manager:
                self.proxy_manager.stop()
                log_system_event("Proxy stopped")

            # 3. Reload the configuration
            reloaded, needs_restart = _keep_restart_values(
                self.config, load_config(self.config_path)
            )
            if needs_restart:
                log_error(
                    ComponentType.ORCHESTRATOR,
                    f"{' / '.join(needs_restart)} changed; restart the container to apply. "
                    "Keeping the old values.",
                )
            self.config = reloaded
            log_system_event("Configuration reloaded")

            # 4. Update the DNS server settings
            self._apply_to_dns(self.config)
            self._withdraw_refused_admissions()

            # 5. Restart the DNS server
            await self.dns_server.start()
            log_system_event("DNS server restarted")

            # 6. Restart the proxy, when enabled
            if self.proxy_manager:
                (
                    self.proxy_manager.denied_destinations,
                    self.proxy_manager.allowed_destinations,
                ) = self._squid_destinations(self.config)
                if not self.proxy_manager.generate_config(
                    self.config.proxy_allow_domains(), self.config.proxy_denied_domains()
                ):
                    log_error(ComponentType.ORCHESTRATOR, "Failed to regenerate Squid config")
                    return False
                if not self.proxy_manager.start():
                    log_error(ComponentType.ORCHESTRATOR, "Failed to start Proxy")
                    return False
                log_system_event("Proxy restarted")

            log_system_event("Services restarted successfully")
            return True

        except Exception as e:
            log_error(ComponentType.ORCHESTRATOR, f"Failed to restart services: {e}")
            return False


async def main() -> None:
    """Main entry point."""
    orchestrator = SecurityGatewayOrchestrator()
    await orchestrator.start()


if __name__ == "__main__":
    asyncio.run(main())
