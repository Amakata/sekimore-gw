"""Firewall management - dynamic iptables/ipset rule handling."""

import functools
import hashlib
import subprocess
import threading
from collections.abc import Callable
from typing import Any, TypeVar

from .logger import ComponentType, log_error, log_system_event


def _ipset_name(domain: str) -> str:
    """The ipset holding a domain's addresses. At most 31 characters, and unique per domain.

    Truncating to 31 made two domains that agree on their first 25 characters share one set,
    and setup_domain destroys and recreates it on every resolution — so one domain's addresses
    would drop the other's, and removing either would take both. A wildcard entry means the
    subdomains are created as they are resolved, so the pair need not both be in the config.
    Names short enough to survive intact keep their readable form.
    """
    readable = f"allow_{domain.replace('.', '_').replace('*', 'wildcard')}"
    if len(readable) <= 31:
        return readable
    # 7 for the prefix leaves 24 for the digest, which is well clear of a collision.
    digest = hashlib.sha256(domain.encode()).hexdigest()[:24]
    return f"allow_h{digest}"


def _is_lan_only(domain: str) -> bool:
    """A LAN-only name (ends in .lan, or is a bare container name): its rule matches -i only.

    One function for setup_domain and remove_domain: iptables -D matches the whole rule spec,
    so a delete built differently from the add fails and leaves the rule in place.
    """
    return domain.endswith(".lan") or "." not in domain


F = TypeVar("F", bound=Callable[..., Any])


def _serialized(method: F) -> F:
    """Run under the firewall's rules lock.

    0.2.15: the config watcher and the DNS handler both reach these. `domain_ipsets` had no lock,
    and the NFLOG bracket is worse than a plain race: `setup_domain` and `remove_domain` each
    remove the LOG rule, change the ACCEPTs and put the LOG rule back, so two brackets crossing
    can leave it ahead of the ACCEPTs or drop it — blocked packets stop being logged, or every
    packet is.

    Reentrant, because `update_domain_ips` calls `setup_domain` and `cleanup` calls
    `remove_domain`.
    """

    @functools.wraps(method)
    def wrapper(self: "FirewallManager", *args: Any, **kwargs: Any) -> Any:
        with self._rules_lock:
            return method(self, *args, **kwargs)

    return wrapper  # type: ignore[return-value]


class FirewallManager:
    """iptables/ipset-based firewall management."""

    def __init__(
        self,
        wan_interface: str,
        lan_interface: str,
        relay_ports: list[int] | None = None,
        allowed_ports: list[int] | None = None,
    ):
        """Initialize the manager.

        Args:
            wan_interface: WAN-side interface (internet side, detected dynamically by the orchestrator)
            lan_interface: LAN-side interface (local network side, detected dynamically by the orchestrator)
            relay_ports: TCP ports to open on lan_if INPUT for the relay (no rules are added if empty)
            allowed_ports: Destination TCP ports allowed towards allowlisted domains / IPs (empty means all ports, as before)
        """
        self.wan_if = wan_interface
        self.lan_if = lan_interface
        self.relay_ports: list[int] = list(relay_ports or [])
        self.allowed_ports: list[int] = list(allowed_ports or [])
        self.domain_ipsets: dict[str, str] = {}  # domain -> ipset_name
        # #530: what each domain's set holds, so a reload that denies an address range can
        # find the domains admitted with an address in it
        self.domain_addresses: dict[str, list[str]] = {}
        # Guards domain_ipsets and the NFLOG bracket (see _serialized)
        self._rules_lock = threading.RLock()

        # iptables/ipset commands (the legacy variant)
        self.iptables_cmd = "iptables-legacy"
        self.ipset_cmd = "ipset"

    def _run_command(self, cmd: list[str]) -> bool:
        """Run a command.

        Args:
            cmd: Command and arguments

        Returns:
            True on success
        """
        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            return True
        except subprocess.CalledProcessError as e:
            # Ignore "already exists" errors (an add whose rule is already present)
            if "already" in e.stderr.lower():
                return True
            # Treat "does not exist" / "no chain" as a failed delete, so that the
            # while True loop in _remove_block_log_rule() terminates
            if "exist" in e.stderr.lower() or "no chain" in e.stderr.lower():
                return False
            log_error(
                ComponentType.FIREWALL,
                f"Command failed: {' '.join(cmd)}: {e.stderr}",
            )
            return False
        except FileNotFoundError:
            log_error(ComponentType.FIREWALL, f"Command not found: {cmd[0]}")
            return False

    def _run_required(self, cmd: list[str], why: str) -> bool:
        """Run a command the gateway's isolation rests on; log an error naming it if it fails.

        Args:
            cmd: Command and arguments
            why: What is left open without it, for the log line

        Returns:
            True on success
        """
        if self._run_command(cmd):
            return True
        log_error(
            ComponentType.FIREWALL,
            f"Required firewall command failed: {' '.join(cmd)} ({why})",
        )
        return False

    def initialize_firewall(self) -> bool:
        """Initialize the firewall.

        Returns:
            True on success. False when flushing the filter table or setting the INPUT / FORWARD
            DROP policy failed: without them traffic that should be dropped may be allowed. The
            other commands only add ACCEPT rules or restate a default, so a failure of one of
            them leaves less allowed, not more.
        """
        log_system_event("Initializing firewall...")

        # 1. sysctl settings are already applied by the sysctls section of docker-compose.yml
        # (net.ipv4.ip_forward=1, net.ipv4.conf.*.send_redirects=0)

        # 2. Flush existing rules (Docker DNS NAT rules are preserved)
        if not self._run_required(
            [self.iptables_cmd, "-F"], "rules left from before may still allow traffic"
        ):
            return False
        # Never flush the whole NAT table: that would drop Docker DNS's 127.0.0.11
        # redirect rules. Only sekimore's own POSTROUTING rules are removed.
        # WARNING: `iptables -t nat -F` deletes the NAT rules for 127.0.0.11.
        self._run_command([self.iptables_cmd, "-X"])

        # 3. Default policies
        # Reject inbound traffic
        if not self._run_required(
            [self.iptables_cmd, "-P", "INPUT", "DROP"], "inbound traffic is not denied by default"
        ):
            return False
        self._run_command([self.iptables_cmd, "-P", "OUTPUT", "ACCEPT"])  # Allow our own outbound
        # Forwarding only via explicit rules
        if not self._run_required(
            [self.iptables_cmd, "-P", "FORWARD", "DROP"],
            "forwarded traffic is not denied by default",
        ):
            return False

        # 4. NAT (MASQUERADE)
        if not self._run_command(
            [
                self.iptables_cmd,
                "-t",
                "nat",
                "-A",
                "POSTROUTING",
                "-o",
                self.wan_if,
                "-j",
                "MASQUERADE",
            ]
        ):
            return False

        # 5. Allow loopback (INPUT/OUTPUT)
        self._run_command([self.iptables_cmd, "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"])
        self._run_command([self.iptables_cmd, "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"])

        # 6. Allow established connections (INPUT/OUTPUT/FORWARD)
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "INPUT",
                "-m",
                "state",
                "--state",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]
        )
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "OUTPUT",
                "-m",
                "state",
                "--state",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]
        )
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "FORWARD",
                "-m",
                "state",
                "--state",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]
        )

        # 7. INPUT: allow only the minimum access to sekimore itself
        # ICMP (ping) - connectivity checks from the LAN side
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "INPUT",
                "-i",
                self.lan_if,
                "-p",
                "icmp",
                "-j",
                "ACCEPT",
            ]
        )
        # DNS (53/udp) - DNS queries from ai-agent
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "INPUT",
                "-i",
                self.lan_if,
                "-p",
                "udp",
                "--dport",
                "53",
                "-j",
                "ACCEPT",
            ]
        )
        # DNS (53/tcp) - DNS probing from ai-agent (agent-setup.sh uses /dev/tcp)
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "INPUT",
                "-i",
                self.lan_if,
                "-p",
                "tcp",
                "--dport",
                "53",
                "-j",
                "ACCEPT",
            ]
        )
        # Squid Proxy (3128/tcp) - HTTP/HTTPS requests from ai-agent
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "INPUT",
                "-i",
                self.lan_if,
                "-p",
                "tcp",
                "--dport",
                "3128",
                "-j",
                "ACCEPT",
            ]
        )
        # The relay (sekimore-relay) - SSH(git) / HTTP API / 443 from ai-agent, on lan_if only.
        # When relay_ports is empty (no domain_handlers) the command sequence is unchanged.
        for relay_port in self.relay_ports:
            self._run_command(
                [
                    self.iptables_cmd,
                    "-A",
                    "INPUT",
                    "-i",
                    self.lan_if,
                    "-p",
                    "tcp",
                    "--dport",
                    str(relay_port),
                    "-j",
                    "ACCEPT",
                ]
            )
        # Web UI (8080/tcp) - administrator access
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "INPUT",
                "-p",
                "tcp",
                "--dport",
                "8080",
                "-j",
                "ACCEPT",
            ]
        )

        # 8. OUTPUT: allow the traffic sekimore itself needs
        # Docker's built-in DNS (127.0.0.11) - all ports, because the port is dynamic:
        # Docker DNS does not actually listen on 53 but on a random high port (e.g. 51116)
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "OUTPUT",
                "-d",
                "127.0.0.11",
                "-j",
                "ACCEPT",
            ]
        )
        # Upstream DNS (53/udp) - name resolution
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "OUTPUT",
                "-p",
                "udp",
                "--dport",
                "53",
                "-j",
                "ACCEPT",
            ]
        )
        # HTTP/HTTPS (80/443) - package downloads, upstream proxy, etc.
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "OUTPUT",
                "-p",
                "tcp",
                "--dport",
                "80",
                "-j",
                "ACCEPT",
            ]
        )
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "OUTPUT",
                "-p",
                "tcp",
                "--dport",
                "443",
                "-j",
                "ACCEPT",
            ]
        )
        # Upstream proxy (3128/8080) - for connecting to a corporate proxy
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "OUTPUT",
                "-p",
                "tcp",
                "--dport",
                "3128",
                "-j",
                "ACCEPT",
            ]
        )
        self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "OUTPUT",
                "-p",
                "tcp",
                "--dport",
                "8080",
                "-j",
                "ACCEPT",
            ]
        )

        log_system_event(
            "Firewall initialized",
            wan_if=self.wan_if,
            lan_if=self.lan_if,
        )
        return True

    @_serialized
    def enable_block_logging(self) -> bool:
        """Enable logging of blocked packets.

        Call this after all ACCEPT rules are in place. Packets that reach the end of
        the FORWARD chain (i.e. the ones that get blocked) are logged.

        Returns:
            True on success
        """
        log_system_event("Enabling firewall block logging...")
        result = self._add_block_log_rule()

        if result:
            log_system_event("Firewall block logging enabled")
        else:
            log_error(ComponentType.FIREWALL, "Failed to enable block logging")

        return result

    def _add_block_log_rule(self) -> bool:
        """Add the NFLOG rule (internal helper).

        Logging happens in user space via ulogd2, which also works inside Docker.
        NFLOG is the successor to ULOG and is supported by current kernels.

        Returns:
            True on success
        """
        return self._run_command(
            [
                self.iptables_cmd,
                "-A",
                "FORWARD",
                "-j",
                "NFLOG",
                "--nflog-group",
                "1",
                "--nflog-prefix",
                "[FIREWALL-BLOCK] ",
            ]
        )

    def _remove_block_log_rule(self) -> bool:
        """Remove the NFLOG rule (internal helper).

        Removes every NFLOG rule if more than one is present.

        Returns:
            True on success (also True when no rule exists)
        """
        # Loop, since several NFLOG rules may be present
        while True:
            result = self._run_command(
                [
                    self.iptables_cmd,
                    "-D",
                    "FORWARD",
                    "-j",
                    "NFLOG",
                    "--nflog-group",
                    "1",
                    "--nflog-prefix",
                    "[FIREWALL-BLOCK] ",
                ]
            )
            # Stop once the delete fails, meaning no rule is left
            if not result:
                break

        return True

    def _forward_accept_rules(
        self, ipset_name: str, is_lan_only: bool | None, action: str = "-A"
    ) -> list[list[str]]:
        """Build the FORWARD ACCEPT rules targeting an ipset.

        With allowed_ports empty this is a single rule covering all ports, as before;
        otherwise one `-p tcp --dport <port>` rule per port. is_lan_only=None is for
        static IPs (no interface match). action is "-A" (add) or "-D" (delete).
        """
        base = [self.iptables_cmd, action, "FORWARD"]
        if is_lan_only is True:
            base += ["-i", self.lan_if]
        elif is_lan_only is False:
            base += ["-i", self.lan_if, "-o", self.wan_if]
        tail = ["-m", "set", "--match-set", ipset_name, "dst", "-j", "ACCEPT"]
        if not self.allowed_ports:
            return [base + tail]
        return [base + ["-p", "tcp", "--dport", str(port)] + tail for port in self.allowed_ports]

    @_serialized
    def setup_domain(self, domain: str, ips: list[str]) -> bool:
        """Set up the ipset and iptables rules for a domain.

        Args:
            domain: Domain name
            ips: IPs to allow

        Returns:
            True on success
        """
        ipset_name = _ipset_name(domain)

        is_lan_only = _is_lan_only(domain)

        # Keep only IPv4 addresses
        ipv4_ips = [ip for ip in ips if ":" not in ip]

        # With no IPv4 address, keep the existing ipset (guards against IPv6-only answers)
        if not ipv4_ips:
            return True

        # Drop the existing rules for this ipset to avoid duplicates; with allowed_ports
        # set, that means the per-port rules
        for rule in self._forward_accept_rules(ipset_name, is_lan_only, action="-D"):
            self._run_command(rule)

        # Destroy the existing ipset
        self._run_command([self.ipset_cmd, "destroy", ipset_name])

        # Create the ipset (hash:ip, IPv4)
        if not self._run_command(
            [self.ipset_cmd, "create", ipset_name, "hash:ip", "family", "inet"]
        ):
            return False

        # Add the IPv4 addresses
        for ip in ipv4_ips:
            self._run_command([self.ipset_cmd, "add", ipset_name, ip])

        # Temporarily remove the LOG rule
        self._remove_block_log_rule()

        # Add the iptables rules, matching on interface (one rule per -p tcp --dport when
        # allowed_ports is set). LAN-only traffic (sekimore.lan etc.) matches -i only;
        # WAN-bound traffic matches both -i and -o.
        for rule in self._forward_accept_rules(ipset_name, is_lan_only, action="-A"):
            self._run_command(rule)

        # Re-add the LOG rule so it sits after the ACCEPT rules
        self._add_block_log_rule()

        self.domain_ipsets[domain] = ipset_name
        self.domain_addresses[domain] = ipv4_ips

        log_system_event(
            "Domain firewall rule added",
            domain=domain,
            ipset=ipset_name,
            ip_count=str(len(ips)),
            is_lan_only=str(is_lan_only),
        )

        return True

    @_serialized
    def update_domain_ips(self, domain: str, new_ips: list[str]) -> bool:
        """Update a domain's IP list, e.g. when the TTL expires.

        Args:
            domain: Domain name
            new_ips: New IP list

        Returns:
            True on success
        """
        if domain not in self.domain_ipsets:
            return self.setup_domain(domain, new_ips)

        ipset_name = self.domain_ipsets[domain]

        # Read back the current members
        try:
            result = subprocess.run(
                [self.ipset_cmd, "list", ipset_name],
                check=True,
                capture_output=True,
                text=True,
            )
            existing_ips = set()
            in_members = False
            for line in result.stdout.splitlines():
                if line.startswith("Members:"):
                    in_members = True
                    continue
                if in_members and line.strip():
                    existing_ips.add(line.strip())

        except subprocess.CalledProcessError:
            existing_ips = set()

        new_ips_set = set(new_ips)

        # Apply the difference
        ips_to_add = new_ips_set - existing_ips
        ips_to_remove = existing_ips - new_ips_set

        for ip in ips_to_add:
            self._run_command([self.ipset_cmd, "add", ipset_name, ip])

        for ip in ips_to_remove:
            self._run_command([self.ipset_cmd, "del", ipset_name, ip])
        self.domain_addresses[domain] = sorted(new_ips_set)

        if ips_to_add or ips_to_remove:
            log_system_event(
                "Domain IPs updated",
                domain=domain,
                added=str(len(ips_to_add)),
                removed=str(len(ips_to_remove)),
            )

        return True

    @_serialized
    def tracked_domains(self) -> list[str]:
        """The domains whose addresses are admitted, as a snapshot taken under the lock."""
        return list(self.domain_ipsets)

    @_serialized
    def admitted_addresses(self, domain: str) -> list[str]:
        """The addresses `domain`'s set was last programmed with (empty when not known)."""
        return list(self.domain_addresses.get(domain, ()))

    @_serialized
    def remove_domain(self, domain: str) -> bool:
        """Remove a domain's rules.

        Args:
            domain: Domain name

        Returns:
            True on success. False when a rule could not be deleted or the set could not be
            destroyed; the domain then stays tracked, since its addresses may still be admitted.
        """
        if domain not in self.domain_ipsets:
            return True

        ipset_name = self.domain_ipsets[domain]

        # Delete exactly what setup_domain added: iptables -D matches the whole rule spec, so
        # a spec without its interfaces fails, and the set stays referenced and admitted.
        is_lan_only = _is_lan_only(domain)
        rules_deleted = True
        for rule in self._forward_accept_rules(ipset_name, is_lan_only, action="-D"):
            rules_deleted &= self._run_command(rule)

        # Destroy the ipset (refused while a rule still references it)
        set_destroyed = self._run_command([self.ipset_cmd, "destroy", ipset_name])

        if not (rules_deleted and set_destroyed):
            log_error(
                ComponentType.FIREWALL,
                f"Failed to remove the firewall rules for {domain} (ipset {ipset_name}): "
                f"rules deleted={rules_deleted}, set destroyed={set_destroyed}; "
                "its addresses may still be allowed",
            )
            return False

        del self.domain_ipsets[domain]
        self.domain_addresses.pop(domain, None)

        log_system_event("Domain firewall rule removed", domain=domain)

        return True

    def setup_static_ip_rules(self, allow_ipset_name: str, block_ipset_name: str) -> bool:
        """Set up the iptables rules for static IPs.

        Args:
            allow_ipset_name: ipset name for allowlisted IPs
            block_ipset_name: ipset name for denied IPs

        Returns:
            True on success. False when the block rule could not be inserted: block_ips would
            not apply. A failed allow rule leaves less allowed, so it does not count.
        """
        # Block rule first, so it takes precedence
        if not self._run_required(
            [
                self.iptables_cmd,
                "-I",
                "FORWARD",
                "1",
                "-m",
                "set",
                "--match-set",
                block_ipset_name,
                "dst",
                "-j",
                "DROP",
            ],
            "block_ips would not be blocked",
        ):
            return False

        # Allow rule (one per port when allowed_ports is set)
        for rule in self._forward_accept_rules(allow_ipset_name, None, action="-A"):
            self._run_command(rule)

        log_system_event(
            "Static IP firewall rules added",
            allow_set=allow_ipset_name,
            block_set=block_ipset_name,
        )

        return True

    @_serialized
    def cleanup(self) -> None:
        """Tear down the firewall rules."""
        # Remove every domain rule
        for domain in list(self.domain_ipsets.keys()):
            self.remove_domain(domain)

        # Flush iptables (Docker DNS NAT rules are preserved)
        self._run_command([self.iptables_cmd, "-F"])
        # Do not flush the NAT table, to preserve the Docker DNS rules
        self._run_command([self.iptables_cmd, "-X"])

        log_system_event("Firewall cleaned up")
