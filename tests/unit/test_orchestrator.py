"""Unit tests for orchestrator module."""

import asyncio
import contextlib
import json
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.config import Config, relay_fingerprint
from src.orchestrator import (
    ReloadWindow,
    SecurityGatewayOrchestrator,
    _relay_settings_changed,
    _SquidPeerLog,
    _upstream_proxy_host_to_watch,
)


def store_with(old):
    """#334: a store whose per-person values are empty and whose pre-#334 record is `old`.

    A locked store is locked for every key.
    """

    from src.secret_store import Locked, NotFound

    def get(namespace, name, sock_path=None):
        if isinstance(old, Locked):
            return Locked()
        if namespace == "var":
            return NotFound()
        return old

    return get


def describe_security_gateway_orchestrator():
    """SecurityGatewayOrchestrator unit tests."""

    @patch("subprocess.run")
    @patch("os.getenv")
    def it_detects_network_interfaces_from_docker_api(mock_getenv, mock_run):
        """Test _detect_network_interfaces_from_docker_api successful detection."""
        # Mock environment variables
        mock_getenv.side_effect = lambda key, default=None: {
            "PROJECT_NAME": "test-project",
            "INTERNAL_NETWORK_NAME": "internal-net",
            "INTERNET_NETWORK_NAME": "internet",
        }.get(key, default)

        # Mock hostname command
        hostname_mock = Mock()
        hostname_mock.stdout = "container123\n"

        # Mock docker inspect command with proper network data
        inspect_mock = Mock()
        inspect_data = [
            {
                "NetworkSettings": {
                    "Networks": {
                        "test-project_internal-net": {"IPAddress": "172.20.0.2"},
                        "test-project_internet": {"IPAddress": "172.21.0.2"},
                    }
                }
            }
        ]
        inspect_mock.stdout = json.dumps(inspect_data)

        # Mock ip addr show commands
        eth0_mock = Mock()
        eth0_mock.returncode = 0
        eth0_mock.stdout = "inet 172.20.0.2/24"

        eth1_mock = Mock()
        eth1_mock.returncode = 0
        eth1_mock.stdout = "inet 172.21.0.2/24"

        def run_side_effect(cmd, **kwargs):
            if cmd == ["hostname"]:
                return hostname_mock
            elif cmd[0] == "docker" and "inspect" in cmd:
                return inspect_mock
            elif "eth0" in cmd:
                return eth0_mock
            elif "eth1" in cmd:
                return eth1_mock
            else:
                result = Mock()
                result.returncode = 1
                return result

        mock_run.side_effect = run_side_effect

        result = SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api()

        assert result is not None
        internet_if, internal_if, internal_ip, internet_ip, internal_gw, internal_subnet = result
        assert internet_if == "eth1"
        assert internal_if == "eth0"
        assert internal_ip == "172.20.0.2"
        assert internet_ip == "172.21.0.2"
        assert internal_gw == "172.21.0.1"
        assert internal_subnet == "172.20.0.0/16"  # Calculated from IP and prefix length

    @patch("os.getenv", return_value=None)
    def it_returns_none_when_project_name_not_set(mock_getenv):
        """Test returns None when PROJECT_NAME is not set."""
        result = SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api()
        assert result is None

    @patch("subprocess.run")
    @patch("os.getenv")
    def it_handles_docker_api_failure(mock_getenv, mock_run):
        """Test handles Docker API failures gracefully."""
        mock_getenv.side_effect = lambda key, default=None: {
            "PROJECT_NAME": "test-project",
        }.get(key, default)

        mock_run.side_effect = Exception("Docker API error")

        result = SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api()
        assert result is None

    @patch("subprocess.run")
    def it_sets_up_default_route(mock_run):
        """Test _setup_default_route sets up routing."""
        mock_run.return_value = Mock(returncode=0)

        result = SecurityGatewayOrchestrator._setup_default_route("192.168.1.1", "eth0")

        assert result is True
        # Verify route commands were called
        assert mock_run.call_count >= 2

    @patch("subprocess.run")
    def it_handles_route_setup_failure(mock_run):
        """Test handles route setup failures."""
        mock_run.side_effect = Exception("Route setup failed")

        result = SecurityGatewayOrchestrator._setup_default_route("192.168.1.1", "eth0")

        assert result is False

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._setup_default_route")
    @patch("src.orchestrator.FirewallManager")
    @patch("src.orchestrator.DNSServer")
    @patch("src.orchestrator.StaticIPManager")
    def it_initializes_with_config_path(
        mock_static_ip, mock_dns, mock_firewall, mock_route, mock_detect, mock_load_config
    ):
        """Test initialization with config path."""
        # Mock config
        mock_config = Mock()
        mock_config.allow_domains = ["example.com"]
        mock_config.block_domains = []
        mock_config.priority_ips = []
        mock_config.network.static_allow_ips = []
        mock_config.network.static_block_ips = []
        mock_config.proxy.enabled = False
        mock_config.resolve_deny_cidrs = []
        mock_config.resolve_allow_cidrs = []
        mock_load_config.return_value = mock_config

        # Mock network detection (6 values: internet_if, internal_if, internal_ip, internet_ip, internet_gw, internal_subnet)
        mock_detect.return_value = (
            "eth1",
            "eth0",
            "172.20.0.2",
            "172.21.0.2",
            "172.21.0.1",
            "172.20.0.0/16",
        )
        mock_route.return_value = True

        config_path = Path("/etc/sekimore/config.yml")
        orchestrator = SecurityGatewayOrchestrator(config_path=config_path)

        assert orchestrator.config == mock_config
        assert orchestrator.firewall is not None
        mock_load_config.assert_called_once_with(config_path)

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces")
    @patch("src.orchestrator.FirewallManager")
    @patch("src.orchestrator.DNSServer")
    @patch("src.orchestrator.StaticIPManager")
    def it_handles_network_detection_failure_with_fallback(
        mock_static_ip,
        mock_dns,
        mock_firewall,
        mock_static_detect,
        mock_docker_detect,
        mock_load_config,
    ):
        """Test handles Docker API detection failure and falls back to static detection."""
        mock_config = Mock()
        mock_config.allow_domains = []
        mock_config.block_domains = []
        mock_config.priority_ips = []
        mock_config.network.static_allow_ips = []
        mock_config.network.static_block_ips = []
        mock_config.network.lan_subnets = ["10.100.0.0/16"]
        mock_config.proxy.enabled = False
        mock_config.resolve_deny_cidrs = []
        mock_config.resolve_allow_cidrs = []
        mock_load_config.return_value = mock_config

        # Docker API detection fails
        mock_docker_detect.return_value = None
        # Static detection succeeds
        mock_static_detect.return_value = ("eth0", "eth1", "10.100.0.2")

        orchestrator = SecurityGatewayOrchestrator(config_path=Path("/etc/sekimore/config.yml"))

        # Should successfully fall back to static detection
        assert orchestrator.config == mock_config
        assert orchestrator.firewall is not None
        mock_static_detect.assert_called_once()

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._setup_default_route")
    @patch("src.orchestrator.FirewallManager")
    def it_initializes_firewall_manager(mock_firewall, mock_route, mock_detect, mock_load_config):
        """Test FirewallManager is initialized."""
        mock_config = Mock()
        mock_config.allow_domains = []
        mock_config.block_domains = []
        mock_config.priority_ips = []
        mock_config.network.static_allow_ips = []
        mock_config.network.static_block_ips = []
        mock_config.proxy.enabled = False
        mock_config.resolve_deny_cidrs = []
        mock_config.resolve_allow_cidrs = []
        mock_load_config.return_value = mock_config

        mock_detect.return_value = (
            "eth1",
            "eth0",
            "172.20.0.2",
            "172.21.0.2",
            "172.21.0.1",
            "172.20.0.0/16",
        )
        mock_route.return_value = True

        SecurityGatewayOrchestrator(config_path=Path("/etc/sekimore/config.yml"))

        # Verify FirewallManager was instantiated
        mock_firewall.assert_called_once()

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._setup_default_route")
    @patch("src.orchestrator.DNSServer")
    def it_initializes_dns_server(mock_dns, mock_route, mock_detect, mock_load_config):
        """Test DNSServer is initialized."""
        mock_config = Mock()
        mock_config.allow_domains = []
        mock_config.block_domains = []
        mock_config.priority_ips = []
        mock_config.network.static_allow_ips = []
        mock_config.network.static_block_ips = []
        mock_config.proxy.enabled = False
        mock_config.resolve_deny_cidrs = []
        mock_config.resolve_allow_cidrs = []
        mock_load_config.return_value = mock_config

        mock_detect.return_value = (
            "eth1",
            "eth0",
            "172.20.0.2",
            "172.21.0.2",
            "172.21.0.1",
            "172.20.0.0/16",
        )
        mock_route.return_value = True

        SecurityGatewayOrchestrator(config_path=Path("/etc/sekimore/config.yml"))

        # Verify DNSServer was instantiated
        mock_dns.assert_called_once()

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._setup_default_route")
    @patch("src.orchestrator.StaticIPManager")
    def it_initializes_static_ip_manager(mock_ip_mgr, mock_route, mock_detect, mock_load_config):
        """Test StaticIPManager is initialized."""
        mock_config = Mock()
        mock_config.allow_domains = []
        mock_config.block_domains = []
        mock_config.priority_ips = []
        mock_config.network.static_allow_ips = ["1.2.3.4"]
        mock_config.network.static_block_ips = ["10.0.0.1"]
        mock_config.proxy.enabled = False
        mock_config.resolve_deny_cidrs = []
        mock_config.resolve_allow_cidrs = []
        mock_load_config.return_value = mock_config

        mock_detect.return_value = (
            "eth1",
            "eth0",
            "172.20.0.2",
            "172.21.0.2",
            "172.21.0.1",
            "172.20.0.0/16",
        )
        mock_route.return_value = True

        SecurityGatewayOrchestrator(config_path=Path("/etc/sekimore/config.yml"))

        # Verify StaticIPManager was instantiated
        mock_ip_mgr.assert_called_once()

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._setup_default_route")
    @patch("src.orchestrator.ProxyManager")
    def it_initializes_proxy_manager_when_enabled(
        mock_proxy, mock_route, mock_detect, mock_load_config
    ):
        """Test ProxyManager is initialized when enabled."""
        mock_config = Mock()
        mock_config.allow_domains = []
        mock_config.block_domains = []
        mock_config.priority_ips = []
        mock_config.network.static_allow_ips = []
        mock_config.network.static_block_ips = []
        mock_config.proxy.enabled = True
        mock_config.resolve_deny_cidrs = []
        mock_config.resolve_allow_cidrs = []
        mock_config.proxy.port = 3128
        mock_config.proxy.allow_domains = []
        mock_config.proxy.cache_enabled = True
        mock_config.proxy.cache_size_mb = 1000
        mock_config.proxy.upstream_proxy = None
        mock_load_config.return_value = mock_config

        mock_detect.return_value = (
            "eth1",
            "eth0",
            "172.20.0.2",
            "172.21.0.2",
            "172.21.0.1",
            "172.20.0.0/16",
        )
        mock_route.return_value = True

        SecurityGatewayOrchestrator(config_path=Path("/etc/sekimore/config.yml"))

        # Verify ProxyManager was instantiated
        mock_proxy.assert_called_once()

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._setup_default_route")
    def it_does_not_initialize_proxy_when_disabled(mock_route, mock_detect, mock_load_config):
        """Test ProxyManager is not initialized when disabled."""
        mock_config = Mock()
        mock_config.allow_domains = []
        mock_config.block_domains = []
        mock_config.priority_ips = []
        mock_config.network.static_allow_ips = []
        mock_config.network.static_block_ips = []
        mock_config.proxy.enabled = False
        mock_config.resolve_deny_cidrs = []
        mock_config.resolve_allow_cidrs = []
        mock_load_config.return_value = mock_config

        mock_detect.return_value = (
            "eth1",
            "eth0",
            "172.20.0.2",
            "172.21.0.2",
            "172.21.0.1",
            "172.20.0.0/16",
        )
        mock_route.return_value = True

        orchestrator = SecurityGatewayOrchestrator(config_path=Path("/etc/sekimore/config.yml"))

        assert orchestrator.proxy_manager is None

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._setup_default_route")
    @patch("src.orchestrator.FirewallManager")
    @patch("src.orchestrator.DNSServer")
    @patch("src.orchestrator.StaticIPManager")
    def it_stores_priority_ips(
        mock_static_ip, mock_dns, mock_firewall, mock_route, mock_detect, mock_load_config
    ):
        """Test initialization processes priority IPs."""
        # Mock config
        mock_config = Mock()
        mock_config.allow_domains = []
        mock_config.block_domains = []
        mock_config.priority_ips = ["8.8.8.8", "1.1.1.1"]
        mock_config.network.static_allow_ips = []
        mock_config.network.static_block_ips = []
        mock_config.proxy.enabled = False
        mock_config.resolve_deny_cidrs = []
        mock_config.resolve_allow_cidrs = []
        mock_load_config.return_value = mock_config

        mock_detect.return_value = (
            "eth1",
            "eth0",
            "172.20.0.2",
            "172.21.0.2",
            "172.21.0.1",
            "172.20.0.0/16",
        )
        mock_route.return_value = True

        orchestrator = SecurityGatewayOrchestrator(config_path=Path("/etc/sekimore/config.yml"))

        # Verify priority_ips were stored
        assert orchestrator.config.priority_ips == ["8.8.8.8", "1.1.1.1"]

    @patch("subprocess.run")
    def it_detects_network_interfaces_from_static_subnet(mock_run):
        """Test _detect_network_interfaces detects from LAN subnets."""
        # Mock ip addr show output with multiple interfaces
        mock_run.return_value = Mock(
            stdout="""
1: lo: <LOOPBACK,UP,LOWER_UP>
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>
    inet 10.100.0.2/16 brd 10.100.255.255 scope global eth0
3: eth1: <BROADCAST,MULTICAST,UP,LOWER_UP>
    inet 172.16.0.2/24 brd 172.16.0.255 scope global eth1
"""
        )

        result = SecurityGatewayOrchestrator._detect_network_interfaces(["10.100.0.0/16"])

        assert result is not None
        wan_if, lan_if, lan_ip = result
        # eth0 should be LAN (matches 10.100.0.0/16)
        # eth1 should be WAN
        assert lan_if == "eth0"
        assert lan_ip == "10.100.0.2"
        assert wan_if == "eth1"

    @patch("subprocess.run")
    def it_handles_static_detection_with_no_match(mock_run):
        """Test _detect_network_interfaces when no interface matches LAN subnet."""
        mock_run.return_value = Mock(
            stdout="""
1: lo: <LOOPBACK,UP,LOWER_UP>
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>
    inet 192.168.1.2/24 brd 192.168.1.255 scope global eth0
"""
        )

        result = SecurityGatewayOrchestrator._detect_network_interfaces(["10.100.0.0/16"])

        # Should return default eth0/eth1 when no match
        assert result is not None
        wan_if, lan_if, lan_ip = result
        assert lan_if in ["eth0", "eth1"]

    @patch("subprocess.run")
    def it_detects_with_multiple_lan_subnets(mock_run):
        """Test _detect_network_interfaces with multiple LAN subnets."""
        mock_run.return_value = Mock(
            stdout="""
1: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>
    inet 192.168.1.2/24 brd 192.168.1.255 scope global eth0
2: eth1: <BROADCAST,MULTICAST,UP,LOWER_UP>
    inet 172.16.0.2/24 brd 172.16.0.255 scope global eth1
"""
        )

        result = SecurityGatewayOrchestrator._detect_network_interfaces(
            ["192.168.0.0/16", "10.0.0.0/8"]
        )

        assert result is not None
        wan_if, lan_if, lan_ip = result
        # eth0 matches 192.168.0.0/16, so should be LAN
        assert lan_if == "eth0"
        assert lan_ip == "192.168.1.2"

    @patch("subprocess.run")
    def it_checks_exact_domain_match(mock_run, tmp_path, sample_config_data):
        """Test _match_allowed_domain with exact match."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Exact match
        assert orch._match_allowed_domain("pypi.org") is True
        assert orch._match_allowed_domain("nonexistent.com") is False

    @patch("subprocess.run")
    def it_checks_wildcard_domain_match(mock_run, tmp_path, sample_config_data):
        """Test _match_allowed_domain with wildcard patterns."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        # Add wildcard domains to config
        sample_config_data["allow_domains"].extend(["*.example.com", "*github.io"])

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Wildcard match *.example.com
        assert orch._match_allowed_domain("subdomain.example.com") is True
        assert orch._match_allowed_domain("deep.subdomain.example.com") is True
        assert orch._match_allowed_domain("example.com") is True

        # A wildcard matches on label boundaries, so a name that merely ends with the same
        # letters is not covered. `evilexample.com` is a name anyone can register.
        assert orch._match_allowed_domain("evilexample.com") is False
        assert orch._match_allowed_domain("attacker-example.com") is False

        # `*github.io` has no dot after the star, so it reads as the exact name github.io.
        # Taking it as "anything ending in github.io" would allow evilgithub.io.
        assert orch._match_allowed_domain("github.io") is True
        assert orch._match_allowed_domain("evilgithub.io") is False

    @patch("subprocess.run")
    def it_checks_domain_case_insensitivity(mock_run, tmp_path, sample_config_data):
        """Test _match_allowed_domain is case-insensitive."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Case insensitive
        assert orch._match_allowed_domain("PYPI.ORG") is True
        assert orch._match_allowed_domain("PyPi.Org") is True

    @patch("subprocess.run")
    def it_strips_trailing_dot_from_domain(mock_run, tmp_path, sample_config_data):
        """Test _match_allowed_domain strips trailing dots."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Trailing dot should be stripped
        assert orch._match_allowed_domain("pypi.org.") is True

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_applies_block_rule(mock_run, tmp_path, sample_config_data):
        """Test apply_domain_rule blocks domains."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))
        orch.dns_server.blocked_domains = set()

        result = await orch.apply_domain_rule("malicious.com", action="block")

        assert result is True
        assert "malicious.com" in orch.dns_server.blocked_domains

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_applies_allow_rule_successfully(mock_run, tmp_path, sample_config_data):
        """Test apply_domain_rule allows domains after DNS resolution."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Mock DNS resolution
        orch.dns_server._resolve_domain = AsyncMock(return_value=(["93.184.216.34"], 300))

        # Mock firewall setup
        orch.firewall.setup_domain = Mock(return_value=True)

        result = await orch.apply_domain_rule("pypi.org", action="allow")

        assert result is True
        orch.firewall.setup_domain.assert_called_once_with("pypi.org", ["93.184.216.34"])

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_handles_dns_resolution_failure(mock_run, tmp_path, sample_config_data):
        """Test apply_domain_rule handles DNS resolution failure."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Mock DNS resolution failure
        orch.dns_server._resolve_domain = AsyncMock(return_value=None)

        result = await orch.apply_domain_rule("pypi.org", action="allow")

        assert result is False

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_filters_ipv4_only(mock_run, tmp_path, sample_config_data):
        """Test apply_domain_rule filters IPv6 addresses."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Mock DNS with both IPv4 and IPv6
        orch.dns_server._resolve_domain = AsyncMock(
            return_value=(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"], 300)
        )

        # Mock firewall setup
        orch.firewall.setup_domain = Mock(return_value=True)

        result = await orch.apply_domain_rule("pypi.org", action="allow")

        assert result is True
        # Should only pass IPv4 address to firewall
        orch.firewall.setup_domain.assert_called_once_with("pypi.org", ["93.184.216.34"])

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_handles_firewall_setup_failure(mock_run, tmp_path, sample_config_data):
        """Test apply_domain_rule handles firewall setup failure."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Mock DNS resolution
        orch.dns_server._resolve_domain = AsyncMock(return_value=(["1.2.3.4"], 300))

        # Mock firewall setup failure
        orch.firewall.setup_domain = Mock(return_value=False)

        result = await orch.apply_domain_rule("pypi.org", action="allow")

        assert result is False

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_initializes_successfully(mock_run, tmp_path, sample_config_data):
        """Test initialize sets up all components."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        # Simplify config to avoid domain resolution
        sample_config_data["allow_domains"] = []

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Mock components
        orch.firewall.initialize_firewall = Mock(return_value=True)
        orch.ip_manager.setup_static_ips = Mock(return_value=True)
        orch.firewall.setup_static_ip_rules = Mock(return_value=True)
        orch.firewall.enable_block_logging = Mock(return_value=True)

        result = await orch.initialize()

        assert result is True
        orch.firewall.initialize_firewall.assert_called_once()
        orch.ip_manager.setup_static_ips.assert_called_once()
        orch.firewall.setup_static_ip_rules.assert_called_once()

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_handles_initialization_failure(mock_run, tmp_path, sample_config_data):
        """Test initialize handles component failure."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Mock firewall initialization failure
        orch.firewall.initialize_firewall = Mock(return_value=False)

        result = await orch.initialize()

        assert result is False

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_cleans_up_resources(mock_run, tmp_path, sample_config_data):
        """Test cleanup stops all components."""
        config_file = tmp_path / "test_config.yml"
        import yaml

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(sample_config_data, f)

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=Path(config_file))

        # Mock component cleanup methods
        orch.dns_server.stop = AsyncMock()
        orch.firewall.cleanup = Mock()
        orch.ip_manager.cleanup = Mock()

        await orch.cleanup()

        orch.dns_server.stop.assert_called_once()
        orch.firewall.cleanup.assert_called_once()
        orch.ip_manager.cleanup.assert_called_once()


def describe_a_firewall_that_cannot_close_stops_the_start():
    """A command the isolation rests on fails: the process exits non-zero and DNS never opens."""

    def _refusing(failing):
        def run(cmd, **_kw):
            if failing(cmd):
                raise subprocess.CalledProcessError(
                    1, cmd, stderr="iptables: Permission denied (you must be root)."
                )
            return Mock(returncode=0, stdout="", stderr="")

        return run

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "failing",
        [
            pytest.param(lambda cmd: cmd[1:] == ["-P", "INPUT", "DROP"], id="input-drop"),
            pytest.param(lambda cmd: cmd[1:] == ["-P", "FORWARD", "DROP"], id="forward-drop"),
            pytest.param(
                lambda cmd: cmd[1:3] == ["-I", "FORWARD"] and cmd[-1] == "DROP",
                id="block-rule",
            ),
        ],
    )
    async def it_exits_without_opening_dns(failing, tmp_path, sample_config_data):
        import yaml

        config_file = tmp_path / "config.yml"
        config_file.write_text(yaml.dump(sample_config_data), encoding="utf-8")

        with patch("subprocess.run", side_effect=_refusing(failing)):
            orch = SecurityGatewayOrchestrator(config_path=config_file)
            orch.dns_server.start = AsyncMock()
            if orch.proxy_manager:
                orch.proxy_manager.start = Mock(return_value=True)

            with pytest.raises(SystemExit) as exited:
                await orch.start()

        assert exited.value.code == 1
        orch.dns_server.start.assert_not_awaited()
        if orch.proxy_manager:
            orch.proxy_manager.start.assert_not_called()


def describe_config_reload():
    """Configuration reload functionality tests."""

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_reloads_config_successfully(mock_run, tmp_path):
        """Test reload_config successfully reloads configuration."""
        # Create initial config
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
  - test.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
""")

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=config_file)

        # Mock DNS server and firewall methods
        orch.dns_server.allowed_domains = ["example.com", "test.com"]
        orch.dns_server.blocked_domains = []
        orch.firewall.remove_domain = Mock()
        # The reload withdraws what the firewall tracks and DNS would no longer admit
        orch.firewall.domain_ipsets = {
            "example.com": "allow_example_com",
            "test.com": "allow_test_com",
        }
        orch.proxy_manager = None  # No proxy for this test

        # Update config file with new domain
        config_file.write_text("""
allow_domains:
  - example.com
  - newdomain.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
""")

        # Reload config
        result = await orch.reload_config()

        assert result is True
        # Check that DNS server's allowed_domains was updated
        assert "newdomain.com" in orch.dns_server.allowed_domains
        # Check that removed domain's firewall rule was deleted
        orch.firewall.remove_domain.assert_called_once_with("test.com")

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_detects_added_and_removed_domains(mock_run, tmp_path):
        """Test reload_config detects added and removed domains."""
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - domain1.com
  - domain2.com
block_domains:
  - blocked1.com
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
""")

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.dns_server.allowed_domains = ["domain1.com", "domain2.com"]
        orch.dns_server.blocked_domains = {"blocked1.com"}
        orch.firewall.remove_domain = Mock()
        # The reload withdraws what the firewall tracks and DNS would no longer admit
        orch.firewall.domain_ipsets = {
            "domain1.com": "allow_domain1_com",
            "domain2.com": "allow_domain2_com",
        }
        orch.proxy_manager = None

        # Update config: remove domain1, add domain3, add blocked2
        config_file.write_text("""
allow_domains:
  - domain2.com
  - domain3.com
block_domains:
  - blocked1.com
  - blocked2.com
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
""")

        result = await orch.reload_config()

        assert result is True
        # Check DNS server updates
        assert set(orch.dns_server.allowed_domains) == {"domain2.com", "domain3.com"}
        assert orch.dns_server.blocked_domains == {"blocked1.com", "blocked2.com"}
        # Check firewall rule removal
        orch.firewall.remove_domain.assert_called_once_with("domain1.com")

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_reloads_proxy_config_when_enabled(mock_run, tmp_path):
        """Test reload_config reloads proxy configuration when enabled."""
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: true
  cache_enabled: false
database_path: /tmp/test.db
""")

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.dns_server.allowed_domains = ["example.com"]
        orch.dns_server.blocked_domains = set()
        orch.firewall.remove_domain = Mock()

        # Mock proxy manager
        orch.proxy_manager = Mock()
        orch.proxy_manager.generate_config = Mock(return_value=True)
        orch.proxy_manager.reload_config = Mock(return_value=True)

        # Update config
        config_file.write_text("""
allow_domains:
  - example.com
  - newdomain.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: true
  cache_enabled: false
database_path: /tmp/test.db
""")

        result = await orch.reload_config()

        assert result is True
        # Check proxy config was regenerated and reloaded
        orch.proxy_manager.generate_config.assert_called_once()
        orch.proxy_manager.reload_config.assert_called_once()

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_handles_reload_failure_gracefully(mock_run, tmp_path):
        """Test reload_config handles failures gracefully."""
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: true
  cache_enabled: false
database_path: /tmp/test.db
""")

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.dns_server.allowed_domains = ["example.com"]
        orch.dns_server.blocked_domains = set()
        orch.firewall.remove_domain = Mock()

        # Mock proxy manager to fail
        orch.proxy_manager = Mock()
        orch.proxy_manager.generate_config = Mock(return_value=False)  # Fail!

        # Update config
        config_file.write_text("""
allow_domains:
  - newdomain.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: true
  cache_enabled: false
database_path: /tmp/test.db
""")

        result = await orch.reload_config()

        assert result is False  # Should return False on failure

    @pytest.mark.asyncio
    async def it_deletes_the_rule_of_a_dropped_domain(tmp_path):
        """The reload deletes a dropped name's ACCEPT rule with the spec it was added with.

        iptables -D matches the whole spec; a delete without the interfaces left the rule and its
        set in FORWARD, admitting the name's addresses until the gateway restarted.
        """
        import subprocess

        calls: list[list[str]] = []

        def run(cmd, **_kw):
            calls.append(cmd)
            # Deleting the NFLOG rule reports "not found", so _remove_block_log_rule's loop ends
            if len(cmd) > 1 and cmd[1] == "-D" and "--nflog-prefix" in cmd:
                raise subprocess.CalledProcessError(1, cmd, stderr="No such rule")
            return Mock(returncode=0, stdout="", stderr="")

        body = """
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
"""
        config_file = tmp_path / "config.yml"
        config_file.write_text("allow_domains:\n  - example.com\n  - dropped.example.com\n" + body)

        with patch("subprocess.run", side_effect=run):
            orch = SecurityGatewayOrchestrator(config_path=config_file)
            orch.proxy_manager = None
            orch.firewall.setup_domain("dropped.example.com", ["192.0.2.20"])
            added = [c for c in calls if c[1:3] == ["-A", "FORWARD"] and "ACCEPT" in c]
            calls.clear()

            config_file.write_text("allow_domains:\n  - example.com\n" + body)
            assert await orch.reload_config() is True

        deleted = [c for c in calls if c[1:3] == ["-D", "FORWARD"] and "ACCEPT" in c]
        assert added
        assert [["-A" if a == "-D" else a for a in rule] for rule in deleted] == added
        assert "dropped.example.com" not in orch.firewall.domain_ipsets


def describe_reload_withdraws_refused_admissions():
    """After a reload, nothing stays admitted that a DNS query would not admit under the new lists.

    Diffing allow_domains missed the subdomains admitted under a dropped wildcard and names a new
    block entry covers, and removed an exact name that a remaining wildcard still allows.
    """

    import subprocess

    body = """
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
"""

    def _yaml(allow, block=()):
        lines = ["allow_domains:"] + [f'  - "{d}"' for d in allow]
        lines += ["block_domains:"] + ([f'  - "{d}"' for d in block] if block else [])
        if not block:
            lines[-1] += " []"
        return "\n".join(lines) + "\n" + body

    class _Tools:
        """Records iptables / ipset; deleting the NFLOG rule reports "not found" (ends the loop)."""

        def __init__(self):
            self.fail_destroy = False

        def __call__(self, cmd, **_kw):
            if len(cmd) > 1 and cmd[1] == "-D" and "--nflog-prefix" in cmd:
                raise subprocess.CalledProcessError(1, cmd, stderr="No such rule")
            if self.fail_destroy and cmd[:2] == ["ipset", "destroy"]:
                raise subprocess.CalledProcessError(1, cmd, stderr="Set cannot be destroyed")
            return Mock(returncode=0, stdout="", stderr="")

    async def _reload(tmp_path, before, after, admitted, tools=None):
        tools = tools or _Tools()
        config_file = tmp_path / "config.yml"
        config_file.write_text(before)
        with patch("subprocess.run", side_effect=tools):
            orch = SecurityGatewayOrchestrator(config_path=config_file)
            orch.proxy_manager = None
            for name in admitted:
                assert orch.firewall.setup_domain(name, ["192.0.2.40"])
            config_file.write_text(after)
            assert await orch.reload_config() is True
        return orch, tools

    @pytest.mark.asyncio
    async def it_withdraws_the_subdomains_of_a_dropped_wildcard(tmp_path):
        orch, _ = await _reload(
            tmp_path,
            _yaml([".example.com", "keep.example.org"]),
            _yaml(["keep.example.org"]),
            ["a.example.com", "b.example.com", "keep.example.org"],
        )
        assert sorted(orch.firewall.domain_ipsets) == ["keep.example.org"]

    @pytest.mark.asyncio
    async def it_withdraws_a_name_a_new_block_entry_covers(tmp_path):
        orch, _ = await _reload(
            tmp_path,
            _yaml([".example.com"]),
            _yaml([".example.com"], block=["bad.example.com"]),
            ["bad.example.com", "good.example.com"],
        )
        assert sorted(orch.firewall.domain_ipsets) == ["good.example.com"]

    @pytest.mark.asyncio
    async def it_withdraws_a_name_the_relay_answers_for(tmp_path):
        # domain_handlers is fixed until a restart, so a reload cannot add a relayed name; what
        # it can find is a relayed name's real address admitted earlier (the gateway's own query).
        handlers = "domain_handlers:\n  github.com:\n    handler: git-relay\n"
        orch, _ = await _reload(
            tmp_path,
            _yaml(["github.com", "pypi.org"]) + handlers,
            _yaml(["github.com", "pypi.org"]) + handlers,
            ["github.com", "pypi.org"],
        )
        assert sorted(orch.firewall.domain_ipsets) == ["pypi.org"]

    @pytest.mark.asyncio
    async def it_keeps_an_exact_name_a_remaining_wildcard_still_allows(tmp_path):
        orch, _ = await _reload(
            tmp_path,
            _yaml(["a.example.com", ".example.com"]),
            _yaml([".example.com"]),
            ["a.example.com"],
        )
        assert sorted(orch.firewall.domain_ipsets) == ["a.example.com"]

    @pytest.mark.asyncio
    async def it_retries_a_removal_that_failed_on_an_earlier_reload(tmp_path):
        tools = _Tools()
        tools.fail_destroy = True
        orch, _ = await _reload(
            tmp_path,
            _yaml(["example.com", "gone.example.org"]),
            _yaml(["example.com"]),
            ["example.com", "gone.example.org"],
            tools=tools,
        )
        assert "gone.example.org" in sorted(orch.firewall.domain_ipsets)

        tools.fail_destroy = False
        with patch("subprocess.run", side_effect=tools):
            assert await orch.reload_config() is True
        assert sorted(orch.firewall.domain_ipsets) == ["example.com"]


def describe_a_reload_applies_every_key_or_says_it_cannot():
    """#530: a reload applied part of config.yml and silently ignored the rest. The address
    filter and `proxy.direct_egress` were handed to DNS only at start, so a tightening looked
    applied and was not."""

    import subprocess

    from dnslib import DNSRecord

    from src.orchestrator import RELOAD_APPLIES, RELOAD_NEEDS_RESTART

    def _tools(cmd, **_kw):
        # Deleting the NFLOG rule reports "not found", so _remove_block_log_rule's loop ends
        if len(cmd) > 1 and cmd[1] == "-D" and "--nflog-prefix" in cmd:
            raise subprocess.CalledProcessError(1, cmd, stderr="No such rule")
        return Mock(returncode=0, stdout="", stderr="")

    def _yaml(**top):
        import yaml

        data = {
            "allow_domains": [".example.com"],
            "network": {"lan_subnets": ["172.20.0.0/16"]},
            "proxy": {"enabled": False},
            "database_path": "/tmp/test.db",
            **top,
        }
        return yaml.safe_dump(data)

    def _answers(*ips):
        return [(2, 1, 6, "", (ip, 0)) for ip in ips]

    async def _query(orch, name):
        """A query through the real handler; returns the answer's addresses."""
        orch.dns_server.mapping.record_query = AsyncMock()
        reply = await orch.dns_server.handle_query(
            DNSRecord.question(name).pack(), ("172.20.0.5", 5353)
        )
        return [str(rr.rdata) for rr in DNSRecord.parse(reply).rr]

    async def _start(tmp_path, before, admitted):
        """An orchestrator under `before`, with `admitted` (name -> addresses) admitted by queries."""
        config_file = tmp_path / "config.yml"
        config_file.write_text(before)
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.proxy_manager = None
        for name, ips in admitted.items():
            ips = [ips] if isinstance(ips, str) else ips
            with patch("src.dns_server.socket.getaddrinfo", return_value=_answers(*ips)):
                assert sorted(await _query(orch, name)) == sorted(ips)
        assert sorted(orch.firewall.domain_ipsets) == sorted(admitted)
        return orch, config_file

    def every_key_is_in_exactly_one_list():
        """A key added to the model without deciding what a reload does with it fails here."""
        from pydantic import BaseModel

        applies, restart = set(RELOAD_APPLIES), set(RELOAD_NEEDS_RESTART)
        assert not applies & restart, applies & restart
        listed = applies | restart
        expected: set[str] = set()
        for name, field in Config.model_fields.items():
            if name in listed:
                expected.add(name)
                continue
            kind = field.annotation
            assert isinstance(kind, type) and issubclass(kind, BaseModel), (
                f"config key {name!r} is in neither RELOAD_APPLIES nor RELOAD_NEEDS_RESTART"
            )
            for sub in kind.model_fields:
                path = f"{name}.{sub}"
                assert path in listed, (
                    f"config key {path!r} is in neither RELOAD_APPLIES nor RELOAD_NEEDS_RESTART"
                )
                expected.add(path)
        # and nothing listed that the model does not have
        assert listed == expected, listed - expected

    @pytest.mark.asyncio
    async def adding_a_denied_range_stops_answers_and_withdraws_what_it_admitted(tmp_path):
        with patch("subprocess.run", side_effect=_tools):
            orch, config_file = await _start(
                tmp_path,
                _yaml(),
                {
                    "a.example.com": "198.51.100.7",
                    # one address of two in the range is enough
                    "two.example.com": ["203.0.113.8", "198.51.100.8"],
                    "b.example.com": "203.0.113.9",
                },
            )
            config_file.write_text(_yaml(resolve_deny_cidrs=["169.254.0.0/16", "198.51.100.0/24"]))
            assert await orch.reload_config() is True

            assert sorted(orch.firewall.domain_ipsets) == ["b.example.com"]
            # the next query admits what is still allowed
            with patch(
                "src.dns_server.socket.getaddrinfo",
                return_value=_answers("203.0.113.8", "198.51.100.8"),
            ):
                assert await _query(orch, "two.example.com") == ["203.0.113.8"]
            assert orch.firewall.admitted_addresses("two.example.com") == ["203.0.113.8"]
            # Not from the cache, which still held the answer from before the reload
            with patch("src.dns_server.socket.getaddrinfo", return_value=_answers("198.51.100.7")):
                assert await _query(orch, "a.example.com") == []
            assert "a.example.com" not in orch.firewall.domain_ipsets

    @pytest.mark.asyncio
    async def removing_an_exception_stops_answers_and_withdraws_what_it_admitted(tmp_path):
        with patch("subprocess.run", side_effect=_tools):
            orch, config_file = await _start(
                tmp_path,
                _yaml(resolve_allow_cidrs=["10.20.0.0/16"]),
                {"mirror.example.com": "10.20.0.5", "pub.example.com": "203.0.113.9"},
            )
            config_file.write_text(_yaml())
            assert await orch.reload_config() is True

            assert sorted(orch.firewall.domain_ipsets) == ["pub.example.com"]
            with patch("src.dns_server.socket.getaddrinfo", return_value=_answers("10.20.0.5")):
                assert await _query(orch, "mirror.example.com") == []
            assert "mirror.example.com" not in orch.firewall.domain_ipsets

    @pytest.mark.asyncio
    async def an_answer_resolved_before_the_reload_is_not_admitted_after_it(tmp_path):
        """A lookup still out when the reload runs is filtered under the old ranges."""
        with patch("subprocess.run", side_effect=_tools):
            orch, config_file = await _start(tmp_path, _yaml(), {})
            config_file.write_text(_yaml(resolve_deny_cidrs=["198.51.100.0/24"]))
            assert await orch.reload_config() is True
            assert (
                orch.dns_server._not_admitted_because("a.example.com", ["198.51.100.7"])
                == "resolves into a denied range: 198.51.100.7"
            )
            assert orch.dns_server._not_admitted_because("a.example.com", ["203.0.113.9"]) is None

    @pytest.mark.asyncio
    async def switching_direct_egress_to_deny_withdraws_everything_and_admits_nothing(tmp_path):
        """Through the real reload path; the earlier test set the DNS attribute by hand, which
        is how a reload that never told DNS went unnoticed."""
        proxy = {"enabled": True, "upstream_proxy": "proxy.example.com:3128"}
        with patch("subprocess.run", side_effect=_tools):
            orch, config_file = await _start(
                tmp_path,
                _yaml(proxy={**proxy, "direct_egress": "allow"}),
                {"a.example.com": "203.0.113.9", "b.example.com": "203.0.113.10"},
            )
            config_file.write_text(_yaml(proxy={**proxy, "direct_egress": "deny"}))
            with patch("src.orchestrator.log_error") as mock_err:
                assert await orch.reload_config() is True

            assert not mock_err.called, mock_err.call_args_list
            assert orch.dns_server.direct_egress_denied is True
            assert orch.config.proxy.direct_egress == "deny"
            assert sorted(orch.firewall.domain_ipsets) == []
            # DNS still answers, and admits nothing
            with patch("src.dns_server.socket.getaddrinfo", return_value=_answers("203.0.113.11")):
                assert await _query(orch, "c.example.com") == ["203.0.113.11"]
            assert sorted(orch.firewall.domain_ipsets) == []

    @pytest.mark.asyncio
    async def squid_is_told_the_new_ranges(tmp_path):
        with patch("subprocess.run", side_effect=_tools):
            config_file = tmp_path / "config.yml"
            config_file.write_text(_yaml())
            orch = SecurityGatewayOrchestrator(config_path=config_file)
            orch.proxy_manager = Mock(denied_destinations=[], allowed_destinations=[])
            orch.proxy_manager.generate_config = Mock(return_value=True)
            orch.proxy_manager.reload_config = Mock(return_value=True)
            config_file.write_text(_yaml(resolve_deny_cidrs=["198.51.100.0/24"]))
            assert await orch.reload_config() is True
        assert orch.proxy_manager.denied_destinations == ["198.51.100.0/24"]
        assert orch.proxy_manager.allowed_destinations == ["172.20.0.0/16"]

    @pytest.mark.asyncio
    async def a_key_that_needs_a_restart_is_named_and_kept_everywhere(tmp_path):
        before = _yaml(
            proxy={"enabled": True, "upstream_proxy": "proxy.example.com:3128"},
            network={"lan_subnets": ["172.20.0.0/16"], "host_enforcement": True},
        )
        after = _yaml(
            allow_domains=[".example.com", "pypi.org"],
            proxy={
                "enabled": True,
                "upstream_proxy": "proxy.example.com:3128",
                "cache_size_mb": 500,
                "upstream_proxy_username": "{proxy_user}",
            },
            network={"lan_subnets": ["172.20.0.0/16"], "host_enforcement": False},
            database_path="/tmp/other.db",
            reload="manual",
        )
        with patch("subprocess.run", side_effect=_tools):
            orch, config_file = await _start(tmp_path, before, {})
            config_file.write_text(after)
            with (
                patch("src.orchestrator.log_error") as mock_err,
                patch("src.orchestrator.log_warning") as mock_warn,
            ):
                assert await orch.reload_config() is True

        logged = " ".join(str(c.args) for c in mock_err.call_args_list)
        for key in (
            "proxy.cache_size_mb",
            "proxy.upstream_proxy_username",
            "network.host_enforcement",
            "database_path",
            "reload",
        ):
            assert key in logged, key
        assert "restart the container" in logged
        assert any(
            "applied, but these need a restart: " in str(c.args) for c in mock_warn.call_args_list
        )
        # The old values, in the orchestrator's own config as in the components
        assert orch.config.proxy.cache_size_mb == 1000
        assert orch.config.proxy.upstream_proxy_username is None
        assert orch.config.network.host_enforcement is True
        assert orch.config.database_path == "/tmp/test.db"
        assert orch.config.reload == "auto"
        # What a reload applies is applied all the same
        assert orch.config.allow_domains == [".example.com", "pypi.org"]
        assert orch.dns_server.allowed_domains == [".example.com", "pypi.org"]

    @pytest.mark.asyncio
    async def an_unchanged_file_reports_nothing_to_restart(tmp_path):
        with patch("subprocess.run", side_effect=_tools):
            orch, config_file = await _start(tmp_path, _yaml(), {})
            with patch("src.orchestrator.log_error") as mock_err:
                assert await orch.reload_config() is True
        assert not mock_err.called, mock_err.call_args_list


def describe_service_restart():
    """Service restart functionality tests."""

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_restarts_services_successfully(mock_run, tmp_path):
        """Test restart_services successfully restarts DNS and Proxy."""
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
""")

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=config_file)

        # Mock DNS server methods
        orch.dns_server.stop = AsyncMock()
        orch.dns_server.start = AsyncMock()
        orch.dns_server.allowed_domains = ["example.com"]
        orch.dns_server.blocked_domains = set()
        orch.proxy_manager = None

        # Update config
        config_file.write_text("""
allow_domains:
  - newdomain.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
""")

        result = await orch.restart_services()

        assert result is True
        # Check DNS server was stopped and restarted
        orch.dns_server.stop.assert_called_once()
        orch.dns_server.start.assert_called_once()
        # Check config was reloaded
        assert orch.dns_server.allowed_domains == ["newdomain.com"]

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_restarts_proxy_when_enabled(mock_run, tmp_path):
        """Test restart_services restarts proxy when enabled."""
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: true
  cache_enabled: false
database_path: /tmp/test.db
""")

        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")

        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.dns_server.stop = AsyncMock()
        orch.dns_server.start = AsyncMock()
        orch.dns_server.allowed_domains = ["example.com"]
        orch.dns_server.blocked_domains = set()

        # Mock proxy manager
        orch.proxy_manager = Mock()
        orch.proxy_manager.stop = Mock()
        orch.proxy_manager.generate_config = Mock(return_value=True)
        orch.proxy_manager.start = Mock(return_value=True)

        result = await orch.restart_services()

        assert result is True
        # Check proxy was stopped and restarted
        orch.proxy_manager.stop.assert_called_once()
        orch.proxy_manager.start.assert_called_once()


def describe_relay_wiring():
    """Passing domain_handlers / relay_ports through, and how they are handled on reload."""

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._setup_default_route")
    @patch("src.orchestrator.DNSServer")
    @patch("src.orchestrator.FirewallManager")
    def it_passes_handlers_and_ports_when_configured(
        mock_firewall, mock_dns, mock_route, mock_detect, mock_load_config
    ):
        from src.config import Config

        mock_load_config.return_value = Config(
            allow_domains=["github.com"],
            domain_handlers={
                "github.com": {"handler": "git-relay"},
                "t.example.com": {"handler": "deny"},
            },
            network={"lan_subnets": ["172.20.0.0/16"]},
        )
        mock_detect.return_value = (
            "eth1",
            "eth0",
            "172.20.0.2",
            "172.21.0.2",
            "172.21.0.1",
            "172.20.0.0/16",
        )
        mock_route.return_value = True

        SecurityGatewayOrchestrator(config_path=Path("/etc/sekimore/config.yml"))

        assert mock_firewall.call_args.kwargs["relay_ports"] == [22, 8420, 443]
        assert mock_dns.call_args.kwargs["domain_handlers"] == {
            "github.com": "github",
            "t.example.com": "deny",
        }

    @patch("src.orchestrator.load_config")
    @patch(
        "src.orchestrator.SecurityGatewayOrchestrator._detect_network_interfaces_from_docker_api"
    )
    @patch("src.orchestrator.SecurityGatewayOrchestrator._setup_default_route")
    @patch("src.orchestrator.DNSServer")
    @patch("src.orchestrator.FirewallManager")
    def it_passes_nothing_without_handlers(
        mock_firewall, mock_dns, mock_route, mock_detect, mock_load_config
    ):
        from src.config import Config

        mock_load_config.return_value = Config(allow_domains=["example.com"])
        mock_detect.return_value = (
            "eth1",
            "eth0",
            "172.20.0.2",
            "172.21.0.2",
            "172.21.0.1",
            "172.20.0.0/16",
        )
        mock_route.return_value = True

        SecurityGatewayOrchestrator(config_path=Path("/etc/sekimore/config.yml"))

        assert mock_firewall.call_args.kwargs["relay_ports"] == []
        assert mock_dns.call_args.kwargs["domain_handlers"] == {}

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_keeps_old_handlers_on_reload_and_asks_for_restart(mock_run, tmp_path):
        config_file = tmp_path / "config.yml"
        base = """
allow_domains:
  - github.com
block_domains: []
allow_ips: []
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
"""
        config_file.write_text(base)
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.firewall.remove_domain = Mock()
        orch.proxy_manager = None
        assert orch.dns_server.domain_handlers == {}

        config_file.write_text(
            base
            + """
domain_handlers:
  github.com:
    handler: git-relay
relay:
  project:
    name: x
"""
        )
        with patch("src.orchestrator.log_error") as mock_err:
            assert await orch.reload_config() is True
        assert orch.config.domain_handlers == {}, "relay settings must not change without a restart"
        assert orch.dns_server.domain_handlers == {}
        assert any("restart" in str(c.args) for c in mock_err.call_args_list)

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_warns_when_relay_is_not_listening(mock_run, tmp_path):
        config_file = tmp_path / "config.yml"
        config_file.write_text(
            "allow_domains: [github.com]\nnetwork:\n  lan_subnets: ['172.20.0.0/16']\n"
        )
        mock_run.return_value = Mock(
            returncode=0, stdout="LISTEN 0 4096 0.0.0.0:53 0.0.0.0:*\n", stderr=""
        )
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        with patch("src.orchestrator.log_error") as mock_err:
            assert await orch._warn_if_relay_not_listening(22, delay=0) is False
        assert any("not listening" in str(c.args) for c in mock_err.call_args_list)
        mock_run.return_value = Mock(
            returncode=0, stdout="LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n", stderr=""
        )
        with patch("src.orchestrator.log_error") as mock_err:
            assert await orch._warn_if_relay_not_listening(22, delay=0) is True
        assert not mock_err.called


def describe_relay_settings_change_detection():
    """0.2.0: a change to a handler's ssh_port also counts as "restart required" (the INPUT port changes)."""

    def it_detects_ssh_port_changes():
        from src.config import Config
        from src.orchestrator import _relay_settings_changed

        allow = ["github.com", "ghe.example.com"]
        base = {
            "github.com": {"handler": "git-relay"},
            "ghe.example.com": {"handler": "git-relay", "ssh_port": 2222},
        }
        old = Config(allow_domains=allow, domain_handlers=base)
        same = Config(allow_domains=allow, domain_handlers=base)
        moved = Config(
            allow_domains=allow,
            domain_handlers={
                **base,
                "ghe.example.com": {"handler": "git-relay", "ssh_port": 2223},
            },
        )
        assert _relay_settings_changed(old, same) is False
        assert _relay_settings_changed(old, moved) is True

    def it_treats_allowed_ports_changes_as_restart_needed():
        from src.config import Config
        from src.orchestrator import _allowed_ports_of, _relay_settings_changed

        a = Config(network={"allowed_ports": [80, 443]})
        b = Config(network={"allowed_ports": [443]})
        assert _allowed_ports_of(a) == [80, 443]
        assert _relay_settings_changed(a, Config(network={"allowed_ports": [80, 443]})) is False
        assert _relay_settings_changed(a, b) is True
        assert _allowed_ports_of(object()) == []


def describe_squid_never_serves_a_relayed_domain():
    """Squid resolves names through Docker's DNS, bypassing the DNS filter, and reaches
    anything in its allowlist. A domain the relay owns must therefore be withheld from it,
    or `https_proxy=gw:3128` becomes a way around the relay's policy."""

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def the_startup_config_excludes_it(mock_run, tmp_path):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - github.com
  - api.github.com
  - pypi.org
domain_handlers:
  github.com:
    handler: github
proxy:
  enabled: true
  cache_enabled: false
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        assert orch.config.proxy_allow_domains() == ["api.github.com", "pypi.org"]
        assert "github.com" in orch.config.allow_domains

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def the_reloaded_config_excludes_it(mock_run, tmp_path):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - github.com
  - pypi.org
domain_handlers:
  github.com:
    handler: github
proxy:
  enabled: true
  cache_enabled: false
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.dns_server.allowed_domains = ["github.com", "pypi.org"]
        orch.dns_server.blocked_domains = set()
        orch.firewall.remove_domain = Mock()
        orch.proxy_manager = Mock()
        orch.proxy_manager.generate_config = Mock(return_value=True)
        orch.proxy_manager.reload_config = Mock(return_value=True)

        # Dropping the handler must not hand github.com back to Squid: domain_handlers
        # changes need a restart, so the relay is still running with the old set.
        config_file.write_text("""
allow_domains:
  - github.com
  - pypi.org
proxy:
  enabled: true
  cache_enabled: false
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        assert await orch.reload_config() is True
        served, relayed = orch.proxy_manager.generate_config.call_args[0]
        assert "github.com" not in served
        assert "pypi.org" in served
        # and it is denied outright, so a wildcard in the allowlist cannot serve it either
        assert "github.com" in relayed


def describe_reload_window():
    """0.2.13: config.yml is writable from dev and the gateway applied it on save, so an
    agent that has read a hostile prompt could rewrite the rules it is held by. The window
    decides whether a save takes effect."""

    def auto_applies_on_save_as_before(tmp_path):
        w = ReloadWindow("auto", None, tmp_path / "w.json")
        assert w.is_open() is True
        assert w.seconds_left() is None

    def manual_never_applies_on_save(tmp_path):
        w = ReloadWindow("manual", None, tmp_path / "w.json")
        assert w.is_open() is False

    def a_window_is_open_at_first_and_shuts_when_it_runs_out(tmp_path):
        w = ReloadWindow("windowed", 1800, tmp_path / "w.json")
        assert w.is_open() is True
        assert 0 < (w.seconds_left() or 0) <= 1800
        # A window whose length has already elapsed is shut, which is the state a session
        # reaches by leaving the gateway running.
        assert ReloadWindow("windowed", 0, tmp_path / "w.json").is_open() is False

    def freeze_shuts_it_whatever_the_mode(tmp_path):
        # What the operator runs before handing the session to an agent.
        for mode, secs in (("auto", None), ("windowed", 1800)):
            w = ReloadWindow(mode, secs, tmp_path / f"w-{mode}-{secs}.json")
            assert w.is_open() is True
            w.freeze()
            assert w.is_open() is False

    def follow_reopens_it(tmp_path):
        w = ReloadWindow("manual", None, tmp_path / "w.json")
        assert w.is_open() is False
        w.follow(600)
        assert w.is_open() is True
        assert 0 < (w.seconds_left() or 0) <= 600

    def follow_lifts_a_freeze(tmp_path):
        w = ReloadWindow("windowed", 1800, tmp_path / "w.json")
        w.freeze()
        assert w.is_open() is False
        w.follow(600)
        assert w.is_open() is True

    def the_description_says_whether_a_save_applies(tmp_path):
        # Read by a human deciding whether it is safe to start an agent, so it has to say
        # what happens, not just name the mode.
        state = tmp_path / "w.json"
        assert "applies on save" in ReloadWindow("auto", None, state).describe()
        assert "does not apply on save" in ReloadWindow("manual", None, state).describe()
        assert "does not apply on save" in ReloadWindow("windowed", 0, state).describe()
        assert "applies on save" in ReloadWindow("windowed", 1800, state).describe()
        w = ReloadWindow("auto", None, state)
        w.freeze()
        assert "does not apply on save" in w.describe()
        # and how to get it back
        assert "reload-follow" in w.describe()

    def the_description_never_disagrees_with_is_open(tmp_path):
        # A line saying the window is open while saves are dropped sends the reader looking
        # in the wrong place.
        state = tmp_path / "w.json"
        for mode, secs in (("auto", None), ("manual", None), ("windowed", 1800), ("windowed", 0)):
            w = ReloadWindow(mode, secs, state.with_name(f"w-{mode}-{secs}.json"))
            says_open = "does not apply" not in w.describe()
            assert says_open is w.is_open(), (mode, secs, w.describe())


def describe_a_change_arriving_with_the_window_shut():
    """Not applying it is half the job; the attempt has to be visible."""

    @patch("subprocess.run")
    def it_is_counted_rather_than_applied(mock_run, tmp_path):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
reload: manual
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        assert orch.reload_window.is_open() is False
        assert orch.has_unapplied_changes() is False
        orch.note_unapplied_change()
        assert orch.has_unapplied_changes() is True

    @patch("subprocess.run")
    def the_window_follows_the_configured_mode(mock_run, tmp_path):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        for mode, expected in (("auto", True), ("manual", False), ("30m", True)):
            config_file = tmp_path / f"config-{mode}.yml"
            config_file.write_text(f"""
allow_domains:
  - example.com
reload: {mode}
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
            orch = SecurityGatewayOrchestrator(config_path=config_file)
            assert orch.reload_window.is_open() is expected, mode


def describe_the_window_survives_a_restart():
    """The operator reopens the window from a separate process, so the two sides meet in a
    file on the gateway's volume — which the dev container does not mount."""

    def follow_is_picked_up_by_a_later_instance(tmp_path):
        state = tmp_path / "reload-window.json"
        ReloadWindow("manual", None, state).follow(600)
        # A restart, or the gateway process reading what the maint command wrote.
        later = ReloadWindow("manual", None, state)
        assert later.is_open() is True
        assert 0 < (later.seconds_left() or 0) <= 600

    def freeze_is_picked_up_by_a_later_instance(tmp_path):
        state = tmp_path / "reload-window.json"
        ReloadWindow("auto", None, state).freeze()
        later = ReloadWindow("auto", None, state)
        assert later.is_open() is False

    def follow_narrows_an_auto_config_rather_than_leaving_it_open(tmp_path):
        # `follow` means "open until this runs out". Reading it as "auto, plus a note" would
        # leave an auto deployment permanently open after one --follow.
        state = tmp_path / "reload-window.json"
        ReloadWindow("auto", None, state).follow(600)
        later = ReloadWindow("auto", None, state)
        assert later.is_open() is True
        assert (later.seconds_left() or 0) <= 600

    def an_expired_override_is_ignored(tmp_path):
        state = tmp_path / "reload-window.json"
        state.write_text('{"until": 1}')  # long past
        w = ReloadWindow("manual", None, state)
        assert w.is_open() is False

    def a_damaged_state_file_does_not_stop_the_gateway(tmp_path):
        # Falling back to the configured mode is right: the file is a convenience, and the
        # config is what the operator actually declared.
        for body in ("", "{", "null", "[]", '{"until": "soon"}', '{"other": 1}'):
            state = tmp_path / f"s-{abs(hash(body))}.json"
            state.write_text(body)
            assert ReloadWindow("manual", None, state).is_open() is False
            assert ReloadWindow("auto", None, state).is_open() is True

    def a_missing_state_file_is_the_normal_case(tmp_path):
        state = tmp_path / "absent.json"
        assert ReloadWindow("auto", None, state).is_open() is True
        assert ReloadWindow("manual", None, state).is_open() is False


def describe_a_relayed_domain_stays_out_of_the_allow_ipset():
    """DNS answers with the gateway's address for these and deliberately skips setup_domain,
    so the upstream's real address never reaches the ipset. Seeding it at startup would undo
    that: the agent reaches the address directly and the relay never sees the connection."""

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def apply_domain_rule_refuses_one(mock_run, tmp_path):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - github.com
  - pypi.org
domain_handlers:
  github.com:
    handler: github
relay:
  project:
    name: t
    repos: []
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.firewall.setup_domain = Mock(return_value=True)
        orch.dns_server._resolve_domain = AsyncMock(return_value=(["140.82.112.3"], 60))

        assert await orch.apply_domain_rule("github.com", action="allow") is True
        orch.firewall.setup_domain.assert_not_called()

        # and an ordinary domain still goes through
        assert await orch.apply_domain_rule("pypi.org", action="allow") is True
        orch.firewall.setup_domain.assert_called_once()

    @patch("subprocess.run")
    def the_live_config_has_no_relayed_domain_in_its_startup_set(mock_run, tmp_path):
        # The shape that made this reachable: a handler added for a domain that was already
        # in allow_domains, which every https-relay entry is.
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - github.com
  - ghcr.io
  - pypi.org
domain_handlers:
  github.com:
    handler: github
  ghcr.io:
    handler: https-relay
relay:
  project:
    name: t
    repos: []
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        relayed = {d.lower().rstrip(".") for d in orch.config.relay_domains()}
        seeded = [
            d
            for d in orch.config.allow_domains
            if not d.startswith(".") and d.lower().rstrip(".") not in relayed
        ]
        assert seeded == ["pypi.org"]


def describe_rewriting_the_project_is_detected_as_a_change():
    """RelayConfig models four keys. What decides where an agent may reach — the project's
    repositories, its permissions, the upload caps — belongs to the Rust binary and is dropped
    on the way through the model. Compared through it, granting yourself a repository reads as
    no change, so the reload check passes it with no warning and no audit line."""

    def _cfg(relay):
        raw = {
            "allow_domains": ["github.com"],
            "domain_handlers": {"github.com": {"handler": "github"}},
            "relay": relay,
        }
        return Config(**raw, relay_fingerprint=relay_fingerprint(raw))

    read_only = {
        "project": {"name": "t", "repos": [{"name": "Org/A", "mode": "read-only", "bases": []}]}
    }

    def adding_a_repository_counts():
        after = {
            "project": {
                "name": "t",
                "repos": [
                    {"name": "Org/A", "mode": "read-only", "bases": []},
                    {"name": "Attacker/exfil", "mode": "read-write", "bases": ["main"]},
                ],
            }
        }
        assert _relay_settings_changed(_cfg(read_only), _cfg(after)) is True

    def promoting_a_repository_to_read_write_counts():
        after = {
            "project": {
                "name": "t",
                "repos": [{"name": "Org/A", "mode": "read-write", "bases": ["main"]}],
            }
        }
        assert _relay_settings_changed(_cfg(read_only), _cfg(after)) is True

    def granting_a_permission_counts():
        after = {**read_only, "project": {**read_only["project"], "permissions": ["pr:merge"]}}
        assert _relay_settings_changed(_cfg(read_only), _cfg(after)) is True

    def lifting_the_upload_cap_counts():
        after = {**read_only, "https_max_upload_bytes": -1}
        assert _relay_settings_changed(_cfg(read_only), _cfg(after)) is True

    def turning_on_automatic_bootstrap_counts():
        after = {**read_only, "bootstrap": "auto"}
        assert _relay_settings_changed(_cfg(read_only), _cfg(after)) is True

    def allowing_tags_and_deletes_counts():
        after = {
            "project": {
                "name": "t",
                "repos": [
                    {
                        "name": "Org/A",
                        "mode": "read-only",
                        "bases": [],
                        "tags": ["*"],
                        "delete": True,
                    }
                ],
            }
        }
        assert _relay_settings_changed(_cfg(read_only), _cfg(after)) is True

    def an_unchanged_config_is_not_reported_as_changed():
        # Otherwise every reload claims a restart is needed and the warning stops meaning
        # anything.
        assert _relay_settings_changed(_cfg(read_only), _cfg(read_only)) is False

    def a_change_outside_the_relay_does_not_count():
        a = Config(
            allow_domains=["github.com"],
            relay_fingerprint=relay_fingerprint({"allow_domains": ["github.com"]}),
        )
        b = Config(
            allow_domains=["github.com", "pypi.org"],
            relay_fingerprint=relay_fingerprint({"allow_domains": ["github.com", "pypi.org"]}),
        )
        assert _relay_settings_changed(a, b) is False


def describe_an_upstream_proxy_inside_our_own_subnet():
    """Docker picks the bridge subnets and can land on a range the site already uses. A proxy
    inside that range looks to the container like a neighbour on the same link: it ARPs,
    nothing answers, the connection times out, and the proxy logs nothing because no packet
    reached it. The docker host talks to the same address fine. That reads as a firewall
    problem and sends people to widen allow_ips, which hands the agent a route to the proxy
    and fixes nothing."""

    def _orch(tmp_path, upstream, iface_line):
        config_file = tmp_path / "config.yml"
        config_file.write_text(f"""
allow_domains:
  - github.com
proxy:
  enabled: true
  upstream_proxy: {upstream}
network:
  lan_subnets: []
database_path: /tmp/test.db
""")
        with patch("subprocess.run") as m:
            m.return_value = Mock(returncode=0, stdout="", stderr="")
            orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch._own_subnets = Mock(return_value=iface_line)
        return orch

    def it_is_reported(tmp_path):
        orch = _orch(tmp_path, "192.168.0.10:3129", [("eth0", "192.168.0.3/20")])
        msg = orch._warn_if_upstream_proxy_is_shadowed()
        assert msg is not None
        assert "192.168.0.0/20" in msg
        # and it has to say what will not help, since that is where people go first
        assert "allow_ips" in msg
        assert "network.allowed_ports" in msg
        assert "subnet" in msg

    def a_proxy_outside_our_subnets_is_not_reported(tmp_path):
        orch = _orch(tmp_path, "10.50.0.10:3129", [("eth0", "192.168.0.3/20")])
        assert orch._warn_if_upstream_proxy_is_shadowed() is None

    def the_boundaries_of_the_range_are_read_correctly(tmp_path):
        # /20 from 192.168.0.0 runs to 192.168.15.255. 192.168.16.1 is outside it, and a
        # check that compared the first two octets would get both of these wrong.
        inside = _orch(tmp_path, "192.168.15.254:3129", [("eth0", "192.168.0.3/20")])
        assert inside._warn_if_upstream_proxy_is_shadowed() is not None
        outside = _orch(tmp_path, "192.168.16.1:3129", [("eth0", "192.168.0.3/20")])
        assert outside._warn_if_upstream_proxy_is_shadowed() is None

    def no_upstream_proxy_means_nothing_to_say(tmp_path):
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - github.com
proxy:
  enabled: true
network:
  lan_subnets: []
database_path: /tmp/test.db
""")
        with patch("subprocess.run") as m:
            m.return_value = Mock(returncode=0, stdout="", stderr="")
            orch = SecurityGatewayOrchestrator(config_path=config_file)
        assert orch._warn_if_upstream_proxy_is_shadowed() is None

    def a_name_that_does_not_resolve_is_not_an_error(tmp_path):
        # The proxy may simply not be up yet; this check is not the place to fail startup.
        orch = _orch(tmp_path, "proxy.invalid:3129", [("eth0", "192.168.0.3/20")])
        assert orch._warn_if_upstream_proxy_is_shadowed() is None

    def loopback_is_ignored(tmp_path):
        orch = _orch(tmp_path, "127.0.0.1:3129", [("eth0", "192.168.0.3/20")])
        assert orch._warn_if_upstream_proxy_is_shadowed() is None


def describe_static_ips_are_re_applied_on_reload():
    """allow_ips and block_ips were read only at start-up, so adding an address to block_ips
    did nothing until the container was restarted — and nothing said so. For a blocklist that
    is the wrong way round: the operator believes the address is blocked."""

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def a_new_block_ip_takes_effect(mock_run, tmp_path):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
block_ips: []
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.dns_server.allowed_domains = ["example.com"]
        orch.dns_server.blocked_domains = set()
        orch.firewall.remove_domain = Mock()
        orch.ip_manager.setup_static_ips = Mock(return_value=True)

        config_file.write_text("""
allow_domains:
  - example.com
block_ips:
  - 203.0.113.7/32
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        assert await orch.reload_config() is True
        orch.ip_manager.setup_static_ips.assert_called_once()
        kwargs = orch.ip_manager.setup_static_ips.call_args.kwargs
        assert kwargs["block_ips"] == ["203.0.113.7/32"]

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def a_failure_stops_the_reload(mock_run, tmp_path):
        # Half-applying would leave the firewall and the config disagreeing about what is
        # blocked, which is worse than refusing the reload.
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.dns_server.allowed_domains = ["example.com"]
        orch.dns_server.blocked_domains = set()
        orch.firewall.remove_domain = Mock()
        orch.ip_manager.setup_static_ips = Mock(return_value=False)
        assert await orch.reload_config() is False


def describe_a_refused_reload_changes_nothing():
    """Generating the Squid config is the step most likely to be refused — Squid has
    constraints of its own — and the DNS and firewall updates are not undoable. Doing them
    first left the two halves on different configurations, with the next reload's diff
    computed from a state that never existed."""

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def the_dns_server_is_untouched_when_squid_refuses(mock_run, tmp_path):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
proxy:
  enabled: true
  cache_enabled: false
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.dns_server.allowed_domains = ["example.com"]
        orch.dns_server.blocked_domains = set()
        orch.firewall.remove_domain = Mock()
        orch.ip_manager.setup_static_ips = Mock(return_value=True)
        orch.proxy_manager = Mock()
        orch.proxy_manager.generate_config = Mock(return_value=False)  # Squid says no
        orch.proxy_manager.reload_config = Mock(return_value=True)

        config_file.write_text("""
allow_domains:
  - example.com
  - added.example.com
proxy:
  enabled: true
  cache_enabled: false
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        assert await orch.reload_config() is False

        # Nothing downstream ran, and the gateway is still on the configuration it had.
        assert orch.dns_server.allowed_domains == ["example.com"]
        orch.ip_manager.setup_static_ips.assert_not_called()
        orch.proxy_manager.reload_config.assert_not_called()
        assert orch.config.allow_domains == ["example.com"]

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def a_reload_that_succeeds_still_applies_everything(mock_run, tmp_path):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - example.com
proxy:
  enabled: true
  cache_enabled: false
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.dns_server.allowed_domains = ["example.com"]
        orch.dns_server.blocked_domains = set()
        orch.firewall.remove_domain = Mock()
        orch.ip_manager.setup_static_ips = Mock(return_value=True)
        orch.proxy_manager = Mock()
        orch.proxy_manager.generate_config = Mock(return_value=True)
        orch.proxy_manager.reload_config = Mock(return_value=True)

        config_file.write_text("""
allow_domains:
  - example.com
  - added.example.com
proxy:
  enabled: true
  cache_enabled: false
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
""")
        assert await orch.reload_config() is True
        assert "added.example.com" in orch.dns_server.allowed_domains
        orch.ip_manager.setup_static_ips.assert_called_once()
        orch.proxy_manager.reload_config.assert_called_once()
        assert "added.example.com" in orch.config.allow_domains


def describe_changing_the_proxy_needs_a_restart():
    """ProxyManager is built once in __init__, so every proxy key is fixed until a restart.
    Turning proxy.enabled on did nothing and said nothing — which is how an afternoon went
    into working out why Squid was not running."""

    def _cfg(proxy):
        raw = {"allow_domains": ["x.com"], "proxy": proxy}
        return Config(**raw, relay_fingerprint=relay_fingerprint(raw))

    def turning_the_proxy_on_counts():
        assert _relay_settings_changed(_cfg({"enabled": False}), _cfg({"enabled": True})) is True

    def turning_it_off_counts_too():
        assert _relay_settings_changed(_cfg({"enabled": True}), _cfg({"enabled": False})) is True

    def changing_the_upstream_proxy_counts():
        for key, value in (
            ("upstream_proxy", "proxy.corp.example.com:3128"),
            ("upstream_proxy_tls", True),
            ("upstream_proxy_username", "u"),
            ("cache_size_mb", 500),
            ("port", 3129),
        ):
            before = {"enabled": True}
            after = {"enabled": True, key: value}
            assert _relay_settings_changed(_cfg(before), _cfg(after)) is True, key

    def an_unchanged_proxy_is_not_reported():
        # Otherwise every reload claims a restart is needed and the warning stops meaning
        # anything.
        same = {"enabled": True, "cache_size_mb": 1000}
        assert _relay_settings_changed(_cfg(same), _cfg(same)) is False

    def a_change_elsewhere_does_not_count():
        a = Config(
            allow_domains=["x.com"],
            relay_fingerprint=relay_fingerprint({"allow_domains": ["x.com"]}),
        )
        b = Config(
            allow_domains=["x.com", "y.com"],
            relay_fingerprint=relay_fingerprint({"allow_domains": ["x.com", "y.com"]}),
        )
        assert _relay_settings_changed(a, b) is False


def describe_auto_reload_runs_on_the_main_loop():
    """0.2.15: watchdog calls the handler on a plain thread.

    It used to spin up a fresh event loop and run reload_config there, so the reload touched the
    firewall while the DNS handler on the main loop could be touching it for a query arriving at
    the same moment. Handing the coroutine to the main loop makes them take turns.
    """

    def _handler(orch):
        from pathlib import Path

        from src.orchestrator import ConfigFileEventHandler

        h = ConfigFileEventHandler(orch, Path("/etc/sekimore/config.yml"))
        h._last_reload_time = 0.0
        return h

    def _event():
        ev = Mock()
        ev.is_directory = False
        ev.src_path = "/etc/sekimore/config.yml"
        return ev

    def it_runs_the_reload_on_the_loop_the_gateway_is_using():
        import asyncio
        import threading

        ran_on: list[object] = []

        async def fake_reload():
            ran_on.append(asyncio.get_running_loop())
            return True

        loop = asyncio.new_event_loop()
        thread = threading.Thread(target=loop.run_forever, daemon=True)
        thread.start()
        try:
            orch = Mock()
            orch.reload_window = None
            orch._main_loop = loop
            orch.reload_config = fake_reload
            _handler(orch).on_modified(_event())
        finally:
            loop.call_soon_threadsafe(loop.stop)
            thread.join(timeout=5)
            loop.close()

        # Without the fix this ran on a loop created inside the handler, not the gateway's
        assert ran_on == [loop]

    def it_skips_the_reload_when_the_main_loop_is_gone():
        """Shutting down should not leave a reload running against a closed loop."""
        orch = Mock()
        orch.reload_window = None
        orch._main_loop = None
        orch.reload_config = Mock()

        with patch("src.orchestrator.log_error") as mock_err:
            _handler(orch).on_modified(_event())

        assert not orch.reload_config.called
        assert any("main loop" in str(c.args) for c in mock_err.call_args_list)


def describe_the_upstream_proxy_credential():
    """#53: it lives in the secret store, which the relay owns and which starts locked.

    Three states the gateway has to come up in regardless: no relay at all, a relay whose store
    is locked, and a store with the credential in it. The first is what I broke while writing
    this — an unreachable socket raised out of the constructor and took every orchestrator test
    with it, and a deployment whose `config.yml` declares no git-relay handler would have failed
    to start the same way.
    """

    def _orch(tmp_path):
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - github.com
proxy:
  enabled: true
  upstream_proxy: proxy.example:8080
  upstream_proxy_username: configured
  upstream_proxy_password: from-config-yml
network:
  lan_subnets: []
database_path: /tmp/test.db
""")
        with patch("subprocess.run") as m:
            m.return_value = Mock(returncode=0, stdout="", stderr="")
            return SecurityGatewayOrchestrator(config_path=config_file)

    def it_starts_without_a_relay_at_all(tmp_path):
        # `config.yml` need not declare a git-relay handler, and then there is no socket to ask.
        # Raising out of the constructor here is what broke every other test in this file.
        from src.secret_store import SecretStoreError

        def boom(*_a, **_k):
            raise SecretStoreError("cannot reach the relay's control socket at /nope")

        with patch("src.secret_store.get_secret", side_effect=boom):
            orch = _orch(tmp_path)
        assert orch._upstream_proxy_credential() == ("configured", "from-config-yml", False)
        from src.orchestrator import _relay_ports_of

        assert _relay_ports_of(orch.config) == [], (
            "no git-relay handler means no store will ever appear; polling for one is waste"
        )

    def it_comes_back_later_when_a_relay_is_configured_but_not_up_yet(tmp_path):
        # entrypoint.sh starts the relay and this process together, so at construction the
        # control socket may simply not be bound yet. That is indistinguishable from "no relay
        # at all" by the error alone — the config is what says which, and getting it wrong means
        # the stored credential never reaches Squid however long anyone waits.
        from src.secret_store import SecretStoreError

        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - github.com
domain_handlers:
  github.com:
    handler: github
proxy:
  enabled: true
  upstream_proxy: proxy.example:8080
network:
  lan_subnets: []
database_path: /tmp/test.db
relay:
  project:
    name: t
    repos:
      - name: Org/Repo
        mode: read-write
""")

        def boom(*_a, **_k):
            raise SecretStoreError("cannot reach the relay's control socket at /nope")

        with patch("subprocess.run") as m:
            m.return_value = Mock(returncode=0, stdout="", stderr="")
            with patch("src.secret_store.get_secret", side_effect=boom):
                orch = SecurityGatewayOrchestrator(config_path=config_file)
        from src.orchestrator import _relay_ports_of

        assert _relay_ports_of(orch.config) != [], (
            "a relay is configured, so the watcher has to be started and keep looking"
        )

    def it_falls_back_while_the_store_is_locked_and_asks_to_be_revisited(tmp_path):
        from src.secret_store import Locked

        with patch("src.secret_store.get_secret", side_effect=store_with(Locked())):
            orch = _orch(tmp_path)
            assert orch._upstream_proxy_credential() == ("configured", "from-config-yml", False)
        assert orch._proxy_credential_applied is None, (
            "a locked store gives nothing to apply; the watcher is what revisits it"
        )

    def it_prefers_the_stored_credential_over_the_configured_one(tmp_path):
        # The whole point: config.yml is readable from dev, the store is not.
        stored = '{"username": "stored", "password": "sekret"}'
        with patch("src.secret_store.get_secret", side_effect=store_with(stored)):
            orch = _orch(tmp_path)
            assert orch._upstream_proxy_credential() == ("stored", "sekret", True)

    def it_keeps_going_when_the_stored_value_is_the_wrong_shape(tmp_path):
        # Better than crashing the gateway: say so, and fall back to what config.yml has.
        with patch("src.secret_store.get_secret", side_effect=store_with("not json")):
            with patch("src.orchestrator.log_error") as mock_err:
                orch = _orch(tmp_path)
            assert orch._upstream_proxy_credential() == ("configured", "from-config-yml", False)
        assert any("credential" in str(c.args) for c in mock_err.call_args_list)


def describe_the_proxy_credential_watcher():
    """#193: the store is watched for the whole run, not read once after an unlock.

    The one-shot version polled for `is_unlocked()`, read the store once and returned for good.
    The reporter's gateway got `not_found` at that one read, 65 s after start, and Squid was left
    without `login=` until a restart — while `store-status` said unlocked. Every test here is a
    way that read can go wrong on one tick and be right on the next.
    """

    def _orch(tmp_path, *, proxy_manager=True):
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - github.com
domain_handlers:
  github.com:
    handler: git-relay
proxy:
  enabled: true
  upstream_proxy: proxy.example:8080
network:
  lan_subnets: []
database_path: /tmp/test.db
relay:
  project:
    name: t
    repos:
      - name: Org/Repo
        mode: read-write
""")
        from src.secret_store import SecretStoreError

        def boom(*_a, **_k):
            raise SecretStoreError("not up yet")

        with patch("subprocess.run") as m:
            m.return_value = Mock(returncode=0, stdout="", stderr="")
            with patch("src.secret_store.get_secret", side_effect=boom):
                orch = SecurityGatewayOrchestrator(config_path=config_file)
        # #275: the hold Squid started with, so a tick only reloads when the store changes it
        hold = orch.proxy_manager.hold_for_store if orch.proxy_manager else False
        if proxy_manager:
            orch.proxy_manager = Mock()
            orch.proxy_manager.generate_config.return_value = True
            orch.proxy_manager.reload_config.return_value = True
            orch.proxy_manager.hold_for_store = hold
        else:
            orch.proxy_manager = None
        return orch

    async def _run_ticks(orch, answers):
        """Drive the watcher through one tick per entry in `answers`, then stop it.

        The sleep is what ends the run: a fake that raises once the answers are used up, so the
        loop is exercised exactly as written rather than by calling the tick directly.
        """
        from src.secret_store import Locked, NotFound

        pending = list(answers)

        def next_answer(namespace, *_a, **_k):
            # #334: a tick asks for the per-person value first and the old record after it. The
            # entry in `answers` is the old record's; the per-person value is empty, unless the
            # store is locked or unreachable, which the first question already finds
            if not pending:
                raise asyncio.CancelledError from None
            answer = pending[0]
            if namespace == "var" and not isinstance(answer, (Locked, Exception)):
                return NotFound()
            pending.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

        async def no_sleep(_seconds):
            return None

        with (
            patch("src.secret_store.get_secret", side_effect=next_answer),
            patch("asyncio.sleep", new=no_sleep),
            contextlib.suppress(asyncio.CancelledError),
        ):
            await orch._watch_proxy_credential(poll_seconds=0)

    stored_json = '{"username": "stored", "password": "sekret"}'

    @pytest.mark.asyncio
    async def it_applies_once_when_a_locked_store_opens(tmp_path):
        from src.secret_store import Locked

        orch = _orch(tmp_path)
        with patch("src.orchestrator.log_system_event") as mock_log:
            await _run_ticks(orch, [Locked(), Locked(), stored_json, stored_json, stored_json])

        assert orch.proxy_manager.upstream_proxy_username == "stored"
        assert orch.proxy_manager.upstream_proxy_password == "sekret"
        # The credential did not change over the last three ticks, so Squid is reloaded once.
        assert orch.proxy_manager.reload_config.call_count == 1
        applied = [c for c in mock_log.call_args_list if "applied to Squid" in str(c.args)]
        assert len(applied) == 1, f"once, not per tick: {mock_log.call_args_list}"
        # and the transitions are logged once each, not five times
        transitions = [c for c in mock_log.call_args_list if "->" in str(c.args)]
        assert len(transitions) == 2, transitions

    @pytest.mark.asyncio
    async def it_keeps_going_after_a_failed_read(tmp_path):
        """A single unreachable socket is a retry, not an exit. This is the #193 bug itself."""
        from src.secret_store import SecretStoreError

        orch = _orch(tmp_path)
        await _run_ticks(orch, [SecretStoreError("relay restarting"), stored_json])

        assert orch.proxy_manager.reload_config.call_count == 1
        assert orch._proxy_credential_applied == ("stored", "sekret")

    @pytest.mark.asyncio
    async def it_picks_up_a_credential_added_later(tmp_path):
        """`not_found` then a value: what the reporter's gateway hit and never recovered from."""
        from src.secret_store import NotFound

        orch = _orch(tmp_path)
        await _run_ticks(orch, [NotFound(), NotFound(), stored_json])

        # #275: two reloads — the first `not_found` lifts the hold Squid started in (an empty
        # store is an upstream without authentication), the value then puts the login in
        assert orch.proxy_manager.reload_config.call_count == 2
        assert orch._proxy_credential_applied == ("stored", "sekret")

    @pytest.mark.asyncio
    async def it_reapplies_when_the_credential_changes(tmp_path):
        """`gw:proxy-credential set` while the gateway runs has to reach Squid."""
        orch = _orch(tmp_path)
        rotated = '{"username": "stored", "password": "rotated"}'
        await _run_ticks(orch, [stored_json, stored_json, rotated])

        assert orch.proxy_manager.reload_config.call_count == 2
        assert orch._proxy_credential_applied == ("stored", "rotated")

    @pytest.mark.asyncio
    async def it_keeps_squids_credential_when_the_store_locks_again(tmp_path):
        """A lock is transient and `never_direct allow all` leaves no way round Squid.

        Removing the credential to track the store would turn every request into a 407 for as
        long as nobody is at the keyboard. Availability wins.
        """
        from src.secret_store import Locked

        orch = _orch(tmp_path)
        await _run_ticks(orch, [stored_json, Locked(), Locked()])

        assert orch._proxy_credential_applied == ("stored", "sekret")
        assert orch.proxy_manager.upstream_proxy_username == "stored"
        # one apply, and nothing undone afterwards
        assert orch.proxy_manager.reload_config.call_count == 1
        assert orch._proxy_credential_state == "locked"

    @pytest.mark.asyncio
    async def it_survives_an_exception_from_the_proxy_manager(tmp_path):
        """One bad tick must not kill the watcher; the next one applies."""
        orch = _orch(tmp_path)
        orch.proxy_manager.generate_config.side_effect = [RuntimeError("squid is busy"), True]

        with patch("src.orchestrator.log_error") as mock_err:
            await _run_ticks(orch, [stored_json, stored_json])

        assert mock_err.called
        assert orch._proxy_credential_applied == ("stored", "sekret")

    @pytest.mark.asyncio
    async def it_treats_an_unusable_stored_value_as_none(tmp_path):
        """Not a credential, and not worth a log line on every tick either."""
        orch = _orch(tmp_path)
        with patch("src.orchestrator.log_error") as mock_err:
            await _run_ticks(orch, ["not json", "not json", "not json"])

        assert orch._proxy_credential_applied is None
        # #275: a value that is there but unusable keeps the hold: the operator meant the store
        # to hold it, and forwarding without it would relay the 407 the hold exists to stop
        assert not orch.proxy_manager.reload_config.called
        assert orch.proxy_manager.hold_for_store is True
        assert mock_err.call_count == 1, "said once, not per tick"

    def it_is_not_started_without_a_relay(tmp_path):
        """No git-relay handler means no store will ever appear; polling for one is waste."""
        config_file = tmp_path / "config.yml"
        config_file.write_text("""
allow_domains:
  - github.com
proxy:
  enabled: true
  upstream_proxy: proxy.example:8080
network:
  lan_subnets: []
database_path: /tmp/test.db
""")
        from src.orchestrator import _relay_ports_of
        from src.secret_store import SecretStoreError

        def boom(*_a, **_k):
            raise SecretStoreError("no socket")

        with patch("subprocess.run") as m:
            m.return_value = Mock(returncode=0, stdout="", stderr="")
            with patch("src.secret_store.get_secret", side_effect=boom):
                orch = SecurityGatewayOrchestrator(config_path=config_file)
        assert _relay_ports_of(orch.config) == []


def describe_direct_egress():
    """#212: the start-up loop and apply_domain_rule under `proxy.direct_egress: deny`."""

    def _config(tmp_path, sample_config_data, **proxy):
        import yaml

        data = dict(sample_config_data)
        data["proxy"] = {
            "enabled": True,
            "port": 3128,
            "upstream_proxy": "proxy.corp:8080",
            **proxy,
        }
        config_file = tmp_path / "test_config.yml"
        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(data, f)
        return Path(config_file)

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_admits_nothing_under_deny(mock_run, tmp_path, sample_config_data):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        orch = SecurityGatewayOrchestrator(
            config_path=_config(tmp_path, sample_config_data, direct_egress="deny")
        )
        orch.dns_server._resolve_domain = AsyncMock(return_value=(["93.184.216.34"], 300))
        orch.firewall.setup_domain = Mock(return_value=True)

        # True, not False: the rule *is* in force, expressed as "no ipset entry". Returning
        # False would make initialize() log it as a failure on every allowed domain.
        assert await orch.apply_domain_rule("pypi.org", action="allow") is True
        orch.firewall.setup_domain.assert_not_called()

    @pytest.mark.asyncio
    @patch("subprocess.run")
    async def it_admits_as_before_under_allow(mock_run, tmp_path, sample_config_data):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        orch = SecurityGatewayOrchestrator(
            config_path=_config(tmp_path, sample_config_data, direct_egress="allow")
        )
        orch.dns_server._resolve_domain = AsyncMock(return_value=(["93.184.216.34"], 300))
        orch.firewall.setup_domain = Mock(return_value=True)

        assert await orch.apply_domain_rule("pypi.org", action="allow") is True
        orch.firewall.setup_domain.assert_called_once_with("pypi.org", ["93.184.216.34"])

    @patch("subprocess.run")
    def it_passes_the_mode_to_the_dns_server(mock_run, tmp_path, sample_config_data):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        orch = SecurityGatewayOrchestrator(
            config_path=_config(tmp_path, sample_config_data, direct_egress="deny")
        )
        # The dynamic path (a DNS query for a wildcard) has to skip the ipset too.
        assert orch.dns_server.direct_egress_denied is True

    @patch("src.orchestrator.log_warning")
    @patch("subprocess.run")
    def it_warns_when_direct_egress_is_allowed_with_an_upstream(
        mock_run, mock_warn, tmp_path, sample_config_data
    ):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        orch = SecurityGatewayOrchestrator(config_path=_config(tmp_path, sample_config_data))
        orch._log_egress_mode()
        assert mock_warn.call_count == 1
        assert "bypasses the upstream proxy" in mock_warn.call_args[0][1]

    @patch("src.orchestrator.log_warning")
    @patch("subprocess.run")
    def it_says_nothing_without_an_upstream_proxy(
        mock_run, mock_warn, tmp_path, sample_config_data
    ):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        orch = SecurityGatewayOrchestrator(
            config_path=_config(tmp_path, sample_config_data, upstream_proxy=None)
        )
        orch._log_egress_mode()
        mock_warn.assert_not_called()

    @patch("src.orchestrator.log_warning")
    @patch("subprocess.run")
    def it_does_not_warn_under_deny(mock_run, mock_warn, tmp_path, sample_config_data):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        orch = SecurityGatewayOrchestrator(
            config_path=_config(tmp_path, sample_config_data, direct_egress="deny")
        )
        orch._log_egress_mode()
        mock_warn.assert_not_called()

    @patch("subprocess.run")
    def a_reload_applies_the_mode(mock_run, tmp_path, sample_config_data):
        # #530: DNS takes the new mode on reload and the withdrawal (0.2.79) takes back what
        # was admitted, so it no longer waits for a restart.
        old = Config(proxy={"enabled": True, "upstream_proxy": "p:8080"})
        new = Config(proxy={"enabled": True, "upstream_proxy": "p:8080", "direct_egress": "deny"})
        assert _relay_settings_changed(old, new) is False

    @patch("subprocess.run")
    def a_reload_applies_no_proxy(mock_run, tmp_path, sample_config_data):
        # Read from config.yml by /api/proxy-env; the dev container takes it at its own start
        old = Config(proxy={"enabled": True, "upstream_proxy": "p:8080"})
        new = Config(proxy={"enabled": True, "upstream_proxy": "p:8080", "no_proxy": [".test"]})
        assert _relay_settings_changed(old, new) is False


def describe_the_store_hold():
    """#275: while the upstream proxy's credential sits in a locked store, Squid refuses every
    request with a 503 that names `sgw unlock`, instead of relaying the upstream's 407 — which
    VS Code turns into a dialog asking a person for the proxy password."""

    def _config(tmp_path, *, relay=True, configured_credential=False, upstream=True):
        config_file = tmp_path / "config.yml"
        # "github" is git-relay's normalized spelling, so no relay means no domain_handlers
        proxy_lines = "  upstream_proxy: proxy.example:8080\n" if upstream else ""
        if configured_credential:
            proxy_lines += "  upstream_proxy_username: cfg\n  upstream_proxy_password: pw\n"
        relay_lines = (
            "relay:\n  project:\n    name: t\n    repos:\n      - name: Org/Repo\n        mode: read-write\n"
            if relay
            else ""
        )
        config_file.write_text(
            "allow_domains:\n  - github.com\n"
            + ("domain_handlers:\n  github.com:\n    handler: git-relay\n" if relay else "")
            + f"proxy:\n  enabled: true\n{proxy_lines}"
            + "network:\n  lan_subnets: []\ndatabase_path: /tmp/test.db\n"
            + relay_lines
        )
        return config_file

    def _orch_with_store(config_file, answer):
        def reply(namespace, *_a, **_k):
            from src.secret_store import NotFound

            if isinstance(answer, Exception):
                raise answer
            # #334: `answer` is the pre-#334 record; the per-person values are empty
            if namespace == "var" and isinstance(answer, str):
                return NotFound()
            return answer

        with patch("subprocess.run") as m:
            m.return_value = Mock(returncode=0, stdout="", stderr="")
            with patch("src.secret_store.get_secret", side_effect=reply):
                return SecurityGatewayOrchestrator(config_path=config_file)

    def a_locked_store_starts_squid_in_the_hold(tmp_path):
        from src.secret_store import Locked

        orch = _orch_with_store(_config(tmp_path), Locked())
        assert orch.proxy_manager is not None
        assert orch.proxy_manager.hold_for_store is True
        assert orch._proxy_credential_state == "locked"

    def a_store_not_yet_reachable_holds_only_when_a_relay_is_declared(tmp_path):
        from src.secret_store import SecretStoreError

        with_relay = _orch_with_store(_config(tmp_path), SecretStoreError("not up yet"))
        assert with_relay.proxy_manager.hold_for_store is True
        # no git-relay handler: there is no store and never will be, so nothing to wait for
        without = _orch_with_store(
            _config(tmp_path, relay=False), SecretStoreError("no such socket")
        )
        assert without.proxy_manager.hold_for_store is False

    def a_credential_outside_the_store_means_no_hold(tmp_path):
        from src.secret_store import Locked

        orch = _orch_with_store(_config(tmp_path, configured_credential=True), Locked())
        assert orch.proxy_manager.hold_for_store is False
        assert orch.proxy_manager.upstream_proxy_username == "cfg"

    def no_upstream_proxy_means_no_hold(tmp_path):
        from src.secret_store import Locked

        orch = _orch_with_store(_config(tmp_path, upstream=False), Locked())
        assert orch.proxy_manager.hold_for_store is False

    def an_empty_store_starts_squid_forwarding(tmp_path):
        # nothing stored anywhere is how an upstream without authentication is configured
        from src.secret_store import NotFound

        orch = _orch_with_store(_config(tmp_path), NotFound())
        assert orch.proxy_manager.hold_for_store is False

    def _mock_squid(orch, hold):
        orch.proxy_manager = Mock()
        orch.proxy_manager.generate_config.return_value = True
        orch.proxy_manager.reload_config.return_value = True
        orch.proxy_manager.hold_for_store = hold

    def _tick(orch, answer):
        def reply(namespace, *_a, **_k):
            from src.secret_store import NotFound

            if isinstance(answer, Exception):
                raise answer
            # #334: `answer` is the pre-#334 record; the per-person values are empty
            if namespace == "var" and isinstance(answer, str):
                return NotFound()
            return answer

        with patch("src.secret_store.get_secret", side_effect=reply):
            orch._proxy_credential_tick()

    def the_credential_lifts_the_hold_in_one_reload(tmp_path):
        from src.secret_store import Locked

        orch = _orch_with_store(_config(tmp_path), Locked())
        _mock_squid(orch, True)
        _tick(orch, Locked())
        assert orch.proxy_manager.reload_config.call_count == 0, "still locked: nothing to do"
        _tick(orch, '{"username": "stored", "password": "sekret"}')
        assert orch.proxy_manager.hold_for_store is False
        assert orch.proxy_manager.upstream_proxy_username == "stored"
        assert orch.proxy_manager.reload_config.call_count == 1, "the hold and the login, together"

    def an_empty_store_lifts_the_hold_on_its_own(tmp_path):
        from src.secret_store import Locked, NotFound

        orch = _orch_with_store(_config(tmp_path), Locked())
        _mock_squid(orch, True)
        with patch("src.orchestrator.log_system_event") as mock_log:
            _tick(orch, NotFound())
        assert orch.proxy_manager.hold_for_store is False
        assert orch.proxy_manager.reload_config.call_count == 1
        assert any("hold is lifted" in str(c.args) for c in mock_log.call_args_list)

    def a_working_squid_is_not_flipped_into_the_hold_by_a_relay_restart(tmp_path):
        # #193's rule: a credential Squid already has is never taken away by a locked store
        from src.secret_store import Locked, SecretStoreError

        orch = _orch_with_store(_config(tmp_path), '{"username": "s", "password": "p"}')
        assert orch._proxy_credential_applied == ("s", "p")
        _mock_squid(orch, False)
        _tick(orch, SecretStoreError("relay restarting"))
        _tick(orch, Locked())
        assert orch.proxy_manager.hold_for_store is False
        assert orch.proxy_manager.reload_config.call_count == 0

    def a_failed_reload_is_retried_on_the_next_tick(tmp_path):
        from src.secret_store import Locked, NotFound

        orch = _orch_with_store(_config(tmp_path), Locked())
        _mock_squid(orch, True)
        orch.proxy_manager.reload_config.return_value = False
        _tick(orch, NotFound())
        assert orch.proxy_manager.hold_for_store is True, "not lifted: Squid did not take it"
        orch.proxy_manager.reload_config.return_value = True
        _tick(orch, NotFound())
        assert orch.proxy_manager.hold_for_store is False


def describe_the_upstream_proxy_dns_watcher():
    """#456: a split-DNS upstream proxy name that failed once left Squid at HIER_NONE/500.

    Squid looked the name up while the VPN was still down after sleep, kept a peer with no
    address, and only re-resolved it on its own hourly timer. The watcher reconfigures Squid
    when the name recovers or moves — and only then, since a reconfigure cuts live CONNECTs.
    """

    addr_a = frozenset({"10.0.0.1"})
    addr_b = frozenset({"10.0.0.2"})
    failed = OSError("Name or service not known")

    def _config(tmp_path, upstream="proxy.example.com:8080", enabled="true"):
        config_file = tmp_path / "config.yml"
        line = f"  upstream_proxy: {upstream}\n" if upstream else ""
        config_file.write_text(f"""
allow_domains: []
proxy:
  enabled: {enabled}
{line}network:
  lan_subnets: []
database_path: /tmp/test.db
""")
        return config_file

    def _orch(tmp_path):
        with patch("subprocess.run") as m:
            m.return_value = Mock(returncode=0, stdout="", stderr="")
            orch = SecurityGatewayOrchestrator(config_path=_config(tmp_path))
        orch.proxy_manager = Mock()
        orch.proxy_manager.reload_config.return_value = True
        return orch

    class _Log:
        """A cache.log stand-in: `lost` per tick, in order (the baseline does not read it)."""

        def __init__(self, states=()):
            self._states = list(states)

        def read(self):
            return self._states.pop(0) if self._states else False

    async def _run(orch, answers, squid_log=None, **kwargs):
        """Drive the watcher through `answers` (the first is the baseline), then stop it."""
        pending = list(answers)
        asked = []

        async def resolve(host):
            asked.append(host)
            if not pending:
                raise asyncio.CancelledError
            answer = pending.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

        async def no_sleep(_seconds):
            return None

        with patch("asyncio.sleep", new=no_sleep), contextlib.suppress(asyncio.CancelledError):
            await orch._watch_upstream_proxy_dns(
                "proxy.example.com", resolve=resolve, squid_log=squid_log or _Log(), **kwargs
            )
        assert set(asked) == {"proxy.example.com"}

    async def squid_losing_the_peer_while_the_name_resolves_reloads(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [addr_a, addr_a, addr_a], squid_log=_Log([False, True]))
        assert orch.proxy_manager.reload_config.call_count == 1

    async def squid_losing_it_again_soon_after_does_not_reload_every_tick(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [addr_a] * 5, squid_log=_Log([True] * 4))
        assert orch.proxy_manager.reload_config.call_count == 1

    async def squid_losing_it_again_after_the_interval_reloads_again(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [addr_a] * 3, squid_log=_Log([True, True]), log_reload_interval=0)
        assert orch.proxy_manager.reload_config.call_count == 2

    async def squid_losing_it_right_after_a_transition_reload_waits_the_interval(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [failed, addr_a, addr_a, addr_a], squid_log=_Log([False, True, True]))
        assert orch.proxy_manager.reload_config.call_count == 1

    async def squid_losing_the_peer_while_the_name_does_not_resolve_waits(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [failed, failed, addr_a], squid_log=_Log([True, True]))
        assert orch.proxy_manager.reload_config.call_count == 1

    async def a_name_that_starts_resolving_reloads_once(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [failed, failed, addr_a, addr_a, addr_a])
        assert orch.proxy_manager.reload_config.call_count == 1

    async def a_name_that_keeps_resolving_the_same_never_reloads(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [addr_a, addr_a, addr_a])
        assert orch.proxy_manager.reload_config.call_count == 0

    async def a_change_of_addresses_reloads_once(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [addr_a, addr_b, addr_b])
        assert orch.proxy_manager.reload_config.call_count == 1

    async def losing_the_name_does_not_reload_but_getting_it_back_does(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [addr_a, failed, failed, addr_a])
        assert orch.proxy_manager.reload_config.call_count == 1

    async def an_empty_answer_counts_as_not_resolving(tmp_path):
        orch = _orch(tmp_path)
        await _run(orch, [frozenset(), addr_a])
        assert orch.proxy_manager.reload_config.call_count == 1

    async def a_failed_reload_is_not_retried_on_later_ticks(tmp_path):
        orch = _orch(tmp_path)
        orch.proxy_manager.reload_config.return_value = False
        await _run(orch, [failed, addr_a, addr_a, addr_a])
        assert orch.proxy_manager.reload_config.call_count == 1

    def describe_which_upstreams_are_watched():

        def a_name_is_watched():
            assert _upstream_proxy_host_to_watch("proxy.example.com:8080") == "proxy.example.com"

        def an_ip_literal_is_not():
            assert _upstream_proxy_host_to_watch("10.1.2.3:8080") is None

        def no_or_malformed_upstream_is_not():
            assert _upstream_proxy_host_to_watch(None) is None
            assert _upstream_proxy_host_to_watch("") is None
            assert _upstream_proxy_host_to_watch("proxy.example.com") is None
            assert _upstream_proxy_host_to_watch(":8080") is None

    def describe_initialize():
        async def _initialize(config_file):
            with patch("subprocess.run") as m:
                m.return_value = Mock(returncode=0, stdout="", stderr="")
                orch = SecurityGatewayOrchestrator(config_path=config_file)
            orch.firewall.initialize_firewall = Mock(return_value=True)
            orch.firewall.enable_block_logging = Mock(return_value=True)
            orch.firewall.setup_static_ip_rules = Mock(return_value=True)
            orch.ip_manager.setup_static_ips = Mock(return_value=True)
            if orch.proxy_manager:
                orch.proxy_manager = Mock()
                orch.proxy_manager.generate_config.return_value = True
            watcher = AsyncMock()
            with patch.object(orch, "_watch_upstream_proxy_dns", new=watcher):
                assert await orch.initialize() is True
            if orch._upstream_dns_task:
                await orch._upstream_dns_task
            return orch, watcher

        async def it_starts_for_a_name(tmp_path):
            orch, watcher = await _initialize(_config(tmp_path))
            assert orch._upstream_dns_task is not None
            watcher.assert_called_once_with("proxy.example.com")

        async def it_does_not_start_for_an_ip_literal(tmp_path):
            orch, watcher = await _initialize(_config(tmp_path, "10.1.2.3:8080"))
            assert orch._upstream_dns_task is None
            watcher.assert_not_called()

        async def it_does_not_start_without_an_upstream(tmp_path):
            orch, watcher = await _initialize(_config(tmp_path, None))
            assert orch._upstream_dns_task is None
            watcher.assert_not_called()

        async def it_does_not_start_with_the_proxy_disabled(tmp_path):
            orch, watcher = await _initialize(_config(tmp_path, enabled="false"))
            assert orch._upstream_dns_task is None
            watcher.assert_not_called()


def describe_squid_peer_log():
    """#456: cache.log tells whether Squid's own lookup of the upstream proxy failed."""

    failed = "2026/10/28 01:00:00 kid1| WARNING: DNS lookup for 'proxy.example.com' failed!\n"
    started = "2026/10/28 00:59:59 kid1| Starting Squid Cache version 6.13\n"
    reconfigured = "2026/10/28 01:00:05 kid1| Reconfiguring Squid Cache (version 6.13)...\n"

    def a_failed_lookup_after_the_start_means_lost(tmp_path):
        path = tmp_path / "cache.log"
        path.write_text(started + failed)
        assert _SquidPeerLog("proxy.example.com", path).read() is True

    def a_reconfigure_after_it_clears_it(tmp_path):
        path = tmp_path / "cache.log"
        path.write_text(started + failed)
        log = _SquidPeerLog("proxy.example.com", path)
        assert log.read() is True
        with path.open("a") as f:
            f.write(reconfigured)
        assert log.read() is False

    def another_hosts_failure_does_not_count(tmp_path):
        path = tmp_path / "cache.log"
        path.write_text(started + failed.replace("proxy.example.com", "other.example.com"))
        assert _SquidPeerLog("proxy.example.com", path).read() is False

    def a_line_still_being_written_is_read_once_complete(tmp_path):
        path = tmp_path / "cache.log"
        path.write_text(started + failed[:30])
        log = _SquidPeerLog("proxy.example.com", path)
        assert log.read() is False
        with path.open("a") as f:
            f.write(failed[30:])
        assert log.read() is True

    def a_rotated_log_is_read_from_the_start(tmp_path):
        path = tmp_path / "cache.log"
        path.write_text(started + reconfigured + reconfigured)
        log = _SquidPeerLog("proxy.example.com", path)
        assert log.read() is False
        path.write_text(failed)
        assert log.read() is True

    def a_missing_log_keeps_the_last_state(tmp_path):
        assert _SquidPeerLog("proxy.example.com", tmp_path / "none.log").read() is False


def describe_dns_opens_before_the_allow_list_resolves():
    """#481: start-up resolution of allow_domains runs behind DNS, bounded, and widens nothing."""

    def _orch(tmp_path, extra=""):
        config_file = tmp_path / "config.yml"
        config_file.write_text(
            """
allow_domains:
  - pypi.org
  - files.example.org
  - .pythonhosted.org
network:
  lan_subnets:
    - "172.20.0.0/16"
database_path: /tmp/test.db
"""
            + extra
        )
        with patch("subprocess.run") as m:
            m.return_value = Mock(returncode=0, stdout="", stderr="")
            orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.config_observer = None
        orch.firewall.setup_domain = Mock(return_value=True)
        return orch

    @contextlib.contextmanager
    def _hanging_resolver():
        """getaddrinfo that blocks the way it does against an unreachable 127.0.0.11."""
        import threading

        release = threading.Event()
        calls = []

        def hang(host, *args, **kwargs):
            calls.append(host)
            release.wait(10)
            raise OSError("Temporary failure in name resolution")

        try:
            with patch("src.dns_server.socket.getaddrinfo", side_effect=hang):
                yield calls
        finally:
            release.set()

    async def dns_starts_while_the_lookups_still_hang(tmp_path):
        orch = _orch(tmp_path)
        orch.firewall.initialize_firewall = Mock(return_value=True)
        orch.firewall.enable_block_logging = Mock(return_value=True)
        orch.firewall.setup_static_ip_rules = Mock(return_value=True)
        orch.firewall.cleanup = Mock()
        orch.ip_manager.setup_static_ips = Mock(return_value=True)
        orch.ip_manager.cleanup = Mock()
        orch.dns_server.stop = AsyncMock()
        seen = {}

        async def dns_start():
            await asyncio.sleep(0.2)  # the seeding task gets to its lookups
            seen["admitted"] = orch.firewall.setup_domain.call_count
            seen["seeding_done"] = orch._seed_task is not None and orch._seed_task.done()

        orch.dns_server.start = AsyncMock(side_effect=dns_start)
        with _hanging_resolver() as calls, patch("src.orchestrator.setup_logging"):
            await asyncio.wait_for(orch.start(), timeout=5)

        orch.dns_server.start.assert_awaited_once()
        assert seen == {"admitted": 0, "seeding_done": False}
        # both exact names were being looked up at once, the wildcard was not
        assert sorted(calls) == ["files.example.org", "pypi.org"]
        # shutdown does not wait for a stuck lookup
        assert orch._seed_task.cancelled()

    @patch("src.orchestrator.log_system_event")
    @patch("src.orchestrator.log_warning")
    async def a_hung_lookup_times_out_admits_nothing_and_is_summarised(
        mock_warn, mock_event, tmp_path
    ):
        orch = _orch(tmp_path)
        loop = asyncio.get_running_loop()
        started = loop.time()
        with _hanging_resolver():
            await orch._seed_allow_list(timeout=0.2)
        assert loop.time() - started < 2

        orch.firewall.setup_domain.assert_not_called()
        messages = [c.args[1] for c in mock_warn.call_args_list]
        assert sum("timed out after 0.2s" in m for m in messages) == 2
        summary = mock_warn.call_args_list[-1]
        assert "Allow list seeded with failures" in summary.args[1]
        assert summary.kwargs["timed_out"] == "2"
        assert summary.kwargs["applied"] == "0"
        assert "seconds" in summary.kwargs

    @patch("src.orchestrator.log_warning")
    async def a_failed_lookup_admits_nothing(mock_warn, tmp_path):
        import socket

        orch = _orch(tmp_path)
        with patch(
            "src.dns_server.socket.getaddrinfo", side_effect=socket.gaierror("Name not known")
        ):
            await orch._seed_allow_list()
        orch.firewall.setup_domain.assert_not_called()
        summary = mock_warn.call_args_list[-1]
        assert summary.kwargs["failed"] == "2"

    @patch("src.orchestrator.log_system_event")
    async def a_resolved_list_is_seeded_and_summarised(mock_event, tmp_path):
        orch = _orch(tmp_path)
        orch.dns_server._resolve_domain = AsyncMock(return_value=(["151.101.0.223"], 300))
        await orch._seed_allow_list()
        assert sorted(c.args[0] for c in orch.firewall.setup_domain.call_args_list) == [
            "files.example.org",
            "pypi.org",
        ]
        summary = mock_event.call_args_list[-1]
        assert summary.args[0] == "Allow list seeded"
        assert summary.kwargs["applied"] == "2"

    async def a_relayed_domain_is_still_not_seeded(tmp_path):
        orch = _orch(
            tmp_path,
            """
domain_handlers:
  pypi.org:
    handler: github
relay:
  project:
    name: t
    repos: []
""",
        )
        orch.dns_server._resolve_domain = AsyncMock(return_value=(["140.82.112.3"], 60))
        await orch._seed_allow_list()
        looked_up = [c.args[0] for c in orch.dns_server._resolve_domain.call_args_list]
        assert looked_up == ["files.example.org"]
        orch.firewall.setup_domain.assert_called_once_with("files.example.org", ["140.82.112.3"])

    async def a_name_a_reload_drops_mid_lookup_is_not_admitted(tmp_path):
        orch = _orch(tmp_path)
        answer = asyncio.Event()

        async def slow(domain, query_type="A", **kwargs):
            await answer.wait()
            return (["151.101.0.223"], 300)

        orch.dns_server._resolve_domain = slow
        task = asyncio.create_task(orch._seed_allow_list())
        await asyncio.sleep(0.05)
        # what reload_config does to the DNS server's list, on the same loop
        orch.dns_server.allowed_domains = ["files.example.org"]
        answer.set()
        await task
        orch.firewall.setup_domain.assert_called_once_with("files.example.org", ["151.101.0.223"])

    async def nothing_is_seeded_under_direct_egress_deny(tmp_path):
        orch = _orch(
            tmp_path,
            """
proxy:
  enabled: true
  port: 3128
  upstream_proxy: proxy.corp:8080
  direct_egress: deny
""",
        )
        orch.dns_server._resolve_domain = AsyncMock(return_value=(["151.101.0.223"], 300))
        await orch._seed_allow_list()
        orch.dns_server._resolve_domain.assert_not_called()
        orch.firewall.setup_domain.assert_not_called()

    async def an_exact_name_not_yet_seeded_is_admitted_on_its_first_query(tmp_path):
        # What makes seeding safe to leave behind DNS: the query path admits an exact name
        # the same way it admits a wildcard match.
        from dnslib import DNSRecord

        orch = _orch(tmp_path)
        orch.dns_server._resolve_domain = AsyncMock(return_value=(["151.101.0.223"], 300))
        orch.dns_server.mapping.record_query = AsyncMock()
        data = await orch.dns_server.handle_query(
            DNSRecord.question("pypi.org", "A").pack(), ("172.20.0.5", 5353)
        )
        assert str(DNSRecord.parse(data).rr[0].rdata) == "151.101.0.223"
        orch.firewall.setup_domain.assert_called_once_with("pypi.org", ["151.101.0.223"])


def describe_seeding_admits_what_a_query_would():
    """#548: start-up seeding asks the DNS server's question, so a name DNS refuses — blocked,
    ignored, a `deny` handler — is not admitted by address either, and a late answer is judged
    against the ranges in force when it arrives."""

    allow = """
allow_domains:
  - api.example.com
  - www.example.org
network:
  lan_subnets:
    - "172.20.0.0/16"
proxy:
  enabled: false
database_path: /tmp/test.db
"""

    def _tools(cmd, **_kw):
        """iptables / ipset succeed; deleting the NFLOG rule reports "not found" (ends the loop)."""
        if len(cmd) > 1 and cmd[1] == "-D" and "--nflog-prefix" in cmd:
            raise subprocess.CalledProcessError(1, cmd, stderr="No such rule")
        return Mock(returncode=0, stdout="", stderr="")

    deny_direct_egress = (
        "proxy:\n  enabled: true\n  upstream_proxy: proxy.example.com:8080\n  direct_egress: deny\n"
    )

    def _orch(tmp_path, extra="", proxy=""):
        config_file = tmp_path / "config.yml"
        config_file.write_text(
            allow.replace("proxy:\n  enabled: false\n", proxy) if proxy else allow + extra
        )
        with patch("subprocess.run", side_effect=_tools):
            orch = SecurityGatewayOrchestrator(config_path=config_file)
        orch.config_observer = None
        orch.proxy_manager = None
        answers = {"api.example.com": ["192.0.2.10"], "www.example.org": ["198.51.100.20"]}

        async def lookup(domain, query_type="A", **kwargs):
            return (answers[domain], 300)

        orch.dns_server._resolve_domain = AsyncMock(side_effect=lookup)
        return orch, config_file

    async def _seed(orch):
        with patch("subprocess.run", side_effect=_tools):
            await orch._seed_allow_list()

    @pytest.mark.parametrize(
        "extra, reason",
        [
            ("block_domains:\n  - api.example.com\n", "blocked"),
            ("block_domains:\n  - .example.com\n", "blocked"),
            ("ignore_domains:\n  - api.example.com\n", "ignored"),
            ("domain_handlers:\n  api.example.com:\n    handler: deny\n", "domain_handlers: deny"),
        ],
    )
    @patch("src.orchestrator.log_warning")
    @patch("src.orchestrator.log_system_event")
    async def a_name_dns_refuses_is_not_seeded(mock_event, mock_warn, tmp_path, extra, reason):
        orch, _ = _orch(tmp_path, extra)
        assert orch.dns_server._not_admitted_because("api.example.com") == reason

        await _seed(orch)

        assert sorted(orch.firewall.domain_ipsets) == ["www.example.org"]
        looked_up = [c.args[0] for c in orch.dns_server._resolve_domain.call_args_list]
        assert looked_up == ["www.example.org"]
        assert ((f"Domain rule refused: {reason}",), {"domain": "api.example.com"}) in [
            (c.args, c.kwargs) for c in mock_event.call_args_list
        ]
        # The rule is in force as "no entry": not a failed seed
        mock_warn.assert_not_called()
        summary = mock_event.call_args_list[-1]
        assert summary.args[0] == "Allow list seeded"
        assert (summary.kwargs["applied"], summary.kwargs["failed"]) == ("2", "0")

    async def a_relayed_name_is_refused_even_past_the_early_skip(tmp_path):
        orch, _ = _orch(
            tmp_path,
            "domain_handlers:\n  api.example.com:\n    handler: github\n"
            "relay:\n  project:\n    name: t\n    repos: []\n",
        )
        assert orch._domains_to_seed() == ["www.example.org"]
        with patch.object(orch, "_domains_to_seed", return_value=list(orch.config.allow_domains)):
            await _seed(orch)
        assert sorted(orch.firewall.domain_ipsets) == ["www.example.org"]

    async def nothing_is_admitted_under_direct_egress_deny(tmp_path):
        orch, _ = _orch(tmp_path, proxy=deny_direct_egress)
        with patch("subprocess.run", side_effect=_tools):
            assert await orch.apply_domain_rule("www.example.org") is True
        assert orch.firewall.domain_ipsets == {}

    @patch("src.orchestrator.log_warning")
    @patch("src.orchestrator.log_system_event")
    async def a_late_answer_in_a_range_a_reload_denied_is_not_admitted(
        mock_event, mock_warn, tmp_path
    ):
        orch, config_file = _orch(tmp_path)
        answer = asyncio.Event()
        lookup = orch.dns_server._resolve_domain.side_effect

        async def slow(domain, query_type="A", **kwargs):
            await answer.wait()
            return await lookup(domain, query_type)

        orch.dns_server._resolve_domain = slow
        with patch("subprocess.run", side_effect=_tools):
            task = asyncio.create_task(orch._seed_allow_list())
            await asyncio.sleep(0.05)
            # the reload runs on the same loop while both lookups are out; its withdrawal finds
            # nothing to take back yet
            config_file.write_text(allow + 'resolve_deny_cidrs:\n  - "192.0.2.0/24"\n')
            assert await orch.reload_config() is True
            answer.set()
            await task

        assert sorted(orch.firewall.domain_ipsets) == ["www.example.org"]
        mock_warn.assert_not_called()
        summary = mock_event.call_args_list[-1]
        assert summary.args[0] == "Allow list seeded"
        assert (summary.kwargs["applied"], summary.kwargs["failed"]) == ("2", "0")

    async def a_seeded_name_a_reload_blocks_is_withdrawn(tmp_path):
        orch, config_file = _orch(tmp_path)
        await _seed(orch)
        assert sorted(orch.firewall.domain_ipsets) == ["api.example.com", "www.example.org"]

        config_file.write_text(allow + "block_domains:\n  - api.example.com\n")
        with patch("subprocess.run", side_effect=_tools):
            assert await orch.reload_config() is True
        assert sorted(orch.firewall.domain_ipsets) == ["www.example.org"]
