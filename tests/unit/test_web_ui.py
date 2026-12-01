"""Unit tests for web_ui module."""

import base64
import hashlib
import re
import subprocess
import unicodedata
from pathlib import Path
from unittest.mock import AsyncMock, Mock, mock_open, patch

import pytest
from fastapi.testclient import TestClient

from src.web_ui.app import (
    BlockedIPInfo,
    CacheStatsResponse,
    ConfigResponse,
    ConnectionManager,
    DomainInfo,
    DomainRequest,
    IptablesResponse,
    LogEntry,
    ProxyConfigResponse,
    SquidConfigResponse,
    StatsResponse,
    redact_squid_config,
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


def describe_pydantic_models():
    """Pydantic model unit tests."""

    def it_creates_domain_request():
        """Test DomainRequest model."""
        request = DomainRequest(domain="example.com")
        assert request.domain == "example.com"

    def it_creates_stats_response():
        """Test StatsResponse model."""
        stats = StatsResponse(
            total=100,
            allowed=80,
            blocked=20,
            ignored=10,
            unique_domains=50,
            firewall_blocked=15,
            proxy_allowed=10,
            proxy_blocked=5,
        )
        assert stats.total == 100
        assert stats.allowed == 80
        assert stats.blocked == 20
        assert stats.ignored == 10
        assert stats.proxy_allowed == 10

    def it_creates_cache_stats_response():
        """Test CacheStatsResponse model."""
        cache_stats = CacheStatsResponse(
            enabled=True,
            size=1000,
            hits=800,
            misses=200,
            hit_rate=80.0,
        )
        assert cache_stats.enabled is True
        assert cache_stats.hit_rate == 80.0

    def it_creates_log_entry():
        """Test LogEntry model."""
        log = LogEntry(
            timestamp=1234567890.0,
            component="DNS",
            action="QUERY",
            domain="example.com",
        )
        assert log.timestamp == 1234567890.0
        assert log.component == "DNS"
        assert log.domain == "example.com"

    def it_creates_domain_info():
        """Test DomainInfo model."""
        domain_info = DomainInfo(
            domain="example.com",
            query_count=100,
            allowed_count=80,
            blocked_count=20,
            last_access=1234567890.0,
            status="allowed",
            current_rule="allowed",
            resolved_ips=["93.184.216.34"],
        )
        assert domain_info.domain == "example.com"
        assert domain_info.query_count == 100
        assert len(domain_info.resolved_ips) == 1

    def it_creates_domain_info_with_ignored_count():
        """Test DomainInfo model with ignored_count."""
        domain_info = DomainInfo(
            domain="telemetry.example.com",
            query_count=50,
            allowed_count=0,
            blocked_count=0,
            ignored_count=50,
            last_access=1234567890.0,
            status="ignored",
            current_rule="ignored",
        )
        assert domain_info.ignored_count == 50
        assert domain_info.current_rule == "ignored"

    def it_creates_blocked_ip_info():
        """Test BlockedIPInfo model."""
        blocked_ip = BlockedIPInfo(
            ip_address="1.2.3.4",
            block_count=10,
            last_blocked=1234567890.0,
            ports=[80, 443],
            protocols=["TCP"],
        )
        assert blocked_ip.ip_address == "1.2.3.4"
        assert blocked_ip.block_count == 10
        assert len(blocked_ip.ports) == 2

    def it_creates_proxy_config_response():
        """Test ProxyConfigResponse model."""
        proxy = ProxyConfigResponse(
            enabled=True,
            port=3128,
            cache_enabled=True,
            cache_size_mb=500,
            upstream_proxy="proxy.example.com:8080",
            upstream_proxy_tls=True,
            has_upstream_auth=True,
        )
        assert proxy.enabled is True
        assert proxy.port == 3128
        assert proxy.cache_size_mb == 500
        assert proxy.upstream_proxy == "proxy.example.com:8080"
        assert proxy.upstream_proxy_tls is True
        assert proxy.has_upstream_auth is True

    def it_creates_proxy_config_response_with_defaults():
        """Test ProxyConfigResponse model with default values."""
        proxy = ProxyConfigResponse(
            enabled=False,
            port=3128,
            cache_enabled=True,
            cache_size_mb=1000,
        )
        assert proxy.upstream_proxy is None
        assert proxy.upstream_proxy_tls is False
        assert proxy.has_upstream_auth is False

    def it_creates_squid_config_response():
        """Test SquidConfigResponse model."""
        squid = SquidConfigResponse(
            available=True,
            config_text="http_port 3128\n",
        )
        assert squid.available is True
        assert squid.config_text == "http_port 3128\n"

    def it_creates_squid_config_response_unavailable():
        """Test SquidConfigResponse model when unavailable."""
        squid = SquidConfigResponse(available=False)
        assert squid.available is False
        assert squid.config_text is None

    def it_creates_iptables_response():
        """Test IptablesResponse model."""
        ipt = IptablesResponse(
            available=True,
            filter_rules="Chain INPUT (policy DROP)\n",
            nat_rules="Chain POSTROUTING\n",
        )
        assert ipt.available is True
        assert "Chain INPUT" in ipt.filter_rules
        assert "Chain POSTROUTING" in ipt.nat_rules

    def it_creates_iptables_response_with_error():
        """Test IptablesResponse model with error."""
        ipt = IptablesResponse(available=False, error="iptables-legacy not found")
        assert ipt.available is False
        assert ipt.error == "iptables-legacy not found"

    def it_creates_config_response():
        """Test ConfigResponse model."""
        config = ConfigResponse(
            version_package="0.0.5",
            version_core="0.1.0",
            version_webui="0.2.0",
            proxy=ProxyConfigResponse(
                enabled=True,
                port=3128,
                cache_enabled=True,
                cache_size_mb=1000,
            ),
            squid=SquidConfigResponse(available=True, config_text="http_port 3128"),
            iptables=IptablesResponse(available=True, filter_rules="Chain INPUT"),
        )
        assert config.version_package == "0.0.5"
        assert config.version_core == "0.1.0"
        assert config.version_webui == "0.2.0"
        assert config.proxy.enabled is True
        assert config.squid.available is True
        assert config.iptables.available is True


def describe_gateway_info():
    """Tests for /api/gateway-info endpoint."""

    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data='name: "My Gateway"\ndescription: "Test description"\nallow_domains: []\nblock_domains: []\n',
    )
    def it_returns_gateway_info(mock_file):
        """Test GET /api/gateway-info returns name and description."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        client = TestClient(app)
        response = client.get("/api/gateway-info")

        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "My Gateway"
        assert data["description"] == "Test description"

    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data="allow_domains: []\nblock_domains: []\n",
    )
    def it_returns_none_when_not_configured(mock_file):
        """Test GET /api/gateway-info returns None when not configured."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        client = TestClient(app)
        response = client.get("/api/gateway-info")

        assert response.status_code == 200
        data = response.json()
        assert data["name"] is None
        assert data["description"] is None


def describe_config_endpoint():
    """Tests for /api/config endpoint."""

    @patch(
        "src.web_ui.app._run_iptables",
        return_value=IptablesResponse(available=False, error="not found"),
    )
    @patch("src.web_ui.app._read_squid_config", return_value=SquidConfigResponse(available=False))
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data=(
            "allow_domains: []\nblock_domains: []\n"
            "proxy:\n  enabled: true\n  port: 3128\n  cache_enabled: true\n"
            "  cache_size_mb: 500\n  upstream_proxy: proxy.corp:8080\n"
            "  upstream_proxy_tls: true\n"
        ),
    )
    @patch("src.web_ui.app.pkg_version", return_value="0.0.5")
    def it_returns_config_with_proxy(mock_pkg_version, mock_file, mock_squid, mock_ipt):
        """Test GET /api/config returns version and proxy settings."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        client = TestClient(app)
        response = client.get("/api/config")

        assert response.status_code == 200
        data = response.json()
        assert data["version_package"] == "0.0.5"
        assert "version_core" in data
        assert "version_webui" in data
        assert data["proxy"]["enabled"] is True
        assert data["proxy"]["port"] == 3128
        assert data["proxy"]["cache_enabled"] is True
        assert data["proxy"]["cache_size_mb"] == 500
        assert data["proxy"]["upstream_proxy"] == "proxy.corp:8080"
        assert data["proxy"]["upstream_proxy_tls"] is True

    @patch(
        "src.web_ui.app._run_iptables",
        return_value=IptablesResponse(available=False, error="not found"),
    )
    @patch("src.web_ui.app._read_squid_config", return_value=SquidConfigResponse(available=False))
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data="allow_domains: []\nblock_domains: []\n",
    )
    @patch("src.web_ui.app.pkg_version", return_value="0.0.5")
    def it_returns_default_proxy_when_not_configured(
        mock_pkg_version, mock_file, mock_squid, mock_ipt
    ):
        """Test GET /api/config returns defaults when proxy is not in config."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        client = TestClient(app)
        response = client.get("/api/config")

        assert response.status_code == 200
        data = response.json()
        assert data["proxy"]["enabled"] is False
        assert data["proxy"]["port"] == 3128
        assert data["proxy"]["cache_enabled"] is True
        assert data["proxy"]["cache_size_mb"] == 1000
        assert data["proxy"]["upstream_proxy"] is None
        assert data["proxy"]["has_upstream_auth"] is False

    @patch(
        "src.web_ui.app._run_iptables",
        return_value=IptablesResponse(available=False, error="not found"),
    )
    @patch("src.web_ui.app._read_squid_config", return_value=SquidConfigResponse(available=False))
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data="allow_domains: []\nblock_domains: []\n",
    )
    @patch(
        "src.web_ui.app.pkg_version",
        side_effect=__import__(
            "importlib.metadata", fromlist=["PackageNotFoundError"]
        ).PackageNotFoundError,
    )
    def it_returns_unknown_when_package_not_found(
        mock_pkg_version, mock_file, mock_squid, mock_ipt
    ):
        """Test GET /api/config returns 'unknown' when package is not installed."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        client = TestClient(app)
        response = client.get("/api/config")

        assert response.status_code == 200
        data = response.json()
        assert data["version_package"] == "unknown"

    @patch(
        "src.web_ui.app._run_iptables",
        return_value=IptablesResponse(available=False, error="not found"),
    )
    @patch("src.web_ui.app._read_squid_config", return_value=SquidConfigResponse(available=False))
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data=(
            "allow_domains: []\nblock_domains: []\n"
            "proxy:\n  enabled: true\n  port: 3128\n  cache_enabled: true\n"
            "  cache_size_mb: 1000\n  upstream_proxy: proxy.corp:8080\n"
            "  upstream_proxy_username: user1\n"
        ),
    )
    @patch("src.web_ui.app.pkg_version", return_value="0.0.5")
    def it_detects_upstream_auth_from_config(mock_pkg_version, mock_file, mock_squid, mock_ipt):
        """Test GET /api/config detects upstream auth credentials."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        client = TestClient(app)
        response = client.get("/api/config")

        assert response.status_code == 200
        data = response.json()
        assert data["proxy"]["has_upstream_auth"] is True
        # Confirm the password is not returned
        assert "upstream_proxy_password" not in data["proxy"]
        assert "upstream_proxy_username" not in data["proxy"]

    @patch(
        "src.web_ui.app._run_iptables",
        return_value=IptablesResponse(
            available=True,
            filter_rules="Chain FORWARD (policy DROP)",
            nat_rules="Chain POSTROUTING\nMASQUERADE",
        ),
    )
    @patch(
        "src.web_ui.app._read_squid_config",
        return_value=SquidConfigResponse(available=True, config_text="http_port 3128\nacl test"),
    )
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data="allow_domains: []\nblock_domains: []\n",
    )
    @patch("src.web_ui.app.pkg_version", return_value="0.0.5")
    def it_returns_squid_and_iptables(mock_pkg_version, mock_file, mock_squid, mock_ipt):
        """Test GET /api/config returns squid config and iptables rules."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        client = TestClient(app)
        response = client.get("/api/config")

        assert response.status_code == 200
        data = response.json()

        # Squid configuration
        assert data["squid"]["available"] is True
        assert "http_port 3128" in data["squid"]["config_text"]

        # iptables
        assert data["iptables"]["available"] is True
        assert "Chain FORWARD" in data["iptables"]["filter_rules"]
        assert "MASQUERADE" in data["iptables"]["nat_rules"]
        assert "host_iptables" not in data

    @patch(
        "src.web_ui.app._run_iptables",
        return_value=IptablesResponse(available=False, error="iptables-legacy not found"),
    )
    @patch("src.web_ui.app._read_squid_config", return_value=SquidConfigResponse(available=False))
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data="allow_domains: []\nblock_domains: []\n",
    )
    @patch("src.web_ui.app.pkg_version", return_value="0.0.5")
    def it_handles_unavailable_squid_and_iptables(
        mock_pkg_version, mock_file, mock_squid, mock_ipt
    ):
        """Test GET /api/config handles unavailable squid/iptables gracefully."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        client = TestClient(app)
        response = client.get("/api/config")

        assert response.status_code == 200
        data = response.json()
        assert data["squid"]["available"] is False
        assert data["iptables"]["available"] is False
        assert data["iptables"]["error"] == "iptables-legacy not found"


def describe_read_squid_config():
    """Tests for _read_squid_config helper."""

    def it_reads_existing_squid_config(tmp_path):
        """Test _read_squid_config reads squid.conf when it exists."""
        from src.web_ui.app import _read_squid_config

        squid_conf = tmp_path / "squid.conf"
        squid_conf.write_text("http_port 3128\nacl test dstdomain .example.com\n")

        with patch("src.web_ui.app.constants") as mock_constants:
            mock_constants.SQUID_CONFIG_PATH = str(squid_conf)
            result = _read_squid_config()

        assert result.available is True
        assert "http_port 3128" in result.config_text

    def it_returns_unavailable_when_file_missing():
        """Test _read_squid_config returns unavailable when file doesn't exist."""
        from src.web_ui.app import _read_squid_config

        with patch("src.web_ui.app.constants") as mock_constants:
            mock_constants.SQUID_CONFIG_PATH = "/nonexistent/squid.conf"
            result = _read_squid_config()

        assert result.available is False
        assert result.config_text is None


def describe_run_iptables():
    """Tests for _run_iptables helper."""

    @patch("src.web_ui.app.subprocess.run")
    def it_returns_filter_and_nat_rules(mock_run):
        """Test _run_iptables returns both filter and nat tables."""
        from src.web_ui.app import _run_iptables

        mock_run.side_effect = [
            Mock(returncode=0, stdout="Chain INPUT (policy DROP)\n"),
            Mock(returncode=0, stdout="Chain POSTROUTING\nMASQUERADE\n"),
        ]

        result = _run_iptables("iptables-legacy")

        assert result.available is True
        assert "Chain INPUT" in result.filter_rules
        assert "MASQUERADE" in result.nat_rules
        assert mock_run.call_count == 2

    @patch("src.web_ui.app.subprocess.run")
    def it_returns_filter_only_when_nat_fails(mock_run):
        """Test _run_iptables returns filter even if nat table fails."""
        from src.web_ui.app import _run_iptables

        mock_run.side_effect = [
            Mock(returncode=0, stdout="Chain INPUT (policy DROP)\n"),
            Mock(returncode=1, stderr="nat table error"),
        ]

        result = _run_iptables("iptables-legacy")

        assert result.available is True
        assert "Chain INPUT" in result.filter_rules
        assert result.nat_rules is None

    @patch("src.web_ui.app.subprocess.run")
    def it_returns_error_on_filter_failure(mock_run):
        """Test _run_iptables returns error when filter table fails."""
        from src.web_ui.app import _run_iptables

        mock_run.return_value = Mock(returncode=1, stderr="Permission denied")

        result = _run_iptables("iptables-legacy")

        assert result.available is False
        assert result.error == "Permission denied"

    @patch("src.web_ui.app.subprocess.run", side_effect=FileNotFoundError)
    def it_handles_missing_command(mock_run):
        """Test _run_iptables handles missing iptables command."""
        from src.web_ui.app import _run_iptables

        result = _run_iptables("iptables-legacy")

        assert result.available is False
        assert "not found" in result.error

    @patch(
        "src.web_ui.app.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="test", timeout=5),
    )
    def it_handles_timeout(mock_run):
        """Test _run_iptables handles command timeout."""
        from src.web_ui.app import _run_iptables

        result = _run_iptables("iptables-legacy")

        assert result.available is False
        assert result.error == "Command timed out"


def describe_get_current_rule():
    """Tests for get_current_rule function."""

    def it_returns_ignored_for_ignored_domain():
        """Test get_current_rule returns 'ignored' for ignored domains.

        ignore_domains does not require the domain to be in allow_domains.
        """
        from src.web_ui.app import get_current_rule

        config = {
            "allow_domains": [],
            "block_domains": [],
            "ignore_domains": [".telemetry.example.com", "google.com"],
        }

        assert get_current_rule("telemetry.example.com", config) == "ignored"
        assert get_current_rule("sub.telemetry.example.com", config) == "ignored"
        assert get_current_rule("google.com", config) == "ignored"

    def it_returns_allowed_for_non_ignored_allowed_domain():
        """Test get_current_rule returns 'allowed' for allowed non-ignored domains."""
        from src.web_ui.app import get_current_rule

        config = {
            "allow_domains": [".example.com"],
            "block_domains": [],
            "ignore_domains": [".telemetry.example.com"],
        }

        assert get_current_rule("api.example.com", config) == "allowed"

    def it_block_takes_priority_over_ignore():
        """Test get_current_rule: block takes priority over ignore."""
        from src.web_ui.app import get_current_rule

        config = {
            "allow_domains": [],
            "block_domains": ["telemetry.example.com"],
            "ignore_domains": ["telemetry.example.com"],
        }

        assert get_current_rule("telemetry.example.com", config) == "blocked_explicit"


def describe_connection_manager():
    """ConnectionManager unit tests."""

    @pytest.mark.asyncio
    async def it_initializes_with_empty_connections():
        """Test ConnectionManager initializes with empty connections."""
        manager = ConnectionManager()
        assert manager.active_connections == []

    @pytest.mark.asyncio
    async def it_connects_websocket():
        """Test ConnectionManager connects WebSocket."""
        manager = ConnectionManager()
        mock_websocket = Mock()
        mock_websocket.accept = AsyncMock()

        await manager.connect(mock_websocket)

        assert len(manager.active_connections) == 1
        assert mock_websocket in manager.active_connections
        mock_websocket.accept.assert_called_once()

    @pytest.mark.asyncio
    async def it_disconnects_websocket():
        """Test ConnectionManager disconnects WebSocket."""
        manager = ConnectionManager()
        mock_websocket = Mock()
        mock_websocket.accept = AsyncMock()

        await manager.connect(mock_websocket)
        assert len(manager.active_connections) == 1

        manager.disconnect(mock_websocket)
        assert len(manager.active_connections) == 0

    @pytest.mark.asyncio
    async def it_handles_multiple_connections():
        """Test ConnectionManager handles multiple WebSocket connections."""
        manager = ConnectionManager()
        mock_ws1 = Mock()
        mock_ws1.accept = AsyncMock()
        mock_ws2 = Mock()
        mock_ws2.accept = AsyncMock()

        await manager.connect(mock_ws1)
        await manager.connect(mock_ws2)

        assert len(manager.active_connections) == 2

        manager.disconnect(mock_ws1)
        assert len(manager.active_connections) == 1
        assert mock_ws2 in manager.active_connections

    @pytest.mark.asyncio
    async def it_broadcasts_to_all_connections():
        """Test ConnectionManager broadcasts messages."""
        manager = ConnectionManager()
        mock_ws1 = Mock()
        mock_ws1.accept = AsyncMock()
        mock_ws1.send_json = AsyncMock()
        mock_ws2 = Mock()
        mock_ws2.accept = AsyncMock()
        mock_ws2.send_json = AsyncMock()

        await manager.connect(mock_ws1)
        await manager.connect(mock_ws2)

        message = {"type": "update", "data": "test"}
        await manager.broadcast(message)

        mock_ws1.send_json.assert_called_once_with(message)
        mock_ws2.send_json.assert_called_once_with(message)


def describe_fastapi_endpoints():
    """FastAPI endpoint tests."""

    def it_gets_homepage():
        """Test GET / returns HTML response."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        client = TestClient(app)
        response = client.get("/")

        assert response.status_code == 200
        assert "text/html" in response.headers["content-type"]

    def it_gets_stats(tmp_path):
        """Test GET /api/stats returns statistics.

        FIXED: Uses real SQLite database with tmp_path instead of complex mocking.
        This approach is more reliable and tests actual database interactions.
        """
        import asyncio
        import time
        from unittest.mock import patch

        import aiosqlite
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        # Create real SQLite database
        db_path = tmp_path / "test.db"

        async def setup_db():
            async with aiosqlite.connect(str(db_path)) as db:
                # Create dns_queries table
                await db.execute("""
                    CREATE TABLE dns_queries (
                        timestamp REAL,
                        client_ip TEXT,
                        query_domain TEXT,
                        resolved_ips TEXT,
                        status TEXT
                    )
                """)

                # Create firewall_blocks table
                await db.execute("""
                    CREATE TABLE firewall_blocks (
                        timestamp REAL,
                        client_ip TEXT,
                        target_ip TEXT,
                        reason TEXT
                    )
                """)

                # Create proxy_logs table
                await db.execute("""
                    CREATE TABLE proxy_logs (
                        timestamp REAL,
                        client_ip TEXT,
                        method TEXT,
                        url TEXT,
                        status_code INTEGER,
                        squid_result TEXT,
                        action TEXT DEFAULT 'allowed'
                    )
                """)

                # Insert test data
                one_day_ago = time.time() - 86400
                await db.execute(
                    "INSERT INTO dns_queries VALUES (?, ?, ?, ?, ?)",
                    (one_day_ago + 100, "192.168.1.1", "example.com", "1.2.3.4", "allowed"),
                )
                await db.execute(
                    "INSERT INTO dns_queries VALUES (?, ?, ?, ?, ?)",
                    (one_day_ago + 200, "192.168.1.2", "blocked.com", "", "blocked"),
                )
                await db.commit()

        asyncio.run(setup_db())

        # Patch DB_PATH to use our test database
        with patch("src.web_ui.app.DB_PATH", str(db_path)):
            client = TestClient(app)
            response = client.get("/api/stats")

        assert response.status_code == 200
        data = response.json()
        assert data["total"] >= 0  # At least some queries
        assert isinstance(data["allowed"], int)
        assert isinstance(data["blocked"], int)

    def it_gets_cache_stats_when_disabled(tmp_path):
        """Test GET /api/cache-stats returns disabled status.

        FIXED: Uses real SQLite database with tmp_path and patches both DB_PATH
        and CONFIG_PATH to test the endpoint with actual file operations.
        """
        import asyncio
        from unittest.mock import patch

        import aiosqlite
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        # Create empty real SQLite database
        db_path = tmp_path / "test.db"

        async def setup_db():
            async with aiosqlite.connect(str(db_path)) as db:
                # Create empty cache_stats table
                await db.execute("""
                    CREATE TABLE IF NOT EXISTS cache_stats (
                        timestamp REAL,
                        size INTEGER,
                        hits INTEGER,
                        misses INTEGER,
                        hit_rate REAL
                    )
                """)
                await db.commit()

        asyncio.run(setup_db())

        # Patch both DB_PATH and CONFIG_PATH
        with (
            patch("src.web_ui.app.DB_PATH", str(db_path)),
            patch("src.web_ui.app.CONFIG_PATH", "/tmp/nonexistent_config.yml"),
        ):
            client = TestClient(app)
            response = client.get("/api/cache-stats")

        assert response.status_code == 200
        data = response.json()
        # Should return valid response even if config not found
        assert isinstance(data, dict)

    @patch("src.web_ui.app.get_db")
    def it_gets_logs(mock_get_db):
        """Test GET /api/logs returns log entries."""
        import time

        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        # Mock database connection
        mock_db = Mock()
        mock_cursor = Mock()
        mock_row = {
            "timestamp": time.time(),
            "client_ip": "192.168.1.100",
            "query_domain": "example.com",
            "resolved_ips": "93.184.216.34",
            "status": "allowed",
        }
        mock_cursor.fetchall = AsyncMock(return_value=[mock_row])
        mock_db.execute = AsyncMock(return_value=mock_cursor)
        mock_db.close = AsyncMock()
        mock_get_db.return_value = AsyncMock(return_value=mock_db)

        client = TestClient(app)
        response = client.get("/api/logs")

        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)

    @patch("src.web_ui.app.CONFIG_PATH")
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data="allow_domains:\n  - example.com\n  - test.org\nblock_domains: []\n",
    )
    def it_gets_allowed_domains(mock_file, mock_config_path):
        """Test GET /api/domains/allowed returns allowed domains."""
        from pathlib import Path

        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        mock_config_path.return_value = Path("/tmp/config.yml")

        client = TestClient(app)
        response = client.get("/api/domains/allowed")

        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)

    @patch("src.web_ui.app.CONFIG_PATH")
    @patch(
        "builtins.open",
        new_callable=mock_open,
        read_data="allow_domains: []\nblock_domains:\n  - malware.com\n  - phishing.com\n",
    )
    def it_gets_blocked_domains(mock_file, mock_config_path):
        """Test GET /api/domains/blocked returns blocked domains."""
        from pathlib import Path

        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        mock_config_path.return_value = Path("/tmp/config.yml")

        client = TestClient(app)
        response = client.get("/api/domains/blocked")

        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)

    @patch("src.web_ui.app.get_db")
    def it_gets_unique_domains(mock_get_db):
        """Test GET /api/domains/unique returns unique domains."""
        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        # Mock database connection
        mock_db = Mock()
        mock_cursor = Mock()
        mock_row = {
            "query_domain": "example.com",
            "query_count": 100,
            "allowed_count": 80,
            "blocked_count": 20,
            "last_access": 1234567890.0,
        }
        mock_cursor.fetchall = AsyncMock(return_value=[mock_row])
        mock_db.execute = AsyncMock(return_value=mock_cursor)
        mock_db.close = AsyncMock()
        mock_get_db.return_value = AsyncMock(return_value=mock_db)

        client = TestClient(app)
        response = client.get("/api/domains/unique")

        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)


def describe_api_endpoints_with_db():
    """API endpoints with database integration tests."""

    @pytest.mark.asyncio
    async def it_returns_stats(tmp_path):
        """Test /api/stats returns statistics from database."""
        import aiosqlite

        from src.web_ui.app import app

        # Create test database
        db_path = tmp_path / "test.db"
        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE dns_queries (
                    timestamp REAL,
                    query_domain TEXT,
                    status TEXT
                )
                """
            )
            await db.execute("CREATE TABLE firewall_blocks (timestamp REAL, src_ip TEXT)")
            await db.execute("""
                CREATE TABLE proxy_logs (
                    timestamp REAL,
                    client_ip TEXT,
                    method TEXT,
                    url TEXT,
                    status_code INTEGER,
                    squid_result TEXT,
                    action TEXT DEFAULT 'allowed'
                )
            """)

            # Insert test data
            import time

            now = time.time()
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?)", (now, "example.com", "allowed")
            )
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?)", (now, "blocked.com", "blocked")
            )
            await db.execute("INSERT INTO firewall_blocks VALUES (?, ?)", (now, "1.2.3.4"))
            await db.execute(
                "INSERT INTO proxy_logs VALUES (?, ?, ?, ?, ?, ?, ?)",
                (now, "5.6.7.8", "CONNECT", "blocked.com:443", 403, "TCP_DENIED", "blocked"),
            )
            await db.commit()

        # Patch database path
        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        web_app_module.DB_PATH = str(db_path)

        try:
            client = TestClient(app)
            response = client.get("/api/stats")

            assert response.status_code == 200
            data = response.json()
            assert data["total"] >= 0
            assert data["allowed"] >= 0
            assert data["blocked"] >= 0
        finally:
            web_app_module.DB_PATH = original_db_path

    @pytest.mark.asyncio
    async def it_returns_logs(tmp_path):
        """Test /api/logs returns log entries."""
        import time

        import aiosqlite

        from src.web_ui.app import app

        db_path = tmp_path / "test.db"
        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE dns_queries (
                    timestamp REAL,
                    client_ip TEXT,
                    query_domain TEXT,
                    response_ips TEXT,
                    status TEXT
                )
                """
            )

            now = time.time()
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?, ?)",
                (now, "192.168.1.1", "example.com", "93.184.216.34", "allowed"),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        web_app_module.DB_PATH = str(db_path)

        try:
            client = TestClient(app)
            response = client.get("/api/logs?limit=10")

            assert response.status_code == 200
            data = response.json()
            assert isinstance(data, list)
        finally:
            web_app_module.DB_PATH = original_db_path

    @pytest.mark.asyncio
    async def it_returns_logs_in_descending_order(tmp_path):
        """Test /api/logs returns logs in descending order (newest first)."""
        import time

        import aiosqlite

        from src.web_ui.app import app

        db_path = tmp_path / "test.db"
        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE dns_queries (
                    timestamp REAL,
                    client_ip TEXT,
                    query_domain TEXT,
                    response_ips TEXT,
                    status TEXT
                )
                """
            )

            # Insert 3 logs with different timestamps
            now = time.time()
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?, ?)",
                (now - 20, "192.168.1.1", "old.com", "1.1.1.1", "allowed"),
            )
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?, ?)",
                (now - 10, "192.168.1.2", "middle.com", "2.2.2.2", "allowed"),
            )
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?, ?)",
                (now, "192.168.1.3", "new.com", "3.3.3.3", "allowed"),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        web_app_module.DB_PATH = str(db_path)

        try:
            client = TestClient(app)
            response = client.get("/api/logs?limit=10")

            assert response.status_code == 200
            data = response.json()
            assert len(data) == 3

            # Check that logs are in descending order (newest first)
            assert data[0]["domain"] == "new.com"
            assert data[1]["domain"] == "middle.com"
            assert data[2]["domain"] == "old.com"

            # Verify timestamps are in descending order
            assert data[0]["timestamp"] > data[1]["timestamp"]
            assert data[1]["timestamp"] > data[2]["timestamp"]
        finally:
            web_app_module.DB_PATH = original_db_path

    @pytest.mark.asyncio
    async def it_returns_firewall_blocks(tmp_path):
        """Test /api/firewall-blocks returns firewall block events."""
        import time

        import aiosqlite

        from src.web_ui.app import app

        db_path = tmp_path / "test.db"
        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE firewall_blocks (
                    timestamp REAL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    dst_port INTEGER,
                    protocol TEXT
                )
                """
            )

            now = time.time()
            await db.execute(
                "INSERT INTO firewall_blocks VALUES (?, ?, ?, ?, ?)",
                (now, "192.168.1.100", "8.8.8.8", 53, "UDP"),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        web_app_module.DB_PATH = str(db_path)

        try:
            client = TestClient(app)
            response = client.get("/api/firewall-blocks?limit=10")

            assert response.status_code == 200
            data = response.json()
            assert isinstance(data, list)
        finally:
            web_app_module.DB_PATH = original_db_path

    @pytest.mark.asyncio
    async def it_returns_proxy_blocks(tmp_path):
        """Test /api/proxy-blocks returns proxy block events from proxy_logs."""
        import time

        import aiosqlite

        from src.web_ui.app import app

        db_path = tmp_path / "test.db"
        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE proxy_logs (
                    timestamp REAL,
                    client_ip TEXT,
                    method TEXT,
                    url TEXT,
                    status_code INTEGER,
                    squid_result TEXT,
                    action TEXT DEFAULT 'allowed'
                )
                """
            )

            now = time.time()
            await db.execute(
                "INSERT INTO proxy_logs VALUES (?, ?, ?, ?, ?, ?, ?)",
                (now, "192.168.1.100", "CONNECT", "blocked.com:443", 403, "TCP_DENIED", "blocked"),
            )
            await db.execute(
                "INSERT INTO proxy_logs VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    now - 10,
                    "192.168.1.100",
                    "GET",
                    "http://example.com",
                    200,
                    "TCP_MISS",
                    "allowed",
                ),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        web_app_module.DB_PATH = str(db_path)

        try:
            client = TestClient(app)
            response = client.get("/api/proxy-blocks?limit=10")

            assert response.status_code == 200
            data = response.json()
            assert isinstance(data, list)
            assert len(data) == 1
            assert data[0]["action"] == "BLOCKED"
        finally:
            web_app_module.DB_PATH = original_db_path

    @pytest.mark.asyncio
    async def it_returns_proxy_logs(tmp_path):
        """Test /api/proxy-logs returns both allowed and blocked proxy events."""
        import time

        import aiosqlite

        from src.web_ui.app import app

        db_path = tmp_path / "test.db"
        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE proxy_logs (
                    timestamp REAL,
                    client_ip TEXT,
                    method TEXT,
                    url TEXT,
                    status_code INTEGER,
                    squid_result TEXT,
                    action TEXT DEFAULT 'allowed'
                )
                """
            )

            now = time.time()
            await db.execute(
                "INSERT INTO proxy_logs VALUES (?, ?, ?, ?, ?, ?, ?)",
                (now, "192.168.1.100", "CONNECT", "blocked.com:443", 403, "TCP_DENIED", "blocked"),
            )
            await db.execute(
                "INSERT INTO proxy_logs VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    now - 10,
                    "192.168.1.100",
                    "GET",
                    "http://example.com",
                    200,
                    "TCP_MISS",
                    "allowed",
                ),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        web_app_module.DB_PATH = str(db_path)

        try:
            client = TestClient(app)
            response = client.get("/api/proxy-logs?limit=10")

            assert response.status_code == 200
            data = response.json()
            assert isinstance(data, list)
            assert len(data) == 2
            assert data[0]["action"] == "BLOCKED"
            assert data[1]["action"] == "ALLOWED"
        finally:
            web_app_module.DB_PATH = original_db_path

    @pytest.mark.asyncio
    async def it_returns_cache_stats_when_enabled(tmp_path):
        """Test /api/cache-stats returns cache statistics when enabled."""
        import aiosqlite

        from src.web_ui.app import app

        db_path = tmp_path / "test.db"
        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE cache_stats (
                    id INTEGER PRIMARY KEY,
                    size INTEGER,
                    hits INTEGER,
                    misses INTEGER,
                    hit_rate REAL
                )
                """
            )

            await db.execute("INSERT INTO cache_stats VALUES (1, 1000, 800, 200, 80.0)")
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        web_app_module.DB_PATH = str(db_path)

        try:
            client = TestClient(app)
            response = client.get("/api/cache-stats")

            assert response.status_code == 200
            data = response.json()
            assert data["enabled"] is True
            assert data["size"] == 1000
            assert data["hits"] == 800
            assert data["misses"] == 200
            assert data["hit_rate"] == 80.0
        finally:
            web_app_module.DB_PATH = original_db_path

    @pytest.mark.asyncio
    async def it_returns_cache_stats_disabled_when_no_data(tmp_path):
        """Test /api/cache-stats returns disabled when no cache data."""
        import aiosqlite

        from src.web_ui.app import app

        db_path = tmp_path / "test.db"
        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE cache_stats (
                    id INTEGER PRIMARY KEY,
                    size INTEGER,
                    hits INTEGER,
                    misses INTEGER,
                    hit_rate REAL
                )
                """
            )
            # No data inserted
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        web_app_module.DB_PATH = str(db_path)

        try:
            client = TestClient(app)
            response = client.get("/api/cache-stats")

            assert response.status_code == 200
            data = response.json()
            assert data["enabled"] is False
        finally:
            web_app_module.DB_PATH = original_db_path

    @pytest.mark.asyncio
    async def it_returns_blocked_ips_stats(tmp_path):
        """Test /api/blocked-ips returns blocked IP statistics."""
        import time

        import aiosqlite

        from src.web_ui.app import app

        db_path = tmp_path / "test.db"
        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE firewall_blocks (
                    timestamp REAL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    dst_port INTEGER,
                    protocol TEXT
                )
                """
            )

            now = time.time()
            # Insert multiple blocks for same IP
            await db.execute(
                "INSERT INTO firewall_blocks VALUES (?, ?, ?, ?, ?)",
                (now - 100, "192.168.1.100", "1.2.3.4", 80, "TCP"),
            )
            await db.execute(
                "INSERT INTO firewall_blocks VALUES (?, ?, ?, ?, ?)",
                (now - 50, "192.168.1.100", "1.2.3.4", 443, "TCP"),
            )
            await db.execute(
                "INSERT INTO firewall_blocks VALUES (?, ?, ?, ?, ?)",
                (now, "192.168.1.100", "1.2.3.4", 443, "UDP"),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        web_app_module.DB_PATH = str(db_path)

        try:
            client = TestClient(app)
            response = client.get("/api/blocked-ips?limit=10")

            assert response.status_code == 200
            data = response.json()
            assert isinstance(data, list)
            assert len(data) > 0
            # Check first blocked IP
            blocked_ip = data[0]
            assert blocked_ip["ip_address"] == "1.2.3.4"
            assert blocked_ip["block_count"] == 3
            assert len(blocked_ip["ports"]) == 2  # 80, 443
            assert len(blocked_ip["protocols"]) == 2  # TCP, UDP
        finally:
            web_app_module.DB_PATH = original_db_path


def describe_get_unique_domains():
    """Tests for get_unique_domains function."""

    @pytest.mark.asyncio
    async def it_determines_allowed_status(tmp_path):
        """Test get_unique_domains determines 'allowed' status correctly."""
        import time

        import aiosqlite

        from src.web_ui.app import get_unique_domains

        db_path = tmp_path / "test.db"
        config_path = tmp_path / "config.yml"

        # Create config file
        config_path.write_text("allow_domains:\n  - example.com\nblock_domains: []\n")

        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE dns_queries (
                    timestamp REAL,
                    query_domain TEXT,
                    response_ips TEXT,
                    status TEXT
                )
                """
            )

            now = time.time()
            # Insert only allowed queries
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)",
                (now, "example.com", "1.2.3.4", "allowed"),
            )
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)",
                (now - 100, "example.com", "1.2.3.4", "allowed"),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        original_config_path = web_app_module.CONFIG_PATH
        web_app_module.DB_PATH = str(db_path)
        web_app_module.CONFIG_PATH = config_path

        try:
            domains = await get_unique_domains()

            assert len(domains) == 1
            assert domains[0].domain == "example.com"
            assert domains[0].status == "allowed"
            assert domains[0].allowed_count == 2
            assert domains[0].blocked_count == 0
            assert domains[0].current_rule == "allowed"
        finally:
            web_app_module.DB_PATH = original_db_path
            web_app_module.CONFIG_PATH = original_config_path

    @pytest.mark.asyncio
    async def it_determines_blocked_status(tmp_path):
        """Test get_unique_domains determines 'blocked' status correctly."""
        import time

        import aiosqlite

        from src.web_ui.app import get_unique_domains

        db_path = tmp_path / "test.db"
        config_path = tmp_path / "config.yml"

        # Create config file
        config_path.write_text("allow_domains: []\nblock_domains:\n  - malware.com\n")

        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE dns_queries (
                    timestamp REAL,
                    query_domain TEXT,
                    response_ips TEXT,
                    status TEXT
                )
                """
            )

            now = time.time()
            # Insert only blocked queries
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)", (now, "malware.com", "", "blocked")
            )
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)",
                (now - 100, "malware.com", "", "blocked"),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        original_config_path = web_app_module.CONFIG_PATH
        web_app_module.DB_PATH = str(db_path)
        web_app_module.CONFIG_PATH = config_path

        try:
            domains = await get_unique_domains()

            assert len(domains) == 1
            assert domains[0].domain == "malware.com"
            assert domains[0].status == "blocked"
            assert domains[0].allowed_count == 0
            assert domains[0].blocked_count == 2
            assert domains[0].current_rule == "blocked_explicit"
        finally:
            web_app_module.DB_PATH = original_db_path
            web_app_module.CONFIG_PATH = original_config_path

    @pytest.mark.asyncio
    async def it_determines_mixed_status(tmp_path):
        """Test get_unique_domains determines 'mixed' status correctly."""
        import time

        import aiosqlite

        from src.web_ui.app import get_unique_domains

        db_path = tmp_path / "test.db"
        config_path = tmp_path / "config.yml"

        # Create config file
        config_path.write_text("allow_domains:\n  - example.com\nblock_domains: []\n")

        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE dns_queries (
                    timestamp REAL,
                    query_domain TEXT,
                    response_ips TEXT,
                    status TEXT
                )
                """
            )

            now = time.time()
            # Insert both allowed and blocked queries
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)",
                (now, "example.com", "1.2.3.4", "allowed"),
            )
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)",
                (now - 100, "example.com", "", "blocked"),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        original_config_path = web_app_module.CONFIG_PATH
        web_app_module.DB_PATH = str(db_path)
        web_app_module.CONFIG_PATH = config_path

        try:
            domains = await get_unique_domains()

            assert len(domains) == 1
            assert domains[0].domain == "example.com"
            assert domains[0].status == "mixed"
            assert domains[0].allowed_count == 1
            assert domains[0].blocked_count == 1
        finally:
            web_app_module.DB_PATH = original_db_path
            web_app_module.CONFIG_PATH = original_config_path

    @pytest.mark.asyncio
    async def it_removes_duplicate_ips(tmp_path):
        """Test get_unique_domains removes duplicate IP addresses."""
        import time

        import aiosqlite

        from src.web_ui.app import get_unique_domains

        db_path = tmp_path / "test.db"
        config_path = tmp_path / "config.yml"

        # Create config file
        config_path.write_text("allow_domains:\n  - example.com\nblock_domains: []\n")

        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE dns_queries (
                    timestamp REAL,
                    query_domain TEXT,
                    response_ips TEXT,
                    status TEXT
                )
                """
            )

            now = time.time()
            # Insert queries with duplicate IPs (GROUP_CONCAT will create comma-separated string)
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)",
                (now, "example.com", "1.2.3.4", "allowed"),
            )
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)",
                (now - 100, "example.com", "1.2.3.4,5.6.7.8", "allowed"),
            )
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)",
                (now - 200, "example.com", "5.6.7.8", "allowed"),
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        original_config_path = web_app_module.CONFIG_PATH
        web_app_module.DB_PATH = str(db_path)
        web_app_module.CONFIG_PATH = config_path

        try:
            domains = await get_unique_domains()

            assert len(domains) == 1
            assert domains[0].domain == "example.com"
            # Should have unique IPs, sorted
            assert domains[0].resolved_ips is not None
            # Deduplicated and sorted
            assert "1.2.3.4" in domains[0].resolved_ips
            assert "5.6.7.8" in domains[0].resolved_ips
            assert domains[0].resolved_ips == sorted(domains[0].resolved_ips)
        finally:
            web_app_module.DB_PATH = original_db_path
            web_app_module.CONFIG_PATH = original_config_path

    @pytest.mark.asyncio
    async def it_handles_empty_response_ips(tmp_path):
        """Test get_unique_domains handles empty response_ips correctly."""
        import time

        import aiosqlite

        from src.web_ui.app import get_unique_domains

        db_path = tmp_path / "test.db"
        config_path = tmp_path / "config.yml"

        # Create config file
        config_path.write_text("allow_domains: []\nblock_domains:\n  - blocked.com\n")

        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE dns_queries (
                    timestamp REAL,
                    query_domain TEXT,
                    response_ips TEXT,
                    status TEXT
                )
                """
            )

            now = time.time()
            # Insert query with no response IPs (blocked)
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)", (now, "blocked.com", "", "blocked")
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        original_config_path = web_app_module.CONFIG_PATH
        web_app_module.DB_PATH = str(db_path)
        web_app_module.CONFIG_PATH = config_path

        try:
            domains = await get_unique_domains()

            assert len(domains) == 1
            assert domains[0].domain == "blocked.com"
            assert domains[0].resolved_ips is None
        finally:
            web_app_module.DB_PATH = original_db_path
            web_app_module.CONFIG_PATH = original_config_path

    @pytest.mark.asyncio
    async def it_determines_blocked_default_rule(tmp_path):
        """Test get_unique_domains determines 'blocked_default' rule."""
        import time

        import aiosqlite

        from src.web_ui.app import get_unique_domains

        db_path = tmp_path / "test.db"
        config_path = tmp_path / "config.yml"

        # Create config file without the domain in allow or block lists
        config_path.write_text("allow_domains:\n  - example.com\nblock_domains:\n  - malware.com\n")

        async with aiosqlite.connect(str(db_path)) as db:
            await db.execute(
                """
                CREATE TABLE dns_queries (
                    timestamp REAL,
                    query_domain TEXT,
                    response_ips TEXT,
                    status TEXT
                )
                """
            )

            now = time.time()
            # Insert query for domain not in allow/block lists (should be blocked by default)
            await db.execute(
                "INSERT INTO dns_queries VALUES (?, ?, ?, ?)", (now, "unknown.com", "", "blocked")
            )
            await db.commit()

        import src.web_ui.app as web_app_module

        original_db_path = web_app_module.DB_PATH
        original_config_path = web_app_module.CONFIG_PATH
        web_app_module.DB_PATH = str(db_path)
        web_app_module.CONFIG_PATH = config_path

        try:
            domains = await get_unique_domains()

            assert len(domains) == 1
            assert domains[0].domain == "unknown.com"
            assert domains[0].current_rule == "blocked_default"
        finally:
            web_app_module.DB_PATH = original_db_path
            web_app_module.CONFIG_PATH = original_config_path


def describe_the_upstream_auth_state():
    """#194: `has_upstream_auth: false` read as "nothing registered" while Squid had a credential.

    A locked store and an empty one both came out false, and the operator's next step differs:
    `gw:unlock` against `gw:proxy-credential set`. Five values, one per next step.
    """

    def it_says_set_when_the_store_holds_one():
        from src.web_ui.app import _upstream_auth_state

        stored = '{"username": "stored", "password": "sekret"}'
        with patch("src.secret_store.get_secret", side_effect=store_with(stored)):
            # The store wins over config.yml, because it is what Squid ends up presenting.
            assert _upstream_auth_state(True) == "set"
            assert _upstream_auth_state(False) == "set"

    def it_says_locked_rather_than_none_when_the_store_is_sealed():
        from src.secret_store import Locked
        from src.web_ui.app import _upstream_auth_state

        with patch("src.secret_store.get_secret", side_effect=store_with(Locked())):
            # The news is the lock, whatever config.yml has meanwhile.
            assert _upstream_auth_state(False) == "locked"
            assert _upstream_auth_state(True) == "locked"

    def it_says_none_when_the_store_is_open_and_empty():
        from src.secret_store import NotFound
        from src.web_ui.app import _upstream_auth_state

        with patch("src.secret_store.get_secret", side_effect=store_with(NotFound())):
            assert _upstream_auth_state(False) == "none"

    def it_says_config_when_the_store_is_empty_but_config_yml_has_one():
        from src.secret_store import NotFound
        from src.web_ui.app import _upstream_auth_state

        with patch("src.secret_store.get_secret", side_effect=store_with(NotFound())):
            assert _upstream_auth_state(True) == "config"

    def it_says_unavailable_when_the_store_cannot_be_reached_and_nothing_is_configured():
        from src.secret_store import SecretStoreError
        from src.web_ui.app import _upstream_auth_state

        def boom(*_a, **_k):
            raise SecretStoreError("no relay")

        with patch("src.secret_store.get_secret", side_effect=boom):
            assert _upstream_auth_state(False) == "unavailable"
            # What is in force is the more useful answer when there is one
            assert _upstream_auth_state(True) == "config"

    def it_keeps_has_upstream_auth_true_for_set_and_config_only():
        """The old flag stays truthful for anything still reading it."""
        from src.web_ui.app import ProxyConfigResponse

        for state, expected in (
            ("set", True),
            ("config", True),
            ("locked", False),
            ("none", False),
            ("unavailable", False),
        ):
            assert (state in ("set", "config")) is expected
        # and the model carries the state
        proxy = ProxyConfigResponse(
            enabled=True, port=3128, cache_enabled=True, cache_size_mb=1, upstream_auth="locked"
        )
        assert proxy.upstream_auth == "locked"
        assert proxy.has_upstream_auth is False

    def it_names_every_state_in_both_locales():
        """A state the dashboard cannot name shows a raw key to the operator."""
        import json
        from pathlib import Path

        root = Path(__file__).resolve().parents[2] / "src" / "locales"
        en = json.loads((root / "en.json").read_text())
        ja = json.loads((root / "ja.json").read_text())
        for state in ("none", "locked", "set", "config", "unavailable"):
            key = f"config.upstream_auth_{state}"
            assert key in en, key
            assert key in ja, key


def describe_proxy_env_endpoint():
    """#212: what a dev container needs to send its traffic through the gateway's proxy."""

    config_yaml = (
        "allow_domains: []\nblock_domains: []\n"
        "proxy:\n  enabled: true\n  port: 3128\n  upstream_proxy: proxy.corp:8080\n"
        "  direct_egress: deny\n  no_proxy:\n    - '*.test'\n    - mirror.example.com\n"
        "    - 10.20.0.0/16\n"
        "domain_handlers:\n"
        "  github.com:\n    handler: github\n"
        "  api.github.com:\n    handler: https-relay\n"
        "  telemetry.example.com:\n    handler: deny\n"
        "  cdn.example.com:\n    handler: splice\n"
    )

    def _get(read_data):
        from unittest.mock import mock_open, patch

        from fastapi.testclient import TestClient

        from src.web_ui.app import app

        with patch("builtins.open", new_callable=mock_open, read_data=read_data):
            response = TestClient(app).get("/api/proxy-env")
        assert response.status_code == 200
        return response.json()

    def it_reports_the_proxy_and_its_port():
        data = _get(config_yaml)
        assert data["configured"] is True
        assert data["port"] == 3128
        assert data["direct_egress"] == "deny"

    def it_lists_every_handler_target_squid_refuses():
        # Squid refuses CONNECT to these on purpose, so HTTP_PROXY without them would break
        # the GitHub API and npm. `splice` is not among them: it is meant to go through.
        data = _get(config_yaml)
        assert "github.com" in data["no_proxy"]
        assert "api.github.com" in data["no_proxy"]
        assert "telemetry.example.com" in data["no_proxy"]
        assert "cdn.example.com" not in data["no_proxy"]

    def it_normalizes_the_operators_own_entries():
        data = _get(config_yaml)
        assert ".test" in data["no_proxy"]
        assert "*.test" not in data["no_proxy"]
        assert "mirror.example.com" in data["no_proxy"]
        assert "10.20.0.0/16" in data["no_proxy"]

    def it_always_ends_with_the_gateway_and_loopback():
        data = _get(config_yaml)
        assert data["no_proxy"][-3:] == ["localhost", "127.0.0.1", "sekimore-gw"]

    def it_dedupes_and_keeps_the_first_position():
        data = _get(
            "proxy:\n  enabled: true\n  upstream_proxy: proxy.corp:8080\n"
            "  no_proxy: ['.test', '*.test', 'localhost']\n"
            "domain_handlers:\n  api.github.com:\n    handler: github\n"
        )
        assert data["no_proxy"] == [
            "api.github.com",
            ".test",
            "localhost",
            "127.0.0.1",
            "sekimore-gw",
        ]

    def it_is_not_configured_without_an_upstream_proxy():
        # Squid alone adds a hop and fixes nothing, so dev is left as it was.
        data = _get("proxy:\n  enabled: true\n  port: 3128\n")
        assert data["configured"] is False
        assert data["direct_egress"] == "allow"

    def it_is_not_configured_when_squid_is_off():
        data = _get("proxy:\n  enabled: false\n  upstream_proxy: proxy.corp:8080\n")
        assert data["configured"] is False

    def it_answers_for_a_config_with_no_proxy_section_at_all():
        data = _get("allow_domains: []\nblock_domains: []\n")
        assert data["configured"] is False
        assert data["port"] == 3128
        assert data["no_proxy"] == ["localhost", "127.0.0.1", "sekimore-gw"]

    def it_reads_no_proxy_written_as_one_string():
        # Config would have refused the file at start-up, so the gateway would not be serving
        # this -- but dropping it silently is the worse failure of the two.
        data = _get(
            "proxy:\n  enabled: true\n  upstream_proxy: proxy.corp:8080\n"
            "  no_proxy: '.test,*.local'\n"
        )
        assert data["no_proxy"][:2] == [".test", ".local"]

    def it_reads_the_original_spelling_of_the_github_handler():
        # `git-relay` is what `github` used to be called; config.py normalizes, the raw file
        # this endpoint reads may still carry either.
        data = _get(
            "proxy:\n  enabled: true\n  upstream_proxy: proxy.corp:8080\n"
            "domain_handlers:\n  github.com:\n    handler: git-relay\n"
        )
        assert "github.com" in data["no_proxy"]


def describe_upstream_credential_redaction():
    """#217: /api/config is readable from dev; the generated squid.conf must not hand out the
    upstream proxy password that the secret store exists to keep from the agent."""

    squid_conf = (
        "http_port 3128\n"
        "cache_peer proxy.example.net parent 3129 0 no-query default tls login=alice:s3cret-pw\n"
        "never_direct allow all\n"
    )

    def it_blanks_the_password_and_keeps_the_user():
        out = redact_squid_config(squid_conf)
        assert "s3cret-pw" not in out
        assert "login=alice:***" in out
        assert "http_port 3128" in out

    def it_leaves_squids_other_login_forms_alone():
        for form in ("login=PASS", "login=PASSTHRU", "login=NEGOTIATE", "login=PROXYPASS"):
            line = f"cache_peer p parent 3128 0 {form}\n"
            assert redact_squid_config(line) == line

    def it_handles_a_password_with_a_colon_in_it():
        out = redact_squid_config("cache_peer p parent 3128 0 login=bob:pa:ss:word\n")
        assert "pa:ss:word" not in out
        assert "login=bob:***" in out

    def it_blanks_all_of_a_password_with_a_space_in_it():
        """#533: written raw, the part after the space was outside the redaction; escaped, it is
        one token."""
        from src.proxy_manager import ProxyManager

        pm = ProxyManager(
            upstream_proxy="proxy.example.com:8080",
            upstream_proxy_username="alice",
            upstream_proxy_password="SENTINEL pw\nSENTINEL-next",
        )
        out = redact_squid_config(pm._generate_upstream_proxy_config())
        assert "SENTINEL" not in out
        assert "login=alice:***" in out

    def it_never_returns_the_password_from_the_api(tmp_path):
        conf = tmp_path / "squid.conf"
        conf.write_text(squid_conf, encoding="utf-8")
        with (
            patch("src.web_ui.app.constants.SQUID_CONFIG_PATH", str(conf)),
            patch(
                "src.web_ui.app.load_config",
                return_value={
                    "proxy": {"enabled": True, "upstream_proxy": "proxy.example.net:3129"}
                },
            ),
            patch("src.web_ui.app._upstream_auth_state", return_value="set"),
        ):
            from src.web_ui.app import app

            client = TestClient(app)
            response = client.get("/api/config")
        assert response.status_code == 200
        assert "s3cret-pw" not in response.text
        assert "login=alice:***" in response.json()["squid"]["config_text"]

    def it_has_no_write_endpoints_for_the_domain_lists():
        from src.web_ui.app import app

        client = TestClient(app)
        assert client.post("/api/domains/allow", json={"domain": "x.example"}).status_code == 404
        assert client.delete("/api/domains/allow/x.example").status_code == 404
        assert client.post("/api/domains/block", json={"domain": "x.example"}).status_code == 404


def describe_proxy_rows_beyond_the_two_lists():
    """#587: rows the follower records beyond allowed/blocked are served inertly and as unknown."""
    import asyncio
    import json
    import re
    from pathlib import Path

    import aiosqlite

    hostile_url = "http://x/\x1b]0;t\x07\x00\x7f\x9b</script><script>alert(1)</script>�" + "A" * (
        1024 * 1024
    )
    hostile_method = "<img/src/onerror=alert(1)>"
    unparsed_text = "\x1b[2J<b>not a squid line</b>"

    def _make_db(path, with_note=True):
        async def setup():
            async with aiosqlite.connect(str(path)) as db:
                note = ", note TEXT" if with_note else ""
                await db.execute(
                    "CREATE TABLE proxy_logs (timestamp REAL, client_ip TEXT, method TEXT, "
                    f"url TEXT, status_code INTEGER, squid_result TEXT, action TEXT{note})"
                )
                rows = [
                    (1.0, "10.0.0.1", "GET", "http://a/", 200, "TCP_MISS", "allowed"),
                    (2.0, "10.0.0.2", hostile_method, hostile_url, 403, "TCP_DENIED", "blocked"),
                    (3.0, "10.0.0.3", "GET", "http://b/", 0, "TCP_MISS_ABORTED", "unknown"),
                    (4.0, None, None, unparsed_text, None, None, "unknown"),
                ]
                notes = [None, "undecodable truncated", None, "unparsed"]
                for row, n in zip(rows, notes, strict=True):
                    if with_note:
                        await db.execute(
                            "INSERT INTO proxy_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (*row, n)
                        )
                    else:
                        await db.execute("INSERT INTO proxy_logs VALUES (?, ?, ?, ?, ?, ?, ?)", row)
                await db.commit()

        asyncio.run(setup())

    def _get(path, url):
        from src.web_ui.app import app

        with patch("src.web_ui.app.DB_PATH", str(path)):
            return TestClient(app).get(url)

    def it_serves_a_hostile_row_as_json_byte_for_byte(tmp_path):
        db = tmp_path / "t.db"
        _make_db(db)
        response = _get(db, "/api/proxy-logs?limit=10")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/json")
        # no raw C0 control character in the body: JSON escapes each one
        assert not re.search(r"[\x00-\x1f]", response.text)
        assert "\\u001b" in response.text and "\\u0000" in response.text
        by_ts = {e["timestamp"]: e for e in json.loads(response.text)}
        hostile = by_ts[2.0]
        assert hostile["domain"] == hostile_url
        assert hostile["action"] == "BLOCKED"
        assert hostile["reason"] == (
            f"{hostile_method} blocked by proxy (TCP_DENIED/403)"
            "; bytes that are not UTF-8 shown as U+FFFD; line cut short"
        )

    def it_shows_unknown_as_unknown(tmp_path):
        db = tmp_path / "t.db"
        _make_db(db)
        by_ts = {e["timestamp"]: e for e in _get(db, "/api/proxy-logs").json()}
        assert by_ts[1.0]["action"] == "ALLOWED"
        assert by_ts[1.0]["reason"] == "GET via proxy (TCP_MISS)"
        assert by_ts[3.0]["action"] == "UNKNOWN"
        assert by_ts[3.0]["reason"] == (
            "GET through proxy, result not classified (TCP_MISS_ABORTED/0)"
        )
        assert by_ts[4.0]["action"] == "UNKNOWN"
        assert by_ts[4.0]["src_ip"] is None
        assert by_ts[4.0]["domain"] == unparsed_text
        assert by_ts[4.0]["reason"] == "Squid log line not read as an entry"
        blocks = _get(db, "/api/proxy-blocks").json()
        assert [e["timestamp"] for e in blocks] == [2.0]

    def it_reads_a_table_made_before_the_note_column(tmp_path):
        db = tmp_path / "t.db"
        _make_db(db, with_note=False)
        response = _get(db, "/api/proxy-logs")
        assert response.status_code == 200
        by_ts = {e["timestamp"]: e for e in response.json()}
        assert by_ts[2.0]["reason"] == f"{hostile_method} blocked by proxy (TCP_DENIED/403)"
        assert by_ts[1.0]["action"] == "ALLOWED"

    async def it_streams_the_same_entries_over_the_websocket(tmp_path):
        from src.web_ui.log_stream import LogStreamer

        db = tmp_path / "t.db"
        await asyncio.to_thread(_make_db, db)
        snap = await LogStreamer(str(db), None, lambda: False).snapshot()
        by_ts = {e["timestamp"]: e for e in snap["entries"]}
        assert by_ts[3.0]["action"] == "UNKNOWN"
        assert by_ts[4.0]["reason"] == "Squid log line not read as an entry"
        assert by_ts[2.0]["domain"] == hostile_url
        # what the WebSocket sends is JSON: control characters escaped
        assert not re.search(r"[\x00-\x1f]", json.dumps(snap))

    def it_escapes_every_field_the_page_shows_and_marks_unknown():
        page = (
            Path(__file__).parents[2] / "src" / "web_ui" / "templates" / "dashboard.html"
        ).read_text(encoding="utf-8")
        body = page[page.index("function buildLogEntry(log)") :]
        body = body[: body.index("return entry;")]
        markup = body[body.index("entry.innerHTML = `") :]
        uses = re.findall(r"\$\{([^`]*?)\}", markup)
        for use in uses:
            for field in re.findall(r"log\.\w+", use):
                # each field shown is passed through escapeLog (escapeHtml, and its controls
                # written out: #607); a bare one may only be tested
                shown = re.sub(r"escapeLog\([^)]*\)", "", use)
                shown = re.sub(r"log\.\w+\s*\?", "", shown)
                assert field not in shown, use
        assert "log.action === 'UNKNOWN'" in body
        assert "escapeHtml(str)" in page and "div.textContent = str" in page

    def it_writes_out_control_and_bidi_characters_in_a_log_field():
        """#607: after escaping as HTML, a log field's control characters (C0, DEL, C1) and the
        bidirectional controls are written out as \\u{...}, and no other character: a raw VT or
        ESC is invisible, and U+202E reorders what the operator reads."""
        page = (
            Path(__file__).parents[2] / "src" / "web_ui" / "templates" / "dashboard.html"
        ).read_text(encoding="utf-8")
        f = page[page.index("function escapeLog(str)") :]
        f = f[: f.index("\n        }\n")]
        assert "return escapeHtml(str).replace(" in f
        assert "c => '\\\\u{' + c.charCodeAt(0).toString(16) + '}'" in f
        # the regex's character class, \\uXXXX and \\uXXXX-\\uXXXX, matched by UTF-16 unit
        cls = f[f.index("/[") + 2 : f.index("]/g")]
        ranges = [
            (int(lo, 16), int(hi or lo, 16))
            for lo, hi in re.findall(r"\\u([0-9a-f]{4})(?:-\\u([0-9a-f]{4}))?", cls)
        ]
        assert (
            "".join(f"\\u{lo:04x}" + (f"-\\u{hi:04x}" if hi != lo else "") for lo, hi in ranges)
            == cls
        )
        bidi = {0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
        for cp in range(0x10000):
            shown = any(lo <= cp <= hi for lo, hi in ranges)
            control = unicodedata.category(chr(cp)) == "Cc"
            assert shown == (control or cp in bidi), hex(cp)
        # escapeLog is the page's one way of putting text from data into markup (the walk in
        # describe_the_dashboard_markup)
        assert page.count("escapeLog(") > 50


# ---- the page's markup: every value from data escaped where it enters ----------------------------

DASHBOARD_PATH = Path(__file__).parents[2] / "src" / "web_ui" / "templates" / "dashboard.html"

# The page's sha256. The 0.3 line serves the same bytes and pins the same hash
# (relay/tests/equivalence/main.rs, `the_dashboard_departs_only_by_its_page`): a change to the page
# is made on both lines.
DASHBOARD_SHA256 = "bd116aee7aaa1b6e1434c44caa2bbaff4ece85986f0dfaa1932de7871a8afcba"

# ${...} values that stand inside a tag (an attribute) without being escaped: each is a value the
# code chose from a fixed set, never one from data. escapeLog is no use there (it leaves quotes as
# they are), so a value from data never goes in an attribute at all.
ATTRIBUTE_CONSTANTS = {
    # a row's and an action's class: set from literals a few lines above, by `action`
    "logClass",
    "actionClass",
    # a badge's class: one of two literals, by `block_type` / one of four, by `current_rule`
    "badgeClass",
    "currentBadgeClass",
    # the Config tab's rows: `items` sets `badge` from two literals
    "item.badge",
    # relayBadge keeps only a class in BADGE_CLASSES
    "cls",
    # a relay row's colour: compColor's own value for the component, or a literal
    "color",
    # a literal
    "preStyle",
}

# ${...} values in text that are not escaped: markup the page itself built, never data.
MARKUP_CONSTANTS = {
    # one of three literal spans (DNS / FIREWALL / PROXY)
    "componentBadge",
    # the resolved addresses' markup, built by a template this walk checks
    "resolvedIpsHtml",
    # relayKV's third argument: a relayBadge, or nothing
    "badge || ''",
}


class Js:
    """The page's JavaScript, scanned just far enough to find its template literals: strings,
    comments and ${...} nesting are followed. The page's one regex literal holds no quote,
    backtick or brace, so it needs no handling of its own."""

    def __init__(self, s: str) -> None:
        self.s = s

    def skip_string(self, i: int) -> int:
        q = self.s[i]
        i += 1
        while self.s[i] != q:
            if self.s[i] == "\\":
                i += 1
            i += 1
        return i + 1

    def template(self, i: int) -> tuple[list[str], list[str], int]:
        """The template literal opening at i: its pieces, its ${...} expressions, and its end."""
        pieces, exprs = [""], []
        i += 1
        while True:
            c = self.s[i]
            if c == "\\":
                pieces[-1] += self.s[i : i + 2]
                i += 2
            elif c == "`":
                return pieces, exprs, i + 1
            elif c == "$" and self.s[i + 1 : i + 2] == "{":
                end, _ = self.code(i + 2, True)
                exprs.append(self.s[i + 2 : end])
                pieces.append("")
                i = end + 1
            else:
                pieces[-1] += c
                i += 1

    def code(self, i: int, in_expr: bool) -> tuple[int, list]:
        """Code from i to the } closing the ${ it is in (in_expr) or to the end: where it ends, and
        the template literals in it (not those nested in them)."""
        depth, found, s = 0, [], self.s
        while i < len(s):
            c, n = s[i], s[i + 1 : i + 2]
            if c in "'\"":
                i = self.skip_string(i)
            elif c == "`":
                pieces, exprs, i = self.template(i)
                found.append((pieces, exprs))
            elif c == "/" and n == "/":
                while i < len(s) and s[i] != "\n":
                    i += 1
            elif c == "/" and n == "*":
                i = s.index("*/", i + 2) + 2
            elif c in "{([":
                depth += 1
                i += 1
            elif c == "}" and depth == 0 and in_expr:
                return i, found
            elif c in "})]":
                depth = max(depth - 1, 0)
                i += 1
            else:
                i += 1
        return i, found

    def closing(self, i: int) -> int:
        """The index of the bracket closing the one at i."""
        j, depth = i + 1, 0
        while True:
            c = self.s[j]
            if c in "'\"":
                j = self.skip_string(j)
            elif c == "`":
                j = self.template(j)[2]
            elif c in "([{":
                depth += 1
                j += 1
            elif c in ")]}" and depth == 0:
                return j
            elif c in ")]}":
                depth -= 1
                j += 1
            else:
                j += 1

    def _top(self):
        """(index, character) of each character at the top level."""
        i, s = 0, self.s
        while i < len(s):
            c = s[i]
            if c in "'\"":
                i = self.skip_string(i)
            elif c == "`":
                i = self.template(i)[2]
            elif c in "([{":
                i = self.closing(i) + 1
            else:
                yield i, c
                i += 1

    def statement_end(self) -> int:
        return next(i for i, c in self._top() if c == ";")

    def ternary(self) -> tuple[str, str] | None:
        """cond ? a : b at the top level: a and b."""
        s, question, nested, skip = self.s, None, 0, False
        for i, c in self._top():
            if skip:
                skip = False
                continue
            if c != "?" and c != ":":
                continue
            if c == "?" and s[i + 1 : i + 2] == "?":
                skip = True  # `??` is not the conditional operator
            elif c == "?" and s[i + 1 : i + 2] == ".":
                pass  # nor is `?.`
            elif c == "?" and question is None:
                question = i
            elif c == "?":
                nested += 1
            elif question is not None and nested:
                nested -= 1
            elif question is not None:
                return s[question + 1 : i], s[i + 1 :]
        return None

    def split_top(self, sep: str) -> list[str]:
        """The parts of this between each sep at the top level (the operands of a + b, the
        arguments of a call), or this alone."""
        parts, start = [], 0
        for i, c in self._top():
            if c == sep:
                parts.append(self.s[start:i])
                start = i + 1
        parts.append(self.s[start:])
        return parts

    def is_call_of(self, f: str) -> bool:
        """Whether the whole of this is one call of f."""
        return self.s.startswith(f + "(") and self.closing(len(f)) == len(self.s) - 1


def markup_problems(page: str) -> list[str]:
    """Every ${...} of the page's markup that is neither escaped nor on a list above, every inline
    event handler, and every innerHTML given something other than markup the page builds."""
    problems: list[str] = []
    script = page[page.index("<script>") + 8 : page.index("</script>")]
    end, templates = Js(script).code(0, False)
    assert end == len(script)
    assert len(templates) > 40
    walked = 0
    stack = list(templates)
    while stack:
        pieces, exprs = stack.pop()
        if any("<" in p for p in pieces):
            walked += 1
            _walk(pieces, exprs, False, "", problems)
        else:
            # text, not markup; but a template of markup might be inside one of its values
            for e in exprs:
                stack.extend(Js(e).code(0, False)[1])
    assert walked > 30

    # no on...= attribute anywhere: the page binds its controls in its script
    for m in re.finditer(r"""[\s"'/](on[a-z]{2,})\s*=\s*["']""", page, re.IGNORECASE):
        problems.append(f"an inline handler: {m.group(1).lower()}")
    # relayKV puts its third argument in as it is: a relayBadge, always
    for m in re.finditer(r"relayKV\(", script):
        if script[: m.start()].endswith("function "):
            continue
        call = Js(script[m.end() - 1 :])
        args = Js(call.s[1 : call.closing(0)]).split_top(",")
        if len(args) > 2 and not Js(args[2].strip()).is_call_of("relayBadge"):
            problems.append(f"relayKV given {args[2].strip()}")
    for sink in ("javascript:", "insertAdjacentHTML", "outerHTML", "document.write"):
        if sink in page:
            problems.append(f"{sink} in the page")
    # what is put into innerHTML: markup (checked above), a literal, or the dictionary's own HTML
    for m in re.finditer(re.escape(".innerHTML ="), script):
        rhs = Js(script[m.end() :])
        value = rhs.s[: rhs.statement_end()].strip()
        if not _sink_value_is_markup(value):
            problems.append(f"innerHTML = {value}")
    return problems


def _sink_value_is_markup(v: str) -> bool:
    """A value given to innerHTML: a template, a literal, the dictionary's HTML (applyI18n), a
    choice between those, or a list of rows each a template or a relay row joined."""
    js = Js(v)
    t = js.ternary()
    if t:
        return _sink_value_is_markup(t[0].strip()) and _sink_value_is_markup(t[1].strip())

    def row(body: str) -> bool:
        return body.lstrip().startswith(("`", "{", "relayKV("))

    if v.startswith("`"):
        return js.template(0)[2] == len(v)
    if v.startswith("'"):
        return js.skip_string(0) == len(v)
    if v == "html":
        return True
    if v.endswith(".join('')"):
        rows = v.split("=>")[1:]
        each = all(
            row(b) or ((t := Js(b.strip()).ternary()) is not None and row(t[0]) and row(t[1]))
            for b in rows
        )
        return each and (bool(rows) or v.startswith("["))
    return False


def _walk(pieces, exprs, in_tag: bool, tag: str, problems: list[str]) -> None:
    """One template of markup: each value checked where it stands, in a tag or in text."""
    for k, piece in enumerate(pieces):
        for i, c in enumerate(piece):
            nxt = piece[i + 1 : i + 2]
            if c == "<" and nxt.isascii() and nxt.isalpha():
                in_tag = True
                tag = re.match(r"[A-Za-z0-9]*", piece[i + 1 :]).group(0)
            elif c == "<" and nxt == "/":
                in_tag, tag = True, ""
            elif c == ">":
                in_tag = False
        if k < len(exprs):
            _check_value(exprs[k].strip(), in_tag, tag, problems)


def _check_value(e: str, in_tag: bool, tag: str, problems: list[str]) -> None:
    js = Js(e)
    t = js.ternary()
    if t:
        _check_value(t[0].strip(), in_tag, tag, problems)
        _check_value(t[1].strip(), in_tag, tag, problems)
        return
    if e.startswith("`") and js.template(0)[2] == len(e):
        pieces, exprs, _ = js.template(0)
        _walk(pieces, exprs, in_tag, tag, problems)
        return
    if e[:1] in ("'", '"') and js.skip_string(0) == len(e):
        return
    operands = js.split_top("+")
    if len(operands) > 1:
        for o in operands:
            _check_value(o.strip(), in_tag, tag, problems)
        return
    if in_tag:
        ok = e in ATTRIBUTE_CONSTANTS
    else:
        ok = (
            js.is_call_of("escapeLog")
            # the multi-line text of <pre>: escaped, its line breaks kept
            or (js.is_call_of("escapeHtml") and tag == "pre")
            # the relay rows' helpers, which escape what they are given (their templates walked)
            or js.is_call_of("relayKV")
            or js.is_call_of("relayBadge")
            # a string of the dictionary, nothing substituted into it
            or (e.startswith("tr('") and e.endswith("')") and "," not in e)
            or e in MARKUP_CONSTANTS
        )
    if not ok:
        problems.append(f"{'in a tag:' if in_tag else 'in text:'} ${{{e}}}")


def describe_the_dashboard_markup():
    """Every value from data is escaped where it enters the page's markup."""

    def it_escapes_every_value_from_data():
        page = DASHBOARD_PATH.read_text(encoding="utf-8")
        assert markup_problems(page) == []
        # escapeLog is the page's one way of putting text from data into markup; escapeHtml is
        # left only under the multi-line <pre> blocks, where a line break is the text's own
        assert page.count("escapeLog(") > 50
        assert page.count("${escapeHtml(") == 3

    def it_catches_what_it_guards():
        """A value from data put in raw, escaped but in an attribute, an inline handler, and data
        given straight to innerHTML; and each list above names values the page has."""
        page = DASHBOARD_PATH.read_text(encoding="utf-8")
        seeded = (
            page.replace("${escapeLog(domain)}", "${domain}", 1)
            .replace(
                '<div class="domain-name">${escapeLog(domain.domain)}</div>',
                '<div class="domain-name" title="${escapeLog(domain.domain)}">x</div>',
                1,
            )
            .replace(
                "${escapeLog(ipInfo.ip_address)}",
                "${ok ? `<b>${ipInfo.ip_address}</b>` : ''}",
                1,
            )
            .replace(
                '<button data-i18n="btn.clear_logs" data-action="clearLogs">',
                '<button data-i18n="btn.clear_logs" onclick="clearLogs()">',
                1,
            )
            .replace(
                "document.getElementById('logs').innerHTML = '';",
                "document.getElementById('logs').innerHTML = log.domain;",
                1,
            )
            .replace(
                "relayKV(tr('relay.kv.status'), tr('common.enabled'), relayBadge('ON', 'badge-allowed'))",
                "relayKV(tr('relay.kv.status'), tr('common.enabled'), cfg.domain)",
                1,
            )
        )
        assert sorted(markup_problems(seeded)) == sorted(
            [
                "in text: ${ipInfo.ip_address}",
                "in a tag: ${escapeLog(domain.domain)}",
                "in text: ${domain}",
                "an inline handler: onclick",
                "relayKV given cfg.domain",
                "innerHTML = log.domain",
            ]
        )
        for v in ATTRIBUTE_CONSTANTS | MARKUP_CONSTANTS:
            assert "${" + v + "}" in page, v

    def it_translates_no_string_with_markup():
        """escapeLog(tr(...)) escapes the dictionary's text as well: none that the page puts
        through tr() has markup in it, in either language."""
        from src import i18n

        page = DASHBOARD_PATH.read_text(encoding="utf-8")
        keys = re.findall(r"tr\('([^']+)'", page)
        assert len(keys) > 50
        for lang in ("en", "ja"):
            strings = i18n.strings(lang)
            for key in keys:
                assert not re.search(r"[<>&]", strings[key]), (lang, key)

    def it_is_the_page_the_next_line_serves():
        page = DASHBOARD_PATH.read_bytes()
        assert hashlib.sha256(page).hexdigest() == DASHBOARD_SHA256


def describe_the_page_headers():
    """The page is served with a policy that runs its one inline script by hash and nothing else
    inline, loads nothing from elsewhere, and talks only to its own origin; every answer with
    nosniff and no-referrer."""

    def _hash(page: str, open_tag: str, close_tag: str) -> str:
        text = page[page.index(open_tag) + len(open_tag) : page.index(close_tag)]
        return base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()

    def it_sends_a_content_security_policy():
        from src.web_ui.app import app

        page = DASHBOARD_PATH.read_text(encoding="utf-8")
        assert page.count("<script") == 1 and page.count("<style") == 1
        assert "\r" not in page
        response = TestClient(app).get("/", headers={"host": "127.0.0.1:8080"})
        assert response.status_code == 200
        assert response.headers["content-security-policy"].split("; ") == [
            "default-src 'none'",
            f"script-src 'sha256-{_hash(page, '<script>', '</script>')}'",
            "style-src 'unsafe-inline'",
            f"style-src-elem 'sha256-{_hash(page, '<style>', '</style>')}'",
            "connect-src 'self' ws://127.0.0.1:8080 wss://127.0.0.1:8080",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
            "object-src 'none'",
        ]

    def it_writes_no_host_a_browser_could_not_send():
        from src.web_ui.app import dashboard_policy

        page = DASHBOARD_PATH.read_text(encoding="utf-8")
        for host in ("x; script-src *", "a b", "", 'x"y', None):
            policy = dashboard_policy(page, host)
            assert "connect-src 'self'; " in policy, host
            assert policy.count(";") == 8, host

    def it_sends_nosniff_and_no_referrer_on_every_answer():
        from src.web_ui.app import app

        client = TestClient(app)
        for path in ("/", "/api/i18n", "/nothing"):
            r = client.get(path)
            assert r.headers["x-content-type-options"] == "nosniff", path
            assert r.headers["referrer-policy"] == "no-referrer", path
            assert ("content-security-policy" in r.headers) == (path == "/"), path


def describe_a_hostile_dns_name():
    """A name with markup in it, asked by a client in dev through the DNS server's own path, is
    stored with its markup (the name keeps printable ASCII), and comes back from every list the
    page shows as the same JSON string. The page puts each of these fields through escapeLog (the
    walk above), whose HTML step turns it into text with no tag in it."""

    @pytest.mark.asyncio
    async def it_comes_back_as_text(tmp_path):
        import json

        from dnslib import DNSRecord

        from src.dns_server import DNSMapping, DNSServer
        from src.web_ui.app import app
        from src.web_ui.log_stream import LogStreamer

        def query(labels: list[bytes]) -> bytes:
            packet = bytearray(b"\x01\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            for label in labels:
                packet += bytes([len(label)]) + label
            return bytes(packet + b"\x00\x00\x01\x00\x01")

        db_path = tmp_path / "gw.db"
        config = tmp_path / "config.yml"
        config.write_text("allow_domains: [example.com]\nignore_domains: [.ignored.test]\n")
        server = DNSServer.__new__(DNSServer)
        server.allowed_domains = ["example.com"]
        server.blocked_domains = []
        server.ignored_domains = [".ignored.test"]
        server.mapping = DNSMapping(db_path=str(db_path))
        server.gateway_hostname = None
        server.gateway_ip = None
        await server.mapping.init_db()
        for labels in (
            [b"<img/src=x/onerror=alert(1)>", b"test"],
            [b"x'\"><b>\x1b", b"test"],
            [b"<svg/onload=alert(1)>", b"ignored", b"test"],
        ):
            DNSRecord.parse(await server.handle_query(query(labels), ("10.100.0.5", 53)))
        await server.mapping.db.close()
        blocked = "<img/src=x/onerror=alert(1)>.test"
        # the escape byte is written as \027 by the server; the quotes and markup are kept
        quotes = "x'\"><b>\\027.test"
        ignored = "<svg/onload=alert(1)>.ignored.test"

        def names(entries, field="domain"):
            return sorted(e[field] for e in entries)

        with (
            patch("src.web_ui.app.DB_PATH", str(db_path)),
            patch("src.web_ui.app.CONFIG_PATH", str(config)),
        ):
            client = TestClient(app)

            def get(url):
                r = client.get(url)
                assert r.status_code == 200, url
                assert r.headers["content-type"].startswith("application/json")
                return r.json()

            assert names(get("/api/domains/blocked-actual")) == [blocked, quotes]
            assert names(get("/api/domains/unique")) == [blocked, quotes]
            assert names(get("/api/domains/ignored")) == [ignored]
            # the log and the live log leave ignored names out
            assert names(get("/api/logs")) == [blocked, quotes]
        snap = await LogStreamer(str(db_path), None, lambda: False).snapshot()
        assert names(json.loads(json.dumps(snap))["entries"]) == [blocked, quotes]

        # escapeLog as the browser runs it: escapeHtml (a text node's HTML: &, <, >, U+00A0),
        # then the controls written out
        def escape_log(s: str) -> str:
            s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            s = s.replace("\u00a0", "&nbsp;")
            return re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda m: f"\\u{{{ord(m[0]):x}}}", s)

        for name in (blocked, quotes, ignored):
            assert not re.search("[<>]", escape_log(name)), name
        page = DASHBOARD_PATH.read_text(encoding="utf-8")
        f = page[page.index("function escapeHtml(str)") :][:200]
        assert "div.textContent = str;\n            return div.innerHTML;" in f
