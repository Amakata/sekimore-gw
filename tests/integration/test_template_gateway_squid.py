"""A gateway started the way the project template starts it runs the generated Squid config (#558).

The template's compose mounts `config/squid` as a directory at `/etc/squid/templates`, where the
repository's own compose mounts the one file at `/etc/squid/squid.conf.template`. A gateway that
reads only the second path finds no template in a project made from the template, generates
nothing, and leaves Squid on the distribution's configuration, which refuses every request.

Needs Docker with privileged containers and a gateway image; skipped without them, and failed
instead of skipped when SEKIMORE_E2E_REQUIRED=1. This checkout's `src/` is copied over the
image's, so the published image tests the code here:

    GATEWAY_TEST_IMAGE=ghcr.io/amakata/sekimore-gw:0.3.0-alpha.6 \\
        uv run pytest tests/integration/test_template_gateway_squid.py

Each test runs against both cores (`SEKIMORE_CORE=rust` and `python`, 0.3.0-alpha.7; an older
image ignores the variable and runs its Python core twice). Set GATEWAY_TEST_OVERLAY=0 to test the
image as it is. No `pid: host`
(`network.host_enforcement: false`). The networks are GATEWAY_TEST_SUBNETS (default
10.231.8.0/24 internal, 10.232.8.0/24 internet); every container and network is named
`sekimore-tpl-*` and removed afterwards.
"""

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

IMAGE = os.environ.get("GATEWAY_TEST_IMAGE", "ghcr.io/amakata/sekimore-gw:0.3.0-alpha.6")
OVERLAY = os.environ.get("GATEWAY_TEST_OVERLAY", "1") != "0"
LAN, WAN = os.environ.get("GATEWAY_TEST_SUBNETS", "10.231.8.0/24,10.232.8.0/24").split(",")
LAN_P, WAN_P = LAN.rsplit(".", 1)[0], WAN.rsplit(".", 1)[0]
GW_LAN, GW_WAN, CLIENT, WEB = f"{LAN_P}.2", f"{WAN_P}.2", f"{LAN_P}.20", f"{WAN_P}.10"

PROJECT = "sekimore-tpl"
INTERNAL, INTERNET = f"{PROJECT}_internal-net", f"{PROJECT}_internet"
GW, CL, WEB_NAME = f"{PROJECT}-gw", f"{PROJECT}-client", f"{PROJECT}-web"

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE_CONFIG = ROOT / "relay/templates/devcontainer/.devcontainer/config"

CONFIG = f"""name: template-squid
allow_domains: [web]
resolve_allow_cidrs: [{WAN}]
proxy:
  enabled: true
network:
  lan_subnets: [{LAN}]
  host_enforcement: false
"""


def _docker(*args: str, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=check, timeout=timeout
    )


def _usable() -> str | None:
    if shutil.which("docker") is None:
        return "docker not found"
    if _docker("info", check=False).returncode != 0:
        return "docker daemon not reachable"
    if _docker("image", "inspect", IMAGE, check=False).returncode != 0:
        return f"image {IMAGE} not present (docker pull it first)"
    return None


def _cleanup() -> None:
    for name in (GW, CL, WEB_NAME):
        _docker("rm", "-f", name, check=False)
    for net in (INTERNAL, INTERNET):
        _docker("network", "rm", net, check=False)


PROXIED = """
import sys, urllib.request, urllib.error
o = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": f"http://{sys.argv[1]}:3128"}))
try:
    print(o.open(sys.argv[2], timeout=5).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print(0)
"""


API_CONFIG = """
import sys, urllib.request
print(urllib.request.urlopen(f"http://{sys.argv[1]}:8080/api/config", timeout=5).read().decode())
"""


def _proxied(url: str) -> int:
    r = _docker("exec", CL, "python3", "-c", PROXIED, GW_LAN, url, check=False)
    try:
        return int(r.stdout.strip())
    except ValueError:
        return 0


@pytest.fixture(scope="module", params=["rust", "python"])
def gateway(request, tmp_path_factory):
    reason = _usable()
    if reason:
        if os.environ.get("SEKIMORE_E2E_REQUIRED") == "1":
            pytest.fail(f"SEKIMORE_E2E_REQUIRED=1 but Docker cannot be used: {reason}")
        pytest.skip(reason)

    config_dir = tmp_path_factory.mktemp("config")
    (config_dir / "config.yml").write_text(CONFIG)

    _cleanup()
    try:
        _docker("network", "create", "--subnet", LAN, INTERNAL)
        _docker("network", "create", "--subnet", WAN, INTERNET)
        _docker(
            "run", "-d", "--name", WEB_NAME, "--network", INTERNET, "--ip", WEB,
            "--network-alias", "web", "--entrypoint", "python3", IMAGE, "-m", "http.server", "80",
        )  # fmt: skip
        # As the template's compose has it, less `pid: host`. The mounts are copied in: the
        # Docker daemon may not see this filesystem. `./config` is /etc/sekimore and
        # `./config/squid` is /etc/squid/templates, and nothing is at /etc/squid/squid.conf.template.
        _docker(
            "create", "--name", GW, "--privileged", "--sysctl", "net.ipv4.ip_forward=1",
            "-e", f"PROJECT_NAME={PROJECT}", "-e", "INTERNAL_NETWORK_NAME=internal-net",
            "-e", "INTERNET_NETWORK_NAME=internet", "-e", f"SEKIMORE_CORE={request.param}",
            "-v", "/var/run/docker.sock:/var/run/docker.sock:ro",
            "--network", INTERNAL, "--ip", GW_LAN, IMAGE,
        )  # fmt: skip
        _docker("network", "connect", "--ip", GW_WAN, INTERNET, GW)
        _docker("cp", f"{config_dir}/config.yml", f"{GW}:/etc/sekimore/config.yml")
        _docker("cp", str(TEMPLATE_CONFIG / "squid"), f"{GW}:/etc/sekimore/squid")
        _docker("cp", str(TEMPLATE_CONFIG / "squid"), f"{GW}:/etc/squid/templates")
        if OVERLAY:
            _docker("cp", str(ROOT / "src") + "/.", f"{GW}:/app/src")
        _docker("start", GW)
        _docker(
            "run", "-d", "--name", CL, "--cap-add", "NET_ADMIN", "--network", INTERNAL,
            "--ip", CLIENT, "--entrypoint", "sleep", IMAGE, "infinity",
        )  # fmt: skip
        for _ in range(90):
            if "Squid config generated" in _logs() or "Template not found" in _logs():
                break
            time.sleep(1)
        time.sleep(3)  # Squid's start after the config is written
        yield
    finally:
        _cleanup()


def _logs() -> str:
    r = _docker("logs", GW, check=False)
    return r.stdout + r.stderr


def describe_a_gateway_started_as_the_template_starts_it():
    def it_finds_the_template_the_directory_mount_provides(gateway):
        logs = _logs()
        assert "Template not found" not in logs
        assert "Squid config generated" in logs

    def squid_runs_the_generated_config(gateway):
        conf = _docker("exec", GW, "cat", "/etc/squid/squid.conf").stdout
        assert "acl allowed_domains dstdomain web" in conf
        assert "\nhttp_access allow allowed_domains\n" in conf

    def the_api_sgw_verify_reads_shows_the_generated_config(gateway):
        # `sgw verify` (squid_generated) decides from /api/config, as dev sees it
        r = _docker("exec", CL, "python3", "-c", API_CONFIG, GW_LAN)
        api = json.loads(r.stdout)
        assert api["proxy"]["enabled"] is True
        lines = api["squid"]["config_text"].splitlines()
        assert "http_access allow allowed_domains" in lines

    def an_allowed_name_is_served_through_squid(gateway):
        # The distribution's configuration refuses this with 403
        assert _proxied("http://web/") == 200

    def a_name_outside_the_allowlist_is_still_refused(gateway):
        assert _proxied(f"http://{WEB}/") == 403
