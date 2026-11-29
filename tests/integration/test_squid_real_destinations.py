"""The generated destination rules (#178, #557) against a real Squid.

A mocked Squid cannot show what `http_access` actually decides. #557 was a config that read
right and served every name at an allowed address: the exception was an `allow` that ended the
evaluation before the allowlist was consulted.

Needs Docker and a gateway image (Squid and Python in one image); skipped without Docker, and
failed instead of skipped when SEKIMORE_E2E_REQUIRED=1. Run it with:

    SQUID_TEST_IMAGE=ghcr.io/amakata/sekimore-gw:0.2.83 \\
        uv run pytest tests/integration/test_squid_real_destinations.py

It creates one network and three containers, all named `sekimore-squid-dst-*`, and removes them
afterwards. The network's subnet is SQUID_TEST_SUBNET (default 10.231.7.0/24): Squid at .2, a
listener at .10 inside the exception (the lower /25) and one at .200 outside it. The whole of
10.0.0.0/8 is a denied destination, so .200 is what an allowed name pointed at a denied range
looks like.
"""

import ipaddress
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from src.proxy_manager import ProxyManager

IMAGE = os.environ.get("SQUID_TEST_IMAGE", "ghcr.io/amakata/sekimore-gw:0.2.83")
SUBNET = ipaddress.ip_network(os.environ.get("SQUID_TEST_SUBNET", "10.231.7.0/24"))
PREFIX = "sekimore-squid-dst"
NETWORK = f"{PREFIX}-net"
SQUID = f"{PREFIX}-squid"
INSIDE = f"{PREFIX}-inside"
OUTSIDE = f"{PREFIX}-outside"

SQUID_IP = str(SUBNET[2])
INSIDE_IP = str(SUBNET[10])
OUTSIDE_IP = str(SUBNET[200])
EXCEPTION = str(next(SUBNET.subnets(new_prefix=SUBNET.prefixlen + 1)))

ALLOWED = "allowed.squid-test.example"
NOT_ALLOWED = "files.squid-test.example"
ALLOWED_BUT_DENIED = "denied.squid-test.example"

TEMPLATE = Path("config/squid/squid.conf.template")


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=check, timeout=120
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
    for name in (SQUID, INSIDE, OUTSIDE):
        _docker("rm", "-f", name, check=False)
    _docker("network", "rm", NETWORK, check=False)


def _listener(name: str, ip: str, aliases: list[str]) -> None:
    alias_args = [a for alias in aliases for a in ("--network-alias", alias)]
    _docker(
        "run", "-d", "--name", name, "--network", NETWORK, "--ip", ip, *alias_args,
        "--entrypoint", "python3", IMAGE, "-m", "http.server", "80",
    )  # fmt: skip


@pytest.fixture(scope="module")
def squid(tmp_path_factory):
    reason = _usable()
    if reason:
        if os.environ.get("SEKIMORE_E2E_REQUIRED") == "1":
            pytest.fail(f"SEKIMORE_E2E_REQUIRED=1 but Docker cannot be used: {reason}")
        pytest.skip(reason)

    out = tmp_path_factory.mktemp("squid") / "squid.conf"
    pm = ProxyManager(
        config_template_path=str(TEMPLATE),
        config_output_path=str(out),
        cache_enabled=False,
        denied_destinations=["10.0.0.0/8", "169.254.169.254/32"],
        allowed_destinations=[EXCEPTION],
    )
    assert pm.generate_config([ALLOWED, ALLOWED_BUT_DENIED], []) is True

    _cleanup()
    try:
        _docker("network", "create", "--subnet", str(SUBNET), NETWORK)
        _listener(INSIDE, INSIDE_IP, [ALLOWED, NOT_ALLOWED])
        _listener(OUTSIDE, OUTSIDE_IP, [ALLOWED_BUT_DENIED])
        # Copied in rather than bind-mounted: the Docker daemon may not see this filesystem
        _docker(
            "create", "--name", SQUID, "--network", NETWORK, "--ip", SQUID_IP,
            "--entrypoint", "squid", IMAGE, "-N", "-f", "/tmp/squid.conf",
        )  # fmt: skip
        _docker("cp", str(out), f"{SQUID}:/tmp/squid.conf")
        _docker("start", SQUID)
        for _ in range(60):
            if _status(f"http://{ALLOWED}/") == 200:
                break
            time.sleep(0.5)
        yield
    finally:
        _cleanup()


PROBE = """
import sys, urllib.request, urllib.error
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": "http://127.0.0.1:3128"}))
try:
    print(opener.open(sys.argv[1], timeout=10).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print(0)
"""


def _status(url: str) -> int:
    """The status Squid answers `url` with, asked from inside the Squid container."""
    result = _docker("exec", SQUID, "python3", "-c", PROBE, url, check=False)
    try:
        return int(result.stdout.strip())
    except ValueError:
        return 0


def describe_a_real_squid_with_the_generated_destination_rules():
    def an_allowed_name_in_the_allowed_range_passes(squid):
        assert _status(f"http://{ALLOWED}/") == 200

    def a_name_outside_the_allowlist_in_the_allowed_range_is_refused(squid):
        # #557: this answered 200
        assert _status(f"http://{NOT_ALLOWED}/") == 403

    def an_address_literal_in_the_allowed_range_is_refused(squid):
        # #557: this answered 200 too
        assert _status(f"http://{INSIDE_IP}/") == 403

    def an_allowed_name_resolving_into_a_denied_range_is_refused(squid):
        # #178: an allowed name is not an allowed destination
        assert _status(f"http://{ALLOWED_BUT_DENIED}/") == 403
