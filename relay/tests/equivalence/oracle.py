"""The Python gateway as the oracle of the equivalence harness (relay/tests/equivalence/).

Run by the harness, from the repository root:

    uv run --frozen python relay/tests/equivalence/oracle.py REQUEST.json ANSWER.json

The request is {"kind": ..., "cases": [...]}; the answer is {"kind": ..., "python": {...},
"answers": [{"id": ..., ...}]}, one per case, in the shape the Rust side builds in
relay/tests/equivalence/<kind>.rs. Every answer comes from the gateway's own code (src/), called
the way the gateway calls it; nothing here re-decides anything.

The answer is written to a file rather than stdout because the gateway logs to stdout.

Lives with the tests and goes with the rest of the Python in 0.3.0-alpha.7. Not in the image
(the Dockerfile copies relay/src only).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import types
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

import pydantic  # noqa: E402
import yaml  # noqa: E402
from dnslib import DNSRecord  # noqa: E402

import src.dns_server as dns_server  # noqa: E402
import src.orchestrator as orchestrator  # noqa: E402
import src.proxy_manager as proxy_manager  # noqa: E402
from src.config import Config, relay_fingerprint  # noqa: E402

ENV_KEYS = ("SEKIMORE_UPSTREAM_PROXY_USERNAME", "SEKIMORE_UPSTREAM_PROXY_PASSWORD")


def _quiet(*_args: Any, **_kwargs: Any) -> None:
    pass


# The gateway's log lines are not the subject, and they go to stdout
orchestrator.log_system_event = _quiet  # type: ignore[assignment]
proxy_manager.log_system_event = _quiet  # type: ignore[assignment]


def typed(v: Any) -> Any:
    """A value from yaml.safe_load, with its Python type kept (an int is not a float or a str)."""
    import datetime

    if v is None:
        return {"none": None}
    if isinstance(v, bool):
        return {"bool": v}
    if isinstance(v, int):
        return {"int": str(v)}
    if isinstance(v, float):
        return {"float": repr(v)}
    if isinstance(v, str):
        return {"str": v}
    if isinstance(v, datetime.datetime):
        return {"datetime": str(v)}
    if isinstance(v, datetime.date):
        return {"date": str(v)}
    if isinstance(v, list):
        return {"list": [typed(x) for x in v]}
    if isinstance(v, dict):
        return {"dict": [[typed(k), typed(x)] for k, x in v.items()]}
    return {"other": type(v).__name__}


def json_safe(v: Any) -> Any:
    """An int beyond i64 as a string, as the Rust side writes it (JSON numbers lose them)."""
    if isinstance(v, bool):
        return v
    if isinstance(v, int) and not -(2**63) <= v < 2**63:
        return str(v)
    if isinstance(v, list):
        return [json_safe(x) for x in v]
    if isinstance(v, dict):
        return {k: json_safe(x) for k, x in v.items()}
    return v


MODEL_RULES = (
    ("https-relay needs at least one git-relay", "https_relay_needs_git_relay"),
    ("would both listen on ssh port", "duplicate_ssh_port"),
    ("not covered by allow_domains", "relayed_not_allowed"),
    ("proxy.direct_egress", "direct_egress_needs_upstream"),
)


def refusal(e: pydantic.ValidationError) -> dict[str, Any]:
    errors = e.errors()
    if any(err["loc"] == () for err in errors):
        msg = str(e)
        rule = next((r for text, r in MODEL_RULES if text in msg), "unknown")
        return {"stage": "model", "rule": rule}
    locs = sorted(".".join(str(p) for p in err["loc"]) for err in errors)
    return {"stage": "fields", "locs": locs}


def load_staged(path: Path) -> tuple[Config | None, dict[str, Any] | None]:
    """`Config.from_yaml`, one stage at a time, so a refusal can say which stage refused.

    The stages are the lines of `from_yaml` (src/config.py), calling the same functions. The
    caller checks the outcome against `from_yaml` itself, so this cannot drift from it unnoticed.
    """
    try:
        with open(path, encoding="utf-8") as f:
            data: Any = yaml.safe_load(f)
    except (yaml.YAMLError, UnicodeDecodeError, ValueError):
        return None, {"stage": "yaml"}
    if data is None:
        data = {}
    try:
        data.pop("relay_fingerprint", None)
    except (AttributeError, TypeError):
        return None, {"stage": "not_a_mapping"}
    try:
        fingerprint = relay_fingerprint(data)
    except (TypeError, ValueError):
        return None, {"stage": "fingerprint"}
    try:
        return Config(**data, relay_fingerprint=fingerprint), None
    except pydantic.ValidationError as e:
        return None, refusal(e)
    except TypeError:
        return None, {"stage": "non_string_key"}


def settings_of(cfg: Config) -> dict[str, Any]:
    p, n, r = cfg.proxy, cfg.network, cfg.relay
    return {
        "name": cfg.name,
        "description": cfg.description,
        "allow_domains": cfg.allow_domains,
        "block_domains": cfg.block_domains,
        "ignore_domains": cfg.ignore_domains,
        "allow_ips": cfg.allow_ips,
        "block_ips": cfg.block_ips,
        "resolve_deny_cidrs": cfg.resolve_deny_cidrs,
        "resolve_allow_cidrs": cfg.resolve_allow_cidrs,
        "proxy": {
            "enabled": p.enabled,
            "port": p.port,
            "cache_enabled": p.cache_enabled,
            "cache_size_mb": p.cache_size_mb,
            "upstream_proxy": p.upstream_proxy,
            "upstream_proxy_tls": p.upstream_proxy_tls,
            "upstream_proxy_username": p.upstream_proxy_username,
            "upstream_proxy_password": p.upstream_proxy_password,
            "direct_egress": p.direct_egress,
            "no_proxy": p.no_proxy,
        },
        "network": {
            "lan_subnets": n.lan_subnets,
            "allowed_ports": n.allowed_ports,
            "host_enforcement": n.host_enforcement,
        },
        "database_path": cfg.database_path,
        "relay_fingerprint": cfg.relay_fingerprint,
        "reload": cfg.reload,
        "domain_handlers": [
            [
                d,
                {
                    "handler": h.handler,
                    "max_upload_bytes": h.max_upload_bytes,
                    "ssh_port": h.ssh_port,
                    "upstream": h.upstream,
                },
            ]
            for d, h in cfg.domain_handlers.items()
        ],
        "relay": {
            "ssh_listen": r.ssh_listen,
            "api_listen": r.api_listen,
            "https_listen": r.https_listen,
            "https": r.https,
        },
        "ui": {"language": cfg.ui.language},
    }


def derived_of(cfg: Config) -> dict[str, Any]:
    return {
        "git_relay_ssh_ports": [[d, p] for d, p in cfg.git_relay_ssh_ports().items()],
        "git_relay_domains": cfg.git_relay_domains(),
        "https_relay_domains": cfg.https_relay_domains(),
        "relay_domains": cfg.relay_domains(),
        "proxy_denied_domains": cfg.proxy_denied_domains(),
        "proxy_allow_domains": cfg.proxy_allow_domains(),
        "has_git_relay": cfg.has_git_relay(),
        "relay_input_ports": cfg.relay_input_ports(),
        "reload_window_seconds": cfg.reload_window_seconds(),
        "reload_is_windowed": cfg.reload_is_windowed(),
        "normalized_no_proxy": cfg.proxy.normalized_no_proxy(),
        "uses_upstream": cfg.proxy.uses_upstream(),
        "direct_egress_denied": cfg.proxy.direct_egress_denied(),
    }


class _Firewall:
    """Stands in for FirewallManager: records what DNS asks it to admit."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def setup_domain(self, domain: str, _ips: list[str]) -> None:
        self.calls.append(domain)


# The log line each branch of DNSServer.handle_query writes, and the decision it stands for
DNS_BRANCHES = {
    "DNS query blocked (blocklist)": "block",
    "DNS query ignored": "ignore",
    "DNS query denied (domain_handlers: deny)": "deny",
    "DNS query redirected to git-relay (returning gateway IP)": "gateway",
    "DNS query blocked (not in allowlist)": "not_allowed",
    "Firewall rule dynamically added": "resolve+admit",
    "Firewall rule skipped (the relay answers for it)": "resolve",
    "Firewall rule skipped (direct egress denied)": "resolve",
}


def dns_server_for(cfg: Config, firewall: Any) -> dns_server.DNSServer:
    """A `DNSServer` built as the orchestrator builds it (src/orchestrator.py:809-822)."""
    server = dns_server.DNSServer(
        upstream_dns="127.0.0.11",
        port=53,
        blocked_domains=set(cfg.block_domains),
        allowed_domains=cfg.allow_domains,
        db_path=":memory:",
        firewall_manager=firewall,
        lan_subnets=["10.100.0.0/16"],
        ignored_domains=cfg.ignore_domains,
        domain_handlers=orchestrator._domain_handlers_of(cfg),
        resolve_deny_cidrs=cfg.resolve_deny_cidrs,
        resolve_allow_cidrs=cfg.resolve_allow_cidrs,
        direct_egress_denied=cfg.proxy.direct_egress_denied(),
        cache_enabled=False,
    )
    server.gateway_hostname = None
    return server


def decisions_of(cfg: Config, probes: list[str]) -> dict[str, list[str]]:
    """Each probe through the real `DNSServer.handle_query`, built as the orchestrator builds it
    (src/orchestrator.py:809-822), from a client in dev and from the gateway itself.

    Only the upstream lookup and the query log are stubbed; the branch taken is read from the
    log line it writes.
    """
    events: list[str] = []
    dns_server.log_system_event = lambda msg, **_kw: events.append(msg)  # type: ignore[assignment]
    firewall = _Firewall()
    server = dns_server_for(cfg, firewall)
    server.gateway_ip = "10.100.0.2"

    async def record_query(**_kw: Any) -> None:
        pass

    async def resolve(_domain: str, _qtype: str, **_kw: Any) -> tuple[list[str], int]:
        return (["93.184.216.34"], 300)

    server.mapping.record_query = record_query  # type: ignore[method-assign]
    server._resolve_domain = resolve  # type: ignore[method-assign]

    loop = asyncio.new_event_loop()
    out: dict[str, list[str]] = {}
    try:
        for name in probes:
            row = []
            for client in ("10.100.0.5", "127.0.0.1"):
                events.clear()
                firewall.calls.clear()
                packet = DNSRecord.question(name, "A").pack()
                loop.run_until_complete(server.handle_query(packet, (client, 5353)))
                found = [DNS_BRANCHES[e] for e in events if e in DNS_BRANCHES]
                row.append(found[0] if len(found) == 1 else f"unclassified: {events}")
            out[name] = row
    finally:
        loop.close()
    return out


def rules_of(cfg: Config, probes: list[str]) -> dict[str, Any]:
    stub = types.SimpleNamespace(config=cfg)
    stub._is_relayed = types.MethodType(orchestrator.SecurityGatewayOrchestrator._is_relayed, stub)
    # _seed_allow_list resolves nothing with direct egress denied (src/orchestrator.py)
    seeds = (
        []
        if cfg.proxy.direct_egress_denied()
        else orchestrator.SecurityGatewayOrchestrator._domains_to_seed(stub)  # type: ignore[arg-type]
    )
    pm = proxy_manager.ProxyManager
    allow_acl = pm._generate_domain_acls(None, cfg.proxy_allow_domains())  # type: ignore[arg-type]
    deny_acl, _ = pm._generate_relayed_denial(None, cfg.proxy_denied_domains())  # type: ignore[arg-type]
    return {
        "decide": decisions_of(cfg, probes),
        "seed_candidates": seeds,
        "squid_allow": [
            line.removeprefix("acl allowed_domains dstdomain ")
            for line in allow_acl.split("\n")
            if line
        ],
        "squid_deny": [
            line.removeprefix("acl relayed_domains dstdomain ")
            for line in deny_acl.split("\n")
            if line
        ],
    }


def config_case(case: dict[str, Any]) -> dict[str, Any]:
    for key in ENV_KEYS:
        os.environ.pop(key, None)
    os.environ.update(case.get("env", {}))
    path = Path(case["path"])

    try:
        with open(path, encoding="utf-8") as f:
            raw: Any = typed(yaml.safe_load(f))
    except Exception:  # noqa: BLE001 - any failure is "PyYAML did not load it"
        raw = {"error": None}

    cfg, refused = load_staged(path)
    # the staged load and from_yaml must agree
    try:
        real: Config | None = Config.from_yaml(path)
    except Exception:  # noqa: BLE001
        real = None
    if (real is None) != (cfg is None) or (
        real is not None and cfg is not None and real.model_dump() != cfg.model_dump()
    ):
        raise SystemExit(f"{case['id']}: the staged load disagrees with Config.from_yaml")

    answer: dict[str, Any] = {"id": case["id"], "raw": raw}
    if cfg is None:
        answer["refused"] = refused
    else:
        answer["accepted"] = json_safe(
            {
                "settings": settings_of(cfg),
                "derived": derived_of(cfg),
                "rules": rules_of(cfg, case.get("probes", [])),
            }
        )
    return answer


def reload_state_case(case: dict[str, Any]) -> dict[str, Any]:
    """The orchestrator's ReloadWindow reading a state file: what the running gateway would do."""
    import base64
    import tempfile

    logged: list[str] = []

    def capture(_component: Any, msg: str, **_kw: Any) -> None:
        logged.append(msg)

    saved = orchestrator.log_error
    orchestrator.log_error = capture  # type: ignore[assignment]
    try:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "reload-window.json"
            if case.get("state_b64") is not None:
                path.write_bytes(base64.b64decode(case["state_b64"]))
            try:
                w = orchestrator.ReloadWindow(case["mode"], case["window"], path)
                answer: dict[str, Any] = {
                    "is_open": w.is_open(),
                    "describe": w.describe(),
                    "seconds_left": None if w.seconds_left() is None else str(w.seconds_left()),
                }
            except Exception:  # noqa: BLE001
                answer = {"raised": True}
    finally:
        orchestrator.log_error = saved  # type: ignore[assignment]
    return {
        "id": case["id"],
        **answer,
        "logged": [m.split(": ")[0] for m in logged],
        "now": time.time(),
    }


FAKE = ROOT / "relay/tests/fixtures/firewall/fake-netfilter"
FAKE_NAMES = ("iptables-legacy", "ipset", "nsenter", "docker", "ip", "fake-control")


def _fake_log(fake_dir: Path) -> list[list[str]]:
    path = fake_dir / "log"
    if not path.exists():
        return []
    return [line.split("\x1f") for line in path.read_text(encoding="utf-8").splitlines()]


def firewall_case(case: dict[str, Any]) -> dict[str, Any]:
    """A config and a script of calls, run by the real FirewallManager, StaticIPManager and
    HostEnforcement (src/firewall.py, src/ip_manager.py, src/host_enforcement.py) against the
    recording fake of their binaries (relay/tests/fixtures/firewall/fake-netfilter), first on
    PATH. The reload's withdrawal is the orchestrator's own `_withdraw_refused_admissions`,
    asking a DNSServer built from the config, given what a reload hands it (`_apply_to_dns`).

    Only `host_netns_reachable` is answered by the case (nothing here runs with `pid: host`), and
    `watch` runs one turn (its sleep returns once, then cancels it).
    """
    import subprocess
    import tempfile

    import src.firewall as firewall
    import src.host_enforcement as host_enforcement
    import src.ip_manager as ip_manager

    for module in (firewall, ip_manager, host_enforcement, orchestrator):
        module.log_system_event = _quiet  # type: ignore[attr-defined]
        module.log_error = _quiet  # type: ignore[attr-defined]

    saved_path = os.environ.get("PATH", "")
    saved_reachable = host_enforcement.HostEnforcement.host_netns_reachable
    saved_asyncio = host_enforcement.asyncio
    with tempfile.TemporaryDirectory() as tmp:
        bin_dir, fake_dir = Path(tmp) / "bin", Path(tmp) / "state"
        bin_dir.mkdir()
        for name in FAKE_NAMES:
            (bin_dir / name).symlink_to(FAKE)
        os.environ["PATH"] = f"{bin_dir}:{saved_path}"
        os.environ["SEKIMORE_FAKE_DIR"] = str(fake_dir)
        try:
            cfg = Config.from_yaml(ROOT / case["config"])
            fw = firewall.FirewallManager(
                wan_interface="eth0",
                lan_interface="eth1",
                relay_ports=orchestrator._relay_ports_of(cfg),
                allowed_ports=orchestrator._allowed_ports_of(cfg),
            )
            ipm = ip_manager.StaticIPManager()
            server = dns_server_for(cfg, fw)
            stub = types.SimpleNamespace(firewall=fw, dns_server=server)
            he: host_enforcement.HostEnforcement | None = None
            reachable = [True]
            host_enforcement.HostEnforcement.host_netns_reachable = staticmethod(  # type: ignore[method-assign]
                lambda: reachable[0]
            )

            def host() -> host_enforcement.HostEnforcement:
                nonlocal he
                if he is None:
                    he = host_enforcement.HostEnforcement("proj", "internal-net")
                return he

            def one_turn() -> None:
                turns = [0]

                async def sleep(_interval: float) -> None:
                    turns[0] += 1
                    if turns[0] > 1:
                        raise asyncio.CancelledError

                host_enforcement.asyncio = types.SimpleNamespace(  # type: ignore[assignment]
                    sleep=sleep, to_thread=asyncio.to_thread, CancelledError=asyncio.CancelledError
                )
                try:
                    asyncio.run(host().watch())
                except asyncio.CancelledError:
                    pass
                finally:
                    host_enforcement.asyncio = saved_asyncio

            steps = []
            for step in case["steps"]:
                op = step["op"]
                before = len(_fake_log(fake_dir))
                returned: Any = None
                try:
                    if op == "initialize":
                        returned = fw.initialize_firewall()
                    elif op == "static_ips":
                        returned = ipm.setup_static_ips(cfg.allow_ips, cfg.block_ips)
                    elif op == "static_ip_rules":
                        returned = fw.setup_static_ip_rules(
                            ipm.allow_ipset_name, ipm.block_ipset_name
                        )
                    elif op == "block_logging":
                        returned = fw.enable_block_logging()
                    elif op == "setup_domain":
                        returned = fw.setup_domain(step["domain"], step["ips"])
                    elif op == "remove_domain":
                        returned = fw.remove_domain(step["domain"])
                    elif op == "tracked":
                        returned = fw.tracked_domains()
                    elif op == "reload":
                        # what reload_config hands the DNS server (src/orchestrator.py)
                        cfg, _ = orchestrator._keep_restart_values(
                            cfg, Config.from_yaml(ROOT / step["config"])
                        )
                        orchestrator.SecurityGatewayOrchestrator._apply_to_dns(
                            stub,  # type: ignore[arg-type]
                            cfg,
                        )
                    elif op == "withdraw":
                        orchestrator.SecurityGatewayOrchestrator._withdraw_refused_admissions(
                            stub  # type: ignore[arg-type]
                        )
                    elif op == "cleanup":
                        # the orchestrator's order (src/orchestrator.py cleanup)
                        fw.cleanup()
                        ipm.cleanup()
                    elif op == "fake":
                        subprocess.run(["fake-control", *step["args"]], check=True)
                    elif op == "host_apply":
                        reachable[0] = step.get("reachable", True)
                        returned = host().apply()
                    elif op == "host_verify":
                        returned = host().verify()
                    elif op == "host_watch":
                        one_turn()
                    else:
                        raise SystemExit(f"{case['name']}: unknown step {op}")
                except (ValueError, TypeError, AttributeError, IndexError):
                    returned = {"raised": True}
                steps.append(
                    {"op": op, "returned": returned, "commands": _fake_log(fake_dir)[before:]}
                )
            dump = subprocess.run(
                ["fake-control", "dump"], check=True, capture_output=True, text=True
            ).stdout
        finally:
            os.environ["PATH"] = saved_path
            os.environ.pop("SEKIMORE_FAKE_DIR", None)
            host_enforcement.HostEnforcement.host_netns_reachable = saved_reachable  # type: ignore[method-assign]
    return {"id": case["id"], "steps": steps, "state": dump.splitlines()}


def _dns_rows(db_path: Path, after: int) -> tuple[list[list[Any]], int]:
    import sqlite3

    if not db_path.exists():
        return [], after
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT rowid, timestamp, client_ip, query_domain, response_ips, ttl, query_type,"
            " status FROM dns_queries WHERE rowid > ? ORDER BY rowid",
            (after,),
        ).fetchall()
    except sqlite3.OperationalError:
        return [], after
    finally:
        conn.close()
    last = rows[-1][0] if rows else after
    return [list(r[1:]) for r in rows], last


def _dns_tail(db_path: Path) -> dict[str, Any]:
    import sqlite3

    conn = sqlite3.connect(db_path)
    try:
        schema = [
            r[0]
            for r in conn.execute(
                "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name"
            )
        ]
        try:
            row = conn.execute(
                "SELECT id, timestamp, size, hits, misses, hit_rate FROM cache_stats"
            ).fetchone()
        except sqlite3.OperationalError:
            row = None
    finally:
        conn.close()
    return {"schema": schema, "cache_stats_row": list(row) if row else None}


def dns_case(case: dict[str, Any]) -> dict[str, Any]:
    """A config, upstream answers and a script of queries, run by the real DNSServer
    (src/dns_server.py), built as the orchestrator builds it (src/orchestrator.py:807-820).

    Stubbed where the server's own code ends: `socket.getaddrinfo` answers from the case's
    table (so the de-duplication, the address filter and the cache run for real), `time.time()`
    is a clock the case moves, and the firewall is a recorder. A `refresh` is one turn of
    `_cache_refresh_worker` (its sleep returns once, then cancels it). A `reload` hands the server
    what `reload_config` hands it (`_keep_restart_values`, then `_apply_to_dns`). A `transport` case starts the server with `start()` on
    127.0.0.1 (the bind address detection answering that) and sends bytes over sockets.
    """
    import socket
    import tempfile
    import threading

    events: list[list[Any]] = []

    def fields(kw: dict[str, Any]) -> dict[str, str]:
        out = {}
        for k, v in kw.items():
            out[k] = ",".join(v) if isinstance(v, list) else str(v)
        return out

    def system_event(msg: str, **kw: Any) -> None:
        events.append(["info", msg, fields(kw)])

    def error(_component: Any, msg: str, **kw: Any) -> None:
        events.append(["error", msg, fields(kw)])

    def firewall_action(**kw: Any) -> None:
        # the line and the fields src/logger.py writes
        msg = f"❌ {kw['action']}: {kw['src_ip']} → "
        if kw.get("domain"):
            msg += f"{kw['domain']} ({kw['dst_ip']}:{kw['dst_port']})"
        else:
            msg += f"{kw['dst_ip']}:{kw['dst_port']}"
        data = {k: kw[k] for k in ("action", "src_ip", "dst_ip", "dst_port")}
        data.update({k: kw[k] for k in ("domain", "reason") if kw.get(k)})
        events.append(["warning", msg, fields(data)])

    def dns_query(**kw: Any) -> None:
        events.append(["info", "DNS query", fields({**kw, "status": kw.get("status", "allowed")})])

    now = [float(case["t0"])]
    saved = {
        name: getattr(dns_server, name)
        for name in ("log_system_event", "log_error", "log_firewall_action", "log_dns_query")
    }
    saved_time, saved_asyncio = dns_server.time, dns_server.asyncio
    saved_gai = socket.getaddrinfo
    saved_hostname = os.environ.get("HOSTNAME")
    dns_server.log_system_event = system_event  # type: ignore[assignment]
    dns_server.log_error = error  # type: ignore[assignment]
    dns_server.log_firewall_action = firewall_action  # type: ignore[assignment]
    dns_server.log_dns_query = dns_query  # type: ignore[assignment]
    dns_server.time = types.SimpleNamespace(time=lambda: now[0])  # type: ignore[assignment]

    table: dict[str, Any] = dict(case.get("upstream", {}))
    lookups: list[str] = []
    delay = [0.0]

    def getaddrinfo(host: Any, port: Any, family: int = 0, type: int = 0, *a: Any) -> Any:
        if port is not None:
            # not the DNS server's lookup (it asks with no port): the harness's own sockets
            return saved_gai(host, port, family, type, *a)
        key = f"{host} {'A' if family == socket.AF_INET else 'AAAA'}"
        lookups.append(key)
        if delay[0]:
            time.sleep(delay[0])
        ips = table.get(key)
        if not isinstance(ips, list):
            raise socket.gaierror(-2, "Name or service not known")
        return [(family, type, 6, "", (ip, 0)) for ip in ips]

    socket.getaddrinfo = getaddrinfo  # type: ignore[assignment]

    class Firewall:
        def __init__(self) -> None:
            self.calls: list[list[Any]] = []

        def setup_domain(self, domain: str, ips: list[str]) -> bool:
            self.calls.append([domain, list(ips)])
            return True

    fw = Firewall()
    loop = asyncio.new_event_loop()
    server_thread: threading.Thread | None = None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.yml"
            cfg_path.write_text(case["config"], encoding="utf-8")
            cfg = Config.from_yaml(cfg_path)
            db_path = Path(tmp) / "gw.db"
            gateway = case.get("gateway", {})
            server = dns_server.DNSServer(
                upstream_dns="127.0.0.11",
                port=53,
                blocked_domains=set(cfg.block_domains),
                allowed_domains=cfg.allow_domains,
                db_path=str(db_path),
                firewall_manager=fw,  # type: ignore[arg-type]
                lan_subnets=case.get("lan_subnets", ["10.100.0.0/16"]),
                ignored_domains=cfg.ignore_domains,
                domain_handlers=orchestrator._domain_handlers_of(cfg),
                resolve_deny_cidrs=cfg.resolve_deny_cidrs,
                resolve_allow_cidrs=cfg.resolve_allow_cidrs,
                direct_egress_denied=cfg.proxy.direct_egress_denied(),
                cache_enabled=case.get("cache", True),
            )
            server_loop: asyncio.AbstractEventLoop | None = None
            port = 0
            if case.get("transport"):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.bind(("127.0.0.1", 0))
                    port = probe.getsockname()[1]
                server.port = port
                server._detect_dns_bind_ip = lambda: "127.0.0.1"  # type: ignore[method-assign]
                os.environ["HOSTNAME"] = gateway.get("hostname") or "sekimore-gw"
                server_loop = asyncio.new_event_loop()
                sl = server_loop

                def serve() -> None:
                    import contextlib

                    # start() returns or raises once it is stopped
                    with contextlib.suppress(Exception):
                        sl.run_until_complete(server.start())

                server_thread = threading.Thread(target=serve, daemon=True)
                server_thread.start()
                deadline = time.monotonic() + 10
                while True:
                    try:
                        socket.create_connection(("127.0.0.1", port), timeout=1).close()
                        break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(0.05)
                time.sleep(0.1)
            else:
                loop.run_until_complete(server.mapping.init_db())
                server.gateway_hostname = gateway.get("hostname")
                server.gateway_ip = gateway.get("ip")
            init_events = list(events)
            events.clear()

            def ask(data: str, client: str) -> str | None:
                try:
                    return loop.run_until_complete(  # type: ignore[no-any-return]
                        server.handle_query(bytes.fromhex(data), (client, 5353))
                    ).hex()
                except Exception:  # noqa: BLE001 - no answer
                    return None

            def one_turn() -> None:
                turns = [0]

                async def sleep(_interval: float) -> None:
                    turns[0] += 1
                    if turns[0] > 1:
                        raise asyncio.CancelledError

                dns_server.asyncio = types.SimpleNamespace(  # type: ignore[assignment]
                    sleep=sleep, CancelledError=asyncio.CancelledError
                )
                server.running = True
                try:
                    loop.run_until_complete(server._cache_refresh_worker())
                finally:
                    dns_server.asyncio = saved_asyncio
                    server.running = False

            def udp(data: str) -> str | None:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.bind(("127.0.0.1", 0))
                    s.settimeout(0.5)
                    s.sendto(bytes.fromhex(data), ("127.0.0.1", port))
                    try:
                        return s.recvfrom(65535)[0].hex()
                    except TimeoutError:
                        return None

            def tcp(data: str) -> Any:
                with socket.create_connection(("127.0.0.1", port)) as s:
                    s.settimeout(2)
                    s.sendall(bytes.fromhex(data))
                    out = b""
                    try:
                        while chunk := s.recv(65535):
                            out += chunk
                    except TimeoutError:
                        return {"timeout": out.hex()}
                    except ConnectionResetError:
                        return {"reset": True}
                    return out.hex()

            steps = []
            last_row = 0
            for step in case["steps"]:
                op = step["op"]
                calls_before, lookups_before = len(fw.calls), len(lookups)
                out: dict[str, Any] = {"op": op}
                if op in ("query", "raw"):
                    out["reply"] = ask(step["data"], step.get("from", "10.100.0.5"))
                elif op == "concurrent":
                    delay[0] = step.get("delay", 0.0)

                    async def together(qs: list[dict[str, Any]]) -> list[Any]:
                        return await asyncio.gather(
                            *(
                                server.handle_query(
                                    bytes.fromhex(q["data"]), (q.get("from", "10.100.0.5"), 5353)
                                )
                                for q in qs
                            ),
                            return_exceptions=True,
                        )

                    replies = loop.run_until_complete(together(step["queries"]))
                    delay[0] = 0.0
                    out["replies"] = [
                        r.hex() if isinstance(r, (bytes, bytearray)) else None for r in replies
                    ]
                elif op == "time":
                    now[0] += step["advance"]
                elif op == "refresh":
                    one_turn()
                elif op == "reload":
                    new_path = Path(tmp) / "reloaded.yml"
                    new_path.write_text(step["config"], encoding="utf-8")
                    # what reload_config hands the DNS server (src/orchestrator.py)
                    cfg, _ = orchestrator._keep_restart_values(cfg, Config.from_yaml(new_path))
                    orchestrator.SecurityGatewayOrchestrator._apply_to_dns(
                        types.SimpleNamespace(dns_server=server),  # type: ignore[arg-type]
                        cfg,
                    )
                elif op == "upstream":
                    table.update(step["set"])
                elif op == "udp":
                    out["reply"] = udp(step["data"])
                elif op == "tcp":
                    out["received"] = tcp(step["data"])
                else:
                    raise SystemExit(f"{case['name']}: unknown step {op}")
                if case.get("transport"):
                    time.sleep(0.05)
                rows, last_row = _dns_rows(db_path, last_row)
                out["firewall"] = fw.calls[calls_before:]
                out["upstream"] = lookups[lookups_before:]
                out["rows"] = rows
                out["events"] = list(events)
                events.clear()
                steps.append(out)

            if server_loop is not None and server_thread is not None:
                server.running = False
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(b"\0", ("127.0.0.1", port))
                server_thread.join(timeout=5)
                server_loop.run_until_complete(server.stop())
                server_loop.close()
            else:
                loop.run_until_complete(server.mapping.close())
            stats = server.get_cache_stats()
            tail = _dns_tail(db_path)
    finally:
        loop.close()
        for name, fn in saved.items():
            setattr(dns_server, name, fn)
        dns_server.time = saved_time  # type: ignore[assignment]
        dns_server.asyncio = saved_asyncio
        socket.getaddrinfo = saved_gai  # type: ignore[assignment]
        if saved_hostname is None:
            os.environ.pop("HOSTNAME", None)
        else:
            os.environ["HOSTNAME"] = saved_hostname
    return {
        "id": case["id"],
        "init_events": init_events,
        "steps": steps,
        "cache_stats": (
            None if stats is None else {k: stats[k] for k in ("size", "hits", "misses", "hit_rate")}
        ),
        **tail,
    }


# One entry per kind of comparison. Later steps add theirs here ("squid"),
# each answering in the shape its relay/tests/equivalence/<kind>.rs builds.
#
# "webui" was here until the Python Web UI was removed (0.3.0-alpha.4), "followers" and "maint"
# until the Python log followers and maint were (0.3.0-alpha.5): their records,
# relay/tests/fixtures/oracle/{webui,followers,maint}.json, were made at the commits named in
# CONTRIBUTING.md and are the only oracles of those comparisons now. "reload_state" stays: the
# orchestrator that reads the reload window's state file is still Python.
KINDS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "config": config_case,
    "reload_state": reload_state_case,
    "firewall": firewall_case,
    "dns": dns_case,
}


def main() -> None:
    request_path, answer_path = sys.argv[1], sys.argv[2]
    request = json.loads(Path(request_path).read_text(encoding="utf-8"))
    handler = KINDS[request["kind"]]
    answer = {
        "kind": request["kind"],
        "python": {
            "version": sys.version.split()[0],
            "pydantic": pydantic.VERSION,
            "pyyaml": yaml.__version__,
        },
        "answers": [handler(case) for case in request["cases"]],
    }
    Path(answer_path).write_text(json.dumps(answer, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
