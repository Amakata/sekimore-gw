"""#533: the hold (#275) follows where the upstream proxy credential lives, not how it is spelt.

Each case runs the real orchestrator against a real unix socket that answers the way the relay's
control socket does (`relay/src/store/control.rs`), so what is tested is the decision the
gateway makes from the store's answers, not attributes set by hand.
"""

import json
import socket
import threading
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from src import secret_store
from src.orchestrator import SecurityGatewayOrchestrator

LOCKED = object()
TEMPLATE = Path(__file__).parents[2] / "config/squid/squid.conf.template"


class StoreSocket:
    """A control socket answering every `get` from `values`, or "locked" for all of them."""

    def __init__(self, path, values):
        self.path = path
        self.values = values
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(path))
        self._sock.listen(8)
        threading.Thread(target=self._serve, daemon=True).start()

    def _answer(self, request):
        if self.values is LOCKED:
            return {"ok": False, "message": "the store is locked", "code": "locked"}
        if request.get("op") == "status":
            return {"ok": True, "message": "unlocked"}
        value = self.values.get((request.get("namespace"), request.get("name")))
        if value is None:
            return {"ok": False, "message": "no such secret", "code": "not_found"}
        return {"ok": True, "message": "ok", "data": value}

    def _serve(self):
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            with conn:
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                reply = self._answer(json.loads(buf.split(b"\n", 1)[0]))
                conn.sendall(json.dumps(reply).encode() + b"\n")

    def close(self):
        self._sock.close()


# A field's three spellings: a literal value (readable from dev), a `{key}` naming a value in
# the store, and absent
FIELDS = {
    "user": {"literal": "alice", "reference": "{corp_user}", "empty": None},
    "password": {"literal": "config-pw", "reference": "{corp_pass}", "empty": None},
}
STORED = ("stored-user", "stored-pw")


def _config(tmp_path, user, password):
    proxy = "proxy:\n  enabled: true\n  upstream_proxy: proxy.example.com:8080\n"
    if user is not None:
        proxy += f"  upstream_proxy_username: {json.dumps(user)}\n"
    if password is not None:
        proxy += f"  upstream_proxy_password: {json.dumps(password)}\n"
    path = tmp_path / "config.yml"
    path.write_text(
        "allow_domains:\n  - github.com\n"
        "domain_handlers:\n  github.com:\n    handler: git-relay\n"
        + proxy
        + "network:\n  lan_subnets: []\n"
        + f"database_path: {tmp_path / 'test.db'}\n"
        + "relay:\n  project:\n    name: t\n    repos:\n      - name: Org/Repo\n"
        + "        mode: read-write\n"
    )
    return path


@pytest.fixture
def store(tmp_path, monkeypatch):
    """Point the gateway at a socket of the test's making; `store(values)` starts it."""
    monkeypatch.delenv("SEKIMORE_UPSTREAM_PROXY_USERNAME", raising=False)
    monkeypatch.delenv("SEKIMORE_UPSTREAM_PROXY_PASSWORD", raising=False)
    path = tmp_path / "control.sock"
    made = []
    # The default is bound when the module is imported, so it is the default that is swapped
    monkeypatch.setattr(secret_store.read_proxy_credential, "__defaults__", (str(path),))

    def start(values):
        if values is not None:  # None: nothing listens, as before the relay binds
            made.append(StoreSocket(path, values))

    yield start
    for s in made:
        s.close()


def _start(config_path, tmp_path):
    with patch("subprocess.run") as run:
        run.return_value = Mock(returncode=0, stdout="", stderr="")
        orch = SecurityGatewayOrchestrator(config_path=config_path)
    pm = orch.proxy_manager
    assert pm is not None
    # Squid's files go under the test's directory, should a check rewrite them
    pm.output_path = tmp_path / "squid.conf"
    pm.error_template_dir = tmp_path / "errors"
    return orch


def _check(orch):
    with patch("subprocess.run") as run:
        run.return_value = Mock(returncode=0, stdout="", stderr="")
        orch._proxy_credential_tick()


def _login(orch):
    pm = orch.proxy_manager
    if pm.upstream_proxy_username and pm.upstream_proxy_password:
        return (pm.upstream_proxy_username, pm.upstream_proxy_password)
    return None


def _said(log_error):
    """What a patched `log_error` was told about the upstream proxy credential."""
    return [c for c in log_error.call_args_list if "credential" in str(c.args)]


def _store_values(user_kind, password_kind):
    """The store holding the credential under the keys the config names, or the defaults."""
    ku = "corp_user" if user_kind == "reference" else "proxy_user"
    kp = "corp_pass" if password_kind == "reference" else "proxy_password"
    return {("var", ku): STORED[0], ("var", kp): STORED[1]}


def _expected(user_kind, password_kind, store_kind):
    """(credential Squid presents, hold) — the table in the PR."""
    both_literal = user_kind == password_kind == "literal"
    configured = ("alice", "config-pw") if both_literal else None
    if store_kind == "unlocked with the keys":
        return STORED, False
    if store_kind == "unlocked without them":
        # nothing stored is how an upstream without authentication is configured
        return configured, False
    # locked, or not reachable while a git-relay handler is declared
    return configured, not both_literal


KINDS = ["literal", "reference", "empty"]
STORES = ["unlocked with the keys", "unlocked without them", "locked", "unavailable"]


@pytest.mark.parametrize("store_kind", STORES)
@pytest.mark.parametrize("password_kind", KINDS)
@pytest.mark.parametrize("user_kind", KINDS)
def test_the_hold_follows_where_the_credential_lives(
    tmp_path, store, user_kind, password_kind, store_kind
):
    store(
        {
            "unlocked with the keys": _store_values(user_kind, password_kind),
            "unlocked without them": {},
            "locked": LOCKED,
            "unavailable": None,
        }[store_kind]
    )
    orch = _start(
        _config(tmp_path, FIELDS["user"][user_kind], FIELDS["password"][password_kind]),
        tmp_path,
    )
    credential, hold = _expected(user_kind, password_kind, store_kind)

    assert (_login(orch), orch.proxy_manager.hold_for_store) == (credential, hold), "at start"
    _check(orch)
    assert (_login(orch), orch.proxy_manager.hold_for_store) == (credential, hold), (
        "after a credential check"
    )


def test_referenced_fields_and_a_locked_store_write_the_hold_into_squid(tmp_path, store):
    # The issue's case, down to the file Squid reads: no login= and the 503 rule
    store(LOCKED)
    orch = _start(_config(tmp_path, "{u}", "{p}"), tmp_path)
    orch.proxy_manager.template_path = TEMPLATE
    assert orch.proxy_manager.generate_config(["github.com"])
    text = (tmp_path / "squid.conf").read_text()
    assert "http_access deny sekimore_store_locked" in text
    assert "login=" not in text


def test_an_unusable_stored_credential_holds_from_the_start(tmp_path, store):
    # A user name with a space cannot go into `login=`. Forwarding without it relays the 407
    # the hold exists to stop, and the first few seconds after start are no exception.
    store({("var", "proxy_user"): "al ice", ("var", "proxy_password"): "stored-pw"})
    with patch("src.orchestrator.log_error") as error:
        orch = _start(_config(tmp_path, None, None), tmp_path)
    assert (_login(orch), orch.proxy_manager.hold_for_store) == (None, True), "at start"
    assert len(_said(error)) == 1, "the problem is said at start"
    with patch("src.orchestrator.log_error") as error:
        _check(orch)
    assert (_login(orch), orch.proxy_manager.hold_for_store) == (None, True), "after a check"
    assert _said(error) == [], "and not again on every check"


# #533: a password Squid's `login=` cannot carry as it is. Raw, the space ends the option and
# Squid quotes the rest back ("Ignoring unknown cache_peer option 'pw'"), the newline starts a
# directive of its own, and the trailing backslash joins the next line (`never_direct`) onto it.
SENTINEL_PASSWORD = "SENTINEL pw\nnext#x${service_name} caf\u00e9 50%\\"


def _generate(orch):
    orch.proxy_manager.template_path = TEMPLATE
    assert orch.proxy_manager.generate_config(["github.com"])
    return orch.proxy_manager.output_path.read_text()


def test_a_password_with_a_space_a_newline_or_a_backslash_is_escaped_not_refused(tmp_path, store):
    from urllib.parse import unquote

    store({("var", "proxy_user"): "alice", ("var", "proxy_password"): SENTINEL_PASSWORD})
    orch = _start(_config(tmp_path, None, None), tmp_path)
    assert (_login(orch), orch.proxy_manager.hold_for_store) == (
        ("alice", SENTINEL_PASSWORD),
        False,
    )
    lines = [line for line in _generate(orch).splitlines() if line.startswith("cache_peer ")]
    assert len(lines) == 1
    login = lines[0].split(" login=", 1)[1]
    assert " " not in login, "the option ends at the line's end"
    # What Squid's rfc1738_unescape reads back
    assert unquote(login) == "alice:" + SENTINEL_PASSWORD


def test_a_stored_password_squid_cannot_carry_is_unusable_and_held(tmp_path, store):
    # %00 is the one escape Squid does not decode: it would send the upstream a different password
    store({("var", "proxy_user"): "alice", ("var", "proxy_password"): "SENTINEL\x00pw"})
    with patch("src.orchestrator.log_error") as error:
        orch = _start(_config(tmp_path, None, None), tmp_path)
    assert (_login(orch), orch.proxy_manager.hold_for_store) == (None, True), "at start"
    said = " ".join(str(c.args) for c in _said(error))
    assert "password contains a NUL character" in said
    assert "SENTINEL" not in said
    _check(orch)
    assert (_login(orch), orch.proxy_manager.hold_for_store) == (None, True), "after a check"
    text = _generate(orch)
    assert "login=" not in text
    assert "http_access deny sekimore_store_locked" in text


def test_the_password_reaches_no_log_and_no_file_but_squids_config(tmp_path, store, caplog, capsys):
    import subprocess

    from structlog.testing import capture_logs

    store({("var", "proxy_user"): "alice", ("var", "proxy_password"): SENTINEL_PASSWORD})
    with capture_logs() as records:
        orch = _start(_config(tmp_path, None, None), tmp_path)
        text = _generate(orch)
        peer = next(line for line in text.splitlines() if line.startswith("cache_peer "))
        # Squid quotes the line it chokes on, `login=` and all, and pieces of a broken one
        stderr = (
            f"FATAL: Bungled {orch.proxy_manager.output_path} line 12: {peer}\n"
            f"ERROR: Ignoring unknown cache_peer option 'pw'\n"
            f"unrecognized: '{SENTINEL_PASSWORD}'\n"
        )
        failure = subprocess.CalledProcessError(1, ["squid", "-k", "reconfigure"], "", stderr)
        with patch("subprocess.run", side_effect=failure):
            assert orch.proxy_manager.reload_config() is False
        with patch("subprocess.run", side_effect=failure):
            assert orch.proxy_manager.stop() is False
        with (
            patch("subprocess.run", return_value=Mock(returncode=1, stdout="", stderr=stderr)),
            patch("subprocess.Popen"),
        ):
            orch.proxy_manager.start()
        _check(orch)

    assert any("Failed to reload Squid" in str(r) for r in records), "the log was captured"
    logged = (
        " ".join(str(r) for r in records)
        + " ".join(r.getMessage() for r in caplog.records)
        + "".join(capsys.readouterr())
    )
    assert "SENTINEL" not in logged
    # The one place it is written: Squid's own config, once, escaped
    assert text.count("SENTINEL") == 1
    for path in tmp_path.rglob("*"):
        if path.is_file() and path != orch.proxy_manager.output_path:
            assert b"SENTINEL" not in path.read_bytes(), path
