"""Unit tests for proxy_monitor module."""

import asyncio
import io
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from src.proxy_monitor import MAX_LINE, ProxyMonitor

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def describe_proxy_monitor():
    """ProxyMonitor unit tests."""

    @pytest.mark.asyncio
    async def it_initializes_database(tmp_path):
        """Test init_db creates proxy_logs table."""
        db_path = str(tmp_path / "test_proxy.db")
        monitor = ProxyMonitor(db_path=db_path)

        await monitor.init_db()

        assert monitor.db is not None

        cursor = await monitor.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='proxy_logs'"
        )
        row = await cursor.fetchone()
        assert row is not None
        assert row[0] == "proxy_logs"

        await monitor.db.close()

    @pytest.mark.asyncio
    async def it_records_blocked_access(tmp_path):
        """Test record_access inserts blocked data."""
        db_path = str(tmp_path / "test_proxy.db")
        monitor = ProxyMonitor(db_path=db_path)
        await monitor.init_db()

        timestamp = time.time()
        await monitor.record_access(
            timestamp=timestamp,
            client_ip="192.168.1.100",
            method="CONNECT",
            url="https://blocked.com:443",
            status_code=403,
            squid_result="TCP_DENIED",
            action="blocked",
        )

        cursor = await monitor.db.execute("SELECT * FROM proxy_logs")
        row = await cursor.fetchone()
        assert row is not None
        assert row[1] == "192.168.1.100"
        assert row[2] == "CONNECT"
        assert row[3] == "https://blocked.com:443"
        assert row[4] == 403
        assert row[5] == "TCP_DENIED"
        assert row[6] == "blocked"

        await monitor.db.close()

    @pytest.mark.asyncio
    async def it_records_allowed_access(tmp_path):
        """Test record_access inserts allowed data."""
        db_path = str(tmp_path / "test_proxy.db")
        monitor = ProxyMonitor(db_path=db_path)
        await monitor.init_db()

        timestamp = time.time()
        await monitor.record_access(
            timestamp=timestamp,
            client_ip="192.168.1.100",
            method="GET",
            url="http://example.com/page.html",
            status_code=200,
            squid_result="TCP_MISS",
            action="allowed",
        )

        cursor = await monitor.db.execute("SELECT * FROM proxy_logs")
        row = await cursor.fetchone()
        assert row is not None
        assert row[4] == 200
        assert row[5] == "TCP_MISS"
        assert row[6] == "allowed"

        await monitor.db.close()

    @pytest.mark.asyncio
    async def it_handles_record_when_db_is_none():
        """Test record_access handles None database."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")
        monitor.db = None

        await monitor.record_access(
            timestamp=time.time(),
            client_ip="192.168.1.100",
            method="GET",
            url="http://example.com",
            status_code=403,
            squid_result="TCP_DENIED",
            action="blocked",
        )

    def it_parses_blocked_squid_log_line():
        """Test _parse_squid_log_line parses TCP_DENIED log."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")

        log_line = "1234567890.123 100 192.168.1.5 TCP_DENIED/403 0 CONNECT blocked.com:443 - HIER_NONE/- -"

        result = monitor._parse_squid_log_line(log_line)

        assert result is not None
        assert result["timestamp"] == 1234567890.123
        assert result["client_ip"] == "192.168.1.5"
        assert result["method"] == "CONNECT"
        assert result["url"] == "blocked.com:443"
        assert result["status_code"] == 403
        assert result["squid_result"] == "TCP_DENIED"
        assert result["action"] == "blocked"

    def it_parses_allowed_tcp_miss():
        """Test _parse_squid_log_line parses TCP_MISS (allowed) log."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")

        log_line = "1234567890.456 50 10.0.0.10 TCP_MISS/200 1234 GET http://example.com/page.html - DIRECT/93.184.216.34 text/html"

        result = monitor._parse_squid_log_line(log_line)

        assert result is not None
        assert result["status_code"] == 200
        assert result["squid_result"] == "TCP_MISS"
        assert result["action"] == "allowed"
        assert result["method"] == "GET"
        assert result["url"] == "http://example.com/page.html"

    def it_parses_allowed_tcp_hit():
        """Test _parse_squid_log_line parses TCP_HIT (cache hit) log."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")

        log_line = "1234567890.789 5 10.0.0.10 TCP_HIT/200 5678 GET http://cached.com/resource - HIER_DIRECT/- text/html"

        result = monitor._parse_squid_log_line(log_line)

        assert result is not None
        assert result["squid_result"] == "TCP_HIT"
        assert result["action"] == "allowed"

    def it_parses_allowed_tcp_tunnel():
        """Test _parse_squid_log_line parses TCP_TUNNEL (HTTPS) log."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")

        log_line = "1234567890.100 200 172.20.0.5 TCP_TUNNEL/200 12345 CONNECT example.com:443 - HIER_DIRECT/93.184.216.34 -"

        result = monitor._parse_squid_log_line(log_line)

        assert result is not None
        assert result["squid_result"] == "TCP_TUNNEL"
        assert result["action"] == "allowed"
        assert result["method"] == "CONNECT"

    def it_gives_an_unknown_squid_result_the_action_unknown():
        """#587: a result in neither list is a row, not a skipped line."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")

        log_line = "1234567890.456 50 10.0.0.10 TCP_UNKNOWN_THING/500 0 GET http://example.com - DIRECT/- -"

        result = monitor._parse_squid_log_line(log_line)

        assert result is not None
        assert result["action"] == "unknown"
        assert result["squid_result"] == "TCP_UNKNOWN_THING"
        assert result["status_code"] == 500

    def it_returns_none_for_malformed_log():
        """Test _parse_squid_log_line returns None for malformed log."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")

        result = monitor._parse_squid_log_line("Invalid log format")

        assert result is None

    @pytest.mark.asyncio
    async def it_stops_monitoring(tmp_path):
        """Test stop halts monitoring."""
        db_path = str(tmp_path / "test_proxy.db")
        monitor = ProxyMonitor(db_path=db_path)
        await monitor.init_db()

        monitor.running = True
        await monitor.stop()

        assert monitor.running is False

    @pytest.mark.asyncio
    async def it_handles_record_exception(tmp_path):
        """Test record_access handles exceptions gracefully."""
        db_path = str(tmp_path / "test_proxy.db")
        monitor = ProxyMonitor(db_path=db_path)
        await monitor.init_db()

        await monitor.db.close()

        await monitor.record_access(
            timestamp=time.time(),
            client_ip="192.168.1.100",
            method="GET",
            url="http://example.com",
            status_code=403,
            squid_result="TCP_DENIED",
            action="blocked",
        )

    def it_splits_fields_only_at_the_ascii_space():
        """#607: Squid writes U+00A0 raw in a URL; ``\\s`` ended the URL there."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")
        parse = monitor._parse_squid_log_line
        result = parse(
            "1.5      0 c TCP_HIT/200  0 GET http://x/a\u00a0-\u00a0HIER_DIRECT/1.2.3.4 - x"
        )
        assert result is not None
        assert result["url"] == "http://x/a\u00a0-\u00a0HIER_DIRECT/1.2.3.4"
        assert result["client_ip"] == "c"
        for ws in "\t\x0b\x0c\x1c\x1f\x85\u00a0\u1680\u2000\u2028\u202f\u3000":
            result = parse(f"1.5 0 c TCP_HIT/200 0 GET u{ws}v w")
            assert result is not None, repr(ws)
            assert (result["method"], result["url"]) == ("GET", f"u{ws}v")
            # between other fields it separates nothing: the line is not an entry
            assert parse(f"1.5{ws}0 c TCP_HIT/200 0 GET u") is None, repr(ws)
            assert parse(f"1.5 0 c{ws}TCP_HIT/200 0 GET u") is None, repr(ws)

    def it_reads_only_ascii_digits():
        """#607: Squid writes ASCII digits; ``\\d``, float() and int() also take other scripts'."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")
        parse = monitor._parse_squid_log_line
        assert parse("\u0661.\u0665 0 c TCP_MISS/200 0 GET u") is None
        assert parse("1.5 \u0660 c TCP_MISS/200 0 GET u") is None
        assert parse("1.5 0 c TCP_MISS/\u0662\u0660\u0660 0 GET u") is None
        assert parse("1.5 0 c TCP_MISS/200 \uff10 GET u") is None
        result = parse("1.5 0 c TCP_MISS/200 0 GET u")
        assert result is not None and result["status_code"] == 200

    def it_trims_and_skips_only_ascii_whitespace():
        """#607: ``str.strip()`` took U+00A0 and the rest of Unicode's off an unparsed line."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")
        assert monitor._row_for_line(" \t\x0b\x0c\r\n", False) is None
        row = monitor._row_for_line(" 1.5 0 c TCP_HIT/200 0 GET http://x/\u00a0 \t\n", False)
        assert row is not None and (row["url"], row["note"]) == ("http://x/\u00a0", None)
        row = monitor._row_for_line("Invalid\u2028\u00a0\n", False)
        assert row is not None and row["url"] == "Invalid\u2028\u00a0"
        row = monitor._row_for_line("\u00a0\u3000\n", False)
        assert row is not None and (row["url"], row["note"]) == ("\u00a0\u3000", "unparsed")

    def it_parses_connect_with_port():
        """Test _parse_squid_log_line parses CONNECT with port number."""
        monitor = ProxyMonitor(db_path="/tmp/test.db")

        log_line = "1234567890.789 200 172.20.0.5 TCP_DENIED/403 0 CONNECT malicious.com:8443 - HIER_NONE/- -"

        result = monitor._parse_squid_log_line(log_line)

        assert result is not None
        assert result["method"] == "CONNECT"
        assert result["url"] == "malicious.com:8443"
        assert result["status_code"] == 403
        assert result["squid_result"] == "TCP_DENIED"
        assert result["action"] == "blocked"


def describe_proxy_monitor_migration():
    """ProxyMonitor migration tests."""

    @pytest.mark.asyncio
    async def it_migrates_proxy_blocks_to_proxy_logs(tmp_path):
        """Test migration from proxy_blocks to proxy_logs."""
        import aiosqlite

        db_path = str(tmp_path / "test_migration.db")

        async with aiosqlite.connect(db_path) as db:
            await db.execute(
                """
                CREATE TABLE proxy_blocks (
                    timestamp REAL,
                    client_ip TEXT,
                    method TEXT,
                    url TEXT,
                    status_code INTEGER,
                    action TEXT DEFAULT 'blocked'
                )
                """
            )
            now = time.time()
            await db.execute(
                "INSERT INTO proxy_blocks VALUES (?, ?, ?, ?, ?, ?)",
                (now, "192.168.1.100", "CONNECT", "blocked.com:443", 403, "blocked"),
            )
            await db.execute(
                "INSERT INTO proxy_blocks VALUES (?, ?, ?, ?, ?, ?)",
                (now - 10, "192.168.1.101", "GET", "http://bad.com", 403, "blocked"),
            )
            await db.commit()

        monitor = ProxyMonitor(db_path=db_path)
        await monitor.init_db()

        cursor = await monitor.db.execute(
            "SELECT COUNT(*) FROM proxy_logs WHERE action = 'blocked'"
        )
        row = await cursor.fetchone()
        assert row[0] == 2

        cursor = await monitor.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='proxy_blocks'"
        )
        assert await cursor.fetchone() is None

        await monitor.db.close()

    @pytest.mark.asyncio
    async def it_handles_empty_proxy_blocks(tmp_path):
        """Test migration drops empty proxy_blocks table."""
        import aiosqlite

        db_path = str(tmp_path / "test_migration.db")

        async with aiosqlite.connect(db_path) as db:
            await db.execute(
                """
                CREATE TABLE proxy_blocks (
                    timestamp REAL,
                    client_ip TEXT,
                    method TEXT,
                    url TEXT,
                    status_code INTEGER,
                    action TEXT DEFAULT 'blocked'
                )
                """
            )
            await db.commit()

        monitor = ProxyMonitor(db_path=db_path)
        await monitor.init_db()

        cursor = await monitor.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='proxy_blocks'"
        )
        assert await cursor.fetchone() is None

        await monitor.db.close()

    @pytest.mark.asyncio
    async def it_skips_migration_when_no_proxy_blocks(tmp_path):
        """Test init_db works when proxy_blocks table doesn't exist."""
        db_path = str(tmp_path / "test_fresh.db")

        monitor = ProxyMonitor(db_path=db_path)
        await monitor.init_db()

        cursor = await monitor.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='proxy_logs'"
        )
        assert (await cursor.fetchone()) is not None

        await monitor.db.close()


async def _start_following(monitor):
    """Start the follower and wait until it is past its seek to the end of the file."""
    task = asyncio.create_task(monitor.start())
    for _ in range(50):
        if monitor.running:
            break
        await asyncio.sleep(0.05)
    await asyncio.sleep(0.2)
    return task


async def _rows(monitor, n, sql="SELECT * FROM proxy_logs ORDER BY rowid", wait=5.0):
    """The rows once there are at least `n` (or what there is after `wait` seconds)."""
    rows: list = []
    for _ in range(int(wait / 0.1)):
        await asyncio.sleep(0.1)
        cursor = await monitor.db.execute(sql)
        rows = await cursor.fetchall()
        if len(rows) >= n:
            break
    return rows


ROW = "timestamp, client_ip, method, url, status_code, squid_result, action, note"


def describe_every_line_squid_writes_is_a_row():
    """#587: no line Squid writes can be kept out of proxy_logs by what a client sends."""

    @pytest.mark.asyncio
    async def it_records_a_line_that_is_not_utf8_replaced_and_marked(tmp_path):
        log_path = tmp_path / "access.log"
        log_path.write_bytes(b"")
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(log_path))
        task = await _start_following(monitor)
        try:
            with open(log_path, "ab") as f:
                f.write(
                    b"1700000001.000 10 192.0.2.5 TCP_MISS/200 512 GET http://example.com/a - HIER_DIRECT/- -\n"
                    b"1700000002.000 10 192.0.2.5 TCP_DENIED/403 0 GET http://\xff.example/\xff\xfe - HIER_NONE/- -\n"
                    b"1700000003.000 10 192.0.2.5 TCP_DENIED/403 0 GET http://example.org/b - HIER_NONE/- -\n"
                )
            rows = await _rows(
                monitor, 3, "SELECT url, action, note FROM proxy_logs ORDER BY rowid"
            )
            assert rows == [
                ("http://example.com/a", "allowed", None),
                ("http://�.example/��", "blocked", "undecodable"),
                ("http://example.org/b", "blocked", None),
            ]
            assert monitor.noted_lines == 1
            assert not task.done()
        finally:
            await monitor.stop()
            await asyncio.wait_for(task, timeout=5)

    @pytest.mark.asyncio
    async def it_makes_one_row_per_request_whatever_control_bytes_it_carried(tmp_path):
        """#597: the file is read with universal newlines, so a lone CR ends a line. A CR Squid
        wrote from a request would let a client write a second line: a row for a request that
        never happened. Squid 6.13 writes none (CR ends the URL or the header value it is in and
        the rest is dropped; LF ends the request line), so each request is one row from the
        client that sent it.

        The fixture is what the image's Squid wrote with the gateway's ``squid`` logformat, one
        line per request, for: a path holding CR then a forged log line (spaces as %20); the same
        with raw spaces; a path holding LF (two lines); a CONNECT target holding CR; a method
        holding CR; a path holding NUL; a path holding VT; a path holding 0xff; an origin's
        Content-Type holding CR, SOH, ESC and DEL. Then (#607) a path holding U+00A0, a path
        holding a log line's tail joined by U+00A0, and a host holding U+00A0 (no name resolves in
        the container: aborted). Squid writes U+00A0 raw, where it percent-encodes NEL, U+2028,
        U+3000 and the other Unicode whitespace.
        """
        fixture = (FIXTURES / "squid_access_control_bytes.txt").read_bytes()
        assert b"\r" not in fixture
        log_path = tmp_path / "access.log"
        log_path.write_bytes(b"")
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(log_path))
        task = await _start_following(monitor)
        base = "http://127.0.0.1:8080"
        forged = (
            "1700000000.000%20%20%20%20%20%200%2010.9.9.9%20TCP_MISS/200%201%20GET%20"
            "http://forged.example/%20-%20HIER_DIRECT/1.2.3.4%20text/html"
        )
        try:
            with open(log_path, "ab") as f:
                f.write(fixture)
            rows = await _rows(
                monitor, 16, "SELECT client_ip, url, note FROM proxy_logs ORDER BY rowid"
            )
            assert rows == [
                ("127.0.0.1", url, "undecodable" if "�" in url else None)
                for url in [
                    f"{base}/p{forged}",
                    f"{base}/a",
                    f"{base}/a",
                    "error:transaction-end-before-headers",
                    "hz.test:443",
                    "EThttp://127.0.0.1:8080/",
                    "error:invalid-request",
                    f"{base}/p%0Bz",
                    f"{base}/p�z",
                    f"{base}/ct/0d",
                    f"{base}/ct/01",
                    f"{base}/ct/1b",
                    f"{base}/ct/7f",
                    f"{base}/p\u00a0z",
                    f"{base}/a\u00a0-\u00a0HIER_DIRECT/1.2.3.4\u00a0text/html",
                    "http://n\u00a0b.test/",
                ]
            ]
        finally:
            await monitor.stop()
            await asyncio.wait_for(task, timeout=5)

    @pytest.mark.asyncio
    async def it_records_unknown_results_unparsed_lines_and_absurd_status_codes(tmp_path):
        log_path = tmp_path / "access.log"
        log_path.write_bytes(b"")
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(log_path))
        task = await _start_following(monitor)
        before = time.time()
        long_status = "9" * 5000
        try:
            with open(log_path, "ab") as f:
                f.write(
                    # a client decides these results: aborting, and a malformed request
                    b"1.5 0 192.0.2.1 TCP_MISS_ABORTED/000 0 GET http://example.com/x - HIER_DIRECT/- -\n"
                    b"1.6 0 192.0.2.2 NONE_NONE/400 0 NONE error:invalid-request - HIER_NONE/- -\n"
                    b"   \t \n"  # only whitespace: no request in it
                    b"not a squid line at all\n"
                    + f"1.7 0 192.0.2.3 TCP_DENIED/{long_status} 0 GET http://example.com/y\n".encode()
                    + b"1.8 0 192.0.2.4 TCP_DENIED/99999999999999999999 0 GET http://example.com/z\n"
                    b"1.9 0 192.0.2.5 TCP_HIT/200 0 GET http://example.com/last\n"
                )
            rows = await _rows(monitor, 6, f"SELECT {ROW} FROM proxy_logs ORDER BY rowid")
            assert len(rows) == 6
            assert rows[0] == (
                1.5,
                "192.0.2.1",
                "GET",
                "http://example.com/x",
                0,
                "TCP_MISS_ABORTED",
                "unknown",
                None,
            )
            assert rows[1] == (
                1.6,
                "192.0.2.2",
                "NONE",
                "error:invalid-request",
                400,
                "NONE_NONE",
                "unknown",
                None,
            )
            for row, text in zip(
                rows[2:5],
                [
                    "not a squid line at all",
                    f"1.7 0 192.0.2.3 TCP_DENIED/{long_status} 0 GET http://example.com/y",
                    "1.8 0 192.0.2.4 TCP_DENIED/99999999999999999999 0 GET http://example.com/z",
                ],
                strict=True,
            ):
                assert row[0] >= before  # the time it was read
                assert row[1:] == (None, None, text, None, None, "unknown", "unparsed")
            assert rows[5][3] == "http://example.com/last"
            assert monitor.noted_lines == 3
        finally:
            await monitor.stop()
            await asyncio.wait_for(task, timeout=5)

    @pytest.mark.asyncio
    async def it_records_a_hostile_line_as_one_cut_row(tmp_path):
        """Control characters, HTML and a 1 MiB field: one row, cut at MAX_LINE, marked."""
        log_path = tmp_path / "access.log"
        log_path.write_bytes(b"")
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(log_path))
        task = await _start_following(monitor)
        hostile = (
            b"1.5 0 10.0.0.2 TCP_DENIED/403 0 <img/src/onerror=alert(1)> "
            b"http://x/\x1b]0;t\x07\x00</script><script>alert(1)</script>\xff"
            + b"A"
            * (1024 * 1024)
        )
        try:
            with open(log_path, "ab") as f:
                f.write(hostile + b"\n1.6 0 10.0.0.3 TCP_MISS/200 0 GET http://example.com/after\n")
            rows = await _rows(monitor, 2, f"SELECT {ROW} FROM proxy_logs ORDER BY rowid")
            assert len(rows) == 2
            ts, client, method, url, status, result, action, note = rows[0]
            assert (ts, client, method, status, result, action, note) == (
                1.5,
                "10.0.0.2",
                "<img/src/onerror=alert(1)>",
                403,
                "TCP_DENIED",
                "blocked",
                "undecodable truncated",
            )
            assert url.startswith("http://x/\x1b]0;t\x07\x00</script><script>alert(1)</script>�AAA")
            assert len(url) < MAX_LINE
            assert rows[1][3] == "http://example.com/after"
            assert rows[1][7] is None
        finally:
            await monitor.stop()
            await asyncio.wait_for(task, timeout=5)

    @pytest.mark.asyncio
    async def it_drops_the_rest_of_a_long_line_written_in_pieces(tmp_path):
        log_path = tmp_path / "access.log"
        log_path.write_bytes(b"")
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(log_path))
        task = await _start_following(monitor)
        try:
            with open(log_path, "ab") as f:
                f.write(b"1.5 0 10.0.0.2 TCP_MISS/200 0 GET http://x/" + b"A" * (MAX_LINE * 3))
            await asyncio.sleep(1.2)  # the reader reaches the end in the middle of the line
            with open(log_path, "ab") as f:
                f.write(
                    b"B" * (MAX_LINE * 3) + b"\n1.6 0 10.0.0.3 TCP_HIT/200 0 GET http://x/next\n"
                )
            await _rows(monitor, 2, "SELECT url FROM proxy_logs")
            await asyncio.sleep(0.6)  # and no row for the rest of the long line comes after
            rows = await _rows(monitor, 2, "SELECT url, note FROM proxy_logs ORDER BY rowid")
            assert [r[1] for r in rows] == ["truncated", None]
            assert set(rows[0][0][len("http://x/") :]) == {"A"}
            assert rows[1][0] == "http://x/next"
        finally:
            await monitor.stop()
            await asyncio.wait_for(task, timeout=5)

    def it_reads_a_long_line_a_bounded_piece_at_a_time():
        """The reader never asks for more than a line: memory is bounded whatever the file holds."""
        sizes: list[int] = []

        class Recording(io.StringIO):
            def readline(self, size=-1):  # type: ignore[override]
                sizes.append(size)
                return super().readline(size)

        f = Recording("x" * (10 * 1024 * 1024) + "\nshort\n")
        monitor = ProxyMonitor(db_path="/tmp/unused.db")
        line, cut = monitor._readline(f)
        assert (len(line), cut) == (MAX_LINE, True)
        assert monitor._readline(f) == ("short\n", False)
        assert sizes and all(0 < s <= MAX_LINE + 1 for s in sizes)

    def it_keeps_a_line_of_exactly_max_line_whole():
        monitor = ProxyMonitor(db_path="/tmp/unused.db")
        f = io.StringIO("y" * MAX_LINE + "\n")
        assert monitor._readline(f) == ("y" * MAX_LINE + "\n", False)

    def it_warns_with_a_running_count_not_once_per_line():
        monitor = ProxyMonitor(db_path="/tmp/unused.db")
        with patch("src.proxy_monitor.log_warning") as log_warning:
            for _ in range(250):
                monitor._note_noted_line()
        assert [c.kwargs["count"] for c in log_warning.call_args_list] == ["1", "10", "100"]

    @pytest.mark.asyncio
    async def it_still_ends_a_line_at_a_lone_carriage_return(tmp_path):
        """Read as text, as before: universal newlines, so \\r alone still ends a line."""
        log_path = tmp_path / "access.log"
        log_path.write_bytes(b"")
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(log_path))
        task = await _start_following(monitor)
        try:
            with open(log_path, "ab") as f:
                f.write(
                    b"1.5 0 192.0.2.1 TCP_MISS/200 0 GET http://example.com/1\r"
                    b"1.6 0 192.0.2.2 TCP_HIT/200 0 GET http://example.com/\xe2\x82\r\n"
                    b"1.7 0 192.0.2.3 TCP_HIT/200 0 GET http://example.com/3\n"
                )
            rows = await _rows(monitor, 3, "SELECT client_ip, url, note FROM proxy_logs")
            assert rows == [
                ("192.0.2.1", "http://example.com/1", None),
                ("192.0.2.2", "http://example.com/�", "undecodable"),
                ("192.0.2.3", "http://example.com/3", None),
            ]
        finally:
            await monitor.stop()
            await asyncio.wait_for(task, timeout=5)

    @pytest.mark.asyncio
    async def it_escapes_control_characters_in_the_gateways_own_log(tmp_path):
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"))
        await monitor.init_db()
        try:
            with patch("src.proxy_monitor.log_system_event") as event:
                await monitor.record_access(
                    timestamp=1.0,
                    client_ip="10.0.0.2",
                    method="GET",
                    url="http://x/\x1b]0;t\x07\x9b",
                    status_code=403,
                    squid_result="TCP_DENIED",
                    action="blocked",
                )
            assert event.call_args.kwargs["url"] == "http://x/\\x1b]0;t\\x07\\x9b"
        finally:
            await monitor.db.close()


def describe_the_note_column():
    @pytest.mark.asyncio
    async def it_is_added_to_a_table_made_before_it(tmp_path):
        import aiosqlite

        db_path = str(tmp_path / "old.db")
        async with aiosqlite.connect(db_path) as db:
            await db.execute(
                "CREATE TABLE proxy_logs (timestamp REAL, client_ip TEXT, method TEXT, url TEXT, "
                "status_code INTEGER, squid_result TEXT, action TEXT DEFAULT 'allowed')"
            )
            await db.execute(
                "INSERT INTO proxy_logs VALUES (1.0, '10.0.0.2', 'GET', 'http://a/', 200, 'TCP_MISS', 'allowed')"
            )
            await db.commit()

        for _ in range(2):  # and starting again leaves it as it is
            monitor = ProxyMonitor(db_path=db_path)
            await monitor.init_db()
            cursor = await monitor.db.execute(
                "SELECT name, type FROM pragma_table_info('proxy_logs')"
            )
            columns = await cursor.fetchall()
            cursor = await monitor.db.execute("SELECT url, note FROM proxy_logs")
            rows = await cursor.fetchall()
            await monitor.db.close()
            assert columns[-1] == ("note", "TEXT")
            assert [c[0] for c in columns].count("note") == 1
            assert rows == [("http://a/", None)]

    @pytest.mark.asyncio
    async def it_has_the_same_columns_in_a_new_table_as_in_a_migrated_one(tmp_path):
        """A database made by 0.2.x, migrated or not, has the columns 0.3 makes, in its order."""
        monitor = ProxyMonitor(db_path=str(tmp_path / "new.db"))
        await monitor.init_db()
        cursor = await monitor.db.execute(
            "SELECT name, type, dflt_value FROM pragma_table_info('proxy_logs')"
        )
        columns = await cursor.fetchall()
        await monitor.db.close()
        assert columns == [
            ("timestamp", "REAL", None),
            ("client_ip", "TEXT", None),
            ("method", "TEXT", None),
            ("url", "TEXT", None),
            ("status_code", "INTEGER", None),
            ("squid_result", "TEXT", None),
            ("action", "TEXT", "'allowed'"),
            ("note", "TEXT", None),
        ]


def describe_a_failed_open_or_read():
    """#587: neither ends the follower; it logs, waits and tries again."""

    @pytest.mark.asyncio
    async def it_tries_a_failed_read_again(tmp_path):
        log_path = tmp_path / "access.log"
        log_path.write_bytes(b"")
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(log_path))
        real_open = monitor._open
        failures = {"left": 2}

        class Flaky:
            def __init__(self, f):
                self._f = f

            def readline(self, size=-1):
                if failures["left"]:
                    failures["left"] -= 1
                    raise OSError(5, "Input/output error")
                return self._f.readline(size)

            def __getattr__(self, name):
                return getattr(self._f, name)

        monitor._open = lambda: Flaky(real_open())  # type: ignore[method-assign]
        with patch("src.proxy_monitor.log_error") as log_error:
            task = await _start_following(monitor)
            try:
                with open(log_path, "ab") as f:
                    f.write(b"1.5 0 192.0.2.1 TCP_MISS/200 0 GET http://example.com/1\n")
                rows = await _rows(monitor, 1, "SELECT url FROM proxy_logs", wait=8)
                assert rows == [("http://example.com/1",)]
                assert not task.done()
                assert failures["left"] == 0
                assert any("trying again" in c.args[1] for c in log_error.call_args_list)
            finally:
                await monitor.stop()
                await asyncio.wait_for(task, timeout=5)

    @pytest.mark.asyncio
    async def it_tries_a_failed_open_again(tmp_path):
        log_path = tmp_path / "access.log"
        log_path.mkdir()  # opening a directory fails (IsADirectoryError)
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(log_path))
        with patch("src.proxy_monitor.log_error") as log_error:
            task = asyncio.create_task(monitor.start())
            try:
                for _ in range(50):
                    if log_error.call_args_list:
                        break
                    await asyncio.sleep(0.05)
                assert not task.done()
                log_path.rmdir()
                log_path.write_bytes(b"")
                await asyncio.sleep(2.0)  # past the next try (0.5 s, then 1 s)
                with open(log_path, "ab") as f:
                    f.write(b"1.5 0 192.0.2.1 TCP_MISS/200 0 GET http://example.com/1\n")
                rows = await _rows(monitor, 1, "SELECT url FROM proxy_logs", wait=8)
                assert rows == [("http://example.com/1",)]
                assert "trying again" in log_error.call_args_list[0].args[1]
            finally:
                await monitor.stop()
                await asyncio.wait_for(task, timeout=5)

    @pytest.mark.asyncio
    async def it_follows_a_file_that_replaced_the_broken_one(tmp_path):
        log_path = tmp_path / "access.log"
        log_path.write_bytes(b"")
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(log_path))
        real_open = monitor._open
        opened = []

        class Broken:
            def __init__(self, f):
                self._f = f

            def readline(self, size=-1):
                raise OSError(5, "Input/output error")

            def __getattr__(self, name):
                return getattr(self._f, name)

        def open_once_broken():
            f = real_open()
            opened.append(f)
            return Broken(f) if len(opened) == 1 else f

        monitor._open = open_once_broken  # type: ignore[method-assign]
        with patch("src.proxy_monitor.log_error"):
            task = await _start_following(monitor)
            try:
                log_path.unlink()
                log_path.write_bytes(b"1.5 0 192.0.2.1 TCP_MISS/200 0 GET http://example.com/new\n")
                rows = await _rows(monitor, 1, "SELECT url FROM proxy_logs", wait=8)
                assert rows == [("http://example.com/new",)]
            finally:
                await monitor.stop()
                await asyncio.wait_for(task, timeout=5)

    @pytest.mark.asyncio
    async def it_notices_stop_while_it_waits(tmp_path):
        monitor = ProxyMonitor(db_path=str(tmp_path / "proxy.db"), log_path=str(tmp_path / "none"))
        with patch("src.proxy_monitor.log_error"), patch("src.proxy_monitor.RETRY_FIRST", 30.0):
            task = asyncio.create_task(monitor.start())
            await asyncio.sleep(0.3)
            await monitor.stop()
            await asyncio.wait_for(task, timeout=2)
