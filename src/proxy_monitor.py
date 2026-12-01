"""Squid access log monitor - records proxy accesses (both allowed and denied).

Every line Squid writes that holds more than whitespace becomes a row (#587), so no request a
client makes can keep itself out of ``proxy_logs``. ``proxy_logs.note`` marks the rows that were
not read as an ordinary entry (see ``PROXY_NOTES``):

- a result in neither ``ALLOWED_RESULTS`` nor ``BLOCKED_RESULTS`` (``TCP_MISS_ABORTED``,
  ``NONE_NONE``, ...; a client decides some of these) is a row with the action ``unknown``;
- a line that does not read as an entry is stored whole in ``url`` (its read time as
  ``timestamp``, the action ``unknown``), noted ``unparsed``;
- bytes that are not UTF-8 (Squid logs a raw byte from a request's path or host) are each
  sequence U+FFFD, noted ``undecodable``;
- a line longer than ``MAX_LINE`` is cut there, noted ``truncated``; the rest of it is read and
  dropped, so the follower's memory stays bounded.

Fields are split on the ASCII space Squid's logformat puts between them and on nothing else, and
only ASCII whitespace is trimmed from a line's ends (#607): Squid writes a U+00A0 from a request's
path or host raw, and Unicode's whitespace (a pattern's ``\\s``, ``str.strip()``) ended the URL
there.

A failed open or read is logged and tried again after a wait that grows to ``RETRY_MAX``; it no
longer ends the follower. What is still not recorded: a line of only ASCII whitespace, and a row
SQLite refuses to store (logged).
"""

import asyncio
import contextlib
import os
import re
import time

import aiosqlite

from .logger import ComponentType, log_error, log_system_event, log_warning

# Squid's ``squid`` logformat (``access_log ... squid`` in squid.conf.template):
#   %ts.%03tu %6tr %>a %Ss/%03>Hs %<st %rm %ru %[un %Sh/%<a %mt
# Its fields are joined by the ASCII space (``%6tr`` pads with more of them), so only a run of
# those separates: a U+00A0 Squid writes raw in a URL stays in it (#607). Its numbers are ASCII
# digits: ``\d`` would also take other scripts' digits, and float() and int() read them.
SQUID_LOG_PATTERN = re.compile(
    r"^([0-9]+\.[0-9]+) +[0-9]+ +([^ ]+) +([^ ]+)/([0-9]+) +[0-9]+ +([^ ]+) +([^ ]+)"
)

# The whitespace trimmed from a line's ends, and all a line may hold to be no request
_LINE_SPACE = " \t\n\r\x0b\x0c"

ALLOWED_RESULTS = frozenset(
    {
        "TCP_MISS",
        "TCP_HIT",
        "TCP_MEM_HIT",
        "TCP_REFRESH_HIT",
        "TCP_REFRESH_MISS",
        "TCP_TUNNEL",
    }
)

BLOCKED_RESULTS = frozenset(
    {
        "TCP_DENIED",
    }
)

# The action of a row whose result is in neither list, or whose line did not read as an entry
UNKNOWN = "unknown"

# The words proxy_logs.note is made of, space-separated, in this order. The gateway writes it;
# a client decides a line's text, never this column. Same column and words as 0.3.
#   unparsed:    the line did not read as an entry; url holds it (stripped), timestamp the time it
#                was read, action is "unknown" and every other field NULL
#   undecodable: bytes that are not UTF-8 were read; each sequence of them is U+FFFD
#   truncated:   the line was longer than MAX_LINE and was cut there
PROXY_NOTES = ("unparsed", "undecodable", "truncated")

# The longest line kept, in characters (Squid refuses a URL over 8 KiB, so it writes none longer)
MAX_LINE = 16 * 1024

# Python's int() refuses a longer decimal string (sys.int_info.default_max_str_digits); SQLite's
# INTEGER holds no more than this. A status code beyond either is not Squid's format.
_INT_MAX_STR_DIGITS = 4300
_SQLITE_INT_MAX = 2**63 - 1

RETRY_FIRST = 0.5
RETRY_MAX = 30.0


def _inert(s: str) -> str:
    """``s`` with its control characters escaped, for the gateway's own log (a terminal showing
    it must not take an escape sequence from a client's URL)."""
    return "".join(
        c.encode("unicode_escape").decode("ascii") if ord(c) < 0x20 or 0x7F <= ord(c) < 0xA0 else c
        for c in s
    )


class ProxyMonitor:
    """Watches the Squid access log and records accesses (both allowed and denied)."""

    def __init__(self, db_path: str, log_path: str = "/var/log/squid/access.log"):
        self.db_path = db_path
        self.log_path = log_path
        self.db: aiosqlite.Connection | None = None
        self.running = False
        # Rows recorded with a note (proxy_logs.note), for a bounded warning
        self.noted_lines = 0
        # A line was cut at MAX_LINE: what follows, up to its line end, is dropped
        self._dropping = False

    async def init_db(self) -> None:
        """Initialize the database: create proxy_logs and migrate from proxy_blocks."""
        self.db = await aiosqlite.connect(self.db_path)
        # 0.2.3: WAL (same DB as DNSMapping; applying these is idempotent) and busy_timeout
        for pragma in (
            "PRAGMA journal_mode=WAL",
            "PRAGMA synchronous=NORMAL",
            "PRAGMA busy_timeout=5000",
        ):
            try:
                cursor = await self.db.execute(pragma)
                await cursor.close()
            except Exception:  # pragma: no cover
                pass

        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS proxy_logs (
                timestamp REAL,
                client_ip TEXT,
                method TEXT,
                url TEXT,
                status_code INTEGER,
                squid_result TEXT,
                action TEXT DEFAULT 'allowed',
                note TEXT
            )
            """
        )
        # #587: a table made before the note column gets it; its rows read NULL
        cursor = await self.db.execute(
            "SELECT COUNT(*) FROM pragma_table_info('proxy_logs') WHERE name = 'note'"
        )
        row = await cursor.fetchone()
        await cursor.close()
        if not (row and row[0]):
            await self.db.execute("ALTER TABLE proxy_logs ADD COLUMN note TEXT")
        await self.db.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_proxy_logs_timestamp
            ON proxy_logs(timestamp)
            """
        )
        await self.db.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_proxy_logs_action
            ON proxy_logs(action)
            """
        )

        await self._migrate_proxy_blocks()

        await self.db.commit()
        log_system_event("Proxy monitor database initialized", db_path=self.db_path)

    async def _migrate_proxy_blocks(self) -> None:
        """Migrate rows from the proxy_blocks table into proxy_logs."""
        assert self.db is not None

        cursor = await self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='proxy_blocks'"
        )
        if not await cursor.fetchone():
            return

        cursor = await self.db.execute("SELECT COUNT(*) FROM proxy_blocks")
        row = await cursor.fetchone()
        count = row[0] if row else 0

        if count == 0:
            await self.db.execute("DROP TABLE proxy_blocks")
            return

        cursor = await self.db.execute("SELECT COUNT(*) FROM proxy_logs WHERE action = 'blocked'")
        row = await cursor.fetchone()
        existing = row[0] if row else 0

        if existing > 0:
            await self.db.execute("DROP TABLE proxy_blocks")
            return

        await self.db.execute(
            """
            INSERT INTO proxy_logs (timestamp, client_ip, method, url, status_code, squid_result, action)
            SELECT timestamp, client_ip, method, url, status_code, 'TCP_DENIED', 'blocked'
            FROM proxy_blocks
            """
        )
        await self.db.execute("DROP TABLE proxy_blocks")
        log_system_event("Migrated proxy_blocks to proxy_logs", count=str(count))

    async def record_access(
        self,
        timestamp: float,
        client_ip: str | None,
        method: str | None,
        url: str,
        status_code: int | None,
        squid_result: str | None,
        action: str,
        note: str | None = None,
    ) -> bool:
        """Record a proxy access event in the database. False when it was not stored."""
        if not self.db:
            return False

        try:
            await self.db.execute(
                """
                INSERT INTO proxy_logs
                (timestamp, client_ip, method, url, status_code, squid_result, action, note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (timestamp, client_ip, method, url, status_code, squid_result, action, note),
            )
            await self.db.commit()

            if action == "blocked":
                log_system_event(
                    "Proxy access blocked",
                    client_ip=_inert(client_ip or ""),
                    url=_inert(url),
                    status_code=str(status_code),
                )
            return True

        except Exception as e:
            log_error(
                ComponentType.PROXY,
                f"Failed to record proxy access: {e}",
            )
            return False

    def _parse_squid_log_line(self, line: str) -> dict | None:
        """Parse a Squid log line.

        Squid log format:
        timestamp elapsed client_ip result_code/status bytes method URL - hierarchy/peername type

        A result in neither list has the action ``unknown``. None when the line is not this
        format, or its status code is too long for ``int()`` or for SQLite.
        """
        match = SQUID_LOG_PATTERN.match(line)
        if not match:
            return None

        squid_result = match.group(3)

        if squid_result in ALLOWED_RESULTS:
            action = "allowed"
        elif squid_result in BLOCKED_RESULTS:
            action = "blocked"
        else:
            action = UNKNOWN

        status = match.group(4)
        if len(status) > _INT_MAX_STR_DIGITS or int(status) > _SQLITE_INT_MAX:
            return None

        return {
            "timestamp": float(match.group(1)),
            "client_ip": match.group(2),
            "method": match.group(5),
            "url": match.group(6),
            "status_code": int(status),
            "squid_result": squid_result,
            "action": action,
        }

    def _row_for_line(self, line: str, truncated: bool) -> dict | None:
        """The row for one line as readline() gave it; None for a line of only ASCII whitespace."""
        undecodable = False
        try:
            line.encode("utf-8")
        except UnicodeEncodeError:
            # surrogateescape held the bytes that are not UTF-8: each sequence becomes U+FFFD
            undecodable = True
            line = line.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        text = line.strip(_LINE_SPACE)
        if not text:
            return None
        row = self._parse_squid_log_line(text)
        unparsed = row is None
        if row is None:
            row = {
                "timestamp": time.time(),
                "client_ip": None,
                "method": None,
                "url": text,
                "status_code": None,
                "squid_result": None,
                "action": UNKNOWN,
            }
        words = [
            w for w, on in zip(PROXY_NOTES, (unparsed, undecodable, truncated), strict=True) if on
        ]
        row["note"] = " ".join(words) or None
        return row

    def _note_noted_line(self) -> None:
        """Count a row with a note; warn at the 1st, 10th, 100th, ... so the log stays bounded."""
        self.noted_lines += 1
        n = self.noted_lines
        if n == 10 ** (len(str(n)) - 1):
            log_warning(
                ComponentType.PROXY,
                "Recorded Squid log lines with a note (proxy_logs.note)",
                count=str(n),
            )

    def _readline(self, f) -> tuple[str, bool]:  # type: ignore[no-untyped-def]
        """One line, at most MAX_LINE characters and its line end, and whether it was cut.

        The rest of a cut line is read and dropped, a bounded piece at a time, also across reads
        that reach the end of what the writer has written so far. ("", False) at that end.
        """
        while self._dropping:
            rest = f.readline(MAX_LINE)
            if not rest:
                return "", False
            if rest.endswith("\n"):
                self._dropping = False
        line = f.readline(MAX_LINE + 1)
        if len(line) > MAX_LINE and not line.endswith("\n"):
            self._dropping = True
            return line[:MAX_LINE], True
        return line, False

    async def _wait(self, seconds: float) -> None:
        """Sleep, noticing stop() within a tenth of a second."""
        deadline = time.monotonic() + seconds
        while self.running:
            left = deadline - time.monotonic()
            if left <= 0:
                return
            await asyncio.sleep(min(left, 0.1))

    def _open(self):  # type: ignore[no-untyped-def]
        # surrogateescape: a byte that is not UTF-8 used to raise out of readline() and end
        # the follower for good (#516). Escaped, it reaches only its own line.
        return open(self.log_path, encoding="utf-8", errors="surrogateescape")

    async def _follow_log(self) -> None:
        """Follow the Squid log (equivalent to tail -f), through failed opens and reads.

        Opens the file and goes to its end, then records every line written after. A failed open
        or read is logged and tried again after RETRY_FIRST, doubling up to RETRY_MAX, and back
        to RETRY_FIRST after a success. After a failed read the same file is read on, unless the
        path now names another file, which is then read from its start.
        """
        delay = RETRY_FIRST

        async def failed(what: str, e: Exception) -> None:
            nonlocal delay
            log_error(
                ComponentType.PROXY,
                f"{what} {self.log_path}: {e}; trying again in {delay:.1f}s",
            )
            await self._wait(delay)
            delay = min(delay * 2, RETRY_MAX)

        f = None
        try:
            while self.running and f is None:
                try:
                    f = self._open()
                    f.seek(0, 2)
                except Exception as e:
                    if f is not None:
                        f.close()
                        f = None
                    await failed("Cannot open the Squid log", e)
            delay = RETRY_FIRST

            while self.running and f is not None:
                try:
                    line, truncated = self._readline(f)
                except Exception as e:
                    await failed("Error following Squid log", e)
                    f = self._replaced(f)
                    continue
                delay = RETRY_FIRST

                if not line:
                    await asyncio.sleep(0.5)
                    continue

                try:
                    row = self._row_for_line(line, truncated)
                except Exception as e:  # nothing in a line may end the follower
                    log_error(ComponentType.PROXY, f"Cannot read a Squid log line: {e}")
                    continue
                if row is not None and await self.record_access(**row) and row["note"]:
                    self._note_noted_line()
        finally:
            if f is not None:
                f.close()

    def _replaced(self, f):  # type: ignore[no-untyped-def]
        """``f``, or the file the path names now when that is another file (opened at its
        start); ``f`` when the path cannot be read just now."""
        try:
            now = os.stat(self.log_path)
            held = os.fstat(f.fileno())
            if (now.st_dev, now.st_ino) == (held.st_dev, held.st_ino):
                return f
            new = self._open()
        except OSError:
            return f
        log_system_event("Squid log replaced; following the new file", path=self.log_path)
        with contextlib.suppress(OSError):
            f.close()
        self._dropping = False
        return new

    async def start(self) -> None:
        """Start the proxy monitor."""
        if self.running:
            return

        log_system_event("Starting proxy monitor...")

        await self.init_db()

        self.running = True

        try:
            await self._follow_log()
        except Exception as e:
            log_error(ComponentType.PROXY, f"Proxy monitor error: {e}")
            self.running = False

    async def stop(self) -> None:
        """Stop the proxy monitor."""
        if not self.running:
            return

        log_system_event("Stopping proxy monitor...")

        self.running = False

        if self.db:
            await self.db.close()
            self.db = None

        log_system_event("Proxy monitor stopped")
