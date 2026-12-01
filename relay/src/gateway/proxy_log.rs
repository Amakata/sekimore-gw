//! The proxy follower: Squid's `/var/log/squid/access.log` into `proxy_logs`, both what Squid let
//! through and what it refused. The port of `src/proxy_monitor.py`.
//!
//! Python opened the file once, went to its end, and read on from there every half second, the way
//! `tail -f` does without `-F`; a read that fails ends the follower for good.
//!
//! Where this departs from Python (difference ledger, #510, #587), it is so that nothing in a line,
//! no rotation and no failed read switches off what the operator sees, and so that no request a
//! client makes can keep itself out of `proxy_logs`. Every line Squid writes that holds more than
//! whitespace becomes a row; `proxy_logs.note` ([`logdb::PROXY_NOTES`]) marks the ones Python would
//! not have recorded as it did:
//!
//! - A byte that is not UTF-8, or a character cut in half by the writer when the reader reaches the
//!   end, stopped Python's follower (`UnicodeDecodeError`). Squid writes such a byte from a
//!   request's path or host as it came. Here the line is recorded with each undecodable sequence
//!   as U+FFFD, noted `undecodable`.
//! - A line longer than [`pytext::MAX_LINE`] is recorded cut there, noted `truncated`, and the rest
//!   of it is dropped: the follower's memory stays bounded.
//! - A result outside Python's two lists (`TCP_MISS_ABORTED`, `NONE_NONE`, `TCP_DENIED_REPLY`, ...;
//!   a client decides some of these, by aborting or by a malformed request) was skipped. Here it is
//!   recorded with the action `unknown`.
//! - A line that does not read as an entry (Squid's format is not this, or the status code is too
//!   long for Python's `int()` or for SQLite) was skipped, or stopped the follower. Here it is
//!   recorded whole in `url`, the time it was read as its time, the action `unknown`, noted
//!   `unparsed`.
//! - A rotated file was not followed: Python kept reading the old one. Here the file is followed
//!   by name, the way `tail -F` follows it (and the firewall follower follows ulogd's log): once
//!   the old file is read to its end and the path names another file, that one is read from its
//!   start; a file truncated under the reader is read again from its start.
//! - A read that failed ended Python's follower. Here it is logged and tried again, after half a
//!   second and then twice as long each time up to [`RETRY_MAX`], as a file that cannot be opened
//!   is.
//! - Python's whitespace (`\s`, `strip()`) was Unicode's, so a U+00A0 that Squid writes raw from a
//!   request's path or host ended the URL, and the rest of it was not recorded. Here fields are
//!   split on the ASCII space Squid's logformat puts between them and on nothing else, and only
//!   ASCII whitespace is trimmed from a line's ends (#607).
//!
//! What is still not recorded: a line of only ASCII whitespace (no request), and a row SQLite
//! refuses to store (the error is logged, as Python logged it).
//!
//! One difference comes from the move to a process of its own. Python started the follower after
//! Squid, so the file was there; a file missing at that point ended the follower at once. This
//! process starts beside the orchestrator, before Squid has written its log, so it waits for the
//! file to appear and then opens it as Python did (difference ledger).

use std::borrow::Cow;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use rusqlite::Connection;

use super::logdb::{self, Access};
use super::pytext::{self, Line, TextReader};

/// `ProxyMonitor`'s default `log_path`.
pub const ACCESS_LOG: &str = "/var/log/squid/access.log";

/// `ALLOWED_RESULTS`.
const ALLOWED: &[&str] = &[
    "TCP_MISS",
    "TCP_HIT",
    "TCP_MEM_HIT",
    "TCP_REFRESH_HIT",
    "TCP_REFRESH_MISS",
    "TCP_TUNNEL",
];

/// `BLOCKED_RESULTS`.
const BLOCKED: &[&str] = &["TCP_DENIED"];

/// The action of a row whose result is in neither list, or whose line did not read as an entry.
pub const UNKNOWN: &str = "unknown";

/// What `_parse_squid_log_line` returns, the status code unparsed (Python's `int()` of it can
/// raise, and the INSERT can refuse it). A result in neither of Python's lists is [`UNKNOWN`].
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub timestamp: f64,
    pub client_ip: String,
    pub method: String,
    pub url: String,
    pub status_code: String,
    pub squid_result: String,
    pub action: &'static str,
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// The whitespace trimmed from a line's ends, and all a line may hold to be no request: ASCII's
/// (` `, `\t`, `\n`, `\r`, VT, FF). Python stripped Unicode's, which takes U+00A0 and the like
/// off the end of an unparsed line (#607).
fn is_line_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{b}' | '\u{c}')
}

/// The fields of a line: what lies between the ASCII spaces of Squid's `squid` logformat
/// (`%ts.%03tu %6tr %>a %Ss/%03>Hs %<st %rm %ru %[un %Sh/%<a %mt`; `%6tr` pads with more of them).
/// Nothing else separates: Squid writes U+00A0 from a request's path or host raw, and Python's
/// `\s` ended the URL there, so a client could keep the rest of its URL out of the row (#607).
fn tokens(line: &str) -> impl Iterator<Item = &str> {
    line.split(' ').filter(|t| !t.is_empty())
}

/// `SQUID_LOG_PATTERN.match(line)` and the classification:
///
/// `^(\d+\.\d+)\s+\d+\s+(\S+)\s+(\S+)/(\d+)\s+\d+\s+(\S+)\s+(\S+)`
///
/// Every `\S+` here is bounded by a separator on both sides, so the pattern reads whole tokens:
/// the time, the elapsed time, the client, `result/status` (split at its last `/`, the
/// backtracking `\S+` gives that), the size, the method and the URL. Anything after the URL is
/// ignored. Here `\s` is the ASCII space alone and `\S` anything else ([`tokens`], #607), and
/// `\d` is ASCII (difference ledger, as for the config's integers).
pub fn parse(line: &str) -> Option<Entry> {
    // `^` with no separator allowed before the time
    if line.starts_with(' ') {
        return None;
    }
    let mut t = tokens(line);
    let ts = t.next()?;
    let (int, frac) = ts.split_once('.')?;
    if !digits(int) || !digits(frac) {
        return None;
    }
    if !digits(t.next()?) {
        return None;
    }
    let client_ip = t.next()?;
    let (squid_result, status) = t.next()?.rsplit_once('/')?;
    if squid_result.is_empty() || !digits(status) {
        return None;
    }
    if !digits(t.next()?) {
        return None;
    }
    let method = t.next()?;
    let url = t.next()?;
    let action = if ALLOWED.contains(&squid_result) {
        "allowed"
    } else if BLOCKED.contains(&squid_result) {
        "blocked"
    } else {
        UNKNOWN
    };
    Some(Entry {
        // digits, a dot, digits: always a float (an overlong one is inf, as for Python)
        timestamp: ts.parse().ok()?,
        client_ip: client_ip.into(),
        method: method.into(),
        url: url.into(),
        status_code: status.into(),
        squid_result: squid_result.into(),
        action,
    })
}

/// What became of one line.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Only whitespace: no request to record
    Skipped,
    Recorded,
    /// Recorded with a note: not read as Python read it
    Noted,
    /// The INSERT failed; logged, and the follower goes on
    Failed,
}

/// `s` with its control characters escaped, for the gateway's own log: a URL is a client's text,
/// and a terminal showing the log must not take an escape sequence from it.
fn inert(s: &str) -> Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return Cow::Borrowed(s);
    }
    Cow::Owned(
        s.chars()
            .map(|c| {
                if c.is_control() {
                    c.escape_default().collect()
                } else {
                    c.to_string()
                }
            })
            .collect(),
    )
}

/// One line as `readline()` gave it, recorded as a row unless it is only ASCII whitespace.
pub fn handle(conn: &mut Connection, line: &Line) -> Outcome {
    let text = line.text.trim_matches(is_line_space);
    if text.is_empty() {
        return Outcome::Skipped;
    }
    // a status code Python's `int()` raised on (more than 4300 digits) or SQLite cannot store is
    // not Squid's format: the line is kept whole (#510, #587)
    let entry = parse(text).and_then(|e| {
        if e.status_code.len() > pytext::INT_MAX_STR_DIGITS {
            return None;
        }
        let status: i64 = e.status_code.parse().ok()?;
        Some((e, status))
    });
    let words = [entry.is_none(), line.undecodable, line.truncated];
    let note: Vec<&str> = logdb::PROXY_NOTES
        .iter()
        .zip(words)
        .filter_map(|(w, on)| on.then_some(*w))
        .collect();
    let note = (!note.is_empty()).then(|| note.join(" "));
    let access = match &entry {
        Some((e, status)) => Access {
            timestamp: e.timestamp,
            client_ip: Some(&e.client_ip),
            method: Some(&e.method),
            url: &e.url,
            status_code: Some(*status),
            squid_result: Some(&e.squid_result),
            action: e.action,
            note: note.as_deref(),
        },
        None => Access {
            timestamp: super::now(),
            client_ip: None,
            method: None,
            url: text,
            status_code: None,
            squid_result: None,
            action: UNKNOWN,
            note: note.as_deref(),
        },
    };
    match logdb::record_access(conn, &access) {
        Ok(()) => {
            if let Some((e, status)) = entry.as_ref().filter(|(e, _)| e.action == "blocked") {
                log::info!(
                    "Proxy access blocked client_ip={} url={} status_code={status}",
                    inert(&e.client_ip),
                    inert(&e.url)
                );
            }
            if note.is_some() {
                Outcome::Noted
            } else {
                Outcome::Recorded
            }
        }
        Err(err) => {
            log::error!("Failed to record proxy access: {err}");
            Outcome::Failed
        }
    }
}

/// The longest wait between two tries after a failed open or read.
pub const RETRY_MAX: Duration = Duration::from_secs(30);
const RETRY_FIRST: Duration = Duration::from_millis(500);

/// The wait before the next try: half a second, doubled at each failure up to [`RETRY_MAX`], and
/// half a second again once something succeeds. It cannot spin, and it notices `stop` within a
/// tenth of a second.
struct Retry {
    next: Duration,
}

impl Retry {
    fn new() -> Retry {
        Retry { next: RETRY_FIRST }
    }

    fn reset(&mut self) {
        self.next = RETRY_FIRST;
    }

    /// Waits; false when `stop` was asked for meanwhile.
    fn wait(&mut self, stop: &dyn Fn() -> bool) -> bool {
        let until = std::time::Instant::now() + self.next;
        self.next = (self.next * 2).min(RETRY_MAX);
        loop {
            if stop() {
                return false;
            }
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return true;
            }
            std::thread::sleep(left.min(Duration::from_millis(100)));
        }
    }

    fn failed(&mut self, e: &std::io::Error, stop: &dyn Fn() -> bool) -> bool {
        log::error!(
            "Error following Squid log: {e}; trying again in {:.1}s",
            self.next.as_secs_f64()
        );
        self.wait(stop)
    }
}

/// Waits for `path` to exist, then follows it from its end until `stop`.
pub fn follow(conn: &mut Connection, path: &Path, stop: &dyn Fn() -> bool) {
    log::info!("Starting proxy monitor...");
    Follower::new(conn).follow(path, None, stop);
    log::info!("Proxy monitor stopped");
}

/// 1, 10, 100, ...: when a noted line is worth a warning, so the log stays bounded.
fn is_power_of_ten(mut n: u64) -> bool {
    while n >= 10 && n % 10 == 0 {
        n /= 10;
    }
    n == 1
}

/// What the path holds now, compared with the file being read.
enum Moved {
    /// The same file, no shorter than what was read of it (or the path names nothing just now:
    /// the old file is kept until a new one appears, as `tail -F` keeps it)
    No,
    /// The same file, shorter than what was read of it
    Truncated,
    /// Another file: the old one was rotated away
    Replaced(File),
}

fn moved(path: &Path, file: &File) -> Moved {
    let (Ok(now), Ok(open)) = (std::fs::metadata(path), file.metadata()) else {
        return Moved::No;
    };
    if (now.dev(), now.ino()) != (open.dev(), open.ino()) {
        return match File::open(path) {
            Ok(f) => Moved::Replaced(f),
            Err(_) => Moved::No,
        };
    }
    let mut at = file;
    match at.stream_position() {
        Ok(pos) if open.len() < pos => Moved::Truncated,
        _ => Moved::No,
    }
}

/// The follower's state: the connection, and how many lines were recorded with a note.
struct Follower<'a> {
    conn: &'a mut Connection,
    noted: u64,
}

impl<'a> Follower<'a> {
    fn new(conn: &'a mut Connection) -> Self {
        Follower { conn, noted: 0 }
    }

    fn record(&mut self, line: &Line) {
        if handle(self.conn, line) == Outcome::Noted {
            self.noted = self.noted.saturating_add(1);
            if is_power_of_ten(self.noted) {
                log::warn!(
                    "Recorded Squid log lines with a note (proxy_logs.note) count={}",
                    self.noted
                );
            }
        }
    }

    /// `path` once it can be opened: waits while it names nothing, and tries again after a wait
    /// that grows when opening it fails otherwise. None once `stop` is asked for.
    fn open(path: &Path, retry: &mut Retry, stop: &dyn Fn() -> bool) -> Option<File> {
        loop {
            if stop() {
                return None;
            }
            match File::open(path) {
                Ok(f) => return Some(f),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    std::thread::sleep(Duration::from_millis(500));
                }
                Err(e) => {
                    if !retry.failed(&e, stop) {
                        return None;
                    }
                }
            }
        }
    }

    /// `_follow_log`: `file` (or `path` once it opens) from its end, then through rotation,
    /// truncation and failed reads, until `stop`.
    fn follow(&mut self, path: &Path, mut file: Option<File>, stop: &dyn Fn() -> bool) {
        let mut retry = Retry::new();
        let mut reader = loop {
            let Some(mut f) = file.take().or_else(|| Self::open(path, &mut retry, stop)) else {
                return;
            };
            match f.seek(SeekFrom::End(0)) {
                Ok(_) => break TextReader::new(f),
                // opened again from the path after the wait
                Err(e) => {
                    if !retry.failed(&e, stop) {
                        return;
                    }
                }
            }
        };
        retry.reset();
        while !stop() {
            let line = match reader.readline() {
                Ok(line) => line,
                Err(e) => {
                    if !retry.failed(&e, stop) {
                        return;
                    }
                    // the reader goes on from where it was, unless the path names another file
                    if let Moved::Replaced(new) = moved(path, reader.get_ref()) {
                        log::info!("Squid log replaced; following the new file");
                        reader = TextReader::new(new);
                    }
                    continue;
                }
            };
            retry.reset();
            if !line.text.is_empty() {
                self.record(&line);
                continue;
            }
            match moved(path, reader.get_ref()) {
                Moved::No => std::thread::sleep(Duration::from_millis(500)),
                Moved::Truncated => {
                    log::info!("Squid log truncated; reading it from the start");
                    let mut file = reader.into_inner();
                    let rewound = file.seek(SeekFrom::Start(0));
                    reader = TextReader::new(file);
                    if let Err(e) = rewound {
                        if !retry.failed(&e, stop) {
                            return;
                        }
                    }
                }
                Moved::Replaced(new) => {
                    // what the writer put in the old file before it let go of it
                    while !stop() {
                        match reader.readline() {
                            Ok(line) if !line.text.is_empty() => self.record(&line),
                            Ok(_) => break,
                            Err(e) => {
                                log::error!("Error following Squid log: {e}");
                                break;
                            }
                        }
                    }
                    log::info!("Squid log rotated; following the new file");
                    reader = TextReader::new(new);
                }
            }
        }
    }
}

/// `_follow_log` once the file is open, following `path` through rotation.
pub fn follow_open(conn: &mut Connection, path: &Path, file: File, stop: &dyn Fn() -> bool) {
    Follower::new(conn).follow(path, Some(file), stop);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn entry(line: &str) -> Entry {
        parse(line).unwrap()
    }

    /// test_proxy_monitor.py: the parse cases
    #[test]
    fn it_parses_what_python_parsed() {
        let e = entry("1234567890.123 100 192.168.1.5 TCP_DENIED/403 0 CONNECT blocked.com:443 - HIER_NONE/- -");
        assert_eq!(
            e,
            Entry {
                timestamp: 1234567890.123,
                client_ip: "192.168.1.5".into(),
                method: "CONNECT".into(),
                url: "blocked.com:443".into(),
                status_code: "403".into(),
                squid_result: "TCP_DENIED".into(),
                action: "blocked",
            }
        );
        let e = entry("1234567890.456 50 10.0.0.10 TCP_MISS/200 1234 GET http://example.com/page.html - DIRECT/93.184.216.34 text/html");
        assert_eq!(
            (e.status_code.as_str(), e.squid_result.as_str(), e.action),
            ("200", "TCP_MISS", "allowed")
        );
        assert_eq!(
            (e.method.as_str(), e.url.as_str()),
            ("GET", "http://example.com/page.html")
        );
        let e = entry("1234567890.789 5 10.0.0.10 TCP_HIT/200 5678 GET http://cached.com/resource - HIER_DIRECT/- text/html");
        assert_eq!((e.squid_result.as_str(), e.action), ("TCP_HIT", "allowed"));
        let e = entry("1234567890.100 200 172.20.0.5 TCP_TUNNEL/200 12345 CONNECT example.com:443 - HIER_DIRECT/93.184.216.34 -");
        assert_eq!(
            (e.squid_result.as_str(), e.action, e.method.as_str()),
            ("TCP_TUNNEL", "allowed", "CONNECT")
        );
        let e = entry("1234567890.789 200 172.20.0.5 TCP_DENIED/403 0 CONNECT malicious.com:8443 - HIER_NONE/- -");
        assert_eq!(
            (e.url.as_str(), e.status_code.as_str()),
            ("malicious.com:8443", "403")
        );
        // a result in neither list: Python skipped it; it is read, as unknown (#587)
        let e = entry("1234567890.456 50 10.0.0.10 TCP_UNKNOWN_THING/500 0 GET http://example.com - DIRECT/- -");
        assert_eq!(
            (e.squid_result.as_str(), e.action),
            ("TCP_UNKNOWN_THING", UNKNOWN)
        );
        assert_eq!(parse("Invalid log format"), None);
    }

    #[test]
    fn it_matches_the_way_the_pattern_does() {
        // result/status splits at the last slash: the result is `TCP_MISS/x`, which is neither
        assert_eq!(
            entry("1.5 0 c TCP_MISS/x/200 0 GET u").squid_result,
            "TCP_MISS/x"
        );
        assert_eq!(entry("1.5 0 c TCP_MISS/x/200 0 GET u").action, UNKNOWN);
        assert_eq!(parse("1.5 0 c TCP_MISS/200x 0 GET u"), None);
        assert_eq!(parse("1.5 0 c /200 0 GET u"), None);
        // runs of ASCII spaces separate (`%6tr` pads); nothing after the URL matters
        let e = entry("1.5      0 c TCP_HIT/200  0 GET u trailing junk");
        assert_eq!((e.client_ip.as_str(), e.url.as_str()), ("c", "u"));
        // the URL is required; a leading space is not allowed (the caller trims)
        assert_eq!(parse("1.5 0 c TCP_HIT/200 0 GET"), None);
        assert_eq!(parse(" 1.5 0 c TCP_HIT/200 0 GET u"), None);
        // the time needs digits on both sides of one dot
        assert_eq!(parse("1. 0 c TCP_HIT/200 0 GET u"), None);
        assert_eq!(parse("1.2.3 0 c TCP_HIT/200 0 GET u"), None);
        assert_eq!(entry("007.50 0 c TCP_HIT/200 0 GET u").timestamp, 7.5);
    }

    /// #607: only the ASCII space separates. Python's `\s` also took a tab, U+001F, U+00A0 and
    /// the rest of Unicode's whitespace, so a URL Squid wrote with a raw U+00A0 ended there
    #[test]
    fn only_the_ascii_space_separates_fields() {
        let e = entry("1.5 0 c TCP_HIT/200 0 GET http://x/a\u{a0}-\u{a0}HIER_DIRECT/1.2.3.4 - x");
        assert_eq!(e.url, "http://x/a\u{a0}-\u{a0}HIER_DIRECT/1.2.3.4");
        for ws in [
            '\t', '\u{b}', '\u{c}', '\u{1c}', '\u{1f}', '\u{85}', '\u{a0}', '\u{1680}', '\u{2000}',
            '\u{2028}', '\u{202f}', '\u{3000}',
        ] {
            let e = entry(&format!("1.5 0 c TCP_HIT/200 0 GET u{ws}v w"));
            assert_eq!(e.url, format!("u{ws}v"), "{:?}", ws);
            assert_eq!(e.method, "GET");
            // between other fields it separates nothing: the line is not an entry
            assert_eq!(parse(&format!("1.5{ws}0 c TCP_HIT/200 0 GET u")), None);
            assert_eq!(parse(&format!("1.5 0 c{ws}TCP_HIT/200 0 GET u")), None);
        }
    }

    fn db() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = logdb::open(&dir.path().join("gw.db")).unwrap();
        logdb::init_proxy(&mut conn).unwrap();
        (dir, conn)
    }

    /// Every row, as (client_ip, url, action, note); an unparsed row's client is `-`.
    fn rows(conn: &Connection) -> Vec<(String, String, String, Option<String>)> {
        conn.prepare(
            "SELECT COALESCE(client_ip, '-'), url, action, note FROM proxy_logs ORDER BY rowid",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }

    /// test_proxy_monitor.py `it_handles_record_exception`: a failed INSERT is logged and the
    /// follower goes on; and the status codes Python could not take, kept whole (#587)
    #[test]
    fn the_status_code_decides_between_a_row_and_an_unparsed_row() {
        let (_d, mut conn) = db();
        let line = |status: &str| Line::text(&format!("1.5 0 c TCP_DENIED/{status} 0 GET u\n"));
        assert_eq!(handle(&mut conn, &line("403")), Outcome::Recorded);
        assert_eq!(
            handle(&mut conn, &line("9223372036854775808")),
            Outcome::Noted
        );
        let long = "4".repeat(4301);
        assert_eq!(handle(&mut conn, &line(&long)), Outcome::Noted);
        let got = rows(&conn);
        assert_eq!(got[0], ("c".into(), "u".into(), "blocked".into(), None));
        assert_eq!(
            got[1],
            (
                "-".into(),
                "1.5 0 c TCP_DENIED/9223372036854775808 0 GET u".into(),
                UNKNOWN.into(),
                Some("unparsed".into())
            )
        );
        assert_eq!(got[2].1, format!("1.5 0 c TCP_DENIED/{long} 0 GET u"));
        conn.execute_batch("DROP TABLE proxy_logs").unwrap();
        assert_eq!(handle(&mut conn, &line("403")), Outcome::Failed);
    }

    /// #587: every line that holds more than whitespace is a row, and nothing in it can take it
    /// out: a result in neither list, a line that does not read as an entry, bytes that are not
    /// UTF-8, a line too long. What a client wrote is stored as text, not interpreted
    #[test]
    fn every_line_squid_writes_is_a_row() {
        let (_d, mut conn) = db();
        let rec = |conn: &mut Connection, l: Line| handle(conn, &l);
        assert_eq!(rec(&mut conn, Line::text("  \t \n")), Outcome::Skipped);
        assert_eq!(rec(&mut conn, Line::text("")), Outcome::Skipped);
        assert_eq!(
            rec(&mut conn, Line::text("\u{b}\u{c}\r\n")),
            Outcome::Skipped
        );
        let before = super::super::now();
        for (line, want) in [
            (
                "1.5 0 10.0.0.2 TCP_MISS_ABORTED/200 0 GET http://x/\n",
                Outcome::Recorded,
            ),
            (
                "1.5 0 10.0.0.2 NONE_NONE/400 0 NONE error:invalid-request\n",
                Outcome::Recorded,
            ),
            ("Invalid log format\n", Outcome::Noted),
        ] {
            assert_eq!(rec(&mut conn, Line::text(line)), want, "{line}");
        }
        // control characters, markup, U+FFFD where bytes were not UTF-8, a cut line
        let hostile = "1.5 0 10.0.0.2 TCP_DENIED/403 0 <b>GET</b> \
                       http://x/\u{1b}[2J\u{7}\u{0}<script>alert(1)</script>\u{fffd}\u{202e}";
        let n = rec(
            &mut conn,
            Line {
                text: format!("{hostile}\n"),
                undecodable: true,
                truncated: true,
            },
        );
        assert_eq!(n, Outcome::Noted);
        let got = rows(&conn);
        assert_eq!(
            got[0],
            ("10.0.0.2".into(), "http://x/".into(), UNKNOWN.into(), None)
        );
        assert_eq!(got[1].2, UNKNOWN);
        assert_eq!(
            got[2],
            (
                "-".into(),
                "Invalid log format".into(),
                UNKNOWN.into(),
                Some("unparsed".into())
            )
        );
        let ts: f64 = conn
            .query_row(
                "SELECT timestamp FROM proxy_logs WHERE note = 'unparsed'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(ts >= before && ts < before + 60.0, "{ts}");
        assert_eq!(
            got[3],
            (
                "10.0.0.2".into(),
                "http://x/\u{1b}[2J\u{7}\u{0}<script>alert(1)</script>\u{fffd}\u{202e}".into(),
                "blocked".into(),
                Some("undecodable truncated".into())
            )
        );
        let method: String = conn
            .query_row("SELECT method FROM proxy_logs WHERE rowid = 4", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(method, "<b>GET</b>");
        // what the gateway's own log shows of it
        assert_eq!(
            inert("http://x/\u{1b}[2J\u{7}\u{0}<a>"),
            "http://x/\\u{1b}[2J\\u{7}\\u{0}<a>"
        );
        assert!(matches!(inert("http://x/"), Cow::Borrowed(_)));
    }

    /// #607: only ASCII whitespace is trimmed from a line's ends or makes it blank; Python's
    /// `strip()` also took U+00A0 and the rest of Unicode's off an unparsed line, or out of the row
    #[test]
    fn only_ascii_whitespace_is_trimmed() {
        let (_d, mut conn) = db();
        for line in [
            " 1.5 0 c TCP_HIT/200 0 GET http://x/\u{a0} \t\n",
            "Invalid\u{2028}\u{a0}\n",
            "\u{a0}\u{3000}\n",
        ] {
            assert_ne!(
                handle(&mut conn, &Line::text(line)),
                Outcome::Skipped,
                "{line:?}"
            );
        }
        let got = rows(&conn);
        assert_eq!(got[0].1, "http://x/\u{a0}");
        assert_eq!(got[0].3, None);
        assert_eq!(got[1].1, "Invalid\u{2028}\u{a0}");
        assert_eq!(got[2].1, "\u{a0}\u{3000}");
        assert_eq!(got[2].3.as_deref(), Some("unparsed"));
    }

    /// What Squid 6.13 (the image's) wrote with the gateway's `squid` logformat for requests that
    /// carried raw control bytes, one line per request, in this order (#597):
    ///
    /// 1. a path holding CR and then a whole forged log line (its spaces as `%20`)
    /// 2. the same with the forged line's spaces raw
    /// 3. a path holding LF (two lines: the 400, and the transaction it ended)
    /// 4. a CONNECT target holding CR
    /// 5. a method holding CR
    /// 6. a path holding NUL
    /// 7. a path holding VT; 8. a path holding 0xff
    /// 9. to 12. an origin's Content-Type holding CR, SOH, ESC and DEL
    ///
    /// and then (#607), from a path or host holding U+00A0 (Squid writes it raw, where it
    /// percent-encodes NEL, U+2028, U+3000 and the other Unicode whitespace):
    ///
    /// 13. a path holding U+00A0; 14. a path holding a log line's tail joined by U+00A0
    /// 15. a host holding U+00A0 (no name resolves in the container: aborted)
    const SQUID_CONTROL_BYTES: &[u8] =
        include_bytes!("../../tests/fixtures/squid_access_control_bytes.txt");

    /// #597: the reader ends a line at a lone CR as Python's universal newlines did, so a CR that
    /// Squid wrote from a request would let a client write a second line, a row for a request
    /// that never happened. Squid writes none: CR ends the URL or the header value it is in, and
    /// the rest is dropped; LF ends the request line. So each request is one line and one row,
    /// from the client that sent it. relay/tests/image/template-squid.sh checks the Squid in the
    /// image still does this.
    #[test]
    fn a_control_byte_in_a_request_makes_no_line_of_its_own() {
        assert!(!SQUID_CONTROL_BYTES.contains(&b'\r'));
        let (_d, mut conn) = db();
        let mut r = TextReader::new(SQUID_CONTROL_BYTES);
        loop {
            let line = r.readline().unwrap();
            if line.text.is_empty() {
                break;
            }
            assert!(line.text.ends_with('\n'), "{:?}", line.text);
            handle(&mut conn, &line);
        }
        let got = rows(&conn);
        let base = "http://127.0.0.1:8080";
        let forged = "1700000000.000%20%20%20%20%20%200%2010.9.9.9%20TCP_MISS/200%201%20GET%20\
                      http://forged.example/%20-%20HIER_DIRECT/1.2.3.4%20text/html";
        assert_eq!(got.len(), 16, "{got:#?}");
        for (row, url) in got.iter().zip([
            format!("{base}/p{forged}"),
            format!("{base}/a"),
            format!("{base}/a"),
            "error:transaction-end-before-headers".into(),
            "hz.test:443".into(),
            "EThttp://127.0.0.1:8080/".into(),
            "error:invalid-request".into(),
            format!("{base}/p%0Bz"),
            format!("{base}/p\u{fffd}z"),
            format!("{base}/ct/0d"),
            format!("{base}/ct/01"),
            format!("{base}/ct/1b"),
            format!("{base}/ct/7f"),
            format!("{base}/p\u{a0}z"),
            format!("{base}/a\u{a0}-\u{a0}HIER_DIRECT/1.2.3.4\u{a0}text/html"),
            "http://n\u{a0}b.test/".into(),
        ]) {
            assert_eq!(row.0, "127.0.0.1", "{row:?}");
            assert_eq!(row.1, url);
            let note = url.contains('\u{fffd}').then_some("undecodable");
            assert_eq!(row.3.as_deref(), note, "{row:?}");
        }
    }

    #[test]
    fn the_wait_doubles_up_to_its_limit_and_starts_again() {
        let mut r = Retry::new();
        let mut seen = Vec::new();
        for _ in 0..9 {
            seen.push(r.next.as_millis());
            r.next = (r.next * 2).min(RETRY_MAX);
        }
        assert_eq!(
            seen,
            [500, 1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000]
        );
        r.reset();
        assert_eq!(r.next, RETRY_FIRST);
        // a stop ends the wait at once
        let started = std::time::Instant::now();
        r.next = RETRY_MAX;
        assert!(!r.wait(&|| true));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn it_warns_at_powers_of_ten() {
        let warned: Vec<u64> = (1..=1000).filter(|&n| is_power_of_ten(n)).collect();
        assert_eq!(warned, [1, 10, 100, 1000]);
        assert!(!is_power_of_ten(0));
    }

    /// #587: a line that is not UTF-8 is recorded, the bytes replaced and the row marked; the rows
    /// before and after it are recorded, and the follower is still running
    #[test]
    fn a_line_that_is_not_utf8_is_recorded_replaced_and_marked() {
        let (dir, conn) = db();
        let log = dir.path().join("access.log");
        std::fs::write(&log, "").unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (s2, l2) = (stop.clone(), log.clone());
        let file = File::open(&log).unwrap();
        let t = std::thread::spawn(move || {
            let mut conn = conn;
            follow_open(&mut conn, &l2, file, &|| {
                s2.load(std::sync::atomic::Ordering::SeqCst)
            });
        });
        std::thread::sleep(Duration::from_millis(300));
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
            f.write_all(
                b"1.0 0 before TCP_MISS/200 0 GET http://example.com/\n\
                  2.0 0 bad TCP_MISS/200 0 GET http://example.com/\xff\n\
                  3.0 0 after TCP_DENIED/403 0 GET http://example.org/\n",
            )
            .unwrap();
        }
        let check = logdb::open(&dir.path().join("gw.db")).unwrap();
        let ips = || -> Vec<String> {
            check
                .prepare("SELECT client_ip FROM proxy_logs ORDER BY rowid")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while ips().len() < 3 {
            assert!(!t.is_finished(), "the follower ended: {:?}", ips());
            assert!(std::time::Instant::now() < deadline, "rows: {:?}", ips());
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(ips(), ["before", "bad", "after"]);
        let (url, note): (String, Option<String>) = check
            .query_row(
                "SELECT url, note FROM proxy_logs WHERE client_ip = 'bad'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(url, "http://example.com/\u{fffd}");
        assert_eq!(note.as_deref(), Some("undecodable"));
        assert!(!t.is_finished());
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        t.join().unwrap();
    }

    /// test_proxy_monitor.py `it_stops_monitoring`; and following from the end of the file
    #[test]
    fn it_reads_only_what_is_written_after_it_opened() {
        let (dir, conn) = db();
        let log = dir.path().join("access.log");
        std::fs::write(&log, "1.0 0 old TCP_MISS/200 0 GET u\n").unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (s2, l2) = (stop.clone(), log.clone());
        let file = File::open(&l2).unwrap();
        let t = std::thread::spawn(move || {
            let mut conn = conn;
            follow_open(&mut conn, &l2, file, &|| {
                s2.load(std::sync::atomic::Ordering::SeqCst)
            });
        });
        // the seek happens on the thread: give it a moment before appending
        std::thread::sleep(Duration::from_millis(300));
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
            f.write_all(b"2.0 0 new TCP_DENIED/403 0 CONNECT x:443\n")
                .unwrap();
        }
        let check = logdb::open(&dir.path().join("gw.db")).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let n: i64 = check
                .query_row("SELECT COUNT(*) FROM proxy_logs", [], |r| r.get(0))
                .unwrap();
            if n > 0 {
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(100));
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        t.join().unwrap();
        let ips: Vec<String> = check
            .prepare("SELECT client_ip FROM proxy_logs")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(ips, ["new"]);
    }

    /// A follower on `log` (which must exist), its rows read through another connection.
    struct Running {
        dir: tempfile::TempDir,
        log: std::path::PathBuf,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Running {
        fn start(initial: &[u8]) -> Running {
            let (dir, conn) = db();
            let log = dir.path().join("access.log");
            std::fs::write(&log, initial).unwrap();
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (s2, l2) = (stop.clone(), log.clone());
            let thread = std::thread::spawn(move || {
                let mut conn = conn;
                follow(&mut conn, &l2, &|| {
                    s2.load(std::sync::atomic::Ordering::SeqCst)
                });
            });
            // the seek to the end happens on the thread
            std::thread::sleep(Duration::from_millis(300));
            Running {
                dir,
                log,
                stop,
                thread: Some(thread),
            }
        }

        fn append(&self, bytes: &[u8]) {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&self.log)
                .unwrap();
            f.write_all(bytes).unwrap();
        }

        fn ips(&self) -> Vec<String> {
            logdb::open(&self.dir.path().join("gw.db"))
                .unwrap()
                .prepare("SELECT COALESCE(client_ip, '-') FROM proxy_logs ORDER BY rowid")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        }

        /// Waits until `n` rows are there, failing if the follower ends first.
        fn wait_for(&self, n: usize) -> Vec<String> {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                let ips = self.ips();
                if ips.len() >= n {
                    return ips;
                }
                let ended = self.thread.as_ref().is_none_or(|t| t.is_finished());
                assert!(!ended, "the follower ended: {ips:?}");
                assert!(std::time::Instant::now() < deadline, "rows: {ips:?}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// #510: a status code too long for Python's `int()` ended the follower; the line is kept
    /// whole as an unparsed row (#587)
    #[test]
    fn a_status_code_python_could_not_read_does_not_end_the_follower() {
        let r = Running::start(b"");
        r.append(
            format!(
                "1.0 0 long TCP_DENIED/{} 0 GET u\n2.0 0 after TCP_DENIED/403 0 GET u\n",
                "4".repeat(4301)
            )
            .as_bytes(),
        );
        assert_eq!(r.wait_for(2), ["-", "after"]);
    }

    /// #510: a rotated log is followed; what was left in the old file is read first, and the new
    /// file from its start
    #[test]
    fn a_rotated_log_is_followed() {
        let r = Running::start(b"");
        r.append(b"1.0 0 before TCP_MISS/200 0 GET u\n");
        assert_eq!(r.wait_for(1), ["before"]);
        // as `squid -k rotate` does it: renamed, written once more, then a new file
        let old = r.dir.path().join("access.log.0");
        std::fs::rename(&r.log, &old).unwrap();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&old).unwrap();
            f.write_all(b"2.0 0 last TCP_MISS/200 0 GET u\n").unwrap();
        }
        std::fs::write(&r.log, b"3.0 0 new TCP_MISS/200 0 GET u\n").unwrap();
        assert_eq!(r.wait_for(3), ["before", "last", "new"]);
        r.append(b"4.0 0 later TCP_DENIED/403 0 GET u\n");
        assert_eq!(r.wait_for(4), ["before", "last", "new", "later"]);
    }

    /// A log truncated in place (logrotate's `copytruncate`) is read again from its start
    #[test]
    fn a_truncated_log_is_read_from_its_start() {
        let r = Running::start(b"");
        r.append(b"1.0 0 before-a-long-line TCP_MISS/200 0 GET http://example.com/long\n");
        assert_eq!(r.wait_for(1), ["before-a-long-line"]);
        std::fs::write(&r.log, b"").unwrap();
        // the reader sees the shorter file before anything is written to it again
        std::thread::sleep(Duration::from_millis(1200));
        r.append(b"2.0 0 after TCP_MISS/200 0 GET u\n");
        assert_eq!(r.wait_for(2), ["before-a-long-line", "after"]);
    }

    /// While the path names nothing (between the rename and the new file), the old file is kept
    #[test]
    fn a_missing_path_keeps_the_old_file() {
        let r = Running::start(b"");
        let old = r.dir.path().join("access.log.0");
        std::fs::rename(&r.log, &old).unwrap();
        std::thread::sleep(Duration::from_millis(700));
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&old).unwrap();
            f.write_all(b"1.0 0 still TCP_MISS/200 0 GET u\n").unwrap();
        }
        assert_eq!(r.wait_for(1), ["still"]);
    }

    /// Whether this process holds `path` open.
    fn opened(path: &Path) -> bool {
        std::fs::read_dir("/proc/self/fd").unwrap().any(|e| {
            e.ok()
                .and_then(|e| std::fs::read_link(e.path()).ok())
                .is_some_and(|l| l == path)
        })
    }

    fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !f() {
            assert!(std::time::Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A follower on `log`, started however the test sets the path up.
    fn spawn(
        conn: Connection,
        log: &Path,
    ) -> (
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (s2, l2) = (stop.clone(), log.to_path_buf());
        let t = std::thread::spawn(move || {
            let mut conn = conn;
            follow(&mut conn, &l2, &|| {
                s2.load(std::sync::atomic::Ordering::SeqCst)
            });
        });
        (stop, t)
    }

    fn client_ips(dir: &tempfile::TempDir) -> Vec<String> {
        logdb::open(&dir.path().join("gw.db"))
            .unwrap()
            .prepare("SELECT client_ip FROM proxy_logs ORDER BY rowid")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// #587: a read that fails does not end the follower: it is logged and tried again, and once
    /// the path names a file that reads, its lines are recorded
    #[test]
    fn a_failed_read_is_tried_again() {
        let (dir, conn) = db();
        let log = dir.path().join("access.log");
        // a directory opens, and reading it fails (EISDIR)
        std::fs::create_dir(&log).unwrap();
        let (stop, t) = spawn(conn, &log);
        wait_until("the follower opens the directory", || opened(&log));
        std::thread::sleep(Duration::from_millis(700));
        assert!(!t.is_finished(), "the follower ended at the failed read");
        std::fs::remove_dir(&log).unwrap();
        std::fs::write(&log, b"").unwrap();
        wait_until("the follower opens the file", || {
            opened(&log) || t.is_finished()
        });
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
            f.write_all(b"1.0 0 read TCP_MISS/200 0 GET u\n").unwrap();
        }
        wait_until("the row", || {
            !client_ips(&dir).is_empty() || t.is_finished()
        });
        assert_eq!(client_ips(&dir), ["read"]);
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        t.join().unwrap();
    }

    /// #587: a path that cannot be opened (not only one that is missing) is tried again
    #[test]
    fn a_failed_open_is_tried_again() {
        let (dir, conn) = db();
        // the parent is a file: opening fails with ENOTDIR
        let parent = dir.path().join("squid");
        std::fs::write(&parent, b"").unwrap();
        let log = parent.join("access.log");
        let (stop, t) = spawn(conn, &log);
        std::thread::sleep(Duration::from_millis(700));
        assert!(!t.is_finished(), "the follower ended at the failed open");
        std::fs::remove_file(&parent).unwrap();
        std::fs::create_dir(&parent).unwrap();
        std::fs::write(&log, b"").unwrap();
        wait_until("the follower opens the file", || {
            opened(&log) || t.is_finished()
        });
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
            f.write_all(b"1.0 0 opened TCP_MISS/200 0 GET u\n").unwrap();
        }
        wait_until("the row", || {
            !client_ips(&dir).is_empty() || t.is_finished()
        });
        assert_eq!(client_ips(&dir), ["opened"]);
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        t.join().unwrap();
    }

    /// #587: a line of a megabyte is one row, cut, and the follower's next line is read as usual
    #[test]
    fn a_line_of_a_megabyte_is_one_cut_row() {
        let r = Running::start(b"");
        let mut big = b"1.0 0 big TCP_MISS/200 0 GET http://x/".to_vec();
        big.extend(std::iter::repeat_n(b'a', 1 << 20));
        big.extend_from_slice(b"\n2.0 0 next TCP_MISS/200 0 GET u\n");
        r.append(&big);
        assert_eq!(r.wait_for(2), ["big", "next"]);
        let (len, note): (i64, Option<String>) = logdb::open(&r.dir.path().join("gw.db"))
            .unwrap()
            .query_row(
                "SELECT length(url), note FROM proxy_logs WHERE client_ip = 'big'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(len < pytext::MAX_LINE as i64, "{len}");
        assert_eq!(note.as_deref(), Some("truncated"));
    }
}
