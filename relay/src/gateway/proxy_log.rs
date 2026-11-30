//! The proxy follower: Squid's `/var/log/squid/access.log` into `proxy_logs`, both what Squid let
//! through and what it refused. The port of `src/proxy_monitor.py`.
//!
//! Python opened the file once, went to its end, and read on from there every half second, the way
//! `tail -f` does without `-F`; a read that fails ends the follower for good.
//!
//! Where this departs from Python (difference ledger, #510), it is so that nothing in a line, and
//! no rotation, switches off what the operator sees:
//!
//! - A byte that is not UTF-8, or a character cut in half by the writer when the reader reaches the
//!   end, stopped Python's follower (`UnicodeDecodeError`). Here the line holding it is skipped and
//!   counted, and the follower goes on.
//! - A status code too long for Python's `int()` stopped it too. Here that line is skipped.
//! - A rotated file was not followed: Python kept reading the old one. Here the file is followed
//!   by name, the way `tail -F` follows it (and the firewall follower follows ulogd's log): once
//!   the old file is read to its end and the path names another file, that one is read from its
//!   start; a file truncated under the reader is read again from its start.
//!
//! One difference comes from the move to a process of its own. Python started the follower after
//! Squid, so the file was there; a file missing at that point ended the follower at once. This
//! process starts beside the orchestrator, before Squid has written its log, so it waits for the
//! file to appear and then opens it as Python did (difference ledger).

use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use rusqlite::Connection;

use super::logdb::{self, Access};
use super::pytext::{self, TextReader, Undecodable};
use crate::settings::py::{is_space, strip};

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

/// What `_parse_squid_log_line` returns, the status code unparsed (Python's `int()` of it can
/// raise, and the INSERT can refuse it).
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

/// The runs of non-whitespace in `line`, Python's whitespace (`\s` of a `str` pattern).
fn tokens(line: &str) -> impl Iterator<Item = &str> {
    line.split(is_space).filter(|t| !t.is_empty())
}

/// `SQUID_LOG_PATTERN.match(line)` and the classification:
///
/// `^(\d+\.\d+)\s+\d+\s+(\S+)\s+(\S+)/(\d+)\s+\d+\s+(\S+)\s+(\S+)`
///
/// Every `\S+` here is bounded by whitespace on both sides, so the pattern reads whole tokens: the
/// time, the elapsed time, the client, `result/status` (split at its last `/`, the backtracking
/// `\S+` gives that), the size, the method and the URL. Anything after the URL is ignored. `\d` is
/// ASCII here (difference ledger, as for the config's integers).
pub fn parse(line: &str) -> Option<Entry> {
    // `^` with no whitespace allowed before the time
    if line.starts_with(is_space) {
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
        return None;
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
    Skipped,
    Recorded,
    /// The INSERT failed, or the status code was too long to read; logged, and the follower goes
    /// on
    Failed,
}

/// One line as `readline()` gave it.
pub fn handle(conn: &mut Connection, line: &str) -> Outcome {
    let Some(e) = parse(strip(line)) else {
        return Outcome::Skipped;
    };
    // Python's `int()` raised here, outside any handler, and its follower ended (ledger, #510)
    if e.status_code.len() > pytext::INT_MAX_STR_DIGITS {
        log::error!("Failed to record proxy access: the status code has more than 4300 digits");
        return Outcome::Failed;
    }
    let Ok(status_code) = e.status_code.parse::<i64>() else {
        log::error!(
            "Failed to record proxy access: Python int too large to convert to SQLite INTEGER"
        );
        return Outcome::Failed;
    };
    let access = Access {
        timestamp: e.timestamp,
        client_ip: &e.client_ip,
        method: &e.method,
        url: &e.url,
        status_code,
        squid_result: &e.squid_result,
        action: e.action,
    };
    match logdb::record_access(conn, &access) {
        Ok(()) => {
            if e.action == "blocked" {
                log::info!(
                    "Proxy access blocked client_ip={} url={} status_code={status_code}",
                    e.client_ip,
                    e.url
                );
            }
            Outcome::Recorded
        }
        Err(err) => {
            log::error!("Failed to record proxy access: {err}");
            Outcome::Failed
        }
    }
}

/// Waits for `path` to exist, then follows it from its end until `stop` or a read that fails.
pub fn follow(conn: &mut Connection, path: &Path, stop: &dyn Fn() -> bool) {
    log::info!("Starting proxy monitor...");
    let file = loop {
        if stop() {
            return;
        }
        match File::open(path) {
            Ok(f) => break f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => {
                log::error!("Error following Squid log: {e}");
                return;
            }
        }
    };
    follow_open(conn, path, file, stop);
    log::info!("Proxy monitor stopped");
}

/// 1, 10, 100, ...: when a skipped line is worth a warning, so the log stays bounded.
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

/// The lines read so far, and how many were skipped as not UTF-8.
struct Follower<'a> {
    conn: &'a mut Connection,
    undecodable: u64,
}

impl Follower<'_> {
    /// One `readline()`: `Some(true)` for a line, `Some(false)` at the end of what is written,
    /// `None` when the read failed.
    fn step(&mut self, read: std::io::Result<Result<String, Undecodable>>) -> Option<bool> {
        match read {
            Ok(Ok(line)) if line.is_empty() => Some(false),
            Ok(Ok(line)) => {
                handle(self.conn, &line);
                Some(true)
            }
            Ok(Err(Undecodable)) => {
                self.undecodable = self.undecodable.saturating_add(1);
                if is_power_of_ten(self.undecodable) {
                    log::warn!(
                        "Skipped Squid log lines that are not UTF-8 count={}",
                        self.undecodable
                    );
                }
                Some(true)
            }
            Err(e) => {
                log::error!("Error following Squid log: {e}");
                None
            }
        }
    }
}

/// `_follow_log` once the file is open, following `path` through rotation.
pub fn follow_open(conn: &mut Connection, path: &Path, mut file: File, stop: &dyn Fn() -> bool) {
    if let Err(e) = file.seek(SeekFrom::End(0)) {
        log::error!("Error following Squid log: {e}");
        return;
    }
    let mut f = Follower {
        conn,
        undecodable: 0,
    };
    let mut reader = TextReader::new(file);
    while !stop() {
        match f.step(reader.readline()) {
            None => return,
            Some(true) => {}
            Some(false) => match moved(path, reader.get_ref()) {
                Moved::No => std::thread::sleep(Duration::from_millis(500)),
                Moved::Truncated => {
                    log::info!("Squid log truncated; reading it from the start");
                    let mut file = reader.into_inner();
                    if let Err(e) = file.seek(SeekFrom::Start(0)) {
                        log::error!("Error following Squid log: {e}");
                        return;
                    }
                    reader = TextReader::new(file);
                }
                Moved::Replaced(new) => {
                    // what the writer put in the old file before it let go of it
                    while !stop() {
                        match f.step(reader.readline()) {
                            Some(true) => {}
                            Some(false) | None => break,
                        }
                    }
                    log::info!("Squid log rotated; following the new file");
                    reader = TextReader::new(new);
                }
            },
        }
    }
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
        assert_eq!(parse("1234567890.456 50 10.0.0.10 TCP_UNKNOWN_THING/500 0 GET http://example.com - DIRECT/- -"), None);
        assert_eq!(parse("Invalid log format"), None);
    }

    #[test]
    fn it_matches_the_way_the_pattern_does() {
        // result/status splits at the last slash: the result is `TCP_MISS/x`, which is neither
        assert_eq!(parse("1.5 0 c TCP_MISS/x/200 0 GET u"), None);
        assert_eq!(parse("1.5 0 c TCP_MISS/200x 0 GET u"), None);
        assert_eq!(parse("1.5 0 c /200 0 GET u"), None);
        // Python's whitespace separates, NBSP and U+001F included; nothing after the URL matters
        let e = entry("1.5\t0\u{a0}c\u{1f}TCP_HIT/200  0 GET u trailing junk");
        assert_eq!((e.client_ip.as_str(), e.url.as_str()), ("c", "u"));
        // the URL is required; leading whitespace is not allowed (the caller strips)
        assert_eq!(parse("1.5 0 c TCP_HIT/200 0 GET"), None);
        assert_eq!(parse(" 1.5 0 c TCP_HIT/200 0 GET u"), None);
        // the time needs digits on both sides of one dot
        assert_eq!(parse("1. 0 c TCP_HIT/200 0 GET u"), None);
        assert_eq!(parse("1.2.3 0 c TCP_HIT/200 0 GET u"), None);
        assert_eq!(entry("007.50 0 c TCP_HIT/200 0 GET u").timestamp, 7.5);
    }

    fn db() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = logdb::open(&dir.path().join("gw.db")).unwrap();
        logdb::init_proxy(&mut conn).unwrap();
        (dir, conn)
    }

    /// test_proxy_monitor.py `it_handles_record_exception`: a failed INSERT is logged and the
    /// follower goes on; and the status codes Python could not take, which no longer end it
    #[test]
    fn the_status_code_decides_between_a_row_and_a_failure() {
        let (_d, mut conn) = db();
        let line = |status: &str| format!("1.5 0 c TCP_DENIED/{status} 0 GET u\n");
        assert_eq!(handle(&mut conn, &line("403")), Outcome::Recorded);
        assert_eq!(
            handle(&mut conn, &line("9223372036854775808")),
            Outcome::Failed
        );
        assert_eq!(handle(&mut conn, &line(&"4".repeat(4301))), Outcome::Failed);
        conn.execute_batch("DROP TABLE proxy_logs").unwrap();
        assert_eq!(handle(&mut conn, &line("403")), Outcome::Failed);
    }

    #[test]
    fn it_warns_at_powers_of_ten() {
        let warned: Vec<u64> = (1..=1000).filter(|&n| is_power_of_ten(n)).collect();
        assert_eq!(warned, [1, 10, 100, 1000]);
        assert!(!is_power_of_ten(0));
    }

    /// A line that is not UTF-8 is skipped: the rows before and after it are recorded, and the
    /// follower is still running
    #[test]
    fn it_skips_a_line_that_is_not_utf8_and_goes_on() {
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
        while ips().len() < 2 {
            assert!(!t.is_finished(), "the follower ended: {:?}", ips());
            assert!(std::time::Instant::now() < deadline, "rows: {:?}", ips());
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(ips(), ["before", "after"]);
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
                .prepare("SELECT client_ip FROM proxy_logs ORDER BY rowid")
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

    /// #510: a status code too long for Python's `int()` ended the follower; the line is skipped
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
        assert_eq!(r.wait_for(1), ["after"]);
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
}
