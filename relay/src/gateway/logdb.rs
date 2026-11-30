//! The log database, as the two followers write it: the same tables, columns and indexes, opened
//! the way the Python gateway opens it (`src/dns_server.py` `_apply_pragmas`, and the followers'
//! own copies of it before 0.3.0-alpha.5).
//!
//! # Two writers
//!
//! The Python DNS server writes the same file (`dns_queries`, `cache_stats`) for as long as it is
//! the core (until 0.3.0-alpha.6). Both sides open it alike:
//!
//! - `journal_mode=WAL`: readers (the Web UI, `maint stats`) never block a writer, and a writer
//!   never blocks a reader. The mode is stored in the file, so whichever side opens first sets it
//! - `synchronous=NORMAL`
//! - `busy_timeout=5000`: a writer that finds the write lock held waits up to five seconds for it
//!   (Python's `sqlite3.connect` sets the same five seconds as its default `timeout`)
//! - one transaction per row: Python's `sqlite3` opens a deferred transaction before the INSERT
//!   and the caller commits after it. The INSERT is the transaction's first statement, so it asks
//!   for the write lock straight away and the busy timeout applies; there is no read-then-write
//!   upgrade that would fail with `SQLITE_BUSY` without waiting
//!
//! WAL has one writer at a time. The two processes take turns, each holding the lock for one
//! INSERT and its commit. What can still fail is a write that waits more than five seconds: an
//! operator's `maint vacuum` / `reset` holds the lock for as long as the VACUUM takes. Python
//! logged that row's failure and went on; so does this.

use std::path::Path;
use std::time::Duration;

use rusqlite::{params, Connection};

/// The pragmas, in order. A failure is not fatal (a read-only file system), as in Python.
const PRAGMAS: &[&str] = &[
    "PRAGMA journal_mode=WAL",
    "PRAGMA synchronous=NORMAL",
    "PRAGMA busy_timeout=5000",
];

/// `aiosqlite.connect(path)` and the pragmas. The file is created when missing, as Python's
/// `sqlite3.connect` creates it.
pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    // Python's sqlite3.connect: timeout=5.0 is a busy handler of five seconds before any pragma
    conn.busy_timeout(Duration::from_secs(5))?;
    for pragma in PRAGMAS {
        // journal_mode answers with a row; the others do not
        let _ = conn.query_row(pragma, [], |_| Ok(())).or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(()),
            e => Err(e),
        });
    }
    Ok(conn)
}

/// `FirewallMonitor.init_db`: the table and its index.
pub fn init_firewall(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS firewall_blocks (
                timestamp REAL,
                src_ip TEXT,
                dst_ip TEXT,
                dst_port INTEGER,
                protocol TEXT,
                action TEXT DEFAULT 'blocked'
            );
         CREATE INDEX IF NOT EXISTS idx_firewall_timestamp
            ON firewall_blocks(timestamp);",
    )
}

/// `ProxyMonitor.init_db`: the table, its two indexes, and the move of an old `proxy_blocks`
/// table's rows into it (`_migrate_proxy_blocks`), committed together.
///
/// Beyond Python's columns, `note` (#587): NULL for a line read as Python read it, otherwise what
/// was done to record a line Python left out ([`PROXY_NOTES`]). A table made before it gets the
/// column added; its rows read NULL.
pub fn init_proxy(conn: &mut Connection) -> rusqlite::Result<Option<i64>> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS proxy_logs (
                timestamp REAL,
                client_ip TEXT,
                method TEXT,
                url TEXT,
                status_code INTEGER,
                squid_result TEXT,
                action TEXT DEFAULT 'allowed',
                note TEXT
            );
         CREATE INDEX IF NOT EXISTS idx_proxy_logs_timestamp
            ON proxy_logs(timestamp);
         CREATE INDEX IF NOT EXISTS idx_proxy_logs_action
            ON proxy_logs(action);",
    )?;
    if !has_column(conn, "proxy_logs", "note")? {
        conn.execute_batch("ALTER TABLE proxy_logs ADD COLUMN note TEXT")?;
    }
    migrate_proxy_blocks(conn)
}

/// The words `proxy_logs.note` is made of, space-separated, in this order:
///
/// - `unparsed`: the line did not read as a Squid entry; `url` holds the line (stripped),
///   `timestamp` the time it was read, and every other field but `action` (`unknown`) is NULL
/// - `undecodable`: bytes that are not UTF-8 were read, each sequence of them is U+FFFD
/// - `truncated`: the line was longer than the reader takes, and was cut
///
/// A client in dev decides some of a line's text (its method and URL), never this column.
pub const PROXY_NOTES: [&str; 3] = ["unparsed", "undecodable", "truncated"];

/// Whether `table` has `column`.
pub fn has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
        params![table, column],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
}

/// The rows moved, when there were any to move.
fn migrate_proxy_blocks(conn: &mut Connection) -> rusqlite::Result<Option<i64>> {
    let exists = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='proxy_blocks'",
            [],
            |_| Ok(()),
        )
        .map(|_| true)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(false),
            e => Err(e),
        })?;
    if !exists {
        return Ok(None);
    }
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM proxy_blocks", [], |r| r.get(0))?;
    if count == 0 {
        conn.execute_batch("DROP TABLE proxy_blocks")?;
        return Ok(None);
    }
    let existing: i64 = conn.query_row(
        "SELECT COUNT(*) FROM proxy_logs WHERE action = 'blocked'",
        [],
        |r| r.get(0),
    )?;
    if existing > 0 {
        conn.execute_batch("DROP TABLE proxy_blocks")?;
        return Ok(None);
    }
    // Python's sqlite3 opens a transaction before the INSERT; the DROP joins it and the commit at
    // the end of init_db closes it
    let tx = conn.transaction()?;
    tx.execute_batch(
        "INSERT INTO proxy_logs (timestamp, client_ip, method, url, status_code, squid_result, action)
            SELECT timestamp, client_ip, method, url, status_code, 'TCP_DENIED', 'blocked'
            FROM proxy_blocks;
         DROP TABLE proxy_blocks;",
    )?;
    tx.commit()?;
    Ok(Some(count))
}

/// One row of `firewall_blocks`. `action` is left to its default.
pub fn record_block(
    conn: &mut Connection,
    timestamp: f64,
    src_ip: &str,
    dst_ip: &str,
    dst_port: Option<i64>,
    protocol: &str,
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO firewall_blocks (timestamp, src_ip, dst_ip, dst_port, protocol)
            VALUES (?, ?, ?, ?, ?)",
        params![timestamp, src_ip, dst_ip, dst_port, protocol],
    )?;
    tx.commit()
}

/// One row of `proxy_logs`.
pub struct Access<'a> {
    pub timestamp: f64,
    pub client_ip: Option<&'a str>,
    pub method: Option<&'a str>,
    pub url: &'a str,
    pub status_code: Option<i64>,
    pub squid_result: Option<&'a str>,
    pub action: &'a str,
    /// See [`PROXY_NOTES`]
    pub note: Option<&'a str>,
}

pub fn record_access(conn: &mut Connection, a: &Access<'_>) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO proxy_logs
            (timestamp, client_ip, method, url, status_code, squid_result, action, note)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            a.timestamp,
            a.client_ip,
            a.method,
            a.url,
            a.status_code,
            a.squid_result,
            a.action,
            a.note
        ],
    )?;
    tx.commit()
}

/// `DNSMapping.init_db`: the DNS server's table and its four indexes.
pub fn init_dns(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS dns_queries (
                timestamp REAL,
                client_ip TEXT,
                query_domain TEXT,
                response_ips TEXT,
                ttl INTEGER,
                query_type TEXT,
                status TEXT DEFAULT 'allowed'
            );
         CREATE INDEX IF NOT EXISTS idx_response_ips ON dns_queries(response_ips);
         CREATE INDEX IF NOT EXISTS idx_query_domain ON dns_queries(query_domain);
         CREATE INDEX IF NOT EXISTS idx_dns_timestamp ON dns_queries(timestamp);
         CREATE INDEX IF NOT EXISTS idx_dns_status_timestamp ON dns_queries(status, timestamp);",
    )
}

/// One row of `dns_queries` (`DNSMapping.record_query`).
#[derive(Debug, Clone, PartialEq)]
pub struct DnsRow<'a> {
    pub timestamp: f64,
    pub client_ip: &'a str,
    pub domain: &'a str,
    /// Written joined with `,` (`` when there are none)
    pub ips: &'a [String],
    pub ttl: u32,
    pub query_type: &'a str,
    pub status: &'a str,
}

pub fn record_dns_query(conn: &mut Connection, r: &DnsRow<'_>) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO dns_queries (timestamp, client_ip, query_domain, response_ips, ttl, query_type, status)
            VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![
            r.timestamp,
            r.client_ip,
            r.domain,
            r.ips.join(","),
            r.ttl,
            r.query_type,
            r.status
        ],
    )?;
    tx.commit()
}

/// The DNS cache's statistics (`DNSServer._save_cache_stats_to_db`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CacheStats {
    pub size: i64,
    pub hits: i64,
    pub misses: i64,
    pub hit_rate: f64,
}

/// `_save_cache_stats_to_db`: on a connection of its own, as Python opens one each time (no
/// pragmas; the file's WAL mode is kept by the file), the table if it is missing, and its one
/// row replaced.
pub fn save_cache_stats(path: &Path, timestamp: f64, s: &CacheStats) -> rusqlite::Result<()> {
    let mut conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cache_stats (
                    id INTEGER PRIMARY KEY,
                    timestamp REAL,
                    size INTEGER,
                    hits INTEGER,
                    misses INTEGER,
                    hit_rate REAL
                )",
    )?;
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM cache_stats", [])?;
    tx.execute(
        "INSERT INTO cache_stats (id, timestamp, size, hits, misses, hit_rate)
                VALUES (1, ?, ?, ?, ?, ?)",
        params![timestamp, s.size, s.hits, s.misses, s.hit_rate],
    )?;
    tx.commit()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// test_dns_server.py `describe_dns_mapping`: `it_initializes_database`, `it_records_dns_query`
    #[test]
    fn the_dns_table_has_pythons_columns_and_takes_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gw.db");
        let mut conn = open(&path).unwrap();
        init_dns(&conn).unwrap();
        init_dns(&conn).unwrap();
        assert_eq!(
            columns(&conn, "dns_queries"),
            [
                ("timestamp".into(), "REAL".into(), None),
                ("client_ip".into(), "TEXT".into(), None),
                ("query_domain".into(), "TEXT".into(), None),
                ("response_ips".into(), "TEXT".into(), None),
                ("ttl".into(), "INTEGER".into(), None),
                ("query_type".into(), "TEXT".into(), None),
                ("status".into(), "TEXT".into(), Some("'allowed'".into())),
            ]
        );
        assert_eq!(
            indexes(&conn, "dns_queries"),
            [
                "idx_dns_status_timestamp",
                "idx_dns_timestamp",
                "idx_query_domain",
                "idx_response_ips"
            ]
        );
        let ips = ["93.184.216.34".to_string(), "93.184.216.35".to_string()];
        let row = |timestamp, domain, ips, ttl, query_type, status| DnsRow {
            timestamp,
            client_ip: "10.0.0.5",
            domain,
            ips,
            ttl,
            query_type,
            status,
        };
        record_dns_query(
            &mut conn,
            &row(1.5, "example.com", &ips, 300, "A", "allowed"),
        )
        .unwrap();
        record_dns_query(&mut conn, &row(2.5, "x.example", &[], 0, "AAAA", "blocked")).unwrap();
        let rows: Vec<(f64, String, String, String, i64, String, String)> = conn
            .prepare("SELECT * FROM dns_queries ORDER BY timestamp")
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows[0].3, "93.184.216.34,93.184.216.35");
        assert_eq!(rows[1].3, "");
        assert_eq!((rows[1].4, rows[1].6.as_str()), (0, "blocked"));
        let stats = CacheStats {
            size: 3,
            hits: 1,
            misses: 2,
            hit_rate: 33.33,
        };
        save_cache_stats(&path, 7.0, &stats).unwrap();
        save_cache_stats(&path, 8.0, &stats).unwrap();
        let (n, t, rate): (i64, f64, f64) = conn
            .query_row(
                "SELECT COUNT(*), MAX(timestamp), MAX(hit_rate) FROM cache_stats",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((n, t, rate), (1, 8.0, 33.33));
    }

    fn columns(conn: &Connection, table: &str) -> Vec<(String, String, Option<String>)> {
        let mut st = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        st.query_map([], |r| Ok((r.get(1)?, r.get(2)?, r.get(4)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn indexes(conn: &Connection, table: &str) -> Vec<String> {
        let mut st = conn
            .prepare(&format!("PRAGMA index_list({table})"))
            .unwrap();
        let mut v: Vec<String> = st
            .query_map([], |r| r.get(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        v.sort();
        v
    }

    /// test_firewall_monitor.py `it_initializes_database`, `it_records_block`
    #[test]
    fn the_firewall_table_has_pythons_columns_and_takes_a_row() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open(&dir.path().join("gw.db")).unwrap();
        init_firewall(&conn).unwrap();
        init_firewall(&conn).unwrap(); // idempotent
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        let busy: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(busy, 5000);
        assert_eq!(
            columns(&conn, "firewall_blocks"),
            [
                ("timestamp".into(), "REAL".into(), None),
                ("src_ip".into(), "TEXT".into(), None),
                ("dst_ip".into(), "TEXT".into(), None),
                ("dst_port".into(), "INTEGER".into(), None),
                ("protocol".into(), "TEXT".into(), None),
                ("action".into(), "TEXT".into(), Some("'blocked'".into())),
            ]
        );
        assert_eq!(
            indexes(&conn, "firewall_blocks"),
            ["idx_firewall_timestamp"]
        );
        record_block(&mut conn, 1.5, "192.168.1.100", "8.8.8.8", Some(53), "UDP").unwrap();
        record_block(&mut conn, 2.5, "192.168.1.100", "8.8.4.4", None, "ICMP").unwrap();
        let rows: Vec<(f64, String, String, Option<i64>, String, String)> = conn
            .prepare("SELECT * FROM firewall_blocks ORDER BY timestamp")
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            rows,
            [
                (
                    1.5,
                    "192.168.1.100".into(),
                    "8.8.8.8".into(),
                    Some(53),
                    "UDP".into(),
                    "blocked".into()
                ),
                (
                    2.5,
                    "192.168.1.100".into(),
                    "8.8.4.4".into(),
                    None,
                    "ICMP".into(),
                    "blocked".into()
                ),
            ]
        );
    }

    /// test_proxy_monitor.py `it_initializes_database`, `it_records_blocked_access`,
    /// `it_records_allowed_access`
    #[test]
    fn the_proxy_table_has_pythons_columns_and_takes_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open(&dir.path().join("gw.db")).unwrap();
        assert_eq!(init_proxy(&mut conn).unwrap(), None);
        assert_eq!(
            columns(&conn, "proxy_logs"),
            [
                ("timestamp".into(), "REAL".into(), None),
                ("client_ip".into(), "TEXT".into(), None),
                ("method".into(), "TEXT".into(), None),
                ("url".into(), "TEXT".into(), None),
                ("status_code".into(), "INTEGER".into(), None),
                ("squid_result".into(), "TEXT".into(), None),
                ("action".into(), "TEXT".into(), Some("'allowed'".into())),
                ("note".into(), "TEXT".into(), None),
            ]
        );
        assert_eq!(
            indexes(&conn, "proxy_logs"),
            ["idx_proxy_logs_action", "idx_proxy_logs_timestamp"]
        );
        for (result, action) in [("TCP_DENIED", "blocked"), ("TCP_MISS", "allowed")] {
            record_access(
                &mut conn,
                &Access {
                    timestamp: 1.25,
                    client_ip: Some("192.168.1.100"),
                    method: Some("GET"),
                    url: "http://example.com",
                    status_code: Some(403),
                    squid_result: Some(result),
                    action,
                    note: None,
                },
            )
            .unwrap();
        }
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM proxy_logs WHERE url = 'http://example.com'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 2);
    }

    /// #587: a table made before `note` gets it, and its rows read NULL
    #[test]
    fn an_old_proxy_table_gets_the_note_column() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open(&dir.path().join("gw.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE proxy_logs (timestamp REAL, client_ip TEXT, method TEXT, url TEXT, \
             status_code INTEGER, squid_result TEXT, action TEXT DEFAULT 'allowed');
             INSERT INTO proxy_logs VALUES (1.0, 'c', 'GET', 'u', 200, 'TCP_MISS', 'allowed');",
        )
        .unwrap();
        assert!(!has_column(&conn, "proxy_logs", "note").unwrap());
        init_proxy(&mut conn).unwrap();
        init_proxy(&mut conn).unwrap();
        assert!(has_column(&conn, "proxy_logs", "note").unwrap());
        let note: Option<String> = conn
            .query_row("SELECT note FROM proxy_logs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(note, None);
    }

    fn proxy_blocks(conn: &Connection, rows: usize) {
        conn.execute_batch(
            "CREATE TABLE proxy_blocks (timestamp REAL, client_ip TEXT, method TEXT, url TEXT, status_code INTEGER)",
        )
        .unwrap();
        for i in 0..rows {
            conn.execute(
                "INSERT INTO proxy_blocks VALUES (?, '10.0.0.2', 'CONNECT', 'x.example:443', 403)",
                [i as f64],
            )
            .unwrap();
        }
    }

    /// test_proxy_monitor.py `describe_proxy_monitor_migration`: the three cases
    #[test]
    fn an_old_proxy_blocks_table_is_moved_once_and_dropped() {
        let dir = tempfile::tempdir().unwrap();
        // rows to move
        let mut conn = open(&dir.path().join("a.db")).unwrap();
        proxy_blocks(&conn, 3);
        assert_eq!(init_proxy(&mut conn).unwrap(), Some(3));
        let rows: Vec<(String, String)> = conn
            .prepare("SELECT squid_result, action FROM proxy_logs")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            rows,
            vec![("TCP_DENIED".to_string(), "blocked".to_string()); 3]
        );
        let gone: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='proxy_blocks'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(gone, 0);
        // an empty one is dropped
        let mut conn = open(&dir.path().join("b.db")).unwrap();
        proxy_blocks(&conn, 0);
        assert_eq!(init_proxy(&mut conn).unwrap(), None);
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='proxy_blocks'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
        // blocked rows already there: dropped without copying
        let mut conn = open(&dir.path().join("c.db")).unwrap();
        init_proxy(&mut conn).unwrap();
        record_access(
            &mut conn,
            &Access {
                timestamp: 9.0,
                client_ip: Some("c"),
                method: Some("GET"),
                url: "u",
                status_code: Some(403),
                squid_result: Some("TCP_DENIED"),
                action: "blocked",
                note: None,
            },
        )
        .unwrap();
        proxy_blocks(&conn, 2);
        assert_eq!(init_proxy(&mut conn).unwrap(), None);
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM proxy_logs", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    /// The Python gateway's DNS writer and these followers on one file, each on its own
    /// connection configured as its side configures it, writing as fast as they can: no row is
    /// lost and no write fails. `relay/tests/equivalence/` does the same with the real Python
    /// writer.
    #[test]
    fn two_writers_on_one_file_lose_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gw.db");
        {
            let conn = open(&path).unwrap();
            init_firewall(&conn).unwrap();
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS dns_queries (timestamp REAL, client_ip TEXT, query_domain TEXT,
                 response_ips TEXT, ttl INTEGER, query_type TEXT, status TEXT DEFAULT 'allowed')",
            )
            .unwrap();
        }
        const N: usize = 400;
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let mut conn = open(&path).unwrap();
                    for i in 0..N {
                        if t % 2 == 0 {
                            record_block(&mut conn, i as f64, "10.0.0.2", "9.9.9.9", Some(22), "TCP")
                                .unwrap();
                        } else {
                            // DNSMapping.record_query: a deferred transaction around one INSERT
                            let tx = conn.transaction().unwrap();
                            tx.execute(
                                "INSERT INTO dns_queries (timestamp, client_ip, query_domain, response_ips, ttl, query_type, status)
                                 VALUES (?, '10.0.0.2', 'example.com', '1.2.3.4', 300, 'A', 'allowed')",
                                [i as f64],
                            )
                            .unwrap();
                            tx.commit().unwrap();
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let conn = open(&path).unwrap();
        let fw: i64 = conn
            .query_row("SELECT COUNT(*) FROM firewall_blocks", [], |r| r.get(0))
            .unwrap();
        let dns: i64 = conn
            .query_row("SELECT COUNT(*) FROM dns_queries", [], |r| r.get(0))
            .unwrap();
        assert_eq!((fw, dns), (2 * N as i64, 2 * N as i64));
    }
}
