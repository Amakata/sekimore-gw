//! #456: the upstream proxy's name, watched so that Squid is reconfigured when it resolves again
//! (`_watch_upstream_proxy_dns`, `_upstream_proxy_host_to_watch`, `_SquidPeerLog`).
//!
//! The watcher is split into its first lookup ([`UpstreamNameWatch::begin`]) and one turn of its
//! loop ([`UpstreamNameWatch::tick`]), so the harness can step it; the last part runs `tick` every
//! 5 s, as the Python task slept between turns.

use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use async_trait::async_trait;

use super::proxy::Squid;
use super::Journal;
use crate::gateway::dns_wire::inet_ntop6;

/// `_upstream_proxy_host_to_watch`: the upstream proxy's host when it is a name Squid has to
/// resolve. Parsed the way the `cache_peer` line is, so a value that gives none gives no watcher;
/// an IPv4 literal never needs resolving (the `host:port` split leaves no room for IPv6).
pub fn upstream_proxy_host_to_watch(upstream_proxy: Option<&str>) -> Option<String> {
    let upstream = upstream_proxy.filter(|u| !u.is_empty())?;
    let parts: Vec<&str> = upstream.split(':').collect();
    let [host, _] = parts.as_slice() else {
        return None;
    };
    if host.is_empty() || host.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    Some(host.to_string())
}

/// Where the upstream proxy's name is resolved: the addresses as text, as `getaddrinfo` gave them
/// to Python (`str(info[4][0])`). An error is a name that does not resolve.
#[async_trait]
pub trait ResolveHost: Send + Sync {
    async fn resolve(&self, host: &str) -> Result<Vec<String>, String>;
}

/// The system resolver (`tokio::net::lookup_host`), both families, as `getaddrinfo(host, None)`.
pub struct SystemResolveHost;

#[async_trait]
impl ResolveHost for SystemResolveHost {
    async fn resolve(&self, host: &str) -> Result<Vec<String>, String> {
        let addrs = tokio::net::lookup_host((host, 0))
            .await
            .map_err(|e| e.to_string())?;
        Ok(addrs
            .map(|a| match a {
                SocketAddr::V4(v4) => v4.ip().to_string(),
                SocketAddr::V6(v6) => match v6.scope_id() {
                    0 => inet_ntop6(*v6.ip()),
                    scope => format!("{}%{scope}", inet_ntop6(*v6.ip())),
                },
            })
            .collect())
    }
}

/// `SQUID_CACHE_LOG_PATH`
pub fn cache_log_path() -> PathBuf {
    PathBuf::from(
        std::env::var("SEKIMORE_SQUID_CACHE_LOG")
            .unwrap_or_else(|_| "/var/log/squid/cache.log".into()),
    )
}

/// `_SquidPeerLog`: whether Squid has lost the upstream proxy, as its `cache.log` tells. A start
/// or reconfigure clears it; `DNS lookup for '<host>' failed` after that sets it.
#[derive(Debug)]
pub struct SquidPeerLog {
    failed: String,
    path: PathBuf,
    offset: u64,
    pub lost: bool,
}

const CLEARS: [&str; 2] = ["Starting Squid Cache", "Reconfiguring Squid Cache"];

impl SquidPeerLog {
    pub fn new(host: &str, path: PathBuf) -> SquidPeerLog {
        SquidPeerLog {
            failed: format!("DNS lookup for '{host}' failed"),
            path,
            offset: 0,
            lost: false,
        }
    }

    /// Reads what was appended since the last call (whole lines only); returns whether the peer
    /// is lost.
    pub fn read(&mut self) -> bool {
        let data = (|| -> std::io::Result<Vec<u8>> {
            let mut f = std::fs::File::open(&self.path)?;
            let size = f.seek(SeekFrom::End(0))?;
            if size < self.offset {
                // rotated or truncated
                self.offset = 0;
            }
            f.seek(SeekFrom::Start(self.offset))?;
            let mut data = Vec::new();
            f.read_to_end(&mut data)?;
            Ok(data)
        })();
        let Ok(data) = data else {
            return self.lost;
        };
        let end = data.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        self.offset += end as u64;
        let text = String::from_utf8_lossy(data.get(..end).unwrap_or_default());
        for line in splitlines(&text) {
            if CLEARS.iter().any(|m| line.contains(m)) {
                self.lost = false;
            } else if line.contains(&self.failed) {
                self.lost = true;
            }
        }
        self.lost
    }
}

/// `str.splitlines()`: every line boundary Python knows, `\r\n` as one.
fn splitlines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let boundary = matches!(
            c,
            '\n' | '\r'
                | '\u{b}'
                | '\u{c}'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if !boundary {
            continue;
        }
        out.push(text.get(start..i).unwrap_or_default());
        let mut next = i + c.len_utf8();
        if c == '\r' {
            if let Some((j, '\n')) = chars.peek().copied() {
                chars.next();
                next = j + 1;
            }
        }
        start = next;
    }
    if start < text.len() {
        out.push(text.get(start..).unwrap_or_default());
    }
    out
}

/// What one turn of the name watcher saw: the addresses (None when the name does not resolve)
/// and whether `cache.log` says Squid lost the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    current: Option<BTreeSet<String>>,
    squid_lost: bool,
}

/// `_watch_upstream_proxy_dns`'s state between turns.
#[derive(Debug)]
pub struct UpstreamNameWatch {
    host: String,
    addresses: Option<BTreeSet<String>>,
    last_reload: Option<f64>,
    squid_log: SquidPeerLog,
    /// `log_reload_interval`: at most one reconfigure for a peer lost in `cache.log` per this
    log_reload_interval: f64,
    journal: Journal,
}

/// `_resolve_upstream`: the addresses, or None when the name does not resolve (or resolves to
/// nothing).
async fn resolve_upstream(resolver: &dyn ResolveHost, host: &str) -> Option<BTreeSet<String>> {
    let addrs: BTreeSet<String> = resolver.resolve(host).await.ok()?.into_iter().collect();
    (!addrs.is_empty()).then_some(addrs)
}

impl UpstreamNameWatch {
    /// The watcher's first lookup: the baseline Squid started with.
    pub async fn begin(
        host: &str,
        resolver: &dyn ResolveHost,
        squid_log: SquidPeerLog,
        journal: Journal,
    ) -> UpstreamNameWatch {
        let addresses = resolve_upstream(resolver, host).await;
        if addresses.is_none() {
            journal.warning(
                &format!(
                    "Upstream proxy {host} does not resolve; Squid is reconfigured once it does"
                ),
                &[],
            );
        }
        UpstreamNameWatch {
            host: host.to_string(),
            addresses,
            last_reload: None,
            squid_log,
            log_reload_interval: 60.0,
            journal,
        }
    }

    pub fn with_log_reload_interval(mut self, seconds: f64) -> Self {
        self.log_reload_interval = seconds;
        self
    }

    /// One turn after the sleep. `now` is the monotonic clock in seconds.
    pub async fn tick(&mut self, resolver: &dyn ResolveHost, now: f64, squid: &mut Squid) {
        let seen = self.observe(resolver).await;
        self.act(seen, now, squid);
    }

    /// The first half of a turn: the lookup, then what `cache.log` says. Needs no Squid, so the
    /// core makes it without holding Squid's management (a reload can run meanwhile, as it could
    /// while Python's watcher awaited its lookup).
    pub async fn observe(&mut self, resolver: &dyn ResolveHost) -> Observation {
        let current = resolve_upstream(resolver, &self.host).await;
        let squid_lost = self.squid_log.read();
        Observation {
            current,
            squid_lost,
        }
    }

    /// The second half of a turn: reconfigure Squid on a transition. `now` is the monotonic clock
    /// in seconds.
    pub fn act(&mut self, seen: Observation, now: f64, squid: &mut Squid) {
        let Observation {
            current,
            squid_lost,
        } = seen;
        let host = &self.host;
        if current == self.addresses {
            let Some(addresses) = &current else {
                return;
            };
            if !squid_lost {
                return;
            }
            if self
                .last_reload
                .is_some_and(|t| now - t < self.log_reload_interval)
            {
                return;
            }
            self.journal.info(
                &format!(
                    "Squid lost upstream proxy {host}, which resolves now; reconfiguring Squid"
                ),
                &[("addresses", join(addresses))],
            );
        } else {
            let previous = std::mem::replace(&mut self.addresses, current.clone());
            let Some(addresses) = current else {
                self.journal
                    .warning(&format!("Upstream proxy {host} stopped resolving"), &[]);
                return;
            };
            self.journal.info(
                &format!(
                    "Upstream proxy {host} resolves{}; reconfiguring Squid",
                    if previous.is_none() {
                        ""
                    } else {
                        " to different addresses"
                    }
                ),
                &[("addresses", join(&addresses))],
            );
        }
        self.last_reload = Some(now);
        if let Err(e) = squid.reload_config() {
            self.journal
                .error(&format!("upstream proxy DNS watcher: {e}"));
        }
    }
}

/// `",".join(sorted(addresses))`
fn join(addresses: &BTreeSet<String>) -> String {
    addresses.iter().cloned().collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    // test_orchestrator.py describe_which_upstreams_are_watched
    #[test]
    fn which_upstreams_are_watched() {
        let w = upstream_proxy_host_to_watch;
        assert_eq!(
            w(Some("proxy.example.com:8080")).as_deref(),
            Some("proxy.example.com")
        );
        assert_eq!(w(Some("10.1.2.3:8080")), None);
        assert_eq!(w(None), None);
        assert_eq!(w(Some("")), None);
        assert_eq!(w(Some("proxy.example.com")), None);
        assert_eq!(w(Some(":8080")), None);
        // Python's ipaddress refuses a leading zero, so it is a name to resolve
        assert_eq!(w(Some("010.1.2.3:8080")).as_deref(), Some("010.1.2.3"));
        assert_eq!(w(Some("[::1]:8080")), None);
    }

    #[test]
    fn splitlines_is_pythons() {
        assert_eq!(
            splitlines("a\nb\r\nc\rd\u{85}e\u{2028}f\x1cg"),
            ["a", "b", "c", "d", "e", "f", "g"]
        );
        assert_eq!(splitlines("a\n\nb\n"), ["a", "", "b"]);
        assert!(splitlines("").is_empty());
    }

    const FAILED: &str =
        "2026/10/28 01:00:00 kid1| WARNING: DNS lookup for 'proxy.example.com' failed!\n";
    const STARTED: &str = "2026/10/28 00:59:59 kid1| Starting Squid Cache version 6.13\n";
    const RECONFIGURED: &str =
        "2026/10/28 01:00:05 kid1| Reconfiguring Squid Cache (version 6.13)...\n";

    fn append(path: &std::path::Path, s: &str) {
        use std::io::Write;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap()
            .write_all(s.as_bytes())
            .unwrap();
    }

    // describe_squid_peer_log
    #[test]
    fn the_peer_log_reads_as_python_did() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.log");
        let log = |p: &std::path::Path| SquidPeerLog::new("proxy.example.com", p.to_path_buf());

        std::fs::write(&path, format!("{STARTED}{FAILED}")).unwrap();
        let mut l = log(&path);
        assert!(l.read(), "a failed lookup after the start means lost");
        append(&path, RECONFIGURED);
        assert!(!l.read(), "a reconfigure after it clears it");

        std::fs::write(
            &path,
            format!(
                "{STARTED}{}",
                FAILED.replace("proxy.example.com", "other.example.com")
            ),
        )
        .unwrap();
        assert!(!log(&path).read(), "another host's failure does not count");

        std::fs::write(&path, format!("{STARTED}{}", &FAILED[..30])).unwrap();
        let mut l = log(&path);
        assert!(!l.read());
        append(&path, &FAILED[30..]);
        assert!(l.read(), "a line still being written is read once complete");

        std::fs::write(&path, format!("{STARTED}{RECONFIGURED}{RECONFIGURED}")).unwrap();
        let mut l = log(&path);
        assert!(!l.read());
        std::fs::write(&path, FAILED).unwrap();
        assert!(l.read(), "a rotated log is read from the start");

        assert!(
            !log(&dir.path().join("none.log")).read(),
            "a missing log keeps the last state"
        );
    }
}
