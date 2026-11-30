//! The DNS server (`src/dns_server.py`; 0.3.0 plan, "α6"; Issue #523). Not run by anything yet:
//! the Python server keeps answering until the core switches over.
//!
//! dev's only resolver. For each query it decides through [`Rules`] what the name is — blocked,
//! ignored, refused by a `deny` handler, one the relay answers for, one to resolve, or not allowed
//! — and answers with the same rcode, addresses and TTL as the Python server, writing the same row
//! to `dns_queries`. A name it resolves for dev is admitted into the firewall before the answer
//! leaves: dev connects the moment it has the address, so the address has to be in the ipset by
//! then.
//!
//! # The order a resolved name goes through
//!
//! [`DnsServer::handle_query`], for a name `Rules` says to resolve, as `handle_query` does it:
//!
//! 1. decide (`Rules::decide`, on the lists in force when the query arrived)
//! 2. resolve, through the cache ([`DnsServer::resolve`]): upstream, then
//! 3. filter: an address the name may not point at (`resolve_deny_cidrs`, #178) is dropped before
//!    the answer is cached, so it is never answered, cached or admitted
//! 4. build the answer records (dnslib refuses some addresses; the query then fails here)
//! 5. record the row
//! 6. admit ([`DnsServer::admit`]): ask [`not_admitted_because`] again on the lists in force *now*
//!    — a reload may have run while the lookup was out — and await the firewall's answer
//! 7. answer
//!
//! The row is written before the admission, as in Python: the two are compared in that order by
//! the harness, and a failure to write the row fails the query before anything is admitted.
//!
//! [`not_admitted_because`] is the one question every path that admits asks (the query, the
//! cache's refresh) and the reload's withdrawal asks too. A name the relay answers for gets
//! "the relay answers for it" from it whatever the client, so its real address never reaches the
//! firewall on any path (S2); under `proxy.direct_egress: deny` nothing does (S4).
//!
//! The admission holds the read side of the lock the lists live behind until the firewall has
//! answered, and [`DnsServer::reload`] swaps the lists under the write side. So a reload returns
//! only after every admission decided on the old lists has reached the firewall, and every one
//! after it decides on the new ones: a withdrawal sent after `reload` returns sees all of them.
//! (Python had one loop and no await between the question and `setup_domain`.)
//!
//! # Concurrency
//!
//! As in Python, UDP queries are answered one at a time, in the order they arrive (the loop awaits
//! each answer before reading the next datagram), and each TCP connection is a task of its own.
//! The cache, the lists and the database are shared between them and the refresh worker.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use rusqlite::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

use super::dns_cache::DnsCache;
use super::dns_wire::{self as wire, Answer, Request, WireError};
use super::firewall_owner::{FirewallHandle, OwnerGone};
use super::logdb::{self, CacheStats, DnsRow};
use super::resolved_ips::AddressFilter;
use super::runner::Runner;
use crate::settings::rules::{Decision, Rules};

/// The upstream the Python server names in its log: Docker's resolver, reached through the
/// system resolver (`getaddrinfo`).
pub const UPSTREAM: &str = "127.0.0.11";
/// `DEFAULT_LAN_SUBNETS` (`src/constants.py`): used when the server is given none.
pub const DEFAULT_LAN_SUBNETS: [&str; 3] = ["172.20.0.0/16", "192.168.0.0/16", "10.0.0.0/8"];
/// The TTL of every upstream answer: Docker's resolver reports none through `getaddrinfo`.
pub const UPSTREAM_TTL: u32 = 300;
/// The TTL of the gateway's own address (its hostname, or a relayed name).
pub const GATEWAY_TTL: u32 = 60;
/// How far ahead of expiry the refresh worker looks.
const REFRESH_AHEAD: f64 = 60.0;

/// `time.time()`, as the server reads it: the cache's expiry and the rows' timestamps.
pub trait Clock: Send + Sync {
    fn now(&self) -> f64;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> f64 {
        super::now()
    }
}

/// A clock that moves only when told to (tests and the harness).
#[derive(Debug, Default)]
pub struct ManualClock(Mutex<f64>);

impl ManualClock {
    pub fn new(t: f64) -> ManualClock {
        ManualClock(Mutex::new(t))
    }
    pub fn set(&self, t: f64) {
        *lock(&self.0) = t;
    }
    pub fn advance(&self, by: f64) {
        *lock(&self.0) += by;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> f64 {
        *lock(&self.0)
    }
}

/// The address family of a lookup: `AF_INET` for an A query, `AF_INET6` for AAAA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// Where a name is resolved. Answers are addresses as text, as `getaddrinfo` hands them to
/// Python (`str(addr[4][0])`), repeats included; the server drops the repeats.
#[async_trait]
pub trait Resolve: Send + Sync {
    async fn lookup(&self, name: &str, family: Family) -> Result<Vec<String>, String>;
}

/// The system resolver, as the relay already uses it (`tokio::net::lookup_host`): Docker's
/// resolver through `/etc/resolv.conf`.
pub struct SystemResolver;

#[async_trait]
impl Resolve for SystemResolver {
    async fn lookup(&self, name: &str, family: Family) -> Result<Vec<String>, String> {
        let addrs = tokio::net::lookup_host((name, 0))
            .await
            .map_err(|e| e.to_string())?;
        let out: Vec<String> = addrs
            .filter_map(|a| match (family, a) {
                (Family::V4, SocketAddr::V4(v4)) => Some(v4.ip().to_string()),
                (Family::V6, SocketAddr::V6(v6)) => Some(match v6.scope_id() {
                    0 => wire::inet_ntop6(*v6.ip()),
                    scope => format!("{}%{scope}", wire::inet_ntop6(*v6.ip())),
                }),
                _ => None,
            })
            .collect();
        if out.is_empty() {
            // getaddrinfo with one family fails when the name has no address of it
            return Err("No address associated with hostname".into());
        }
        Ok(out)
    }
}

/// Where an admitted name's addresses go: the firewall's owner (`FirewallHandle`), or a recording
/// fake.
#[async_trait]
pub trait Admit: Send + Sync {
    /// `setup_domain`: returns once the addresses are in (or the firewall said it failed).
    async fn setup_domain(&self, domain: String, ips: Vec<String>) -> Result<bool, OwnerGone>;
}

#[async_trait]
impl Admit for FirewallHandle {
    async fn setup_domain(&self, domain: String, ips: Vec<String>) -> Result<bool, OwnerGone> {
        FirewallHandle::setup_domain(self, domain, ips).await
    }
}

/// Records what DNS asks the firewall to admit, in order, and admits nothing.
#[derive(Debug, Default)]
pub struct RecordingFirewall {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl RecordingFirewall {
    pub fn calls(&self) -> Vec<(String, Vec<String>)> {
        lock(&self.calls).clone()
    }
}

#[async_trait]
impl Admit for RecordingFirewall {
    async fn setup_domain(&self, domain: String, ips: Vec<String>) -> Result<bool, OwnerGone> {
        lock(&self.calls).push((domain, ips));
        Ok(true)
    }
}

/// `_not_admitted_because`: why a query for `name` would not put its addresses into the allow
/// ipset under `rules`, or None when it would. Asked by every path that admits (the query, the
/// cache's refresh) and by the reload's withdrawal.
pub fn not_admitted_because(rules: &Rules, name: &str) -> Option<&'static str> {
    match rules.decide(name, true) {
        Decision::Block => Some("blocked"),
        Decision::Ignore => Some("ignored"),
        Decision::Deny => Some("domain_handlers: deny"),
        Decision::NotAllowed => Some("not in allowlist"),
        // A relayed name reaches the admission only on the gateway's own query (or with the
        // gateway's address unknown): it gets the real answer, and its address stays out
        Decision::Resolve { admit: false } if rules.is_relayed(name) => {
            Some("the relay answers for it")
        }
        Decision::Resolve { admit: false } => Some(DIRECT_EGRESS_DENIED),
        Decision::Resolve { admit: true } => None,
        // decide(_, true) never answers with the gateway's address
        Decision::AnswerGateway => Some("the relay answers for it"),
    }
}

/// The lists and the address filter in force at one moment: the one question every path that
/// admits asks — the query, the cache's refresh, the start-up seeding — and the reload's
/// withdrawal asks of what was admitted (`_not_admitted_because(domain, addresses)`).
#[derive(Debug, Clone)]
pub struct AdmissionCheck {
    pub rules: Arc<Rules>,
    filter: AddressFilter,
}

impl AdmissionCheck {
    pub fn new(rules: Arc<Rules>, filter: AddressFilter) -> AdmissionCheck {
        AdmissionCheck { rules, filter }
    }

    /// Why `name`'s `addresses` may not enter the allow ipset, or None when they may. Python's
    /// order: blocked, ignored, a `deny` handler, not in the allow list, relayed, an address in
    /// a denied range (#530), direct egress denied. No addresses skips the address check.
    pub fn refusal(&self, name: &str, addresses: &[String]) -> Option<String> {
        match not_admitted_because(&self.rules, name) {
            Some(reason) if reason != DIRECT_EGRESS_DENIED => Some(reason.to_string()),
            by_name => {
                refused_addresses(&self.filter, addresses).or_else(|| by_name.map(String::from))
            }
        }
    }
}

/// An [`AdmissionCheck`] with the lists' read side held ([`DnsServer::hold_check`]).
pub struct HeldCheck {
    _guard: tokio::sync::OwnedRwLockReadGuard<Arc<Rules>>,
    pub check: AdmissionCheck,
}

/// `not_admitted_because`'s reason under `proxy.direct_egress: deny`: the one the address check
/// comes before.
const DIRECT_EGRESS_DENIED: &str = "direct egress denied";

/// The addresses of `ips` that `filter` refuses, as `_not_admitted_because` names them.
fn refused_addresses(filter: &AddressFilter, ips: &[String]) -> Option<String> {
    let (_, mut refused) = filter.filter(ips.to_vec());
    if refused.is_empty() {
        return None;
    }
    refused.sort();
    Some(format!(
        "resolves into a denied range: {}",
        refused.join(",")
    ))
}

/// One line of the server's log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub level: log::Level,
    pub message: String,
    pub fields: Vec<(String, String)>,
}

/// The log: every line goes to `log`; with `record`, it is also kept for the tests and the
/// harness.
#[derive(Debug, Default)]
struct Journal {
    recorded: Option<Mutex<Vec<Event>>>,
}

impl Journal {
    fn emit(&self, level: log::Level, message: &str, fields: &[(&str, String)]) {
        let mut line = message.to_string();
        for (k, v) in fields {
            line.push_str(&format!(" {k}={v}"));
        }
        log::log!(level, "{line}");
        if let Some(r) = &self.recorded {
            lock(r).push(Event {
                level,
                message: message.to_string(),
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone()))
                    .collect(),
            });
        }
    }
    fn info(&self, message: &str, fields: &[(&str, String)]) {
        self.emit(log::Level::Info, message, fields);
    }
    fn error(&self, message: &str) {
        self.emit(log::Level::Error, message, &[]);
    }
}

/// A query that gets no answer: Python's `handle_query` raised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryError(pub String);

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<WireError> for QueryError {
    fn from(e: WireError) -> QueryError {
        QueryError(e.0)
    }
}

/// The gateway's own name and address: what `start()` learned (`HOSTNAME`, the bind address).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gateway {
    pub hostname: Option<String>,
    /// `0.0.0.0` when the bind address could not be detected
    pub ip: Option<Ipv4Addr>,
}

/// What the server is built from (the orchestrator's `DNSServer(...)`).
pub struct DnsSetup {
    pub rules: Rules,
    /// The gateway's own networks (`lan_subnets`): exceptions to `resolve_deny_cidrs`, and where
    /// the bind address is looked for. Empty means [`DEFAULT_LAN_SUBNETS`]
    pub lan_subnets: Vec<String>,
    pub db_path: PathBuf,
    /// `SEKIMORE_DNS_CACHE_ENABLED`
    pub cache_enabled: bool,
    /// `SEKIMORE_DNS_CACHE_REFRESH`
    pub refresh_interval: Duration,
    /// Keep the log lines for [`DnsServer::take_events`]
    pub record_events: bool,
}

/// `SEKIMORE_DNS_CACHE_ENABLED` and `SEKIMORE_DNS_CACHE_REFRESH` (`src/constants.py`): the cache
/// is on unless the first is something other than `true` (any case); the second is whole seconds,
/// read as Python's `int()` reads them, 30 when unset (0 is 0: a turn after every turn). A value `int()` refuses stopped the Python
/// gateway at start; it is an error here.
pub fn cache_options_from_env(
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<(bool, Duration), String> {
    let enabled = get("SEKIMORE_DNS_CACHE_ENABLED")
        .map(|v| crate::settings::py::lower(&v) == "true")
        .unwrap_or(true);
    let refresh = match get("SEKIMORE_DNS_CACHE_REFRESH") {
        None => 30,
        Some(v) => crate::settings::py::int(&v)
            .ok_or_else(|| format!("SEKIMORE_DNS_CACHE_REFRESH: not an integer: {v:?}"))?,
    };
    // The orchestrator passes no interval, so `None or DNS_CACHE_REFRESH_INTERVAL` is the
    // variable as read: 0 stays 0, and a negative interval sleeps for nothing
    let secs = refresh.max(0);
    Ok((
        enabled,
        Duration::from_secs(u64::try_from(secs).unwrap_or(u64::MAX)),
    ))
}

/// `HOSTNAME`, or `sekimore-gw` (what `start()` takes the gateway's own name from).
pub fn hostname_from_env() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "sekimore-gw".to_string())
}

/// `resolve_deny_cidrs` against `resolve_allow_cidrs` plus the gateway's own networks (#178):
/// they are exceptions of their own.
fn address_filter(rules: &Rules, lan_subnets: &[String]) -> AddressFilter {
    let allow: Vec<String> = rules
        .resolve_allow_cidrs
        .iter()
        .chain(lan_subnets)
        .cloned()
        .collect();
    AddressFilter::new(&rules.resolve_deny_cidrs, &allow)
}

pub struct DnsServer {
    rules: Arc<RwLock<Arc<Rules>>>,
    /// `resolve_deny_cidrs` / `resolve_allow_cidrs` and the gateway's own networks. Swapped by
    /// [`DnsServer::reload`] under the lists' write lock, so an admission sees the filter that
    /// goes with its lists (#530)
    filter: Mutex<AddressFilter>,
    lan_subnets: Vec<String>,
    gateway: Mutex<Gateway>,
    cache: Option<Mutex<DnsCache>>,
    refresh_interval: Duration,
    db_path: PathBuf,
    db: Mutex<Option<Arc<Mutex<Connection>>>>,
    upstream: Arc<dyn Resolve>,
    firewall: Arc<dyn Admit>,
    clock: Arc<dyn Clock>,
    journal: Journal,
    relay_ip_warned: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl DnsServer {
    pub fn new(
        setup: DnsSetup,
        upstream: Arc<dyn Resolve>,
        firewall: Arc<dyn Admit>,
        clock: Arc<dyn Clock>,
    ) -> DnsServer {
        let lan_subnets = if setup.lan_subnets.is_empty() {
            DEFAULT_LAN_SUBNETS.iter().map(|s| s.to_string()).collect()
        } else {
            setup.lan_subnets
        };
        DnsServer {
            filter: Mutex::new(address_filter(&setup.rules, &lan_subnets)),
            rules: Arc::new(RwLock::new(Arc::new(setup.rules))),
            lan_subnets,
            gateway: Mutex::new(Gateway::default()),
            cache: setup.cache_enabled.then(|| Mutex::new(DnsCache::new())),
            refresh_interval: setup.refresh_interval,
            db_path: setup.db_path,
            db: Mutex::new(None),
            upstream,
            firewall,
            clock,
            journal: Journal {
                recorded: setup.record_events.then(|| Mutex::new(Vec::new())),
            },
            relay_ip_warned: AtomicBool::new(false),
        }
    }

    /// The log lines kept since the last call (with `record_events`).
    pub fn take_events(&self) -> Vec<Event> {
        self.journal
            .recorded
            .as_ref()
            .map(|r| std::mem::take(&mut *lock(r)))
            .unwrap_or_default()
    }

    /// `DNSMapping.init_db`: opens the log database and creates the table. Until this has run,
    /// no row is written.
    pub fn init_db(&self) -> rusqlite::Result<()> {
        let conn = logdb::open(&self.db_path)?;
        logdb::init_dns(&conn)?;
        *lock(&self.db) = Some(Arc::new(Mutex::new(conn)));
        self.journal.info(
            "DNS mapping database initialized",
            &[("db_path", self.db_path.display().to_string())],
        );
        Ok(())
    }

    pub fn set_gateway(&self, gateway: Gateway) {
        *lock(&self.gateway) = gateway;
    }

    pub fn gateway(&self) -> Gateway {
        lock(&self.gateway).clone()
    }

    pub fn lan_subnets(&self) -> &[String] {
        &self.lan_subnets
    }

    /// The log database the rows go to.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// The lists in force.
    pub async fn rules(&self) -> Arc<Rules> {
        self.rules.read().await.clone()
    }

    /// A reload's new lists (`reload_config` handing the server `allowed_domains`,
    /// `blocked_domains`, `ignored_domains`, the address filter and `direct_egress`). Returns
    /// once every admission decided on the old lists has been answered by the firewall; the
    /// caller then withdraws what the new ones refuse ([`not_admitted_because`] on the returned
    /// rules).
    ///
    /// #530: a changed `resolve_deny_cidrs` / `resolve_allow_cidrs` replaces the filter and
    /// empties the cache (`set_address_filter`): its entries were filtered under the old ranges.
    /// The keys that need a restart (`domain_handlers`, the proxy but `direct_egress`) the caller
    /// builds `rules` with as they were, as the Python reload keeps them.
    pub async fn reload(&self, rules: Rules) -> Arc<Rules> {
        let rules = Arc::new(rules);
        let mut current = self.rules.write().await;
        if current.resolve_deny_cidrs != rules.resolve_deny_cidrs
            || current.resolve_allow_cidrs != rules.resolve_allow_cidrs
        {
            *lock(&self.filter) = address_filter(&rules, &self.lan_subnets);
            if let Some(cache) = &self.cache {
                lock(cache).clear();
                self.journal.info("DNS cache cleared", &[]);
            }
        }
        *current = rules.clone();
        rules
    }

    /// The lists and the filter in force now, as one [`AdmissionCheck`]: an answer resolved
    /// before a reload denied its range is not admitted after it (#530). The reload's withdrawal
    /// takes one after [`DnsServer::reload`] has returned.
    pub async fn admission_check(&self) -> AdmissionCheck {
        let rules = self.rules.read().await;
        self.check_under(&rules)
    }

    /// The check in force now, held: a reload waits until the returned value is dropped. The
    /// start-up seeding holds it from its question after the lookup to the firewall's answer, as
    /// the query path's admission holds the lists.
    pub async fn hold_check(&self) -> HeldCheck {
        let guard = self.rules.clone().read_owned().await;
        let check = self.check_under(&guard);
        HeldCheck {
            _guard: guard,
            check,
        }
    }

    /// The check for `rules`, the lists whose read lock the caller holds (the filter is swapped
    /// under the write side, so the two belong together).
    fn check_under(&self, rules: &Arc<Rules>) -> AdmissionCheck {
        AdmissionCheck::new(rules.clone(), lock(&self.filter).clone())
    }

    /// `get_cache_stats`, or None with the cache off.
    pub fn cache_stats(&self) -> Option<CacheStats> {
        self.cache.as_ref().map(|c| lock(c).stats())
    }

    /// `_is_self_query`: a query from the gateway itself — its own address or loopback.
    fn is_self_query(&self, client_ip: &str) -> bool {
        lock(&self.gateway)
            .ip
            .is_some_and(|ip| ip.to_string() == client_ip)
            || client_ip.starts_with("127.")
            || client_ip == "::1"
    }

    /// `DNSMapping.record_query`. Nothing is written before [`DnsServer::init_db`]. A row that
    /// cannot be written fails the query, as it did in Python.
    async fn record(
        &self,
        client_ip: &str,
        domain: &str,
        ips: &[String],
        ttl: u32,
        query_type: &str,
        status: &str,
    ) -> Result<(), QueryError> {
        let Some(db) = lock(&self.db).clone() else {
            return Ok(());
        };
        let timestamp = self.clock.now();
        let (client_ip, domain, ips, query_type, status) = (
            client_ip.to_string(),
            domain.to_string(),
            ips.to_vec(),
            query_type.to_string(),
            status.to_string(),
        );
        tokio::task::spawn_blocking(move || {
            logdb::record_dns_query(
                &mut lock(&db),
                &DnsRow {
                    timestamp,
                    client_ip: &client_ip,
                    domain: &domain,
                    ips: &ips,
                    ttl,
                    query_type: &query_type,
                    status: &status,
                },
            )
        })
        .await
        .map_err(|e| QueryError(e.to_string()))?
        .map_err(|e| QueryError(e.to_string()))
    }

    /// `_resolve_domain`: the cache, else upstream; the addresses filtered (#178), repeats
    /// dropped, and what is left cached. None when the lookup failed or nothing is left. The
    /// TTL is always [`UPSTREAM_TTL`]; a hit answers with the TTL the entry was stored with.
    pub async fn resolve(&self, domain: &str, query_type: &str) -> Option<(Vec<String>, u32)> {
        if let Some(cache) = &self.cache {
            let now = self.clock.now();
            let hit = lock(cache).get(domain, query_type, now);
            if let Some(entry) = hit {
                self.journal.info(
                    "DNS cache hit",
                    &[
                        ("domain", domain.to_string()),
                        ("query_type", query_type.to_string()),
                        (
                            "ttl_remaining",
                            ((entry.expiry - self.clock.now()) as i64).to_string(),
                        ),
                    ],
                );
                return Some((entry.ips, entry.ttl));
            }
        }
        let family = if query_type == "A" {
            Family::V4
        } else {
            Family::V6
        };
        let found = match self.upstream.lookup(domain, family).await {
            Ok(found) => found,
            Err(e) => {
                self.journal
                    .error(&format!("DNS resolution failed for {domain}: {e}"));
                return None;
            }
        };
        // `list({…})`: the repeats go. Python's order was a set's, which no one can reproduce;
        // this keeps the resolver's
        let mut ips: Vec<String> = Vec::new();
        for ip in found {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        let ttl = UPSTREAM_TTL;
        self.journal.info(
            "DNS resolved via system resolver (127.0.0.11)",
            &[
                ("domain", domain.to_string()),
                ("query_type", query_type.to_string()),
                ("ttl", ttl.to_string()),
                ("ip_count", ips.len().to_string()),
            ],
        );
        let (ips, refused) = lock(&self.filter).filter(ips);
        for bad in &refused {
            // `log_firewall_action`: the domain is left out of the line when it is empty
            let (message, mut fields) = if domain.is_empty() {
                (format!("❌ DENIED: dns → {bad}:0"), Vec::new())
            } else {
                (
                    format!("❌ DENIED: dns → {domain} ({bad}:0)"),
                    vec![("domain", domain.to_string())],
                )
            };
            fields.splice(
                0..0,
                [
                    ("action", "DENIED".to_string()),
                    ("src_ip", "dns".into()),
                    ("dst_ip", bad.clone()),
                    ("dst_port", "0".into()),
                ],
            );
            fields.push((
                "reason",
                "an allowed name may not resolve into this range (#178)".into(),
            ));
            self.journal.emit(log::Level::Warn, &message, &fields);
        }
        if ips.is_empty() {
            return None;
        }
        if let Some(cache) = &self.cache {
            let now = self.clock.now();
            lock(cache).put(domain, ips.clone(), ttl, query_type, now);
            self.journal.info(
                "DNS cache stored",
                &[
                    ("domain", domain.to_string()),
                    ("query_type", query_type.to_string()),
                    ("ttl", ttl.to_string()),
                    ("ip_count", ips.len().to_string()),
                ],
            );
        }
        Some((ips, ttl))
    }

    /// The admission of a resolved name: [`not_admitted_because`] on the lists in force now, then
    /// the firewall, awaited. The lists' read lock is held until the firewall has answered (see
    /// the module's documentation).
    async fn admit(&self, domain: &str, ips: &[String]) -> Result<(), QueryError> {
        let rules = self.rules.read().await;
        let refused = self.check_under(&rules).refusal(domain, ips);
        match refused {
            Some(reason) => self.journal.info(
                &format!("Firewall rule skipped ({reason})"),
                &[
                    ("domain", domain.to_string()),
                    ("ip_count", ips.len().to_string()),
                ],
            ),
            None => {
                self.firewall
                    .setup_domain(domain.to_string(), ips.to_vec())
                    .await
                    .map_err(|e| QueryError(e.to_string()))?;
                self.journal.info(
                    "Firewall rule dynamically added",
                    &[
                        ("domain", domain.to_string()),
                        ("ip_count", ips.len().to_string()),
                    ],
                );
            }
        }
        drop(rules);
        Ok(())
    }

    /// `handle_query`: the reply to one query from `client`, or why there is none.
    pub async fn handle_query(&self, data: &[u8], client: IpAddr) -> Result<Vec<u8>, QueryError> {
        let request = wire::parse(data)?;
        let client_ip = client.to_string();
        let name = wire::name_text(&request.question.labels);
        let qtype = wire::qtype_name(request.question.qtype);
        let rules = self.rules().await;
        let mut decision = rules.decide(&name, self.is_self_query(&client_ip));
        let nx = |r: &Request| wire::reply(r, Some(wire::NXDOMAIN), &[]).map_err(QueryError::from);
        let fields = || vec![("domain", name.clone()), ("client_ip", client_ip.clone())];

        match decision {
            Decision::Block => {
                self.journal
                    .info("DNS query blocked (blocklist)", &fields());
                self.record(&client_ip, &name, &[], 0, &qtype, "blocked")
                    .await?;
                return nx(&request);
            }
            // NXDOMAIN like a block, recorded as ignored; the name need not be allowed
            Decision::Ignore => {
                self.journal.info("DNS query ignored", &fields());
                self.record(&client_ip, &name, &[], 0, &qtype, "ignored")
                    .await?;
                return nx(&request);
            }
            _ => {}
        }

        // The gateway's own hostname: its internal address, allowed or not, before upstream
        // could answer with the other network's
        let gateway = self.gateway();
        if let (Some(hostname), Some(ip)) = (&gateway.hostname, gateway.ip) {
            if !hostname.is_empty() && name == *hostname {
                if qtype == "A" {
                    let answer = [Answer {
                        ttl: GATEWAY_TTL,
                        rdata: wire::Rdata::A(ip),
                    }];
                    self.journal.info(
                        "DNS query for gateway hostname (returning internal-net IP)",
                        &[
                            ("domain", name.clone()),
                            ("client_ip", client_ip.clone()),
                            ("gateway_ip", ip.to_string()),
                        ],
                    );
                    self.record(
                        &client_ip,
                        &name,
                        &[ip.to_string()],
                        GATEWAY_TTL,
                        &qtype,
                        "allowed",
                    )
                    .await?;
                    return Ok(wire::reply(&request, None, &answer)?);
                }
                if qtype == "AAAA" {
                    // IPv4 only: an empty answer, never upstream
                    return Ok(wire::reply(&request, None, &[])?);
                }
            }
        }

        // A relayed name: the gateway's address, and nothing enters the ipset
        if decision == Decision::AnswerGateway {
            match gateway.ip.filter(|ip| !ip.is_unspecified()) {
                None => {
                    if !self.relay_ip_warned.swap(true, Ordering::SeqCst) {
                        self.journal.error(&format!(
                            "git-relay handler for {name} but the gateway IP is unknown; \
                             falling back to normal resolution"
                        ));
                    }
                    decision = rules.decide(&name, true);
                }
                Some(ip) if qtype == "A" => {
                    let answer = [Answer {
                        ttl: GATEWAY_TTL,
                        rdata: wire::Rdata::A(ip),
                    }];
                    self.journal.info(
                        "DNS query redirected to git-relay (returning gateway IP)",
                        &[
                            ("domain", name.clone()),
                            ("client_ip", client_ip.clone()),
                            ("gateway_ip", ip.to_string()),
                        ],
                    );
                    self.record(
                        &client_ip,
                        &name,
                        &[ip.to_string()],
                        GATEWAY_TTL,
                        &qtype,
                        "allowed",
                    )
                    .await?;
                    return Ok(wire::reply(&request, None, &answer)?);
                }
                Some(_) if qtype == "AAAA" => {
                    self.record(&client_ip, &name, &[], GATEWAY_TTL, &qtype, "allowed")
                        .await?;
                    return Ok(wire::reply(&request, None, &[])?);
                }
                // other types go on to the allow list, as a self query would
                Some(_) => decision = rules.decide(&name, true),
            }
        }

        match decision {
            Decision::Deny => {
                self.journal
                    .info("DNS query denied (domain_handlers: deny)", &fields());
                self.record(&client_ip, &name, &[], 0, &qtype, "blocked")
                    .await?;
                return nx(&request);
            }
            Decision::NotAllowed => {
                self.journal
                    .info("DNS query blocked (not in allowlist)", &fields());
                self.record(&client_ip, &name, &[], 0, &qtype, "blocked")
                    .await?;
                return nx(&request);
            }
            Decision::Resolve { .. } => {}
            // decided above
            Decision::Block | Decision::Ignore | Decision::AnswerGateway => {
                return Err(QueryError(format!("{name}: undecided ({decision:?})")));
            }
        }

        // Upstream, for an allowed name, and only for A and AAAA
        let aaaa = qtype == "AAAA";
        if qtype == "A" || aaaa {
            if let Some((ips, ttl)) = self.resolve(&name, &qtype).await {
                let answers = ips
                    .iter()
                    .map(|ip| Answer::from_text(aaaa, ip, ttl))
                    .collect::<Result<Vec<_>, _>>()?;
                self.record(&client_ip, &name, &ips, ttl, &qtype, "allowed")
                    .await?;
                // before the answer leaves (see the module's documentation)
                self.admit(&name, &ips).await?;
                self.journal.info(
                    "DNS query",
                    &[
                        ("client_ip", client_ip.clone()),
                        ("query_domain", name.clone()),
                        ("response_ips", ips.join(",")),
                        ("ttl", ttl.to_string()),
                        ("status", "allowed".into()),
                    ],
                );
                return Ok(wire::reply(&request, None, &answers)?);
            }
        }
        Ok(wire::reply(&request, None, &[])?)
    }

    /// `_save_cache_stats_to_db`. A failure is logged.
    async fn save_cache_stats(&self) {
        let Some(stats) = self.cache_stats() else {
            return;
        };
        let (path, now) = (self.db_path.clone(), self.clock.now());
        let saved =
            tokio::task::spawn_blocking(move || logdb::save_cache_stats(&path, now, &stats))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
        if let Err(e) = saved {
            self.journal
                .error(&format!("Failed to save cache stats to DB: {e}"));
        }
    }

    /// One turn of `_cache_refresh_worker`, after its sleep: the statistics saved, then each
    /// entry expiring within a minute resolved again — through the cache, so while the entry is
    /// still there the answer is the cached one. When the addresses changed, the firewall gets
    /// the new ones only for a name a query would admit now ([`not_admitted_because`]): the cache
    /// outlives a reload that blocked or dropped a name, and holds the gateway's own lookups of
    /// relayed names.
    pub async fn refresh_once(&self) {
        let Some(cache) = &self.cache else {
            return;
        };
        self.save_cache_stats().await;
        let now = self.clock.now();
        let expiring = lock(cache).expiring_soon(REFRESH_AHEAD, now);
        for entry in expiring {
            let Some((new_ips, new_ttl)) = self.resolve(&entry.domain, &entry.query_type).await
            else {
                continue;
            };
            let old: BTreeSet<&String> = entry.ips.iter().collect();
            let new: BTreeSet<&String> = new_ips.iter().collect();
            if old == new {
                self.journal.info(
                    "DNS cache entry refreshed (no IP change)",
                    &[
                        ("domain", entry.domain.clone()),
                        ("ttl", new_ttl.to_string()),
                    ],
                );
                continue;
            }
            let joined =
                |s: &BTreeSet<&String>| s.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(",");
            self.journal.info(
                "DNS cache entry IP changed",
                &[
                    ("domain", entry.domain.clone()),
                    ("old_ips", joined(&old)),
                    ("new_ips", joined(&new)),
                ],
            );
            let rules = self.rules.read().await;
            if self
                .check_under(&rules)
                .refusal(&entry.domain, &new_ips)
                .is_none()
            {
                match self
                    .firewall
                    .setup_domain(entry.domain.clone(), new_ips.clone())
                    .await
                {
                    Ok(_) => self.journal.info(
                        "Firewall rules updated due to IP change",
                        &[
                            ("domain", entry.domain.clone()),
                            ("ip_count", new_ips.len().to_string()),
                        ],
                    ),
                    Err(e) => self.journal.error(&format!(
                        "Failed to refresh cache entry for {}: {e}",
                        entry.domain
                    )),
                }
            }
            drop(rules);
        }
    }

    /// `_detect_dns_bind_ip`: the first global IPv4 address (`ip -4 addr show`) inside one of the
    /// LAN subnets, else `0.0.0.0`. Anything unexpected on the way — the command failing, an
    /// address or a subnet that does not parse (a subnet with host bits set does not) — ends the
    /// search with `0.0.0.0`, as Python's one `try` did.
    pub fn detect_bind_ip(&self, runner: &mut dyn Runner) -> Ipv4Addr {
        match self.find_bind_ip(runner) {
            Ok(Some((ip, subnet))) => {
                self.journal.info(
                    "DNS bind IP detected",
                    &[("ip", ip.to_string()), ("subnet", subnet)],
                );
                return ip;
            }
            Ok(None) => {}
            Err(e) => self
                .journal
                .error(&format!("Failed to detect DNS bind IP: {e}")),
        }
        self.journal.info(
            "DNS bind IP detection failed, using 0.0.0.0",
            &[("subnets", self.lan_subnets.join(","))],
        );
        Ipv4Addr::UNSPECIFIED
    }

    fn find_bind_ip(&self, runner: &mut dyn Runner) -> Result<Option<(Ipv4Addr, String)>, String> {
        let argv: Vec<String> = ["ip", "-4", "addr", "show"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let out = runner
            .run(&argv, Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        if out.status != 0 {
            return Err(format!(
                "Command '{argv:?}' returned non-zero exit status {}.",
                out.status
            ));
        }
        for line in out.stdout.split('\n') {
            if !(line.contains("inet ") && line.contains("scope global")) {
                continue;
            }
            let with_prefix = line
                .split_whitespace()
                .nth(1)
                .ok_or_else(|| "list index out of range".to_string())?;
            let text = with_prefix.split('/').next().unwrap_or(with_prefix);
            let addr = crate::settings::ip::parse_address(text)
                .ok_or_else(|| format!("{text:?} does not appear to be an IPv4 or IPv6 address"))?;
            for subnet in &self.lan_subnets {
                let net = crate::settings::ip::parse_network_strict(subnet).ok_or_else(|| {
                    format!("{subnet:?} does not appear to be an IPv4 or IPv6 network")
                })?;
                if net.contains(&addr) {
                    if let crate::settings::ip::Address::V4(v4) = addr {
                        return Ok(Some((Ipv4Addr::from(v4), subnet.clone())));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Starts serving on sockets bound to `bind_ip:port` (the end of `start()`, after the
    /// database and the bind address): the gateway's name is set, the refresh worker started
    /// when the cache is on, TCP accepted and UDP answered, each in a task of its own.
    pub async fn start_on(
        self: &Arc<Self>,
        bind_ip: Ipv4Addr,
        port: u16,
        hostname: String,
    ) -> std::io::Result<Running> {
        self.set_gateway(Gateway {
            hostname: Some(hostname),
            ip: Some(bind_ip),
        });
        let sockets = bind(bind_ip, port)?;
        Ok(self.serve_on(bind_ip, port, sockets))
    }

    /// [`DnsServer::start_on`] on sockets already bound (by [`bind_any`]): a caller that must
    /// not release a port between choosing it and serving on it.
    pub fn start_bound(
        self: &Arc<Self>,
        bind_ip: Ipv4Addr,
        sockets: (UdpSocket, TcpListener),
        hostname: String,
    ) -> std::io::Result<Running> {
        self.set_gateway(Gateway {
            hostname: Some(hostname),
            ip: Some(bind_ip),
        });
        let port = sockets.0.local_addr()?.port();
        Ok(self.serve_on(bind_ip, port, sockets))
    }

    fn serve_on(
        self: &Arc<Self>,
        bind_ip: Ipv4Addr,
        port: u16,
        (udp, tcp): (UdpSocket, TcpListener),
    ) -> Running {
        self.journal.info(
            "DNS server started",
            &[
                ("bind_ip", bind_ip.to_string()),
                ("port", port.to_string()),
                ("upstream", UPSTREAM.to_string()),
                (
                    "cache_enabled",
                    if self.cache.is_some() {
                        "True"
                    } else {
                        "False"
                    }
                    .to_string(),
                ),
                ("protocols", "UDP+TCP".to_string()),
            ],
        );
        let refresh = self.cache.is_some().then(|| {
            let me = self.clone();
            me.journal.info("DNS cache refresh worker started", &[]);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(me.refresh_interval).await;
                    me.refresh_once().await;
                }
            })
        });
        let tcp = tokio::spawn(self.clone().serve_tcp(tcp));
        let udp = tokio::spawn(self.clone().serve_udp(udp));
        Running {
            server: self.clone(),
            tasks: [Some(udp), Some(tcp), refresh],
        }
    }

    /// The UDP loop: a datagram is read into 512 bytes (the rest of a longer one is lost), and
    /// answered before the next is read.
    pub async fn serve_udp(self: Arc<Self>, sock: UdpSocket) {
        let mut buf = [0u8; 512];
        loop {
            let (n, peer) = match sock.recv_from(&mut buf).await {
                Ok(got) => got,
                Err(e) => {
                    self.journal.error(&format!("Error handling query: {e}"));
                    continue;
                }
            };
            let data = buf.get(..n).unwrap_or_default();
            match self.handle_query(data, peer.ip()).await {
                Ok(reply) => {
                    if let Err(e) = sock.send_to(&reply, peer).await {
                        self.journal.error(&format!("Error handling query: {e}"));
                    }
                }
                Err(e) => self.journal.error(&format!("Error handling query: {e}")),
            }
        }
    }

    /// The TCP listener: each connection is a task of its own.
    pub async fn serve_tcp(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    tokio::spawn(self.clone().serve_tcp_client(stream, peer));
                }
                Err(e) => self
                    .journal
                    .error(&format!("Error accepting TCP connection: {e}")),
            }
        }
    }

    /// One TCP query (RFC 1035 4.2.2: a two-byte length, then the message), read as Python read
    /// it: one read for the length and one for the message, and the connection closed without an
    /// answer if either comes back short. One query per connection.
    async fn serve_tcp_client(self: Arc<Self>, mut stream: TcpStream, peer: SocketAddr) {
        if let Err(e) = self.tcp_query(&mut stream, peer).await {
            self.journal.error(&format!(
                "Error handling TCP client ('{}', {}): {e}",
                peer.ip(),
                peer.port()
            ));
        }
    }

    async fn tcp_query(&self, stream: &mut TcpStream, peer: SocketAddr) -> Result<(), String> {
        let mut len = [0u8; 2];
        let n = stream.read(&mut len).await.map_err(|e| e.to_string())?;
        if n < 2 {
            return Ok(());
        }
        let want = usize::from(u16::from_be_bytes(len));
        let mut query = vec![0u8; want];
        // `sock_recv(sock, 0)` returns at once; a read into nothing would wait for data
        if want > 0 {
            let n = stream.read(&mut query).await.map_err(|e| e.to_string())?;
            if n < want {
                return Ok(());
            }
        }
        let reply = self
            .handle_query(&query, peer.ip())
            .await
            .map_err(|e| e.0)?;
        let mut out = u16::try_from(reply.len())
            .map_err(|_| "reply too long".to_string())?
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(&reply);
        stream.write_all(&out).await.map_err(|e| e.to_string())
    }
}

/// `DNSServer.start`'s sockets: UDP and TCP on `ip:port`, with `SO_REUSEADDR`, TCP listening with
/// a backlog of 5.
pub fn bind(ip: Ipv4Addr, port: u16) -> std::io::Result<(UdpSocket, TcpListener)> {
    let (udp, addr) = bind_udp(ip, port)?;
    Ok((udp, bind_tcp(addr)?))
}

fn bind_udp(ip: Ipv4Addr, port: u16) -> std::io::Result<(UdpSocket, SocketAddr)> {
    use socket2::{Domain, Protocol, Socket, Type};
    let addr = SocketAddr::from((ip, port));
    let udp = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    udp.set_reuse_address(true)?;
    udp.bind(&addr.into())?;
    udp.set_nonblocking(true)?;
    Ok((UdpSocket::from_std(udp.into())?, addr))
}

fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let tcp = tokio::net::TcpSocket::new_v4()?;
    tcp.set_reuseaddr(true)?;
    tcp.bind(addr)?;
    tcp.listen(5)
}

/// [`bind`] on a port the system picks: UDP on port 0, then TCP on the port UDP got; while that
/// port is taken for TCP, both are let go and another is tried. The port is never released
/// between being chosen and being bound, so nothing else can take it in between.
pub fn bind_any(ip: Ipv4Addr) -> std::io::Result<(UdpSocket, TcpListener)> {
    let mut last = None;
    for _ in 0..64 {
        let (udp, _) = bind_udp(ip, 0)?;
        let port = udp.local_addr()?.port();
        match bind_tcp(SocketAddr::from((ip, port))) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::AddrInUse)))
}

/// A started server: its tasks, stopped by [`Running::stop`] (`DNSServer.stop`).
pub struct Running {
    server: Arc<DnsServer>,
    tasks: [Option<JoinHandle<()>>; 3],
}

impl Running {
    pub fn stop(self) {
        let [udp, tcp, refresh] = self.tasks;
        if let Some(t) = refresh {
            t.abort();
            self.server
                .journal
                .info("DNS cache refresh worker stopped", &[]);
        }
        for t in [udp, tcp].into_iter().flatten() {
            t.abort();
        }
        *lock(&self.server.db) = None;
        self.server.journal.info("DNS server stopped", &[]);
    }
}

#[cfg(test)]
mod tests;
