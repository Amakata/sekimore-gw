//! The DNS server's own tests: the properties it carries (admission before the answer, S2, S4,
//! nothing re-admitted or answered from the cache once the lists refuse it), the pytest cases of
//! `test_dns_server.py` that are not better compared against Python in
//! `relay/tests/equivalence/` (`dns.rs` there), and the sockets.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicUsize;

use tokio::sync::{oneshot, Notify};

use super::*;
use crate::gateway::runner::testing::{failed, printed, Recording};
use crate::settings::rules::Rules;

const DEV: &str = "10.100.0.5";
const GW: &str = "10.100.0.2";

fn rules(yaml: &str) -> Rules {
    let s = crate::settings::parse(yaml, &|_| None).unwrap();
    Rules::build(&s, None)
}

/// Answers from a table, `name family` → addresses; anything else fails. Counts the lookups.
#[derive(Default)]
struct Table {
    answers: Mutex<HashMap<String, Vec<String>>>,
    lookups: Mutex<Vec<String>>,
}

impl Table {
    fn with(entries: &[(&str, &[&str])]) -> Arc<Table> {
        let t = Table::default();
        for (k, v) in entries {
            t.set(k, v);
        }
        Arc::new(t)
    }
    fn set(&self, key: &str, ips: &[&str]) {
        lock(&self.answers).insert(key.into(), ips.iter().map(|s| s.to_string()).collect());
    }
    fn lookups(&self) -> Vec<String> {
        lock(&self.lookups).clone()
    }
}

#[async_trait]
impl Resolve for Table {
    async fn lookup(&self, name: &str, family: Family) -> Result<Vec<String>, String> {
        let key = format!("{name} {}", if family == Family::V4 { "A" } else { "AAAA" });
        lock(&self.lookups).push(key.clone());
        lock(&self.answers)
            .get(&key)
            .cloned()
            .ok_or_else(|| "[Errno -2] Name or service not known".into())
    }
}

struct Fixture {
    server: Arc<DnsServer>,
    upstream: Arc<Table>,
    firewall: Arc<RecordingFirewall>,
    clock: Arc<ManualClock>,
    _dir: tempfile::TempDir,
}

fn fixture_with(
    yaml: &str,
    upstream: Arc<Table>,
    firewall: Arc<dyn Admit>,
    clock: Arc<dyn Clock>,
    cache: bool,
) -> (Arc<DnsServer>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let server = DnsServer::new(
        DnsSetup {
            rules: rules(yaml),
            lan_subnets: vec!["10.100.0.0/16".into()],
            db_path: dir.path().join("gw.db"),
            cache_enabled: cache,
            refresh_interval: Duration::from_secs(30),
            record_events: true,
        },
        upstream,
        firewall,
        clock,
    );
    server.init_db().unwrap();
    server.set_gateway(Gateway {
        hostname: Some("sekimore-gw".into()),
        ip: Some(GW.parse().unwrap()),
    });
    (Arc::new(server), dir)
}

fn fixture(yaml: &str, upstream: Arc<Table>, cache: bool) -> Fixture {
    let firewall = Arc::new(RecordingFirewall::default());
    let clock = Arc::new(ManualClock::new(1000.0));
    let (server, dir) = fixture_with(
        yaml,
        upstream.clone(),
        firewall.clone(),
        clock.clone(),
        cache,
    );
    Fixture {
        server,
        upstream,
        firewall,
        clock,
        _dir: dir,
    }
}

const BASIC: &str =
    "allow_domains: [example.com, .example.org, github.com, api.github.com, sekimore-gw.example]
block_domains: [bad.example.org]
ignore_domains: [noise.example.org]
domain_handlers:
  github.com: {handler: github}
  api.github.com: {handler: https-relay}
  denied.example.org: {handler: deny}
  spliced.example.org: {handler: splice}
";

fn basic_upstream() -> Arc<Table> {
    Table::with(&[
        ("example.com A", &["93.184.216.34"]),
        ("example.com AAAA", &["2001:db8::1"]),
        ("www.example.org A", &["198.51.100.7", "198.51.100.8"]),
        ("spliced.example.org A", &["198.51.100.9"]),
        ("github.com A", &["140.82.112.3"]),
        ("api.github.com A", &["140.82.112.6"]),
    ])
}

/// A query packet for `name` and `qtype` (RD set, id 0x0101).
fn q(name: &str, qtype: u16) -> Vec<u8> {
    let mut v = vec![1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.').filter(|l| !l.is_empty()) {
        v.push(l.len() as u8);
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
    v.extend_from_slice(&qtype.to_be_bytes());
    v.extend_from_slice(&[0, 1]);
    v
}

/// rcode and the answers (`A 1.2.3.4 300`) of a reply.
fn read(reply: &[u8]) -> (u16, Vec<String>) {
    let rcode = u16::from(reply[3] & 0x0f);
    let ancount = u16::from_be_bytes([reply[6], reply[7]]);
    // skip the question
    let mut i = 12;
    while reply[i] != 0 {
        i += 1 + usize::from(reply[i]);
    }
    i += 5;
    let mut out = Vec::new();
    for _ in 0..ancount {
        i += if reply[i] == 0 { 1 } else { 2 };
        let rtype = u16::from_be_bytes([reply[i], reply[i + 1]]);
        let ttl = u32::from_be_bytes(reply[i + 4..i + 8].try_into().unwrap());
        let len = usize::from(u16::from_be_bytes([reply[i + 8], reply[i + 9]]));
        let data = &reply[i + 10..i + 10 + len];
        out.push(match rtype {
            1 => format!(
                "A {} {ttl}",
                Ipv4Addr::from(<[u8; 4]>::try_from(data).unwrap())
            ),
            28 => format!(
                "AAAA {} {ttl}",
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap())
            ),
            t => format!("{t}"),
        });
        i += 10 + len;
    }
    (rcode, out)
}

async fn ask(s: &DnsServer, name: &str, qtype: u16, from: &str) -> (u16, Vec<String>) {
    read(
        &s.handle_query(&q(name, qtype), from.parse().unwrap())
            .await
            .unwrap(),
    )
}

fn rows(s: &DnsServer) -> Vec<(String, String, String, i64, String, String)> {
    let conn = Connection::open(s.db_path()).unwrap();
    let mut st = conn
        .prepare("SELECT client_ip, query_domain, response_ips, ttl, query_type, status FROM dns_queries ORDER BY rowid")
        .unwrap();
    st.query_map([], |r| {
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
    .collect()
}

fn messages(s: &DnsServer) -> Vec<String> {
    s.take_events().into_iter().map(|e| e.message).collect()
}

fn admitted(f: &Fixture) -> Vec<String> {
    f.firewall.calls().into_iter().map(|(d, _)| d).collect()
}

// test_dns_server.py describe_dns_server_query_handling, describe_dns_server_ignored_domains
#[tokio::test]
async fn each_branch_answers_and_records_as_python_does() {
    let f = fixture(BASIC, basic_upstream(), false);
    let s = &f.server;
    assert_eq!(ask(s, "bad.example.org", 1, DEV).await, (3, vec![]));
    assert_eq!(ask(s, "noise.example.org", 1, DEV).await, (3, vec![]));
    assert_eq!(ask(s, "denied.example.org", 1, DEV).await, (3, vec![]));
    assert_eq!(ask(s, "elsewhere.test", 1, DEV).await, (3, vec![]));
    assert_eq!(
        ask(s, "example.com", 1, DEV).await,
        (0, vec!["A 93.184.216.34 300".into()])
    );
    assert_eq!(
        ask(s, "example.com", 28, DEV).await,
        (0, vec!["AAAA 2001:db8::1 300".into()])
    );
    // other types: allowed, nothing asked upstream, an empty answer, no row
    assert_eq!(ask(s, "example.com", 15, DEV).await, (0, vec![]));
    // splice changes nothing
    assert_eq!(
        ask(s, "spliced.example.org", 1, DEV).await,
        (0, vec!["A 198.51.100.9 300".into()])
    );
    let r = rows(s);
    let status: Vec<(&str, &str)> = r.iter().map(|r| (r.1.as_str(), r.5.as_str())).collect();
    assert_eq!(
        status,
        [
            ("bad.example.org", "blocked"),
            ("noise.example.org", "ignored"),
            ("denied.example.org", "blocked"),
            ("elsewhere.test", "blocked"),
            ("example.com", "allowed"),
            ("example.com", "allowed"),
            ("spliced.example.org", "allowed"),
        ]
    );
    assert_eq!(r[4].2, "93.184.216.34");
    assert_eq!((r[4].3, r[0].3), (300, 0));
    assert_eq!(r[5].4, "AAAA");
    assert_eq!(
        admitted(&f),
        ["example.com", "example.com", "spliced.example.org"]
    );
    assert_eq!(
        f.upstream.lookups(),
        ["example.com A", "example.com AAAA", "spliced.example.org A"]
    );
}

// it_block_takes_priority_over_ignore, it_block_list_wins_over_handler
#[tokio::test]
async fn block_wins_over_ignore_and_handlers() {
    let f = fixture(
        "allow_domains: [github.com, x.example]\nblock_domains: [github.com, x.example]\nignore_domains: [x.example]\ndomain_handlers:\n  github.com: {handler: github}\n",
        basic_upstream(),
        false,
    );
    assert_eq!(ask(&f.server, "github.com", 1, DEV).await, (3, vec![]));
    assert_eq!(ask(&f.server, "x.example", 1, DEV).await, (3, vec![]));
    assert!(rows(&f.server).iter().all(|r| r.5 == "blocked"));
}

// describe_domain_handler_resolution
#[tokio::test]
async fn a_relayed_name_gets_the_gateway_and_never_its_real_address_into_the_ipset() {
    let f = fixture(BASIC, basic_upstream(), true);
    let s = &f.server;
    // dev: the gateway's address, for either handler name, nothing upstream
    for name in ["github.com", "GitHub.com.", "api.github.com"] {
        assert_eq!(ask(s, name, 1, DEV).await, (0, vec![format!("A {GW} 60")]));
    }
    assert_eq!(ask(s, "github.com", 28, DEV).await, (0, vec![]));
    assert!(f.upstream.lookups().is_empty());
    // the gateway itself (its address or loopback): the real address, and still no admission
    // (was test_dns_server.py: describe_domain_handler_resolution::it_answers_self_and_loopback_queries_with_the_real_address_but_no_ipset_entry,
    // whose clients include "::1")
    for from in [GW, "127.0.0.1", "127.9.9.9", "::1"] {
        assert_eq!(
            ask(s, "github.com", 1, from).await,
            (0, vec!["A 140.82.112.3 300".into()])
        );
    }
    // and after a self query (it is cached now) dev still gets the gateway
    assert_eq!(
        ask(s, "github.com", 1, DEV).await,
        (0, vec![format!("A {GW} 60")])
    );
    assert!(admitted(&f).is_empty());
    let ev = messages(s);
    assert!(ev.contains(&"Firewall rule skipped (the relay answers for it)".to_string()));
    let r = rows(s);
    assert_eq!(
        r[0],
        (
            DEV.into(),
            "github.com".into(),
            GW.into(),
            60,
            "A".into(),
            "allowed".into()
        )
    );
    // AAAA from dev: a row with no address and TTL 60
    assert_eq!(r[3].2, "");
    assert_eq!(r[3].3, 60);
    // an unrelayed name is admitted whoever asks
    ask(s, "example.com", 1, GW).await;
    ask(s, "spliced.example.org", 1, DEV).await;
    assert_eq!(admitted(&f), ["example.com", "spliced.example.org"]);
}

/// What a reload swaps in: the new file's lists, with `domain_handlers` and `proxy` kept from
/// `first` (they need a restart), as the Python reload keeps them.
fn reloaded(first: &str, next: &str) -> Rules {
    let first = crate::settings::parse(first, &|_| None).unwrap();
    let mut next = crate::settings::parse(next, &|_| None).unwrap();
    next.domain_handlers = first.domain_handlers.clone();
    next.proxy = first.proxy.clone();
    Rules::build(&next, None)
}

// it_redirects_even_if_not_in_allowlist (a reload that drops both the handler and its name keeps
// the handler); other types fall through to the allow list
#[tokio::test]
async fn a_relayed_name_is_redirected_even_if_not_allowed() {
    let f = fixture(BASIC, basic_upstream(), false);
    f.server
        .reload(reloaded(
            BASIC,
            "allow_domains: [example.com]
",
        ))
        .await;
    assert_eq!(
        ask(&f.server, "github.com", 1, DEV).await,
        (0, vec![format!("A {GW} 60")])
    );
    // MX: not allowed, so NXDOMAIN (as a self query would get)
    assert_eq!(ask(&f.server, "github.com", 15, DEV).await, (3, vec![]));
    assert_eq!(ask(&f.server, "github.com", 1, GW).await, (3, vec![]));
}

/// A handler matches its exact name only: a subdomain under an allowed wildcard is resolved and
/// admitted as any allowed name, not redirected to the gateway.
/// (was test_dns_server.py: describe_domain_handler_resolution::it_matches_exact_fqdn_only)
#[tokio::test]
async fn a_handler_matches_the_exact_name_only() {
    let f = fixture(
        "allow_domains: [.github.com]\ndomain_handlers:\n  github.com: {handler: github}\n",
        Table::with(&[("www.github.com A", &["140.82.112.5"])]),
        false,
    );
    assert_eq!(
        ask(&f.server, "www.github.com", 1, DEV).await,
        (0, vec!["A 140.82.112.5 300".into()])
    );
    assert_eq!(
        f.firewall.calls(),
        [(
            "www.github.com".to_string(),
            vec!["140.82.112.5".to_string()]
        )]
    );
    // the name itself is still redirected
    assert_eq!(
        ask(&f.server, "github.com", 1, DEV).await,
        (0, vec![format!("A {GW} 60")])
    );
    assert_eq!(admitted(&f).len(), 1);
}

// it_falls_back_when_gateway_ip_unknown, it_does_not_admit_a_relayed_name_when_the_gateway_ip_is_unknown
#[tokio::test]
async fn with_the_gateway_address_unknown_a_relayed_name_resolves_and_stays_out() {
    for ip in [None, Some(Ipv4Addr::UNSPECIFIED)] {
        let f = fixture(BASIC, basic_upstream(), false);
        f.server.set_gateway(Gateway {
            hostname: Some("sekimore-gw".into()),
            ip,
        });
        assert_eq!(
            ask(&f.server, "github.com", 1, DEV).await,
            (0, vec!["A 140.82.112.3 300".into()])
        );
        ask(&f.server, "github.com", 1, DEV).await;
        assert!(admitted(&f).is_empty());
        let ev = f.server.take_events();
        let warned = ev
            .iter()
            .filter(|e| e.message.contains("gateway IP is unknown"))
            .count();
        assert_eq!(warned, 1, "warned once");
    }
}

// describe_gateway_hostname_resolution
#[tokio::test]
async fn the_gateways_own_name() {
    let f = fixture(BASIC, basic_upstream(), false);
    let s = &f.server;
    assert_eq!(
        ask(s, "sekimore-gw", 1, DEV).await,
        (0, vec![format!("A {GW} 60")])
    );
    assert_eq!(ask(s, "sekimore-gw", 28, DEV).await, (0, vec![]));
    // other types go on, and it is not allowed
    assert_eq!(ask(s, "sekimore-gw", 15, DEV).await, (3, vec![]));
    // exact, case included
    assert_eq!(ask(s, "SEKIMORE-GW", 1, DEV).await, (3, vec![]));
    // only the A query is recorded
    assert_eq!(rows(s).len(), 3);
    assert!(admitted(&f).is_empty());
    // before start() learned it, the name is nothing special
    f.server.set_gateway(Gateway::default());
    assert_eq!(ask(s, "sekimore-gw", 1, DEV).await, (3, vec![]));
    // with the address undetected it answers 0.0.0.0, as Python did
    f.server.set_gateway(Gateway {
        hostname: Some("sekimore-gw".into()),
        ip: Some(Ipv4Addr::UNSPECIFIED),
    });
    assert_eq!(
        ask(s, "sekimore-gw", 1, DEV).await,
        (0, vec!["A 0.0.0.0 60".into()])
    );
}

// describe_direct_egress_denied (S4)
#[tokio::test]
async fn direct_egress_deny_answers_and_admits_nothing() {
    let yaml = "allow_domains: [example.com]\nproxy:\n  enabled: true\n  upstream_proxy: http://proxy.example:3128\n  direct_egress: deny\n";
    let f = fixture(yaml, basic_upstream(), false);
    assert_eq!(
        ask(&f.server, "example.com", 1, DEV).await,
        (0, vec!["A 93.184.216.34 300".into()])
    );
    assert!(admitted(&f).is_empty());
    assert!(
        messages(&f.server).contains(&"Firewall rule skipped (direct egress denied)".to_string())
    );
    let f = fixture("allow_domains: [example.com]\n", basic_upstream(), false);
    ask(&f.server, "example.com", 1, DEV).await;
    assert_eq!(
        f.firewall.calls(),
        [("example.com".to_string(), vec!["93.184.216.34".to_string()])]
    );
}

// #178: describe_resolve_domain and the filter on the query path
#[tokio::test]
async fn refused_addresses_are_never_answered_cached_or_admitted() {
    let up = Table::with(&[
        (
            "mixed.example.com A",
            &[
                "169.254.169.254",
                "93.184.216.34",
                "93.184.216.34",
                "10.0.0.5",
            ],
        ),
        ("inside.example.com A", &["10.0.0.5"]),
        ("lan.example.com A", &["10.100.0.9"]),
    ]);
    let f = fixture("allow_domains: [.example.com]\n", up, true);
    let s = &f.server;
    assert_eq!(
        ask(s, "mixed.example.com", 1, DEV).await,
        (0, vec!["A 93.184.216.34 300".into()])
    );
    assert_eq!(
        f.firewall.calls()[0],
        (
            "mixed.example.com".to_string(),
            vec!["93.184.216.34".to_string()]
        )
    );
    let denied = s
        .take_events()
        .into_iter()
        .filter(|e| e.message.starts_with("❌ DENIED"))
        .count();
    assert_eq!(denied, 2);
    // everything refused: no answer, nothing cached, nothing recorded
    assert_eq!(ask(s, "inside.example.com", 1, DEV).await, (0, vec![]));
    assert_eq!(s.cache_stats().unwrap().size, 1);
    // the gateway's own network is an exception
    assert_eq!(
        ask(s, "lan.example.com", 1, DEV).await,
        (0, vec!["A 10.100.0.9 300".into()])
    );
    assert_eq!(rows(s).len(), 2);
}

// it_returns_none_on_resolution_failure; an upstream that fails or has nothing
#[tokio::test]
async fn an_upstream_failure_is_an_empty_answer_without_a_row() {
    let f = fixture(
        "allow_domains: [example.com, empty.example]\n",
        Table::with(&[("empty.example A", &[])]),
        true,
    );
    assert_eq!(ask(&f.server, "example.com", 1, DEV).await, (0, vec![]));
    assert_eq!(ask(&f.server, "empty.example", 1, DEV).await, (0, vec![]));
    assert!(rows(&f.server).is_empty());
    assert!(admitted(&f).is_empty());
    assert!(messages(&f.server).iter().any(
        |m| m == "DNS resolution failed for example.com: [Errno -2] Name or service not known"
    ));
}

// describe_dns_server_resolution, it_caches_resolved_domain, describe_cache_refresh_worker
#[tokio::test]
async fn the_cache_answers_with_the_stored_ttl_until_expiry() {
    let f = fixture(BASIC, basic_upstream(), true);
    let s = &f.server;
    ask(s, "example.com", 1, DEV).await;
    f.clock.advance(299.0);
    f.upstream.set("example.com A", &["93.184.216.99"]);
    // a hit: the cached address, with the TTL it was stored with
    assert_eq!(
        ask(s, "example.com", 1, DEV).await,
        (0, vec!["A 93.184.216.34 300".into()])
    );
    f.clock.advance(1.0);
    assert_eq!(
        ask(s, "example.com", 1, DEV).await,
        (0, vec!["A 93.184.216.99 300".into()])
    );
    assert_eq!(f.upstream.lookups(), ["example.com A", "example.com A"]);
    let st = s.cache_stats().unwrap();
    assert_eq!((st.hits, st.misses, st.size, st.hit_rate), (1, 2, 1, 33.33));
    // a hit is admitted again like a miss
    assert_eq!(admitted(&f).len(), 3);
}

// it_does_not_answer_from_cache_for_a_name_no_longer_allowed_or_now_blocked
#[tokio::test]
async fn a_reload_stops_the_cache_answering_for_a_name_it_refuses() {
    let f = fixture(BASIC, basic_upstream(), true);
    let s = &f.server;
    ask(s, "example.com", 1, DEV).await;
    ask(s, "www.example.org", 1, DEV).await;
    s.reload(rules(
        "allow_domains: [.example.org]\nblock_domains: [www.example.org]\n",
    ))
    .await;
    assert_eq!(ask(s, "example.com", 1, DEV).await, (3, vec![]));
    assert_eq!(ask(s, "www.example.org", 1, DEV).await, (3, vec![]));
    assert_eq!(admitted(&f).len(), 2);
}

/// A clock that gives the times it is given, then stays on the last.
struct Script(Mutex<VecDeque<f64>>, Mutex<f64>);

impl Clock for Script {
    fn now(&self) -> f64 {
        let next = lock(&self.0).pop_front();
        let mut last = lock(&self.1);
        if let Some(t) = next {
            *last = t;
        }
        *last
    }
}

/// The refresh: through the cache, so while an entry is there nothing changes; and when it
/// misses (time passing between the walk and the lookup), new addresses are admitted only for a
/// name a query would admit now.
// it_refreshes_expiring_cache_entries, it_updates_firewall_on_ip_change,
// it_does_not_admit_a_relayed_name_on_ip_change, it_does_not_readmit_a_name_a_reload_blocked_or_dropped
#[tokio::test]
async fn the_refresh_asks_the_same_question_as_a_query() {
    // through the cache: nothing changes
    let f = fixture(BASIC, basic_upstream(), true);
    ask(&f.server, "example.com", 1, DEV).await;
    f.upstream.set("example.com A", &["93.184.216.99"]);
    f.clock.advance(250.0);
    f.server.refresh_once().await;
    assert_eq!(f.upstream.lookups().len(), 1);
    assert_eq!(admitted(&f).len(), 1);
    assert!(messages(&f.server).contains(&"DNS cache entry refreshed (no IP change)".to_string()));

    // a miss in the refresh: queries at t=0 (ttl 300); the refresh's stats at 250, its walk at
    // 250 (50 left), each lookup at 300 (expired)
    let up = basic_upstream();
    up.set("github.com A", &["140.82.112.3"]);
    let clock = Arc::new(Script(Mutex::new(VecDeque::new()), Mutex::new(0.0)));
    let firewall = Arc::new(RecordingFirewall::default());
    let (s, _dir) = fixture_with(BASIC, up.clone(), firewall.clone(), clock.clone(), true);
    for name in ["example.com", "www.example.org", "spliced.example.org"] {
        ask(&s, name, 1, DEV).await;
    }
    ask(&s, "github.com", 1, GW).await; // the gateway's own lookup of a relayed name
    for (k, v) in [
        ("example.com A", "93.184.216.99"),
        ("www.example.org A", "198.51.100.99"),
        ("spliced.example.org A", "198.51.100.98"),
        ("github.com A", "140.82.112.99"),
    ] {
        up.set(k, &[v]);
    }
    s.reload(rules(
        "allow_domains: [example.com, spliced.example.org, github.com]\nblock_domains: [spliced.example.org]\ndomain_handlers:\n  github.com: {handler: github}\n",
    ))
    .await;
    let before = firewall.calls().len();
    // the stats and the walk read 250; every read after them 300
    lock(&clock.0).extend([250.0, 250.0, 300.0]);
    s.refresh_once().await;
    let after: Vec<(String, Vec<String>)> = firewall.calls().split_off(before);
    // only example.com: www.example.org is dropped, spliced blocked, github.com relayed
    assert_eq!(
        after,
        [("example.com".to_string(), vec!["93.184.216.99".to_string()])]
    );
    let ev = messages(&s);
    assert_eq!(
        ev.iter()
            .filter(|m| *m == "DNS cache entry IP changed")
            .count(),
        4
    );
    assert_eq!(
        ev.iter()
            .filter(|m| *m == "Firewall rules updated due to IP change")
            .count(),
        1
    );
    // the statistics were saved
    let conn = Connection::open(s.db_path()).unwrap();
    let saved: (i64, f64) = conn
        .query_row("SELECT size, timestamp FROM cache_stats", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(saved, (4, 250.0));
}

/// An admission that waits until it is let go.
struct Gate {
    entered: Notify,
    release: Mutex<Option<oneshot::Receiver<()>>>,
    calls: AtomicUsize,
}

#[async_trait]
impl Admit for Gate {
    async fn setup_domain(&self, _domain: String, _ips: Vec<String>) -> Result<bool, OwnerGone> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.entered.notify_one();
        let rx = lock(&self.release).take();
        if let Some(rx) = rx {
            let _ = rx.await;
        }
        Ok(true)
    }
}

/// The answer leaves only after the firewall has answered; a reload waits for an admission
/// decided on the old lists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answer_and_a_reload_wait_for_the_admission() {
    let (tx, rx) = oneshot::channel();
    let gate = Arc::new(Gate {
        entered: Notify::new(),
        release: Mutex::new(Some(rx)),
        calls: AtomicUsize::new(0),
    });
    let clock = Arc::new(ManualClock::new(0.0));
    let (s, _dir) = fixture_with(BASIC, basic_upstream(), gate.clone(), clock, false);
    let query = tokio::spawn({
        let s = s.clone();
        async move {
            s.handle_query(&q("example.com", 1), DEV.parse().unwrap())
                .await
        }
    });
    gate.entered.notified().await;
    let reload = tokio::spawn({
        let s = s.clone();
        async move { s.reload(rules("allow_domains: []\n")).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!query.is_finished(), "answered before the firewall did");
    assert!(
        !reload.is_finished(),
        "the reload did not wait for the admission"
    );
    tx.send(()).unwrap();
    let (rcode, answers) = read(&query.await.unwrap().unwrap());
    assert_eq!((rcode, answers.len()), (0, 1));
    reload.await.unwrap();
    // after the reload the name is refused, and nothing more is admitted
    assert_eq!(ask(&s, "example.com", 1, DEV).await.0, 3);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
}

/// A row that cannot be written fails the query before anything is admitted.
#[tokio::test]
async fn a_row_that_cannot_be_written_fails_the_query() {
    let f = fixture(BASIC, basic_upstream(), false);
    Connection::open(f.server.db_path())
        .unwrap()
        .execute_batch("DROP TABLE dns_queries")
        .unwrap();
    assert!(f
        .server
        .handle_query(&q("example.com", 1), DEV.parse().unwrap())
        .await
        .is_err());
    assert!(admitted(&f).is_empty());
}

/// An address dnslib cannot write fails the query after the cache stored it, before the row.
#[tokio::test]
async fn an_answer_dnslib_cannot_write_fails_the_query() {
    let up = Table::with(&[("mapped.example AAAA", &["::ffff:93.184.216.34"])]);
    let f = fixture("allow_domains: [mapped.example]\n", up, true);
    let r = f
        .server
        .handle_query(&q("mapped.example", 28), DEV.parse().unwrap())
        .await;
    assert!(r.is_err());
    assert!(rows(&f.server).is_empty());
    assert!(admitted(&f).is_empty());
    assert_eq!(f.server.cache_stats().unwrap().size, 1);
}

#[test]
fn not_admitted_because_names_the_reason() {
    let r = rules(BASIC);
    assert_eq!(not_admitted_because(&r, "bad.example.org"), Some("blocked"));
    assert_eq!(
        not_admitted_because(&r, "noise.example.org"),
        Some("ignored")
    );
    assert_eq!(
        not_admitted_because(&r, "denied.example.org"),
        Some("domain_handlers: deny")
    );
    assert_eq!(
        not_admitted_because(&r, "elsewhere.test"),
        Some("not in allowlist")
    );
    assert_eq!(
        not_admitted_because(&r, "GITHUB.com."),
        Some("the relay answers for it")
    );
    assert_eq!(
        not_admitted_because(&r, "api.github.com"),
        Some("the relay answers for it")
    );
    assert_eq!(not_admitted_because(&r, "www.example.org"), None);
}

// it_detects_dns_bind_ip_from_interfaces
#[test]
fn the_bind_address_is_the_first_global_one_in_a_lan_subnet() {
    let (s, _dir) = fixture_with(
        BASIC,
        basic_upstream(),
        Arc::new(RecordingFirewall::default()),
        Arc::new(ManualClock::new(0.0)),
        false,
    );
    let out = "1: lo: <LOOPBACK,UP>\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <UP>\n    inet 172.18.0.3/16 brd 172.18.255.255 scope global eth0\n3: eth1: <UP>\n    inet 10.100.0.2/16 brd 10.100.255.255 scope global eth1\n";
    let mut runner = Recording::new(move |_| Ok(printed(out)));
    assert_eq!(s.detect_bind_ip(&mut runner), Ipv4Addr::new(10, 100, 0, 2));
    assert_eq!(runner.lines(), ["ip -4 addr show"]);
    let mut none = Recording::new(|_| Ok(printed("    inet 192.0.2.1/24 scope global eth0\n")));
    assert_eq!(s.detect_bind_ip(&mut none), Ipv4Addr::UNSPECIFIED);
    let mut broken = Recording::new(|_| Ok(failed("no")));
    assert_eq!(s.detect_bind_ip(&mut broken), Ipv4Addr::UNSPECIFIED);
    let ev = messages(&s);
    assert!(ev.contains(&"DNS bind IP detected".to_string()));
    assert_eq!(
        ev.iter()
            .filter(|m| *m == "DNS bind IP detection failed, using 0.0.0.0")
            .count(),
        2
    );
    // the default subnets when none are given
    let server = DnsServer::new(
        DnsSetup {
            rules: rules(BASIC),
            lan_subnets: vec![],
            db_path: "unused.db".into(),
            cache_enabled: false,
            refresh_interval: Duration::from_secs(30),
            record_events: false,
        },
        basic_upstream(),
        Arc::new(RecordingFirewall::default()),
        Arc::new(SystemClock),
    );
    assert_eq!(server.lan_subnets(), DEFAULT_LAN_SUBNETS);
}

#[test]
fn cache_options_read_as_python_reads_them() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    };
    assert_eq!(
        cache_options_from_env(&env(&[])).unwrap(),
        (true, Duration::from_secs(30))
    );
    assert_eq!(
        cache_options_from_env(&env(&[
            ("SEKIMORE_DNS_CACHE_ENABLED", "TRUE"),
            ("SEKIMORE_DNS_CACHE_REFRESH", " 45 ")
        ]))
        .unwrap(),
        (true, Duration::from_secs(45))
    );
    assert!(
        !cache_options_from_env(&env(&[("SEKIMORE_DNS_CACHE_ENABLED", "yes")]))
            .unwrap()
            .0
    );
    assert_eq!(
        cache_options_from_env(&env(&[("SEKIMORE_DNS_CACHE_REFRESH", "0")]))
            .unwrap()
            .1,
        Duration::ZERO
    );
    assert!(cache_options_from_env(&env(&[("SEKIMORE_DNS_CACHE_REFRESH", "x")])).is_err());
}

/// The sockets: UDP (512 bytes read), TCP (one length, one message, one query a connection).
#[tokio::test]
async fn the_server_answers_over_udp_and_tcp() {
    let f = fixture(BASIC, basic_upstream(), false);
    // bound on a port the system picks, and kept: a port probed and let go can be taken again
    let sockets = bind_any(Ipv4Addr::LOCALHOST).unwrap();
    let port = sockets.0.local_addr().unwrap().port();
    let running = f
        .server
        .start_bound(Ipv4Addr::LOCALHOST, sockets, "sekimore-gw".into())
        .unwrap();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(&q("example.com", 1), addr).await.unwrap();
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read(&buf[..n]), (0, vec!["A 93.184.216.34 300".into()]));
    // a datagram past 512 bytes is cut there: this one's padding OPT no longer fits
    let mut big = q("example.com", 1);
    big[11] = 1;
    big.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0]);
    big.extend_from_slice(&(600u16 + 4).to_be_bytes());
    big.extend_from_slice(&[0, 12]);
    big.extend_from_slice(&600u16.to_be_bytes());
    big.extend(std::iter::repeat_n(0u8, 600));
    udp.send_to(&big, addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), udp.recv_from(&mut buf))
            .await
            .is_err()
    );
    // garbage gets nothing, and the loop goes on
    udp.send_to(b"\x01\x02", addr).await.unwrap();
    udp.send_to(&q("elsewhere.test", 1), addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read(&buf[..n]).0, 3);

    // TCP
    let tcp_ask = |payload: Vec<u8>| async move {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&payload).await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        out
    };
    let query = q("example.com", 28);
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    let out = tcp_ask(framed.clone()).await;
    let len = usize::from(u16::from_be_bytes([out[0], out[1]]));
    assert_eq!(len, out.len() - 2);
    assert_eq!(read(&out[2..]), (0, vec!["AAAA 2001:db8::1 300".into()]));
    // a message shorter than its length: closed without an answer
    let mut short = 100u16.to_be_bytes().to_vec();
    short.extend_from_slice(&query);
    assert!(tcp_ask(short).await.is_empty());
    // one byte: closed
    assert!(tcp_ask(vec![0]).await.is_empty());
    running.stop();
    assert!(messages(&f.server).contains(&"DNS server stopped".to_string()));
}

/// An upstream that answers only when let go.
struct Held {
    entered: Notify,
    release: Mutex<Option<oneshot::Receiver<()>>>,
}

#[async_trait]
impl Resolve for Held {
    async fn lookup(&self, _name: &str, _family: Family) -> Result<Vec<String>, String> {
        self.entered.notify_one();
        let rx = lock(&self.release).take();
        if let Some(rx) = rx {
            let _ = rx.await;
        }
        Ok(vec!["192.0.2.10".into()])
    }
}

/// A reload while the lookup is out: the admission asks the lists in force after it, and skips;
/// the answer still goes back with the address, as in Python ("await の後でもう一度聞く").
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_during_the_lookup_is_seen_by_the_admission() {
    let (tx, rx) = oneshot::channel();
    let held = Arc::new(Held {
        entered: Notify::new(),
        release: Mutex::new(Some(rx)),
    });
    let firewall = Arc::new(RecordingFirewall::default());
    let dir = tempfile::tempdir().unwrap();
    let s = Arc::new(DnsServer::new(
        DnsSetup {
            rules: rules("allow_domains: [example.com]\n"),
            lan_subnets: vec![],
            db_path: dir.path().join("gw.db"),
            cache_enabled: true,
            refresh_interval: Duration::from_secs(30),
            record_events: true,
        },
        held.clone(),
        firewall.clone(),
        Arc::new(ManualClock::new(0.0)),
    ));
    let query = tokio::spawn({
        let s = s.clone();
        async move {
            s.handle_query(&q("example.com", 1), DEV.parse().unwrap())
                .await
        }
    });
    held.entered.notified().await;
    // not held across the lookup: the reload goes through at once
    tokio::time::timeout(
        Duration::from_secs(5),
        s.reload(rules("allow_domains: [other.example]\n")),
    )
    .await
    .expect("the reload waited for a lookup");
    tx.send(()).unwrap();
    let (rcode, answers) = read(&query.await.unwrap().unwrap());
    assert_eq!((rcode, answers), (0, vec!["A 192.0.2.10 300".to_string()]));
    assert!(firewall.calls().is_empty());
    assert!(messages(&s).contains(&"Firewall rule skipped (not in allowlist)".to_string()));
}

/// Refuses every admission (the owner thread gone).
struct Gone;

#[async_trait]
impl Admit for Gone {
    async fn setup_domain(&self, _domain: String, _ips: Vec<String>) -> Result<bool, OwnerGone> {
        Err(OwnerGone)
    }
}

// it_handles_refresh_errors_gracefully: a failure is logged and the walk goes on; a query whose
// admission fails gets no answer
#[tokio::test]
async fn a_failing_firewall_fails_the_query_and_not_the_refresh() {
    let clock = Arc::new(Script(Mutex::new(VecDeque::new()), Mutex::new(0.0)));
    let up = basic_upstream();
    let (s, _dir) = fixture_with(BASIC, up.clone(), Arc::new(Gone), clock.clone(), true);
    for name in ["example.com", "www.example.org"] {
        assert!(s
            .handle_query(&q(name, 1), DEV.parse().unwrap())
            .await
            .is_err());
    }
    // each row was written before its admission failed, as in Python
    assert_eq!(rows(&s).len(), 2);
    up.set("example.com A", &["192.0.2.99"]);
    up.set("www.example.org A", &["198.51.100.99"]);
    // the stats and the walk at 250, the lookups at 300 (expired: resolved again)
    lock(&clock.0).extend([250.0, 250.0, 300.0]);
    s.take_events();
    s.refresh_once().await;
    let ev = messages(&s);
    let failed: Vec<&String> = ev
        .iter()
        .filter(|m| m.starts_with("Failed to refresh cache entry for"))
        .collect();
    assert_eq!(
        failed,
        [
            "Failed to refresh cache entry for example.com: the firewall's owner thread is gone",
            "Failed to refresh cache entry for www.example.org: the firewall's owner thread is gone"
        ]
    );
}

/// A lookup that fails during the refresh skips that entry (no firewall call, no "IP changed"
/// line) and the walk goes on to the next, whose new address is admitted.
/// (was test_dns_server.py: describe_cache_refresh_worker::it_handles_refresh_errors_gracefully)
#[tokio::test]
async fn a_failing_lookup_skips_its_entry_and_not_the_refresh() {
    let clock = Arc::new(Script(Mutex::new(VecDeque::new()), Mutex::new(0.0)));
    let firewall = Arc::new(RecordingFirewall::default());
    let up = basic_upstream();
    let (s, _dir) = fixture_with(BASIC, up.clone(), firewall.clone(), clock.clone(), true);
    for name in ["example.com", "www.example.org"] {
        ask(&s, name, 1, DEV).await;
    }
    lock(&up.answers).remove("example.com A");
    up.set("www.example.org A", &["198.51.100.99"]);
    let before = firewall.calls().len();
    s.take_events();
    // the stats and the walk at 250, the lookups at 300 (expired: resolved again)
    lock(&clock.0).extend([250.0, 250.0, 300.0]);
    s.refresh_once().await;
    assert_eq!(
        firewall.calls().split_off(before),
        [(
            "www.example.org".to_string(),
            vec!["198.51.100.99".to_string()]
        )]
    );
    let changed: Vec<Event> = s
        .take_events()
        .into_iter()
        .filter(|e| e.message == "DNS cache entry IP changed")
        .collect();
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert!(changed[0]
        .fields
        .contains(&("domain".to_string(), "www.example.org".to_string())));
    assert_eq!(
        up.lookups()[2..],
        ["example.com A".to_string(), "www.example.org A".to_string()]
    );
}
