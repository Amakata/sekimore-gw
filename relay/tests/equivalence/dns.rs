//! The DNS server's comparison (0.3.0 plan, "α6"; Issue #523).
//!
//! A case (`relay/tests/fixtures/dns/cases.json`) is a config, the gateway's name and address,
//! a table of upstream answers, and a script of steps:
//!
//! - `query` (a name, a type, a class, the client's address) and `raw` (a packet in hex): one
//!   query through `handle_query` — the Rust server's and the real `DNSServer.handle_query`
//! - `concurrent`: several queries at once, the upstream taking `delay` seconds to answer each;
//!   with `reload` (`after`, `config`), a reload `after` seconds into the lookups
//! - `time`: the clock moves on (`time.time()` on the Python side, the server's clock here)
//! - `refresh`: one turn of the cache's refresh worker
//! - `reload`: what a reload hands the server (`domain_handlers`, `network` and the proxy but
//!   `direct_egress` kept, as they need a restart)
//! - `upstream`: the table of upstream answers changes
//! - `udp` and `tcp` (a case with `transport`): bytes sent to the started server over a socket,
//!   from 127.0.0.1, with the server bound to 127.0.0.1 (so that address is the gateway's)
//!
//! The upstream is stubbed where the server's own code ends: on the Python side
//! `socket.getaddrinfo` answers from the table (so the de-duplication, the address filter and the
//! cache all run for real), on the Rust side the server's [`Resolve`]. A name missing from the
//! table fails as `getaddrinfo` fails for a name that does not exist.
//!
//! Compared, per step: the reply (header and question byte for byte, the answer records as a set
//! — Python's order came from a `set` — and decoded for reading), or that there was none; the
//! calls to the firewall (a recording fake on both sides), the rows written to `dns_queries`, the
//! upstream lookups made, and the log lines (the message, and the fields that say what happened).
//! At the end: the cache's statistics, the `cache_stats` row and the schema.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Map, Value};

use sekimore_relay::gateway::dns::{
    DnsServer, DnsSetup, Event, Family, Gateway, ManualClock, RecordingFirewall, Resolve,
};
use sekimore_relay::settings::{self, rules::Rules};

use crate::harness::keep_restart_keys;

use crate::harness::{repo_root, Case, Comparison};

fn cases_doc() -> Value {
    let path = repo_root().join("relay/tests/fixtures/dns/cases.json");
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

pub fn cases() -> Vec<Case> {
    let path = repo_root().join("relay/tests/fixtures/dns/cases.json");
    cases_doc()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            id: format!("dns/{}", c["name"].as_str().unwrap()),
            path: path.clone(),
            env: Default::default(),
            ledger: c["ledger"].as_str().map(String::from),
        })
        .collect()
}

pub struct DnsCmp;

/// The start of the fake clock, on both sides.
const T0: f64 = 1_700_000_000.0;

/// `query` steps become packets here, so that both sides are sent the same bytes.
pub fn packet(q: &Value) -> String {
    let qtype: u16 = match q["type"].as_str().unwrap_or("A") {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "HTTPS" => 65,
        "ANY" => 255,
        t => t
            .strip_prefix("TYPE")
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("type {t}")),
    };
    let id = q["id"].as_u64().unwrap_or(0x4242) as u16;
    let flags = q["flags"].as_u64().unwrap_or(0x0100) as u16;
    let mut v = Vec::new();
    for w in [id, flags, 1, 0, 0, 0] {
        v.extend_from_slice(&w.to_be_bytes());
    }
    for label in q["name"]
        .as_str()
        .unwrap()
        .split('.')
        .filter(|l| !l.is_empty())
    {
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
    }
    v.push(0);
    v.extend_from_slice(&qtype.to_be_bytes());
    v.extend_from_slice(&(q["class"].as_u64().unwrap_or(1) as u16).to_be_bytes());
    hex::encode(v)
}

impl Comparison for DnsCmp {
    fn kind(&self) -> &'static str {
        "dns"
    }

    fn record_test(&self) -> &'static str {
        "the_dns_server_answers_as_python_does"
    }

    fn request(&self, case: &Case) -> Value {
        let short = case.id.strip_prefix("dns/").unwrap();
        let doc = cases_doc();
        let mut c = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == short)
            .unwrap()
            .clone();
        c["id"] = json!(case.id);
        c["t0"] = json!(T0);
        for step in c["steps"].as_array_mut().unwrap() {
            if let Some(h) = step.get("hex").cloned() {
                step["data"] = h;
            } else if step["op"] == "query" || step["op"] == "udp" {
                step["data"] = json!(packet(step));
            }
            if step["op"] == "concurrent" {
                for q in step["queries"].as_array_mut().unwrap() {
                    q["data"] = json!(packet(q));
                }
            }
            if step["op"] == "tcp" && step.get("hex").is_none() {
                let p = hex::decode(packet(step)).unwrap();
                let mut framed = (p.len() as u16).to_be_bytes().to_vec();
                framed.extend(p);
                step["data"] = json!(hex::encode(framed));
            }
        }
        c
    }

    fn rust(&self, _case: &Case, request: &Value) -> Value {
        run(request)
    }

    fn normalize(&self, answer: Value) -> Value {
        normalize(answer)
    }
}

/// The upstream: the case's table. Counts the lookups; takes `delay` to answer.
#[derive(Default)]
struct Upstream {
    table: Mutex<Map<String, Value>>,
    lookups: Mutex<Vec<String>>,
    delay: Mutex<f64>,
}

#[async_trait]
impl Resolve for Upstream {
    async fn lookup(&self, name: &str, family: Family) -> Result<Vec<String>, String> {
        let key = format!("{name} {}", if family == Family::V4 { "A" } else { "AAAA" });
        self.lookups.lock().unwrap().push(key.clone());
        let delay = *self.delay.lock().unwrap();
        if delay > 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(delay)).await;
        }
        match self.table.lock().unwrap().get(&key) {
            Some(Value::Array(ips)) => Ok(ips
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()),
            _ => Err("[Errno -2] Name or service not known".into()),
        }
    }
}

fn settings_of(text: &str) -> settings::Settings {
    settings::parse(text, &|_| None).unwrap_or_else(|e| panic!("{e:?}\n{text}"))
}

fn event_json(e: &Event) -> Value {
    let level = match e.level {
        log::Level::Error => "error",
        log::Level::Warn => "warning",
        _ => "info",
    };
    let fields: Map<String, Value> = e
        .fields
        .iter()
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect();
    json!([level, e.message, fields])
}

/// The rows of `dns_queries` after `after` (a rowid).
fn rows_since(path: &std::path::Path, after: i64) -> (Vec<Value>, i64) {
    let Ok(conn) = rusqlite::Connection::open(path) else {
        return (Vec::new(), after);
    };
    let Ok(mut st) = conn.prepare(
        "SELECT rowid, timestamp, client_ip, query_domain, response_ips, ttl, query_type, status FROM dns_queries WHERE rowid > ? ORDER BY rowid",
    ) else {
        return (Vec::new(), after);
    };
    let mut last = after;
    let rows = st
        .query_map([after], |r| {
            let id: i64 = r.get(0)?;
            Ok((
                id,
                json!([
                    r.get::<_, f64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?
                ]),
            ))
        })
        .unwrap()
        .map(|r| {
            let (id, v) = r.unwrap();
            last = id;
            v
        })
        .collect();
    (rows, last)
}

fn tail(path: &std::path::Path) -> Value {
    let Ok(conn) = rusqlite::Connection::open(path) else {
        return Value::Null;
    };
    let schema: Vec<String> = conn
        .prepare("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let stats = conn
        .query_row(
            "SELECT id, timestamp, size, hits, misses, hit_rate FROM cache_stats",
            [],
            |r| {
                Ok(json!([
                    r.get::<_, i64>(0)?,
                    r.get::<_, f64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, f64>(5)?
                ]))
            },
        )
        .unwrap_or(Value::Null);
    json!({"schema": schema, "cache_stats_row": stats})
}

/// The case run by the Rust side, in the oracle's shape.
pub fn run(request: &Value) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("gw.db");
    let first_text = request["config"].as_str().unwrap();
    let first = settings_of(first_text);
    let upstream = Arc::new(Upstream::default());
    *upstream.table.lock().unwrap() = request["upstream"].as_object().cloned().unwrap_or_default();
    let firewall = Arc::new(RecordingFirewall::default());
    let clock = Arc::new(ManualClock::new(T0));
    let lan: Vec<String> = request["lan_subnets"]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap().to_string()).collect())
        .unwrap_or_else(|| vec!["10.100.0.0/16".to_string()]);
    let server = Arc::new(DnsServer::new(
        DnsSetup {
            rules: Rules::build(&first, None),
            lan_subnets: lan,
            db_path: db.clone(),
            cache_enabled: request["cache"].as_bool().unwrap_or(true),
            refresh_interval: Duration::from_secs(30),
            record_events: true,
        },
        upstream.clone(),
        firewall.clone(),
        clock.clone(),
    ));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let transport = request["transport"].as_bool().unwrap_or(false);
    let gw = &request["gateway"];
    let hostname = gw["hostname"].as_str().map(String::from);
    server.init_db().unwrap();
    let mut port = 0;
    let running = if transport {
        let s = server.clone();
        let h = hostname.clone().unwrap_or_else(|| "sekimore-gw".into());
        // the sockets are bound on a port the system picks and kept: a port chosen, let go and
        // bound again could be taken in between by another test's socket (AddrInUse)
        let (running, bound) = rt.block_on(async move {
            let sockets = sekimore_relay::gateway::dns::bind_any(Ipv4Addr::LOCALHOST).unwrap();
            let bound = sockets.0.local_addr().unwrap().port();
            (
                s.start_bound(Ipv4Addr::LOCALHOST, sockets, h).unwrap(),
                bound,
            )
        });
        port = bound;
        Some(running)
    } else {
        server.set_gateway(Gateway {
            hostname,
            ip: gw["ip"].as_str().map(|s| s.parse().unwrap()),
        });
        None
    };
    let init_events: Vec<Value> = server.take_events().iter().map(event_json).collect();

    let mut steps = Vec::new();
    let mut last_row = 0;
    for step in request["steps"].as_array().unwrap() {
        let op = step["op"].as_str().unwrap();
        let calls_before = firewall.calls().len();
        let lookups_before = upstream.lookups.lock().unwrap().len();
        let mut out = Map::new();
        out.insert("op".into(), json!(op));
        let ask = |data: &str, from: &str| -> Value {
            let bytes = hex::decode(data).unwrap();
            let from: IpAddr = from.parse().unwrap();
            let s = server.clone();
            match rt.block_on(async move { s.handle_query(&bytes, from).await }) {
                Ok(reply) => json!(hex::encode(reply)),
                Err(_) => Value::Null,
            }
        };
        match op {
            "query" | "raw" => {
                let from = step["from"].as_str().unwrap_or("10.100.0.5");
                out.insert("reply".into(), ask(step["data"].as_str().unwrap(), from));
            }
            "concurrent" => {
                *upstream.delay.lock().unwrap() = step["delay"].as_f64().unwrap_or(0.0);
                let queries: Vec<(Vec<u8>, IpAddr)> = step["queries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|q| {
                        (
                            hex::decode(q["data"].as_str().unwrap()).unwrap(),
                            q["from"].as_str().unwrap_or("10.100.0.5").parse().unwrap(),
                        )
                    })
                    .collect();
                let s = server.clone();
                // a reload while the lookups are out: `after` seconds into them
                let during = step.get("reload").map(|r| {
                    let mut next = settings_of(r["config"].as_str().unwrap());
                    keep_restart_keys(&mut next, &first);
                    (r["after"].as_f64().unwrap(), Rules::build(&next, None))
                });
                let replies: Vec<Value> = rt.block_on(async move {
                    let reload = during.map(|(after, rules)| {
                        let s = s.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs_f64(after)).await;
                            s.reload(rules).await;
                        })
                    });
                    let handles: Vec<_> = queries
                        .into_iter()
                        .map(|(b, from)| {
                            let s = s.clone();
                            tokio::spawn(async move { s.handle_query(&b, from).await })
                        })
                        .collect();
                    let mut out = Vec::new();
                    for h in handles {
                        out.push(match h.await.unwrap() {
                            Ok(r) => json!(hex::encode(r)),
                            Err(_) => Value::Null,
                        });
                    }
                    if let Some(r) = reload {
                        r.await.unwrap();
                    }
                    out
                });
                *upstream.delay.lock().unwrap() = 0.0;
                out.insert("replies".into(), json!(replies));
            }
            "time" => clock.advance(step["advance"].as_f64().unwrap()),
            "refresh" => {
                let s = server.clone();
                rt.block_on(async move { s.refresh_once().await });
            }
            "reload" => {
                let mut next = settings_of(step["config"].as_str().unwrap());
                keep_restart_keys(&mut next, &first);
                let s = server.clone();
                rt.block_on(async move { s.reload(Rules::build(&next, None)).await });
            }
            "upstream" => {
                let mut t = upstream.table.lock().unwrap();
                for (k, v) in step["set"].as_object().unwrap() {
                    t.insert(k.clone(), v.clone());
                }
            }
            "udp" => {
                let data = hex::decode(step["data"].as_str().unwrap()).unwrap();
                out.insert("reply".into(), udp(port, &data));
            }
            "tcp" => {
                let data = hex::decode(step["data"].as_str().unwrap()).unwrap();
                out.insert("received".into(), tcp(port, &data));
            }
            other => panic!("unknown step {other}"),
        }
        let calls: Vec<Value> = firewall
            .calls()
            .get(calls_before..)
            .unwrap_or_default()
            .iter()
            .map(|(d, ips)| json!([d, ips]))
            .collect();
        let lookups: Vec<String> = upstream
            .lookups
            .lock()
            .unwrap()
            .get(lookups_before..)
            .unwrap_or_default()
            .to_vec();
        let (rows, last) = rows_since(&db, last_row);
        last_row = last;
        out.insert("firewall".into(), json!(calls));
        out.insert("upstream".into(), json!(lookups));
        out.insert("rows".into(), json!(rows));
        out.insert(
            "events".into(),
            json!(server
                .take_events()
                .iter()
                .map(event_json)
                .collect::<Vec<_>>()),
        );
        steps.push(Value::Object(out));
    }
    if let Some(r) = running {
        let _guard = rt.enter();
        r.stop();
    }
    let stats = server.cache_stats().map(
        |s| json!({"size": s.size, "hits": s.hits, "misses": s.misses, "hit_rate": s.hit_rate}),
    );
    let mut answer = json!({
        "id": request["id"],
        "init_events": init_events,
        "steps": steps,
        "cache_stats": stats,
    });
    if let Value::Object(t) = tail(&db) {
        answer.as_object_mut().unwrap().extend(t);
    }
    answer
}

fn udp(port: u16, data: &[u8]) -> Value {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    sock.send_to(data, SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .unwrap();
    let mut buf = [0u8; 65535];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) => json!(hex::encode(&buf[..n])),
        Err(_) => Value::Null,
    }
}

fn tcp(port: u16, data: &[u8]) -> Value {
    use std::io::{Read, Write};
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    c.write_all(data).unwrap();
    let mut out = Vec::new();
    match c.read_to_end(&mut out) {
        Ok(_) => json!(hex::encode(out)),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => json!({"reset": true}),
        Err(_) => json!({"timeout": hex::encode(out)}),
    }
}

/// A reply split where it can be compared: the header and the question as bytes, the answer
/// records as a set (each as bytes, and decoded).
fn reply_shape(hex_text: &str) -> Value {
    let b = hex::decode(hex_text).unwrap();
    if b.len() < 12 {
        return json!({"short": hex_text});
    }
    let mut i = 12;
    while i < b.len() && b[i] != 0 && b[i] & 0xC0 == 0 {
        i += 1 + usize::from(b[i]);
    }
    i += 5;
    let head = hex::encode(&b[..i.min(b.len())]);
    let ancount = usize::from(u16::from_be_bytes([b[6], b[7]]));
    let mut answers = Vec::new();
    let mut decoded = Vec::new();
    for _ in 0..ancount {
        let start = i;
        i += if b.get(i) == Some(&0) { 1 } else { 2 };
        let rtype = u16::from_be_bytes([b[i], b[i + 1]]);
        let ttl = u32::from_be_bytes(b[i + 4..i + 8].try_into().unwrap());
        let len = usize::from(u16::from_be_bytes([b[i + 8], b[i + 9]]));
        let data = &b[i + 10..i + 10 + len];
        i += 10 + len;
        answers.push(hex::encode(&b[start..i]));
        decoded.push(match rtype {
            1 => format!(
                "A {} {ttl}",
                Ipv4Addr::from(<[u8; 4]>::try_from(data).unwrap())
            ),
            28 => format!(
                "AAAA {} {ttl}",
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap())
            ),
            t => format!("TYPE{t}"),
        });
    }
    answers.sort();
    decoded.sort();
    json!({
        "rcode": b[3] & 0x0f,
        "flags": format!("{:04x}", u16::from_be_bytes([b[2], b[3]])),
        "head": head,
        "answers": answers,
        "decoded": decoded,
        "rest": hex::encode(&b[i.min(b.len())..]),
    })
}

fn sorted_list(text: &str) -> String {
    let mut v: Vec<&str> = text.split(',').collect();
    v.sort();
    v.join(",")
}

/// A log line as compared: the level, the message (an error's up to the detail it carries:
/// exception texts are each language's own), and the fields that say what happened.
fn event_shape(e: &Value) -> String {
    let level = e[0].as_str().unwrap();
    let mut msg = e[1].as_str().unwrap().to_string();
    if level == "error" {
        if let Some((head, _)) = msg.split_once(": ") {
            msg = head.to_string();
        }
        // "Error handling TCP client ('127.0.0.1', 41234)": the port is the client's
        if let Some(i) = msg.find("', ") {
            msg = format!("{}', _)", &msg[..i]);
        }
    }
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    if let Some(m) = e[2].as_object() {
        for (k, v) in m {
            // the database's temporary path, and the port a transport case picked
            if k == "db_path" || k == "port" {
                continue;
            }
            let v = v
                .as_str()
                .map(String::from)
                .unwrap_or_else(|| v.to_string());
            let v = if k == "response_ips" {
                sorted_list(&v)
            } else {
                v
            };
            fields.insert(k.clone(), v);
        }
    }
    let f: Vec<String> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!("{level}: {msg} {}", f.join(" "))
        .trim_end()
        .to_string()
}

fn normalize(mut a: Value) -> Value {
    let norm_reply = |v: &Value| match v.as_str() {
        Some(h) => reply_shape(h),
        None => v.clone(),
    };
    if let Some(ev) = a["init_events"].as_array() {
        a["init_events"] = json!(ev.iter().map(event_shape).collect::<Vec<_>>());
    }
    if let Some(schema) = a["schema"].as_array() {
        let s: Vec<String> = schema
            .iter()
            .map(|v| {
                v.as_str()
                    .unwrap()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        a["schema"] = json!(s);
    }
    for step in a["steps"].as_array_mut().into_iter().flatten() {
        let concurrent = step["op"] == "concurrent";
        if step.get("reply").is_some() {
            step["reply"] = norm_reply(&step["reply"]);
        }
        if let Some(r) = step["replies"].as_array() {
            step["replies"] = json!(r.iter().map(norm_reply).collect::<Vec<_>>());
        }
        if let Some(r) = step["received"].as_str() {
            // a TCP reply: the length, then the message
            step["received"] = if r.len() >= 4 {
                json!({"length": &r[..4], "message": reply_shape(&r[4..])})
            } else {
                json!(r)
            };
        }
        if let Some(calls) = step["firewall"].as_array() {
            let mut c: Vec<Value> = calls
                .iter()
                .map(|c| {
                    let mut ips: Vec<String> = c[1]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_string())
                        .collect();
                    ips.sort();
                    json!([c[0], ips])
                })
                .collect();
            if concurrent {
                c.sort_by_key(|v| v.to_string());
            }
            step["firewall"] = json!(c);
        }
        if let Some(rows) = step["rows"].as_array() {
            let mut r: Vec<Value> = rows
                .iter()
                .map(|row| {
                    let mut row = row.clone();
                    row[3] = json!(sorted_list(row[3].as_str().unwrap()));
                    row
                })
                .collect();
            if concurrent {
                r.sort_by_key(|v| v.to_string());
            }
            step["rows"] = json!(r);
        }
        if concurrent {
            if let Some(u) = step["upstream"].as_array() {
                let mut u = u.clone();
                u.sort_by_key(|v| v.to_string());
                step["upstream"] = json!(u);
            }
        }
        if let Some(ev) = step["events"].as_array() {
            let refresh = step["op"] == "refresh";
            let mut e: Vec<String> = ev
                .iter()
                .map(event_shape)
                // the oracle starts the worker for each turn; the gateway starts it once
                .filter(|l| {
                    !(refresh
                        && (l == "info: DNS cache refresh worker started"
                            || l == "info: DNS cache refresh worker stopped"))
                })
                .collect();
            if concurrent {
                e.sort();
            }
            // the refused addresses of one answer come in Python's set order
            let mut i = 0;
            while i < e.len() {
                let denied = |l: &String| l.starts_with("warning: ❌ DENIED");
                let j = e[i..]
                    .iter()
                    .position(|l| !denied(l))
                    .map_or(e.len(), |p| i + p);
                e[i..j].sort();
                i = j.max(i + 1);
            }
            step["events"] = json!(e);
        }
    }
    a
}

/// What every Rust answer must show, whatever Python says: no relayed name's address reaches the
/// firewall on any path (S2), and with `direct_egress: deny` nothing does (S4).
pub fn check_properties(request: &Value, answer: &Value) -> Vec<String> {
    let s = settings_of(request["config"].as_str().unwrap());
    let rules = Rules::build(&s, None);
    let mut problems = Vec::new();
    for step in answer["steps"].as_array().unwrap() {
        for call in step["firewall"].as_array().unwrap() {
            let d = call[0].as_str().unwrap();
            if rules.is_relayed(d) {
                problems.push(format!("{}: a relayed name admitted: {d}", request["id"]));
            }
            if rules.direct_egress_denied {
                problems.push(format!(
                    "{}: admitted under direct_egress: deny: {d}",
                    request["id"]
                ));
            }
        }
    }
    problems
}
