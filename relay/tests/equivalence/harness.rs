//! The harness: the corpus, the oracle (the Python gateway's recorded answers), and the
//! comparison.
//!
//! A [`Comparison`] is one thing the Rust gateway is held to: given a case, the request the Python
//! gateway was asked and the answer the Rust side gives, in the same JSON shape:
//!
//! | step | kind | request | answer |
//! |---|---|---|---|
//! | α4 | `config` | a config file, its environment, names to decide | accepted / refused, the settings, the derived lists, `Rules` |
//! | α4 | `webui` | a config, a database, the relay's state, HTTP requests, `/ws` steps | the responses (the record only: the Python UI is gone) |
//! | α6 | `dns` | a config, the gateway's name and address, upstream answers, a script of queries, clock steps, refreshes and reloads (`dns.rs`) | per step, the reply (header and question as bytes, the answers as a set), the firewall calls, the rows, the upstream lookups and the log lines |
//! | α6 | `firewall` | a config and a script of calls (`firewall.rs`) | per call, what it returned and the `iptables-legacy` / `ipset` / `nsenter` command lines, recorded by a fake on PATH; the fake's tables at the end |
//! | α6 | `squid` | a config and its environment, a template, the store's answers, the resolver's answers, a script of calls (`squid.rs`) | per step, what it returned, `squid.conf` (passwords masked, the real bytes hashed) and its mode, the hold page, the `squid` command lines, the lines sent to the control socket, the names resolved, the log lines |
//! | α6 | `orchestrator` | a config, its environment, the system's answers, the seeding's lookups, the parts' scripted answers, a script of steps (`orchestrator.rs`) | per step, what it returned, the calls to the parts in order, the log lines, the watchers running, the exit code |
//!
//! The oracle is **the record**, `relay/tests/fixtures/oracle/<kind>.json`: the Python gateway's
//! answers. The Python is gone from the repository (0.3.0-alpha.8, #571), and with it the live
//! oracle (`oracle.py`, run with `uv`) that wrote the records and was compared with them. The
//! records are frozen: each was last written at a commit that still had the Python it records
//! ([`Comparison::frozen`] names it), and nothing here can write one. CONTRIBUTING.md says how
//! to make one again from that commit, if a case is ever added.
//!
//! A case whose header says `# ledger: <why>` is a known difference (the 0.3.0 plan's difference
//! ledger): it is expected to differ, and fails if it stops differing.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use sekimore_relay::settings::{Proxy, Settings};

/// One input of the corpus.
#[derive(Debug, Clone)]
pub struct Case {
    /// The path from the repository root
    pub id: String,
    pub path: PathBuf,
    /// `# env: NAME=value` header lines
    pub env: BTreeMap<String, String>,
    /// `# ledger: …` — a known difference
    pub ledger: Option<String>,
}

/// The last commit with the Python core in the tree (the tip of `next` before #571), where the
/// records of `config`, `dns`, `firewall`, `squid`, `orchestrator` and `reload_state` were made.
pub const CORE_RECORDED_AT: &str = "4f02105";

/// What a reload keeps of the running config: the keys `RELOAD_NEEDS_RESTART` named in
/// `src/orchestrator.py` that reach the DNS server or the firewall — `domain_handlers`, `network`
/// and the proxy but `direct_egress` and `no_proxy`, which a reload applies (#530).
pub fn keep_restart_keys(next: &mut Settings, running: &Settings) {
    next.domain_handlers = running.domain_handlers.clone();
    next.network = running.network.clone();
    next.proxy = Proxy {
        direct_egress: next.proxy.direct_egress,
        no_proxy: std::mem::take(&mut next.proxy.no_proxy),
        ..running.proxy.clone()
    };
}

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("relay/ has a parent")
        .to_path_buf()
}

/// Config files from elsewhere in the repository that are part of the corpus as they are.
const CORPUS_ELSEWHERE: &[&str] = &[
    "config/config.yml",
    "config/config.sample.yml",
    "relay/templates/devcontainer/.devcontainer/config/config.sample.yml",
];

/// Every case: the shared fixtures, `relay/tests/fixtures/corpus/`, and the samples above.
pub fn corpus() -> Vec<Case> {
    let root = repo_root();
    let mut paths: Vec<PathBuf> = Vec::new();
    for dir in ["relay/tests/fixtures", "relay/tests/fixtures/corpus"] {
        let mut found: Vec<PathBuf> = std::fs::read_dir(root.join(dir))
            .unwrap_or_else(|e| panic!("{dir}: {e}"))
            .map(|e| e.expect("dir entry").path())
            .filter(|p| p.extension().is_some_and(|x| x == "yml"))
            .collect();
        found.sort();
        paths.extend(found);
    }
    paths.extend(CORPUS_ELSEWHERE.iter().map(|p| root.join(p)));
    paths
        .into_iter()
        .map(|path| {
            let id = path
                .strip_prefix(&root)
                .expect("under the root")
                .to_string_lossy()
                .into_owned();
            let (env, ledger) = header(&path);
            Case {
                id,
                path,
                env,
                ledger,
            }
        })
        .collect()
}

/// The leading comment lines: `# env: NAME=value` and `# ledger: …`.
fn header(path: &Path) -> (BTreeMap<String, String>, Option<String>) {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let text = String::from_utf8_lossy(&bytes);
    let mut env = BTreeMap::new();
    let mut ledger = None;
    for line in text.lines().take_while(|l| l.starts_with('#')) {
        if let Some(kv) = line.strip_prefix("# env: ") {
            let (k, v) = kv.split_once('=').expect("# env: NAME=value");
            env.insert(k.to_string(), v.to_string());
        } else if let Some(why) = line.strip_prefix("# ledger: ") {
            ledger = Some(why.to_string());
        }
    }
    (env, ledger)
}

/// One thing both implementations are asked about.
pub trait Comparison {
    /// The record's file name
    fn kind(&self) -> &'static str;
    /// What the Python gateway was asked for `case`. Holds at least `id`
    fn request(&self, case: &Case) -> Value;
    /// The Rust side's answer to `request`, in the record's shape (with `id`)
    fn rust(&self, case: &Case, request: &Value) -> Value;
    /// What the oracle's answer is compared and recorded as: the place for taking out what
    /// differs from run to run (a temporary directory, the time). The Rust side's answer goes
    /// through it too.
    fn normalize(&self, answer: Value) -> Value {
        answer
    }
    /// The test that recorded this kind at the commit [`frozen`](Self::frozen) names
    /// (`SEKIMORE_ORACLE_RECORD=1 cargo test --test equivalence <this>`, there)
    fn record_test(&self) -> &'static str {
        "the_config"
    }
    /// Where the record was made and why it cannot be made here: the commit that still had the
    /// Python it records
    fn frozen(&self) -> &'static str {
        "the Python core was removed in 0.3.0-alpha.8 (#571); the record was made at commit \
         4f02105, the last one with it, and is the reference (CONTRIBUTING.md says how to make \
         it again from there)"
    }
}

/// The differences between two JSON values, as `path: left != right` lines.
pub fn diff(left: &Value, right: &Value) -> Vec<String> {
    let mut out = Vec::new();
    walk(left, right, "", &mut out);
    out
}

fn walk(a: &Value, b: &Value, path: &str, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                let p = format!("{path}/{k}");
                match (x.get(k), y.get(k)) {
                    (Some(l), Some(r)) => walk(l, r, &p, out),
                    (l, r) => out.push(format!("{p}: {} != {}", show(l), show(r))),
                }
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (l, r)) in x.iter().zip(y).enumerate() {
                walk(l, r, &format!("{path}/{i}"), out);
            }
        }
        _ if a == b => {}
        _ => out.push(format!("{path}: {} != {}", show(Some(a)), show(Some(b)))),
    }
}

fn show(v: Option<&Value>) -> String {
    match v {
        None => "(absent)".into(),
        Some(v) => {
            let s = v.to_string();
            if s.len() > 300 {
                format!("{}…", &s[..s.floor_char_boundary_compat(300)])
            } else {
                s
            }
        }
    }
}

trait FloorCharBoundary {
    fn floor_char_boundary_compat(&self, i: usize) -> usize;
}

impl FloorCharBoundary for str {
    fn floor_char_boundary_compat(&self, mut i: usize) -> usize {
        while !self.is_char_boundary(i) {
            i -= 1;
        }
        i
    }
}

fn record_path(kind: &str) -> PathBuf {
    repo_root().join(format!("relay/tests/fixtures/oracle/{kind}.json"))
}

/// The recorded answers, by case id.
pub fn recorded(kind: &str) -> BTreeMap<String, Value> {
    let path = record_path(kind);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    let v: Value =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    v["answers"]
        .as_object()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

/// `SEKIMORE_ORACLE_RECORD` asked for a record to be written, which only the commit that had the
/// Python could do.
fn recording() -> bool {
    std::env::var_os("SEKIMORE_ORACLE_RECORD").is_some()
}

/// How one case came out against one oracle.
#[derive(Debug)]
pub struct Outcome {
    pub id: String,
    pub ledger: Option<String>,
    pub differences: Vec<String>,
}

impl Outcome {
    /// A failure: an unexpected difference, or a ledger case that no longer differs.
    pub fn failed(&self) -> bool {
        self.differences.is_empty() == self.ledger.is_some()
    }
}

/// Compares `rust` with `oracle` case by case. A case the oracle has no answer for is a
/// difference ("re-record").
pub fn compare(
    cases: &[Case],
    rust: &[Value],
    oracle: &BTreeMap<String, Value>,
    oracle_name: &str,
) -> Vec<Outcome> {
    compare_as(cases, rust, oracle, oracle_name, "the_config")
}

fn compare_as(
    cases: &[Case],
    rust: &[Value],
    oracle: &BTreeMap<String, Value>,
    oracle_name: &str,
    test: &str,
) -> Vec<Outcome> {
    cases
        .iter()
        .zip(rust)
        .map(|(case, r)| {
            let differences = match oracle.get(&case.id) {
                Some(o) => diff(r, o),
                None => vec![format!(
                    "{oracle_name} has no answer: a new case is recorded at the commit that had \
                     the Python (CONTRIBUTING.md, `{test}`)"
                )],
            };
            Outcome {
                id: case.id.clone(),
                ledger: case.ledger.clone(),
                differences,
            }
        })
        .collect()
}

/// A readable account of the failures, or None when there are none.
pub fn report(title: &str, outcomes: &[Outcome]) -> Option<String> {
    let failed: Vec<&Outcome> = outcomes.iter().filter(|o| o.failed()).collect();
    if failed.is_empty() {
        return None;
    }
    let mut s = format!("{title}: {} of {} cases\n", failed.len(), outcomes.len());
    for o in failed {
        if o.differences.is_empty() {
            s.push_str(&format!(
                "\n{}: marked `# ledger: {}` but no longer differs; drop the mark\n",
                o.id,
                o.ledger.as_deref().unwrap_or("")
            ));
            continue;
        }
        s.push_str(&format!(
            "\n{} (left: Rust, right: Python's record)\n",
            o.id
        ));
        for d in o.differences.iter().take(25) {
            s.push_str(&format!("  {d}\n"));
        }
        if o.differences.len() > 25 {
            s.push_str(&format!("  … {} more\n", o.differences.len() - 25));
        }
    }
    Some(s)
}

/// Runs a comparison over the whole corpus against the record; panics with the report on any
/// failure, and when asked to write the record (`SEKIMORE_ORACLE_RECORD`), which cannot be done
/// from this tree.
pub fn run(cmp: &dyn Comparison) {
    run_cases(cmp, &corpus());
}

/// [`run`] over cases of the comparison's own.
pub fn run_cases(cmp: &dyn Comparison, cases: &[Case]) {
    assert!(
        !recording(),
        "the {} record cannot be written from this commit: {}",
        cmp.kind(),
        cmp.frozen()
    );
    let test = cmp.record_test();
    let requests: Vec<Value> = cases.iter().map(|c| cmp.request(c)).collect();
    let rust: Vec<Value> = cases
        .iter()
        .zip(&requests)
        .map(|(c, r)| cmp.normalize(cmp.rust(c, r)))
        .collect();

    let record = recorded(cmp.kind());
    let outcomes = compare_as(cases, &rust, &record, "the record", test);
    for o in &outcomes {
        if let (Some(why), false) = (&o.ledger, o.differences.is_empty()) {
            eprintln!("known difference, {}: {why}", o.id);
            for d in o.differences.iter().take(5) {
                eprintln!("  {d}");
            }
        }
    }
    if let Some(failures) = report("Rust vs the record", &outcomes) {
        panic!("{failures}");
    }
}
