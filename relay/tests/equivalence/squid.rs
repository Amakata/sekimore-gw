//! Squid's management's comparison (0.3.0 plan, "α6"; Issue #531).
//!
//! A case (`relay/tests/fixtures/squid/cases.json`) is a config (and its environment), a template
//! (the default, a project's own, or a text of its own), the store's answers, the resolver's
//! answers for the upstream proxy's name, and a script of steps:
//!
//! - `init`: what `__init__` decides (the credential, the hold, which watchers `initialize` starts)
//! - `egress` (`_log_egress_mode`), `initialize` (step 6), `generate` (given lists, as a reload
//!   hands them), `regenerate` (`_regenerate_squid`), `start`, `reconfigure`, `stop`
//! - `credential_tick`: one turn of the credential watcher
//! - `name_begin` / `name_tick`: the name watcher's first lookup, and one turn after a sleep
//! - `store`, `resolve`, `cache_log`, `time`, `squid`, `template`, `block_errors`: the world
//!   changes (the store's mode and values, the resolver's table, Squid's `cache.log`, the
//!   monotonic clock, the fake `squid`'s failures or absence, the template file, the hold page's
//!   directory made a file)
//!
//! Both sides run against the same fakes: a control socket answering as the relay's does (Python:
//! `oracle.py`'s `_FakeStore`; here [`Store`]), reached through a symlink that "absent" removes;
//! `relay/tests/fixtures/squid/fake-squid` first on `PATH`, which records every run; the case's
//! resolver table. Compared, per step: what the call returned; `squid.conf` when it changed (its
//! text with the case's passwords replaced by `<password>`, the SHA-256 of the real bytes, and the
//! file's mode); the hold page; the `squid` command lines; the lines sent to the control socket;
//! the names resolved; the log lines. At the end: whether a password reached Squid's environment.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use sekimore_relay::gateway::runner::ProcessRunner;
use sekimore_relay::gateway::squid::manager::SquidManager;
use sekimore_relay::gateway::squid::proxy::{
    squid_login_escape, SquidPaths, STORE_HOLD_PAGE, TEMPLATE_FALLBACK,
};
use sekimore_relay::gateway::squid::store::StoreClient;
use sekimore_relay::gateway::squid::watch::{ResolveHost, SquidPeerLog, UpstreamNameWatch};
use sekimore_relay::gateway::squid::{Event, Journal};
use sekimore_relay::settings;

use crate::harness::{repo_root, Case, Comparison};

/// What the Python side's stubbed Docker detection gives as the internal subnet.
const LAN: &str = "10.100.0.0/24";
const LOCKED: &str = "the secret store is locked; ask a human to run: sgw unlock";

fn cases_doc() -> Value {
    let path = repo_root().join("relay/tests/fixtures/squid/cases.json");
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn case_json(id: &str) -> Value {
    let short = id.strip_prefix("squid/").unwrap();
    cases_doc()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == short)
        .unwrap()
        .clone()
}

pub fn cases() -> Vec<Case> {
    let path = repo_root().join("relay/tests/fixtures/squid/cases.json");
    cases_doc()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            id: format!("squid/{}", c["name"].as_str().unwrap()),
            path: path.clone(),
            env: Default::default(),
            ledger: c["ledger"].as_str().map(String::from),
        })
        .collect()
}

pub struct SquidCmp;

impl Comparison for SquidCmp {
    fn kind(&self) -> &'static str {
        "squid"
    }

    fn record_test(&self) -> &'static str {
        "squid_is_managed_as_python_manages_it"
    }

    fn request(&self, case: &Case) -> Value {
        let mut c = case_json(&case.id);
        c["id"] = json!(case.id);
        c
    }

    fn rust(&self, _case: &Case, request: &Value) -> Value {
        run(request)
    }

    /// The case's passwords out of the recorded `squid.conf` (raw and as `login=` writes them);
    /// the real bytes are compared through `sha256`.
    fn normalize(&self, mut answer: Value) -> Value {
        let secrets = secrets(&case_json(answer["id"].as_str().unwrap()));
        for step in answer["steps"].as_array_mut().unwrap() {
            if let Some(text) = step["conf"]["text"].as_str() {
                step["conf"]["text"] = json!(mask(text, &secrets));
            }
        }
        answer
    }
}

fn secrets(case: &Value) -> Vec<String> {
    case["secrets"]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

/// Every form a password could take in what is recorded: as given, and `%XX`-escaped.
fn forms(secrets: &[String]) -> Vec<String> {
    let mut out: Vec<String> = secrets
        .iter()
        .flat_map(|s| [squid_login_escape(s), s.clone()])
        .filter(|s| !s.is_empty())
        .collect();
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out.dedup();
    out
}

fn mask(text: &str, secrets: &[String]) -> String {
    let mut text = text.to_string();
    for f in forms(secrets) {
        text = text.replace(&f, "<password>");
    }
    text
}

/// The control socket, as `oracle.py`'s `_FakeStore`.
#[derive(Default)]
struct StoreState {
    mode: String,
    values: BTreeMap<String, String>,
    requests: Vec<String>,
}

struct Store {
    state: Arc<Mutex<StoreState>>,
    real: PathBuf,
    path: PathBuf,
}

impl Store {
    fn new(tmp: &Path, spec: &Value) -> Store {
        let real = tmp.join("store.sock");
        let listener = UnixListener::bind(&real).unwrap();
        let state = Arc::new(Mutex::new(StoreState {
            mode: "values".into(),
            ..Default::default()
        }));
        let s = state.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { return };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.contains(&b'\n') {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let line = buf.split(|b| *b == b'\n').next().unwrap().to_vec();
                let mut st = s.lock().unwrap();
                st.requests
                    .push(String::from_utf8_lossy(&line).into_owned());
                if st.mode == "closed" {
                    continue;
                }
                let req: Value = serde_json::from_slice(&line).unwrap();
                let reply = if req["op"] == "status" {
                    json!({"ok": true, "message": if st.mode == "locked" { "locked" } else { "unlocked" }})
                } else if st.mode == "locked" {
                    json!({"ok": false, "message": LOCKED, "code": "locked"})
                } else {
                    let key = format!(
                        "{}/{}",
                        req["namespace"].as_str().unwrap(),
                        req["name"].as_str().unwrap()
                    );
                    match st.values.get(&key) {
                        Some(v) => json!({"ok": true, "message": key, "data": v}),
                        None => {
                            json!({"ok": false, "message": format!("no secret {key}"), "code": "not_found"})
                        }
                    }
                };
                drop(st);
                let _ = conn.write_all(format!("{reply}\n").as_bytes());
            }
        });
        let store = Store {
            state,
            real,
            path: tmp.join("control.sock"),
        };
        store.update(spec);
        store
    }

    fn update(&self, spec: &Value) {
        let mut st = self.state.lock().unwrap();
        if let Some(m) = spec["mode"].as_str() {
            st.mode = m.into();
        }
        if let Some(set) = spec["set"].as_object() {
            for (k, v) in set {
                st.values.insert(k.clone(), v.as_str().unwrap().into());
            }
        }
        for k in spec["delete"].as_array().into_iter().flatten() {
            st.values.remove(k.as_str().unwrap());
        }
        let present = self.path.is_symlink();
        if st.mode == "absent" && present {
            std::fs::remove_file(&self.path).unwrap();
        } else if st.mode != "absent" && !present {
            std::os::unix::fs::symlink(&self.real, &self.path).unwrap();
        }
    }

    fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().requests.clone()
    }
}

/// The resolver: the case's table; a missing or null entry does not resolve.
#[derive(Default)]
struct Table {
    table: Mutex<Map<String, Value>>,
    asked: Mutex<Vec<String>>,
}

#[async_trait]
impl ResolveHost for Table {
    async fn resolve(&self, host: &str) -> Result<Vec<String>, String> {
        self.asked.lock().unwrap().push(host.to_string());
        match self.table.lock().unwrap().get(host) {
            Some(Value::Array(a)) => Ok(a.iter().map(|v| v.as_str().unwrap().into()).collect()),
            _ => Err("Name or service not known".into()),
        }
    }
}

fn level(l: log::Level) -> &'static str {
    match l {
        log::Level::Error => "error",
        log::Level::Warn => "warning",
        _ => "info",
    }
}

fn events(journal: &Journal) -> Vec<Value> {
    journal
        .take()
        .into_iter()
        .map(
            |Event {
                 level: l,
                 message,
                 fields,
             }| {
                let f: Map<String, Value> =
                    fields.into_iter().map(|(k, v)| (k, json!(v))).collect();
                json!([level(l), message, f])
            },
        )
        .collect()
}

fn fake_log(dir: &Path) -> Vec<Vec<String>> {
    std::fs::read_to_string(dir.join("log"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.split('\u{1f}').map(String::from).collect())
        .collect()
}

fn sha256(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn raised(r: Result<bool, sekimore_relay::gateway::squid::Raised>) -> Value {
    match r {
        Ok(b) => json!(b),
        Err(e) => json!({"raised": e.0}),
    }
}

/// The case run by the Rust side, in the oracle's shape.
pub fn run(case: &Value) -> Value {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (bin, fake) = (root.join("bin"), root.join("fake"));
    std::fs::create_dir(&bin).unwrap();
    std::fs::create_dir(&fake).unwrap();
    let fake_squid = repo_root().join("relay/tests/fixtures/squid/fake-squid");
    std::os::unix::fs::symlink(&fake_squid, bin.join("squid")).unwrap();
    let secret_list = secrets(case);
    std::fs::write(
        fake.join("secrets"),
        secret_list
            .iter()
            .map(|s| format!("{s}\n"))
            .collect::<String>(),
    )
    .unwrap();
    let runner = ProcessRunner::with_env(vec![
        (
            "PATH".into(),
            format!("{}:/usr/bin:/bin", bin.display()).into(),
        ),
        ("SEKIMORE_FAKE_DIR".into(), fake.clone().into_os_string()),
    ]);
    let store = Store::new(root, &case["store"]);
    let template = root.join("squid.conf.template");
    match &case["template"] {
        Value::Object(o) => std::fs::write(&template, o["text"].as_str().unwrap()).unwrap(),
        Value::String(p) => std::fs::copy(repo_root().join(p), &template)
            .map(|_| ())
            .unwrap(),
        _ => std::fs::copy(
            repo_root().join("config/squid/squid.conf.template"),
            &template,
        )
        .map(|_| ())
        .unwrap(),
    }
    let output = root.join("squid.conf");
    let errors_dir = root.join("errors");
    let cache_log = root.join("cache.log");
    let paths = SquidPaths {
        template: template.clone(),
        // Python's ProxyManager is built without a path and has its template_path replaced, so
        // it keeps constants.SQUID_TEMPLATE_FALLBACK (#558); nothing is there on a test machine
        template_fallback: Some(PathBuf::from(TEMPLATE_FALLBACK)),
        output: output.clone(),
        error_templates: errors_dir.clone(),
    };
    let resolver = Table::default();
    if let Some(t) = case["resolve"].as_object() {
        *resolver.table.lock().unwrap() = t.clone();
    }
    let journal = Journal::recording();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut now = 1000.0;
    let mut manager: Option<SquidManager> = None;
    let mut watch: Option<UpstreamNameWatch> = None;
    let mut last_conf: Option<Vec<u8>> = None;
    let mut steps = Vec::new();

    for step in case["steps"].as_array().unwrap() {
        let op = step["op"].as_str().unwrap();
        let before_log = fake_log(&fake).len();
        let before_req = store.requests().len();
        let before_res = resolver.asked.lock().unwrap().len();
        let mut returned = Value::Null;
        match op {
            "init" => {
                let env: BTreeMap<String, String> = case["env"]
                    .as_object()
                    .map(|o| {
                        o.iter()
                            .map(|(k, v)| (k.clone(), v.as_str().unwrap().into()))
                            .collect()
                    })
                    .unwrap_or_default();
                let s = settings::parse(case["config"].as_str().unwrap(), &|n| env.get(n).cloned())
                    .unwrap_or_else(|e| panic!("{}: {e:?}", case["id"]));
                let m = SquidManager::new(
                    s,
                    &[LAN.to_string()],
                    paths.clone(),
                    StoreClient::new(&store.path),
                    Box::new(runner.clone()),
                    journal.clone(),
                );
                let mut m = m;
                returned = json!({
                    "proxy": m.squid().is_some(),
                    "state": m.credential_state().as_str(),
                    "applied": m.credential_applied(),
                    "hold": m.squid().is_some_and(|q| q.hold_for_store),
                    "credential_watch": m.credential_watch_wanted(),
                    "name_watch": m.upstream_host_to_watch(),
                });
                manager = Some(m);
            }
            "egress" => manager.as_ref().unwrap().log_egress_mode(),
            "initialize" => returned = json!(manager.as_mut().unwrap().initialize()),
            "generate" => {
                let list = |k: &str| -> Vec<String> {
                    step[k]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().into())
                        .collect()
                };
                let q = manager.as_mut().unwrap().squid().unwrap();
                returned = json!(q.generate_config(&list("allowed"), &list("relayed")));
            }
            "regenerate" => returned = raised(manager.as_mut().unwrap().regenerate()),
            "start" => {
                returned = raised(manager.as_mut().unwrap().start());
                if returned == json!(true) {
                    wait_for_spawned(&fake, before_log);
                }
            }
            "stop" => returned = raised(manager.as_mut().unwrap().stop()),
            "reconfigure" => {
                returned = raised(manager.as_mut().unwrap().squid().unwrap().reload_config())
            }
            "credential_tick" => manager.as_mut().unwrap().credential_tick(),
            "name_begin" => {
                let m = manager.as_ref().unwrap();
                let host = step["host"].as_str().map(String::from).unwrap_or_else(|| {
                    sekimore_relay::gateway::squid::watch::upstream_proxy_host_to_watch(
                        m.settings().proxy.upstream_proxy.as_deref(),
                    )
                    .unwrap()
                });
                let log = SquidPeerLog::new(&host, cache_log.clone());
                watch = Some(rt.block_on(UpstreamNameWatch::begin(
                    &host,
                    &resolver,
                    log,
                    journal.clone(),
                )));
            }
            "name_tick" => {
                let q = manager.as_mut().unwrap().squid().unwrap();
                rt.block_on(watch.as_mut().unwrap().tick(&resolver, now, q));
            }
            "store" => store.update(step),
            "resolve" => {
                resolver.table.lock().unwrap().insert(
                    step["host"].as_str().unwrap().into(),
                    step["addresses"].clone(),
                );
            }
            "cache_log" => {
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&cache_log)
                    .unwrap();
                f.write_all(step["append"].as_str().unwrap().as_bytes())
                    .unwrap();
            }
            "time" => now += step["advance"].as_f64().unwrap(),
            "squid" => {
                if let Some(fail) = step["fail"].as_object() {
                    for (k, v) in fail {
                        std::fs::write(fake.join(format!("fail-{k}")), v.as_str().unwrap())
                            .unwrap();
                    }
                }
                for k in step["heal"].as_array().into_iter().flatten() {
                    let _ =
                        std::fs::remove_file(fake.join(format!("fail-{}", k.as_str().unwrap())));
                }
                let link = bin.join("squid");
                match step["missing"].as_bool() {
                    Some(true) if link.is_symlink() => std::fs::remove_file(&link).unwrap(),
                    Some(false) if !link.is_symlink() => {
                        std::os::unix::fs::symlink(&fake_squid, &link).unwrap()
                    }
                    _ => {}
                }
            }
            "template" => {
                if step["remove"].as_bool() == Some(true) {
                    let _ = std::fs::remove_file(&template);
                } else {
                    std::fs::write(&template, step["text"].as_str().unwrap()).unwrap();
                }
            }
            "block_errors" => std::fs::write(&errors_dir, "not a directory").unwrap(),
            other => panic!("unknown step {other}"),
        }
        let mut out = json!({"op": op, "returned": returned});
        let conf = std::fs::read(&output).ok();
        if let Some(bytes) = conf.as_ref().filter(|_| conf != last_conf) {
            let mode = std::fs::metadata(&output).unwrap().permissions().mode() & 0o777;
            out["conf"] = json!({
                "text": String::from_utf8(bytes.clone()).unwrap(),
                "sha256": sha256(bytes),
                "mode": format!("0o{mode:o}"),
            });
        }
        last_conf = conf;
        let page = errors_dir.join(STORE_HOLD_PAGE);
        out["page"] = match std::fs::read(&page) {
            Ok(b) if page.is_file() => json!(sha256(&b)),
            _ => Value::Null,
        };
        out["commands"] = json!(fake_log(&fake).get(before_log..).unwrap_or_default());
        out["store"] = json!(store.requests().get(before_req..).unwrap_or_default());
        out["resolved"] = json!(resolver
            .asked
            .lock()
            .unwrap()
            .get(before_res..)
            .unwrap_or_default());
        out["events"] = json!(events(&journal));
        steps.push(out);
    }
    let env_leaks: Vec<String> = std::fs::read_to_string(fake.join("env-leaks"))
        .unwrap_or_default()
        .split_whitespace()
        .map(String::from)
        .collect();
    let answer = json!({"id": case["id"], "steps": steps, "env_leaks": env_leaks});
    let text = answer
        .to_string()
        .replace(&root.display().to_string(), "$ROOT");
    serde_json::from_str(&text).unwrap()
}

/// `squid -N` is started and not waited for; its line in the fake's log comes when it runs.
fn wait_for_spawned(fake: &Path, before: usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if fake_log(fake)
            .get(before..)
            .unwrap_or_default()
            .iter()
            .any(|l| l.get(1..) == Some(&["-N".to_string()][..]))
        {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// What every Rust answer must show, apart from agreeing with Python: the issue's three
/// properties.
pub fn check_properties(case: &Value, answer: &Value) -> Vec<String> {
    let id = case["id"].as_str().unwrap_or_default();
    let mut problems = Vec::new();
    let forms = forms(&secrets(case));
    let credential = case["credential"].as_bool().unwrap_or(false);
    if !answer["env_leaks"].as_array().unwrap().is_empty() {
        problems.push(format!("{id}: a password reached Squid's environment"));
    }
    for step in answer["steps"].as_array().unwrap() {
        let op = step["op"].as_str().unwrap();
        // the password is in squid.conf only: never logged, never on a command line, never in
        // what is sent to the store, never in a returned value or an error
        let mut elsewhere = step.clone();
        elsewhere["conf"] = Value::Null;
        let text = elsewhere.to_string();
        for f in &forms {
            if text.contains(
                &serde_json::to_string(f)
                    .unwrap()
                    .trim_matches('"')
                    .to_string(),
            ) {
                problems.push(format!("{id}: {op}: a password outside squid.conf"));
            }
        }
        let Some(conf) = step["conf"]["text"].as_str() else {
            continue;
        };
        let lines: Vec<&str> = conf.lines().collect();
        let names = |prefix: &str| -> Vec<String> {
            lines
                .iter()
                .filter_map(|l| l.strip_prefix(prefix))
                .map(String::from)
                .collect()
        };
        let relayed = names("acl relayed_domains dstdomain ");
        let allowed = names("acl allowed_domains dstdomain ");
        // a relayed domain is not in Squid's allow list, and its deny comes first
        for r in &relayed {
            if allowed.contains(r) {
                problems.push(format!("{id}: {op}: {r} is relayed and allowed"));
            }
        }
        if !relayed.is_empty() {
            let deny = conf.find("http_access deny relayed_domains");
            let allow = conf.find("http_access allow allowed_domains");
            if deny.is_none() || allow.is_some_and(|a| deny.is_some_and(|d| d > a)) {
                problems.push(format!(
                    "{id}: {op}: the relayed deny does not precede the allow"
                ));
            }
        }
        // with a credential configured anywhere, nothing goes upstream without it: login= or
        // the hold
        if credential
            && conf.contains("\ncache_peer ")
            && !conf.contains(" login=")
            && !conf.contains("http_access deny sekimore_store_locked")
        {
            problems.push(format!(
                "{id}: {op}: upstream without the credential and no hold"
            ));
        }
    }
    problems
}
