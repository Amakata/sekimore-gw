//! The orchestrator's comparison (0.3.0 plan, "α6"; Issue #547): the order and the arguments of
//! the calls the core makes to its parts, for start-up, each kind of reload, the seeding, the
//! config watcher and shutdown.
//!
//! A case (`relay/tests/fixtures/orchestrator/cases.json`) is a config, its environment, the
//! system's answers (`hostname`, `docker inspect`, `ip`, `ss`, by command line), the seeding's
//! lookups (`resolve`), the parts' scripted answers (`answers`: per call name, one answer per call
//! — `true`, `false` or `"raise"` — then `true`), and a script of steps:
//!
//! | step | Python (`oracle.py` `orchestrator`) | Rust (`gateway::core::Core`) |
//! |---|---|---|
//! | `build` | `SecurityGatewayOrchestrator(config_path)` | `Core::build` |
//! | `run` | `start()`, until DNS serves or it ends | `Core::run`, likewise |
//! | `seeded` | the seeding task, awaited | `Core::seeding_done` |
//! | `save` | `config.yml` rewritten | the same |
//! | `watch` | the file handler's `on_modified`, when the file was saved | one look of the config watcher |
//! | `reload` | `reload_config()` | `Core::reload_config` |
//! | `window` | the reload window's state file written | the same |
//! | `admit` | a DNS admission (`firewall.setup_domain`) | the same, through the fake |
//! | `relay_check` | `_warn_if_relay_not_listening(port, delay=0)` | `Core::relay_check` |
//! | `stop` | DNS stops serving: `start()`'s `finally` (cleanup) | the stop signal: cleanup |
//!
//! The parts are recording fakes on both sides; on both, DNS is the real server's lists and
//! question (the withdrawal and the seeding ask it). Squid's management is a part here: the
//! credential, the hold, the egress line and the two Squid watchers have their own comparison
//! (`squid`), and here only that they are called. Compared per step: what it returned, the calls
//! in order, the core's log lines (an exception's text cut at `: `), the watchers running, the
//! exit code. A `seeded` step's calls and lines are compared as sets (its names run at once).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};

use sekimore_relay::gateway::core::ports::{DnsPort, FirewallPort, HostPort, SquidPort};
use sekimore_relay::gateway::core::{Assemble, Core, Surroundings, Timing};
use sekimore_relay::gateway::dns::{
    AdmissionCheck, Admit, DnsServer, DnsSetup, Family, HeldCheck, ManualClock, Resolve,
};
use sekimore_relay::gateway::firewall::Removal;
use sekimore_relay::gateway::firewall_owner::{OwnerGone, Withdrawal};
use sekimore_relay::gateway::host_enforcement;
use sekimore_relay::gateway::runner::{Output, RunError, Runner};
use sekimore_relay::gateway::squid::watch::{
    upstream_proxy_host_to_watch, Observation, ResolveHost, UpstreamNameWatch,
};
use sekimore_relay::gateway::squid::{Journal, Raised};
use sekimore_relay::gateway::static_ips::RangeError;
use sekimore_relay::settings::rules::Rules;
use sekimore_relay::settings::Settings;

use crate::harness::{repo_root, Case, Comparison};

fn cases_doc() -> Value {
    let path = repo_root().join("relay/tests/fixtures/orchestrator/cases.json");
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

pub fn cases() -> Vec<Case> {
    let path = repo_root().join("relay/tests/fixtures/orchestrator/cases.json");
    cases_doc()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            id: format!("orchestrator/{}", c["name"].as_str().unwrap()),
            path: path.clone(),
            env: Default::default(),
            ledger: c["ledger"].as_str().map(String::from),
        })
        .collect()
}

pub struct OrchestratorCmp;

impl Comparison for OrchestratorCmp {
    fn kind(&self) -> &'static str {
        "orchestrator"
    }
    fn record_test(&self) -> &'static str {
        "the_orchestrator_drives_its_parts_as_python_does"
    }
    fn request(&self, case: &Case) -> Value {
        let short = case.id.strip_prefix("orchestrator/").unwrap();
        let mut c = cases_doc()["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == short)
            .unwrap()
            .clone();
        c["id"] = json!(case.id);
        c
    }
    fn rust(&self, _case: &Case, request: &Value) -> Value {
        run(request)
    }
    fn normalize(&self, answer: Value) -> Value {
        normalize(answer)
    }
}

/// The messages whose tail is an exception's text: compared up to `: `.
const CUT: &[&str] = &[
    "Docker API detection failed: ",
    "Interface detection failed: ",
    "Fatal error: ",
    "Failed to reload configuration: ",
    "Failed to set default route: ",
    "Auto-reload error: ",
    "Cannot read the reload window state: ",
];

/// A temporary directory in a message (`/tmp/<dir>/`), as `$TMP/`.
fn untemp(msg: &str) -> String {
    let mut out = String::new();
    let mut rest = msg;
    while let Some(i) = rest.find("/tmp/") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 5..];
        match after.find('/') {
            Some(j) => {
                out.push_str("$TMP");
                rest = &after[j..];
            }
            None => {
                out.push_str("/tmp/");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn normalize(mut answer: Value) -> Value {
    for step in answer["steps"].as_array_mut().unwrap() {
        if let Some(events) = step["events"].as_array_mut() {
            for e in events.iter_mut() {
                let msg = untemp(e[1].as_str().unwrap());
                e[1] = json!(msg);
                if let Some(head) = CUT.iter().find(|p| msg.starts_with(**p)) {
                    e[1] = json!(format!("{head}…"));
                }
                if let Some(f) = e[2].as_object_mut() {
                    if f.contains_key("seconds") {
                        f.insert("seconds".into(), json!("<seconds>"));
                    }
                }
            }
        }
        if step["op"] == "seeded" {
            for key in ["calls", "events"] {
                if let Some(list) = step[key].as_array_mut() {
                    list.sort_by_key(|v| v.to_string());
                }
            }
        }
    }
    answer
}

/// The parts' scripted answers.
#[derive(Default)]
struct Answers(Mutex<BTreeMap<String, Vec<Value>>>);

impl Answers {
    fn from(case: &Value) -> Answers {
        let mut m = BTreeMap::new();
        if let Some(o) = case["answers"].as_object() {
            for (k, v) in o {
                m.insert(k.clone(), v.as_array().unwrap().clone());
            }
        }
        Answers(Mutex::new(m))
    }
    fn next(&self, name: &str) -> Value {
        let mut m = self.0.lock().unwrap();
        match m.get_mut(name) {
            Some(q) if !q.is_empty() => q.remove(0),
            _ => json!(true),
        }
    }
    fn ok(&self, name: &str) -> bool {
        self.next(name) == json!(true)
    }
}

type Calls = Shared;

fn record(calls: &Calls, v: Value) {
    calls.lock().unwrap().calls.push(v);
}

/// `FirewallManager` and `StaticIPManager`.
struct FakeFirewall {
    calls: Calls,
    answers: Arc<Answers>,
    tracked: Mutex<Vec<(String, Vec<String>)>>,
}

impl FakeFirewall {
    fn setup(&self, domain: &str, ips: &[String]) -> bool {
        record(&self.calls, json!(["firewall.setup_domain", domain, ips]));
        let ok = self.answers.ok("firewall.setup_domain");
        if ok {
            let v4: Vec<String> = ips.iter().filter(|i| !i.contains(':')).cloned().collect();
            let mut t = self.tracked.lock().unwrap();
            match t.iter_mut().find(|(d, _)| d == domain) {
                Some(e) => e.1 = v4,
                None => t.push((domain.to_string(), v4)),
            }
        }
        ok
    }
}

#[async_trait]
impl FirewallPort for FakeFirewall {
    async fn initialize(&self) -> Result<bool, OwnerGone> {
        record(&self.calls, json!(["firewall.initialize"]));
        Ok(self.answers.ok("firewall.initialize"))
    }
    async fn setup_static_ips(
        &self,
        allow: Vec<String>,
        block: Vec<String>,
    ) -> Result<Result<bool, RangeError>, OwnerGone> {
        record(&self.calls, json!(["static.setup", allow, block]));
        Ok(match self.answers.next("static.setup") {
            Value::String(s) if s == "raise" => {
                Err(RangeError::Type("unsupported operand type(s)".into()))
            }
            v => Ok(v == json!(true)),
        })
    }
    async fn setup_static_ip_rules(&self) -> Result<bool, OwnerGone> {
        record(&self.calls, json!(["firewall.static_rules"]));
        Ok(self.answers.ok("firewall.static_rules"))
    }
    async fn enable_block_logging(&self) -> Result<bool, OwnerGone> {
        record(&self.calls, json!(["firewall.block_logging"]));
        Ok(self.answers.ok("firewall.block_logging"))
    }
    async fn setup_domain(&self, domain: String, ips: Vec<String>) -> Result<bool, OwnerGone> {
        Ok(self.setup(&domain, &ips))
    }
    async fn withdraw(&self, check: AdmissionCheck) -> Result<Vec<Withdrawal>, OwnerGone> {
        let tracked = self.tracked.lock().unwrap().clone();
        let mut out = Vec::new();
        for (domain, addresses) in tracked {
            let Some(reason) = check.refusal(&domain, &addresses) else {
                continue;
            };
            record(&self.calls, json!(["firewall.remove", domain]));
            let removal = if self.answers.ok("firewall.remove") {
                self.tracked.lock().unwrap().retain(|(d, _)| *d != domain);
                Removal::Removed
            } else {
                Removal::Failed {
                    rules_deleted: false,
                    set_destroyed: false,
                }
            };
            out.push(Withdrawal {
                domain,
                reason,
                removal,
            });
        }
        Ok(out)
    }
    async fn cleanup(&self) -> Result<(), OwnerGone> {
        record(&self.calls, json!(["firewall.cleanup"]));
        record(&self.calls, json!(["static.cleanup"]));
        Ok(())
    }
}

#[async_trait]
impl Admit for FakeFirewall {
    async fn setup_domain(&self, domain: String, ips: Vec<String>) -> Result<bool, OwnerGone> {
        Ok(self.setup(&domain, &ips))
    }
}

/// What the two sides record: the parts' calls and the core's log lines, in one order, and where
/// DNS came up (what the seeding does after it belongs to the next step).
#[derive(Default)]
struct Log {
    calls: Vec<Value>,
    events: Vec<Value>,
    dns_up: Option<(usize, usize)>,
}

type Shared = Arc<Mutex<Log>>;

fn level(l: log::Level) -> &'static str {
    match l {
        log::Level::Error => "error",
        log::Level::Warn => "warning",
        _ => "info",
    }
}

/// The journal's lines since the last call, into the log.
fn drain(log: &Shared, journal: &Journal) {
    let mut l = log.lock().unwrap();
    for e in journal.take() {
        let f: serde_json::Map<String, Value> =
            e.fields.into_iter().map(|(k, v)| (k, json!(v))).collect();
        l.events.push(json!([level(e.level), e.message, f]));
    }
}

/// DNS: the real server's lists and question; start, stop and the lookup recorded.
struct FakeDns {
    server: Arc<DnsServer>,
    calls: Calls,
    log: Shared,
    journal: Journal,
    answers: Arc<Answers>,
    resolve: BTreeMap<String, Value>,
    started: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl DnsPort for FakeDns {
    async fn start(&self) -> Result<(), String> {
        record(&self.calls, json!(["dns.start"]));
        if self.answers.next("dns.start") == json!("raise") {
            return Err("[Errno 98] Address already in use".into());
        }
        drain(&self.log, &self.journal);
        let mut l = self.log.lock().unwrap();
        l.dns_up = Some((l.calls.len(), l.events.len()));
        drop(l);
        self.started.notify_one();
        Ok(())
    }
    async fn stop(&self) {
        record(&self.calls, json!(["dns.stop"]));
    }
    async fn reload(&self, rules: Rules) -> AdmissionCheck {
        let mut block = rules.block.clone();
        block.sort();
        block.dedup();
        let allow_cidrs = rules.resolve_allow_cidrs.clone();
        record(
            &self.calls,
            json!(["dns.reload", {
                "allow": rules.allow_domains(),
                "block": block,
                "ignore": rules.ignore,
                "deny_cidrs": rules.resolve_deny_cidrs,
                "allow_cidrs": allow_cidrs,
            }]),
        );
        self.server.reload(rules).await;
        self.server.admission_check().await
    }
    async fn admission_check(&self) -> AdmissionCheck {
        self.server.admission_check().await
    }
    async fn hold_check(&self) -> HeldCheck {
        self.server.hold_check().await
    }
    async fn resolve(&self, domain: &str) -> Option<(Vec<String>, u32)> {
        record(&self.calls, json!(["dns.resolve", domain]));
        match self.resolve.get(domain) {
            Some(Value::String(s)) if s == "hang" => std::future::pending().await,
            Some(Value::Array(a)) if !a.is_empty() => Some((
                a.iter().map(|v| v.as_str().unwrap().to_string()).collect(),
                300,
            )),
            _ => None,
        }
    }
}

/// Squid's management, as a part. The lines Python's orchestrator writes around the proxy
/// manager's calls are written by Squid's management in Rust: the fake writes them too.
struct FakeSquid {
    calls: Calls,
    journal: Journal,
    answers: Arc<Answers>,
    settings: Settings,
    lan_subnets: Vec<String>,
    destinations: (Vec<String>, Vec<String>),
}

impl FakeSquid {
    /// A line of Squid's management, after the core's lines so far.
    fn line(&self, level: &str, msg: &str) {
        drain(&self.calls, &self.journal);
        self.calls
            .lock()
            .unwrap()
            .events
            .push(json!([level, msg, {}]));
    }
    fn destinations(&self, s: &Settings) -> (Vec<String>, Vec<String>) {
        let mut allowed = s.resolve_allow_cidrs.clone();
        allowed.extend(self.lan_subnets.iter().cloned());
        (s.resolve_deny_cidrs.clone(), allowed)
    }
    fn generate(&mut self, allow: &[String], denied: &[String]) -> bool {
        record(
            &self.calls,
            json!([
                "squid.generate",
                allow,
                denied,
                self.destinations.0,
                self.destinations.1
            ]),
        );
        self.answers.ok("squid.generate")
    }
    fn raised(&self, name: &str) -> Result<bool, Raised> {
        record(&self.calls, json!([name]));
        match self.answers.next(name) {
            Value::String(s) if s == "raise" => Err(Raised("[Errno 13] Permission denied".into())),
            v => Ok(v == json!(true)),
        }
    }
}

impl SquidPort for FakeSquid {
    fn enabled(&mut self) -> bool {
        self.settings.proxy.enabled
    }
    fn log_egress_mode(&self) {
        record(&self.calls, json!(["squid.egress_mode"]));
    }
    fn initialize(&mut self) -> bool {
        if !self.settings.proxy.enabled {
            return true;
        }
        let (allow, denied) = (
            self.settings.proxy_allow_domains(),
            self.settings.proxy_denied_domains(),
        );
        let ok = self.generate(&allow, &denied);
        if ok {
            self.line("info", "Squid proxy config generated");
        } else {
            self.line("error", "Failed to generate Squid config");
        }
        ok
    }
    fn start(&mut self) -> Result<bool, Raised> {
        if !self.settings.proxy.enabled {
            return Ok(true);
        }
        let started = self.raised("squid.start");
        if started == Ok(false) {
            self.line("error", "Failed to start Squid proxy");
        }
        started
    }
    fn stop(&mut self) -> Result<bool, Raised> {
        if !self.settings.proxy.enabled {
            return Ok(true);
        }
        self.raised("squid.stop")
    }
    fn credential_watch_wanted(&self) -> bool {
        self.settings.proxy.enabled && !self.settings.relay_input_ports().is_empty()
    }
    fn credential_tick(&mut self) {
        record(&self.calls, json!(["squid.credential_tick"]));
    }
    fn upstream_host_to_watch(&self) -> Option<String> {
        let p = &self.settings.proxy;
        upstream_proxy_host_to_watch(p.upstream_proxy.as_deref().filter(|_| p.enabled))
    }
    fn generate_for_reload(
        &mut self,
        allowed: &[String],
        denied: &[String],
        next: &Settings,
    ) -> bool {
        let next_destinations = self.destinations(next);
        let kept = std::mem::replace(&mut self.destinations, next_destinations);
        if self.generate(allowed, denied) {
            return true;
        }
        self.destinations = kept;
        false
    }
    fn reload_config(&mut self) -> Result<bool, Raised> {
        self.raised("squid.reload")
    }
    fn set_settings(&mut self, settings: Settings) {
        self.settings = settings;
    }
    fn name_watch_act(&mut self, _w: &mut UpstreamNameWatch, _seen: Observation, _now: f64) {
        record(&self.calls, json!(["squid.name_watch_act"]));
    }
}

struct FakeHost {
    calls: Calls,
    answers: Arc<Answers>,
}

impl HostPort for FakeHost {
    fn apply(&mut self) -> Result<bool, host_enforcement::Raised> {
        record(&self.calls, json!(["host.apply"]));
        match self.answers.next("host.apply") {
            Value::String(s) if s == "raise" => {
                Err(host_enforcement::Raised("cannot apply".into()))
            }
            v => Ok(v == json!(true)),
        }
    }
    fn watch_tick(&mut self) {
        record(&self.calls, json!(["host.watch_tick"]));
    }
}

/// The resolver of the upstream proxy's name: the case's table (an absent name resolves to
/// nothing, so the watcher's first look logs nothing on either side).
struct NameTable(BTreeMap<String, Vec<String>>);

#[async_trait]
impl ResolveHost for NameTable {
    async fn resolve(&self, host: &str) -> Result<Vec<String>, String> {
        Ok(self
            .0
            .get(host)
            .cloned()
            .unwrap_or_else(|| vec!["192.0.2.99".into()]))
    }
}

/// The lookups DNS would make: never asked here (the seeding's lookup is the port's `resolve`).
struct NoUpstream;

#[async_trait]
impl Resolve for NoUpstream {
    async fn lookup(&self, _domain: &str, _family: Family) -> Result<Vec<String>, String> {
        Err("not asked".into())
    }
}

struct Parts {
    log: Shared,
    journal: Journal,
    answers: Arc<Answers>,
    resolve: BTreeMap<String, Value>,
    started: Arc<tokio::sync::Notify>,
    /// The firewall the core was given, for the harness's `admit`
    firewall: Arc<Mutex<Option<Arc<FakeFirewall>>>>,
    tmp: PathBuf,
}

impl Assemble for Parts {
    fn firewall(
        &mut self,
        wan_if: &str,
        lan_if: &str,
        relay_ports: &[i128],
        allowed_ports: &[u16],
    ) -> std::io::Result<(Arc<dyn FirewallPort>, Arc<dyn Admit>)> {
        record(
            &self.log,
            json!(["firewall.new", wan_if, lan_if, relay_ports, allowed_ports]),
        );
        let fw = Arc::new(FakeFirewall {
            calls: self.log.clone(),
            answers: self.answers.clone(),
            tracked: Mutex::new(Vec::new()),
        });
        *self.firewall.lock().unwrap() = Some(fw.clone());
        Ok((fw.clone(), fw))
    }
    fn dns(&mut self, setup: DnsSetup, admit: Arc<dyn Admit>) -> Arc<dyn DnsPort> {
        record(&self.log, json!(["dns.new", setup.lan_subnets]));
        let server = Arc::new(DnsServer::new(
            setup,
            Arc::new(NoUpstream),
            admit,
            Arc::new(ManualClock::new(1000.0)),
        ));
        Arc::new(FakeDns {
            server,
            calls: self.log.clone(),
            log: self.log.clone(),
            journal: self.journal.clone(),
            answers: self.answers.clone(),
            resolve: self.resolve.clone(),
            started: self.started.clone(),
        })
    }
    fn squid(&mut self, settings: Settings, lan_subnets: &[String]) -> Box<dyn SquidPort> {
        if settings.proxy.enabled {
            record(&self.log, json!(["squid.new"]));
        }
        let mut s = FakeSquid {
            calls: self.log.clone(),
            journal: self.journal.clone(),
            answers: self.answers.clone(),
            lan_subnets: lan_subnets.to_vec(),
            destinations: (Vec::new(), Vec::new()),
            settings: settings.clone(),
        };
        s.destinations = s.destinations(&settings);
        Box::new(s)
    }
    fn host(&mut self, project: &str, network: &str) -> Box<dyn HostPort> {
        record(&self.log, json!(["host.new", project, network]));
        Box::new(FakeHost {
            calls: self.log.clone(),
            answers: self.answers.clone(),
        })
    }
    fn name_resolver(&self) -> Arc<dyn ResolveHost> {
        Arc::new(NameTable(BTreeMap::new()))
    }
    fn cache_log(&self) -> PathBuf {
        self.tmp.join("cache.log")
    }
}

/// `subprocess.run` against the case's table.
struct System {
    calls: Calls,
    table: Value,
}

impl Runner for System {
    fn run(&mut self, argv: &[String], _timeout: Option<Duration>) -> Result<Output, RunError> {
        let mut c = vec![json!("system")];
        c.extend(argv.iter().map(|a| json!(a)));
        record(&self.calls, Value::Array(c));
        let spec = &self.table[argv.join(" ")];
        if spec["missing"] == json!(true) {
            return Err(RunError::NotFound);
        }
        if spec["timeout"] == json!(true) {
            return Err(RunError::Timeout);
        }
        Ok(Output {
            status: spec["returncode"].as_i64().unwrap_or(0) as i32,
            stdout: spec["stdout"].as_str().unwrap_or_default().to_string(),
            stderr: spec["stderr"].as_str().unwrap_or_default().to_string(),
        })
    }
    fn spawn(&mut self, _argv: &[String]) -> Result<(), RunError> {
        Err(RunError::NotFound)
    }
}

/// The case run by the Rust core, in the oracle's shape.
pub fn run(request: &Value) -> Value {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let config_path = tmp.path().join("config.yml");
    std::fs::write(&config_path, request["config"].as_str().unwrap()).unwrap();
    let state = tmp.path().join("reload-window.json");
    let log: Shared = Arc::default();
    let journal = Journal::recording();
    let answers = Arc::new(Answers::from(request));
    let started = Arc::new(tokio::sync::Notify::new());
    let strings = |key: &str| -> BTreeMap<String, String> {
        request[key]
            .as_object()
            .map(|o| {
                o.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let env = strings("env");
    let hostbyname = strings("hostbyname");
    let resolve: BTreeMap<String, Value> = request["resolve"]
        .as_object()
        .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    let timing = Timing {
        config_poll: Duration::from_secs(3600),
        credential: Duration::from_secs(3600),
        upstream_name: Duration::from_secs(3600),
        host_watch: Duration::from_secs(3600),
        relay_check_delay: Duration::from_secs(3600),
        seed_lookup_timeout: Duration::from_secs_f64(
            request["seed_timeout"].as_f64().unwrap_or(15.0),
        ),
        ..Timing::default()
    };
    let firewall: Arc<Mutex<Option<Arc<FakeFirewall>>>> = Arc::default();

    let mut core: Option<Arc<Core>> = None;
    let mut run_task: Option<tokio::task::JoinHandle<i32>> = None;
    let mut stop_tx: Option<tokio::sync::oneshot::Sender<()>> = None;
    let mut exited = false;
    let mut cursor = (0usize, 0usize);
    let mut steps = Vec::new();
    for step in request["steps"].as_array().unwrap() {
        let op = step["op"].as_str().unwrap();
        let mut out = serde_json::Map::new();
        out.insert("op".into(), json!(op));
        let mut returned: Option<Value> = None;
        let mut up_to_dns = false;
        match op {
            "build" => {
                let parts = Parts {
                    log: log.clone(),
                    journal: journal.clone(),
                    answers: answers.clone(),
                    resolve: resolve.clone(),
                    started: started.clone(),
                    firewall: firewall.clone(),
                    tmp: tmp.path().to_path_buf(),
                };
                let (env, hostbyname) = (env.clone(), hostbyname.clone());
                let surroundings = Surroundings {
                    env: Box::new(move |k| env.get(k).cloned()),
                    sleep: Box::new(|_| {}),
                    gethostbyname: Box::new(move |h| hostbyname.get(h).cloned()),
                    monotonic: Box::new(|| 0.0),
                    reload_state: state.clone(),
                };
                let system = System {
                    calls: log.clone(),
                    table: request["system"].clone(),
                };
                match Core::build(
                    config_path.clone(),
                    surroundings,
                    Box::new(system),
                    Box::new(parts),
                    timing.clone(),
                    journal.clone(),
                ) {
                    Ok(c) => {
                        core = Some(Arc::new(c));
                        returned = Some(json!(true));
                    }
                    Err(e) => {
                        drain(&log, &journal);
                        // main.py: the exception out of `__init__`
                        log.lock().unwrap().events.push(json!([
                            "error",
                            format!("Fatal error: {e}"),
                            {}
                        ]));
                        returned = Some(json!(false));
                    }
                }
            }
            "run" => {
                let c = core.clone().unwrap();
                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                stop_tx = Some(tx);
                let mut task = rt.spawn(async move {
                    c.run(async move {
                        let _ = rx.await;
                    })
                    .await
                });
                let started = started.clone();
                let ended = rt.block_on(async {
                    tokio::select! {
                        _ = started.notified() => None,
                        code = &mut task => Some(code.unwrap()),
                    }
                });
                match ended {
                    Some(code) => {
                        exited = true;
                        out.insert("exit".into(), json!(code));
                    }
                    None => {
                        up_to_dns = true;
                        run_task = Some(task);
                    }
                }
            }
            "seeded" => {
                let c = core.clone().unwrap();
                // started once `dns.start` has returned: wait for that first (it always comes
                // when DNS started; the bound is for a loaded machine)
                for _ in 0..3000 {
                    if exited || c.seeding_began() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                rt.block_on(c.seeding_done());
            }
            "save" => {
                // a save is never in the same instant as the look before it
                std::thread::sleep(Duration::from_millis(20));
                std::fs::write(&config_path, step["config"].as_str().unwrap()).unwrap();
            }
            "watch" => {
                let c = core.clone().unwrap();
                rt.block_on(c.config_watch_tick());
            }
            "reload" => {
                let c = core.clone().unwrap();
                returned = Some(json!(rt.block_on(c.reload_config())));
            }
            "window" => {
                std::fs::write(&state, step["state"].as_str().unwrap()).unwrap();
            }
            "admit" => {
                let ips: Vec<String> = step["ips"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                let fw = firewall.lock().unwrap().clone().unwrap();
                fw.setup(step["domain"].as_str().unwrap(), &ips);
            }
            "relay_check" => {
                let c = core.clone().unwrap();
                let port = step["port"].as_i64().unwrap() as i128;
                returned = Some(json!(rt.block_on(c.relay_check(port))));
            }
            "stop" => {
                if let Some(tx) = stop_tx.take() {
                    let _ = tx.send(());
                }
                let code = rt.block_on(run_task.take().unwrap()).unwrap();
                exited = true;
                out.insert("exit".into(), json!(code));
            }
            other => panic!("unknown step {other}"),
        }
        drain(&log, &journal);
        let l = log.lock().unwrap();
        let end = match (up_to_dns, l.dns_up) {
            (true, Some(marks)) => marks,
            _ => (l.calls.len(), l.events.len()),
        };
        out.insert("calls".into(), json!(l.calls[cursor.0..end.0]));
        out.insert("events".into(), json!(l.events[cursor.1..end.1]));
        drop(l);
        cursor = end;
        if let Some(r) = returned {
            out.insert("returned".into(), r);
        }
        if let (Some(c), false) = (&core, exited) {
            out.insert("watchers".into(), json!(c.watchers()));
        }
        steps.push(Value::Object(out));
    }
    if let Some(tx) = stop_tx.take() {
        let _ = tx.send(());
    }
    drop(rt);
    json!({"id": request["id"], "steps": steps})
}

/// S1 and the end of admissions, on one answer: `dns.start` comes after `firewall.initialize`, and
/// not at all when the default deny, the static sets or their rules failed; no
/// `firewall.setup_domain` after `firewall.cleanup`.
pub fn check_properties(request: &Value, answer: &Value) -> Vec<String> {
    let id = request["id"].as_str().unwrap_or_default();
    let calls: Vec<String> = answer["steps"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["calls"].as_array().cloned().unwrap_or_default())
        .map(|c| c[0].as_str().unwrap_or_default().to_string())
        .collect();
    let at = |name: &str| calls.iter().position(|c| c == name);
    let mut problems = Vec::new();
    let failed = |name: &str| {
        request["answers"][name]
            .as_array()
            .and_then(|a| a.first())
            .is_some_and(|v| *v != json!(true))
    };
    match (at("firewall.initialize"), at("dns.start")) {
        (_, None) => {}
        (Some(i), Some(d)) if i < d => {}
        _ => problems.push(format!("{id}: DNS started before the default deny")),
    }
    for step in [
        "firewall.initialize",
        "static.setup",
        "firewall.static_rules",
    ] {
        if failed(step) && at("dns.start").is_some() {
            problems.push(format!("{id}: DNS started although {step} failed"));
        }
    }
    if let Some(c) = at("firewall.cleanup") {
        if calls[c..].iter().any(|x| x == "firewall.setup_domain") {
            problems.push(format!("{id}: a domain admitted after the cleanup"));
        }
    }
    problems
}
