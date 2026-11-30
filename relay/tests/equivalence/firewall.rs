//! The firewall's comparison (0.3.0 plan, "α6"; Issue #511): the firewall, the static addresses
//! and the host-side rules.
//!
//! A case (`relay/tests/fixtures/firewall/cases.json`) is a config and a script of calls:
//! `initialize`, `static_ips`, `static_ip_rules`, `block_logging`, `setup_domain`,
//! `remove_domain`, `tracked`, `reload` (the config the next calls see), `withdraw` (the reload's
//! withdrawal of what DNS would no longer admit), `cleanup`, the host-side `host_apply` /
//! `host_verify` / `host_watch` (one turn), and `fake`, which changes the fake's state: an
//! injected failure, a rule that was there before, what `docker network inspect` prints.
//!
//! Both sides run against the same recording fake of `iptables-legacy`, `ipset`, `nsenter`,
//! `docker` and `ip` (`relay/tests/fixtures/firewall/fake-netfilter`), first on `PATH`: the
//! Python side is the real `src/firewall.py`, `src/ip_manager.py` and `src/host_enforcement.py`
//! (`oracle.py`'s `firewall`), the Rust side `sekimore_relay::gateway::{firewall, static_ips,
//! host_enforcement}` through the firewall's owner. Compared, per step: what the call returned
//! and the command lines it issued; at the end, the fake's tables and sets.
//!
//! The withdrawal asks, on the Python side, the orchestrator's `_withdraw_refused_admissions`
//! with a `DNSServer` built from the config; on the Rust side, the DNS server's
//! [`AdmissionCheck`] — the names and the addresses each domain was admitted with (#530). A reload keeps `domain_handlers` and `proxy` as they were (they need a
//! restart), on both sides.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use serde_json::{json, Value};

use sekimore_relay::gateway::dns::AdmissionCheck;
use sekimore_relay::gateway::firewall::Firewall;
use sekimore_relay::gateway::firewall_owner::{self, Netfilter};
use sekimore_relay::gateway::host_enforcement::HostEnforcement;
use sekimore_relay::gateway::resolved_ips::AddressFilter;
use sekimore_relay::gateway::runner::ProcessRunner;
use sekimore_relay::gateway::static_ips::StaticIps;
use sekimore_relay::settings::rules::Rules;
use sekimore_relay::settings::{self, Settings};

use crate::harness::{repo_root, Case, Comparison};

/// `lan_subnets` of the DNS server `oracle.py` builds (`dns_server_for`).
const ORACLE_LAN: &str = "10.100.0.0/16";

const NAMES: [&str; 6] = [
    "iptables-legacy",
    "ipset",
    "nsenter",
    "docker",
    "ip",
    "fake-control",
];

fn cases_doc() -> Value {
    let path = repo_root().join("relay/tests/fixtures/firewall/cases.json");
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

pub fn cases() -> Vec<Case> {
    let path = repo_root().join("relay/tests/fixtures/firewall/cases.json");
    cases_doc()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            id: format!("firewall/{}", c["name"].as_str().unwrap()),
            path: path.clone(),
            env: Default::default(),
            ledger: c["ledger"].as_str().map(String::from),
        })
        .collect()
}

pub struct FirewallCmp;

impl Comparison for FirewallCmp {
    fn kind(&self) -> &'static str {
        "firewall"
    }

    fn record_test(&self) -> &'static str {
        "the_firewall_issues_the_commands_python_issues"
    }

    fn request(&self, case: &Case) -> Value {
        let short = case.id.strip_prefix("firewall/").unwrap();
        let doc = cases_doc();
        let mut c = doc["cases"]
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
}

/// The fake's directory and the environment that puts it first on `PATH`.
struct Fake {
    _tmp: tempfile::TempDir,
    state: std::path::PathBuf,
    env: Vec<(OsString, OsString)>,
}

impl Fake {
    fn new() -> Fake {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let script = repo_root().join("relay/tests/fixtures/firewall/fake-netfilter");
        for name in NAMES {
            std::os::unix::fs::symlink(&script, bin.join(name)).unwrap();
        }
        let state = tmp.path().join("state");
        let path = std::env::join_paths(std::iter::once(bin.clone()).chain(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        )))
        .unwrap();
        let env = vec![
            ("PATH".into(), path),
            ("SEKIMORE_FAKE_DIR".into(), state.clone().into_os_string()),
        ];
        Fake {
            _tmp: tmp,
            state,
            env,
        }
    }

    fn runner(&self) -> ProcessRunner {
        ProcessRunner::with_env(self.env.clone())
    }

    fn log(&self) -> Vec<Vec<String>> {
        std::fs::read_to_string(self.state.join("log"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.split('\u{1f}').map(String::from).collect())
            .collect()
    }

    fn control(&self, args: &[&str]) -> String {
        let out = Command::new("fake-control")
            .args(args)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .output()
            .unwrap();
        assert!(out.status.success(), "fake-control {args:?}");
        String::from_utf8(out.stdout).unwrap()
    }
}

fn load(path: &str) -> Settings {
    settings::load(&repo_root().join(path)).unwrap_or_else(|e| panic!("{path}: {e:?}"))
}

/// The case run by the Rust side, in the oracle's shape. A config the Rust reader refuses (#524:
/// a range over 1,024 addresses, which Python cut short) answers `refused`, with nothing run.
pub fn run(request: &Value) -> Value {
    let fake = Fake::new();
    let path = repo_root().join(request["config"].as_str().unwrap());
    let first = match settings::load(&path) {
        Ok(s) => s,
        Err(e) => return json!({"id": request["id"], "refused": e.to_string()}),
    };
    let mut current = first.clone();
    let firewall = Firewall::new(
        "eth0",
        "eth1",
        &first.relay_input_ports(),
        &first.network.allowed_ports,
        Box::new(fake.runner()),
    );
    let static_ips = StaticIps::new(Box::new(fake.runner()));
    let (fw, _owner) = firewall_owner::spawn(Netfilter {
        firewall,
        static_ips,
    })
    .unwrap();
    let mut host: Option<HostEnforcement> = None;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let mut steps = Vec::new();
    for step in request["steps"].as_array().unwrap() {
        let op = step["op"].as_str().unwrap();
        let before = fake.log().len();
        let raised = || json!({"raised": true});
        let returned: Value = match op {
            "initialize" => json!(rt.block_on(fw.initialize()).unwrap()),
            "static_ips" => match rt
                .block_on(fw.setup_static_ips(current.allow_ips.clone(), current.block_ips.clone()))
                .unwrap()
            {
                Ok(b) => json!(b),
                Err(_) => raised(),
            },
            "static_ip_rules" => json!(rt.block_on(fw.setup_static_ip_rules()).unwrap()),
            "block_logging" => json!(rt.block_on(fw.enable_block_logging()).unwrap()),
            "setup_domain" => {
                let ips = step["ips"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                let domain = step["domain"].as_str().unwrap().to_string();
                json!(rt.block_on(fw.setup_domain(domain, ips)).unwrap())
            }
            "remove_domain" => {
                let domain = step["domain"].as_str().unwrap().to_string();
                json!(rt.block_on(fw.remove_domain(domain)).unwrap().succeeded())
            }
            "tracked" => json!(rt.block_on(fw.tracked_domains()).unwrap()),
            "reload" => {
                // the keys that need a restart stay as they were
                let mut next = load(step["config"].as_str().unwrap());
                crate::harness::keep_restart_keys(&mut next, &first);
                current = next;
                Value::Null
            }
            "withdraw" => {
                // the DNS server's question, as `oracle.py`'s server is built: its LAN is an
                // exception to the denied ranges
                let rules = Rules::build(&current, None);
                let mut allow = current.resolve_allow_cidrs.clone();
                allow.push(ORACLE_LAN.to_string());
                let check = AdmissionCheck::new(
                    Arc::new(rules),
                    AddressFilter::new(&current.resolve_deny_cidrs, &allow),
                );
                rt.block_on(fw.withdraw(move |d, addresses| check.refusal(d, addresses)))
                    .unwrap();
                Value::Null
            }
            "cleanup" => {
                rt.block_on(fw.cleanup()).unwrap();
                Value::Null
            }
            "fake" => {
                let args: Vec<&str> = step["args"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                fake.control(&args);
                Value::Null
            }
            "host_apply" | "host_verify" | "host_watch" => {
                let h = host.get_or_insert_with(|| {
                    HostEnforcement::new("proj", "internal-net", Box::new(fake.runner()))
                });
                match op {
                    "host_apply" => {
                        if step["reachable"].as_bool().unwrap_or(true) {
                            h.set_netns_probe(|| true);
                        } else {
                            h.set_netns_probe(|| false);
                        }
                        match h.apply() {
                            Ok(b) => json!(b),
                            Err(_) => raised(),
                        }
                    }
                    "host_verify" => json!(h.verify()),
                    _ => {
                        h.watch_tick();
                        Value::Null
                    }
                }
            }
            other => panic!("unknown step {other}"),
        };
        let log = fake.log();
        steps.push(json!({
            "op": op,
            "returned": returned,
            "commands": log.get(before..).unwrap_or_default(),
        }));
    }
    let state: Vec<String> = fake.control(&["dump"]).lines().map(String::from).collect();
    json!({"id": request["id"], "steps": steps, "state": state})
}

/// What every Rust answer must show, apart from agreeing with Python.
pub fn check_properties(id: &str, answer: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    // a refused config ran nothing
    if answer.get("refused").is_some() {
        return problems;
    }
    let steps = answer["steps"].as_array().unwrap();
    let all: Vec<(String, &Value)> = steps
        .iter()
        .flat_map(|s| {
            s["commands"]
                .as_array()
                .unwrap()
                .iter()
                .map(move |c| (s["op"].as_str().unwrap().to_string(), c))
        })
        .collect();
    let line = |c: &Value| {
        c.as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(" ")
    };
    // S1: once initialize ran to its end, FORWARD is DROP before any address is admitted
    let initialized = steps
        .iter()
        .any(|s| s["op"] == "initialize" && s["returned"] == true);
    if initialized {
        let drop = all
            .iter()
            .position(|(_, c)| line(c) == "iptables-legacy -P FORWARD DROP");
        let first_accept = all.iter().position(|(_, c)| {
            let l = line(c);
            l.starts_with("iptables-legacy -A FORWARD") && l.contains("--match-set")
        });
        match (drop, first_accept) {
            (None, _) => problems.push(format!("{id}: no -P FORWARD DROP")),
            (Some(d), Some(a)) if a < d => {
                problems.push(format!("{id}: an ACCEPT before -P FORWARD DROP"))
            }
            _ => {}
        }
    }
    // the NFLOG rule stays last in FORWARD
    let forward: Vec<&str> = answer["state"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|l| l.as_str().unwrap().strip_prefix("rule gw|filter|FORWARD|"))
        .collect();
    if let Some(i) = forward.iter().position(|r| r.contains("NFLOG")) {
        if i + 1 != forward.len() {
            problems.push(format!("{id}: the NFLOG rule is not last: {forward:?}"));
        }
    }
    problems
}

/// The fake answers as the real tools do on the points the firewall's logic rests on.
pub fn fake_self_check() {
    let fake = Fake::new();
    let run = |args: &[&str]| {
        Command::new(args[0])
            .args(&args[1..])
            .envs(fake.env.iter().map(|(k, v)| (k, v)))
            .output()
            .unwrap()
    };
    assert!(run(&["ipset", "create", "s", "hash:ip", "family", "inet"])
        .status
        .success());
    let rule = [
        "iptables-legacy",
        "-A",
        "FORWARD",
        "-i",
        "eth1",
        "-o",
        "eth0",
        "-m",
        "set",
        "--match-set",
        "s",
        "dst",
        "-j",
        "ACCEPT",
    ];
    assert!(run(&rule).status.success());
    // -D matches the whole rule
    let partial = run(&[
        "iptables-legacy",
        "-D",
        "FORWARD",
        "-m",
        "set",
        "--match-set",
        "s",
        "dst",
        "-j",
        "ACCEPT",
    ]);
    assert!(!partial.status.success());
    assert!(String::from_utf8_lossy(&partial.stderr).contains("does a matching rule exist"));
    let destroy = run(&["ipset", "destroy", "s"]);
    assert!(String::from_utf8_lossy(&destroy.stderr).contains("in use by a kernel component"));
    let mut delete = rule;
    delete[1] = "-D";
    assert!(run(&delete).status.success());
    assert!(run(&["ipset", "destroy", "s"]).status.success());
    let missing = run(&["ipset", "destroy", "s"]);
    assert!(String::from_utf8_lossy(&missing.stderr).contains("does not exist"));
    assert!(Path::new(&fake.state.join("log")).exists());
}
