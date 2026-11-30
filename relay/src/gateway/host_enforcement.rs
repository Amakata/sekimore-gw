//! The host-side rules: `src/host_enforcement.py` (`HostEnforcement`), ported command for
//! command (0.3.0 plan, "α6", Issue #511).
//!
//! The container's firewall sees only what dev routes through the gateway; a root process in dev
//! can route through Docker's own bridge gateway instead. The rules that stop it live on the
//! host, reached through PID 1 (`pid: host`) with `nsenter`: two at the top of DOCKER-USER (#186)
//! and two at the top of INPUT (#190), each tagged `sekimore:<project>`:
//!
//! ```text
//! DOCKER-USER  -i br-X -o br-X -j RETURN
//! DOCKER-USER  -i br-X         -j DROP
//! INPUT        -i br-X --ctstate RELATED,ESTABLISHED -j ACCEPT
//! INPUT        -i br-X                                -j DROP
//! ```
//!
//! Every apply deletes the rules carrying our tag before inserting the current ones — so for a
//! moment there are none (a known gap, ported as it is; the 0.3.0 plan's ledger). They are left
//! in place on shutdown: with the gateway down, dev must stay confined.
//!
//! A `HostEnforcement` is held by one task (the watcher): its methods take `&mut self`. It does
//! not touch the gateway's own tables, so it is not behind the firewall's owner.

use std::time::Duration;

use serde_json::Value;

use super::runner::{Output, RunError, Runner};

pub const FORWARD_CHAIN: &str = "DOCKER-USER";
pub const INPUT_CHAIN: &str = "INPUT";
const CHAINS: [&str; 2] = [FORWARD_CHAIN, INPUT_CHAIN];
const TIMEOUT: Duration = Duration::from_secs(10);

/// The ways to reach the host's iptables, in order of preference; the first whose
/// `-S DOCKER-USER` succeeds is used.
const CANDIDATES: [(&[&str], &str); 3] = [
    (
        &["nsenter", "-t", "1", "-m", "-n", "--", "iptables", "-w"],
        "the host's own iptables",
    ),
    (
        &["nsenter", "-t", "1", "-n", "--", "iptables-nft", "-w"],
        "iptables-nft in the host's network namespace",
    ),
    (
        &["nsenter", "-t", "1", "-n", "--", "iptables-legacy", "-w"],
        "iptables-legacy in the host's network namespace",
    ),
];

/// Where Python raises out of `apply` (or `bridge_name`) rather than returning False: a listing
/// `shlex` cannot split, a `--comment` with nothing after it, an inspect output of an unexpected
/// shape. At start-up that ends the orchestrator; the watcher logs it and tries again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raised(pub String);

impl std::fmt::Display for Raised {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `tag_for`: the comment that marks this project's rules.
pub fn tag_for(project: &str) -> String {
    format!("sekimore:{project}")
}

/// `rules_for`: (chain, rule) in evaluation order. Within a chain, the index among that chain's
/// rules plus one is the position to insert at.
pub fn rules_for(bridge: &str, tag: &str) -> Vec<(&'static str, Vec<String>)> {
    let s = |v: &[&str]| v.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    let comment = ["-m", "comment", "--comment", tag];
    vec![
        (
            FORWARD_CHAIN,
            s(&[
                &["-i", bridge, "-o", bridge][..],
                &comment,
                &["-j", "RETURN"],
            ]
            .concat()),
        ),
        (
            FORWARD_CHAIN,
            s(&[&["-i", bridge][..], &comment, &["-j", "DROP"]].concat()),
        ),
        (
            INPUT_CHAIN,
            s(&[
                &[
                    "-i",
                    bridge,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                ][..],
                &comment,
                &["-j", "ACCEPT"],
            ]
            .concat()),
        ),
        (
            INPUT_CHAIN,
            s(&[&["-i", bridge][..], &comment, &["-j", "DROP"]].concat()),
        ),
    ]
}

/// `bridge_name_from_inspect`: the host-side bridge of a network from `docker network inspect`:
/// `com.docker.network.bridge.name` when set, else `br-` and the network id's first 12
/// characters. `Ok(None)` where Python returns None or raises what `bridge_name` catches
/// (ValueError, KeyError, TypeError); `Err` where it raises anything else.
pub fn bridge_name_from_inspect(inspect: &str) -> Result<Option<String>, Raised> {
    let Ok(data) = serde_json::from_str::<Value>(inspect) else {
        return Ok(None);
    };
    if !truthy(&data) {
        return Ok(None);
    }
    let network = match &data {
        Value::Array(items) => items.first().cloned().unwrap_or(Value::Null),
        Value::String(s) => Value::String(s.chars().take(1).collect()),
        // a dict has no key 0 (KeyError); a number or True is not subscriptable (TypeError)
        _ => return Ok(None),
    };
    let Value::Object(network) = network else {
        return Err(Raised(format!(
            "AttributeError: {} has no attribute 'get'",
            type_name(&network)
        )));
    };
    let options = network.get("Options").cloned().unwrap_or(Value::Null);
    if truthy(&options) {
        let Value::Object(options) = options else {
            return Err(Raised(format!(
                "AttributeError: {} has no attribute 'get'",
                type_name(&options)
            )));
        };
        if let Some(custom) = options.get("com.docker.network.bridge.name") {
            if truthy(custom) {
                return Ok(Some(py_str(custom)));
            }
        }
    }
    let id = network.get("Id").map(py_str).unwrap_or_default();
    if id.chars().count() >= 12 {
        Ok(Some(format!(
            "br-{}",
            id.chars().take(12).collect::<String>()
        )))
    } else {
        Ok(None)
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "'NoneType' object",
        Value::Bool(_) => "'bool' object",
        Value::Number(n) if n.is_f64() => "'float' object",
        Value::Number(_) => "'int' object",
        Value::String(_) => "'str' object",
        Value::Array(_) => "'list' object",
        Value::Object(_) => "'dict' object",
    }
}

/// `str()` of a JSON value. Containers are written as JSON, not as Python's repr: neither a
/// bridge name nor a network id is ever one.
fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".into(),
        Value::Bool(b) => super::firewall::py_bool(*b).into(),
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => i.to_string(),
            (_, Some(u), _) => u.to_string(),
            (_, _, Some(f)) => crate::settings::py::float_repr(f),
            _ => n.to_string(),
        },
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `str.splitlines()`.
fn splitlines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let boundary = matches!(
            c,
            '\n' | '\r'
                | '\u{0b}'
                | '\u{0c}'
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
        out.push(text.get(start..i).unwrap_or(""));
        let mut end = i + c.len_utf8();
        if c == '\r' {
            if let Some(&(j, '\n')) = chars.peek() {
                chars.next();
                end = j + 1;
            }
        }
        start = end;
    }
    if start < text.len() {
        out.push(text.get(start..).unwrap_or(""));
    }
    out
}

/// `shlex.split(s)`: POSIX mode, no comments. `Err` where Python raises ValueError (an open
/// quote, a trailing backslash).
pub fn shlex_split(s: &str) -> Result<Vec<String>, Raised> {
    #[derive(Clone, Copy, PartialEq)]
    enum St {
        Space,
        Word,
        Quote(char),
        Escape(Option<char>),
    }
    let mut out = Vec::new();
    let mut token = String::new();
    let mut st = St::Space;
    for c in s.chars() {
        match st {
            St::Space => {
                if matches!(c, ' ' | '\t' | '\r' | '\n') {
                    continue;
                }
                match c {
                    '\\' => st = St::Escape(None),
                    '\'' | '"' => st = St::Quote(c),
                    _ => {
                        token.push(c);
                        st = St::Word;
                    }
                }
            }
            St::Word => match c {
                ' ' | '\t' | '\r' | '\n' => {
                    out.push(std::mem::take(&mut token));
                    st = St::Space;
                }
                '\'' | '"' => st = St::Quote(c),
                '\\' => st = St::Escape(None),
                _ => token.push(c),
            },
            St::Quote(q) => {
                if c == q {
                    st = St::Word;
                } else if c == '\\' && q == '"' {
                    st = St::Escape(Some(q));
                } else {
                    token.push(c);
                }
            }
            St::Escape(inside) => {
                if let Some(q) = inside {
                    if c != '\\' && c != q {
                        token.push('\\');
                    }
                    token.push(c);
                    st = St::Quote(q);
                } else {
                    token.push(c);
                    st = St::Word;
                }
            }
        }
    }
    match st {
        St::Quote(_) => return Err(Raised("ValueError: No closing quotation".into())),
        St::Escape(_) => return Err(Raised("ValueError: No escaped character".into())),
        St::Word => out.push(token),
        St::Space => {}
    }
    Ok(out)
}

/// `stale_rules`: the delete commands for our tagged rules in an `iptables -S <chain>` listing.
/// Only a rule whose comment is exactly our tag is ours.
pub fn stale_rules(listing: &str, tag: &str, chain: &str) -> Result<Vec<Vec<String>>, Raised> {
    let mut deletes = Vec::new();
    for line in splitlines(listing) {
        let parts = shlex_split(line)?;
        let (Some(first), Some(second)) = (parts.first(), parts.get(1)) else {
            continue;
        };
        if parts.len() < 3 || first != "-A" || second != chain {
            continue;
        }
        if let Some(i) = parts.iter().position(|p| p == "--comment") {
            let Some(comment) = parts.get(i + 1) else {
                return Err(Raised("IndexError: list index out of range".into()));
            };
            if comment == tag {
                let mut d = vec!["-D".to_string()];
                d.extend(parts.iter().skip(1).cloned());
                deletes.push(d);
            }
        }
    }
    Ok(deletes)
}

/// `host_netns_reachable`: PID 1 is the host's init, not this container's own (`pid: host`).
/// Without it `nsenter -t 1 -n` would land in our own namespace, where nothing is enforced.
pub fn host_netns_reachable() -> bool {
    match (
        std::fs::read_link("/proc/1/ns/net"),
        std::fs::read_link("/proc/self/ns/net"),
    ) {
        (Ok(a), Ok(b)) => a != b,
        _ => false,
    }
}

/// `HostEnforcement`.
pub struct HostEnforcement {
    pub network: String,
    pub tag: String,
    runner: Box<dyn Runner>,
    netns_reachable: fn() -> bool,
    iptables: Option<Vec<String>>,
    /// The bridge the rules were last applied to
    pub bridge: Option<String>,
    /// Whether the last apply put every rule in place
    pub in_place: bool,
}

impl HostEnforcement {
    /// `HostEnforcement(project_name, internal_network_name)`.
    pub fn new(project: &str, internal_network: &str, runner: Box<dyn Runner>) -> HostEnforcement {
        HostEnforcement {
            network: format!("{project}_{internal_network}"),
            tag: tag_for(project),
            runner,
            netns_reachable: host_netns_reachable,
            iptables: None,
            bridge: None,
            in_place: false,
        }
    }

    /// Puts another answer in place of [`host_netns_reachable`] (tests and the harness: they do
    /// not run with `pid: host`).
    pub fn with_netns_probe(mut self, probe: fn() -> bool) -> HostEnforcement {
        self.set_netns_probe(probe);
        self
    }

    /// [`Self::with_netns_probe`] on a value already in use.
    pub fn set_netns_probe(&mut self, probe: fn() -> bool) {
        self.netns_reachable = probe;
    }

    fn exec(&mut self, cmd: &[String]) -> Result<Output, RunError> {
        self.runner.run(cmd, Some(TIMEOUT))
    }

    /// `_iptables_cmd`: the first candidate whose `-S DOCKER-USER` succeeds, remembered.
    fn iptables_cmd(&mut self) -> Option<Vec<String>> {
        if let Some(cmd) = &self.iptables {
            return Some(cmd.clone());
        }
        for (cmd, label) in CANDIDATES {
            let mut probe: Vec<String> = cmd.iter().map(|a| a.to_string()).collect();
            probe.extend(["-S".to_string(), FORWARD_CHAIN.to_string()]);
            match self.exec(&probe) {
                Ok(out) if out.status == 0 => {
                    let cmd: Vec<String> = cmd.iter().map(|a| a.to_string()).collect();
                    self.iptables = Some(cmd.clone());
                    log::info!("Host-side enforcement uses {label}");
                    return Some(cmd);
                }
                _ => continue,
            }
        }
        None
    }

    /// `bridge_name`: the internal network's bridge, from `docker network inspect`.
    pub fn bridge_name(&mut self) -> Result<Option<String>, Raised> {
        let cmd: Vec<String> = ["docker", "network", "inspect", &self.network]
            .iter()
            .map(|a| a.to_string())
            .collect();
        let out = match self.exec(&cmd) {
            Ok(out) => out,
            Err(e) => {
                log::error!("docker network inspect {}: {e}", self.network);
                return Ok(None);
            }
        };
        if out.status != 0 {
            log::error!(
                "docker network inspect {}: {}",
                self.network,
                out.stderr.trim()
            );
            return Ok(None);
        }
        bridge_name_from_inspect(&out.stdout)
    }

    /// `apply`: removes our old rules and inserts the current ones at the top of each chain.
    /// True when every rule went in.
    pub fn apply(&mut self) -> Result<bool, Raised> {
        self.in_place = false;
        if !(self.netns_reachable)() {
            log::error!(
                "Host-side FORWARD enforcement is not in place: PID 1 is not the host's init. \
                 The gateway service needs `pid: host` and `privileged: true` in \
                 docker-compose.yml (#186)"
            );
            return Ok(false);
        }
        let Some(iptables) = self.iptables_cmd() else {
            log::error!(
                "Host-side FORWARD enforcement is not in place: no iptables reaches the host's \
                 {FORWARD_CHAIN} chain through nsenter"
            );
            return Ok(false);
        };
        let Some(bridge) = self.bridge_name()? else {
            return Ok(false);
        };
        self.bridge = Some(bridge.clone());

        let with = |args: &[String]| [iptables.as_slice(), args].concat();
        for chain in CHAINS {
            let listing = match self.exec(&with(&["-S".into(), chain.into()])) {
                Ok(out) => out.stdout,
                Err(e) => return Ok(self.gone(e)),
            };
            for delete in stale_rules(&listing, &self.tag, chain)? {
                if let Err(e) = self.exec(&with(&delete)) {
                    return Ok(self.gone(e));
                }
            }
        }
        let mut position = [0usize; 2];
        for (chain, body) in rules_for(&bridge, &self.tag) {
            let slot = usize::from(chain == INPUT_CHAIN);
            let pos = match position.get_mut(slot) {
                Some(p) => {
                    *p += 1;
                    *p
                }
                None => 1,
            };
            let mut args = vec!["-I".to_string(), chain.to_string(), pos.to_string()];
            args.extend(body);
            match self.exec(&with(&args)) {
                Ok(out) if out.status == 0 => {}
                Ok(out) => {
                    log::error!(
                        "Host-side FORWARD enforcement: {chain} insert failed: {}",
                        out.stderr.trim()
                    );
                    return Ok(false);
                }
                Err(e) => return Ok(self.gone(e)),
            }
        }
        self.in_place = true;
        log::info!(
            "Host-side FORWARD enforcement in place bridge={bridge} chains={}",
            CHAINS.join(" ")
        );
        Ok(true)
    }

    /// nsenter or iptables went away between the probe and the insert: the gateway keeps going,
    /// the watcher retries, and the log says dev is not confined.
    fn gone(&self, e: RunError) -> bool {
        log::error!("Host-side FORWARD enforcement: {e}");
        false
    }

    /// `verify`: true while every rule is present for the bridge they were applied to.
    pub fn verify(&mut self) -> bool {
        let (Some(iptables), Some(bridge)) = (self.iptables.clone(), self.bridge.clone()) else {
            return false;
        };
        for (chain, body) in rules_for(&bridge, &self.tag) {
            let mut cmd = iptables.clone();
            cmd.extend(["-C".to_string(), chain.to_string()]);
            cmd.extend(body);
            match self.exec(&cmd) {
                Ok(out) if out.status == 0 => {}
                _ => return false,
            }
        }
        true
    }

    /// One turn of `watch`: re-applies when the rules are gone or the bridge changed (a Docker
    /// restart rebuilds the host's tables; a recreated network has a new bridge). A failure is
    /// logged and left for the next turn.
    pub fn watch_tick(&mut self) {
        let turn = (|| -> Result<(), Raised> {
            let now = self.bridge_name()?;
            if self.in_place && now == self.bridge && self.verify() {
                return Ok(());
            }
            log::info!(
                "Host-side FORWARD enforcement missing; re-applying bridge={}",
                now.as_deref().unwrap_or("unknown")
            );
            self.apply()?;
            Ok(())
        })();
        if let Err(e) = turn {
            log::error!("Host-side FORWARD enforcement watcher: {e}");
        }
    }

    /// `watch`: a turn every `interval`, forever. Each turn runs on the blocking pool, since the
    /// commands are child processes waited for.
    pub async fn watch(self, interval: Duration) {
        let mut me = self;
        loop {
            tokio::time::sleep(interval).await;
            me = match tokio::task::spawn_blocking(move || {
                me.watch_tick();
                me
            })
            .await
            {
                Ok(me) => me,
                Err(e) => {
                    log::error!("Host-side FORWARD enforcement watcher stopped: {e}");
                    return;
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::gateway::runner::testing::{failed, printed, Recording};

    const TAG: &str = "sekimore:proj";
    const BR: &str = "br-abe36c21b0f0";

    fn inspect() -> String {
        format!(
            r#"[{{"Id": "abe36c21b0f0{}", "Options": {{}}}}]"#,
            "0".repeat(52)
        )
    }

    /// test_host_enforcement.py's FakeHost: answers what HostEnforcement runs, and records it.
    fn fake_host(listing: &'static str, host_iptables: bool, insert_status: i32) -> Recording {
        Recording::new(move |cmd| {
            if cmd[..3] == ["docker", "network", "inspect"] {
                return Ok(printed(&inspect()));
            }
            let at = cmd.iter().position(|a| a == "--").unwrap();
            let (binary, args) = (&cmd[at + 1], &cmd[at + 3..]);
            if binary == "iptables" && !host_iptables {
                return Ok(Output {
                    status: 127,
                    ..Output::default()
                });
            }
            Ok(match args[0].as_str() {
                "-S" => printed(listing),
                "-I" => Output {
                    status: insert_status,
                    ..Output::default()
                },
                _ => Output::default(),
            })
        })
    }

    fn iptables_args(rec: &Recording) -> Vec<String> {
        rec.calls()
            .iter()
            .filter_map(|c| {
                c.iter()
                    .position(|a| a == "--")
                    .map(|i| c[i + 3..].join(" "))
            })
            .collect()
    }

    fn he(rec: &Recording) -> HostEnforcement {
        HostEnforcement::new("proj", "internal-net", Box::new(rec.clone()))
            .with_netns_probe(|| true)
    }

    // describe_rules_for
    #[test]
    fn the_rules_return_same_bridge_traffic_then_drop_and_carry_the_tag() {
        let rules = rules_for(BR, TAG);
        let text: Vec<(&str, String)> = rules.iter().map(|(c, r)| (*c, r.join(" "))).collect();
        assert_eq!(
            text,
            [
                ("DOCKER-USER", format!("-i {BR} -o {BR} -m comment --comment {TAG} -j RETURN")),
                ("DOCKER-USER", format!("-i {BR} -m comment --comment {TAG} -j DROP")),
                ("INPUT", format!("-i {BR} -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment {TAG} -j ACCEPT")),
                ("INPUT", format!("-i {BR} -m comment --comment {TAG} -j DROP")),
            ]
        );
    }

    // describe_bridge_name_from_inspect
    #[test]
    fn the_bridge_name_comes_from_the_network() {
        assert_eq!(bridge_name_from_inspect(&inspect()), Ok(Some(BR.into())));
        assert_eq!(
            bridge_name_from_inspect(
                r#"[{"Id": "x", "Options": {"com.docker.network.bridge.name": "sgw0"}}]"#
            ),
            Ok(Some("sgw0".into()))
        );
        for none in [
            "[]",
            r#"[{"Id": "short"}]"#,
            "{}",
            r#"{"a": 1}"#,
            "not json",
            "7",
        ] {
            assert_eq!(bridge_name_from_inspect(none), Ok(None), "{none}");
        }
        // AttributeError, which bridge_name does not catch
        for raised in [r#""abc""#, "[1]", r#"[{"Options": [1]}]"#] {
            assert!(bridge_name_from_inspect(raised).is_err(), "{raised}");
        }
    }

    // describe_stale_rules
    #[test]
    fn our_rules_of_that_chain_become_deletes() {
        let listing = format!(
            "-N DOCKER-USER\n-A DOCKER-USER -i br-old -m comment --comment {TAG} -j DROP\n\
             -A DOCKER-USER -i br-x -m comment --comment sekimore:other -j DROP\n\
             -A DOCKER-USER -i br-y -j RETURN\n\
             -A INPUT -i br-old -m comment --comment {TAG} -j DROP\n"
        );
        assert_eq!(
            stale_rules(&listing, TAG, "DOCKER-USER").unwrap(),
            [[
                "-D",
                "DOCKER-USER",
                "-i",
                "br-old",
                "-m",
                "comment",
                "--comment",
                TAG,
                "-j",
                "DROP"
            ]]
        );
        assert!(stale_rules("", TAG, "INPUT").unwrap().is_empty());
        assert!(stale_rules("-A INPUT -m comment --comment \"x", TAG, "INPUT").is_err());
        assert!(stale_rules("-A INPUT -i x --comment", TAG, "INPUT").is_err());
    }

    /// Only a rule whose comment is exactly our tag is deleted: another project's tag, a comment
    /// that merely starts with ours, and Docker Desktop's own rules (eth0, lo) stay; our tagged
    /// INPUT conntrack ACCEPT goes with our DROP.
    /// (was test_host_enforcement.py: describe_stale_rules::it_turns_our_rules_of_that_chain_into_deletes,
    /// describe_stale_rules::it_leaves_other_projects_and_docker_desktops_rules_alone)
    #[test]
    fn other_projects_and_docker_desktops_rules_are_left_alone() {
        let listing = format!(
            "-A DOCKER-USER -i br-old0000000 -o br-old0000000 -m comment --comment {TAG} -j RETURN\n\
             -A DOCKER-USER -i br-old0000000 -m comment --comment {TAG} -j DROP\n\
             -A DOCKER-USER -i br-other00000 -m comment --comment sekimore:other -j DROP\n\
             -A DOCKER-USER -i br-x -m comment --comment \"sekimore:proj and more\" -j DROP\n\
             -A DOCKER-USER -i eth0 -j ACCEPT\n\
             -A DOCKER-USER ! -i eth0 -o services1 -p tcp -m tcp --dport 3128 -j ACCEPT\n\
             -A INPUT -i br-old0000000 -m conntrack --ctstate RELATED,ESTABLISHED \
             -m comment --comment {TAG} -j ACCEPT\n\
             -A INPUT -i br-old0000000 -m comment --comment {TAG} -j DROP\n\
             -A INPUT -i lo -j ACCEPT"
        );
        let forward = stale_rules(&listing, TAG, FORWARD_CHAIN).unwrap();
        let input = stale_rules(&listing, TAG, INPUT_CHAIN).unwrap();
        assert_eq!(forward.len(), 2, "{forward:?}");
        assert!(forward
            .iter()
            .all(|d| d[0] == "-D" && d[1] == FORWARD_CHAIN));
        assert_eq!(forward[0][2..4], ["-i", "br-old0000000"]);
        assert_eq!(input.len(), 2, "{input:?}");
        assert!(input.iter().all(|d| d[0] == "-D" && d[1] == INPUT_CHAIN));
        assert!(input[0].iter().any(|a| a == "RELATED,ESTABLISHED"));
        for d in forward.iter().chain(&input) {
            let joined = d.join(" ");
            assert!(d.iter().all(|a| a != "sekimore:other"), "{joined}");
            assert!(!joined.contains("and more"), "{joined}");
            assert!(!joined.contains("eth0"), "{joined}");
            assert!(!joined.contains("-i lo"), "{joined}");
        }
    }

    #[test]
    fn shlex_splits_as_python_does() {
        assert_eq!(
            shlex_split(r#"-A X --comment "a b" 'c d' e\ f"#).unwrap(),
            ["-A", "X", "--comment", "a b", "c d", "e f"]
        );
        assert_eq!(shlex_split(r#"a "" b"#).unwrap(), ["a", "", "b"]);
        assert_eq!(shlex_split(r#""x\"y\z""#).unwrap(), [r#"x"y\z"#]);
        assert_eq!(shlex_split("  ").unwrap(), Vec::<String>::new());
        assert!(shlex_split("a\\").is_err());
    }

    // describe_apply
    #[test]
    fn apply_refuses_without_the_hosts_pid_namespace() {
        let rec = fake_host("", true, 0);
        let mut h = he(&rec).with_netns_probe(|| false);
        assert_eq!(h.apply(), Ok(false));
        assert!(rec.calls().is_empty());
        assert!(!h.in_place);
    }

    #[test]
    fn apply_removes_its_old_rules_and_inserts_the_new_at_the_top() {
        let listing =
            "-N DOCKER-USER\n-A DOCKER-USER -i br-old -m comment --comment sekimore:proj -j DROP\n";
        let rec = fake_host(listing, true, 0);
        let mut h = he(&rec);
        assert_eq!(h.apply(), Ok(true));
        assert!(h.in_place);
        assert_eq!(h.bridge.as_deref(), Some(BR));
        let args = iptables_args(&rec);
        assert_eq!(args[0], "-S DOCKER-USER");
        assert_eq!(args[1], "-S DOCKER-USER");
        assert_eq!(
            args[2],
            "-D DOCKER-USER -i br-old -m comment --comment sekimore:proj -j DROP"
        );
        assert_eq!(args[3], "-S INPUT");
        let inserts: Vec<&String> = args.iter().filter(|a| a.starts_with("-I")).collect();
        assert_eq!(inserts.len(), 4);
        assert!(inserts[0].starts_with("-I DOCKER-USER 1 "));
        assert!(inserts[1].starts_with("-I DOCKER-USER 2 "));
        assert!(inserts[2].starts_with("-I INPUT 1 "));
        assert!(inserts[3].starts_with("-I INPUT 2 "));
        assert_eq!(
            rec.calls()[1][..4],
            ["docker", "network", "inspect", "proj_internal-net"]
        );
    }

    #[test]
    fn apply_prefers_the_hosts_iptables_and_falls_back() {
        let rec = fake_host("", true, 0);
        he(&rec).apply().unwrap();
        assert_eq!(
            rec.calls()[0][..7],
            ["nsenter", "-t", "1", "-m", "-n", "--", "iptables"]
        );

        let rec = fake_host("", false, 0);
        let mut h = he(&rec);
        assert_eq!(h.apply(), Ok(true));
        assert_eq!(
            rec.calls()[1][..6],
            ["nsenter", "-t", "1", "-n", "--", "iptables-nft"]
        );
    }

    #[test]
    fn apply_reports_a_failed_insert() {
        let rec = fake_host("", true, 1);
        let mut h = he(&rec);
        assert_eq!(h.apply(), Ok(false));
        assert!(!h.in_place);
        assert_eq!(
            iptables_args(&rec)
                .iter()
                .filter(|a| a.starts_with("-I"))
                .count(),
            1
        );
    }

    #[test]
    fn apply_gives_up_when_a_command_goes_away() {
        let rec = Recording::new(|cmd| {
            if cmd[0] == "docker" {
                Ok(printed(&inspect()))
            } else if cmd.contains(&"-I".to_string()) {
                Err(RunError::Timeout)
            } else {
                Ok(Output::default())
            }
        });
        let mut h = he(&rec);
        assert_eq!(h.apply(), Ok(false));
        let rec = Recording::new(|_| Ok(failed("no")));
        assert_eq!(he(&rec).apply(), Ok(false));
    }

    // describe_verify
    #[test]
    fn verify_checks_every_rule_once_applied() {
        let rec = fake_host("", true, 0);
        let mut h = he(&rec);
        assert!(!h.verify());
        h.apply().unwrap();
        rec.clear();
        assert!(h.verify());
        assert_eq!(rec.calls().len(), 4);
        assert!(iptables_args(&rec).iter().all(|a| a.starts_with("-C ")));

        let mut gone = 0;
        let rec = Recording::new(move |cmd| {
            if cmd[0] == "docker" {
                return Ok(printed(&inspect()));
            }
            if cmd.contains(&"-C".to_string()) {
                gone += 1;
                if gone == 3 {
                    return Ok(failed("iptables: Bad rule"));
                }
            }
            Ok(Output::default())
        });
        let mut h = he(&rec);
        h.apply().unwrap();
        assert!(!h.verify());
    }

    #[test]
    fn a_watch_turn_reapplies_only_what_is_missing() {
        let rec = fake_host("", true, 0);
        let mut h = he(&rec);
        h.apply().unwrap();
        rec.clear();
        h.watch_tick();
        // inspect, then four checks: nothing re-applied
        assert_eq!(rec.calls().len(), 5);
        h.in_place = false;
        rec.clear();
        h.watch_tick();
        assert!(iptables_args(&rec).iter().any(|a| a.starts_with("-I")));
    }
}
