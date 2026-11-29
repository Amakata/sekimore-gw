//! The gateway's own firewall: `src/firewall.py` (`FirewallManager`), ported command for command
//! (0.3.0 plan, "α6", Issue #511).
//!
//! It issues the same `iptables-legacy` / `ipset` command lines, in the same order, with the same
//! arguments, for the same calls — quirks included — and reads their outcome the same way: a
//! failure whose message says "already" counts as success, one that says "exist" or "no chain"
//! as a quiet failure, anything else as a logged one. The equivalence harness holds the two to
//! that (`relay/tests/equivalence/firewall.rs`).
//!
//! Every method that issues a command takes `&mut self`, so whoever holds a `Firewall` is the
//! only one changing the rules. Shared, it lives in one owner thread ([`super::firewall_owner`]):
//! that is what Python's `_rules_lock` was for (Issue #54).
//!
//! Nothing runs it yet: the Python orchestrator still drives the firewall until the core switches
//! over.

use sha2::{Digest, Sha256};

use super::runner::{Output, RunError, Runner};

const IPTABLES: &str = "iptables-legacy";
const IPSET: &str = "ipset";
/// The NFLOG rule's arguments after `-A` / `-D`
const NFLOG: [&str; 7] = [
    "FORWARD",
    "-j",
    "NFLOG",
    "--nflog-group",
    "1",
    "--nflog-prefix",
    "[FIREWALL-BLOCK] ",
];

/// `_ipset_name`: the set holding a domain's addresses. At most 31 characters, unique per domain;
/// a name short enough keeps its readable form.
pub fn ipset_name(domain: &str) -> String {
    let readable = format!(
        "allow_{}",
        domain.replace('.', "_").replace('*', "wildcard")
    );
    // len() of a Python str counts code points
    if readable.chars().count() <= 31 {
        return readable;
    }
    let digest = hex::encode(Sha256::digest(domain.as_bytes()));
    format!("allow_h{}", digest.get(..24).unwrap_or(&digest))
}

/// `_is_lan_only`: a name ending in `.lan`, or a bare container name. Its rule matches `-i` only.
/// One function for adding and deleting, since `iptables -D` matches the whole rule.
pub fn is_lan_only(domain: &str) -> bool {
    domain.ends_with(".lan") || !domain.contains('.')
}

/// Which interfaces a FORWARD ACCEPT rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Iface {
    /// A static IP: no interface match (`is_lan_only=None`)
    Any,
    /// `-i <lan>`
    Lan,
    /// `-i <lan> -o <wan>`
    LanToWan,
}

/// What `remove_domain` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// The domain was not tracked: nothing to do (Python: True)
    NotTracked,
    /// Its rules were deleted and its set destroyed; it is no longer tracked (True)
    Removed,
    /// A rule could not be deleted or the set could not be destroyed. The domain stays tracked,
    /// since its addresses may still be admitted, so a later attempt tries again (False)
    Failed {
        rules_deleted: bool,
        set_destroyed: bool,
    },
}

impl Removal {
    /// `remove_domain`'s return value.
    pub fn succeeded(self) -> bool {
        !matches!(self, Removal::Failed { .. })
    }
}

/// `FirewallManager`.
pub struct Firewall {
    wan_if: String,
    lan_if: String,
    relay_ports: Vec<String>,
    allowed_ports: Vec<u16>,
    /// `domain_ipsets`: domain → set, in the order a dict keeps them, with `domain_addresses`:
    /// the IPv4 addresses the set was last programmed with (#530)
    tracked: Vec<(String, String, Vec<String>)>,
    runner: Box<dyn Runner>,
}

impl Firewall {
    /// `FirewallManager(wan_interface, lan_interface, relay_ports, allowed_ports)`.
    pub fn new(
        wan_if: &str,
        lan_if: &str,
        relay_ports: &[i128],
        allowed_ports: &[u16],
        runner: Box<dyn Runner>,
    ) -> Firewall {
        Firewall {
            wan_if: wan_if.into(),
            lan_if: lan_if.into(),
            relay_ports: relay_ports.iter().map(|p| p.to_string()).collect(),
            allowed_ports: allowed_ports.to_vec(),
            tracked: Vec::new(),
            runner,
        }
    }

    /// `_run_command`.
    fn run(&mut self, args: &[&str]) -> bool {
        let cmd: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        run_classified(self.runner.as_mut(), &cmd)
    }

    fn ipt(&mut self, args: &[&str]) -> bool {
        let mut cmd = vec![IPTABLES];
        cmd.extend_from_slice(args);
        self.run(&cmd)
    }

    /// `_run_required`: a command the gateway's isolation rests on.
    fn ipt_required(&mut self, args: &[&str], why: &str) -> bool {
        if self.ipt(args) {
            return true;
        }
        log::error!(
            "Required firewall command failed: {IPTABLES} {} ({why})",
            args.join(" ")
        );
        false
    }

    /// `initialize_firewall`. False when the flush or an INPUT / FORWARD DROP policy failed (and
    /// nothing after it is issued), or when the MASQUERADE rule could not be added.
    pub fn initialize(&mut self) -> bool {
        log::info!("Initializing firewall...");
        if !self.ipt_required(&["-F"], "rules left from before may still allow traffic") {
            return false;
        }
        // Never `-t nat -F`: it would drop Docker DNS's 127.0.0.11 redirect rules
        self.ipt(&["-X"]);
        if !self.ipt_required(
            &["-P", "INPUT", "DROP"],
            "inbound traffic is not denied by default",
        ) {
            return false;
        }
        self.ipt(&["-P", "OUTPUT", "ACCEPT"]);
        if !self.ipt_required(
            &["-P", "FORWARD", "DROP"],
            "forwarded traffic is not denied by default",
        ) {
            return false;
        }
        let wan = self.wan_if.clone();
        let lan = self.lan_if.clone();
        if !self.ipt(&[
            "-t",
            "nat",
            "-A",
            "POSTROUTING",
            "-o",
            &wan,
            "-j",
            "MASQUERADE",
        ]) {
            return false;
        }
        self.ipt(&["-A", "INPUT", "-i", "lo", "-j", "ACCEPT"]);
        self.ipt(&["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"]);
        for chain in ["INPUT", "OUTPUT", "FORWARD"] {
            self.ipt(&[
                "-A",
                chain,
                "-m",
                "state",
                "--state",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ]);
        }
        self.ipt(&["-A", "INPUT", "-i", &lan, "-p", "icmp", "-j", "ACCEPT"]);
        for (proto, port) in [("udp", "53"), ("tcp", "53"), ("tcp", "3128")] {
            self.ipt(&[
                "-A", "INPUT", "-i", &lan, "-p", proto, "--dport", port, "-j", "ACCEPT",
            ]);
        }
        for port in self.relay_ports.clone() {
            self.ipt(&[
                "-A", "INPUT", "-i", &lan, "-p", "tcp", "--dport", &port, "-j", "ACCEPT",
            ]);
        }
        self.ipt(&[
            "-A", "INPUT", "-p", "tcp", "--dport", "8080", "-j", "ACCEPT",
        ]);
        self.ipt(&["-A", "OUTPUT", "-d", "127.0.0.11", "-j", "ACCEPT"]);
        self.ipt(&["-A", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "ACCEPT"]);
        for port in ["80", "443", "3128", "8080"] {
            self.ipt(&["-A", "OUTPUT", "-p", "tcp", "--dport", port, "-j", "ACCEPT"]);
        }
        log::info!(
            "Firewall initialized wan_if={} lan_if={}",
            self.wan_if,
            self.lan_if
        );
        true
    }

    /// `enable_block_logging`: the NFLOG rule at the end of FORWARD.
    pub fn enable_block_logging(&mut self) -> bool {
        log::info!("Enabling firewall block logging...");
        let ok = self.add_block_log_rule();
        if ok {
            log::info!("Firewall block logging enabled");
        } else {
            log::error!("Failed to enable block logging");
        }
        ok
    }

    fn add_block_log_rule(&mut self) -> bool {
        let mut cmd = vec!["-A"];
        cmd.extend_from_slice(&NFLOG);
        self.ipt(&cmd)
    }

    /// `_remove_block_log_rule`: deletes NFLOG rules until a delete fails.
    fn remove_block_log_rule(&mut self) {
        let mut cmd = vec!["-D"];
        cmd.extend_from_slice(&NFLOG);
        while self.ipt(&cmd) {}
    }

    /// `_forward_accept_rules`: one rule for every port, or one `-p tcp --dport` rule per
    /// allowed port.
    fn forward_accept_rules(&self, set: &str, iface: Iface, action: &str) -> Vec<Vec<String>> {
        let mut base: Vec<String> = vec![IPTABLES.into(), action.into(), "FORWARD".into()];
        match iface {
            Iface::Any => {}
            Iface::Lan => base.extend(["-i".into(), self.lan_if.clone()]),
            Iface::LanToWan => base.extend([
                "-i".into(),
                self.lan_if.clone(),
                "-o".into(),
                self.wan_if.clone(),
            ]),
        }
        let tail = ["-m", "set", "--match-set", set, "dst", "-j", "ACCEPT"].map(String::from);
        if self.allowed_ports.is_empty() {
            return vec![[base, tail.to_vec()].concat()];
        }
        self.allowed_ports
            .iter()
            .map(|p| {
                let mut r = base.clone();
                r.extend(["-p".into(), "tcp".into(), "--dport".into(), p.to_string()]);
                r.extend(tail.iter().cloned());
                r
            })
            .collect()
    }

    /// Runs every rule; true when all of them succeeded.
    fn run_rules(&mut self, rules: Vec<Vec<String>>) -> bool {
        let mut all = true;
        for rule in rules {
            all &= run_classified(self.runner.as_mut(), &rule);
        }
        all
    }

    /// `setup_domain`: (re)creates the domain's set with its IPv4 addresses and the ACCEPT rules
    /// for it, keeping the NFLOG rule last. With no IPv4 address it changes nothing. False only
    /// when the set could not be created — after the old rules and set are already gone.
    pub fn setup_domain(&mut self, domain: &str, ips: &[String]) -> bool {
        let set = ipset_name(domain);
        let iface = iface_of(domain);
        let ipv4: Vec<&String> = ips.iter().filter(|ip| !ip.contains(':')).collect();
        if ipv4.is_empty() {
            return true;
        }
        let deletes = self.forward_accept_rules(&set, iface, "-D");
        self.run_rules(deletes);
        self.run(&[IPSET, "destroy", &set]);
        if !self.run(&[IPSET, "create", &set, "hash:ip", "family", "inet"]) {
            return false;
        }
        for ip in &ipv4 {
            self.run(&[IPSET, "add", &set, ip]);
        }
        self.remove_block_log_rule();
        let adds = self.forward_accept_rules(&set, iface, "-A");
        self.run_rules(adds);
        self.add_block_log_rule();
        let addresses: Vec<String> = ipv4.iter().map(|ip| ip.to_string()).collect();
        match self.tracked.iter_mut().find(|(d, _, _)| d == domain) {
            Some(entry) => {
                entry.1 = set.clone();
                entry.2 = addresses;
            }
            None => self
                .tracked
                .push((domain.to_string(), set.clone(), addresses)),
        }
        log::info!(
            "Domain firewall rule added domain={domain} ipset={set} ip_count={} is_lan_only={}",
            ips.len(),
            py_bool(iface == Iface::Lan)
        );
        true
    }

    /// `tracked_domains`: the domains whose addresses are admitted, in the order they were first
    /// admitted.
    pub fn tracked_domains(&self) -> Vec<String> {
        self.tracked.iter().map(|(d, _, _)| d.clone()).collect()
    }

    /// `admitted_addresses`: the addresses `domain`'s set was last programmed with (empty when it
    /// is not tracked). A reload asks the address filter about them (#530).
    pub fn admitted_addresses(&self, domain: &str) -> Vec<String> {
        self.tracked
            .iter()
            .find(|(d, _, _)| d == domain)
            .map(|(_, _, a)| a.clone())
            .unwrap_or_default()
    }

    /// `remove_domain`: deletes exactly the rules `setup_domain` added and destroys the set. A
    /// failure keeps the domain tracked ([`Removal::Failed`]).
    pub fn remove_domain(&mut self, domain: &str) -> Removal {
        let Some(set) = self
            .tracked
            .iter()
            .find(|(d, _, _)| d == domain)
            .map(|(_, s, _)| s.clone())
        else {
            return Removal::NotTracked;
        };
        let deletes = self.forward_accept_rules(&set, iface_of(domain), "-D");
        let rules_deleted = self.run_rules(deletes);
        let set_destroyed = self.run(&[IPSET, "destroy", &set]);
        if !(rules_deleted && set_destroyed) {
            log::error!(
                "Failed to remove the firewall rules for {domain} (ipset {set}): rules \
                 deleted={}, set destroyed={}; its addresses may still be allowed",
                py_bool(rules_deleted),
                py_bool(set_destroyed)
            );
            return Removal::Failed {
                rules_deleted,
                set_destroyed,
            };
        }
        self.tracked.retain(|(d, _, _)| d != domain);
        log::info!("Domain firewall rule removed domain={domain}");
        Removal::Removed
    }

    /// `setup_static_ip_rules`: the block set's DROP at the top of FORWARD, then the allow set's
    /// ACCEPT. False when the DROP could not be inserted (nothing after it is issued).
    pub fn setup_static_ip_rules(&mut self, allow_set: &str, block_set: &str) -> bool {
        let drop = [
            "-I",
            "FORWARD",
            "1",
            "-m",
            "set",
            "--match-set",
            block_set,
            "dst",
            "-j",
            "DROP",
        ];
        if !self.ipt_required(&drop, "block_ips would not be blocked") {
            return false;
        }
        let adds = self.forward_accept_rules(allow_set, Iface::Any, "-A");
        self.run_rules(adds);
        log::info!("Static IP firewall rules added allow_set={allow_set} block_set={block_set}");
        true
    }

    /// `cleanup`: removes every tracked domain, then flushes the filter table. The default
    /// policies stay DROP, and the NAT table is left alone.
    pub fn cleanup(&mut self) {
        for domain in self.tracked_domains() {
            self.remove_domain(&domain);
        }
        self.ipt(&["-F"]);
        self.ipt(&["-X"]);
        log::info!("Firewall cleaned up");
    }
}

fn iface_of(domain: &str) -> Iface {
    if is_lan_only(domain) {
        Iface::Lan
    } else {
        Iface::LanToWan
    }
}

pub(crate) fn py_bool(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

/// `FirewallManager._run_command`'s reading of a command's outcome.
fn run_classified(runner: &mut dyn Runner, cmd: &[String]) -> bool {
    match runner.run(cmd, None) {
        Ok(Output { status: 0, .. }) => true,
        Ok(out) => {
            let stderr = out.stderr.to_lowercase();
            // An add whose rule is already there
            if stderr.contains("already") {
                return true;
            }
            // A delete of what is not there: quiet, so the NFLOG loop ends
            if stderr.contains("exist") || stderr.contains("no chain") {
                return false;
            }
            log::error!("Command failed: {}: {}", cmd.join(" "), out.stderr);
            false
        }
        Err(RunError::NotFound) => {
            log::error!(
                "Command not found: {}",
                cmd.first().map(String::as_str).unwrap_or("")
            );
            false
        }
        Err(e) => {
            log::error!("Command failed: {}: {e}", cmd.join(" "));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::gateway::runner::testing::{failed, Recording};

    fn fw(rec: &Recording, allowed_ports: &[u16]) -> Firewall {
        Firewall::new("eth0", "eth1", &[], allowed_ports, Box::new(rec.clone()))
    }

    fn failing_on(pick: impl Fn(&[String]) -> bool + Send + 'static) -> Recording {
        Recording::new(move |cmd| {
            Ok(if pick(cmd) {
                failed("iptables: Permission denied (you must be root).")
            } else {
                Output::default()
            })
        })
    }

    // test_firewall.py: it_runs_command_successfully, it_handles_command_failure,
    // it_ignores_already_exists_errors, it_treats_no_chain_error_as_deletion_failure
    #[test]
    fn a_command_is_read_as_python_reads_it() {
        for (stderr, expected) in [
            ("", true),
            ("Some error", false),
            ("Chain already exists", true),
            ("iptables: No chain/target/match by that name.", false),
            ("The set with the given name does not exist", false),
        ] {
            let rec = Recording::new(move |_| {
                Ok(if stderr.is_empty() {
                    Output::default()
                } else {
                    failed(stderr)
                })
            });
            assert_eq!(fw(&rec, &[]).ipt(&["-L"]), expected, "{stderr}");
        }
        let rec = Recording::new(|_| Err(RunError::NotFound));
        assert!(!fw(&rec, &[]).ipt(&["-L"]));
    }

    // it_initializes_firewall_rules, it_allows_lan_to_gateway_traffic, describe_relay_ports
    #[test]
    fn initialize_opens_the_relay_ports_on_the_lan_side_only() {
        let rec = Recording::ok();
        let mut f = Firewall::new("eth0", "eth1", &[22, 8420], &[], Box::new(rec.clone()));
        assert!(f.initialize());
        let lines = rec.lines();
        for p in ["22", "8420"] {
            assert!(lines.contains(&format!(
                "iptables-legacy -A INPUT -i eth1 -p tcp --dport {p} -j ACCEPT"
            )));
        }
        let web = lines
            .iter()
            .position(|l| l == "iptables-legacy -A INPUT -p tcp --dport 8080 -j ACCEPT")
            .unwrap();
        let relay = lines
            .iter()
            .position(|l| l.contains("--dport 8420"))
            .unwrap();
        assert!(relay < web);

        let rec = Recording::ok();
        assert!(fw(&rec, &[]).initialize());
        assert!(!rec.lines().iter().any(|l| l.contains("--dport 22 ")));
    }

    // describe_initialize_firewall_fails_closed
    #[test]
    fn initialize_fails_closed_when_a_command_the_isolation_rests_on_fails() {
        for required in [
            vec!["-F"],
            vec!["-P", "INPUT", "DROP"],
            vec!["-P", "FORWARD", "DROP"],
        ] {
            let r = required.clone();
            let rec = failing_on(move |cmd| cmd[1..] == r[..]);
            assert!(!fw(&rec, &[]).initialize(), "{required:?}");
            // nothing is opened after the failure
            assert_eq!(rec.calls().last().unwrap()[1..], required[..]);
        }
        for optional in [
            vec!["-X"],
            vec!["-P", "OUTPUT", "ACCEPT"],
            vec!["-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
            vec![
                "-A", "INPUT", "-i", "eth1", "-p", "udp", "--dport", "53", "-j", "ACCEPT",
            ],
        ] {
            let rec = failing_on(move |cmd| cmd[1..] == optional[..]);
            assert!(fw(&rec, &[]).initialize());
        }
        // the MASQUERADE rule is the other one that ends it
        let rec = failing_on(|cmd| cmd.contains(&"MASQUERADE".to_string()));
        assert!(!fw(&rec, &[]).initialize());
        assert!(rec
            .calls()
            .last()
            .unwrap()
            .contains(&"MASQUERADE".to_string()));
    }

    // describe_remove_domain_deletes_what_setup_domain_added, describe_allowed_ports,
    // it_creates_ipset_for_domain, it_removes_domain_rules
    #[test]
    fn remove_deletes_with_the_spec_setup_added() {
        for allowed in [&[][..], &[443, 80][..]] {
            for domain in ["api.example.com", "sekimore.lan", "dev"] {
                let rec = Recording::ok();
                let mut f = fw(&rec, allowed);
                assert!(f.setup_domain(domain, &["192.0.2.10".into()]));
                let accepts = |action: &str| -> Vec<Vec<String>> {
                    rec.calls()
                        .into_iter()
                        .filter(|c| {
                            c[1] == action && c[2] == "FORWARD" && c.contains(&"ACCEPT".into())
                        })
                        .collect()
                };
                let added = accepts("-A");
                assert_eq!(added.len(), allowed.len().max(1));
                rec.clear();
                assert_eq!(f.remove_domain(domain), Removal::Removed);
                let deleted: Vec<Vec<String>> = accepts("-D")
                    .into_iter()
                    .map(|mut r| {
                        r[1] = "-A".into();
                        r
                    })
                    .collect();
                assert_eq!(deleted, added, "{domain} {allowed:?}");
                assert!(f.tracked_domains().is_empty());
            }
        }
    }

    // it_reports_a_removal_that_did_not_happen
    #[test]
    fn a_removal_that_did_not_happen_keeps_the_domain_tracked() {
        type Pick = fn(&[String]) -> bool;
        let cases: [(Pick, Removal); 2] = [
            (
                |c| c[1] == "-D" && c.contains(&"--match-set".to_string()),
                Removal::Failed {
                    rules_deleted: false,
                    set_destroyed: true,
                },
            ),
            (
                |c| c[1] == "destroy",
                Removal::Failed {
                    rules_deleted: true,
                    set_destroyed: false,
                },
            ),
        ];
        for (pick, expected) in cases {
            let mut f = fw(&Recording::ok(), &[]);
            f.setup_domain("api.example.com", &["192.0.2.10".into()]);
            f.runner = Box::new(failing_on(pick));
            let r = f.remove_domain("api.example.com");
            assert_eq!(r, expected);
            assert!(!r.succeeded());
            assert_eq!(f.tracked_domains(), ["api.example.com"]);
        }
        let rec = Recording::ok();
        assert_eq!(
            fw(&rec, &[]).remove_domain("x.example.com"),
            Removal::NotTracked
        );
        assert!(rec.calls().is_empty());
    }

    // it_handles_ipv4_and_ipv6_addresses (functional)
    #[test]
    fn setup_keeps_only_ipv4_and_skips_an_answer_without_one() {
        let rec = Recording::ok();
        let mut f = fw(&rec, &[]);
        assert!(f.setup_domain("example.com", &["2001:db8::1".into()]));
        assert!(rec.calls().is_empty());
        assert!(f.tracked_domains().is_empty());
        assert!(f.setup_domain("example.com", &["192.0.2.1".into(), "2001:db8::1".into()]));
        let adds: Vec<String> = rec
            .calls()
            .iter()
            .filter(|c| c[0] == "ipset" && c[1] == "add")
            .map(|c| c[3].clone())
            .collect();
        assert_eq!(adds, ["192.0.2.1"]);
    }

    #[test]
    fn setup_fails_when_the_set_cannot_be_created() {
        let rec = failing_on(|c| c[0] == "ipset" && c[1] == "create");
        let mut f = fw(&rec, &[]);
        assert!(!f.setup_domain("example.com", &["192.0.2.1".into()]));
        assert!(f.tracked_domains().is_empty());
        assert_eq!(rec.calls().last().unwrap()[1], "create");
    }

    // describe_setup_static_ip_rules_fails_closed, it_sets_up_static_ip_rules,
    // it_restricts_static_allow_ips_and_lan_only_domains_too
    #[test]
    fn setup_static_ip_rules_fails_closed_on_the_block_rule() {
        let rec = failing_on(|c| c.contains(&"DROP".to_string()));
        assert!(!fw(&rec, &[]).setup_static_ip_rules("allow_static_ips", "block_static_ips"));
        assert_eq!(rec.calls().len(), 1);

        let rec = failing_on(|c| c.contains(&"ACCEPT".to_string()));
        assert!(fw(&rec, &[443]).setup_static_ip_rules("allow_static_ips", "block_static_ips"));
        assert_eq!(
            rec.lines(),
            [
                "iptables-legacy -I FORWARD 1 -m set --match-set block_static_ips dst -j DROP",
                "iptables-legacy -A FORWARD -p tcp --dport 443 -m set --match-set allow_static_ips dst -j ACCEPT",
            ]
        );
    }

    // describe_ipset_names_are_unique_per_domain, it_sanitizes_domain_names_for_ipset
    #[test]
    fn set_names_are_readable_when_short_and_unique_when_not() {
        assert_eq!(ipset_name("example.com"), "allow_example_com");
        assert_eq!(ipset_name("*.example.com"), "allow_wildcard_example_com");
        assert_ne!(ipset_name("*.example.com"), ipset_name(".example.com"));
        let a = ipset_name("objects.githubusercontent.com");
        let b = ipset_name("objects-origin.githubusercontent.com");
        assert_ne!(a, b);
        for n in [&a, &b] {
            assert!(n.chars().count() <= 31, "{n}");
        }
        assert!(b.starts_with("allow_h") && b.len() == 31);
        let long = format!("{}.example.com", "x".repeat(200));
        for d in [
            "a.com",
            "pkg-containers.githubusercontent.com",
            "docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com",
            &long,
        ] {
            assert!(ipset_name(d).chars().count() <= 31, "{d}");
        }
        // two names agreeing on their first 25 characters
        assert_ne!(
            ipset_name("pkg-containers.githubusercontent.com"),
            ipset_name("pkg-containers.githubusercontentx.com")
        );
        let distinct: std::collections::BTreeSet<String> = [
            "pkg-containers.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "objects.githubusercontent.com",
            "raw.githubusercontent.com",
        ]
        .iter()
        .map(|d| ipset_name(d))
        .collect();
        assert_eq!(distinct.len(), 4);
        // hashlib.sha256(b"a-very-long-name.example.com").hexdigest()[:24]
        assert_eq!(
            ipset_name("a-very-long-name.example.com"),
            format!(
                "allow_h{}",
                &hex::encode(Sha256::digest(b"a-very-long-name.example.com"))[..24]
            )
        );
    }

    // it_cleans_up_firewall_rules, it_cleans_up_all_rules (functional)
    #[test]
    fn cleanup_removes_every_domain_then_flushes() {
        let rec = Recording::ok();
        let mut f = fw(&rec, &[]);
        f.setup_domain("a.example.com", &["192.0.2.1".into()]);
        f.setup_domain("b.example.com", &["192.0.2.2".into()]);
        rec.clear();
        f.cleanup();
        assert_eq!(
            rec.lines(),
            [
                "iptables-legacy -D FORWARD -i eth1 -o eth0 -m set --match-set allow_a_example_com dst -j ACCEPT",
                "ipset destroy allow_a_example_com",
                "iptables-legacy -D FORWARD -i eth1 -o eth0 -m set --match-set allow_b_example_com dst -j ACCEPT",
                "ipset destroy allow_b_example_com",
                "iptables-legacy -F",
                "iptables-legacy -X",
            ]
        );
        assert!(f.tracked_domains().is_empty());
    }

    // it_adds_block_log_rule, it_removes_block_log_rule, it_enables_block_logging
    #[test]
    fn the_nflog_rule_is_deleted_until_none_is_left() {
        let mut left = 2;
        let rec = Recording::new(move |c| {
            Ok(if c[1] == "-D" && left > 0 {
                left -= 1;
                Output::default()
            } else if c[1] == "-D" {
                failed("iptables: Bad rule (does a matching rule exist in that chain?).")
            } else {
                Output::default()
            })
        });
        let mut f = fw(&rec, &[]);
        f.remove_block_log_rule();
        assert_eq!(rec.calls().len(), 3);
        rec.clear();
        assert!(f.enable_block_logging());
        assert_eq!(
            rec.lines(),
            ["iptables-legacy -A FORWARD -j NFLOG --nflog-group 1 --nflog-prefix [FIREWALL-BLOCK] "]
        );
    }
}
