//! The Rust firewall against the real `iptables-legacy` and `ipset` (Issue #511), as
//! `tests/integration/test_firewall_real_tools.py` holds the Python one: `iptables -D` deletes
//! only an exact match, which neither a mock nor the harness's fake can prove.
//!
//! Needs root with CAP_NET_ADMIN and both tools, so it is skipped unless
//! `SEKIMORE_REAL_NETFILTER=1` is set, and then fails instead of skipping when they cannot be
//! used. Run it in a throwaway container, for example:
//!
//! ```text
//! cargo test --test firewall_real_tools --no-run   # prints the test binary's path
//! docker run --rm --cap-add NET_ADMIN -e SEKIMORE_REAL_NETFILTER=1 -v <binary>:/t:ro \
//!     <an image with iptables and ipset> /t --test-threads=1
//! ```
//!
//! It touches only the names below, plus the NFLOG rule `setup_domain` moves to the end of
//! FORWARD, which it removes afterwards if it was not there before. With
//! `SEKIMORE_REAL_NETFILTER_DUMP=<file>`, `a_whole_script_leaves_what_python_leaves` writes
//! `iptables-legacy -S` and `ipset list` after its script, to compare with the Python manager's.

use std::process::Command;
use std::sync::Mutex;

use sekimore_relay::gateway::firewall::{ipset_name, Firewall, Removal};
use sekimore_relay::gateway::runner::ProcessRunner;
use sekimore_relay::gateway::static_ips::{StaticIps, ALLOW_SET, BLOCK_SET};

const DOMAINS: [&str; 2] = ["real-tools.example.com", "real-tools.lan"];
const WILDCARD_SUBDOMAINS: [&str; 2] = ["a.real-tools.example.net", "b.real-tools.example.net"];
const WAN: &str = "sgwtest-wan";
const LAN: &str = "sgwtest-lan";

/// One test at a time: they share the kernel's tables.
static TABLES: Mutex<()> = Mutex::new(());

fn out(args: &[&str]) -> (bool, String) {
    match Command::new(args[0]).args(&args[1..]).output() {
        Ok(o) => (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
        ),
        Err(_) => (false, String::new()),
    }
}

fn forward() -> String {
    out(&["iptables-legacy", "-S", "FORWARD"]).1
}

fn sets() -> Vec<String> {
    out(&["ipset", "list", "-n"])
        .1
        .split_whitespace()
        .map(String::from)
        .collect()
}

/// Whether to run: false to skip; panics when asked to run and the tools cannot be used.
fn usable() -> bool {
    if std::env::var("SEKIMORE_REAL_NETFILTER").as_deref() != Ok("1") {
        eprintln!("skipped: set SEKIMORE_REAL_NETFILTER=1 (root, CAP_NET_ADMIN, the tools)");
        return false;
    }
    for probe in [
        &["iptables-legacy", "-S", "FORWARD"][..],
        &["ipset", "list", "-n"][..],
    ] {
        assert!(
            out(probe).0,
            "SEKIMORE_REAL_NETFILTER=1 but {probe:?} failed (root? CAP_NET_ADMIN?)"
        );
    }
    true
}

fn firewall(allowed_ports: &[u16]) -> Firewall {
    Firewall::new(
        WAN,
        LAN,
        &[],
        allowed_ports,
        Box::new(ProcessRunner::default()),
    )
}

/// Removes whatever a test left, also when `remove_domain` left the rule and the set.
fn tidy(had_nflog: bool) {
    for domain in DOMAINS.iter().chain(&WILDCARD_SUBDOMAINS) {
        let set = ipset_name(domain);
        for line in forward().lines() {
            if line.contains(&format!("--match-set {set} ")) {
                let rule: Vec<&str> = line.split_whitespace().skip(1).collect();
                let mut cmd = vec!["iptables-legacy", "-D"];
                cmd.extend(rule);
                out(&cmd);
            }
        }
        out(&["ipset", "destroy", &set]);
    }
    if !had_nflog {
        while out(&[
            "iptables-legacy",
            "-D",
            "FORWARD",
            "-j",
            "NFLOG",
            "--nflog-group",
            "1",
            "--nflog-prefix",
            "[FIREWALL-BLOCK] ",
        ])
        .0
        {}
    }
}

// test_firewall_real_tools.py: it_leaves_no_rule_and_no_set
#[test]
fn remove_domain_leaves_no_rule_and_no_set() {
    if !usable() {
        return;
    }
    let _tables = TABLES.lock().unwrap_or_else(|e| e.into_inner());
    let had_nflog = forward().contains("NFLOG");
    for ports in [&[][..], &[443][..]] {
        for domain in DOMAINS {
            let mut fw = firewall(ports);
            assert!(fw.setup_domain(domain, &["192.0.2.30".into(), "198.51.100.30".into()]));
            let set = ipset_name(domain);
            assert!(forward().contains(&set));
            assert!(sets().contains(&set));
            assert_eq!(fw.remove_domain(domain), Removal::Removed);
            assert!(!forward().contains(&set), "{domain} {ports:?}");
            assert!(!sets().contains(&set));
            assert!(fw.tracked_domains().is_empty());
        }
    }
    tidy(had_nflog);
}

// it_withdraws_the_subdomains_of_a_dropped_wildcard, at the level of the firewall's calls
#[test]
fn a_withdrawal_takes_the_subdomains_of_a_dropped_wildcard() {
    if !usable() {
        return;
    }
    let _tables = TABLES.lock().unwrap_or_else(|e| e.into_inner());
    let had_nflog = forward().contains("NFLOG");
    let mut fw = firewall(&[]);
    for name in WILDCARD_SUBDOMAINS {
        assert!(fw.setup_domain(name, &["203.0.113.30".into()]));
    }
    for name in fw.tracked_domains() {
        assert!(fw.remove_domain(&name).succeeded());
    }
    let (f, s) = (forward(), sets());
    for name in WILDCARD_SUBDOMAINS {
        assert!(!f.contains(&ipset_name(name)));
        assert!(!s.contains(&ipset_name(name)));
    }
    assert!(fw.tracked_domains().is_empty());
    tidy(had_nflog);
}

// it_fails_when_the_block_rule_cannot_be_inserted
#[test]
fn static_rules_fail_when_the_block_rule_cannot_be_inserted() {
    if !usable() {
        return;
    }
    let _tables = TABLES.lock().unwrap_or_else(|e| e.into_inner());
    let missing = "sgwtest-no-such-set";
    assert!(!sets().contains(&missing.to_string()));
    assert!(!firewall(&[]).setup_static_ip_rules(missing, missing));
    assert!(!forward().contains(missing));
}

/// A start-up, admissions, a removal and a reload of the static sets, leaving the tables to be
/// compared with what the Python manager leaves after the same calls. It flushes the filter
/// table and changes the default policies, so it is only for a throwaway container: it runs only
/// when the dump file is named.
#[test]
fn a_whole_script_leaves_what_python_leaves() {
    let Ok(dump) = std::env::var("SEKIMORE_REAL_NETFILTER_DUMP") else {
        return;
    };
    if !usable() {
        return;
    }
    let _tables = TABLES.lock().unwrap_or_else(|e| e.into_inner());
    let mut fw = Firewall::new(
        WAN,
        LAN,
        &[22, 8420],
        &[443, 80],
        Box::new(ProcessRunner::default()),
    );
    let mut st = StaticIps::new(Box::new(ProcessRunner::default()));
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert!(fw.initialize());
    assert_eq!(
        st.setup_static_ips(
            &s(&["192.0.2.10", "198.51.100.0/24", "203.0.113.1-203.0.113.3"]),
            &s(&["203.0.113.200"])
        ),
        Ok(true)
    );
    assert!(fw.setup_static_ip_rules(ALLOW_SET, BLOCK_SET));
    assert!(fw.enable_block_logging());
    assert!(fw.setup_domain("real-tools.example.com", &s(&["192.0.2.30", "192.0.2.31"])));
    assert!(fw.setup_domain("real-tools.example.com", &s(&["192.0.2.32"])));
    assert!(fw.setup_domain("real-tools.lan", &s(&["10.100.0.9"])));
    assert!(fw.setup_domain("a.real-tools.example.net", &s(&["203.0.113.30"])));
    assert!(fw.setup_domain("b.real-tools.example.net", &s(&["203.0.113.31"])));
    assert_eq!(
        fw.remove_domain("a.real-tools.example.net"),
        Removal::Removed
    );
    // a reload: the static sets are in use now
    assert_eq!(
        st.setup_static_ips(&s(&["192.0.2.10"]), &s(&["203.0.113.200", "203.0.113.201"])),
        Ok(true)
    );
    let mut text = String::new();
    for args in [
        &["iptables-legacy", "-S"][..],
        &["iptables-legacy", "-t", "nat", "-S", "POSTROUTING"][..],
        &["ipset", "list"][..],
    ] {
        text.push_str(&format!("$ {}\n{}", args.join(" "), out(args).1));
    }
    std::fs::write(dump, text).unwrap();
    // leave the other tests a clean table (the policies stay DROP, as after a real cleanup)
    fw.cleanup();
    st.cleanup();
    tidy(false);
}
