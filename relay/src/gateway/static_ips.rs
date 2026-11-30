//! The static addresses: `src/ip_manager.py` (`StaticIPManager`), ported command for command
//! (0.3.0 plan, "α6", Issue #511).
//!
//! `allow_ips` and `block_ips` go into two `hash:net` sets, `allow_static_ips` and
//! `block_static_ips`, that the firewall's static rules match (`Firewall::setup_static_ip_rules`).
//! A range (`a-b`) is expanded into single addresses, at most 1,024 of them (`ip::RANGE_CAP`). A
//! range over the cap is refused when the configuration is read (#524); should one reach this
//! module all the same, it is refused before the sets are touched — never cut short, as Python
//! cut it (a departure from the frozen records). On a reload the sets are flushed and filled
//! again — between the two, `block_static_ips` is empty (a known gap, ported as it is; the 0.3.0
//! plan's ledger).

use std::net::{Ipv4Addr, Ipv6Addr};

use super::runner::{RunError, Runner};
use crate::settings::ip::{oversized_range, parse_address, Address};
use crate::settings::py;

pub const ALLOW_SET: &str = "allow_static_ips";
pub const BLOCK_SET: &str = "block_static_ips";

/// Where Python's range expansion raises, and with it `setup_static_ips`: the gateway's start-up
/// or the reload ends there. The adds before it were issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeError {
    /// `ValueError`: an end that is not an address, two families, or past the last IPv6 address
    Value(String),
    /// `TypeError`: an IPv4 range running past 255.255.255.255, which Python continues as an
    /// IPv6 address and then cannot compare with the IPv4 end
    Type(String),
    /// More addresses than `ip::RANGE_CAP` (#524): Python cut the range short and went on
    TooLarge(String),
}

impl std::fmt::Display for RangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RangeError::Value(s) | RangeError::Type(s) | RangeError::TooLarge(s) => {
                write!(f, "{s}")
            }
        }
    }
}

/// `StaticIPManager`.
pub struct StaticIps {
    runner: Box<dyn Runner>,
}

impl StaticIps {
    pub fn new(runner: Box<dyn Runner>) -> StaticIps {
        StaticIps { runner }
    }

    /// `_run_ipset_command`: a failure that says "already" or "exist" counts as success.
    fn ipset(&mut self, args: &[&str]) -> bool {
        let mut cmd = vec!["ipset".to_string()];
        cmd.extend(args.iter().map(|a| a.to_string()));
        match self.runner.run(&cmd, None) {
            Ok(out) if out.status == 0 => true,
            Ok(out) => {
                let stderr = out.stderr.to_lowercase();
                if stderr.contains("already") || stderr.contains("exist") {
                    return true;
                }
                log::error!("ipset command failed: {}: {}", args.join(" "), out.stderr);
                false
            }
            Err(RunError::NotFound) => {
                log::error!("ipset command not found");
                false
            }
            Err(e) => {
                log::error!("ipset command failed: {}: {e}", args.join(" "));
                false
            }
        }
    }

    /// `create_ipsets`: flushes the sets that are there (the firewall's rules may reference
    /// them, and a set in use cannot be destroyed), then creates them with `-exist`.
    pub fn create_ipsets(&mut self) -> bool {
        for name in [ALLOW_SET, BLOCK_SET] {
            if !self.ipset(&["flush", name]) {
                self.ipset(&["destroy", name]);
            }
        }
        // both are created even when the first fails
        let allow = self.ipset(&["create", "-exist", ALLOW_SET, "hash:net", "family", "inet"]);
        let block = self.ipset(&["create", "-exist", BLOCK_SET, "hash:net", "family", "inet"]);
        if allow && block {
            log::info!("Static IP ipsets created allow_set={ALLOW_SET} block_set={BLOCK_SET}");
        }
        allow && block
    }

    /// `setup_static_ips`: (re)creates both sets and adds every entry. False when the sets could
    /// not be created; a failed add is not counted. An entry's range that Python cannot expand
    /// ends it with an error ([`RangeError`]). A range over the cap ends it before anything is
    /// touched: the sets, the block set above all, keep what they held.
    pub fn setup_static_ips(
        &mut self,
        allow_ips: &[String],
        block_ips: &[String],
    ) -> Result<bool, RangeError> {
        let ranges = allow_ips.iter().chain(block_ips);
        if let Some(e) = ranges
            .filter(|s| !s.contains('/'))
            .find_map(|s| oversized_range(s))
        {
            return Err(RangeError::TooLarge(e));
        }
        if !self.create_ipsets() {
            return Ok(false);
        }
        for (set, specs) in [(ALLOW_SET, allow_ips), (BLOCK_SET, block_ips)] {
            for spec in specs {
                if spec.contains('/') {
                    self.ipset(&["add", set, spec]);
                } else if spec.contains('-') {
                    for ip in expand_ip_range(spec)? {
                        self.ipset(&["add", set, &ip]);
                    }
                } else {
                    self.ipset(&["add", set, spec]);
                }
            }
        }
        log::info!(
            "Static IP filtering configured allow_count={} block_count={}",
            allow_ips.len(),
            block_ips.len()
        );
        Ok(true)
    }

    /// `cleanup`: destroys both sets (refused while a rule still references one).
    pub fn cleanup(&mut self) {
        self.ipset(&["destroy", ALLOW_SET]);
        self.ipset(&["destroy", BLOCK_SET]);
        log::info!("Static IP ipsets destroyed");
    }
}

/// An address as `_expand_ip_range` walks it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cursor {
    V4(u32),
    V6(u128, Option<String>),
}

impl Cursor {
    fn of(a: Address) -> Cursor {
        match a {
            Address::V4(v) => Cursor::V4(v),
            Address::V6(v, s) => Cursor::V6(v, s),
        }
    }

    /// `str(address)`
    fn text(&self) -> String {
        match self {
            Cursor::V4(v) => Ipv4Addr::from(*v).to_string(),
            Cursor::V6(v, None) => Ipv6Addr::from(*v).to_string(),
            Cursor::V6(v, Some(scope)) => format!("{}%{scope}", Ipv6Addr::from(*v)),
        }
    }

    /// `current <= end`: `<` on the integer, or `==`, which for IPv6 includes the scope id
    fn le(&self, end: &Cursor, range: &str) -> Result<bool, RangeError> {
        match (self, end) {
            (Cursor::V4(a), Cursor::V4(b)) => Ok(a <= b),
            (Cursor::V6(a, sa), Cursor::V6(b, sb)) => Ok(a < b || (a == b && sa == sb)),
            _ => Err(RangeError::Type(format!(
                "cannot compare the addresses of {range}"
            ))),
        }
    }

    /// `ip_address(int(current) + 1)`: the scope id is lost, and an IPv4 address past the last
    /// one becomes an IPv6 address
    fn next(&self, range: &str) -> Result<Cursor, RangeError> {
        match self {
            Cursor::V4(u32::MAX) => Ok(Cursor::V6(1 << 32, None)),
            Cursor::V4(v) => Ok(Cursor::V4(v + 1)),
            Cursor::V6(u128::MAX, _) => Err(RangeError::Value(format!(
                "{range}: past the last IPv6 address"
            ))),
            Cursor::V6(v, _) => Ok(Cursor::V6(v + 1, None)),
        }
    }
}

/// `_expand_ip_range`: the addresses from the start to the end, both included; empty when the
/// start is after the end. More than `ip::RANGE_CAP` of them is an error (#524), where Python
/// stopped after the 1,025th.
pub fn expand_ip_range(range: &str) -> Result<Vec<String>, RangeError> {
    let (start, end) = range
        .split_once('-')
        .ok_or_else(|| RangeError::Value(format!("not a range: {range}")))?;
    let parse = |s: &str| {
        parse_address(py::strip(s))
            .map(Cursor::of)
            .ok_or_else(|| RangeError::Value(format!("{s:?} does not appear to be an IP address")))
    };
    let (mut current, end) = (parse(start)?, parse(end)?);
    if matches!(current, Cursor::V4(_)) != matches!(end, Cursor::V4(_)) {
        return Err(RangeError::Value(format!(
            "IP version mismatch in range: {range}"
        )));
    }
    if let Some(e) = oversized_range(range) {
        return Err(RangeError::TooLarge(e));
    }
    let mut out = Vec::new();
    while current.le(&end, range)? {
        out.push(current.text());
        current = current.next(range)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::gateway::runner::testing::{failed, Recording};
    use crate::gateway::runner::Output;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // test_ip_manager.py: it_expands_ip_range_correctly
    #[test]
    fn a_range_expands_into_its_addresses() {
        assert_eq!(
            expand_ip_range("192.0.2.1-192.0.2.3").unwrap(),
            ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
        );
        assert_eq!(
            expand_ip_range(" 192.0.2.254 - 192.0.3.1 ").unwrap(),
            ["192.0.2.254", "192.0.2.255", "192.0.3.0", "192.0.3.1"]
        );
        assert!(expand_ip_range("192.0.2.5-192.0.2.1").unwrap().is_empty());
        assert_eq!(
            expand_ip_range("2001:db8::fffe-2001:db8::1:0").unwrap(),
            ["2001:db8::fffe", "2001:db8::ffff", "2001:db8::1:0"]
        );
    }

    // it_handles_large_ip_range_with_limit, changed by #524: Python stopped after the 1,025th;
    // 1,024 is expanded whole, and one more is refused, never cut short
    #[test]
    fn a_range_over_1024_addresses_is_refused() {
        let all = expand_ip_range("10.0.0.0-10.0.3.255").unwrap();
        assert_eq!(all.len(), 1024);
        assert_eq!(all[1023], "10.0.3.255");
        assert!(matches!(
            expand_ip_range("10.0.0.0-10.0.4.0"),
            Err(RangeError::TooLarge(m)) if m.contains("covers 1025 addresses")
        ));
        assert!(matches!(
            expand_ip_range("10.0.0.0-10.0.255.255"),
            Err(RangeError::TooLarge(_))
        ));
    }

    /// #524: should a range over the cap reach the sets (the config refuses it first), the sets
    /// are not even flushed: a reload keeps the block list it had.
    #[test]
    fn a_range_over_the_cap_touches_nothing() {
        let rec = Recording::new(|_| Ok(Output::default()));
        let mut s = StaticIps::new(Box::new(rec.clone()));
        let r = s.setup_static_ips(
            &strings(&["192.0.2.1"]),
            &strings(&["198.51.100.0/24", "10.0.0.0-10.0.255.255"]),
        );
        assert!(matches!(r, Err(RangeError::TooLarge(_))));
        assert!(rec.lines().is_empty(), "{:?}", rec.lines());
    }

    // it_raises_error_on_mismatched_ip_versions
    #[test]
    fn what_python_raises_on_is_an_error() {
        assert!(matches!(
            expand_ip_range("192.0.2.1-2001:db8::1"),
            Err(RangeError::Value(_))
        ));
        assert!(matches!(
            expand_ip_range("192.0.2.1-nope"),
            Err(RangeError::Value(_))
        ));
        // past 255.255.255.255 Python goes on in IPv6 and cannot compare
        assert!(matches!(
            expand_ip_range("255.255.255.254-255.255.255.255"),
            Err(RangeError::Type(_))
        ));
        assert!(matches!(
            expand_ip_range(
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            ),
            Err(RangeError::Value(_))
        ));
    }

    #[test]
    fn a_scoped_end_is_not_reached_by_unscoped_addresses() {
        // ip_address(int + 1) drops the scope id, and IPv6 equality includes it
        assert_eq!(
            expand_ip_range("fe80::1%eth0-fe80::2%eth0").unwrap(),
            ["fe80::1%eth0"]
        );
    }

    // it_creates_ipsets, describe_the_sets_survive_being_in_use, it_sets_up_static_ips_with_*
    #[test]
    fn the_sets_are_flushed_created_and_filled() {
        let rec = Recording::new(|_| Ok(Output::default()));
        let mut s = StaticIps::new(Box::new(rec.clone()));
        assert_eq!(
            s.setup_static_ips(
                &strings(&["192.0.2.1", "198.51.100.0/24", "203.0.113.1-203.0.113.2"]),
                &strings(&["192.0.2.9"])
            ),
            Ok(true)
        );
        assert_eq!(
            rec.lines(),
            [
                "ipset flush allow_static_ips",
                "ipset flush block_static_ips",
                "ipset create -exist allow_static_ips hash:net family inet",
                "ipset create -exist block_static_ips hash:net family inet",
                "ipset add allow_static_ips 192.0.2.1",
                "ipset add allow_static_ips 198.51.100.0/24",
                "ipset add allow_static_ips 203.0.113.1",
                "ipset add allow_static_ips 203.0.113.2",
                "ipset add block_static_ips 192.0.2.9",
            ]
        );
    }

    // a_set_that_is_not_there_yet_is_still_created, it_ignores_already_exists_errors,
    // it_handles_ipset_command_failure, it_runs_ipset_command_successfully
    #[test]
    fn ipset_outcomes_are_read_as_python_reads_them() {
        let rec = Recording::new(|c| {
            Ok(match c[1].as_str() {
                "flush" => failed("Kernel error received: set not found"),
                _ => Output::default(),
            })
        });
        let mut s = StaticIps::new(Box::new(rec.clone()));
        assert!(s.create_ipsets());
        assert_eq!(rec.lines()[1], "ipset destroy allow_static_ips");

        for (stderr, ok) in [
            (
                "Set cannot be created: set with the same name already exists",
                true,
            ),
            ("The set with the given name does not exist", true),
            ("Kernel error", false),
        ] {
            let rec = Recording::new(move |_| Ok(failed(stderr)));
            assert_eq!(StaticIps::new(Box::new(rec)).ipset(&["add", "x", "y"]), ok);
        }
        let rec = Recording::new(|_| Err(RunError::NotFound));
        assert!(!StaticIps::new(Box::new(rec)).ipset(&["list"]));
    }

    #[test]
    fn a_failed_create_fails_and_adds_nothing() {
        let rec = Recording::new(|c| {
            Ok(if c[1] == "create" && c[3] == BLOCK_SET {
                failed("Kernel error")
            } else {
                Output::default()
            })
        });
        let mut s = StaticIps::new(Box::new(rec.clone()));
        assert_eq!(s.setup_static_ips(&strings(&["192.0.2.1"]), &[]), Ok(false));
        assert!(!rec.lines().iter().any(|l| l.contains(" add ")));
    }

    #[test]
    fn a_range_error_ends_it_after_the_adds_before() {
        let rec = Recording::new(|_| Ok(Output::default()));
        let mut s = StaticIps::new(Box::new(rec.clone()));
        let r = s.setup_static_ips(
            &strings(&["192.0.2.1", "192.0.2.1-2001:db8::1", "192.0.2.3"]),
            &[],
        );
        assert!(r.is_err());
        assert_eq!(
            rec.lines().last().unwrap(),
            "ipset add allow_static_ips 192.0.2.1"
        );
    }

    // it_cleans_up_ipsets
    #[test]
    fn cleanup_destroys_both_sets() {
        let rec = Recording::new(|_| Ok(Output::default()));
        StaticIps::new(Box::new(rec.clone())).cleanup();
        assert_eq!(
            rec.lines(),
            [
                "ipset destroy allow_static_ips",
                "ipset destroy block_static_ips"
            ]
        );
    }
}
