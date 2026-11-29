//! Whether a resolved address may be reached (`src/resolved_ips.py`, #178): an allowed name is
//! not an allowed destination. The DNS server drops what this refuses before anything else sees
//! an answer, so a refused address is never answered, cached or admitted.
//!
//! The addresses are the text the resolver gave (`str(addr[4][0])` in Python), read with
//! `ipaddress.ip_address`; the ranges are read with `ipaddress.ip_network(…, strict=False)`
//! (`crate::settings::ip`).

use crate::settings::ip::{parse_address, parse_network, Address, Network};
use crate::settings::py;

/// The ranges an answer is judged against: `allow` wins over `deny`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressFilter {
    deny: Vec<Network>,
    allow: Vec<Network>,
}

/// `_networks`: each entry stripped, blanks skipped, and an entry `ip_network` refuses dropped —
/// a malformed entry must not quietly widen what is allowed, and config validation reports it.
fn networks(cidrs: &[String]) -> Vec<Network> {
    cidrs
        .iter()
        .map(|c| py::strip(c))
        .filter(|t| !t.is_empty())
        .filter_map(parse_network)
        .collect()
}

impl AddressFilter {
    pub fn new(deny_cidrs: &[String], allow_cidrs: &[String]) -> AddressFilter {
        AddressFilter {
            deny: networks(deny_cidrs),
            allow: networks(allow_cidrs),
        }
    }

    /// `is_denied_address`. An address that cannot be read is denied. `::ffff:a.b.c.d` is judged
    /// as the IPv4 address inside.
    pub fn is_denied(&self, ip: &str) -> bool {
        let Some(addr) = parse_address(py::strip(ip)) else {
            return true;
        };
        let addr = match addr {
            Address::V6(a, _) if a >> 32 == 0xFFFF => Address::V4(a as u32),
            a => a,
        };
        if self.allow.iter().any(|n| n.contains(&addr)) {
            return false;
        }
        self.deny.iter().any(|n| n.contains(&addr))
    }

    /// `filter_addresses`: the addresses that may be reached, and the ones refused, each in the
    /// order given.
    pub fn filter(&self, ips: Vec<String>) -> (Vec<String>, Vec<String>) {
        ips.into_iter().partition(|ip| !self.is_denied(ip))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::settings::DEFAULT_DENY_CIDRS;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn shipped() -> AddressFilter {
        AddressFilter::new(&strings(DEFAULT_DENY_CIDRS), &[])
    }

    // test_resolved_ips.py describe_denied_destinations
    #[test]
    fn refuses_the_shipped_ranges_and_allows_public_addresses() {
        let f = shipped();
        for ip in [
            "169.254.169.254",
            "169.254.0.1",
            "127.0.0.1",
            "127.255.255.255",
            "0.0.0.0",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
        ] {
            assert!(f.is_denied(ip), "{ip}");
        }
        for ip in [
            "93.184.216.34",
            "140.82.114.4",
            "8.8.8.8",
            "2606:4700::1111",
            // just outside each range
            "169.253.255.255",
            "169.255.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "100.63.255.255",
            "100.128.0.0",
        ] {
            assert!(!f.is_denied(ip), "{ip}");
        }
    }

    // describe_shapes_that_would_walk_past_the_check
    #[test]
    fn judges_shapes_by_what_they_reach() {
        let f = shipped();
        assert!(f.is_denied("::ffff:169.254.169.254"));
        assert!(f.is_denied("::ffff:10.0.0.1"));
        assert!(!f.is_denied("::ffff:140.82.114.4"));
        for ip in ["::1", "fe80::1", "fe80::1%eth0", "fc00::1", "fd12:3456::1"] {
            assert!(f.is_denied(ip), "{ip}");
        }
        for ip in ["", "not-an-ip", "999.1.1.1", "1.2.3", "01.2.3.4"] {
            assert!(f.is_denied(ip), "{ip}");
        }
        // stripped first, as Python strips
        assert!(!f.is_denied(" 93.184.216.34 "));
    }

    // describe_exceptions
    #[test]
    fn an_exception_wins_but_opens_nothing_else() {
        let f = AddressFilter::new(&strings(DEFAULT_DENY_CIDRS), &strings(&["10.20.0.0/16"]));
        assert!(!f.is_denied("10.20.1.2"));
        assert!(f.is_denied("10.21.0.1"));
        assert!(f.is_denied("169.254.169.254"));
        // a malformed entry is dropped, not read as "everything"
        let g = AddressFilter::new(
            &strings(&["10.0.0.0/8", "garbage", "  ", "10.0.0.0/33"]),
            &strings(&["not-a-range", ""]),
        );
        assert!(g.is_denied("10.1.1.1"));
        assert!(!g.is_denied("93.184.216.34"));
        // the IPv4 exception covers the mapped shape too
        assert!(!f.is_denied("::ffff:10.20.1.2"));
    }

    // describe_filter_addresses
    #[test]
    fn filter_keeps_the_good_and_reports_the_refused_in_order() {
        let f = shipped();
        let (kept, refused) = f.filter(strings(&[
            "93.184.216.34",
            "169.254.169.254",
            "140.82.114.4",
            "10.0.0.1",
        ]));
        assert_eq!(kept, ["93.184.216.34", "140.82.114.4"]);
        assert_eq!(refused, ["169.254.169.254", "10.0.0.1"]);
        let (kept, refused) = f.filter(strings(&["10.0.0.1", "127.0.0.1"]));
        assert!(kept.is_empty());
        assert_eq!(refused.len(), 2);
        let (kept, refused) = f.filter(strings(&["8.8.8.8"]));
        assert_eq!((kept.len(), refused.len()), (1, 0));
        // with no ranges at all nothing is refused
        let none = AddressFilter::new(&[], &[]);
        assert!(!none.is_denied("10.0.0.1"));
    }
}
