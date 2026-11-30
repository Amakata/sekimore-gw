//! `ipaddress.ip_address` and `ipaddress.ip_network(…, strict=False)` as the `allow_ips` /
//! `block_ips` validator uses them: only whether a string is accepted.

use std::net::Ipv6Addr;

/// `IPv4Address(s)`: four dot-separated decimal octets, ASCII digits only, at most three digits,
/// no leading zero, each at most 255.
fn v4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = 0u32;
    for p in parts {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        let n: u32 = p.parse().ok()?;
        if n > 255 {
            return None;
        }
        out = out << 8 | n;
    }
    Some(out)
}

/// `IPv6Address(s)`, including the scope id (`fe80::1%eth0`) Python has taken since 3.9.
fn v6(s: &str) -> bool {
    let addr = match s.split_once('%') {
        Some((a, scope)) if !scope.is_empty() && !scope.contains('%') => a,
        Some(_) => return false,
        None => s,
    };
    addr.parse::<Ipv6Addr>().is_ok()
}

/// What `ipaddress.ip_address(s)` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    V4(u32),
    /// The address, and the scope id written after `%`
    V6(u128, Option<String>),
}

/// `ipaddress.ip_address(s)`, or None where it raises.
pub fn parse_address(s: &str) -> Option<Address> {
    if let Some(a) = v4(s) {
        return Some(Address::V4(a));
    }
    if !v6(s) {
        return None;
    }
    let (addr, scope) = match s.split_once('%') {
        Some((a, scope)) => (a, Some(scope.to_string())),
        None => (s, None),
    };
    let a: Ipv6Addr = addr.parse().ok()?;
    Some(Address::V6(u128::from(a), scope))
}

/// `ipaddress.ip_address(s)` does not raise.
pub fn is_address(s: &str) -> bool {
    v4(s).is_some() || v6(s)
}

/// `ipaddress.ip_network(s, strict=False)` does not raise. The prefix is a decimal length, or for
/// IPv4 also a netmask (`255.255.0.0`) or a hostmask (`0.0.255.255`).
pub fn is_network(s: &str) -> bool {
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() > 2 {
        return false;
    }
    let (addr, prefix) = (parts[0], parts.get(1).copied());
    if v4(addr).is_some() {
        return match prefix {
            None => true,
            Some(p) => prefix_len(p, 32) || v4(p).is_some_and(is_mask),
        };
    }
    if v6(addr) {
        return match prefix {
            None => true,
            Some(p) => prefix_len(p, 128),
        };
    }
    false
}

/// What `ipaddress.ip_network(s, strict=False)` returns, for asking what it contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    pub v6: bool,
    /// The network address, host bits cleared (IPv4 in the low 32 bits)
    pub bits: u128,
    pub prefix: u32,
}

impl Network {
    /// `addr in net`: the same version, and the address under the netmask is the network. A
    /// scope id plays no part.
    pub fn contains(&self, addr: &Address) -> bool {
        match (self.v6, addr) {
            (false, Address::V4(a)) => u128::from(*a) & mask(self.prefix, 32) == self.bits,
            (true, Address::V6(a, _)) => *a & mask(self.prefix, 128) == self.bits,
            _ => false,
        }
    }
}

/// The netmask of `prefix` bits (at most `width`) in a `width`-bit address.
fn mask(prefix: u32, width: u32) -> u128 {
    if prefix == 0 {
        return 0;
    }
    let all = if width == 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    let host = width - prefix.min(width);
    all & !((1u128 << host) - 1)
}

/// `_prefix_from_ip_int`: the prefix of a netmask (ones, then zeros), or None.
fn netmask_prefix(m: u32) -> Option<u32> {
    let zeros = m.trailing_zeros();
    let prefix = 32 - zeros;
    (m.checked_shr(zeros).unwrap_or(0).count_ones() == prefix && m.leading_ones() == prefix)
        .then_some(prefix)
}

/// `ipaddress.ip_network(s, strict=False)`, or None where it raises: IPv4 first, then IPv6. An
/// IPv4 prefix is a decimal length, a netmask, or a hostmask (tried in that order); an IPv6 one
/// only a decimal length. The scope id of an IPv6 address is accepted and plays no part.
pub fn parse_network(s: &str) -> Option<Network> {
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() > 2 {
        return None;
    }
    let (addr, prefix) = (parts[0], parts.get(1).copied());
    if let Some(a) = v4(addr) {
        let len = match prefix {
            None => 32,
            Some(p) if prefix_len(p, 32) => p.parse::<u32>().ok()?,
            // a netmask, else a hostmask (`_prefix_from_ip_string`)
            Some(p) => {
                let m = v4(p)?;
                netmask_prefix(m).or_else(|| netmask_prefix(!m))?
            }
        };
        return Some(Network {
            v6: false,
            bits: u128::from(a) & mask(len, 32),
            prefix: len,
        });
    }
    if let Some(Address::V6(a, _)) = parse_address(addr) {
        let len = match prefix {
            None => 128,
            Some(p) if prefix_len(p, 128) => p.parse::<u32>().ok()?,
            Some(_) => return None,
        };
        return Some(Network {
            v6: true,
            bits: a & mask(len, 128),
            prefix: len,
        });
    }
    None
}

/// `ipaddress.ip_network(s)` (`strict=True`): as [`parse_network`], and None when the address has
/// bits set past the prefix.
pub fn parse_network_strict(s: &str) -> Option<Network> {
    let net = parse_network(s)?;
    let addr = s.split('/').next().and_then(parse_address)?;
    let bits = match addr {
        Address::V4(a) => u128::from(a),
        Address::V6(a, _) => a,
    };
    (bits == net.bits).then_some(net)
}

/// The most addresses an `allow_ips` / `block_ips` range (`a-b`) may cover (#524). A range is
/// expanded into single addresses for the static sets; one that covers more is refused when the
/// configuration is read, never cut short. A CIDR is not expanded and has no cap.
pub const RANGE_CAP: u128 = 1024;

/// Why a range is refused: it covers more than [`RANGE_CAP`] addresses. None for a range within
/// the cap, a reversed range (it covers nothing), and what is not a range of two addresses of one
/// family (the config's other checks and the expansion answer for those).
///
/// The count is the span from the start to the end, both included. A scope id plays no part: the
/// expansion can stop one short of a scoped end, so a scoped range may be refused one address
/// before its expansion would reach the cap — the safe side.
pub fn oversized_range(range: &str) -> Option<String> {
    let (start, end) = range.split_once('-')?;
    let (start, end, width) = match (
        parse_address(super::py::strip(start))?,
        parse_address(super::py::strip(end))?,
    ) {
        (Address::V4(a), Address::V4(b)) => (u128::from(a), u128::from(b), 32),
        (Address::V6(a, _), Address::V6(b, _)) => (a, b, 128),
        _ => return None,
    };
    // `end - start` is the count less one; it is at most u128::MAX, the count can be 2^128
    let last = end.checked_sub(start)?;
    if last < RANGE_CAP {
        return None;
    }
    let count = match last.checked_add(1) {
        Some(n) => n.to_string(),
        None => "340282366920938463463374607431768211456".to_string(),
    };
    let blocks = cidr_cover(start, end, width);
    let text = |&(bits, prefix): &(u128, u32)| {
        let addr = if width == 32 {
            std::net::Ipv4Addr::from(bits as u32).to_string()
        } else {
            Ipv6Addr::from(bits).to_string()
        };
        format!("{addr}/{prefix}")
    };
    const LISTED: usize = 8;
    let fix = match blocks.as_slice() {
        [one] => format!("as a CIDR, which is not expanded: {}", text(one)),
        few if few.len() <= LISTED => format!(
            "as several CIDRs, which are not expanded: {}",
            few.iter().map(text).collect::<Vec<_>>().join(", ")
        ),
        many => format!(
            "as several CIDRs, which are not expanded: the {} that cover it exactly begin {}, …",
            many.len(),
            many.iter().take(3).map(text).collect::<Vec<_>>().join(", ")
        ),
    };
    Some(format!(
        "IP range too large: {range} covers {count} addresses, more than the {RANGE_CAP} a range \
         may expand to. Write it {fix}"
    ))
}

/// The fewest CIDR blocks that cover `start..=end` exactly, in order, as (network, prefix) in a
/// `width`-bit address space.
fn cidr_cover(mut start: u128, end: u128, width: u32) -> Vec<(u128, u32)> {
    let mut out = Vec::new();
    loop {
        // the largest block aligned at `start` (host bits: `k`) that stays within `end`
        let left = end - start; // the addresses after `start`
        let block_last = |k: u32| {
            if k >= 128 {
                u128::MAX
            } else {
                (1u128 << k) - 1
            }
        };
        let mut k = start.trailing_zeros().min(width);
        while k > 0 && block_last(k) > left {
            k -= 1;
        }
        out.push((start, width - k));
        if block_last(k) >= left {
            return out;
        }
        start += block_last(k) + 1;
    }
}

/// A decimal prefix length: ASCII digits (leading zeros allowed), at most `max`.
fn prefix_len(p: &str, max: u32) -> bool {
    !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
        && p.parse::<u32>().is_ok_and(|n| n <= max)
}

/// A netmask (ones then zeros) or a hostmask (zeros then ones).
fn is_mask(m: u32) -> bool {
    let contiguous = |x: u32| x.leading_ones() + x.trailing_zeros() == 32 || x == 0;
    contiguous(m) || contiguous(!m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert!(is_address("192.168.1.1"));
        assert!(is_address("::1"));
        assert!(is_address("fe80::1%eth0"));
        assert!(is_address("::ffff:1.2.3.4"));
        assert!(!is_address("01.2.3.4"));
        assert!(!is_address("1.2.3"));
        assert!(!is_address("256.1.1.1"));
        assert!(!is_address(" 1.2.3.4"));
        assert!(!is_address("fe80::1%"));
        assert!(!is_address("not.an.ip.address"));
    }

    #[test]
    fn network_values() {
        let n = parse_network("10.1.2.3/8").unwrap();
        assert_eq!((n.v6, n.bits, n.prefix), (false, 0x0a00_0000, 8));
        assert_eq!(parse_network("10.0.0.0/255.0.0.0").unwrap().prefix, 8);
        assert_eq!(parse_network("10.0.0.0/0.0.255.255").unwrap().prefix, 16);
        assert_eq!(parse_network("0.0.0.0/0.0.0.0").unwrap().prefix, 0);
        assert_eq!(parse_network("1.2.3.4").unwrap().prefix, 32);
        assert!(parse_network("10.0.0.0/255.0.255.0").is_none());
        assert!(parse_network("fe80::/255.0.0.0").is_none());
        let v6 = parse_network("fe80::1%eth0/10").unwrap();
        assert_eq!((v6.v6, v6.prefix), (true, 10));
        assert!(v6.contains(&parse_address("fe80::2").unwrap()));
        assert!(!v6.contains(&parse_address("fec0::2").unwrap()));
        assert!(!v6.contains(&parse_address("10.0.0.1").unwrap()));
        assert!(parse_network_strict("10.1.0.0/16").is_some());
        assert!(parse_network_strict("10.1.2.0/16").is_none());
        assert!(parse_network_strict("garbage").is_none());
        let all6 = parse_network("::/0").unwrap();
        assert!(all6.contains(&parse_address("2001:db8::1").unwrap()));
        let host = parse_network("192.0.2.7/32").unwrap();
        assert!(host.contains(&parse_address("192.0.2.7").unwrap()));
        assert!(!host.contains(&parse_address("192.0.2.8").unwrap()));
        // every string is_network accepts parses, and only those
        for s in [
            "192.168.1.0/24",
            "10.0.0.0/08",
            "fc00::/7",
            "192.168.1.0/999",
            "1.2.3.4/8/8",
            "",
            "x",
            "::ffff:1.2.3.4/120",
        ] {
            assert_eq!(parse_network(s).is_some(), is_network(s), "{s}");
        }
    }

    // #524: the cap means what it says, and the message names the count, the cap and the fix
    #[test]
    fn a_range_over_the_cap_is_refused_with_the_cidrs_that_cover_it() {
        assert_eq!(oversized_range("192.0.2.0-192.0.5.255"), None); // 1,024
        assert_eq!(oversized_range("192.0.2.9-192.0.2.1"), None);
        assert_eq!(oversized_range("192.0.2.1-2001:db8::1"), None);
        assert_eq!(oversized_range("192.0.2.1"), None);
        assert_eq!(
            oversized_range("10.0.0.0-10.0.255.255").unwrap(),
            "IP range too large: 10.0.0.0-10.0.255.255 covers 65536 addresses, more than the 1024 \
             a range may expand to. Write it as a CIDR, which is not expanded: 10.0.0.0/16"
        );
        // 1,025
        assert!(oversized_range("192.0.2.0-192.0.6.0").unwrap().ends_with(
            "as several CIDRs, which are not expanded: 192.0.2.0/23, 192.0.4.0/23, 192.0.6.0/32"
        ));
        assert!(oversized_range(" 10.0.0.1 - 10.0.255.254 ")
            .unwrap()
            .contains("covers 65534 addresses"));
        assert!(oversized_range("10.0.0.1-10.0.255.254").unwrap().ends_with(
            "the 30 that cover it exactly begin 10.0.0.1/32, 10.0.0.2/31, 10.0.0.4/30, …"
        ));
        assert!(
            oversized_range("::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
                .unwrap()
                .contains("covers 340282366920938463463374607431768211456 addresses")
                && oversized_range("::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
                    .unwrap()
                    .ends_with("a CIDR, which is not expanded: ::/0")
        );
        assert!(oversized_range("2001:db8::-2001:db8::ffff")
            .unwrap()
            .ends_with("2001:db8::/112"));
    }

    #[test]
    fn the_cover_is_exact_and_fewest() {
        assert_eq!(cidr_cover(0, u128::from(u32::MAX), 32), [(0, 0)]);
        assert_eq!(cidr_cover(5, 5, 32), [(5, 32)]);
        assert_eq!(cidr_cover(1, 6, 32), [(1, 32), (2, 31), (4, 31), (6, 32)]);
        assert_eq!(cidr_cover(0, u128::MAX, 128), [(0, 0)]);
        assert_eq!(cidr_cover(u128::MAX, u128::MAX, 128), [(u128::MAX, 128)]);
    }

    #[test]
    fn networks() {
        assert!(is_network("192.168.1.0/24"));
        assert!(is_network("192.168.1.5/24"));
        assert!(is_network("10.0.0.0/255.0.0.0"));
        assert!(is_network("10.0.0.0/0.255.255.255"));
        assert!(is_network("10.0.0.0/08"));
        assert!(is_network("fc00::/7"));
        assert!(!is_network("192.168.1.0/999"));
        assert!(!is_network("192.168.1.0/"));
        assert!(!is_network("10.0.0.0/255.0.255.0"));
        assert!(!is_network("fc00::/129"));
        assert!(!is_network("1.2.3.4/8/8"));
    }
}
