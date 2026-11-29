//! The DNS server's cache (`DNSCache` in `src/dns_server.py`): answers by name and type, each kept
//! for its TTL, with the hit and miss counts the Web UI shows.
//!
//! Time is passed in (the server's clock), so the harness and the tests can step it. Entries keep
//! the order they were first stored in, as a Python dict does: replacing one keeps its place, and
//! one dropped on expiry goes to the end when stored again. The refresh worker walks them in that
//! order.

use std::collections::HashMap;

use super::logdb::CacheStats;

#[derive(Debug, Clone, PartialEq)]
pub struct CacheEntry {
    /// The name as it was asked (case kept)
    pub domain: String,
    pub ips: Vec<String>,
    /// The TTL it was stored with; a hit answers with this, not with what is left
    pub ttl: u32,
    pub expiry: f64,
    /// `A` or `AAAA`
    pub query_type: String,
}

#[derive(Debug, Default)]
pub struct DnsCache {
    /// `domain:query_type` → (insertion order, entry)
    entries: HashMap<String, (u64, CacheEntry)>,
    next: u64,
    hits: u64,
    misses: u64,
}

fn key(domain: &str, query_type: &str) -> String {
    format!("{domain}:{query_type}")
}

impl DnsCache {
    pub fn new() -> DnsCache {
        DnsCache::default()
    }

    /// `get`: the entry, or None on a miss. An expired entry is dropped and counts as a miss.
    pub fn get(&mut self, domain: &str, query_type: &str, now: f64) -> Option<CacheEntry> {
        let k = key(domain, query_type);
        let Some((_, entry)) = self.entries.get(&k) else {
            self.misses += 1;
            return None;
        };
        if now >= entry.expiry {
            self.entries.remove(&k);
            self.misses += 1;
            return None;
        }
        self.hits += 1;
        Some(entry.clone())
    }

    /// `put`: stores (or replaces, in place) the entry for `domain` and `query_type`.
    pub fn put(&mut self, domain: &str, ips: Vec<String>, ttl: u32, query_type: &str, now: f64) {
        let entry = CacheEntry {
            domain: domain.to_string(),
            ips,
            ttl,
            expiry: now + f64::from(ttl),
            query_type: query_type.to_string(),
        };
        let k = key(domain, query_type);
        let order = match self.entries.get(&k) {
            Some((order, _)) => *order,
            None => {
                self.next += 1;
                self.next
            }
        };
        self.entries.insert(k, (order, entry));
    }

    fn in_order(&self) -> Vec<&CacheEntry> {
        let mut v: Vec<&(u64, CacheEntry)> = self.entries.values().collect();
        v.sort_by_key(|(order, _)| *order);
        v.into_iter().map(|(_, e)| e).collect()
    }

    /// `get_expired_entries`: the expired entries, removed.
    pub fn take_expired(&mut self, now: f64) -> Vec<CacheEntry> {
        let expired: Vec<CacheEntry> = self
            .in_order()
            .into_iter()
            .filter(|e| now >= e.expiry)
            .cloned()
            .collect();
        for e in &expired {
            self.entries.remove(&key(&e.domain, &e.query_type));
        }
        expired
    }

    /// `get_expiring_soon_entries`: the entries with more than nothing and at most `threshold`
    /// seconds left, kept in the cache.
    pub fn expiring_soon(&self, threshold: f64, now: f64) -> Vec<CacheEntry> {
        self.in_order()
            .into_iter()
            .filter(|e| {
                let left = e.expiry - now;
                0.0 < left && left <= threshold
            })
            .cloned()
            .collect()
    }

    /// `get_stats`. The size counts expired entries no lookup has dropped yet.
    pub fn stats(&self) -> CacheStats {
        let (hits, misses) = (self.hits as f64, self.misses as f64);
        let hit_rate = if self.hits + self.misses > 0 {
            round2(hits / (hits + misses) * 100.0)
        } else {
            0.0
        };
        CacheStats {
            size: self.entries.len() as i64,
            hits: self.hits as i64,
            misses: self.misses as i64,
            hit_rate,
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Python's `round(x, 2)`: the exact value rounded half to even, which is how Rust formats a
/// float to a precision.
fn round2(x: f64) -> f64 {
    format!("{x:.2}").parse().unwrap_or(x)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn ips(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    // test_dns_server.py describe_dns_cache, describe_dns_cache_entry
    #[test]
    fn stores_retrieves_and_expires() {
        let mut c = DnsCache::new();
        assert!(c.is_empty());
        assert_eq!(c.get("example.com", "A", 0.0), None);
        c.put("example.com", ips(&["1.2.3.4", "1.2.3.5"]), 300, "A", 100.0);
        c.put("example.com", ips(&["2001:db8::1"]), 300, "AAAA", 100.0);
        let e = c.get("example.com", "A", 150.0).unwrap();
        assert_eq!((e.ips.len(), e.ttl, e.expiry), (2, 300, 400.0));
        assert_eq!(
            c.get("example.com", "AAAA", 150.0).unwrap().ips,
            ["2001:db8::1"]
        );
        // the case of the name is part of the key
        assert_eq!(c.get("EXAMPLE.com", "A", 150.0), None);
        // expiry is reached at the second it is due, and drops the entry
        assert_eq!(c.get("example.com", "A", 400.0), None);
        assert_eq!(c.len(), 1);
        let s = c.stats();
        assert_eq!((s.size, s.hits, s.misses), (1, 2, 3));
        assert_eq!(s.hit_rate, 40.0);
        c.clear();
        assert_eq!(c.len(), 0);
        assert_eq!(DnsCache::new().stats().hit_rate, 0.0);
    }

    #[test]
    fn expiring_and_expired_entries_in_insertion_order() {
        let mut c = DnsCache::new();
        c.put("b.example", ips(&["1.1.1.1"]), 30, "A", 0.0);
        c.put("a.example", ips(&["1.1.1.2"]), 50, "A", 0.0);
        c.put("c.example", ips(&["1.1.1.3"]), 300, "A", 0.0);
        let soon: Vec<String> = c
            .expiring_soon(60.0, 10.0)
            .into_iter()
            .map(|e| e.domain)
            .collect();
        assert_eq!(soon, ["b.example", "a.example"]);
        // replacing keeps the place
        c.put("b.example", ips(&["9.9.9.9"]), 30, "A", 5.0);
        assert_eq!(c.expiring_soon(60.0, 10.0)[0].domain, "b.example");
        // nothing left is not "expiring soon"
        assert!(c
            .expiring_soon(60.0, 35.0)
            .iter()
            .all(|e| e.domain != "b.example"));
        let expired = c.take_expired(51.0);
        assert_eq!(expired.len(), 2);
        assert_eq!(c.len(), 1);
        // dropped and stored again: last
        c.put("b.example", ips(&["9.9.9.9"]), 30, "A", 290.0);
        let soon: Vec<String> = c
            .expiring_soon(60.0, 290.0)
            .into_iter()
            .map(|e| e.domain)
            .collect();
        assert_eq!(soon, ["c.example", "b.example"]);
    }

    #[test]
    fn hit_rate_rounds_as_python_does() {
        assert_eq!(round2(100.0 / 3.0), 33.33);
        assert_eq!(round2(200.0 / 3.0), 66.67);
        // 1/800 * 100 is exactly 0.125: half to even
        assert_eq!(round2(1.0 / 800.0 * 100.0), 0.12);
    }
}
