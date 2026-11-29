//! What a reload does with each key of `config.yml` (#530): `RELOAD_APPLIES` and
//! `RELOAD_NEEDS_RESTART` of `src/orchestrator.py`, and `_keep_restart_values`.
//!
//! Every field of [`Settings`] is in exactly one of the two lists — a section either whole or key
//! by key — and [`tests::every_field_is_in_exactly_one_list`] holds them to the struct by
//! destructuring it with every field named: a field added later does not compile until someone
//! puts it in a list. Python's `dns` section has no keys and no Rust field; it is not listed.

use crate::settings::{py, Settings};

/// Applied by a reload: handed to the part that enforces it, or read from `config.yml` by whoever
/// needs it each time.
pub const RELOAD_APPLIES: &[&str] = &[
    "name",                // read from config.yml by the Web UI
    "description",         // likewise
    "allow_domains",       // DNS, Squid, and the withdrawal of what DNS no longer admits
    "block_domains",       // likewise
    "ignore_domains",      // DNS, and the withdrawal
    "allow_ips",           // the static ipsets, refilled
    "block_ips",           // likewise
    "resolve_deny_cidrs",  // DNS's address filter, Squid's destination ACLs, the withdrawal
    "resolve_allow_cidrs", // likewise
    "proxy.direct_egress", // DNS, and the withdrawal of everything admitted on a switch to deny
    "proxy.no_proxy",      // read from config.yml by /api/proxy-env
    "ui",                  // read from config.yml by the Web UI
];

/// Needs a restart: decided once, when the part that uses it is built or started. A reload that
/// sees one changed logs it by name and keeps the old value everywhere.
pub const RELOAD_NEEDS_RESTART: &[&str] = &[
    "proxy.enabled",
    "proxy.port",
    "proxy.cache_enabled",
    "proxy.cache_size_mb",
    "proxy.upstream_proxy",
    "proxy.upstream_proxy_tls",
    "proxy.upstream_proxy_username",
    "proxy.upstream_proxy_password",
    "network.lan_subnets",
    "network.allowed_ports",
    "network.host_enforcement",
    "database_path",
    "reload",
    "domain_handlers",
    "relay",
    "relay_fingerprint",
];

/// Whether the value at `path` differs between `old` and `new` (`_config_value(old, p) !=
/// _config_value(new, p)`). `domain_handlers` is a dict in Python: its order does not count.
fn differs(old: &Settings, new: &Settings, path: &str) -> bool {
    let (o, n) = (old, new);
    match path {
        "proxy.enabled" => o.proxy.enabled != n.proxy.enabled,
        "proxy.port" => o.proxy.port != n.proxy.port,
        "proxy.cache_enabled" => o.proxy.cache_enabled != n.proxy.cache_enabled,
        "proxy.cache_size_mb" => o.proxy.cache_size_mb != n.proxy.cache_size_mb,
        "proxy.upstream_proxy" => o.proxy.upstream_proxy != n.proxy.upstream_proxy,
        "proxy.upstream_proxy_tls" => o.proxy.upstream_proxy_tls != n.proxy.upstream_proxy_tls,
        "proxy.upstream_proxy_username" => {
            o.proxy.upstream_proxy_username != n.proxy.upstream_proxy_username
        }
        "proxy.upstream_proxy_password" => {
            o.proxy.upstream_proxy_password != n.proxy.upstream_proxy_password
        }
        "network.lan_subnets" => o.network.lan_subnets != n.network.lan_subnets,
        "network.allowed_ports" => o.network.allowed_ports != n.network.allowed_ports,
        "network.host_enforcement" => o.network.host_enforcement != n.network.host_enforcement,
        "database_path" => o.database_path != n.database_path,
        "reload" => o.reload != n.reload,
        "domain_handlers" => {
            let sorted = |s: &Settings| {
                let mut v = s.domain_handlers.clone();
                v.sort_by(|a, b| a.0.cmp(&b.0));
                v
            };
            sorted(o) != sorted(n)
        }
        "relay" => o.relay != n.relay,
        "relay_fingerprint" => o.relay_fingerprint != n.relay_fingerprint,
        _ => false,
    }
}

/// `_changed_restart_keys`: the needs-a-restart keys whose values differ, in the list's order.
pub fn changed_restart_keys(old: &Settings, new: &Settings) -> Vec<&'static str> {
    RELOAD_NEEDS_RESTART
        .iter()
        .copied()
        .filter(|p| differs(old, new, p))
        .collect()
}

/// `_restart_needed_changes`: the same keys as the log names them. `relay_fingerprint` is named
/// as `relay`, and only when neither `relay` nor `domain_handlers` differs through the model.
pub fn restart_needed_changes(old: &Settings, new: &Settings) -> Vec<&'static str> {
    let mut changed = changed_restart_keys(old, new);
    if let Some(i) = changed.iter().position(|k| *k == "relay_fingerprint") {
        changed.remove(i);
        if !changed.contains(&"relay") && !changed.contains(&"domain_handlers") {
            changed.push("relay");
        }
    }
    changed
}

/// `_relay_settings_changed`: whether a needs-a-restart key differs.
pub fn relay_settings_changed(old: &Settings, new: &Settings) -> bool {
    !changed_restart_keys(old, new).is_empty()
}

/// `_keep_restart_values`: `new` with every needs-a-restart key put back to its value in `old`,
/// and the changed keys as the log names them.
pub fn keep_restart_values(old: &Settings, mut new: Settings) -> (Settings, Vec<&'static str>) {
    let changed = changed_restart_keys(old, &new);
    if changed.is_empty() {
        return (new, Vec::new());
    }
    let named = restart_needed_changes(old, &new);
    for path in &changed {
        match *path {
            "proxy.enabled" => new.proxy.enabled = old.proxy.enabled,
            "proxy.port" => new.proxy.port = old.proxy.port,
            "proxy.cache_enabled" => new.proxy.cache_enabled = old.proxy.cache_enabled,
            "proxy.cache_size_mb" => new.proxy.cache_size_mb = old.proxy.cache_size_mb,
            "proxy.upstream_proxy" => new.proxy.upstream_proxy = old.proxy.upstream_proxy.clone(),
            "proxy.upstream_proxy_tls" => {
                new.proxy.upstream_proxy_tls = old.proxy.upstream_proxy_tls
            }
            "proxy.upstream_proxy_username" => {
                new.proxy.upstream_proxy_username = old.proxy.upstream_proxy_username.clone()
            }
            "proxy.upstream_proxy_password" => {
                new.proxy.upstream_proxy_password = old.proxy.upstream_proxy_password.clone()
            }
            "network.lan_subnets" => new.network.lan_subnets = old.network.lan_subnets.clone(),
            "network.allowed_ports" => {
                new.network.allowed_ports = old.network.allowed_ports.clone()
            }
            "network.host_enforcement" => {
                new.network.host_enforcement = old.network.host_enforcement
            }
            "database_path" => new.database_path = old.database_path.clone(),
            "reload" => new.reload = old.reload.clone(),
            "domain_handlers" => new.domain_handlers = old.domain_handlers.clone(),
            "relay" => new.relay = old.relay.clone(),
            "relay_fingerprint" => new.relay_fingerprint = old.relay_fingerprint.clone(),
            _ => {}
        }
    }
    (new, named)
}

/// What Squid is given on a reload: the names either side relays (the relay may still run on the
/// old `domain_handlers`), sorted, and `allow_domains` without them.
pub fn squid_lists(old: &Settings, new: &Settings) -> (Vec<String>, Vec<String>) {
    let mut denied: Vec<String> = old.proxy_denied_domains();
    for d in new.proxy_denied_domains() {
        if !denied.contains(&d) {
            denied.push(d);
        }
    }
    denied.sort();
    denied.dedup();
    let allowed = new
        .allow_domains
        .iter()
        .filter(|d| {
            let n = py::lower(d);
            !denied.iter().any(|x| x == py::rstrip_dots(&n))
        })
        .cloned()
        .collect();
    (allowed, denied)
}
