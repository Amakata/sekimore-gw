#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::keys::*;
use crate::settings::{self, DomainHandler, Network, Proxy, RelayListen, Settings};

fn parse(text: &str) -> Settings {
    settings::parse(text, &|_| None).unwrap()
}

/// Every field of `Settings` is in exactly one of the two lists, and every listed key is a field.
/// The destructuring names every field: a field added to `Settings` (or `Proxy`, `Network`) does
/// not compile here until it is put in a list.
#[test]
fn every_field_is_in_exactly_one_list() {
    let s = parse("");
    let Settings {
        name: _,
        description: _,
        allow_domains: _,
        block_domains: _,
        ignore_domains: _,
        allow_ips: _,
        block_ips: _,
        resolve_deny_cidrs: _,
        resolve_allow_cidrs: _,
        proxy,
        network,
        database_path: _,
        relay_fingerprint: _,
        reload: _,
        domain_handlers: _,
        relay: _,
        ui: _,
    } = s;
    let Proxy {
        enabled: _,
        port: _,
        cache_enabled: _,
        cache_size_mb: _,
        upstream_proxy: _,
        upstream_proxy_tls: _,
        upstream_proxy_username: _,
        upstream_proxy_password: _,
        direct_egress: _,
        no_proxy: _,
    } = proxy;
    let Network {
        lan_subnets: _,
        allowed_ports: _,
        host_enforcement: _,
    } = network;
    let _: Option<(DomainHandler, RelayListen)> = None;
    let fields = [
        "name",
        "description",
        "allow_domains",
        "block_domains",
        "ignore_domains",
        "allow_ips",
        "block_ips",
        "resolve_deny_cidrs",
        "resolve_allow_cidrs",
        "proxy.enabled",
        "proxy.port",
        "proxy.cache_enabled",
        "proxy.cache_size_mb",
        "proxy.upstream_proxy",
        "proxy.upstream_proxy_tls",
        "proxy.upstream_proxy_username",
        "proxy.upstream_proxy_password",
        "proxy.direct_egress",
        "proxy.no_proxy",
        "network.lan_subnets",
        "network.allowed_ports",
        "network.host_enforcement",
        "database_path",
        "relay_fingerprint",
        "reload",
        "domain_handlers",
        "relay",
        "ui",
    ];
    for f in fields {
        let applies = RELOAD_APPLIES.contains(&f);
        let restart = RELOAD_NEEDS_RESTART.contains(&f);
        assert!(
            applies != restart,
            "{f}: applies={applies} restart={restart}"
        );
    }
    for k in RELOAD_APPLIES.iter().chain(RELOAD_NEEDS_RESTART) {
        assert!(fields.contains(k), "{k} is not a field");
    }
    assert_eq!(
        RELOAD_APPLIES.len() + RELOAD_NEEDS_RESTART.len(),
        fields.len()
    );
}

const BASE: &str = "allow_domains: [example.com]\nproxy:\n  enabled: true\n  upstream_proxy: proxy.example.net:3128\n  cache_size_mb: 100\n";

#[test]
fn a_changed_restart_key_keeps_its_old_value_and_is_named() {
    let old = parse(BASE);
    let read = parse(
        "allow_domains: [example.com, example.org]\nproxy:\n  enabled: true\n  upstream_proxy: proxy.example.net:3128\n  cache_size_mb: 200\n  direct_egress: deny\nnetwork:\n  host_enforcement: false\ndatabase_path: /tmp/other.db\nreload: 30m\n",
    );
    let (kept, named) = keep_restart_values(&old, read);
    assert_eq!(
        named,
        [
            "proxy.cache_size_mb",
            "network.host_enforcement",
            "database_path",
            "reload"
        ]
    );
    assert_eq!(kept.proxy.cache_size_mb, 100);
    assert!(kept.network.host_enforcement);
    assert_eq!(kept.database_path, old.database_path);
    assert_eq!(kept.reload, "auto");
    // applied keys are applied
    assert_eq!(kept.allow_domains, ["example.com", "example.org"]);
    assert!(kept.proxy.direct_egress_denied());
    assert!(!relay_settings_changed(&old, &kept));
}

#[test]
fn an_unchanged_file_names_nothing() {
    let old = parse(BASE);
    let (kept, named) = keep_restart_values(&old, parse(BASE));
    assert!(named.is_empty());
    assert_eq!(kept, old);
}

#[test]
fn a_relay_change_the_model_does_not_see_is_named_relay() {
    let relay = |repo: &str| {
        format!(
            "allow_domains: [github.com]\ndomain_handlers:\n  github.com: {{handler: github}}\nrelay:\n  project:\n    name: p\n    repos:\n      - {{name: {repo}}}\n"
        )
    };
    let old = parse(&relay("example/one"));
    let (_, named) = keep_restart_values(&old, parse(&relay("example/two")));
    assert_eq!(named, ["relay"]);
    // a handler change is named as such, not twice
    let other = "allow_domains: [github.com]\ndomain_handlers:\n  github.com: {handler: deny}\nrelay:\n  project:\n    name: p\n    repos:\n      - {name: example/one}\n";
    let (kept, named) = keep_restart_values(&old, parse(other));
    assert_eq!(named, ["domain_handlers"]);
    assert_eq!(kept.domain_handlers, old.domain_handlers);
    assert_eq!(kept.relay_fingerprint, old.relay_fingerprint);
}

#[test]
fn reordered_handlers_are_not_a_change() {
    let a = "allow_domains: [a.example.com, b.example.com]\ndomain_handlers:\n  a.example.com: {handler: deny}\n  b.example.com: {handler: splice}\n";
    let b = "allow_domains: [a.example.com, b.example.com]\ndomain_handlers:\n  b.example.com: {handler: splice}\n  a.example.com: {handler: deny}\n";
    let old = parse(a);
    let (_, named) = keep_restart_values(&old, parse(b));
    assert!(named.is_empty(), "{named:?}");
}

#[test]
fn squid_is_given_what_either_side_relays() {
    let old = parse("allow_domains: [github.com, example.com]\ndomain_handlers:\n  github.com: {handler: github}\nrelay:\n  project: {name: p, repos: []}\n");
    let new = parse("allow_domains: [github.com, example.com, .example.org]\n");
    let (allowed, denied) = squid_lists(&old, &new);
    assert_eq!(denied, ["github.com"]);
    assert_eq!(allowed, ["example.com", ".example.org"]);
}
