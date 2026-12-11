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

/// Every needs-a-restart key is seen when it alone changes: the reload names it (a handler's
/// `ssh_port` as `domain_handlers`, a relay change the model does not see as `relay`) and keeps
/// the old value. One case per key in `RELOAD_NEEDS_RESTART`, so a key `differs` or
/// `keep_restart_values` has no arm for fails here.
/// (was test_orchestrator.py: describe_changing_the_proxy_needs_a_restart::turning_the_proxy_on_counts,
/// ::turning_it_off_counts_too, ::changing_the_upstream_proxy_counts,
/// describe_a_reload_applies_every_key_or_says_it_cannot::a_key_that_needs_a_restart_is_named_and_kept_everywhere,
/// describe_relay_settings_change_detection::it_detects_ssh_port_changes)
#[test]
fn every_restart_key_is_detected_named_and_kept() {
    const DEFAULTS: &[(&str, &str)] = &[
        ("enabled", "true"),
        ("port", "3128"),
        ("cache_enabled", "true"),
        ("cache_size_mb", "100"),
        ("upstream_proxy", "proxy.example.net:3128"),
        ("upstream_proxy_tls", "false"),
        ("upstream_proxy_username", "alice"),
        ("upstream_proxy_password", "secret"),
        ("lan_subnets", "['10.0.0.0/8']"),
        ("allowed_ports", "[443]"),
        ("host_enforcement", "true"),
        ("database_path", "/data/gw.db"),
        ("reload", "auto"),
        ("ssh_port", "2222"),
        ("ssh_listen", "'0.0.0.0:22'"),
        ("project", "p"),
    ];
    let doc = |set: &[(&str, &str)]| {
        let v = |k: &str| {
            set.iter()
                .chain(DEFAULTS)
                .find(|(n, _)| *n == k)
                .map(|(_, v)| *v)
                .unwrap()
        };
        parse(&format!(
            "allow_domains: [github.com, forge.example]\n\
             proxy:\n  enabled: {}\n  port: {}\n  cache_enabled: {}\n  cache_size_mb: {}\n  \
             upstream_proxy: {}\n  upstream_proxy_tls: {}\n  upstream_proxy_username: {}\n  \
             upstream_proxy_password: {}\n\
             network:\n  lan_subnets: {}\n  allowed_ports: {}\n  host_enforcement: {}\n\
             database_path: {}\nreload: {}\n\
             domain_handlers:\n  github.com: {{handler: git-relay}}\n  \
             forge.example: {{handler: git-relay, ssh_port: {}}}\n\
             relay:\n  ssh_listen: {}\n  project: {{name: {}}}\n",
            v("enabled"),
            v("port"),
            v("cache_enabled"),
            v("cache_size_mb"),
            v("upstream_proxy"),
            v("upstream_proxy_tls"),
            v("upstream_proxy_username"),
            v("upstream_proxy_password"),
            v("lan_subnets"),
            v("allowed_ports"),
            v("host_enforcement"),
            v("database_path"),
            v("reload"),
            v("ssh_port"),
            v("ssh_listen"),
            v("project"),
        ))
    };
    // (key, what the old file sets, what the new file sets, the name the reload logs)
    type Set = &'static [(&'static str, &'static str)];
    let cases: &[(&str, Set, Set, &str)] = &[
        (
            "proxy.enabled",
            &[("enabled", "false")],
            &[("enabled", "true")],
            "proxy.enabled",
        ),
        (
            "proxy.enabled",
            &[("enabled", "true")],
            &[("enabled", "false")],
            "proxy.enabled",
        ),
        ("proxy.port", &[], &[("port", "3129")], "proxy.port"),
        (
            "proxy.cache_enabled",
            &[],
            &[("cache_enabled", "false")],
            "proxy.cache_enabled",
        ),
        (
            "proxy.cache_size_mb",
            &[],
            &[("cache_size_mb", "200")],
            "proxy.cache_size_mb",
        ),
        (
            "proxy.upstream_proxy",
            &[],
            &[("upstream_proxy", "other.example.net:8080")],
            "proxy.upstream_proxy",
        ),
        (
            "proxy.upstream_proxy_tls",
            &[],
            &[("upstream_proxy_tls", "true")],
            "proxy.upstream_proxy_tls",
        ),
        (
            "proxy.upstream_proxy_username",
            &[],
            &[("upstream_proxy_username", "bob")],
            "proxy.upstream_proxy_username",
        ),
        (
            "proxy.upstream_proxy_password",
            &[],
            &[("upstream_proxy_password", "other")],
            "proxy.upstream_proxy_password",
        ),
        (
            "network.lan_subnets",
            &[],
            &[("lan_subnets", "['192.168.0.0/16']")],
            "network.lan_subnets",
        ),
        (
            "network.allowed_ports",
            &[],
            &[("allowed_ports", "[443, 80]")],
            "network.allowed_ports",
        ),
        (
            "network.host_enforcement",
            &[],
            &[("host_enforcement", "false")],
            "network.host_enforcement",
        ),
        (
            "database_path",
            &[],
            &[("database_path", "/data/other.db")],
            "database_path",
        ),
        ("reload", &[], &[("reload", "30m")], "reload"),
        (
            "domain_handlers",
            &[],
            &[("ssh_port", "2223")],
            "domain_handlers",
        ),
        ("relay", &[], &[("ssh_listen", "'0.0.0.0:2200'")], "relay"),
        ("relay_fingerprint", &[], &[("project", "q")], "relay"),
    ];
    for key in RELOAD_NEEDS_RESTART {
        assert!(cases.iter().any(|c| c.0 == *key), "no case for {key}");
    }
    for (key, before, after, name) in cases {
        let old = doc(before);
        let new = doc(after);
        assert!(
            changed_restart_keys(&old, &new).contains(key),
            "{key}: not seen"
        );
        assert!(relay_settings_changed(&old, &new), "{key}");
        let (kept, named) = keep_restart_values(&old, new);
        assert_eq!(named, [*name], "{key}");
        assert_eq!(kept, old, "{key}: the old value is not kept");
    }
}

mod start_and_shutdown {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;

    use crate::gateway::core::ports::{DnsPort, FirewallPort, HostPort, LiveDns, SquidPort};
    use crate::gateway::core::{Assemble, Core, Fatal, Surroundings, Timing};
    use crate::gateway::dns::{
        self, AdmissionCheck, Admit, DnsServer, DnsSetup, Family, ManualClock, Resolve,
    };
    use crate::gateway::firewall::Firewall;
    use crate::gateway::firewall_owner::{self, Netfilter, OwnerGone, Withdrawal};
    use crate::gateway::runner::testing::{failed, printed, Recording};
    use crate::gateway::runner::Output;
    use crate::gateway::squid::manager::SquidManager;
    use crate::gateway::squid::proxy::SquidPaths;
    use crate::gateway::squid::store::StoreClient;
    use crate::gateway::squid::watch::ResolveHost;
    use crate::gateway::squid::Journal;
    use crate::gateway::static_ips::{RangeError, StaticIps};
    use crate::settings::Settings;

    /// An upstream that answers every name with one documentation address.
    struct Upstream;

    #[async_trait]
    impl Resolve for Upstream {
        async fn lookup(&self, _d: &str, family: Family) -> Result<Vec<String>, String> {
            match family {
                Family::V4 => Ok(vec!["192.0.2.10".into()]),
                Family::V6 => Err("none".into()),
            }
        }
    }

    struct Names;

    #[async_trait]
    impl ResolveHost for Names {
        async fn resolve(&self, _h: &str) -> Result<Vec<String>, String> {
            Ok(vec!["192.0.2.99".into()])
        }
    }

    /// The real owner and the real DNS server, on a loopback port; Squid off.
    struct Real {
        netfilter: Recording,
        port: u16,
        tmp: PathBuf,
    }

    impl Assemble for Real {
        fn firewall(
            &mut self,
            wan: &str,
            lan: &str,
            relay: &[i128],
            allowed: &[u16],
        ) -> std::io::Result<(Arc<dyn FirewallPort>, Arc<dyn Admit>)> {
            let (h, _thread) = firewall_owner::spawn(Netfilter {
                firewall: Firewall::new(wan, lan, relay, allowed, Box::new(self.netfilter.clone())),
                static_ips: StaticIps::new(Box::new(self.netfilter.clone())),
            })?;
            Ok((Arc::new(h.clone()), Arc::new(h)))
        }
        fn dns(&mut self, setup: DnsSetup, admit: Arc<dyn Admit>) -> Arc<dyn DnsPort> {
            let server = Arc::new(DnsServer::new(
                setup,
                Arc::new(Upstream),
                admit,
                Arc::new(dns::SystemClock),
            ));
            let ip = Recording::new(|_| {
                Ok(printed(
                    "1: lo: <LOOPBACK>\n    inet 127.0.0.1/8 scope global lo\n",
                ))
            });
            Arc::new(LiveDns::new(server, Box::new(ip), self.port))
        }
        fn squid(&mut self, settings: Settings, lan: &[String]) -> Box<dyn SquidPort> {
            Box::new(SquidManager::new(
                settings,
                lan,
                SquidPaths::from_env(),
                StoreClient::new(self.tmp.join("none.sock")),
                Box::new(Recording::new(|_| Ok(Output::default()))),
                Journal::default(),
            ))
        }
        fn host(&mut self, _p: &str, _n: &str) -> Box<dyn HostPort> {
            unreachable!("host enforcement is off")
        }
        fn name_resolver(&self) -> Arc<dyn ResolveHost> {
            Arc::new(Names)
        }
        fn cache_log(&self) -> PathBuf {
            self.tmp.join("cache.log")
        }
    }

    /// A port for the DNS server, free for UDP and TCP (it binds both), and handed out once.
    ///
    /// It is let go before the server binds it. A port the system chose (port 0) could be handed
    /// out again in that gap, to another test or to another test binary running at the same
    /// time (`scripts/test-parallel.sh`), and the server then fails with "Address already in
    /// use". So it comes from below the system's ephemeral range (32768 and up on Linux, 49152
    /// and up on macOS), which the system never hands out for port 0 or an outgoing connection,
    /// and from a range of its own: tests/webui.rs takes 20000 to 32000.
    fn free_port() -> u16 {
        const LOW: u16 = 10_000;
        const HIGH: u16 = 20_000;
        static NEXT: Mutex<Option<u16>> = Mutex::new(None);
        let mut next = NEXT.lock().unwrap_or_else(|p| p.into_inner());
        let mut port = next.unwrap_or(LOW + (std::process::id() % 100) as u16 * 100);
        for _ in LOW..HIGH {
            let candidate = port;
            port = if port + 1 >= HIGH { LOW } else { port + 1 };
            let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, candidate)).is_ok()
                && std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, candidate)).is_ok();
            if free {
                *next = Some(port);
                return candidate;
            }
        }
        panic!("no free port from {LOW} to {HIGH}");
    }

    fn answered(port: u16) -> bool {
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        // a query for nope.test A: not allowed, answered at once
        let q = hex::decode(
            "12340100000100000000000004".to_owned() + "6e6f7065" + "04" + "74657374" + "0000010001",
        )
        .unwrap();
        let _ = s.send_to(&q, (Ipv4Addr::LOCALHOST, port));
        let mut buf = [0u8; 512];
        s.recv_from(&mut buf).is_ok()
    }

    fn core(tmp: &tempfile::TempDir, netfilter: Recording, port: u16) -> Arc<Core> {
        core_with(tmp, netfilter, port, Journal::default())
    }

    fn core_with(
        tmp: &tempfile::TempDir,
        netfilter: Recording,
        port: u16,
        journal: Journal,
    ) -> Arc<Core> {
        Arc::new(build(tmp, netfilter, port, journal, &config_text(tmp, "")).unwrap())
    }

    /// The config the tests start from, with `more` appended.
    fn config_text(tmp: &tempfile::TempDir, more: &str) -> String {
        format!(
            "allow_domains: [example.com]\nnetwork:\n  lan_subnets: ['127.0.0.0/8']\n  host_enforcement: false\ndatabase_path: {}\n{more}",
            tmp.path().join("gw.db").display()
        )
    }

    fn build(
        tmp: &tempfile::TempDir,
        netfilter: Recording,
        port: u16,
        journal: Journal,
        text: &str,
    ) -> Result<Core, Fatal> {
        let config = tmp.path().join("config.yml");
        std::fs::write(&config, text).unwrap();
        let system = Recording::new(|_| {
            Ok(printed(
                "1: lo: <LOOPBACK>\n    inet 127.0.0.1/8 scope global lo\n2: eth1: <UP>\n    inet 198.51.100.2/24 scope global eth1\n",
            ))
        });
        let surroundings = Surroundings {
            env: Box::new(|_| None),
            sleep: Box::new(|_| {}),
            gethostbyname: Box::new(|_| None),
            monotonic: Box::new(|| 0.0),
            reload_state: tmp.path().join("reload-window.json"),
        };
        let parts = Real {
            netfilter,
            port,
            tmp: tmp.path().to_path_buf(),
        };
        Core::build(
            config,
            surroundings,
            Box::new(system),
            Box::new(parts),
            Timing::default(),
            journal,
        )
    }

    const OVERSIZED: &str = "block_ips: [198.51.100.7, 10.0.0.0-10.0.255.255]\n";
    const REFUSAL: &str =
        "block_ips\n  Value error, IP range too large: 10.0.0.0-10.0.255.255 covers \
                           65536 addresses, more than the 1024 a range may expand to. Write it as \
                           a CIDR, which is not expanded: 10.0.0.0/16";

    /// #524: a range over 1,024 addresses ends the start when the config is read, before any
    /// command — nothing is loosened, and start-gateway.sh holds the default deny after the exit
    /// (`gateway_start.rs`). The refusal names the entry, its count, the cap and the CIDR.
    #[test]
    fn a_range_over_the_cap_ends_the_start_before_any_command() {
        let tmp = tempfile::tempdir().unwrap();
        let netfilter = Recording::new(|_| Ok(Output::default()));
        let text = config_text(&tmp, OVERSIZED);
        let port = free_port();
        let refused = build(&tmp, netfilter.clone(), port, Journal::default(), &text)
            .err()
            .unwrap();
        assert!(refused.0.contains(REFUSAL), "{}", refused.0);
        assert!(netfilter.lines().is_empty(), "{:?}", netfilter.lines());
        assert!(UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
    }

    /// #524: a reload to a config with a range over 1,024 addresses is refused before anything
    /// changes: no command, the static sets (the block set above all) keep what they held, and the
    /// running settings stay; the refusal is logged with the entry, its count, the cap and the CIDR.
    #[test]
    fn a_reload_with_a_range_over_the_cap_keeps_the_running_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let netfilter = Recording::new(|_| Ok(Output::default()));
        let journal = Journal::recording();
        let first = config_text(&tmp, "block_ips: [198.51.100.7]\n");
        let core = Arc::new(
            build(
                &tmp,
                netfilter.clone(),
                free_port(),
                journal.clone(),
                &first,
            )
            .unwrap(),
        );
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        assert!(rt.block_on(core.initialize()).unwrap());
        let issued = netfilter.lines();
        assert!(issued.contains(&"ipset add block_static_ips 198.51.100.7".to_string()));
        let before = core.settings();

        let next =
            config_text(&tmp, OVERSIZED).replace("[example.com]", "[example.com, example.org]");
        std::fs::write(tmp.path().join("config.yml"), next).unwrap();
        journal.take();
        assert!(!rt.block_on(core.reload_config()));
        assert_eq!(netfilter.lines(), issued, "the reload issued a command");
        assert_eq!(core.settings(), before);
        let lines: Vec<String> = journal.take().into_iter().map(|e| e.message).collect();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("Failed to reload configuration: ") && l.contains(REFUSAL)),
            "{lines:#?}"
        );
        assert!(!lines.iter().any(|l| l.contains("reloaded")), "{lines:#?}");
    }

    /// S1: port 53 (here a loopback port) answers only once the default deny is in place. Every
    /// firewall command takes a while; the first answer finds `-P FORWARD DROP` already issued.
    #[test]
    fn dns_answers_only_after_the_default_deny() {
        let tmp = tempfile::tempdir().unwrap();
        let netfilter = Recording::new(|cmd| {
            std::thread::sleep(Duration::from_millis(15));
            if cmd.get(1).is_some_and(|a| a == "-D") && cmd.iter().any(|a| a == "NFLOG") {
                Ok(failed(
                    "iptables: Bad rule (does a matching rule exist in that chain?).",
                ))
            } else {
                Ok(Output::default())
            }
        });
        let port = free_port();
        let journal = Journal::recording();
        let core = core_with(&tmp, netfilter.clone(), port, journal.clone());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let c = core.clone();
        let run = rt.spawn(async move {
            c.run(async move {
                let _ = rx.await;
            })
            .await
        });
        let mut seen_before_answer = None;
        for _ in 0..500 {
            let issued = netfilter.lines();
            if answered(port) {
                seen_before_answer = Some(issued);
                break;
            }
        }
        let issued = seen_before_answer
            .unwrap_or_else(|| panic!("DNS never answered: {:#?}", journal.take()));
        assert!(
            issued
                .iter()
                .any(|l| l == "iptables-legacy -P FORWARD DROP"),
            "DNS answered before the default deny: {issued:#?}"
        );
        assert!(issued.iter().any(|l| l == "iptables-legacy -P INPUT DROP"));
        tx.send(()).unwrap();
        assert_eq!(rt.block_on(run).unwrap(), 0);
        // the cleanup flushed, and left the policies alone
        let after = netfilter.lines();
        assert!(after.iter().any(|l| l == "iptables-legacy -F"));
        assert!(!after.iter().any(|l| l.contains("-P FORWARD ACCEPT")));
        assert!(!answered(port), "DNS still answers after the cleanup");
    }

    /// S1: a default deny that cannot be set ends the start, and the port never opens.
    #[test]
    fn a_failed_default_deny_never_opens_dns() {
        let tmp = tempfile::tempdir().unwrap();
        let netfilter = Recording::new(|cmd| {
            if cmd.join(" ") == "iptables-legacy -P FORWARD DROP" {
                Ok(failed("iptables: Permission denied."))
            } else {
                Ok(Output::default())
            }
        });
        let port = free_port();
        let core = core(&tmp, netfilter.clone(), port);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let c = core.clone();
        let code = rt.block_on(async move { c.run(std::future::pending()).await });
        assert_eq!(code, 1);
        assert!(!answered(port));
        // the port was never taken
        assert!(UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok());
        assert!(core.watchers().is_empty());
    }

    /// A firewall whose admission waits until the test lets it go, and which tracks what it
    /// admitted (the withdrawal asks the real check).
    struct Slow {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        tracked: Mutex<Vec<(String, Vec<String>)>>,
        removed: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl FirewallPort for Slow {
        async fn initialize(&self) -> Result<bool, OwnerGone> {
            Ok(true)
        }
        async fn setup_static_ips(
            &self,
            _a: Vec<String>,
            _b: Vec<String>,
        ) -> Result<Result<bool, RangeError>, OwnerGone> {
            Ok(Ok(true))
        }
        async fn setup_static_ip_rules(&self) -> Result<bool, OwnerGone> {
            Ok(true)
        }
        async fn enable_block_logging(&self) -> Result<bool, OwnerGone> {
            Ok(true)
        }
        async fn setup_domain(&self, domain: String, ips: Vec<String>) -> Result<bool, OwnerGone> {
            self.entered.notify_one();
            self.release.notified().await;
            self.tracked.lock().unwrap().push((domain, ips));
            Ok(true)
        }
        async fn withdraw(&self, check: AdmissionCheck) -> Result<Vec<Withdrawal>, OwnerGone> {
            let mut t = self.tracked.lock().unwrap();
            let refused: Vec<String> = t
                .iter()
                .filter(|(d, a)| check.refusal(d, a).is_some())
                .map(|(d, _)| d.clone())
                .collect();
            t.retain(|(d, _)| !refused.contains(d));
            self.removed.lock().unwrap().extend(refused);
            Ok(Vec::new())
        }
        async fn cleanup(&self) -> Result<(), OwnerGone> {
            Ok(())
        }
    }

    #[async_trait]
    impl Admit for Slow {
        async fn setup_domain(&self, d: String, ips: Vec<String>) -> Result<bool, OwnerGone> {
            FirewallPort::setup_domain(self, d, ips).await
        }
    }

    struct WithSlow(Arc<Slow>, PathBuf, Arc<dyn Resolve>);

    impl Assemble for WithSlow {
        fn firewall(
            &mut self,
            _w: &str,
            _l: &str,
            _r: &[i128],
            _a: &[u16],
        ) -> std::io::Result<(Arc<dyn FirewallPort>, Arc<dyn Admit>)> {
            Ok((self.0.clone(), self.0.clone()))
        }
        fn dns(&mut self, setup: DnsSetup, admit: Arc<dyn Admit>) -> Arc<dyn DnsPort> {
            let server = Arc::new(DnsServer::new(
                setup,
                self.2.clone(),
                admit,
                Arc::new(ManualClock::new(1000.0)),
            ));
            Arc::new(LiveDns::new(
                server,
                Box::new(Recording::new(|_| Ok(Output::default()))),
                0,
            ))
        }
        fn squid(&mut self, settings: Settings, lan: &[String]) -> Box<dyn SquidPort> {
            Box::new(SquidManager::new(
                settings,
                lan,
                SquidPaths::from_env(),
                StoreClient::new(self.1.join("none.sock")),
                Box::new(Recording::new(|_| Ok(Output::default()))),
                Journal::default(),
            ))
        }
        fn host(&mut self, _p: &str, _n: &str) -> Box<dyn HostPort> {
            unreachable!()
        }
        fn name_resolver(&self) -> Arc<dyn ResolveHost> {
            Arc::new(Names)
        }
        fn cache_log(&self) -> PathBuf {
            self.1.join("cache.log")
        }
    }

    /// S3 for the seeding: a reload that drops a name while its admission is with the firewall
    /// waits for the admission, and its withdrawal then takes the name out. (Python had one loop
    /// and no await between the question and `setup_domain`.)
    #[test]
    fn a_reload_waits_for_a_seeding_admission_and_withdraws_it() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config.yml");
        let write = |domains: &str| {
            std::fs::write(
                &config,
                format!(
                    "allow_domains: [{domains}]\nnetwork:\n  host_enforcement: false\ndatabase_path: {}\n",
                    tmp.path().join("gw.db").display()
                ),
            )
            .unwrap()
        };
        write("example.com");
        let slow = Arc::new(Slow {
            entered: Arc::default(),
            release: Arc::default(),
            tracked: Mutex::default(),
            removed: Mutex::default(),
        });
        let surroundings = Surroundings {
            env: Box::new(|_| None),
            sleep: Box::new(|_| {}),
            gethostbyname: Box::new(|_| None),
            monotonic: Box::new(|| 0.0),
            reload_state: tmp.path().join("reload-window.json"),
        };
        let core = Arc::new(
            Core::build(
                config.clone(),
                surroundings,
                Box::new(Recording::new(|_| Ok(Output::default()))),
                Box::new(WithSlow(
                    slow.clone(),
                    tmp.path().to_path_buf(),
                    Arc::new(Upstream),
                )),
                Timing::default(),
                Journal::default(),
            )
            .unwrap(),
        );
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let c = core.clone();
            let seeding = tokio::spawn(async move { c.seed_allow_list().await });
            slow.entered.notified().await;
            write("example.org");
            let c = core.clone();
            let reload = tokio::spawn(async move { c.reload_config().await });
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !reload.is_finished(),
                "the reload did not wait for the admission"
            );
            slow.release.notify_one();
            seeding.await.unwrap();
            assert!(reload.await.unwrap());
        });
        assert_eq!(*slow.removed.lock().unwrap(), ["example.com"]);
        assert!(slow.tracked.lock().unwrap().is_empty());
    }

    /// An upstream that answers when the test lets it.
    struct Held(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

    #[async_trait]
    impl Resolve for Held {
        async fn lookup(&self, _d: &str, family: Family) -> Result<Vec<String>, String> {
            self.0.notify_one();
            self.1.notified().await;
            match family {
                Family::V4 => Ok(vec!["192.0.2.10".into()]),
                Family::V6 => Err("none".into()),
            }
        }
    }

    /// #481 / #548: a reload that drops a name while its start-up lookup is out; the answer is
    /// asked about again and not admitted ("not in allowlist": counted as failed).
    #[test]
    fn a_name_a_reload_drops_during_its_lookup_is_not_admitted() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config.yml");
        let write = |domains: &str| {
            std::fs::write(
                &config,
                format!(
                    "allow_domains: [{domains}]\nnetwork:\n  host_enforcement: false\ndatabase_path: {}\n",
                    tmp.path().join("gw.db").display()
                ),
            )
            .unwrap()
        };
        write("example.com");
        let slow = Arc::new(Slow {
            entered: Arc::default(),
            release: Arc::default(),
            tracked: Mutex::default(),
            removed: Mutex::default(),
        });
        let (asked, answer) = (Arc::new(tokio::sync::Notify::new()), Arc::default());
        let journal = Journal::recording();
        let core = Arc::new(
            Core::build(
                config.clone(),
                Surroundings {
                    env: Box::new(|_| None),
                    sleep: Box::new(|_| {}),
                    gethostbyname: Box::new(|_| None),
                    monotonic: Box::new(|| 0.0),
                    reload_state: tmp.path().join("reload-window.json"),
                },
                Box::new(Recording::new(|_| Ok(Output::default()))),
                Box::new(WithSlow(
                    slow.clone(),
                    tmp.path().to_path_buf(),
                    Arc::new(Held(asked.clone(), Arc::clone(&answer))),
                )),
                Timing::default(),
                journal.clone(),
            )
            .unwrap(),
        );
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let c = core.clone();
            let seeding = tokio::spawn(async move { c.seed_allow_list().await });
            asked.notified().await;
            write("example.org");
            assert!(core.reload_config().await);
            answer.notify_one();
            seeding.await.unwrap();
        });
        assert!(slow.tracked.lock().unwrap().is_empty());
        let lines: Vec<String> = journal.take().into_iter().map(|e| e.message).collect();
        assert!(
            lines
                .iter()
                .any(|l| l == "Domain rule refused: not in allowlist"),
            "{lines:#?}"
        );
    }

    /// A Core over [`Slow`], the system answering with a loopback and an eth1 interface (enough
    /// for `run` to start), its config file `body` plus the network and database lines; and
    /// the function that rewrites that file.
    fn slow_core(
        tmp: &tempfile::TempDir,
        body: &str,
        resolver: Arc<dyn Resolve>,
        journal: Journal,
    ) -> (Arc<Core>, Arc<Slow>, impl Fn(&str)) {
        let config = tmp.path().join("config.yml");
        let db = tmp.path().join("gw.db");
        let write = {
            let config = config.clone();
            move |body: &str| {
                std::fs::write(
                    &config,
                    format!(
                        "{body}network:\n  lan_subnets: ['127.0.0.0/8']\n  host_enforcement: false\ndatabase_path: {}\n",
                        db.display()
                    ),
                )
                .unwrap()
            }
        };
        let slow = Arc::new(Slow {
            entered: Arc::default(),
            release: Arc::default(),
            tracked: Mutex::default(),
            removed: Mutex::default(),
        });
        write(body);
        let system = Recording::new(|_| {
            Ok(printed(
                "1: lo: <LOOPBACK>\n    inet 127.0.0.1/8 scope global lo\n2: eth1: <UP>\n    inet 198.51.100.2/24 scope global eth1\n",
            ))
        });
        let core = Arc::new(
            Core::build(
                config,
                Surroundings {
                    env: Box::new(|_| None),
                    sleep: Box::new(|_| {}),
                    gethostbyname: Box::new(|_| None),
                    monotonic: Box::new(|| 0.0),
                    reload_state: tmp.path().join("reload-window.json"),
                },
                Box::new(system),
                Box::new(WithSlow(slow.clone(), tmp.path().to_path_buf(), resolver)),
                Timing::default(),
                journal,
            )
            .unwrap(),
        );
        (core, slow, write)
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    /// An exact name that a wildcard left in the allow list still covers is not withdrawn when a
    /// reload drops the exact entry.
    /// (was test_orchestrator.py: describe_reload_withdraws_refused_admissions::it_keeps_an_exact_name_a_remaining_wildcard_still_allows)
    #[test]
    fn an_exact_name_a_remaining_wildcard_still_allows_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let (core, slow, write) = slow_core(
            &tmp,
            "allow_domains: [a.example.com, .example.com]\n",
            Arc::new(Upstream),
            Journal::default(),
        );
        let rt = runtime();
        slow.tracked
            .lock()
            .unwrap()
            .push(("a.example.com".into(), vec!["192.0.2.40".into()]));
        write("allow_domains: [.example.com]\n");
        assert!(rt.block_on(core.reload_config()));
        assert!(slow.removed.lock().unwrap().is_empty());
        assert_eq!(
            *slow.tracked.lock().unwrap(),
            [("a.example.com".to_string(), vec!["192.0.2.40".to_string()])]
        );
    }

    /// A shutdown while the seeding's lookups hang does not wait for them: `run` returns at once,
    /// nothing was admitted and the seeding never finished.
    /// (was test_orchestrator.py: describe_dns_opens_before_the_allow_list_resolves::dns_starts_while_the_lookups_still_hang, the shutdown part)
    #[test]
    fn a_shutdown_does_not_wait_for_a_hung_seeding_lookup() {
        let tmp = tempfile::tempdir().unwrap();
        let (asked, answer) = (Arc::new(tokio::sync::Notify::new()), Arc::default());
        let journal = Journal::recording();
        let (core, slow, _write) = slow_core(
            &tmp,
            "allow_domains: [pypi.org]\n",
            Arc::new(Held(asked.clone(), answer)),
            journal.clone(),
        );
        let rt = runtime();
        let code = rt.block_on(async {
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let c = core.clone();
            let run = tokio::spawn(async move {
                c.run(async move {
                    let _ = rx.await;
                })
                .await
            });
            asked.notified().await;
            tx.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), run)
                .await
                .unwrap_or_else(|_| panic!("the shutdown waited for the lookup"))
                .unwrap()
        });
        assert_eq!(code, 0);
        assert!(slow.tracked.lock().unwrap().is_empty());
        let lines: Vec<String> = journal.take().into_iter().map(|e| e.message).collect();
        assert!(
            !lines.iter().any(|l| l.starts_with("Allow list seeded")),
            "{lines:#?}"
        );
        assert!(lines.iter().any(|l| l == "Cleanup complete"), "{lines:#?}");
    }

    /// A seeding answer that arrives after a reload denied its range is not admitted: the check
    /// after the lookup sees the reload's address filter.
    /// (was test_orchestrator.py: describe_seeding_admits_what_a_query_would::a_late_answer_in_a_range_a_reload_denied_is_not_admitted;
    /// its applied=2/failed=0 counts came from mocking the lookup past the filter and are not held)
    #[test]
    fn a_late_answer_in_a_range_a_reload_denied_is_not_admitted() {
        let tmp = tempfile::tempdir().unwrap();
        let (asked, answer) = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        let journal = Journal::recording();
        let (core, slow, write) = slow_core(
            &tmp,
            "allow_domains: [api.example.com]\n",
            Arc::new(Held(asked.clone(), answer.clone())),
            journal.clone(),
        );
        let rt = runtime();
        // a wrong admission returns instead of hanging
        slow.release.notify_one();
        rt.block_on(async {
            let c = core.clone();
            let seeding = tokio::spawn(async move { c.seed_allow_list().await });
            asked.notified().await;
            write("allow_domains: [api.example.com]\nresolve_deny_cidrs: ['192.0.2.0/24']\n");
            assert!(core.reload_config().await);
            answer.notify_one();
            seeding.await.unwrap();
        });
        assert!(slow.tracked.lock().unwrap().is_empty());
        let lines: Vec<String> = journal.take().into_iter().map(|e| e.message).collect();
        assert!(
            !lines.iter().any(|l| l == "Domain rule applied"),
            "{lines:#?}"
        );
    }
}
