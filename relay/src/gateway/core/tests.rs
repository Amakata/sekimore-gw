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

mod start_and_shutdown {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;

    use crate::gateway::core::ports::{DnsPort, FirewallPort, HostPort, LiveDns, SquidPort};
    use crate::gateway::core::{Assemble, Core, Surroundings, Timing};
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

    fn free_port() -> u16 {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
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
        let config = tmp.path().join("config.yml");
        std::fs::write(
            &config,
            format!(
                "allow_domains: [example.com]\nnetwork:\n  lan_subnets: ['127.0.0.0/8']\n  host_enforcement: false\ndatabase_path: {}\n",
                tmp.path().join("gw.db").display()
            ),
        )
        .unwrap();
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
        Arc::new(
            Core::build(
                config,
                surroundings,
                Box::new(system),
                Box::new(parts),
                Timing::default(),
                journal,
            )
            .unwrap(),
        )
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
}
