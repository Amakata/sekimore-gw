//! The gateway's core in Rust: the port of `src/orchestrator.py` (0.3.0 plan, "α6"; Issue #547).
//! It builds the firewall's owner, the DNS server and Squid's management, starts them in
//! Python's order, seeds the allow list, watches `config.yml` with the reload window, reloads,
//! runs the watchers, and cleans up.
//!
//! # One process, one runtime
//!
//! The core runs inside `sekimore-relay gateway`, beside the log followers, never in `serve`
//! (S8). On one multi-threaded tokio runtime:
//!
//! | what | where |
//! |---|---|
//! | the firewall and the static sets | one thread of their own (`firewall_owner`): every call is a job run to its end (S3) |
//! | DNS | tasks (UDP, TCP, one per TCP client, the cache's refresh) |
//! | Squid's management | behind one async mutex; its calls (child processes) run on the blocking pool |
//! | the host-side rules | owned by their watcher; each turn on the blocking pool |
//! | the watchers (config, credential, upstream name, host-side rules, relay check), the seeding | tasks |
//!
//! # Start-up (`start`), in Python's order
//!
//! `build` (= `__init__`): read `config.yml`, detect the interfaces (Docker API, else
//! `lan_subnets`), the default route, then build the firewall, DNS and Squid's management, and
//! read the reload window. A config that cannot be read fails here, before anything is touched.
//!
//! `initialize`: the upstream-proxy-in-our-subnet warning; **the firewall's default deny** (a
//! failure ends the start: nothing after it runs, and DNS never opens — S1); the host-side
//! rules; the static sets and their rules (a failure ends the start); the egress mode; block
//! logging (a failure is logged); Squid's config; the credential, upstream-name and relay
//! watchers. Then Squid starts, the host-side watcher and the config watcher start, DNS opens,
//! and the seeding starts behind it (#481: port 53 never waits for a resolver).
//!
//! What ends the start: a failed default deny, static set or static rule (`Initialization failed,
//! exiting`, exit 1), and what Python let out as an exception before DNS (an address range the
//! static sets cannot expand, an error of the host-side rules, Squid failing to run: `Fatal
//! error`, exit 1). In both cases nothing is cleaned up, as in Python: the default policies stay
//! DROP. DNS failing to start (`Fatal error`) cleans up and exits 0, as Python's `start()`
//! returned.
//!
//! # Reload
//!
//! [`Core::reload_config`]: `config.yml` read again; the needs-a-restart keys put back and named
//! ([`keys`]); Squid's config generated first (a failure changes nothing); DNS given the new lists
//! (it returns once every admission decided on the old ones has reached the firewall); the
//! withdrawal of every admitted domain DNS would no longer admit, by name and by the addresses it
//! was admitted with (#530); the static sets; Squid reloaded; the new config swapped in. A
//! failure midway leaves the first steps applied, as in Python (difference ledger). Reloads run
//! one at a time.
//!
//! The config watcher stats `config.yml` once a second (the plan's choice over a file-watching
//! dependency) and, on a change, asks the reload window: closed, the save is logged and not
//! applied (S7); open, the reload runs and its outcome is logged — a failure is never reported as
//! a success.

pub mod detect;
pub mod keys;
pub mod ports;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use self::ports::{DnsPort, FirewallPort, HostPort, SquidPort};
use crate::gateway::dns::{self, Admit, DnsSetup};
use crate::gateway::reload_window::{self, ReloadWindow};
use crate::gateway::runner::Runner;
use crate::gateway::squid::watch::{ResolveHost, SquidPeerLog, UpstreamNameWatch};
use crate::gateway::squid::Journal;
use crate::settings::rules::Rules;
use crate::settings::{self, py, Settings};

/// `RELOAD_TIMEOUT_SECONDS`: how long the config watcher waits for a reload it started.
pub const RELOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// `SEED_CONCURRENCY`
pub const SEED_CONCURRENCY: usize = 8;
/// `SEED_LOOKUP_TIMEOUT_SECONDS`
pub const SEED_LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);

/// How often the watchers turn, and the core's other waits. The harness stretches the intervals
/// so that nothing turns on its own, and turns them itself.
#[derive(Debug, Clone)]
pub struct Timing {
    pub config_poll: Duration,
    pub credential: Duration,
    pub upstream_name: Duration,
    pub host_watch: Duration,
    pub relay_check_delay: Duration,
    pub seed_lookup_timeout: Duration,
    pub reload_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            config_poll: Duration::from_secs(1),
            credential: Duration::from_secs(5),
            upstream_name: Duration::from_secs(5),
            host_watch: Duration::from_secs(30),
            relay_check_delay: Duration::from_secs(10),
            seed_lookup_timeout: SEED_LOOKUP_TIMEOUT,
            reload_timeout: RELOAD_TIMEOUT,
        }
    }
}

/// A lookup by name: an environment variable, or a host's address.
pub type Lookup = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// What the core reads from its surroundings, other than through its parts and the system's
/// commands: the environment, the clock and the resolver.
pub struct Surroundings {
    pub env: Lookup,
    /// `time.sleep`, for the two seconds the Docker detection waits
    pub sleep: Box<dyn Fn(Duration) + Send + Sync>,
    /// `socket.gethostbyname`
    pub gethostbyname: Lookup,
    /// `time.monotonic()`, in seconds (the upstream-name watcher)
    pub monotonic: Box<dyn Fn() -> f64 + Send + Sync>,
    /// `/data/reload-window.json`
    pub reload_state: PathBuf,
}

impl Surroundings {
    /// The process's own.
    pub fn live() -> Surroundings {
        let started = Instant::now();
        Surroundings {
            env: Box::new(|k| std::env::var(k).ok()),
            sleep: Box::new(std::thread::sleep),
            gethostbyname: Box::new(detect::gethostbyname),
            monotonic: Box::new(move || started.elapsed().as_secs_f64()),
            reload_state: reload_window::state_path(),
        }
    }
}

/// Where the core gets its parts: the real ones ([`LiveParts`]), or the harness's recording
/// fakes. Called in `__init__`'s order.
pub trait Assemble: Send {
    /// `FirewallManager(...)` and `StaticIPManager()`: the owner's handle, which DNS admits
    /// through too
    fn firewall(
        &mut self,
        wan_if: &str,
        lan_if: &str,
        relay_ports: &[i128],
        allowed_ports: &[u16],
    ) -> std::io::Result<(Arc<dyn FirewallPort>, Arc<dyn Admit>)>;
    /// `DNSServer(...)`
    fn dns(&mut self, setup: DnsSetup, admit: Arc<dyn Admit>) -> Arc<dyn DnsPort>;
    /// The proxy block of `__init__` (whether or not the proxy is enabled)
    fn squid(&mut self, settings: Settings, lan_subnets: &[String]) -> Box<dyn SquidPort>;
    /// `HostEnforcement(project, internal_network)`
    fn host(&mut self, project: &str, internal_network: &str) -> Box<dyn HostPort>;
    /// The upstream-name watcher's resolver
    fn name_resolver(&self) -> Arc<dyn ResolveHost>;
    /// Squid's `cache.log`, which the upstream-name watcher reads
    fn cache_log(&self) -> PathBuf;
}

/// The real parts.
pub struct LiveParts {
    pub journal: Journal,
    /// The firewall's owner thread, kept so it is not detached unseen
    pub owner: Option<std::thread::JoinHandle<crate::gateway::firewall_owner::Netfilter>>,
}

impl Assemble for LiveParts {
    fn firewall(
        &mut self,
        wan_if: &str,
        lan_if: &str,
        relay_ports: &[i128],
        allowed_ports: &[u16],
    ) -> std::io::Result<(Arc<dyn FirewallPort>, Arc<dyn Admit>)> {
        use crate::gateway::firewall::Firewall;
        use crate::gateway::firewall_owner::{spawn, Netfilter};
        use crate::gateway::runner::ProcessRunner;
        use crate::gateway::static_ips::StaticIps;
        let tables = Netfilter {
            firewall: Firewall::new(
                wan_if,
                lan_if,
                relay_ports,
                allowed_ports,
                Box::new(ProcessRunner::default()),
            ),
            static_ips: StaticIps::new(Box::new(ProcessRunner::default())),
        };
        let (handle, thread) = spawn(tables)?;
        self.owner = Some(thread);
        Ok((Arc::new(handle.clone()), Arc::new(handle)))
    }
    fn dns(&mut self, setup: DnsSetup, admit: Arc<dyn Admit>) -> Arc<dyn DnsPort> {
        let server = Arc::new(dns::DnsServer::new(
            setup,
            Arc::new(dns::SystemResolver),
            admit,
            Arc::new(dns::SystemClock),
        ));
        Arc::new(ports::LiveDns::new(
            server,
            Box::new(crate::gateway::runner::ProcessRunner::default()),
            53,
        ))
    }
    fn squid(&mut self, settings: Settings, lan_subnets: &[String]) -> Box<dyn SquidPort> {
        use crate::gateway::squid::manager::SquidManager;
        use crate::gateway::squid::proxy::SquidPaths;
        use crate::gateway::squid::store::{control_sock_path, StoreClient};
        Box::new(SquidManager::new(
            settings,
            lan_subnets,
            SquidPaths::from_env(),
            StoreClient::new(control_sock_path()),
            Box::new(crate::gateway::runner::ProcessRunner::default()),
            self.journal.clone(),
        ))
    }
    fn host(&mut self, project: &str, internal_network: &str) -> Box<dyn HostPort> {
        Box::new(crate::gateway::host_enforcement::HostEnforcement::new(
            project,
            internal_network,
            Box::new(crate::gateway::runner::ProcessRunner::default()),
        ))
    }
    fn name_resolver(&self) -> Arc<dyn ResolveHost> {
        Arc::new(crate::gateway::squid::watch::SystemResolveHost)
    }
    fn cache_log(&self) -> PathBuf {
        crate::gateway::squid::watch::cache_log_path()
    }
}

/// What ended a step the way an exception ended Python's: `str(e)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fatal(pub String);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What the config watcher compares between two looks: a save changes at least one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: Option<std::time::SystemTime>,
}

fn stamp(path: &std::path::Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some(Stamp {
        dev: m.dev(),
        ino: m.ino(),
        len: m.len(),
        mtime: m.modified().ok(),
    })
}

/// The tasks the core started, cancelled at cleanup.
#[derive(Default)]
struct Tasks {
    credential: Option<JoinHandle<()>>,
    upstream_name: Option<JoinHandle<()>>,
    relay_check: Option<JoinHandle<()>>,
    host_watch: Option<JoinHandle<()>>,
    config_watch: Option<JoinHandle<()>>,
    seed: Option<JoinHandle<()>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `SecurityGatewayOrchestrator`.
pub struct Core {
    config_path: PathBuf,
    /// `self.config`: what is in force
    settings: Mutex<Settings>,
    /// `_lan_subnets`
    lan_subnets: Vec<String>,
    firewall: Arc<dyn FirewallPort>,
    dns: Arc<dyn DnsPort>,
    squid: Arc<tokio::sync::Mutex<Box<dyn SquidPort>>>,
    /// Built by `initialize` when the host-side rules are wanted
    host: Arc<Mutex<Option<Box<dyn HostPort>>>>,
    window: Mutex<ReloadWindow>,
    unapplied_changes: Mutex<u64>,
    seen: Mutex<Option<Stamp>>,
    reload_serial: tokio::sync::Mutex<()>,
    upstream_watch: tokio::sync::Mutex<Option<UpstreamNameWatch>>,
    tasks: Mutex<Tasks>,
    seeding_began: std::sync::atomic::AtomicBool,
    /// The upstream proxy's name and the relay's port the watchers were started for
    watched: Mutex<(String, i128)>,
    assemble: Mutex<Box<dyn Assemble>>,
    surroundings: Surroundings,
    system: Arc<Mutex<Box<dyn Runner>>>,
    timing: Timing,
    journal: Journal,
}

/// `_relay_ports_of`
fn relay_ports(s: &Settings) -> Vec<i128> {
    s.relay_input_ports()
}

/// `_is_relayed`: whether the relay answers for `domain`.
fn is_relayed(s: &Settings, domain: &str) -> bool {
    let name = py::lower(domain);
    let name = py::rstrip_dots(&name);
    s.relay_domains()
        .iter()
        .any(|d| py::rstrip_dots(&py::lower(d)) == name)
}

/// `str(_domain_handlers_of(config))`: `{'domain': 'handler', …}`.
fn handlers_repr(s: &Settings) -> String {
    use crate::gateway::squid::pyformat::repr;
    let items: Vec<String> = s
        .domain_handlers
        .iter()
        .map(|(d, h)| format!("{}: {}", repr(d), repr(h.handler.as_str())))
        .collect();
    format!("{{{}}}", items.join(", "))
}

/// `f"{timeout:g}s"` for the timeouts the seeding is given.
fn seconds_g(d: Duration) -> String {
    let s = d.as_secs_f64();
    if s.fract() == 0.0 && s < 1e16 {
        format!("{}s", s as u64)
    } else {
        format!("{}s", py::float_repr(s))
    }
}

fn py_bool(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

/// How one name of the seeding came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seeded {
    Applied,
    Failed,
    TimedOut,
}

impl Core {
    /// `SecurityGatewayOrchestrator.__init__(config_path)`. `system` runs `hostname`, `docker
    /// inspect`, `ip` and `ss`.
    pub fn build(
        config_path: PathBuf,
        surroundings: Surroundings,
        mut system: Box<dyn Runner>,
        mut assemble: Box<dyn Assemble>,
        timing: Timing,
        journal: Journal,
    ) -> Result<Core, Fatal> {
        let settings = settings::load(&config_path).map_err(|e| Fatal(e.to_string()))?;
        let env = &surroundings.env;
        let docker = detect::from_docker_api(system.as_mut(), env, &surroundings.sleep, &journal);
        let (wan_if, lan_if, lan_subnets) = match docker {
            Some((internet_if, internal_if, internal_ip, _internet_ip, gw, subnet)) => {
                detect::setup_default_route(system.as_mut(), &gw, &internet_if, &journal);
                journal.info(
                    "Using Docker API detection",
                    &[
                        ("wan_interface", internet_if.clone()),
                        ("lan_interface", internal_if.clone()),
                        ("lan_ip", internal_ip),
                        ("lan_subnet", subnet.clone()),
                    ],
                );
                (internet_if, internal_if, vec![subnet])
            }
            None => {
                let (wan, lan, lan_ip) =
                    detect::from_subnets(system.as_mut(), &settings.network.lan_subnets, &journal);
                journal.info(
                    "Using static subnet detection",
                    &[
                        ("wan_interface", wan.clone()),
                        ("lan_interface", lan.clone()),
                        ("lan_ip", lan_ip),
                    ],
                );
                (wan, lan, settings.network.lan_subnets.clone())
            }
        };

        let (firewall, admit) = assemble
            .firewall(
                &wan_if,
                &lan_if,
                &relay_ports(&settings),
                &settings.network.allowed_ports,
            )
            .map_err(|e| Fatal(format!("cannot start the firewall's owner: {e}")))?;
        let (cache_enabled, refresh_interval) =
            dns::cache_options_from_env(&|k| env(k)).map_err(Fatal)?;
        let dns = assemble.dns(
            DnsSetup {
                rules: Rules::build(&settings, None),
                lan_subnets: lan_subnets.clone(),
                db_path: PathBuf::from(&settings.database_path),
                cache_enabled,
                refresh_interval,
                record_events: false,
            },
            admit,
        );
        let squid = assemble.squid(settings.clone(), &lan_subnets);

        let mode = if settings.reload_is_windowed() {
            "windowed".to_string()
        } else {
            settings.reload.clone()
        };
        // the window this process opens, written for `maint reload-status` to read (#510)
        let mut window = ReloadWindow::for_gateway(
            &mode,
            settings.reload_window_seconds(),
            &surroundings.reload_state,
        )
        .map_err(|e| Fatal(e.0))?;
        for line in window.take_logged() {
            journal.error(&line);
        }

        Ok(Core {
            config_path,
            settings: Mutex::new(settings),
            lan_subnets,
            firewall,
            dns,
            squid: Arc::new(tokio::sync::Mutex::new(squid)),
            host: Arc::new(Mutex::new(None)),
            window: Mutex::new(window),
            unapplied_changes: Mutex::new(0),
            seen: Mutex::new(None),
            reload_serial: tokio::sync::Mutex::new(()),
            upstream_watch: tokio::sync::Mutex::new(None),
            tasks: Mutex::new(Tasks::default()),
            seeding_began: std::sync::atomic::AtomicBool::new(false),
            watched: Mutex::new((String::new(), 0)),
            assemble: Mutex::new(assemble),
            surroundings,
            system: Arc::new(Mutex::new(system)),
            timing,
            journal,
        })
    }

    /// `self.config`, as in force now.
    pub fn settings(&self) -> Settings {
        lock(&self.settings).clone()
    }

    /// `_lan_subnets`
    pub fn lan_subnets(&self) -> &[String] {
        &self.lan_subnets
    }

    /// The saves that arrived while the window was shut (`_unapplied_changes`).
    pub fn unapplied_changes(&self) -> u64 {
        *lock(&self.unapplied_changes)
    }

    /// Runs `f` on Squid's management, on the blocking pool (its calls wait for child processes).
    async fn with_squid<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Box<dyn SquidPort>) -> R + Send + 'static,
    ) -> R {
        let mut guard = self.squid.clone().lock_owned().await;
        match tokio::task::spawn_blocking(move || f(&mut guard)).await {
            Ok(r) => r,
            // a panic aborts the process (`panic = "abort"`); a cancelled blocking task cannot be
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        }
    }

    /// `initialize()`: false when a step the isolation rests on failed (the start ends);
    /// `Err` for what Python let out as an exception.
    pub async fn initialize(self: &Arc<Self>) -> Result<bool, Fatal> {
        let j = &self.journal;
        j.info("Initializing Security Gateway...", &[]);
        let settings = self.settings();

        // An upstream proxy inside our own bridge subnet fails like a firewall problem. A name
        // lookup and a child process: on the blocking pool
        {
            let upstream = settings.proxy.upstream_proxy.clone();
            let (system, journal, me) = (self.system.clone(), j.clone(), self.clone());
            let _ = tokio::task::spawn_blocking(move || {
                detect::upstream_proxy_shadowed(
                    upstream.as_deref(),
                    lock(&system).as_mut(),
                    &me.surroundings.gethostbyname,
                    &journal,
                );
            })
            .await;
        }

        // 1. The default deny: nothing after this runs unless it is in place (S1)
        if !self.firewall.initialize().await.map_err(gone)? {
            j.error("Firewall initialization failed");
            return Ok(false);
        }

        // 1b. The host-side rules (#186): a failure is logged, not fatal
        self.setup_host_enforcement(&settings).await?;

        // 2. The static sets
        match self
            .firewall
            .setup_static_ips(settings.allow_ips.clone(), settings.block_ips.clone())
            .await
            .map_err(gone)?
        {
            Ok(true) => {}
            Ok(false) => {
                j.error("Static IP setup failed");
                return Ok(false);
            }
            Err(e) => return Err(Fatal(e.to_string())),
        }
        // 3. Their rules
        if !self.firewall.setup_static_ip_rules().await.map_err(gone)? {
            j.error("Static IP firewall rules setup failed");
            return Ok(false);
        }
        // 3b. The egress mode, once (#212)
        self.with_squid(|s| s.log_egress_mode()).await;
        // 5. Block logging, after the static ACCEPTs so the NFLOG rule is last
        if !self.firewall.enable_block_logging().await.map_err(gone)? {
            j.error("Failed to enable block logging");
        }
        // 6. Squid's config (a failure is logged by it; the gateway carries on)
        let (watch_credential, upstream_host) = self
            .with_squid(|s| {
                s.initialize();
                (s.credential_watch_wanted(), s.upstream_host_to_watch())
            })
            .await;
        // 6b. The credential watcher (#53, #193)
        if watch_credential {
            let me = self.clone();
            lock(&self.tasks).credential = Some(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(me.timing.credential).await;
                    me.credential_tick().await;
                }
            }));
        }
        // 6c. The upstream proxy's name (#456)
        if let Some(host) = upstream_host {
            lock(&self.watched).0 = host.clone();
            let me = self.clone();
            lock(&self.tasks).upstream_name = Some(tokio::spawn(async move {
                me.upstream_name_begin(&host).await;
                loop {
                    tokio::time::sleep(me.timing.upstream_name).await;
                    me.upstream_name_tick().await;
                }
            }));
        }
        // 7. Is the relay listening (only when git-relay is configured)
        let ports = relay_ports(&settings);
        if let Some(port) = ports.first().copied() {
            lock(&self.watched).1 = port;
            let me = self.clone();
            lock(&self.tasks).relay_check = Some(tokio::spawn(async move {
                tokio::time::sleep(me.timing.relay_check_delay).await;
                me.relay_check(port).await;
            }));
        }
        j.info(
            "Security Gateway initialized",
            &[
                ("allowed_domains", settings.allow_domains.len().to_string()),
                ("blocked_domains", settings.block_domains.len().to_string()),
                ("allowed_ips", settings.allow_ips.len().to_string()),
                ("blocked_ips", settings.block_ips.len().to_string()),
                ("proxy_enabled", py_bool(settings.proxy.enabled).into()),
                ("git_relay_domains", handlers_repr(&settings)),
                (
                    "relay_ports",
                    format!(
                        "[{}]",
                        ports
                            .iter()
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ),
            ],
        );
        Ok(true)
    }

    /// `_setup_host_enforcement`
    async fn setup_host_enforcement(&self, settings: &Settings) -> Result<(), Fatal> {
        let j = &self.journal;
        if !settings.network.host_enforcement {
            j.info(
                "Host-side FORWARD enforcement disabled by network.host_enforcement",
                &[],
            );
            return Ok(());
        }
        let env = &self.surroundings.env;
        let Some(project) = env("PROJECT_NAME").filter(|p| !p.is_empty()) else {
            j.info(
                "Host-side FORWARD enforcement skipped: PROJECT_NAME is not set",
                &[],
            );
            return Ok(());
        };
        let network = env("INTERNAL_NETWORK_NAME").unwrap_or_else(|| "internal-net".into());
        let host = lock(&self.assemble).host(&project, &network);
        *lock(&self.host) = Some(host);
        let slot = self.host.clone();
        let applied = tokio::task::spawn_blocking(move || match lock(&slot).as_mut() {
            Some(h) => h.apply(),
            None => Ok(true),
        })
        .await
        .map_err(|e| Fatal(e.to_string()))?;
        match applied {
            Ok(true) => Ok(()),
            Ok(false) => {
                j.error(
                    "Host-side FORWARD enforcement is NOT in place: a root process in an agent \
                     container can route past the gateway (#186)",
                );
                Ok(())
            }
            Err(e) => Err(Fatal(e.0)),
        }
    }

    /// `start()` up to DNS: Squid started, the host-side watcher, the config watcher and the
    /// seeding started. `Err` is what Python let out (Squid failing to run).
    pub async fn start_services(self: &Arc<Self>) -> Result<(), Fatal> {
        let started = self.with_squid(|s| s.start()).await;
        started.map_err(|e| Fatal(e.0))?;
        if lock(&self.host).is_some() {
            let me = self.clone();
            lock(&self.tasks).host_watch = Some(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(me.timing.host_watch).await;
                    me.host_watch_tick().await;
                }
            }));
        }
        *lock(&self.seen) = stamp(&self.config_path);
        let me = self.clone();
        lock(&self.tasks).config_watch = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(me.timing.config_poll).await;
                me.config_watch_tick().await;
            }
        }));
        self.journal
            .info("Configuration file monitoring started", &[]);
        Ok(())
    }

    /// The seeding (#481), behind DNS: started once port 53 is open, never in front of it.
    pub fn start_seeding(self: &Arc<Self>) {
        let me = self.clone();
        lock(&self.tasks).seed = Some(tokio::spawn(async move {
            me.seed_allow_list().await;
        }));
        // after the task is in place, so that whoever sees the flag finds the task
        self.seeding_began
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the seeding was started (DNS opened).
    pub fn seeding_began(&self) -> bool {
        self.seeding_began.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Waits for the seeding to end (the harness).
    pub async fn seeding_done(&self) {
        let seed = lock(&self.tasks).seed.take();
        if let Some(t) = seed {
            let _ = t.await;
        }
    }

    /// The watchers running now: `credential`, `upstream_name:<host>`, `relay_check:<port>`,
    /// `host_watch`, `config_watch`.
    pub fn watchers(&self) -> Vec<String> {
        let t = lock(&self.tasks);
        let running = |h: &Option<JoinHandle<()>>| h.as_ref().is_some_and(|h| !h.is_finished());
        let mut out = Vec::new();
        if running(&t.credential) {
            out.push("credential".to_string());
        }
        if running(&t.upstream_name) {
            out.push(format!("upstream_name:{}", lock(&self.watched).0));
        }
        if running(&t.relay_check) {
            out.push(format!("relay_check:{}", lock(&self.watched).1));
        }
        if running(&t.host_watch) {
            out.push("host_watch".to_string());
        }
        if running(&t.config_watch) {
            out.push("config_watch".to_string());
        }
        out
    }

    /// The whole `start()`: initialize, the services, DNS, then wait for `stop` and clean up.
    /// The exit code.
    pub async fn run(self: &Arc<Self>, stop: impl std::future::Future<Output = ()>) -> i32 {
        match self.initialize().await {
            Ok(true) => {}
            Ok(false) => {
                self.journal.error("Initialization failed, exiting");
                return 1;
            }
            Err(e) => {
                self.journal.error(&format!("Fatal error: {e}"));
                return 1;
            }
        }
        if let Err(e) = self.start_services().await {
            self.journal.error(&format!("Fatal error: {e}"));
            return 1;
        }
        match self.dns.start().await {
            Ok(()) => {
                self.start_seeding();
                stop.await;
            }
            Err(e) => self.journal.error(&format!("Fatal error: {e}")),
        }
        if let Some(t) = lock(&self.tasks).host_watch.take() {
            t.abort();
        }
        let code = match self.cleanup().await {
            Ok(()) => 0,
            Err(e) => {
                self.journal.error(&format!("Fatal error: {e}"));
                1
            }
        };
        if let Some(t) = lock(&self.tasks).relay_check.take() {
            t.abort();
        }
        code
    }

    /// `cleanup()`: the watchers stopped, DNS, Squid, then the firewall's rules and the static
    /// sets. The default policies stay DROP. `Err` when Squid's shutdown failed to run (Python let
    /// it out, and the firewall was left as it was).
    pub async fn cleanup(&self) -> Result<(), Fatal> {
        let j = &self.journal;
        // A reload running now finishes first, and none starts after: nothing reprograms the
        // tables once they are flushed
        let _no_more_reloads = self.reload_serial.lock().await;
        j.info("Cleaning up...", &[]);
        let (credential, upstream_name, seed, config_watch) = {
            let mut t = lock(&self.tasks);
            (
                t.credential.take(),
                t.upstream_name.take(),
                t.seed.take(),
                t.config_watch.take(),
            )
        };
        for task in [credential, upstream_name, seed].into_iter().flatten() {
            task.abort();
            let _ = task.await;
        }
        if let Some(task) = config_watch {
            task.abort();
            let _ = task.await;
        }
        j.info("Configuration file monitoring stopped", &[]);
        self.dns.stop().await;
        let stopped = self.with_squid(|s| s.stop()).await;
        stopped.map_err(|e| Fatal(e.0))?;
        self.firewall.cleanup().await.map_err(gone)?;
        j.info("Cleanup complete", &[]);
        Ok(())
    }

    /// One turn of the credential watcher (`_watch_proxy_credential`).
    pub async fn credential_tick(&self) {
        self.with_squid(|s| s.credential_tick()).await;
    }

    /// The upstream-name watcher's first lookup (the baseline Squid started with).
    pub async fn upstream_name_begin(&self, host: &str) {
        let (resolver, log) = {
            let a = lock(&self.assemble);
            (a.name_resolver(), a.cache_log())
        };
        let watch = UpstreamNameWatch::begin(
            host,
            resolver.as_ref(),
            SquidPeerLog::new(host, log),
            self.journal.clone(),
        )
        .await;
        *self.upstream_watch.lock().await = Some(watch);
    }

    /// One turn of the upstream-name watcher: the lookup without holding Squid, then Squid.
    pub async fn upstream_name_tick(&self) {
        let resolver = lock(&self.assemble).name_resolver();
        let mut slot = self.upstream_watch.lock().await;
        let Some(watch) = slot.as_mut() else {
            return;
        };
        let seen = watch.observe(resolver.as_ref()).await;
        let now = (self.surroundings.monotonic)();
        let mut taken = slot.take();
        drop(slot);
        let back = self
            .with_squid(move |s| {
                if let Some(w) = taken.as_mut() {
                    s.name_watch_act(w, seen, now);
                }
                taken
            })
            .await;
        *self.upstream_watch.lock().await = back;
    }

    /// One turn of the host-side watcher.
    pub async fn host_watch_tick(&self) {
        let slot = self.host.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(h) = lock(&slot).as_mut() {
                h.watch_tick();
            }
        })
        .await;
    }

    /// `_warn_if_relay_not_listening(port)` after its delay.
    pub async fn relay_check(&self, port: i128) -> bool {
        let (system, journal) = (self.system.clone(), self.journal.clone());
        tokio::task::spawn_blocking(move || {
            detect::relay_listening(lock(&system).as_mut(), port, &journal)
        })
        .await
        .unwrap_or(false)
    }

    /// One look of the config watcher: a change to `config.yml` since the last look is applied
    /// while the reload window is open, and logged and counted while it is shut (S7).
    pub async fn config_watch_tick(self: &Arc<Self>) {
        let now = stamp(&self.config_path);
        {
            let mut seen = lock(&self.seen);
            if now.is_none() || now == *seen {
                // unchanged, or gone (a removal is not a save)
                if now.is_some() {
                    *seen = now;
                }
                return;
            }
            *seen = now;
        }
        self.config_modified().await;
    }

    /// `ConfigFileEventHandler.on_modified`, after its filters: the window asked, then the
    /// reload, waited for at most `reload_timeout`.
    pub async fn config_modified(self: &Arc<Self>) {
        let j = &self.journal;
        let open = {
            let mut w = lock(&self.window);
            let open = w.is_open_now();
            let described = if matches!(open, Ok(false)) {
                Some(w.describe_now())
            } else {
                None
            };
            for line in w.take_logged() {
                j.error(&line);
            }
            (open, described)
        };
        match open {
            (Ok(true), _) => {}
            (Ok(false), Some(Ok(described))) => {
                j.info(
                    "Configuration file modified but not applied",
                    &[
                        ("reason", "reload window closed".into()),
                        ("reload", described),
                    ],
                );
                *lock(&self.unapplied_changes) += 1;
                return;
            }
            // Python let these out of the handler, and the save was not applied
            (Err(e), _) | (Ok(false), Some(Err(e))) => {
                j.error(&format!("Auto-reload error: {}", e.0));
                return;
            }
            (Ok(false), None) => return,
        }
        j.info("Configuration file modified, reloading...", &[]);
        let me = self.clone();
        let reload = tokio::spawn(async move { me.reload_config().await });
        let secs = self.timing.reload_timeout.as_secs_f64();
        match tokio::time::timeout(self.timing.reload_timeout, reload).await {
            Ok(Ok(true)) => j.info("Configuration reloaded automatically", &[]),
            Ok(Ok(false)) => j.error("Auto-reload failed"),
            Ok(Err(e)) => j.error(&format!("Auto-reload error: {e}")),
            Err(_) => j.error(&format!(
                "Auto-reload did not finish within {}s",
                py::float_repr(secs)
            )),
        }
    }

    /// `reload_config()`: true when everything the reload applies was applied.
    pub async fn reload_config(&self) -> bool {
        let _one_at_a_time = self.reload_serial.lock().await;
        match self.reload_inner().await {
            Ok(applied) => applied,
            Err(e) => {
                self.journal
                    .error(&format!("Failed to reload configuration: {e}"));
                false
            }
        }
    }

    async fn reload_inner(&self) -> Result<bool, Fatal> {
        let j = &self.journal;
        j.info("Reloading configuration...", &[]);
        let read = settings::load(&self.config_path).map_err(|e| Fatal(e.to_string()))?;
        let old = self.settings();
        let (new, needs_restart) = keys::keep_restart_values(&old, read);
        if !needs_restart.is_empty() {
            j.error(&format!(
                "{} changed in config.yml; restart the container to apply (decided at startup, \
                 not by a reload). Keeping the old values.",
                needs_restart.join(" / ")
            ));
        }
        let count = |a: &[String], b: &[String]| {
            let b: std::collections::HashSet<&String> = b.iter().collect();
            let a: std::collections::HashSet<&String> = a.iter().collect();
            a.difference(&b).count()
        };
        let outcome = [
            (
                "added_allow_domains",
                count(&new.allow_domains, &old.allow_domains).to_string(),
            ),
            (
                "removed_allow_domains",
                count(&old.allow_domains, &new.allow_domains).to_string(),
            ),
            (
                "added_block_domains",
                count(&new.block_domains, &old.block_domains).to_string(),
            ),
            (
                "removed_block_domains",
                count(&old.block_domains, &new.block_domains).to_string(),
            ),
        ];

        // Squid's config first: the step most likely to be refused, and nothing is changed yet
        let (allowed, denied) = keys::squid_lists(&old, &new);
        let next = new.clone();
        let generated = self
            .with_squid(move |s| !s.enabled() || s.generate_for_reload(&allowed, &denied, &next))
            .await;
        if !generated {
            j.error("Failed to regenerate Squid config");
            return Ok(false);
        }

        // DNS, then the withdrawal of what it would no longer admit
        let check = self.dns.reload(Rules::build(&new, None)).await;
        for w in self.firewall.withdraw(check).await.map_err(gone)? {
            if w.removal.succeeded() {
                j.info(
                    "Domain admission withdrawn",
                    &[("domain", w.domain), ("reason", w.reason)],
                );
            }
        }

        // allow_ips / block_ips
        match self
            .firewall
            .setup_static_ips(new.allow_ips.clone(), new.block_ips.clone())
            .await
            .map_err(gone)?
        {
            Ok(true) => {}
            Ok(false) => {
                j.error("Static IP reload failed");
                return Ok(false);
            }
            Err(e) => return Err(Fatal(e.to_string())),
        }

        // Squid reads what was written above
        let reloaded = self
            .with_squid(|s| {
                if s.enabled() {
                    s.reload_config()
                } else {
                    Ok(true)
                }
            })
            .await
            .map_err(|e| Fatal(e.0))?;
        if !reloaded {
            j.error("Failed to reload Squid config");
            return Ok(false);
        }

        let switched = old.proxy.direct_egress_denied() != new.proxy.direct_egress_denied();
        *lock(&self.settings) = new.clone();
        self.with_squid(move |s| {
            s.set_settings(new);
            if switched {
                s.log_egress_mode();
            }
        })
        .await;
        if needs_restart.is_empty() {
            j.info("Configuration reloaded successfully", &outcome);
        } else {
            j.warning(
                &format!(
                    "Configuration reloaded; applied, but these need a restart: {}",
                    needs_restart.join(", ")
                ),
                &outcome,
            );
        }
        Ok(true)
    }

    /// `_domains_to_seed`: the exact `allow_domains` entries the relay does not answer for.
    fn domains_to_seed(&self, settings: &Settings) -> Vec<String> {
        let mut out = Vec::new();
        for domain in &settings.allow_domains {
            if domain.starts_with('.') {
                continue;
            }
            if is_relayed(settings, domain) {
                self.journal.info(
                    "Domain rule skipped: the relay answers for it",
                    &[("domain", domain.clone())],
                );
                continue;
            }
            out.push(domain.clone());
        }
        out
    }

    /// `_seed_allow_list` (#481): the allow list resolved into the ipsets behind DNS, a few names
    /// at a time, each lookup bounded. A name that fails or times out waits for its first query.
    pub async fn seed_allow_list(self: &Arc<Self>) {
        let settings = self.settings();
        let domains = self.domains_to_seed(&settings);
        if domains.is_empty() {
            return;
        }
        if settings.proxy.direct_egress_denied() {
            self.journal.info(
                "Allow list not seeded: direct egress denied",
                &[("domains", domains.len().to_string())],
            );
            return;
        }
        let timeout = self.timing.seed_lookup_timeout;
        self.journal.info(
            "Seeding the allow list in the background",
            &[
                ("domains", domains.len().to_string()),
                ("concurrency", SEED_CONCURRENCY.to_string()),
                ("lookup_timeout", seconds_g(timeout)),
            ],
        );
        let started = Instant::now();
        let permits = Arc::new(tokio::sync::Semaphore::new(SEED_CONCURRENCY));
        // A JoinSet, so that cancelling the seeding (cleanup) cancels every name with it
        let mut names = tokio::task::JoinSet::new();
        for domain in &domains {
            let (me, permits, domain) = (self.clone(), permits.clone(), domain.clone());
            names.spawn(async move {
                let Ok(_permit) = permits.acquire_owned().await else {
                    return Seeded::Failed;
                };
                me.journal
                    .info(&format!("Applying domain rule for: {domain}"), &[]);
                match tokio::time::timeout(timeout, me.apply_domain_rule(&domain)).await {
                    Ok(Ok(true)) => Seeded::Applied,
                    Ok(Ok(false)) => Seeded::Failed,
                    Ok(Err(e)) => {
                        me.journal.error(&format!("Seeding {domain} failed: {e}"));
                        Seeded::Failed
                    }
                    Err(_) => {
                        me.journal.warning(
                            &format!(
                                "Resolving {domain} timed out after {}; it is admitted on its \
                                 first DNS query instead",
                                seconds_g(timeout)
                            ),
                            &[],
                        );
                        Seeded::TimedOut
                    }
                }
            });
        }
        let mut outcomes = Vec::new();
        while let Some(done) = names.join_next().await {
            outcomes.push(done.unwrap_or(Seeded::Failed));
        }
        let n = |k: Seeded| outcomes.iter().filter(|o| **o == k).count();
        let (applied, failed, timed_out) =
            (n(Seeded::Applied), n(Seeded::Failed), n(Seeded::TimedOut));
        let summary = [
            ("domains", domains.len().to_string()),
            ("applied", applied.to_string()),
            ("failed", failed.to_string()),
            ("timed_out", timed_out.to_string()),
            ("seconds", format!("{:.1}", started.elapsed().as_secs_f64())),
        ];
        if failed > 0 || timed_out > 0 {
            self.journal.warning(
                "Allow list seeded with failures: those names are admitted on their first DNS \
                 query; check the gateway's resolver (127.0.0.11) if many failed",
                &summary,
            );
        } else {
            self.journal.info("Allow list seeded", &summary);
        }
    }

    /// `apply_domain_rule(domain, "allow")`: true when the name was admitted or the configuration
    /// says it is not to be (#548): blocked, ignored, a `deny` handler, relayed, direct egress
    /// denied, an address in a denied range. Only "not in allowlist" is a failure.
    async fn apply_domain_rule(&self, domain: &str) -> Result<bool, Fatal> {
        let j = &self.journal;
        let refused = |reason: String| {
            j.info(
                &format!("Domain rule refused: {reason}"),
                &[("domain", domain.to_string())],
            );
            reason != "not in allowlist"
        };
        if let Some(reason) = self.dns.admission_check().await.refusal(domain, &[]) {
            return Ok(refused(reason));
        }
        let Some((ips, _ttl)) = self.dns.resolve(domain).await else {
            j.error(&format!("Failed to resolve domain: {domain}"));
            return Ok(false);
        };
        // The lookup awaited, and a reload may have run meanwhile. The check is held until the
        // firewall has answered, so a reload waits for this admission and its withdrawal sees it.
        let held = self.dns.hold_check().await;
        if let Some(reason) = held.check.refusal(domain, &ips) {
            return Ok(refused(reason));
        }
        let mut ipv4 = Vec::new();
        for ip in &ips {
            match settings::ip::parse_address(ip) {
                Some(settings::ip::Address::V4(_)) => ipv4.push(ip.clone()),
                Some(_) => {}
                None => j.error(&format!("Invalid IP address: {ip}")),
            }
        }
        if ipv4.is_empty() {
            j.error(&format!("No IPv4 addresses found for domain: {domain}"));
            return Ok(false);
        }
        let count = ipv4.len();
        let admitted = self
            .firewall
            .setup_domain(domain.to_string(), ipv4)
            .await
            .map_err(gone)?;
        drop(held);
        if !admitted {
            j.error(&format!(
                "Failed to setup firewall rules for domain: {domain}"
            ));
            return Ok(false);
        }
        j.info(
            "Domain rule applied",
            &[
                ("domain", domain.to_string()),
                ("action", "allow".into()),
                ("ip_count", count.to_string()),
            ],
        );
        Ok(true)
    }
}

/// The firewall's owner thread is gone: only a panic in it, which aborts the process.
fn gone(e: crate::gateway::firewall_owner::OwnerGone) -> Fatal {
    Fatal(e.to_string())
}

#[cfg(test)]
mod tests;
