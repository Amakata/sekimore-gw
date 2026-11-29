//! The parts the core drives, as the core sees them: the firewall's owner, the DNS server,
//! Squid's management and the host-side rules. Each is a trait so the equivalence harness can put
//! a recording fake in its place (the `orchestrator` comparison), as the Python side replaces
//! `self.firewall`, `self.ip_manager`, `self.dns_server`, `self.proxy_manager` and
//! `self.host_enforcement`. The production implementations are here too, and do nothing but
//! hand the call on.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::gateway::dns::{self, AdmissionCheck, DnsServer, HeldCheck, Running};
use crate::gateway::firewall_owner::{FirewallHandle, OwnerGone, Withdrawal};
use crate::gateway::host_enforcement::{self, HostEnforcement};
use crate::gateway::runner::Runner;
use crate::gateway::squid::manager::SquidManager;
use crate::gateway::squid::watch::{Observation, UpstreamNameWatch};
use crate::gateway::squid::Raised;
use crate::gateway::static_ips::RangeError;
use crate::settings::rules::Rules;
use crate::settings::Settings;

/// The gateway's own tables (`self.firewall` and `self.ip_manager`), through one owner (S3).
#[async_trait]
pub trait FirewallPort: Send + Sync {
    /// `initialize_firewall`
    async fn initialize(&self) -> Result<bool, OwnerGone>;
    /// `ip_manager.setup_static_ips`
    async fn setup_static_ips(
        &self,
        allow: Vec<String>,
        block: Vec<String>,
    ) -> Result<Result<bool, RangeError>, OwnerGone>;
    /// `setup_static_ip_rules(allow_static_ips, block_static_ips)`
    async fn setup_static_ip_rules(&self) -> Result<bool, OwnerGone>;
    /// `enable_block_logging`
    async fn enable_block_logging(&self) -> Result<bool, OwnerGone>;
    /// `setup_domain` (the seeding; DNS admits through [`dns::Admit`])
    async fn setup_domain(&self, domain: String, ips: Vec<String>) -> Result<bool, OwnerGone>;
    /// `_withdraw_refused_admissions`: one job over every tracked domain
    async fn withdraw(&self, check: AdmissionCheck) -> Result<Vec<Withdrawal>, OwnerGone>;
    /// `firewall.cleanup()` then `ip_manager.cleanup()`
    async fn cleanup(&self) -> Result<(), OwnerGone>;
}

#[async_trait]
impl FirewallPort for FirewallHandle {
    async fn initialize(&self) -> Result<bool, OwnerGone> {
        FirewallHandle::initialize(self).await
    }
    async fn setup_static_ips(
        &self,
        allow: Vec<String>,
        block: Vec<String>,
    ) -> Result<Result<bool, RangeError>, OwnerGone> {
        FirewallHandle::setup_static_ips(self, allow, block).await
    }
    async fn setup_static_ip_rules(&self) -> Result<bool, OwnerGone> {
        FirewallHandle::setup_static_ip_rules(self).await
    }
    async fn enable_block_logging(&self) -> Result<bool, OwnerGone> {
        FirewallHandle::enable_block_logging(self).await
    }
    async fn setup_domain(&self, domain: String, ips: Vec<String>) -> Result<bool, OwnerGone> {
        FirewallHandle::setup_domain(self, domain, ips).await
    }
    async fn withdraw(&self, check: AdmissionCheck) -> Result<Vec<Withdrawal>, OwnerGone> {
        FirewallHandle::withdraw(self, move |d, addresses| check.refusal(d, addresses)).await
    }
    async fn cleanup(&self) -> Result<(), OwnerGone> {
        FirewallHandle::cleanup(self).await
    }
}

/// The DNS server (`self.dns_server`), as the core uses it.
#[async_trait]
pub trait DnsPort: Send + Sync {
    /// `await dns_server.start()` up to the point it serves: the database, the bind address, the
    /// sockets. An error is what Python's `start()` raised (its "Fatal error").
    async fn start(&self) -> Result<(), String>;
    /// `dns_server.stop()`
    async fn stop(&self);
    /// `_apply_to_dns`: the reload's lists; returns once every admission decided on the old ones
    /// has reached the firewall, with the check the withdrawal asks
    async fn reload(&self, rules: Rules) -> AdmissionCheck;
    /// The check in force now (the seeding asks it before its lookup)
    async fn admission_check(&self) -> AdmissionCheck;
    /// The check in force now, held: a reload waits until it is dropped (the seeding holds it
    /// from its second question to the firewall's answer, as DNS's own admission does)
    async fn hold_check(&self) -> HeldCheck;
    /// `_resolve_domain(domain, "A")`: the seeding's lookup
    async fn resolve(&self, domain: &str) -> Option<(Vec<String>, u32)>;
}

/// The real server, started on port 53 of the address it detects.
pub struct LiveDns {
    pub server: Arc<DnsServer>,
    pub runner: Mutex<Box<dyn Runner>>,
    pub port: u16,
    running: tokio::sync::Mutex<Option<Running>>,
}

impl LiveDns {
    pub fn new(server: Arc<DnsServer>, runner: Box<dyn Runner>, port: u16) -> LiveDns {
        LiveDns {
            server,
            runner: Mutex::new(runner),
            port,
            running: tokio::sync::Mutex::new(None),
        }
    }
}

#[async_trait]
impl DnsPort for LiveDns {
    async fn start(&self) -> Result<(), String> {
        self.server.init_db().map_err(|e| e.to_string())?;
        let server = self.server.clone();
        let bind_ip: Ipv4Addr = {
            let mut runner = self.runner.lock().unwrap_or_else(|e| e.into_inner());
            server.detect_bind_ip(runner.as_mut())
        };
        let running = self
            .server
            .start_on(bind_ip, self.port, dns::hostname_from_env())
            .await
            .map_err(|e| e.to_string())?;
        *self.running.lock().await = Some(running);
        Ok(())
    }
    async fn stop(&self) {
        if let Some(r) = self.running.lock().await.take() {
            r.stop();
        }
    }
    async fn reload(&self, rules: Rules) -> AdmissionCheck {
        self.server.reload(rules).await;
        self.server.admission_check().await
    }
    async fn admission_check(&self) -> AdmissionCheck {
        self.server.admission_check().await
    }
    async fn hold_check(&self) -> HeldCheck {
        self.server.hold_check().await
    }
    async fn resolve(&self, domain: &str) -> Option<(Vec<String>, u32)> {
        self.server.resolve(domain, "A").await
    }
}

/// Squid's management (`self.proxy_manager` and the orchestrator's proxy methods), as the core
/// uses it. The production one is [`SquidManager`]; its blocking calls are made on the blocking
/// pool by the core.
pub trait SquidPort: Send {
    /// `self.proxy_manager is not None`
    fn enabled(&mut self) -> bool;
    /// `_log_egress_mode`
    fn log_egress_mode(&self);
    /// `initialize`'s step 6
    fn initialize(&mut self) -> bool;
    /// `start`'s Squid line
    fn start(&mut self) -> Result<bool, Raised>;
    /// `cleanup`'s Squid line
    fn stop(&mut self) -> Result<bool, Raised>;
    /// `self.proxy_manager and _relay_ports_of(self.config)`
    fn credential_watch_wanted(&self) -> bool;
    /// One turn of `_watch_proxy_credential`
    fn credential_tick(&mut self);
    /// The upstream proxy's name to watch (#456)
    fn upstream_host_to_watch(&self) -> Option<String>;
    /// The reload's `generate_config(allowed, denied)` with the destinations `next` gives;
    /// the old destinations are put back when it fails
    fn generate_for_reload(
        &mut self,
        allowed: &[String],
        denied: &[String],
        next: &Settings,
    ) -> bool;
    /// `proxy_manager.reload_config()`
    fn reload_config(&mut self) -> Result<bool, Raised>;
    /// `self.config = new_config`, as far as the proxy part reads it
    fn set_settings(&mut self, settings: Settings);
    /// The second half of one turn of the name watcher (the first half, the lookup, is made
    /// without holding Squid)
    fn name_watch_act(&mut self, watch: &mut UpstreamNameWatch, seen: Observation, now: f64);
}

impl SquidPort for SquidManager {
    fn enabled(&mut self) -> bool {
        self.squid().is_some()
    }
    fn log_egress_mode(&self) {
        SquidManager::log_egress_mode(self)
    }
    fn initialize(&mut self) -> bool {
        SquidManager::initialize(self)
    }
    fn start(&mut self) -> Result<bool, Raised> {
        SquidManager::start(self)
    }
    fn stop(&mut self) -> Result<bool, Raised> {
        SquidManager::stop(self)
    }
    fn credential_watch_wanted(&self) -> bool {
        SquidManager::credential_watch_wanted(self)
    }
    fn credential_tick(&mut self) {
        SquidManager::credential_tick(self)
    }
    fn upstream_host_to_watch(&self) -> Option<String> {
        SquidManager::upstream_host_to_watch(self)
    }
    fn generate_for_reload(
        &mut self,
        allowed: &[String],
        denied: &[String],
        next: &Settings,
    ) -> bool {
        let (deny_dest, allow_dest) = self.squid_destinations(next);
        let Some(squid) = self.squid() else {
            return true;
        };
        let kept = (
            std::mem::replace(&mut squid.settings.denied_destinations, deny_dest),
            std::mem::replace(&mut squid.settings.allowed_destinations, allow_dest),
        );
        if squid.generate_config(allowed, denied) {
            return true;
        }
        (
            squid.settings.denied_destinations,
            squid.settings.allowed_destinations,
        ) = kept;
        false
    }
    fn reload_config(&mut self) -> Result<bool, Raised> {
        match self.squid() {
            Some(squid) => squid.reload_config(),
            None => Ok(true),
        }
    }
    fn set_settings(&mut self, settings: Settings) {
        SquidManager::set_settings(self, settings)
    }
    fn name_watch_act(&mut self, watch: &mut UpstreamNameWatch, seen: Observation, now: f64) {
        if let Some(squid) = self.squid() {
            watch.act(seen, now, squid);
        }
    }
}

/// The host-side rules (`self.host_enforcement`).
pub trait HostPort: Send {
    /// `apply`
    fn apply(&mut self) -> Result<bool, host_enforcement::Raised>;
    /// One turn of `watch`
    fn watch_tick(&mut self);
}

impl HostPort for HostEnforcement {
    fn apply(&mut self) -> Result<bool, host_enforcement::Raised> {
        HostEnforcement::apply(self)
    }
    fn watch_tick(&mut self) {
        HostEnforcement::watch_tick(self)
    }
}
