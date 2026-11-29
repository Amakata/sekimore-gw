//! The proxy part of `src/orchestrator.py`: what `__init__` decides for Squid (the credential it
//! starts with and the hold, #275), the steps `initialize`, `start` and `cleanup` take for it, the
//! credential watcher's tick (#193), `_regenerate_squid` and `_log_egress_mode` (#212).
//!
//! The last part of α6 runs these: [`SquidManager::new`] where `__init__` built the
//! `ProxyManager`, [`SquidManager::initialize`] / [`SquidManager::start`] /
//! [`SquidManager::stop`] at those steps, [`SquidManager::credential_tick`] every 5 s while
//! [`SquidManager::credential_watch_wanted`], and the name watch ([`super::watch`]) for
//! [`SquidManager::upstream_host_to_watch`].

use super::proxy::{Squid, SquidPaths, SquidSettings};
use super::store::{literal, Reading, StoreClient};
use super::watch::upstream_proxy_host_to_watch;
use super::{Journal, Raised};
use crate::gateway::runner::Runner;
use crate::settings::{DirectEgress, Secret, Settings};

/// `_proxy_credential_state`: what the store last said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialState {
    Unknown,
    Unreachable,
    Locked,
    None,
    Set,
}

impl CredentialState {
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialState::Unknown => "unknown",
            CredentialState::Unreachable => "unreachable",
            CredentialState::Locked => "locked",
            CredentialState::None => "none",
            CredentialState::Set => "set",
        }
    }
}

type Credential = (Secret, Secret);

/// The orchestrator's hold on Squid.
#[derive(Debug)]
pub struct SquidManager {
    settings: Settings,
    lan_subnets: Vec<String>,
    /// `proxy_manager`: None when `proxy.enabled` is false
    squid: Option<Squid>,
    store: StoreClient,
    state: CredentialState,
    /// the credential Squid's config was last written with, from the store
    applied: Option<Credential>,
    unusable_logged: bool,
    journal: Journal,
}

impl SquidManager {
    /// The proxy block of `SecurityGatewayOrchestrator.__init__`. `lan_subnets` are the detected
    /// ones (Squid's destination exceptions include them).
    pub fn new(
        settings: Settings,
        lan_subnets: &[String],
        paths: SquidPaths,
        store: StoreClient,
        runner: Box<dyn Runner>,
        journal: Journal,
    ) -> SquidManager {
        let mut m = SquidManager {
            settings,
            lan_subnets: lan_subnets.to_vec(),
            squid: None,
            store,
            state: CredentialState::Unknown,
            applied: None,
            unusable_logged: false,
            journal,
        };
        if m.settings.proxy.enabled {
            let (username, password, from_store) = m.upstream_proxy_credential();
            if let (true, Some(u), Some(p)) = (from_store, &username, &password) {
                if !u.expose().is_empty() && !p.expose().is_empty() {
                    m.state = CredentialState::Set;
                    m.applied = Some((u.clone(), p.clone()));
                }
            }
            let hold = m.store_holds_the_credential();
            if hold {
                m.journal.info(&m.hold_message(), &[]);
            }
            let (denied, allowed) = m.squid_destinations(&m.settings);
            let proxy = &m.settings.proxy;
            let squid_settings = SquidSettings {
                paths,
                port: 3128,
                cache_enabled: proxy.cache_enabled,
                cache_size_mb: proxy.cache_size_mb,
                upstream_proxy: proxy.upstream_proxy.clone(),
                upstream_proxy_tls: proxy.upstream_proxy_tls,
                upstream_dns: "127.0.0.11".into(),
                denied_destinations: denied,
                allowed_destinations: allowed,
            };
            m.squid = Some(Squid::new(
                squid_settings,
                username,
                password,
                hold,
                runner,
                m.journal.clone(),
            ));
        }
        m
    }

    /// `proxy_manager`
    pub fn squid(&mut self) -> Option<&mut Squid> {
        self.squid.as_mut()
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The config a reload swaps in (`self.config = new_config`); the keys that need a restart
    /// are the caller's to keep (`_keep_restart_values`).
    pub fn set_settings(&mut self, settings: Settings) {
        self.settings = settings;
    }

    /// `_squid_destinations`: Squid's denied destinations and their exceptions under `settings`.
    pub fn squid_destinations(&self, settings: &Settings) -> (Vec<String>, Vec<String>) {
        let mut allowed = settings.resolve_allow_cidrs.clone();
        allowed.extend(self.lan_subnets.iter().cloned());
        (settings.resolve_deny_cidrs.clone(), allowed)
    }

    pub fn credential_state(&self) -> CredentialState {
        self.state
    }

    /// Whether Squid's config was written with a credential from the store.
    pub fn credential_applied(&self) -> bool {
        self.applied.is_some()
    }

    /// Whether `initialize` starts the credential watcher: a Squid, and a relay (a store) to ask.
    pub fn credential_watch_wanted(&self) -> bool {
        self.squid.is_some() && !self.settings.relay_input_ports().is_empty()
    }

    /// The upstream proxy's name `initialize` starts the #456 watcher for, if any.
    pub fn upstream_host_to_watch(&self) -> Option<String> {
        let proxy = &self.settings.proxy;
        let host =
            upstream_proxy_host_to_watch(proxy.upstream_proxy.as_deref().filter(|_| proxy.enabled));
        host.filter(|_| self.squid.is_some())
    }

    /// `_upstream_proxy_credential`: the username and password Squid starts with, and whether
    /// they came from the store.
    fn upstream_proxy_credential(&mut self) -> (Option<Secret>, Option<Secret>, bool) {
        let proxy = &self.settings.proxy;
        let configured = (
            literal(proxy.upstream_proxy_username.as_ref()).cloned(),
            literal(proxy.upstream_proxy_password.as_ref()).cloned(),
        );
        let (state, credential) = self.read_credential_state(true);
        self.state = state;
        if state == CredentialState::Unreachable {
            return (configured.0, configured.1, false);
        }
        if let (CredentialState::Set, Some((u, p))) = (state, credential) {
            self.journal
                .info("Upstream proxy credential read from the secret store", &[]);
            return (Some(u), Some(p), true);
        }
        if state == CredentialState::Locked {
            if configured.0.is_some() || configured.1.is_some() {
                self.journal.info(
                    "Secret store locked; using the configured upstream proxy credential for now",
                    &[],
                );
            }
        } else if configured.1.is_some() {
            self.journal.info(
                "The upstream proxy password comes from config.yml, which the dev container \
                 can read. `sgw var set proxy_password` (or `sgw proxy-credential set`) moves it \
                 into the store",
                &[],
            );
        }
        (configured.0, configured.1, false)
    }

    /// `_read_proxy_credential_state`: `unreachable` / `locked` / `none` / `set`, and the pair.
    fn read_credential_state(&mut self, at_start: bool) -> (CredentialState, Option<Credential>) {
        let proxy = &self.settings.proxy;
        let reading = self.store.read_proxy_credential(
            proxy.upstream_proxy_username.as_ref().map(Secret::expose),
            proxy.upstream_proxy_password.as_ref().map(Secret::expose),
        );
        let reading = match reading {
            Ok(r) => r,
            Err(e) => {
                if at_start {
                    self.journal.info(
                        &format!(
                            "Secret store not reachable ({e}); using the configured credential"
                        ),
                        &[],
                    );
                }
                return (CredentialState::Unreachable, None);
            }
        };
        if let Reading::Unusable(why) = reading {
            if !self.unusable_logged {
                self.journal.error(&format!(
                    "the stored upstream proxy credential is not usable: {why}; \
                     re-run `sgw proxy-credential set`"
                ));
                self.unusable_logged = true;
            }
            return (CredentialState::None, None);
        }
        self.unusable_logged = false;
        match reading {
            Reading::Set(u, p) => (CredentialState::Set, Some((u, p))),
            Reading::Locked => (CredentialState::Locked, None),
            _ => (CredentialState::None, None),
        }
    }

    /// `_store_holds_the_credential` (#275, #533).
    fn store_holds_the_credential(&self) -> bool {
        let proxy = &self.settings.proxy;
        if proxy.upstream_proxy.as_deref().is_none_or(str::is_empty) {
            return false;
        }
        if literal(proxy.upstream_proxy_username.as_ref()).is_some()
            && literal(proxy.upstream_proxy_password.as_ref()).is_some()
        {
            return false;
        }
        if self.applied.is_some() {
            return false;
        }
        if self.state == CredentialState::Locked {
            return true;
        }
        if self.unusable_logged {
            return true;
        }
        self.state == CredentialState::Unreachable && self.settings.has_git_relay()
    }

    /// `_hold_message`
    fn hold_message(&self) -> String {
        let why = if self.unusable_logged {
            "the stored one cannot be used (see the error above)"
        } else if self.state == CredentialState::Unreachable {
            "the secret store is not reachable yet"
        } else {
            "the secret store is locked"
        };
        format!(
            "Upstream proxy credential: {why}, so Squid answers 503 \
             (the store is locked; sgw unlock) instead of relaying the upstream's 407"
        )
    }

    /// `_follow_store_hold`
    fn follow_store_hold(&mut self, reload: bool) -> Result<(), Raised> {
        let want = self.store_holds_the_credential();
        let Some(squid) = self.squid.as_mut() else {
            return Ok(());
        };
        if want == squid.hold_for_store {
            return Ok(());
        }
        squid.hold_for_store = want;
        if !reload {
            return Ok(());
        }
        if !self.regenerate()? {
            if let Some(squid) = self.squid.as_mut() {
                squid.hold_for_store = !want;
            }
            return Ok(());
        }
        if want {
            self.journal.info(&self.hold_message(), &[]);
        } else {
            self.journal.info(
                "Upstream proxy credential: the hold is lifted; Squid forwards again",
                &[],
            );
        }
        Ok(())
    }

    /// `_regenerate_squid`: write the config from the current settings and reload Squid.
    pub fn regenerate(&mut self) -> Result<bool, Raised> {
        let allow = self.settings.proxy_allow_domains();
        let denied = self.settings.proxy_denied_domains();
        let Some(squid) = self.squid.as_mut() else {
            return Ok(false);
        };
        if !squid.generate_config(&allow, &denied) {
            self.journal.error("could not regenerate Squid's config");
            return Ok(false);
        }
        if !squid.reload_config()? {
            self.journal.error("Squid did not reload");
            return Ok(false);
        }
        Ok(true)
    }

    /// One turn of `_watch_proxy_credential`: `_proxy_credential_tick`, with the watcher's
    /// handler around it.
    pub fn credential_tick(&mut self) {
        if let Err(e) = self.proxy_credential_tick() {
            self.journal
                .error(&format!("upstream proxy credential watcher: {e}"));
        }
    }

    fn proxy_credential_tick(&mut self) -> Result<(), Raised> {
        let (state, credential) = self.read_credential_state(false);
        if state != self.state {
            self.journal.info(
                &format!(
                    "Upstream proxy credential: {} -> {}",
                    self.state.as_str(),
                    state.as_str()
                ),
                &[],
            );
            self.state = state;
        }
        let applying =
            state == CredentialState::Set && credential.is_some() && credential != self.applied;
        self.follow_store_hold(!applying)?;
        let (CredentialState::Set, Some(credential)) = (state, credential) else {
            return Ok(());
        };
        if Some(&credential) == self.applied.as_ref() {
            return Ok(());
        }
        // `_apply_proxy_credential`
        let Some(squid) = self.squid.as_mut() else {
            return Ok(());
        };
        squid.username = Some(credential.0.clone());
        squid.password = Some(credential.1.clone());
        if !self.regenerate()? {
            return Ok(());
        }
        self.applied = Some(credential);
        self.journal
            .info("Upstream proxy credential applied to Squid", &[]);
        Ok(())
    }

    /// `initialize`'s step 6: Squid's config from `config.yml`'s lists. A failure is logged and
    /// the gateway carries on.
    pub fn initialize(&mut self) -> bool {
        let allow = self.settings.proxy_allow_domains();
        let denied = self.settings.proxy_denied_domains();
        let Some(squid) = self.squid.as_mut() else {
            return true;
        };
        if squid.generate_config(&allow, &denied) {
            self.journal.info("Squid proxy config generated", &[]);
            true
        } else {
            self.journal.error("Failed to generate Squid config");
            false
        }
    }

    /// `start`'s step for Squid. A failure is logged and the gateway carries on; `Err` is what
    /// Python let out of `start()`.
    pub fn start(&mut self) -> Result<bool, Raised> {
        let Some(squid) = self.squid.as_mut() else {
            return Ok(true);
        };
        if squid.start()? {
            return Ok(true);
        }
        self.journal.error("Failed to start Squid proxy");
        Ok(false)
    }

    /// `cleanup`'s step for Squid.
    pub fn stop(&mut self) -> Result<bool, Raised> {
        match self.squid.as_mut() {
            Some(squid) => squid.stop(),
            None => Ok(true),
        }
    }

    /// `_log_egress_mode` (#212): once, at start-up.
    pub fn log_egress_mode(&self) {
        let proxy = &self.settings.proxy;
        if !proxy.uses_upstream() {
            return;
        }
        let upstream = proxy.upstream_proxy.clone().unwrap_or_default();
        if proxy.direct_egress == DirectEgress::Deny {
            self.journal.info(
                "Egress: direct egress denied; dev reaches allow_domains only through the \
                 upstream proxy",
                &[("upstream_proxy", upstream)],
            );
            return;
        }
        self.journal.warning(
            "direct egress is allowed: dev's traffic to allow_domains bypasses the upstream \
             proxy; set proxy.direct_egress: deny to force it through Squid",
            &[("upstream_proxy", upstream)],
        );
    }
}

#[cfg(test)]
mod tests;
