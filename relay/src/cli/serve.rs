//! `serve`: starts the Web UI, and SSH (git), HTTP (the API) and the 443 passthrough when the
//! configuration declares a relay.
//!
//! 0.2.0: one SSH listener per git-relay domain (i.e. per upstream). An SSH exec carries no hostname,
//! so the upstream is determined by the port the connection arrived on, and the session is handled with that
//! upstream's own `GitContext` (upstream git, GitHub client, known_hosts). With a single upstream this is the same setup as 0.1.x.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use super::operator::{build_github_for, open_audit, resolve};
use crate::api::types::GitDomain;
use crate::api::{self, ApiContext, ProjectBoards};
use crate::audit::Actor;
use crate::config::{HttpsMode, Resolved, Upstream};
use crate::git::agent_check::{auth_sock_from_env, preflight_agent};
use crate::git::agent_proxy::{KeyState, SigningAgent};
use crate::git::upstream_ssh::OpenSshUpstream;
use crate::git::{GitContext, UpstreamGit};
use crate::github::upstream_token::SecretSource;
use crate::passthrough::{Passthrough, SniTarget};
use crate::paths;
use crate::ssh::authorized_keys::AuthorizedKeys;
use crate::ssh::{load_or_create_host_key, server_config, SshServer};
use crate::store;
use crate::tokens::TokenStore;
use crate::webui::CredentialState;

pub const MAX_AUTHORIZED_KEYS: usize = 64;

/// #205: one WARN at start when the upstream proxy negotiates a TLS 1.2 suite with no forward
/// secrecy.
///
/// Worth saying on both routes. On the via-Squid route it is the whole reason the detour exists,
/// and the operator should know their proxy traffic is not forward secret; on the direct route the
/// relay would not have got this far, but a proxy that *can* do ECDHE and merely prefers RSA is
/// still a finding. Best effort throughout: `openssl_brief` gives nothing when openssl is missing
/// or the endpoint is silent, and nothing is not a finding.
async fn warn_if_no_forward_secrecy(px: &crate::config::ProxySpec) {
    let Ok(url) = url::Url::parse(&px.url) else {
        return;
    };
    let Some(host) = url.host_str() else { return };
    if url.scheme() != "https" {
        return;
    }
    let port = url.port_or_known_default().unwrap_or(3128);
    let lines = crate::netutil::openssl_brief(host, port).await;
    if crate::netutil::is_rsa_key_exchange(&lines) {
        log::warn!(
            "upstream proxy {} negotiates RSA key exchange: no forward secrecy ({})",
            px.url,
            lines.join("; ")
        );
    }
}

/// Open the secret store and unlock it if the deployment said to. Returns where the rest of the
/// process should read secrets from, and the store itself when there is one to serve.
///
/// This runs before the upstream loop because the upstream token lives in the store now (0.2.18):
/// the loop needs something to read it through, and `serve` is the one process that holds the key.
/// The control socket is started *after* the loop instead — it has to be able to tell the token
/// caches to drop what they hold when someone locks the store, and those caches do not exist yet.
fn open_secret_store(
    r: &Resolved,
) -> (
    SecretSource,
    Option<Arc<tokio::sync::Mutex<store::SecretStore>>>,
) {
    // The store starts locked. The control socket is what a person unlocks it through, and it
    // lives beside the state rather than on the agent-facing API — an agent able to ask the relay
    // to unlock itself would make the passphrase pointless.
    let mut store = match store::SecretStore::open(&r.paths.secrets) {
        Ok(s) => s,
        Err(e) => {
            log::error!("secret store unavailable ({e}); no secret can be read");
            return (SecretSource::Unavailable(e.to_string()), None);
        }
    };
    // 0.2.17: unlock without a person, when the deployment asked for that. The passphrase comes
    // from outside the worktree either way — the agent can write `.devcontainer/.env`, so anything
    // reachable from there would be its own passphrase.
    match store_passphrase(&r.relay.store.unlock) {
        Ok(None) => {}
        Ok(Some(pass)) => {
            let outcome = match store.is_initialised() {
                // Not `unwrap_or(false)`: a database that cannot be read would then be treated as
                // a new store, and the error the operator needs to see would be replaced by
                // "already initialised" from the attempt to create one.
                Err(e) => Err(e),
                Ok(true) => store.unlock(&pass),
                Ok(false) => store.initialise(
                    &pass,
                    store::crypto::Kdf::Argon2id,
                    store::crypto::KdfParams::default(),
                ),
            };
            match outcome {
                // Loud on purpose: a passphrase that lives in a file or an environment is a
                // development convenience, and a deployment that ends up with one should find it
                // in the log rather than in a review a year later.
                Ok(()) => log::warn!(
                    "secret store unlocked from configuration — the passphrase is at rest; \
                     relay.store.unlock: prompt is what a deployment wants"
                ),
                Err(e) => log::error!("secret store stays locked: {e}"),
            }
        }
        Err(e) => log::error!("secret store stays locked: {e}"),
    }
    let store = Arc::new(tokio::sync::Mutex::new(store));
    (SecretSource::InProcess(store.clone()), Some(store))
}

/// What the configuration asks of `serve`, decided as `needs-relay` decides it.
enum RelayWanted {
    Yes,
    /// No git-relay handler: the Web UI alone
    No,
    /// The relay's part of the configuration is invalid: the Web UI alone, and the error logged
    Invalid(String),
}

fn relay_wanted(path: &Path) -> RelayWanted {
    let loaded = match crate::config::load(path) {
        Ok(l) => l,
        Err(e) => return RelayWanted::Invalid(e.to_string()),
    };
    match loaded.needs_relay() {
        Ok(true) => RelayWanted::Yes,
        Ok(false) => RelayWanted::No,
        Err(e) => RelayWanted::Invalid(e.to_string()),
    }
}

/// `serve`: the Web UI, always, and the relay when the configuration declares one (0.3.0-alpha.4).
///
/// **The Web UI comes first and stays.** Its listener opens before anything of the relay, and
/// nothing the relay does takes it down (property S9 of the 0.3.0 plan): with no relay configured,
/// or an invalid one, or a relay that fails to start, `serve` keeps serving the UI alone and
/// opens, creates and writes nothing else — no SSH, API or 443 listener, no control socket, no
/// store, no host key, nothing under the relay's state directory.
///
/// The relay runs on a runtime of its own, on its own thread. When it fails, that runtime is
/// dropped with every task it spawned (the control socket, the signing agent, the refreshers),
/// so what is left is exactly the UI-only shape — not a half-started relay.
pub async fn serve(path: &Path) -> anyhow::Result<()> {
    let (credential_tx, credential_rx) = watch::channel(CredentialState::Unreachable);
    match crate::webui::bind().await {
        Ok(listener) => {
            if let Ok(a) = listener.local_addr() {
                log::info!("web ui listening on {a}");
            }
            let view = crate::webui::UiView::from_env(path.to_path_buf(), credential_rx);
            tokio::spawn(crate::webui::serve(view, listener));
        }
        Err(e) => log::error!("web ui: cannot listen: {e:#}"),
    }

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let relay = match relay_wanted(path) {
        RelayWanted::Yes => Some(RelayThread::start(path, credential_tx)),
        RelayWanted::No => {
            // at warn, the level `serve` logs at by default: the line start-relay.sh used to print
            log::warn!(
                "no git-relay handler in {}: serving the Web UI only",
                path.display()
            );
            None
        }
        RelayWanted::Invalid(e) => {
            log::error!("sekimore-relay: {e}");
            log::error!("the relay's configuration is invalid: serving the Web UI only");
            None
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => log::info!("SIGINT: shutting down"),
        _ = sigterm.recv() => log::info!("SIGTERM: shutting down"),
    }
    if let Some(r) = relay {
        r.stop().await;
    }
    Ok(())
}

/// The relay's thread and the way to stop it.
struct RelayThread {
    stop: tokio::sync::oneshot::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RelayThread {
    fn start(path: &Path, credential: watch::Sender<CredentialState>) -> RelayThread {
        let (stop, stop_rx) = tokio::sync::oneshot::channel();
        let path = path.to_path_buf();
        let thread = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_name("relay-worker")
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        log::error!(
                            "relay: cannot start its runtime: {e}; serving the Web UI only"
                        );
                        return;
                    }
                };
                if let Err(e) = rt.block_on(relay(&path, credential.clone(), stop_rx)) {
                    log::error!("relay: {e:#}");
                    log::error!("the relay stopped: serving the Web UI only");
                }
                // every task the relay spawned goes with its runtime
                rt.shutdown_timeout(Duration::from_secs(2));
                let _ = credential.send(CredentialState::Unreachable);
            });
        let thread = match thread {
            Ok(t) => Some(t),
            Err(e) => {
                log::error!("relay: cannot start its thread: {e}; serving the Web UI only");
                None
            }
        };
        RelayThread { stop, thread }
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread {
            let _ = tokio::task::spawn_blocking(move || thread.join()).await;
        }
    }
}

/// #194: the upstream proxy credential's state for the Web UI, as the Python UI read it over the
/// control socket (`read_proxy_credential`): the per-person value first, then the record from
/// before them. Only the state leaves here; the value is dropped where it is read.
fn credential_state(store: &store::SecretStore, user_key: &str) -> CredentialState {
    match store.get(crate::vars::NAMESPACE, user_key) {
        Err(store::StoreError::Locked) => return CredentialState::Locked,
        Err(_) => return CredentialState::Unreachable,
        Ok(Some(user)) if !user.as_bytes().is_empty() => {
            let Ok(user) = std::str::from_utf8(user.as_bytes()) else {
                return CredentialState::Unreachable;
            };
            // Squid writes it into `login=<user>:<pass>`, where a space ends the option (#271)
            return if user.chars().all(|c| ('!'..='~').contains(&c)) {
                CredentialState::Set
            } else {
                CredentialState::Unusable
            };
        }
        Ok(_) => {}
    }
    match store.get(
        crate::proxy_credential::NAMESPACE,
        crate::proxy_credential::NAME,
    ) {
        Err(store::StoreError::Locked) => CredentialState::Locked,
        Err(_) => CredentialState::Unreachable,
        Ok(None) => CredentialState::NotSet,
        Ok(Some(old)) => {
            let parsed: Option<serde_json::Value> = std::str::from_utf8(old.as_bytes())
                .ok()
                .and_then(|t| serde_json::from_str(t).ok());
            let Some(serde_json::Value::Object(o)) = parsed else {
                return CredentialState::Unusable;
            };
            let (Some(user), Some(_)) = (o.get("username"), o.get("password")) else {
                return CredentialState::Unusable;
            };
            let empty = match user {
                serde_json::Value::Null => true,
                serde_json::Value::Bool(b) => !b,
                serde_json::Value::Number(n) => n.as_f64() == Some(0.0),
                serde_json::Value::String(s) => s.is_empty(),
                serde_json::Value::Array(a) => a.is_empty(),
                serde_json::Value::Object(m) => m.is_empty(),
            };
            if empty {
                CredentialState::NotSet
            } else {
                CredentialState::Set
            }
        }
    }
}

/// Keeps the Web UI's [`CredentialState`] current: once a second, for the key `config.yml` names
/// now (the Python UI asked per request, reading the file each time).
fn spawn_credential_state(
    store: Arc<tokio::sync::Mutex<store::SecretStore>>,
    config: std::path::PathBuf,
    tx: watch::Sender<CredentialState>,
) {
    tokio::spawn(async move {
        loop {
            let c = config.clone();
            let key =
                tokio::task::spawn_blocking(move || crate::webui::config_api::proxy_user_key(&c))
                    .await
                    .unwrap_or_else(|_| crate::proxy_credential::VAR_USER.to_string());
            let state = credential_state(&*store.lock().await, &key);
            tx.send_if_modified(|v| {
                let changed = *v != state;
                *v = state;
                changed
            });
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

/// The relay: SSH, the API and the 443 passthrough, as `serve` was before the Web UI joined it.
async fn relay(
    path: &Path,
    credential: watch::Sender<CredentialState>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let audit = open_audit(&r)?;
    let upstreams_summary = r
        .upstreams
        .iter()
        .map(|u| format!("{}→{} (ssh :{})", u.domain, u.host, u.listen.port()))
        .collect::<Vec<_>>()
        .join(", ");
    log::info!(
        "sekimore-relay {} starting (project={}, upstreams: {})",
        env!("CARGO_PKG_VERSION"),
        r.project.name,
        upstreams_summary
    );

    let host_key = load_or_create_host_key(&r.paths.host_key)?;
    let keys = Arc::new(AuthorizedKeys::new(
        &r.paths.authorized_keys,
        MAX_AUTHORIZED_KEYS,
    ));

    // Warnings that do not stop startup (agent / keys; the per-upstream ones are in the loop below)
    let sock = auth_sock_from_env();
    match preflight_agent(sock.as_deref()).await {
        Ok(n) => log::info!("ssh-agent: {n} identities"),
        Err(e) => log::warn!("ssh-agent not usable yet: {e}"),
    }
    if keys.count() == 0 {
        log::warn!("authorized_keys is empty; agents must bootstrap (POST /bootstrap) or the operator must `add-key`");
    }

    // The secret store before the loop: the upstream token lives in it (0.2.18), so each upstream
    // needs somewhere to read it from.
    let (secrets, secret_store) = open_secret_store(&r);
    // #151: the upstream proxy's credential is in the store too. Keep it current for everything that
    // goes through the proxy — the passthrough and every GitHub client built below read it per
    // connection, from the cell this fills.
    crate::proxy_credential::spawn_refresher(r.proxy.as_ref(), secrets.clone());
    // #334: the per-person values ssh_options refer to, kept current the same way; the upstream
    // ssh fills them in when it spawns
    let vars = crate::vars::Vars::new();
    crate::vars::spawn_refresher(vars.clone(), r.var_refs(), secrets.clone());

    // #59: the filtered signing agent. Started before the upstream loop so that `/bootstrap` can
    // report the socket from the first request, and kept out of the loop because the key belongs
    // to the person, not to an upstream. #859: its fingerprint may be one of those values
    let signing = start_signing_agent(&r, sock.as_deref(), audit.clone(), &vars).await;
    // #192: an `https://` proxy (`proxy.upstream_proxy_tls`) is spoken to over TLS, trusting the
    // same roots as the GitHub client (platform, SSL_CERT_FILE, relay.ca_file)
    crate::netutil::init_proxy_tls(r.relay.ca_file.as_deref()).context("proxy TLS roots")?;
    if let Some(px) = &r.proxy {
        // #205: which of the two routes this relay is on. The operator reads this line when a
        // relayed HTTPS path fails, and "through Squid" against "by myself" is the first thing
        // that has to be clear.
        match px.via_squid {
            Some(sq) => log::info!(
                "upstream proxy {} via the local Squid (127.0.0.1:{sq}): Squid speaks TLS to it",
                px.url
            ),
            None => log::info!(
                "upstream proxy {} ({})",
                px.url,
                if px.url.starts_with("https://") {
                    "TLS to the proxy, then CONNECT"
                } else {
                    "plain CONNECT"
                }
            ),
        }
        // #205: whichever route is taken, say so once when the upstream negotiates a cipher
        // suite with no forward secrecy. Detached: it shells out to openssl with a five-second
        // bound, and a silent upstream must not hold up the listeners coming up.
        let px = px.clone();
        tokio::spawn(async move { warn_if_no_forward_secrecy(&px).await });
    }
    let mut token_caches: Vec<Arc<crate::github::upstream_token::UpstreamTokenStore>> = Vec::new();

    // Per upstream: GitHub client, upstream git, SSH listener. The russh config, keys and session limit are shared
    let ssh_config = Arc::new(server_config(host_key, r.relay.limits.session_timeout));
    let sessions = Arc::new(Semaphore::new(r.relay.limits.max_sessions.max(1)));
    let mut relays = crate::forge::Relays::new();
    let mut ssh_servers = Vec::new();
    // #485: follows an upstream answer that leaves the API host (a job's log), for the built-in
    // client and for a sidecar's reply alike, from the gateway and under its own rules
    let fetcher = Arc::new(crate::github::redirect::Fetcher::new(
        &crate::github::http::HttpOptions {
            ca_file: r.relay.ca_file.as_deref(),
            proxy: r.proxy.as_ref(),
            ..Default::default()
        },
        audit.clone(),
        crate::paths::github_route(r.proxy.as_ref()),
    )?);
    for up in &r.upstreams {
        let (github, upstream_tokens, _http) = build_github_for(
            &r,
            up,
            audit.clone(),
            secrets.clone(),
            Some(fetcher.clone()),
        )?;
        token_caches.push(upstream_tokens.clone());
        // A locked store is not "no token" — it is a token nobody can read yet, and the answer is
        // the passphrase rather than a login. Say which, because they send the operator to
        // different commands.
        let which_upstream = if up.is_default {
            String::new()
        } else {
            format!(" --upstream {}", up.domain)
        };
        match upstream_tokens.load().await {
            Ok(Some(_)) => {}
            Ok(None) => log::warn!(
                "[{}] no upstream API token; PR/API operations will fail until `sekimore-relay login{}`",
                up.domain,
                which_upstream
            ),
            Err(e) => log::warn!(
                "[{}] the upstream API token cannot be read yet: {e}",
                up.domain
            ),
        }
        let upstream: Arc<dyn UpstreamGit> = build_upstream(&r, up, &vars);
        if let Err(e) = upstream.preflight().await {
            log::warn!("[{}] upstream preflight: {}", up.domain, e.message);
        }
        // #328: the git path reaches the upstream through the github forge relay, built in — even
        // where the agent's API goes through a sidecar (#329), so a push does not depend on one
        let forge: Arc<dyn crate::forge::ForgeRelay> =
            Arc::new(crate::forge::github::GitHubRelay::new(github));
        let api_relay: Arc<dyn crate::forge::ForgeRelay> = match sidecar_for(&r, &up.domain) {
            Some((name, s)) => {
                log::info!(
                    "[{}] the agent's API goes through the {name} relay sidecar at {}",
                    up.domain,
                    s.socket.display()
                );
                Arc::new(crate::forge::sidecar::SocketRelay::new(
                    name,
                    &s.socket,
                    crate::forge::sidecar::UpstreamApi {
                        api_base: up.api_base.clone(),
                        graphql_base: up.graphql_base.clone(),
                        response_cap: Some(r.relay.limits.upstream_body_max_bytes),
                    },
                    upstream_tokens.clone(),
                    audit.clone(),
                    s.resources.clone(),
                    fetcher.clone(),
                ))
            }
            None => forge.clone(),
        };
        relays.insert(up.domain.clone(), api_relay);

        let git_ctx = Arc::new(GitContext {
            project: r.project.clone(),
            host: up.domain.clone(),
            upstream,
            forge: Some(forge),
            audit: audit.clone(),
            limits: r.relay.limits.clone(),
        });
        let ssh = SshServer::shared(
            ssh_config.clone(),
            git_ctx,
            keys.clone(),
            audit.clone(),
            sessions.clone(),
        );
        let listener = TcpListener::bind(up.listen)
            .await
            .with_context(|| format!("bind ssh {} for {}", up.listen, up.domain))?;
        log::info!(
            "ssh listening on {} for {} → {}:{} (git-upload-pack / git-receive-pack only)",
            up.listen,
            up.domain,
            up.host,
            up.upstream_ssh_port
        );
        ssh_servers.push((ssh, listener));
    }

    // 0.2.7: the boards a project may touch. Resolving one to its node id is a GraphQL call, so
    // it needs the upstream API token — which since 0.2.19 lives in the secret store, locked at
    // start-up. Doing it here meant every board failed to resolve and stayed refused for the life
    // of the process, even after someone unlocked (#99). `ProjectBoards` does it on first use.
    if r.relay.project.boards.is_empty()
        && r.project
            .granted()
            .iter()
            .any(|k| k.starts_with("project:"))
    {
        log::warn!(
            "project:* is granted but relay.project.boards is empty; every Projects operation will be refused"
        );
    }

    let api_ctx = Arc::new(ApiContext {
        project: r.project.clone(),
        tokens: TokenStore::new(&r.paths.tokens),
        relays,
        audit: audit.clone(),
        keys,
        bootstrap: r.relay.bootstrap,
        bootstrap_disabled_path: r.paths.bootstrap_disabled.clone(),
        token_ttl: r.relay.token_ttl,
        body_cap: r.relay.limits.api_body_max_bytes,
        rate: Mutex::new(VecDeque::new()),
        git_domain: r.domain.clone(),
        upstream: r.upstream.clone(),
        git_domains: git_domains(&r),
        project_boards: ProjectBoards::new(r.relay.project.boards.clone()),
        signing: signing.clone(),
        signing_configured: r.relay.signing_key.is_some(),
        // #366: the command sidecars, each with the credentials it is sent, read from the store
        commands: r
            .relay
            .sidecars
            .iter()
            .filter(|(name, _)| crate::config::SidecarConfig::is_command(name))
            .map(|(name, s)| {
                log::info!(
                    "the {name} command sidecar is at {} ({})",
                    s.socket.display(),
                    s.resources.join(" ")
                );
                (name.clone(), {
                    let c = Arc::new(
                        crate::forge::command::CommandSidecar::configured(
                            name,
                            s,
                            &r.project,
                            vars.clone(),
                            audit.clone(),
                        )
                        // #717: the ids a target's names resolved to, kept across starts
                        .remember_at(&r.paths.state_dir),
                    );
                    // #717: resolved before the agent's first call on them
                    c.clone().keep_resolving(r.project.name.clone());
                    c
                })
            })
            .collect(),
    });
    // The control socket last, now that the token caches exist. `lock` has to reach them: a key
    // dropped from the store while a decrypted token sits in a cache is a lock that leaves that
    // token usable for the rest of the cache TTL — two hours by default.
    if let Some(store) = secret_store {
        // the Web UI's view of the proxy credential, from the moment the store can be asked
        spawn_credential_state(store.clone(), path.to_path_buf(), credential);
        let sock = r.paths.control_sock.clone();
        let caches = token_caches;
        let lock_vars = vars.clone();
        let forget_caches: store::control::ForgetCaches = Arc::new(move || {
            for c in &caches {
                c.forget();
            }
            // #334: and the per-person values, so a lock takes them at once rather than within a tick
            lock_vars.forget();
        });
        // #881: and an unlock has them read at once, rather than within a tick
        let unlock_vars = vars.clone();
        let on_unlock: store::control::OnUnlock = Arc::new(move || unlock_vars.wake());
        tokio::spawn(async move {
            if let Err(e) =
                store::control::serve_with_unlock(sock, store, forget_caches, on_unlock).await
            {
                log::error!("control socket: {e}");
            }
        });
    }

    let api_listener = TcpListener::bind(r.relay.api_listen)
        .await
        .with_context(|| format!("bind api {}", r.relay.api_listen))?;
    log::info!(
        "api listening on {} (bootstrap={:?})",
        r.relay.api_listen,
        r.relay.bootstrap
    );

    // 443: with multiple upstreams, pick by the ClientHello SNI; fall back to the default when absent or unmatched
    let pt = Arc::new(Passthrough {
        upstream: r.upstream.clone(),
        port: 443,
        upstreams: r
            .https_targets
            .iter()
            .map(|t| SniTarget {
                domain: t.domain.clone(),
                host: t.host.clone(),
                port: 443,
                max_upload: t.max_upload,
            })
            .chain(sidecar_targets(&r))
            .collect(),
        max_upload: r.default_upstream().max_upload,
        mode: r.relay.https,
        proxy: r.proxy.clone(),
        idle: r.relay.limits.idle_timeout,
        conns: tokio::sync::Semaphore::new(r.relay.limits.max_passthrough_conns.max(1)),
        audit: audit.clone(),
        allow_local: false,
    });
    let https_listener = TcpListener::bind(r.relay.https_listen)
        .await
        .with_context(|| format!("bind https {}", r.relay.https_listen))?;
    log::info!(
        "https on {}: {}",
        r.relay.https_listen,
        match r.relay.https {
            HttpsMode::Passthrough if r.https_targets.len() > 1 =>
                "TCP passthrough to <target by SNI>:443",
            HttpsMode::Passthrough => "TCP passthrough to upstream:443",
            HttpsMode::Reject => "reject (RST + audit)",
        }
    );
    if r.relay.https == HttpsMode::Passthrough {
        for t in &r.https_targets {
            log::info!(
                "https target {} → {}:443 ({:?}, upload cap {})",
                t.domain,
                t.host,
                t.kind,
                t.max_upload
                    .map(|c| format!("{c} bytes"))
                    .unwrap_or_else(|| "unlimited".to_string())
            );
        }
    }
    audit.log(
        "serve_started",
        Actor::System,
        &[
            ("project", &r.project.name),
            ("domain", &r.domain),
            ("upstream", &r.upstream),
            ("upstreams", &upstreams_summary),
        ],
    );

    let mut ssh_tasks = JoinSet::new();
    for (ssh, listener) in ssh_servers {
        ssh_tasks.spawn(ssh.run(listener));
    }
    tokio::select! {
        Some(r) = ssh_tasks.join_next() => r.context("ssh task")?.context("ssh server")?,
        r = api::serve(api_ctx, api_listener) => r.context("api server")?,
        r = pt.run(https_listener) => r.context("https passthrough")?,
        _ = &mut stop => {}
    }
    audit.log("serve_stopped", Actor::System, &[]);
    Ok(())
}

/// Bind and start the filtered signing agent, or say why there is none.
///
/// Every failure here is a warning rather than a refusal to start. The relay's job is git and the
/// API; a dev container that cannot sign still works, and it is told so through `/bootstrap` so
/// that `agent-setup.sh` can turn `commit.gpgsign` off instead of leaving every commit failing.
/// The key being absent from the host agent is the one case that is *not* decided here: the
/// operator may `ssh-add` it after the gateway is up, so the socket is served either way and
/// `/bootstrap` asks the agent again each time.
async fn start_signing_agent(
    r: &Resolved,
    host_agent: Option<&Path>,
    audit: Arc<crate::audit::Audit>,
    vars: &crate::vars::Vars,
) -> Option<Arc<SigningAgent>> {
    let cfg = r.relay.signing_key.as_ref()?;
    let Some(host_agent) = host_agent else {
        log::warn!(
            "relay.signing_key is configured but SSH_AUTH_SOCK is not set in the gateway; \
             no signing socket is offered and commits from dev are not signed"
        );
        return None;
    };
    let agent = Arc::new(
        SigningAgent::new(cfg, host_agent.to_path_buf(), audit.clone())
            .with_vars(vars.clone())
            .remembering(r.relay.state_dir.join("signing-socket-uid")),
    );
    let listener = match agent.bind() {
        Ok(l) => l,
        Err(e) => {
            log::warn!(
                "cannot create the signing socket {}: {e}; mount a volume there that the dev \
                 container also mounts",
                cfg.socket.display()
            );
            return None;
        }
    };
    match cfg.fingerprint_var() {
        // #859: the store is locked at start-up, so its value is not known yet; the socket
        // answers for it once it is, and for nothing until then
        Some(k) => log::info!(
            "the signing key is the per-person value {{{k}}}; the socket offers it once the \
             secret store has it (sgw var set {k} on the host)"
        ),
        None => match agent.state().await {
            KeyState::Ready(id) => log::info!(
                "signing key {} is in the host agent ({})",
                id.fingerprint,
                id.public_key
            ),
            _ => log::warn!(
                "the host ssh-agent does not hold {}; commits will not be signed until someone \
                 runs `ssh-add` for it on the host (the socket is served, and answers with no \
                 identities until then)",
                agent.configured()
            ),
        },
    }
    audit.log_edge(
        paths::DEV_SIGNING,
        "signing_agent_started",
        Actor::System,
        &[
            ("socket", &cfg.socket.display().to_string()),
            ("fingerprint", &agent.configured()),
            ("namespace", &cfg.namespace),
        ],
    );
    let running = agent.clone();
    tokio::spawn(async move {
        if let Err(e) = running.run(listener).await {
            log::error!("signing agent: {e}");
        }
    });
    Some(agent)
}

/// Every git domain to report in the `/bootstrap` response (the first is the default upstream).
fn git_domains(r: &Resolved) -> Vec<GitDomain> {
    r.upstreams
        .iter()
        .map(|u| GitDomain {
            domain: u.domain.clone(),
            ssh_port: u.listen.port(),
            upstream: u.host.clone(),
            default: u.is_default,
        })
        .collect()
}

fn build_upstream(r: &Resolved, up: &Upstream, vars: &crate::vars::Vars) -> Arc<dyn UpstreamGit> {
    #[cfg(feature = "test-hooks")]
    {
        let root = r
            .relay
            .upstream_local_roots
            .get(&up.domain)
            .or(r.relay.upstream_local_root.as_ref());
        if let Some(root) = root {
            log::warn!(
                "test-hooks: [{}] using local git upstream under {}",
                up.domain,
                root.display()
            );
            return Arc::new(crate::git::upstream_local::LocalGitUpstream::new(root));
        }
    }
    Arc::new(
        OpenSshUpstream::new(
            &up.host,
            up.upstream_ssh_port,
            &up.known_hosts,
            r.relay.ssh_config.as_deref(),
        )
        .with_options(up.ssh_options.clone())
        .with_vars(vars.clone()),
    )
}

/// Say so when the passphrase file is readable by anyone but its owner.
///
/// A warning rather than a refusal: the relay cannot tell a deliberately shared mount from a
/// mistake, and refusing to start over a file mode would be a poor trade. Being unable to read the
/// mode at all is not worth reporting — the read that follows will fail with something better.
fn warn_if_readable_by_others(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(md) = std::fs::metadata(path) {
        let mode = md.permissions().mode() & 0o077;
        if mode != 0 {
            log::warn!(
                "the store passphrase at {} is readable by others (mode {:o}); chmod 600 it",
                path.display(),
                md.permissions().mode() & 0o777
            );
        }
    }
}

/// The passphrase the configuration points at, or `None` when a person is meant to type it.
///
/// A missing file or an unset variable is an error rather than a silent fall back to locked: the
/// deployment said where the passphrase is, so not finding it is worth saying out loud.
fn store_passphrase(
    unlock: &crate::config::StoreUnlock,
) -> anyhow::Result<Option<store::crypto::Secret>> {
    use crate::config::StoreUnlock;
    let raw = match unlock {
        StoreUnlock::Prompt => return Ok(None),
        StoreUnlock::File { path } => {
            warn_if_readable_by_others(path);
            std::fs::read_to_string(path)
                .with_context(|| format!("read the store passphrase from {}", path.display()))?
        }
        StoreUnlock::Env { var } => {
            std::env::var(var).with_context(|| format!("read the store passphrase from ${var}"))?
        }
    };
    // A file written with an editor ends in a newline; a passphrase does not.
    let trimmed = raw.trim_end_matches(['\n', '\r']);
    if trimmed.is_empty() {
        anyhow::bail!("the configured store passphrase is empty");
    }
    Ok(Some(store::crypto::Secret::new(
        trimmed.as_bytes().to_vec(),
    )))
}

/// #329: the sidecar that serves `domain`'s API, if one does. Only `github` exists, and every
/// upstream is a GitHub, so the name is the forge relay to use.
fn sidecar_for<'a>(
    r: &'a Resolved,
    domain: &str,
) -> Option<(&'a str, &'a crate::config::SidecarConfig)> {
    r.relay
        .sidecars
        .iter()
        // #366: a command sidecar serves no upstream's API
        .find(|(n, s)| !crate::config::SidecarConfig::is_command(n) && s.serves(domain))
        .map(|(n, s)| (n.as_str(), s))
}

/// #329: the passthrough targets a sidecar's upstream calls need. The sidecar dials the gateway's
/// 443 for the API's host, so each such host has to be a target — with the same upload cap a
/// relayed domain gets — or the passthrough would hand the connection to the default upstream.
fn sidecar_targets(r: &Resolved) -> Vec<SniTarget> {
    let mut out: Vec<SniTarget> = Vec::new();
    for up in &r.upstreams {
        if sidecar_for(r, &up.domain).is_none() {
            continue;
        }
        for u in [&up.api_base, &up.graphql_base] {
            let Some(host) = u.host_str() else { continue };
            let known = r.https_targets.iter().any(|t| t.domain == host)
                || out.iter().any(|t| t.domain == host);
            if known {
                continue;
            }
            out.push(SniTarget {
                domain: host.to_string(),
                host: host.to_string(),
                port: u.port_or_known_default().unwrap_or(443),
                max_upload: if r.relay.https_max_upload_bytes < 0 {
                    None
                } else {
                    Some(r.relay.https_max_upload_bytes as u64)
                },
            });
        }
    }
    out
}

#[cfg(test)]
mod store_unlock_tests {
    use super::store_passphrase;
    use crate::config::StoreUnlock;

    #[test]
    fn prompt_asks_for_nothing() {
        assert!(store_passphrase(&StoreUnlock::Prompt).unwrap().is_none());
    }

    #[test]
    fn a_file_is_read_without_its_trailing_newline() {
        // An editor adds one and a passphrase does not have one, so a file written by hand would
        // otherwise derive a different key than the same passphrase typed at the prompt.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pass");
        std::fs::write(&p, "correct horse\n").unwrap();
        let got = store_passphrase(&StoreUnlock::File { path: p })
            .unwrap()
            .unwrap();
        assert_eq!(got.as_bytes(), b"correct horse");
    }

    #[test]
    fn a_missing_file_is_an_error_not_a_silent_lock() {
        // The deployment said where the passphrase is. Not finding it is worth saying.
        let dir = tempfile::tempdir().unwrap();
        let err = store_passphrase(&StoreUnlock::File {
            path: dir.path().join("absent"),
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("absent"), "{err}");
    }

    #[test]
    fn an_empty_file_is_refused() {
        // Otherwise the store would be initialised under an empty passphrase, silently.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pass");
        std::fs::write(&p, "\n").unwrap();
        assert!(store_passphrase(&StoreUnlock::File { path: p }).is_err());
    }

    #[test]
    fn an_unset_variable_is_an_error() {
        let err = store_passphrase(&StoreUnlock::Env {
            var: "SEKIMORE_TEST_UNSET_PASSPHRASE".into(),
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("SEKIMORE_TEST_UNSET_PASSPHRASE"), "{err}");
    }
}

#[cfg(test)]
mod sidecar_tests {
    use super::{sidecar_for, sidecar_targets};

    fn resolved(sidecars: &str) -> crate::config::Resolved {
        let text = format!(
            r#"
domain_handlers:
  github.com: {{ handler: github }}
  ghe.example.com: {{ handler: github, ssh_port: 2222 }}
relay:
  project:
    name: case-sidecar
    repos:
      - {{ name: Org/App, mode: read-write }}
{sidecars}
"#
        );
        crate::config::parse(std::path::Path::new("test.yml"), &text)
            .unwrap()
            .resolve()
            .unwrap()
    }

    /// Without a sidecar nothing changes: the passthrough gets no target it did not have.
    #[test]
    fn no_sidecar_no_new_target() {
        let r = resolved("");
        assert!(sidecar_for(&r, "github.com").is_none());
        assert!(sidecar_targets(&r).is_empty());
    }

    /// A sidecar for a GHE only: its API is on the git host, which is a target already (with the
    /// handler's own cap), so nothing is added — and github.com's API host is not added either.
    #[test]
    fn a_sidecar_adds_its_upstreams_api_host_only() {
        let r = resolved(
            "  sidecars:\n    github:\n      socket: /run/sekimore/github.sock\n      resources: [pr]\n      upstreams: [ghe.example.com]\n",
        );
        assert!(sidecar_for(&r, "github.com").is_none());
        assert!(sidecar_for(&r, "ghe.example.com").is_some());
        assert!(sidecar_targets(&r).is_empty(), "{:?}", sidecar_targets(&r));
        assert!(r
            .https_targets
            .iter()
            .any(|t| t.domain == "ghe.example.com"));
    }

    /// With no `upstreams` a sidecar serves every one, github.com's API host included.
    #[test]
    fn a_sidecar_without_upstreams_serves_them_all() {
        let r = resolved(
            "  sidecars:\n    github:\n      socket: /run/sekimore/github.sock\n      resources: [pr, issue]\n",
        );
        assert!(sidecar_for(&r, "github.com").is_some());
        let t = sidecar_targets(&r);
        let api = t
            .iter()
            .find(|x| x.domain == "api.github.com")
            .expect("api.github.com");
        assert_eq!(api.host, "api.github.com");
        assert_eq!(api.max_upload, Some(1024 * 1024), "the default upload cap");
    }
}
