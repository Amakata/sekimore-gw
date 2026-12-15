//! Operator-facing subcommands (run inside the gateway container).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, bail, Context};

use super::color::{paint, paint_err, Tone};
use super::BootstrapAction;
use russh::keys::PublicKey;

use crate::audit::{Actor, Audit};
use crate::config::{self, ConfigError, HandlerKind, ProxySpec, Resolved, Upstream};
use crate::fsutil::{atomic_write, ensure_dir_0700, read_optional};
use crate::git::agent_check::{auth_sock_from_env, preflight_agent};
use crate::git::upstream_ssh::OpenSshUpstream;
use crate::github::device_flow::DeviceFlow;
use crate::github::http::{build_client, HttpOptions};
use crate::github::upstream_token::{SecretSource, UpstreamTokenStore};
use crate::github::{GhError, GitHub};
use crate::i18n::{t, tf};
use crate::paths;
use crate::policy::all_permission_keys;
use crate::ssh::authorized_keys::{fingerprint, Added, AuthorizedKeys};
use crate::store;
use crate::tokens::TokenStore;

// 0.2.28: `security_events` is what the Dependabot alerts endpoints want (#132). A token
// issued before it was added lacks it; `security alerts` then gets GitHub's 403 and the way out
// is sgw login once more.
pub const DEVICE_FLOW_SCOPES: &[&str] = &["repo", "project", "security_events"];

/// Pad a label to `width` display columns (CJK characters count as two).
/// #371: the width of a label under `state:` (`  ssh-agent:       `), so a value starts in one column
const STATE_LABEL: usize = 19;

pub(crate) fn pad_label(label: &str, width: usize) -> String {
    let shown = display_width(label);
    let mut out = label.to_string();
    for _ in shown..width {
        out.push(' ');
    }
    out
}

/// The columns `s` takes on a terminal (CJK characters count as two).
pub(crate) fn display_width(s: &str) -> usize {
    s.chars().map(|c| if is_wide(c) { 2 } else { 1 }).sum()
}

/// Rough East Asian Wide / Fullwidth test, enough for the labels we print.
fn is_wide(c: char) -> bool {
    matches!(c as u32,
        0x1100..=0x115F | 0x2E80..=0x303E | 0x3041..=0x33FF | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF | 0xA000..=0xA4CF | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF
        | 0xFE30..=0xFE6F | 0xFF00..=0xFF60 | 0xFFE0..=0xFFE6 | 0x20000..=0x3FFFD)
}

/// For entrypoint.sh. 0 = start / 1 = not needed / 2 = invalid configuration.
pub fn needs_relay(path: &Path) -> anyhow::Result<i32> {
    let loaded = match config::load(path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("sekimore-relay: {e}");
            return Ok(2);
        }
    };
    match loaded.needs_relay() {
        Ok(true) => Ok(0),
        Ok(false) => Ok(1),
        Err(e) => {
            eprintln!("sekimore-relay: {e}");
            Ok(2)
        }
    }
}

pub fn resolve(path: &Path) -> anyhow::Result<Resolved> {
    let loaded = config::load(path)?;
    match loaded.resolve() {
        Ok(r) => Ok(r),
        Err(ConfigError::NoGitRelayDomain) => bail!(
            "{} has no domain_handlers entry with handler: git-relay; add one (and a relay: section) before using the relay",
            path.display()
        ),
        Err(e) => Err(e.into()),
    }
}

pub fn open_audit(r: &Resolved) -> anyhow::Result<Arc<Audit>> {
    ensure_dir_0700(&r.paths.state_dir)
        .with_context(|| format!("state dir {}", r.paths.state_dir.display()))?;
    Ok(Arc::new(Audit::new(Some(&r.paths.audit), false)?))
}

/// Where this process reaches the secret store. `serve` holds it and passes its own; every other
/// subcommand is a separate `docker compose exec` with no passphrase, so it asks the running relay
/// over the control socket.
pub fn secret_source_via_socket(r: &Resolved) -> SecretSource {
    SecretSource::ControlSocket(r.paths.control_sock.clone())
}

/// GitHub client for one upstream (api_base / graphql_base / upstream_token are that upstream's. 0.2.0).
pub fn build_github_for(
    r: &Resolved,
    up: &Upstream,
    audit: Arc<Audit>,
    secrets: SecretSource,
    fetcher: Option<Arc<crate::github::redirect::Fetcher>>,
) -> anyhow::Result<(Arc<GitHub>, Arc<UpstreamTokenStore>, reqwest::Client)> {
    let http = build_client(&HttpOptions {
        ca_file: r.relay.ca_file.as_deref(),
        proxy: r.proxy.as_ref(),
        ..Default::default()
    })?;
    if let Some(dir) = up.upstream_token.parent() {
        ensure_dir_0700(dir).with_context(|| format!("upstream state dir {}", dir.display()))?;
    }
    let store = Arc::new(UpstreamTokenStore::new(
        &up.host,
        &up.upstream_token,
        secrets,
        r.relay.upstream_token_cache_ttl,
    ));
    let mut gh = GitHub::new(
        up.api_base.clone(),
        up.graphql_base.clone(),
        http.clone(),
        store.clone(),
        audit,
    )
    .with_route(paths::github_route(r.proxy.as_ref()))
    .with_response_cap(r.relay.limits.upstream_body_max_bytes);
    if let Some(f) = fetcher {
        gh = gh.with_fetcher(f);
    }
    Ok((Arc::new(gh), store, http))
}

/// Resolves `--upstream`, defaulting to the default upstream when omitted.
pub fn pick_upstream<'a>(r: &'a Resolved, name: Option<&str>) -> anyhow::Result<&'a Upstream> {
    match name {
        None => Ok(r.default_upstream()),
        Some(n) => r.upstream_named(n).ok_or_else(|| {
            anyhow::anyhow!(
                "unknown upstream {n:?}; git-relay domains are: {}",
                r.upstreams
                    .iter()
                    .map(|u| u.domain.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }),
    }
}

pub async fn login(path: &Path, upstream: Option<&str>) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let up = pick_upstream(&r, upstream)?.clone();
    let audit = open_audit(&r)?;
    // #151: the device flow goes through the proxy when one is set, so take its credential from the
    // store first
    crate::proxy_credential::prime(r.proxy.as_ref(), &secret_source_via_socket(&r)).await;
    let (gh, store, http) =
        build_github_for(&r, &up, audit.clone(), secret_source_via_socket(&r), None)?;
    // Before the device flow, not after: it walks a person through authorising on github.com, and
    // discovering at the end that there is nowhere to put the result throws that away and leaves
    // an authorisation granted for a token nobody kept.
    store
        .writable()
        .await
        .context("the upstream token cannot be stored, so there is no point starting a login")?;
    // #334: the per-person values the config refers to (a bastion account, say) before anything
    // that connects through them; the ones missing are asked for here
    let vars = ask_missing_vars(&r).await?;
    // #221: the bastions first. Their keys are what makes every later hop possible — including the
    // through-the-bastion scan of the upstream itself, further down — and they are the only keys
    // here that can be taken without a token.
    login_bastion_keys(&r, &up, &vars, &audit)?;
    // #230: and the upstream's own key, through them, while there is still no token to lose
    login_upstream_key_via_bastion(&r, &up, &vars, &audit)?;
    if r.upstreams.len() > 1 {
        let mark = if up.is_default {
            t("op.login.default_mark")
        } else {
            String::new()
        };
        println!(
            "{}",
            tf(
                "op.login.upstream",
                &[
                    ("domain", &up.domain),
                    ("host", &up.host),
                    ("default", &mark),
                ]
            )
        );
    }
    let flow = DeviceFlow::new(&up.host, &up.oauth_client_id, DEVICE_FLOW_SCOPES, http)?;
    let (token, scope) = flow
        .authenticate(|code, url| {
            println!();
            println!("{}", tf("op.login.open", &[("url", url)]));
            println!("{}", tf("op.login.code", &[("code", code)]));
            println!();
        })
        .await
        // The device flow is the relay reaching the upstream itself, not relaying for an agent.
        // When `proxy.upstream_proxy` is set every one of those requests goes through it, and a
        // proxy that does not answer looks exactly like the upstream being unreachable. Say which
        // it was, because the two are fixed in completely different places.
        .map_err(|e| match &r.proxy {
            Some(px) => e.context(format!(
                "the relay reaches {} through the proxy {} (proxy.upstream_proxy). \
                 Check that the proxy is reachable from the gateway itself — not from the \
                 docker host, which has a different view of the network. A timeout here with \
                 nothing in the proxy's own log usually means its address falls inside one of \
                 this container's docker subnets, so the container treats it as a neighbour on \
                 the bridge and never routes to it; `ip -4 addr` next to the proxy's address \
                 shows that, and the fix is to point docker at a non-overlapping range \
                 (`default-address-pools` in daemon.json), not a wider allow_ips or \
                 network.allowed_ports. Or unset the proxy if this network does not need one",
                up.host, px.url
            )),
            None => e.context(format!(
                "the relay reaches {} directly (no proxy.upstream_proxy is set). \
                 Check that the gateway itself can leave the network",
                up.host
            )),
        })?;
    store.save(&up.host, &token, &scope).await?;
    println!(
        "{}",
        tf(
            "op.login.stored",
            &[
                ("path", &up.upstream_token.display().to_string()),
                ("scopes", &scope)
            ]
        )
    );
    audit.log(
        "login",
        Actor::Operator,
        &[
            ("host", &up.host),
            ("domain", &up.domain),
            ("scopes", &scope),
        ],
    );

    match gh.meta_ssh_keys().await {
        Ok(keys) if !keys.is_empty() => {
            let n = merge_known_hosts(&up.known_hosts, &up.host, up.upstream_ssh_port, &keys)?;
            println!(
                "{}",
                tf(
                    "op.login.known_hosts",
                    &[
                        ("n", &keys.len().to_string()),
                        ("host", &up.host),
                        ("new", &n.to_string()),
                        ("path", &up.known_hosts.display().to_string()),
                    ]
                )
            );
        }
        // GHE's /api/v3/meta has no ssh_keys at all (#221). Behind a bastion there is still a way
        // to the key — the same route the relay uses for git — so take it rather than leaving the
        // operator to run `ssh bastion ssh-keyscan` and paste the output.
        // The through-the-bastion scan ran before the flow (#230), so behind a bastion the key
        // is already there and nothing needs saying.
        Ok(_) => {
            if !ssh_for(&r, &up, &vars)
                .known_hosts_has_upstream()
                .unwrap_or(false)
            {
                eprintln!(
                    "{}",
                    tf(
                        "op.login.no_meta_keys",
                        &[("path", &up.known_hosts.display().to_string())]
                    )
                );
            }
        }
        Err(e) => {
            if !ssh_for(&r, &up, &vars)
                .known_hosts_has_upstream()
                .unwrap_or(false)
            {
                eprintln!(
                    "{}",
                    tf(
                        "op.login.meta_failed",
                        &[
                            ("error", &e.to_string()),
                            ("path", &up.known_hosts.display().to_string())
                        ]
                    )
                );
            }
        }
    }
    match gh.whoami().await {
        Ok(login) => println!("{}", tf("op.login.identity", &[("login", &login)])),
        Err(e) => eprintln!(
            "{}",
            tf("op.login.user_failed", &[("error", &e.to_string())])
        ),
    }
    Ok(())
}

/// Asks the operator to approve host keys before they are written (#221).
///
/// Answered on the terminal, and only there. `login` is also run with stdin redirected (the
/// `--stdin` style of passing a passphrase in, or from a script), and a prompt nobody can see
/// would either hang or read whatever the script had queued up as a `yes`. Not a terminal means
/// not asked and not saved, with a line saying which command to run by hand.
fn confirm_host_keys(what: &str) -> anyhow::Result<bool> {
    use std::io::{IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        eprintln!("{}", tf("op.login.keys_not_interactive", &[("what", what)]));
        return Ok(false);
    }
    print!("{} ", tf("op.login.keys_confirm", &[("what", what)]));
    std::io::stdout().flush().ok();
    // #230: a task runner between the terminal and us can hand over bytes that are not text
    // (mise without `raw = true` did). That is no reason to lose the login: the keys stay
    // unsaved, the line says so and names the command that asks again from a real terminal.
    let mut line = Vec::new();
    match std::io::BufRead::read_until(&mut std::io::stdin().lock(), b'\n', &mut line) {
        Ok(_) => {}
        Err(e) => {
            eprintln!(
                "{}",
                tf(
                    "op.login.keys_unreadable",
                    &[("what", what), ("error", &e.to_string())]
                )
            );
            return Ok(false);
        }
    }
    Ok(answer_is_yes(&line))
}

/// `yes` or `y`, in any case, judged by its letters alone: whatever a terminal or a task runner
/// wrapped around them (a carriage return, spaces, bytes that are not text) is not the answer.
fn answer_is_yes(line: &[u8]) -> bool {
    let letters: String = line
        .iter()
        .filter(|b| b.is_ascii_alphabetic())
        .map(|b| b.to_ascii_lowercase() as char)
        .collect();
    letters == "yes" || letters == "y"
}

/// Shows the fingerprints, asks, and merges on a yes. Returns whether anything was written.
fn offer_host_keys(
    known_hosts: &Path,
    host: &str,
    port: u16,
    keys: &[String],
    audit: &Audit,
    domain: &str,
    edge: &'static str,
) -> anyhow::Result<bool> {
    print_fingerprints(host, port, keys);
    if !confirm_host_keys(&format!("{host}:{port}"))? {
        println!("{}", t("op.login.keys_declined"));
        return Ok(false);
    }
    if let Some(dir) = known_hosts.parent() {
        ensure_dir_0700(dir).with_context(|| format!("state dir {}", dir.display()))?;
    }
    let n = merge_known_hosts(known_hosts, host, port, keys)?;
    println!(
        "{}",
        tf(
            "op.keyscan.result",
            &[
                ("n", &keys.len().to_string()),
                ("host", host),
                ("port", &port.to_string()),
                ("new", &n.to_string()),
                ("path", &known_hosts.display().to_string()),
                ("domain", domain),
            ]
        )
    );
    audit.log_edge(
        edge,
        "known_hosts_added",
        Actor::Operator,
        &[
            ("host", host),
            ("port", &port.to_string()),
            ("upstream", domain),
            ("added", &n.to_string()),
        ],
    );
    Ok(true)
}

/// #221 (a): before anything else, fill in the ProxyJump bastions' keys.
///
/// A bastion is reachable from the gateway directly — that is what makes it a bastion — so the
/// plain `ssh-keyscan` gets its key. Without it every later hop fails closed (#220), so this runs
/// before the device flow rather than after.
fn login_bastion_keys(
    r: &Resolved,
    up: &Upstream,
    vars: &crate::vars::Vars,
    audit: &Audit,
) -> anyhow::Result<()> {
    let ssh = ssh_for(r, up, vars);
    for (bhost, bport) in ssh.bastions() {
        match ssh.known_hosts_has(&bhost, bport) {
            Ok(true) => continue,
            Ok(false) => {}
            // #230: not knowing is not a reason to go on; the hop would fail closed anyway
            Err(e) => bail!(tf(
                "op.login.bastion_check_failed",
                &[
                    ("host", &bhost),
                    ("port", &bport.to_string()),
                    ("error", &e.to_string()),
                ]
            )),
        }
        println!(
            "{}",
            tf(
                "op.login.bastion_scan",
                &[("host", &bhost), ("port", &bport.to_string())]
            )
        );
        // #230: a key step that ends without the key stops the login, before the device flow. A
        // token without the key reads as "logged in" while git cannot work, and `keyscan` is the
        // way to take the key without the question.
        let keys = keyscan_direct(&bhost, bport).map_err(|e| {
            anyhow::anyhow!(tf(
                "op.login.bastion_scan_failed",
                &[
                    ("host", &bhost),
                    ("port", &bport.to_string()),
                    ("domain", &up.domain),
                    ("error", &format!("{e:#}")),
                ]
            ))
        })?;
        let saved = offer_host_keys(
            &up.known_hosts,
            &bhost,
            bport,
            &keys,
            audit,
            &up.domain,
            paths::RELAY_SSH_BASTION,
        )?;
        require_saved(saved, &bhost, bport, &up.domain)?;
    }
    Ok(())
}

/// #230: login stops when a key it needs was not saved — declined, not a terminal, unreadable.
fn require_saved(saved: bool, host: &str, port: u16, domain: &str) -> anyhow::Result<()> {
    if saved {
        return Ok(());
    }
    bail!(tf(
        "op.login.keys_required",
        &[
            ("host", host),
            ("port", &port.to_string()),
            ("domain", domain)
        ]
    ))
}

/// #221 (b), #230: behind a ProxyJump, take the upstream's key through the bastion — before the
/// device flow, since it needs no token and a login without it is not one. Without a ProxyJump
/// there is nothing to do here: `/meta` supplies the key after the flow, and a direct
/// `ssh-keyscan` unasked would trust a host nobody named.
fn login_upstream_key_via_bastion(
    r: &Resolved,
    up: &Upstream,
    vars: &crate::vars::Vars,
    audit: &Audit,
) -> anyhow::Result<()> {
    let ssh = ssh_for(r, up, vars);
    if ssh.bastions().is_empty() {
        return Ok(());
    }
    if ssh.known_hosts_has_upstream().unwrap_or(false) {
        return Ok(());
    }
    println!(
        "{}",
        tf(
            "op.keyscan.via_bastion",
            &[
                ("host", &up.host),
                ("port", &up.upstream_ssh_port.to_string()),
                (
                    "bastions",
                    &ssh.bastions()
                        .iter()
                        .map(|(h, p)| format!("{h}:{p}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ]
        )
    );
    let keys = keyscan_via_bastion(&ssh, &up.host, up.upstream_ssh_port).map_err(|e| {
        anyhow::anyhow!(tf(
            "op.login.via_bastion_failed",
            &[
                ("host", &up.host),
                ("port", &up.upstream_ssh_port.to_string()),
                ("domain", &up.domain),
                ("error", &format!("{e:#}")),
            ]
        ))
    })?;
    let saved = offer_host_keys(
        &up.known_hosts,
        &up.host,
        up.upstream_ssh_port,
        &keys,
        audit,
        &up.domain,
        paths::RELAY_SSH_UPSTREAM,
    )?;
    require_saved(saved, &up.host, up.upstream_ssh_port, &up.domain)
}

/// Adds `<host> <key>` lines to known_hosts, skipping lines already present. Returns the number added.
pub fn merge_known_hosts(
    path: &Path,
    host: &str,
    port: u16,
    keys: &[String],
) -> anyhow::Result<usize> {
    let mut content = read_optional(path)?
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let hostname = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    let mut added = 0;
    for key in keys {
        let line = format!("{hostname} {}", key.trim());
        if content.lines().any(|l| l.trim() == line) {
            continue;
        }
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&line);
        content.push('\n');
        added += 1;
    }
    atomic_write(path, content.as_bytes(), 0o600)?;
    Ok(added)
}

/// Extracts `(host field, "type base64")` pairs from `ssh-keyscan` output. Comment lines (`# …`) are discarded.
pub fn parse_keyscan(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') {
                return None;
            }
            let mut it = l.split_whitespace();
            let host = it.next()?;
            let kind = it.next()?;
            let b64 = it.next()?;
            if !kind.starts_with("ssh-") && !kind.starts_with("ecdsa-") {
                return None;
            }
            Some((host.to_string(), format!("{kind} {b64}")))
        })
        .collect()
}

/// How `keyscan` reaches the host it is asked about (#221).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanRoute {
    /// `ssh-keyscan` straight out of the gateway: no ProxyJump, or the host *is* a bastion,
    /// which is by definition reachable without one.
    Direct,
    /// `ssh -J …` through the upstream's ProxyJump bastions, because the gateway has no other
    /// way to the upstream host.
    ViaBastion,
}

/// Decides the route for `keyscan <host> --port <port> --upstream X` (#221).
///
/// Through the bastion only when there is one **and** the host asked about is the upstream host
/// itself. A bastion is scanned directly — it has to be, since jumping through it is what we are
/// trying to make possible. Any other host (an operator checking a third machine) is direct too:
/// the upstream's route says nothing about it.
pub fn scan_route(up: &OpenSshUpstream, host: &str, port: u16) -> ScanRoute {
    if up.bastions().is_empty() {
        return ScanRoute::Direct;
    }
    if up
        .bastions()
        .iter()
        .any(|(bh, bp)| bh.eq_ignore_ascii_case(host) && *bp == port)
    {
        return ScanRoute::Direct;
    }
    if up.host.eq_ignore_ascii_case(host) && up.port == port {
        ScanRoute::ViaBastion
    } else {
        ScanRoute::Direct
    }
}

/// Reads back the keys `ssh` recorded in a scratch `UserKnownHostsFile` (#221).
///
/// The file is in known_hosts form, so `parse_keyscan` does the parsing; what is added here is
/// keeping only the lines that belong to `host:port` (a jump hop must never be mistaken for the
/// target) and one key per type, in the order the file lists them.
pub fn keys_from_scratch(text: &str, host: &str, port: u16) -> Vec<String> {
    // Exactly the spelling ssh writes for this host and port, and no other. A bare name is what
    // port 22 gets; `[host]:port` otherwise. Accepting the bare name on a non-default port too
    // would let a hop on the same name but a different port pass for the target.
    let want = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    let mut out: Vec<String> = Vec::new();
    for (hosts, key) in parse_keyscan(text) {
        if !hosts.split(',').any(|h| h.eq_ignore_ascii_case(&want)) {
            continue;
        }
        let kind = key.split_whitespace().next().unwrap_or("").to_string();
        if out
            .iter()
            .any(|k| k.split_whitespace().next().unwrap_or("") == kind)
        {
            continue;
        }
        out.push(key);
    }
    out
}

/// Removes the scratch known_hosts files when the scan is done, however it ends (#221).
///
/// A leftover file would sit in the state dir looking like a known_hosts the relay honours, which
/// it is not: it holds keys nobody has approved yet.
#[derive(Default)]
struct ScratchFiles {
    paths: std::cell::RefCell<Vec<PathBuf>>,
}

impl ScratchFiles {
    fn watch(&self, path: &Path) {
        self.paths.borrow_mut().push(path.to_path_buf());
    }
}

impl Drop for ScratchFiles {
    fn drop(&mut self) {
        for p in self.paths.borrow().iter() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Takes `host:port`'s host keys through the upstream's ProxyJump bastions (#221).
///
/// `ssh-keyscan` has no `-J`, so this connects once per key type with the relay's own ssh: the
/// enforced `-F` config holds every hop to the upstream's known_hosts (so a bastion whose key is
/// missing fails here, with the same remedy as a real connection), while the target hop alone
/// gets `StrictHostKeyChecking=accept-new` and a scratch file to write into. Authentication is
/// expected to fail; the host key is recorded before that.
fn keyscan_via_bastion(up: &OpenSshUpstream, host: &str, port: u16) -> anyhow::Result<Vec<String>> {
    let cfg = up.ensure_ssh_config().with_context(|| {
        format!(
            "cannot write the enforced ssh_config {}",
            up.ssh_config_path().display()
        )
    })?;
    // The scratch file lives in the upstream's own 0700 state dir, not /tmp: it holds a key that
    // has not been trusted yet, and nothing else on the box has any business reading or writing it.
    let dir = up
        .known_hosts
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    ensure_dir_0700(&dir).with_context(|| format!("state dir {}", dir.display()))?;
    let scratch_guard = ScratchFiles::default();
    let mut keys: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for key_type in OpenSshUpstream::KEYSCAN_KEY_TYPES {
        let scratch = dir.join(format!("known_hosts.scan.{key_type}"));
        scratch_guard.watch(&scratch);
        let _ = std::fs::remove_file(&scratch);
        let args = up
            .keyscan_via_bastion_args(&cfg, &scratch, host, port, key_type)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let out = std::process::Command::new("ssh")
            .args(&args)
            .env_remove("SSH_ASKPASS")
            .output()
            .context("run ssh (openssh-client)")?;
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let text = std::fs::read_to_string(&scratch).unwrap_or_default();
        let found = keys_from_scratch(&text, host, port);
        if found.is_empty() {
            if !stderr.is_empty() {
                errors.push(format!("{key_type}: {stderr}"));
            }
            continue;
        }
        for k in found {
            let kind = k.split_whitespace().next().unwrap_or("").to_string();
            if !keys
                .iter()
                .any(|e| e.split_whitespace().next().unwrap_or("") == kind)
            {
                keys.push(k);
            }
        }
    }
    if keys.is_empty() {
        // Nothing came back at all. The usual cause is the bastion hop failing closed because its
        // own key is not in this upstream's known_hosts, so lead with that.
        let missing: Vec<String> = up
            .bastions()
            .into_iter()
            .filter(|(bh, bp)| !up.known_hosts_has(bh, *bp).unwrap_or(false))
            .map(|(bh, bp)| format!("{bh}:{bp}"))
            .collect();
        if !missing.is_empty() {
            bail!(tf(
                "op.keyscan.bastion_missing",
                &[
                    ("bastions", &missing.join(", ")),
                    ("remedy", &up.known_hosts_remedy()),
                ]
            ));
        }
        bail!(tf(
            "op.keyscan.via_bastion_none",
            &[
                ("host", host),
                ("port", &port.to_string()),
                ("stderr", &errors.join("; ")),
                (
                    "sock",
                    &std::env::var("SSH_AUTH_SOCK")
                        .unwrap_or_else(|_| "(SSH_AUTH_SOCK unset)".into()),
                ),
            ]
        ));
    }
    Ok(keys)
}

/// Prints the fingerprints of freshly scanned keys — the operator compares them out of band (TOFU).
fn print_fingerprints(host: &str, port: u16, keys: &[String]) {
    println!(
        "{}",
        tf(
            "op.keyscan.header",
            &[("host", host), ("port", &port.to_string())]
        )
    );
    for k in keys {
        let kind = k.split_whitespace().next().unwrap_or("");
        match PublicKey::from_openssh(k) {
            Ok(pk) => println!("  {kind:<20} {}", fingerprint(&pk)),
            Err(e) => println!(
                "  {kind:<20} {}",
                tf("op.keyscan.unparseable", &[("error", &e.to_string())])
            ),
        }
    }
}

/// `ssh-keyscan` straight out of the gateway (the 0.2.1 path).
fn keyscan_direct(host: &str, port: u16) -> anyhow::Result<Vec<String>> {
    let out = std::process::Command::new("ssh-keyscan")
        .args([
            "-T",
            "5",
            "-t",
            "ed25519,ecdsa,rsa",
            "-p",
            &port.to_string(),
            host,
        ])
        .output()
        .context("run ssh-keyscan (openssh-client)")?;
    let text = String::from_utf8_lossy(&out.stdout);
    let keys: Vec<String> = parse_keyscan(&text).into_iter().map(|(_, k)| k).collect();
    if keys.is_empty() {
        bail!(tf(
            "op.keyscan.none",
            &[
                ("host", host),
                ("port", &port.to_string()),
                ("stderr", String::from_utf8_lossy(&out.stderr).trim()),
            ]
        ));
    }
    Ok(keys)
}

/// Builds the `OpenSshUpstream` that describes how the relay reaches this upstream.
fn ssh_for(r: &Resolved, up: &Upstream, vars: &crate::vars::Vars) -> OpenSshUpstream {
    OpenSshUpstream::new(
        &up.host,
        up.upstream_ssh_port,
        &up.known_hosts,
        r.relay.ssh_config.as_deref(),
    )
    .with_options(up.ssh_options.clone())
    .with_vars(vars.clone())
}

/// 0.2.1: fetches the host key of an upstream or a bastion (ProxyJump target) and appends it to that upstream's known_hosts.
/// The fingerprint is printed so the operator can compare it against the published value before trusting it (TOFU).
///
/// #221: when the upstream sits behind a ProxyJump bastion, the gateway cannot reach it directly
/// at all, so the scan of the upstream host itself goes through the bastion. A bastion is still
/// scanned directly — that is how its key gets into known_hosts in the first place.
pub async fn keyscan(
    path: &Path,
    host: &str,
    port: u16,
    upstream: Option<&str>,
) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let vars = primed_vars(&r).await;
    let up = pick_upstream(&r, upstream)?;
    let audit = open_audit(&r)?;
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.contains(['/', ' ', ',']) {
        bail!("host must be a bare hostname or IP");
    }
    let ssh = ssh_for(&r, up, &vars);
    let route = scan_route(&ssh, host, port);
    let keys = match route {
        ScanRoute::Direct => keyscan_direct(host, port)?,
        ScanRoute::ViaBastion => {
            println!(
                "{}",
                tf(
                    "op.keyscan.via_bastion",
                    &[
                        ("host", host),
                        ("port", &port.to_string()),
                        (
                            "bastions",
                            &ssh.bastions()
                                .iter()
                                .map(|(h, p)| format!("{h}:{p}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ]
                )
            );
            keyscan_via_bastion(&ssh, host, port)?
        }
    };
    print_fingerprints(host, port, &keys);
    if let Some(dir) = up.known_hosts.parent() {
        ensure_dir_0700(dir).with_context(|| format!("state dir {}", dir.display()))?;
    }
    let n = merge_known_hosts(&up.known_hosts, host, port, &keys)?;
    println!(
        "{}",
        tf(
            "op.keyscan.result",
            &[
                ("n", &keys.len().to_string()),
                ("host", host),
                ("port", &port.to_string()),
                ("new", &n.to_string()),
                ("path", &up.known_hosts.display().to_string()),
                ("domain", &up.domain),
            ]
        )
    );
    // #228: a bastion's key is the bastion hop's; anything else scanned for this upstream is
    // written on the upstream hop (the operator checking a third machine included)
    let edge = if ssh
        .bastions()
        .iter()
        .any(|(bh, bp)| bh.eq_ignore_ascii_case(host) && *bp == port)
    {
        paths::RELAY_SSH_BASTION
    } else {
        paths::RELAY_SSH_UPSTREAM
    };
    audit.log_edge(
        edge,
        "known_hosts_added",
        Actor::Operator,
        &[
            ("host", host),
            ("port", &port.to_string()),
            ("upstream", &up.domain),
            ("added", &n.to_string()),
        ],
    );
    Ok(())
}

pub async fn logout(path: &Path, upstream: Option<&str>) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let up = pick_upstream(&r, upstream)?;
    let audit = open_audit(&r)?;
    let store = UpstreamTokenStore::new(
        &up.host,
        &up.upstream_token,
        secret_source_via_socket(&r),
        r.relay.upstream_token_cache_ttl,
    );
    if store.delete().await? {
        println!(
            "{}",
            tf(
                "op.logout.removed",
                &[("path", &up.upstream_token.display().to_string())]
            )
        );
        audit.log(
            "logout",
            Actor::Operator,
            &[("host", &up.host), ("domain", &up.domain)],
        );
    } else {
        println!("{}", tf("op.logout.none", &[("domain", &up.domain)]));
    }
    Ok(())
}

pub async fn whoami(path: &Path, upstream: Option<&str>) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let up = pick_upstream(&r, upstream)?;
    let audit = open_audit(&r)?;
    crate::proxy_credential::prime(r.proxy.as_ref(), &secret_source_via_socket(&r)).await;
    let (gh, _, _) = build_github_for(&r, up, audit, secret_source_via_socket(&r), None)?;
    let login = gh.whoami().await?;
    println!(
        "{}",
        tf(
            "op.whoami.identity",
            &[("login", &login), ("host", &up.host)]
        )
    );
    println!("{}", t("op.whoami.note1"));
    println!("{}", t("op.whoami.note2"));
    Ok(())
}

/// #355: what the configuration resolves to, without touching the network or the store. `check`
/// is the state; the two were one command, and the line that mattered was hard to find in it.
pub async fn config(path: &Path) -> anyhow::Result<()> {
    // the gateway's own reading first: what it refuses (#524: a range over the cap), it refuses
    // at start and on reload, and `sgw config` / `sgw verify` say so before a restart finds it
    if let Err(e) = crate::settings::load(path) {
        bail!(
            "{}",
            tf(
                "op.config.gateway_refuses",
                &[
                    ("path", &path.display().to_string()),
                    ("error", &e.to_string())
                ]
            )
        );
    }
    let r = resolve(path)?;
    println!(
        "{}{}",
        pad_label(&t("op.check.project"), 14),
        r.project.name
    );
    let multi = r.upstreams.len() > 1;
    for up in &r.upstreams {
        if multi {
            println!(
                "{}{} (git-relay{})",
                pad_label(&t("op.check.domain"), 14),
                up.domain,
                if up.is_default {
                    t("op.check.default")
                } else {
                    String::new()
                }
            );
        } else {
            println!(
                "{}{} (git-relay)",
                pad_label(&t("op.check.domain"), 14),
                up.domain
            );
        }
        println!(
            "{}{} {}",
            pad_label(&t("op.check.upstream"), 14),
            up.host,
            tf(
                "op.check.ssh_port",
                &[("port", &up.upstream_ssh_port.to_string())]
            )
        );
        println!("{}{}", pad_label(&t("op.check.rest"), 14), up.api_base);
        println!(
            "{}{}",
            pad_label(&t("op.check.graphql"), 14),
            up.graphql_base
        );
        println!("{}{}", pad_label(&t("op.check.ssh_listen"), 14), up.listen);
        if !up.ssh_options.is_empty() {
            println!(
                "{}{}",
                pad_label(&t("op.check.ssh_options"), 14),
                up.ssh_options.join(" ")
            );
        }
    }
    println!(
        "{}{}",
        pad_label(&t("op.check.api_listen"), 14),
        r.relay.api_listen
    );
    println!(
        "{}{}",
        pad_label(&t("op.check.https"), 14),
        tf(
            "op.check.https_on",
            &[
                ("mode", &format!("{:?}", r.relay.https)),
                ("addr", &r.relay.https_listen.to_string()),
            ]
        )
    );
    for target in &r.https_targets {
        let cap = target
            .max_upload
            .map(|c| tf("op.check.bytes", &[("n", &c.to_string())]))
            .unwrap_or_else(|| t("op.check.unlimited"));
        println!(
            "{}{:<32} → {:<28} {} {}",
            pad_label(&t("op.check.target"), 14),
            target.domain,
            target.host,
            match target.kind {
                HandlerKind::HttpsRelay => "(https-relay)",
                _ => "(git-relay)   ",
            },
            tf("op.check.upload_cap", &[("cap", &cap)])
        );
    }
    println!(
        "{}{}",
        pad_label(&t("op.check.state_dir"), 14),
        r.paths.state_dir.display()
    );
    println!(
        "{}{}",
        pad_label(&t("op.check.token_ttl"), 14),
        humantime::format_duration(r.relay.token_ttl)
    );
    println!(
        "{}{:?}{}",
        pad_label(&t("op.check.bootstrap"), 14),
        r.relay.bootstrap,
        if r.paths.bootstrap_disabled.exists() {
            t("op.check.bootstrap_disabled")
        } else {
            String::new()
        }
    );
    // 0.2.29 (#59): the signing key dev commits with, if the gateway offers one
    match &r.relay.signing_key {
        Some(sk) => {
            println!(
                "{}{}",
                pad_label(&t("op.check.signing"), 14),
                tf(
                    "op.check.signing_on",
                    &[
                        ("fingerprint", &sk.fingerprint),
                        ("namespace", &sk.namespace),
                        ("socket", &sk.socket.display().to_string()),
                        ("uid", &sk.socket_uid().to_string()),
                    ]
                )
            );
        }
        None => println!(
            "{}{}",
            pad_label(&t("op.check.signing"), 14),
            t("op.check.signing_off")
        ),
    }
    // 0.1.9: tags, deletion and permissions are the project default plus the repo's overrides. The effective per-repo values are listed under repos below
    if let Some(px) = &r.proxy {
        println!("{}{}", pad_label(&t("op.check.proxy"), 14), px.url);
        // #205: which of the two routes this relay is on, before anything is tried. The line
        // under it means a different thing on each.
        println!(
            "{}{}",
            pad_label(&t("op.check.proxy_route"), 14),
            t(if px.via_squid.is_some() {
                "op.check.proxy_route_squid"
            } else {
                "op.check.proxy_route_direct"
            })
        );
        // #212: which of dev's traffic actually uses this proxy. With direct egress allowed —
        // the default, and how every version before this one behaved — only the relay's handler
        // paths and clients that name Squid explicitly do; everything else is NATed straight out.
        // Nothing said so, and a 200 through Squid proves nothing, so it took comparing egress
        // IPs to find. Yellow, because it is legitimate and probably not what was wanted.
        println!("{}", proxy_egress_line(px.direct_egress));
    }
    println!("\n{}", t("op.check.permissions"));
    let granted = r.project.granted();
    let denied = r.project.denied();
    // #355: one line per resource. One per key was 36 lines, most of them not granted
    for line in permission_lines(&all_permission_keys(), &granted, &denied) {
        println!("{line}");
    }
    // #366: the command sidecars' keys, the project's alone
    let theirs: Vec<String> = r
        .project
        .granted_commands()
        .iter()
        .map(|k| format!("[x]{k}"))
        .chain(
            r.project
                .denied_commands()
                .iter()
                .map(|k| format!("[-]{k}")),
        )
        .collect();
    if !theirs.is_empty() {
        println!("  {:<9} {}", "sidecars", theirs.join(" "));
    }
    if !denied.is_empty() {
        println!("{}", t("op.check.deny_note"));
    }
    // 0.2.1: the upstream layer (between the project default and the repo)
    if !r.relay.project.upstreams.is_empty() {
        println!("\n{}", t("op.check.upstreams"));
        for (name, up) in &r.relay.project.upstreams {
            let mut parts = Vec::new();
            if let Some(p) = &up.permissions {
                if !p.allow().is_empty() {
                    parts.push(format!("+{}", p.allow().join(" +")));
                }
                if !p.deny().is_empty() {
                    parts.push(format!("-{}", p.deny().join(" -")));
                }
            }
            if let Some(v) = &up.push {
                parts.push(format!("push={v:?}"));
            }
            if let Some(v) = &up.tags {
                parts.push(format!("tags={v:?}"));
            }
            if let Some(v) = up.delete {
                parts.push(format!("delete={v}"));
            }
            if let Some(v) = up.signed_tags {
                parts.push(format!("signed_tags={v}"));
            }
            println!(
                "  {:<40} {} ({} repo(s))",
                name,
                if parts.is_empty() {
                    t("op.check.no_overrides")
                } else {
                    parts.join(" ")
                },
                up.repos.len()
            );
        }
    }
    println!("\n{}", t("op.check.repos"));
    for rp in &r.project.repos {
        let shown = if multi {
            format!("{}/{}", r.project.host_of(rp), rp.full_name)
        } else {
            rp.full_name.clone()
        };
        println!(
            "  {:<40} {:<11} bases={:?} push={:?} tags={:?} delete={} force_push={} signed_tags={} delete_merged_branch={} merge_any_head={} signing={}",
            shown,
            rp.mode.as_str(),
            rp.bases,
            rp.push,
            rp.tags,
            rp.delete,
            rp.force_push,
            rp.signed_tags,
            rp.delete_merged_branch,
            rp.merge_any_head,
            rp.signing.as_str()
        );
        // #412: a target written under relay.project.permissions.github, by its logical name
        if let Some(t) = &rp.target {
            println!("{}", tf("op.check.repo_target", &[("target", t)]));
        }
        let eff = r.project.allowed_keys(rp);
        if eff != granted || !rp.allow.is_empty() || !rp.deny.is_empty() || !rp.inherit {
            let perms = if eff.is_empty() {
                t("op.check.none")
            } else {
                eff.join(" ")
            };
            println!("{}", tf("op.check.repo_permissions", &[("perms", &perms)]));
        }
    }
    // #412: the command sidecars' targets. #595: they grant a built-in's commands on a target
    if !r.project.targets.is_empty() {
        println!("\n{}", t("op.check.targets"));
        for st in &r.project.targets {
            let list = |v: &std::collections::BTreeSet<String>| {
                v.iter().cloned().collect::<Vec<_>>().join(" ")
            };
            let mut parts = vec![format!("allow={}", list(&st.allow))];
            if !st.deny.is_empty() {
                parts.push(format!("deny={}", list(&st.deny)));
            }
            // #849: what the project-wide deny takes off this target, with the key that does
            let wide: Vec<String> = st
                .allow
                .iter()
                .filter(|p| !st.deny.contains(*p))
                .filter_map(|p| {
                    r.project
                        .project_deny(&st.service, p)
                        .map(|k| format!("{p}({k})"))
                })
                .collect();
            if !wide.is_empty() {
                parts.push(format!("project-deny={}", wide.join(" ")));
            }
            println!(
                "  {:<40} {}",
                format!("{}.{}", st.service, st.name),
                parts.join(" ")
            );
        }
    }
    // #277: the boards, each with the project:* keys effective on it. #588: against the
    // repository a Projects call without --repo is decided on, found as `authorize` finds it and
    // put to both gates, so a read-only one shows none of the writes; named, since --repo changes it
    if !r.relay.project.boards.is_empty() {
        let anchor = r
            .project
            .anchor_name("")
            .and_then(|name| r.project.find_repo(name).ok());
        match anchor {
            Some(a) => println!(
                "\n{}",
                tf(
                    "op.check.boards",
                    &[("repo", &a.full_name), ("mode", a.mode.as_str())]
                )
            ),
            None => println!("\n{}", t("op.check.boards_no_anchor")),
        }
        for b in &r.relay.project.boards {
            let label = b.label();
            let keys = match anchor {
                Some(a) => r.project.allowed_board_keys(a, &label),
                None => Vec::new(),
            };
            let perms = if keys.is_empty() {
                t("op.check.none")
            } else {
                keys.join(" ")
            };
            // #350: the operator's note on what the board is for, as whoami shows it
            let comment = match b.comment.as_deref().map(str::trim) {
                Some(c) if !c.is_empty() => format!(" — {c}"),
                _ => String::new(),
            };
            println!(
                "  {:<40} {}{comment}",
                label,
                tf("op.check.board_permissions", &[("perms", &perms)])
            );
        }
    }
    Ok(())
}

/// `[x]` granted, `[-]` denied by the project, `[ ]` neither — grouped by resource, one line each.
fn permission_lines(all: &[String], granted: &[String], denied: &[String]) -> Vec<String> {
    let mut lines: Vec<(String, Vec<String>)> = Vec::new();
    for k in all {
        let (resource, action) = k.split_once(':').unwrap_or((k.as_str(), ""));
        let mark = if denied.contains(k) {
            "-"
        } else if granted.contains(k) {
            "x"
        } else {
            " "
        };
        let item = format!("[{mark}]{action}");
        match lines.last_mut() {
            Some((r, items)) if r == resource => items.push(item),
            _ => lines.push((resource.to_string(), vec![item])),
        }
    }
    lines
        .into_iter()
        .map(|(r, items)| format!("  {r:<9} {}", items.join(" ")))
        .collect()
}

/// Set by `check` whenever it prints a state in red; its exit code.
static CHECK_BAD: AtomicBool = AtomicBool::new(false);

/// #756: with no signing key, the pushes this project will refuse: branch pushes to a repository
/// that requires signed commits, tag pushes to one that allows tags and wants them signed.
fn unsigned_refusals(project: &crate::policy::Project) -> Vec<String> {
    let names = |keep: &dyn Fn(&crate::policy::RepoPolicy) -> bool| -> Vec<String> {
        project
            .repos
            .iter()
            .filter(|r| keep(r))
            .map(|r| r.full_name.clone())
            .collect()
    };
    let commits = names(&|r| r.signing == crate::policy::SigningMode::Required);
    let tags = names(&|r| r.signed_tags && !r.tags.is_empty());
    let mut out = Vec::new();
    if !commits.is_empty() {
        out.push(tf(
            "op.check.signing_refuses_commits",
            &[("repos", &commits.join(", "))],
        ));
    }
    if !tags.is_empty() {
        out.push(tf(
            "op.check.signing_refuses_tags",
            &[("repos", &tags.join(", "))],
        ));
    }
    out
}

fn bad_word(s: &str) -> String {
    CHECK_BAD.store(true, Ordering::Relaxed);
    paint(Tone::Bad, s)
}

/// #371: the `values:` line. A value that is not there is an upstream ssh cannot reach — and a
/// ProxyJump that cannot be filled in drops its bastion from the lines after it — so anything but
/// `set` is red, and makes `check` exit 1.
fn values_line(keys: &[String], vars: &crate::vars::Vars) -> String {
    let states: Vec<String> = keys
        .iter()
        .map(|k| {
            let st = vars.state(k);
            let word = match st {
                crate::vars::State::Set(_) => paint(Tone::Good, st.word()),
                _ => bad_word(st.word()),
            };
            format!("{{{k}}}: {word}")
        })
        .collect();
    tf("op.check.values", &[("values", &states.join(", "))])
}
/// #479: what the upstream said to the stored token.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenAcceptance {
    /// `GET /user` answered, as this login
    Accepted(String),
    /// It answered 401
    Rejected,
    /// No verdict: the call failed some other way (no route, a timeout, a 5xx). Never read as
    /// rejected — a proxy that is down says nothing about the token
    NotChecked(String),
}

/// How long `check` waits for the upstream's answer about the token. `check` is run to find out
/// what is wrong, often when the network is; it should not hang on it.
const TOKEN_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

impl TokenAcceptance {
    pub fn from_whoami(r: Result<String, GhError>) -> Self {
        match r {
            Ok(login) => TokenAcceptance::Accepted(login),
            Err(e) if e.rejects_token() => TokenAcceptance::Rejected,
            Err(e) => TokenAcceptance::NotChecked(e.to_string()),
        }
    }
}

/// #479: ask the upstream once whether it accepts the stored token. Built as `whoami` builds its
/// client — the upstream proxy when one is set, the configured CA — so it goes the way the
/// relay's own calls go, and the call is audited like theirs. Only the login comes back; the
/// token stays inside the client.
async fn ask_upstream_about_token(r: &Resolved, u: &Upstream) -> TokenAcceptance {
    // No unaudited call: without the audit log there is no check
    let gh = match open_audit(r)
        .and_then(|audit| build_github_for(r, u, audit, secret_source_via_socket(r), None))
    {
        Ok((gh, _, _)) => gh,
        Err(e) => return TokenAcceptance::NotChecked(format!("{e:#}")),
    };
    match tokio::time::timeout(TOKEN_CHECK_TIMEOUT, gh.whoami()).await {
        Ok(answer) => TokenAcceptance::from_whoami(answer),
        Err(_) => TokenAcceptance::NotChecked(tf(
            "op.check.token_timeout",
            &[("secs", &TOKEN_CHECK_TIMEOUT.as_secs().to_string())],
        )),
    }
}

/// #479: the `upstream token:` line for a stored token. Rejected is red and fails `check`; not
/// checked is yellow and does not, since the `reach:` lines already judge the route.
fn token_line(acceptance: &TokenAcceptance, scope: &str, when: &str, hint: &str) -> String {
    match acceptance {
        TokenAcceptance::Accepted(login) => tf(
            "op.check.token_accepted",
            &[
                (
                    "state",
                    &paint(Tone::Good, &t("op.check.word.token_accepted")),
                ),
                ("login", login),
                ("scope", scope),
                ("when", when),
            ],
        ),
        TokenAcceptance::Rejected => tf(
            "op.check.token_rejected",
            &[
                ("state", &bad_word(&t("op.check.word.token_rejected"))),
                ("scope", scope),
                ("when", when),
                ("hint", hint),
            ],
        ),
        TokenAcceptance::NotChecked(why) => tf(
            "op.check.token_unchecked",
            &[
                (
                    "state",
                    &paint(Tone::Warn, &t("op.check.word.token_present")),
                ),
                ("scope", scope),
                ("when", when),
                ("why", why),
            ],
        ),
    }
}

/// #355: the state — what the agent, the store, known_hosts and the upstream login are right now.
/// What the configuration says is `config`.
pub async fn check(path: &Path, timing: bool) -> anyhow::Result<i32> {
    let started = std::time::Instant::now();
    let r = resolve(path)?;
    let multi = r.upstreams.len() > 1;
    println!(
        "{}{}",
        pad_label(&t("op.check.project"), 14),
        r.project.name
    );
    println!("{}", t("op.check.state"));
    // #151: which credential the relay presents — the store's, or the environment's — since
    // Squid reads the store and the two can disagree
    crate::proxy_credential::prime(r.proxy.as_ref(), &secret_source_via_socket(&r)).await;
    // #334: read once for every upstream; `check` shows each reference's state, never a value
    let vars = primed_vars(&r).await;
    // #739: what goes over the network — the proxy's reach, each upstream's token, each
    // built-in's `/verify` — is asked at once, and said below in the order it always was
    let proxy = async {
        let px = r.proxy.as_ref()?;
        let target = squid_probe_target(&r.https_targets, px);
        let (state, reach) = tokio::join!(
            store_state(&r.paths.control_sock),
            timed("proxy reach".to_string(), proxy_reach_lines(px, &target))
        );
        Some((state, reach))
    };
    let tokens = futures_util::future::join_all(r.upstreams.iter().map(|u| {
        timed(
            format!("upstream {} token", u.domain),
            upstream_token_line(&r, u),
        )
    }));
    let sidecars = futures_util::future::join_all(
        r.relay
            .sidecars
            .iter()
            .filter(|(_, s)| s.kind_name().is_some())
            .map(|(name, s)| {
                timed(
                    format!("sidecar {name} /verify"),
                    builtin_lines(&r, name, s, &vars),
                )
            }),
    );
    let (proxy, tokens, sidecars) = tokio::join!(proxy, tokens, sidecars);
    // #739: how long each took, for stderr (`--timing`, or a step over a second)
    let mut steps: Vec<(String, Duration)> = Vec::new();
    let proxy = proxy.map(|(state, (label, took, reach))| {
        steps.push((label, took));
        (state, reach)
    });
    let tokens: Vec<String> = tokens
        .into_iter()
        .map(|(label, took, line)| {
            steps.push((label, took));
            line
        })
        .collect();
    if let (Some(px), Some((state, reach))) = (&r.proxy, proxy) {
        // #194: `credential_source()` says "none" both for a locked store and an empty one, and
        // the operator's next step differs — sgw unlock against sgw proxy-credential set`. Ask
        // the store which it is, over the same control socket.
        println!(
            "{}{}",
            pad_label(&format!("  {}", t("op.check.proxy")), STATE_LABEL),
            tf(
                "op.check.proxy_credential",
                &[("url", &px.url), ("source", &credential_status(&state, px))]
            )
        );
        // #206: until now nothing in `check` ever touched the upstream proxy, so a proxy the
        // relay could not speak TLS to passed every check and surfaced only when real work
        // started. Connect, handshake, say what came back.
        for l in reach {
            println!("{l}");
        }
    }
    let sock = auth_sock_from_env();
    match preflight_agent(sock.as_deref()).await {
        Ok(n) => {
            println!(
                "{}",
                tf(
                    "op.check.agent_ok",
                    &[
                        ("state", &paint(Tone::Good, &t("op.check.word.ok"))),
                        ("n", &n.to_string()),
                        (
                            "sock",
                            &sock
                                .as_deref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default()
                        ),
                    ]
                )
            );
            // #305: the variable named a directory; say so, and that every ssh got the socket
            if let Some((raw, resolved)) = crate::git::agent_check::normalize_auth_sock_env() {
                println!(
                    "{}",
                    tf(
                        "op.check.agent_dir",
                        &[
                            ("raw", &raw.display().to_string()),
                            ("sock", &resolved.display().to_string()),
                        ]
                    )
                );
            }
        }
        Err(e) => println!(
            "{}",
            tf(
                "op.check.agent_bad",
                &[
                    ("state", &bad_word(&t("op.check.word.agent_bad"))),
                    ("error", &e.to_string()),
                ]
            )
        ),
    }
    // Whether the configured signing key is actually in that agent. The fingerprint alone says
    // nothing: the observation in #59 was a key that nobody noticed had gone
    if let Some(sk) = &r.relay.signing_key {
        use crate::git::agent_proxy::KeyState;
        let audit = Arc::new(crate::audit::Audit::disabled());
        // #859: a `{name}` fingerprint is read from the store, as the gateway reads it
        let agent =
            crate::git::agent_proxy::SigningAgent::new(sk, sock.clone().unwrap_or_default(), audit)
                .with_vars(vars.clone());
        match agent.state().await {
            KeyState::Ready(id) => println!(
                "{}",
                tf(
                    "op.check.signing_key_ok",
                    &[
                        (
                            "state",
                            &paint(Tone::Good, &t("op.check.word.signing_key_ok"))
                        ),
                        ("key", &id.public_key),
                    ]
                )
            ),
            KeyState::NotInAgent(fp) => println!(
                "{}",
                tf(
                    "op.check.signing_key_missing",
                    &[
                        ("state", &bad_word(&t("op.check.word.signing_key_missing"))),
                        ("fingerprint", &fp),
                    ]
                )
            ),
            KeyState::Unresolved(e) => println!(
                "{}",
                tf(
                    "op.check.signing_key_unset",
                    &[
                        ("state", &bad_word(&t("op.check.word.signing_key_unset"))),
                        ("error", &e.to_string()),
                    ]
                )
            ),
        }
    } else {
        // #756: dev makes no key of its own, so without this one nothing is signed, and what
        // the project demands signed is refused
        println!(
            "{}",
            tf(
                "op.check.signing_key_absent",
                &[(
                    "state",
                    &paint(Tone::Warn, &t("op.check.word.signing_key_absent"))
                )]
            )
        );
        for line in unsigned_refusals(&r.project) {
            println!("{}", paint(Tone::Warn, &line));
        }
    }
    let mut tokens = tokens.into_iter();
    for u in &r.upstreams {
        if multi {
            println!("  [{}]", u.domain);
        }
        let up = OpenSshUpstream::new(
            &u.host,
            u.upstream_ssh_port,
            &u.known_hosts,
            r.relay.ssh_config.as_deref(),
        )
        .with_options(u.ssh_options.clone())
        .with_vars(vars.clone());
        if !u.ssh_options.is_empty() {
            println!(
                "{}",
                tf(
                    "op.check.ssh_options_state",
                    &[("options", &u.ssh_options.join(" "))]
                )
            );
            let keys = crate::vars::refs(u.ssh_options.iter());
            if !keys.is_empty() {
                println!("{}", values_line(&keys, &vars));
            }
        }
        match up.known_hosts_has_upstream() {
            Ok(true) => println!(
                "{}",
                tf(
                    "op.check.known_hosts_ok",
                    &[
                        ("state", &paint(Tone::Good, &t("op.check.word.ok"))),
                        ("path", &u.known_hosts.display().to_string()),
                    ]
                )
            ),
            Ok(false) => println!(
                "{}",
                tf(
                    "op.check.known_hosts_missing",
                    &[
                        ("state", &bad_word(&t("op.check.word.known_hosts_missing"))),
                        ("remedy", &up.known_hosts_remedy()),
                    ]
                )
            ),
            Err(e) => println!(
                "{}",
                tf(
                    "op.check.known_hosts_error",
                    &[
                        ("state", &bad_word(&t("op.check.word.error"))),
                        ("error", &e.to_string()),
                    ]
                )
            ),
        }
        // #220: every ProxyJump hop is verified against the same known_hosts as the upstream
        // (the enforced options travel in the -F file now), so each bastion's key has to be in
        // it too. One line per hop, so a missing one is not mistaken for a missing upstream key.
        for (bhost, bport) in up.bastions() {
            let port = bport.to_string();
            let line = match up.known_hosts_has(&bhost, bport) {
                Ok(true) => tf(
                    "op.check.bastion_ok",
                    &[
                        ("host", bhost.as_str()),
                        ("port", port.as_str()),
                        ("state", &paint(Tone::Good, &t("op.check.word.ok"))),
                    ],
                ),
                Ok(false) => tf(
                    "op.check.bastion_missing",
                    &[
                        ("host", bhost.as_str()),
                        ("port", port.as_str()),
                        ("state", &bad_word(&t("op.check.word.known_hosts_missing"))),
                        ("domain", &u.domain),
                    ],
                ),
                Err(e) => tf(
                    "op.check.bastion_error",
                    &[
                        ("host", bhost.as_str()),
                        ("port", port.as_str()),
                        ("state", &bad_word(&t("op.check.word.error"))),
                        ("error", &e.to_string()),
                    ],
                ),
            };
            println!("{line}");
        }
        if let Some(line) = tokens.next() {
            println!("{line}");
        }
    }
    let keys = AuthorizedKeys::new(&r.paths.authorized_keys, 64);
    println!(
        "{}",
        tf(
            "op.check.keys",
            &[
                ("n", &keys.count().to_string()),
                ("path", &r.paths.authorized_keys.display().to_string()),
            ]
        )
    );
    let tokens = TokenStore::new(&r.paths.tokens);
    let now = SystemTime::now();
    let list = tokens.list().unwrap_or_default();
    println!(
        "{}",
        tf(
            "op.check.tokens",
            &[
                (
                    "active",
                    &list
                        .iter()
                        .filter(|tok| tok.state(now) == "active")
                        .count()
                        .to_string()
                ),
                ("total", &list.len().to_string()),
            ]
        )
    );
    // #596: each built-in sidecar's `/verify` — its host and its credential work. `sgw verify`
    // shows these lines when one is red (its gateway_check item runs this)
    for (label, took, lines) in sidecars {
        steps.push((label, took));
        for l in lines {
            println!("{l}");
        }
    }
    print_timings(&steps, started.elapsed(), timing);
    // #355: a state that needs a human is exit 1, so `sgw verify` can say so without printing
    // every line of a check that passed
    Ok(i32::from(CHECK_BAD.load(Ordering::Relaxed)))
}

/// #715: `redact-test`: what a text would become with a built-in's redact rules — `relay.redact`
/// and, with `sidecar`, that sidecar's own — whatever the mode. Nothing is sent anywhere: the
/// text is read from `file` (`-`: stdin), the masked text goes to stdout, and the counts by rule
/// to stderr.
pub fn redact_test(path: &Path, sidecar: Option<&str>, file: &Path) -> anyhow::Result<i32> {
    let r = resolve(path)?;
    let own = match sidecar {
        Some(n) => {
            let s = r
                .relay
                .sidecars
                .get(n)
                .filter(|s| s.kind_name().is_some())
                .with_context(|| {
                    let builtins: Vec<&str> = r
                        .relay
                        .sidecars
                        .iter()
                        .filter(|(_, s)| s.kind_name().is_some())
                        .map(|(k, _)| k.as_str())
                        .collect();
                    format!(
                        "relay.sidecars has no built-in {n}; the built-in ones are: {}",
                        if builtins.is_empty() {
                            "(none)".to_string()
                        } else {
                            builtins.join(", ")
                        }
                    )
                })?;
            s.redact.as_ref()
        }
        None => None,
    };
    let rd = crate::redact::Redactor::always(r.relay.redact.as_ref(), own)
        .map_err(|e| anyhow::anyhow!("redact: {e}"))?;
    let mode = crate::redact::mode(r.relay.redact.as_ref(), own);
    let text = if file == Path::new("-") {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).context("read stdin")?;
        s
    } else {
        std::fs::read_to_string(file).with_context(|| format!("read {}", file.display()))?
    };
    let mut counts = crate::redact::Counts::default();
    print!("{}", rd.mask(&text, &mut counts));
    eprintln!(
        "{}",
        tf(
            "op.redact_test.summary",
            &[
                ("mode", mode.as_str()),
                ("n", &counts.total().to_string()),
                (
                    "rules",
                    &if counts.total() == 0 {
                        "-".to_string()
                    } else {
                        counts.summary()
                    }
                ),
            ]
        )
    );
    Ok(0)
}

/// #739: a future, with what it is called and how long it took.
async fn timed<T>(
    label: String,
    fut: impl std::future::Future<Output = T>,
) -> (String, Duration, T) {
    let started = std::time::Instant::now();
    let out = fut.await;
    (label, started.elapsed(), out)
}

/// #739: a step slower than this is said on stderr without `--timing`.
pub const SLOW_STEP: Duration = Duration::from_secs(1);

/// #739: the `timing:` lines on stderr: each step with `all`, else only the slow ones, then the
/// total when anything was said. Never stdout: `sgw verify` reads `check`'s stdout.
pub fn timing_lines(steps: &[(String, Duration)], total: Duration, all: bool) -> Vec<String> {
    let mut out: Vec<String> = steps
        .iter()
        .filter(|(_, d)| all || *d > SLOW_STEP)
        .map(|(label, d)| format!("timing: {label} {:.1} s", d.as_secs_f64()))
        .collect();
    if all || !out.is_empty() {
        out.push(format!("timing: total {:.1} s", total.as_secs_f64()));
    }
    out
}

/// `check`'s: the slow steps unasked only to a person at a terminal. `sgw verify` captures
/// check's stderr and shows it when the state needs attention, and an sgw from before #739 does
/// not know these lines to leave them out.
fn print_timings(steps: &[(String, Duration)], total: Duration, all: bool) {
    use std::io::IsTerminal;
    if !all && !std::io::stderr().is_terminal() {
        return;
    }
    for l in timing_lines(steps, total, all) {
        eprintln!("{l}");
    }
}

/// #479: the `upstream token:` line of one upstream: whether a token is stored, and whether the
/// upstream takes it.
async fn upstream_token_line(r: &Resolved, u: &Upstream) -> String {
    let store = UpstreamTokenStore::new(
        &u.host,
        &u.upstream_token,
        secret_source_via_socket(r),
        r.relay.upstream_token_cache_ttl,
    );
    let login_hint = if u.is_default {
        "sgw login".to_string()
    } else {
        format!("sgw login --upstream {}", u.domain)
    };
    match store.load().await {
        Ok(Some(tok)) => {
            // #479: stored is not accepted. One call, the way the relay's own calls go
            let acceptance = ask_upstream_about_token(r, u).await;
            let when = humantime::format_rfc3339_seconds(tok.obtained_at).to_string();
            token_line(&acceptance, &tok.scope, &when, &login_hint)
        }
        Ok(None) => tf(
            "op.check.token_missing",
            &[
                ("state", &bad_word(&t("op.check.word.token_missing"))),
                ("hint", &login_hint),
            ],
        ),
        Err(e) => tf(
            "op.check.token_error",
            &[
                ("state", &bad_word(&t("op.check.word.error"))),
                ("error", &e.to_string()),
            ],
        ),
    }
}

/// #596: a built-in sidecar's lines in `check`: its `/verify`, then the masking it runs with.
async fn builtin_lines(
    r: &Resolved,
    name: &str,
    s: &crate::config::SidecarConfig,
    vars: &crate::vars::Vars,
) -> Vec<String> {
    // #894: an optional sidecar this person has no credential for is not used: said, not red,
    // and not asked (its plugin may well not be running)
    if let Some(line) = optional_unset_line(name, s, vars) {
        return vec![line];
    }
    let sidecar = crate::forge::command::CommandSidecar::configured(
        name,
        s,
        &r.project,
        vars.clone(),
        Arc::new(crate::audit::Audit::disabled()),
    )
    // #717: what the gateway remembers its targets' names resolved to (read only here)
    .remember_at(&r.paths.state_dir);
    let (line, bad) = sidecar_line(name, &sidecar, &r.project.name).await;
    if bad {
        CHECK_BAD.store(true, Ordering::Relaxed);
    }
    // #715: the masking it runs with: the mode, and the own rules by name (rules are config,
    // shown to the operator; values never)
    let redact = match sidecar.redactor() {
        Ok(Some(rd)) => tf(
            "op.check.redact_on",
            &[("name", name), ("rules", &rd.describe())],
        ),
        Ok(None) => tf("op.check.redact_off", &[("name", name)]),
        Err(e) => tf(
            "op.check.sidecar_bad",
            &[
                ("name", name),
                ("state", &bad_word(&t("op.check.word.error"))),
                ("error", &e),
            ],
        ),
    };
    let mut out = vec![line, redact];
    // #743: the rules a plugin makes for its targets: the operator's view of what it decided
    // (only of a sidecar that answered: one that did not is said above, and not waited for again)
    let rules = if bad {
        Vec::new()
    } else {
        sidecar.plugin_rules(&r.project).await.unwrap_or_default()
    };
    for (target, permission, rule) in rules {
        out.push(match rule {
            Ok(rule) => tf(
                "op.check.rule",
                &[
                    ("name", name),
                    ("target", &target),
                    ("permission", &permission),
                    ("rule", &rule.summary()),
                ],
            ),
            Err(e) => {
                CHECK_BAD.store(true, Ordering::Relaxed);
                tf(
                    "op.check.rule_bad",
                    &[
                        ("name", name),
                        ("target", &target),
                        ("permission", &permission),
                        ("state", &bad_word(&t("op.check.word.error"))),
                        // the plugin's text: nothing that drives the terminal
                        (
                            "error",
                            &e.chars()
                                .filter(|c| !crate::forge::command::is_unsafe_char(*c))
                                .collect::<String>(),
                        ),
                    ],
                )
            }
        });
    }
    out
}

/// #894: `check`'s line for an optional sidecar whose credentials have no value, if it is one.
fn optional_unset_line(
    name: &str,
    s: &crate::config::SidecarConfig,
    vars: &crate::vars::Vars,
) -> Option<String> {
    if !s.optional {
        return None;
    }
    let unset: Vec<String> = s
        .credential_refs()
        .into_iter()
        .filter(|k| vars.state(k) == crate::vars::State::Missing)
        .collect();
    if unset.is_empty() {
        return None;
    }
    Some(tf(
        "op.check.sidecar_unset",
        &[
            ("name", name),
            (
                "state",
                &paint(Tone::Warn, &t("op.check.word.sidecar_unset")),
            ),
            (
                "fix",
                &unset
                    .iter()
                    .map(|k| format!("sgw var set {k}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
            (
                "keys",
                &unset
                    .iter()
                    .map(|k| format!("{{{k}}}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        ],
    ))
}

/// `check`'s line for a built-in sidecar, from its `/verify`, and whether it is red (`check`
/// exits 1).
pub async fn sidecar_line(
    name: &str,
    sidecar: &crate::forge::command::CommandSidecar,
    project: &str,
) -> (String, bool) {
    // #595: what the sidecar says may carry the service's text (a login): no control
    // character reaches the terminal
    let clean = |m: &str| m.chars().filter(|c| !c.is_control()).collect::<String>();
    match sidecar.verify(project).await {
        Ok(m) => (
            tf(
                "op.check.sidecar_ok",
                &[
                    ("name", name),
                    ("state", &paint(Tone::Good, &t("op.check.word.ok"))),
                    ("message", &clean(&m)),
                ],
            ),
            false,
        ),
        Err(e) => (
            tf(
                "op.check.sidecar_bad",
                &[
                    ("name", name),
                    ("state", &paint(Tone::Bad, &t("op.check.word.error"))),
                    ("error", &clean(&e.message)),
                ],
            ),
            true,
        ),
    }
}

pub fn token(path: &Path, ttl: Option<&str>) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let audit = open_audit(&r)?;
    let ttl: Duration = match ttl {
        Some(s) => humantime::parse_duration(s).with_context(|| format!("--ttl {s}"))?,
        None => r.relay.token_ttl,
    };
    let store = TokenStore::new(&r.paths.tokens);
    let (plain, rec) = store.issue(&r.project.name, ttl)?;
    println!("project: {}", rec.project);
    println!("label:   {}", rec.label);
    println!(
        "expires: {}",
        humantime::format_rfc3339_seconds(rec.expires_at)
    );
    let perms = r.project.granted();
    println!(
        "permissions: {}\n",
        if perms.is_empty() {
            "(none)".to_string()
        } else {
            perms.join(" ")
        }
    );
    println!("  export SEKIMORE_TOKEN={plain}");
    println!(
        "  export SEKIMORE_ENDPOINT=http://<gateway-ip>:{}\n",
        r.relay.api_listen.port()
    );
    println!("this token only works against the gateway; it is invalid upstream.");
    audit.log(
        "token_issued",
        Actor::Operator,
        &[
            ("project", &rec.project),
            ("label", &rec.label),
            (
                "expires",
                &humantime::format_rfc3339_seconds(rec.expires_at).to_string(),
            ),
        ],
    );
    Ok(())
}

pub fn tokens(path: &Path) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let store = TokenStore::new(&r.paths.tokens);
    let list = store.list()?;
    if list.is_empty() {
        println!("no tokens issued");
        return Ok(());
    }
    let now = SystemTime::now();
    println!(
        "{:<16} {:<12} {:<20} {:<6} STATE",
        "LABEL", "PROJECT", "EXPIRES", "USES"
    );
    for t in list {
        println!(
            "{:<16} {:<12} {:<20} {:<6} {}",
            t.label,
            t.project,
            humantime::format_rfc3339_seconds(t.expires_at),
            t.use_count,
            t.state(now)
        );
    }
    Ok(())
}

pub fn revoke(path: &Path, label: &str) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let audit = open_audit(&r)?;
    let store = TokenStore::new(&r.paths.tokens);
    if !store.revoke(label)? {
        bail!("no token with label {label:?} (see `tokens`)");
    }
    println!("revoked {label}");
    audit.log("token_revoked", Actor::Operator, &[("label", label)]);
    Ok(())
}

pub fn revoke_project(path: &Path) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let audit = open_audit(&r)?;
    let store = TokenStore::new(&r.paths.tokens);
    let n = store.revoke_project(&r.project.name)?;
    println!("revoked {n} token(s) for project {}", r.project.name);
    audit.log(
        "project_revoked",
        Actor::Operator,
        &[("project", &r.project.name), ("count", &n.to_string())],
    );
    Ok(())
}

pub fn add_key(path: &Path, line: Option<&str>, file: Option<&Path>) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let audit = open_audit(&r)?;
    let text = match (line, file) {
        (Some(l), None) => l.to_string(),
        (None, Some(f)) => {
            std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?
        }
        _ => bail!("give the public key line as an argument or --file <path>"),
    };
    let keys = AuthorizedKeys::new(&r.paths.authorized_keys, 64);
    let mut added = 0;
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        match keys.add(l).map_err(|e| anyhow!("{e}"))? {
            Added::New { fingerprint } => {
                println!("added {fingerprint}");
                audit.log(
                    "key_added",
                    Actor::Operator,
                    &[("fingerprint", &fingerprint)],
                );
                added += 1;
            }
            Added::AlreadyPresent { fingerprint } => println!("already present {fingerprint}"),
        }
    }
    println!(
        "{added} key(s) added → {}",
        r.paths.authorized_keys.display()
    );
    Ok(())
}

pub fn bootstrap(path: &Path, action: BootstrapAction) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let audit = open_audit(&r)?;
    let flag = &r.paths.bootstrap_disabled;
    match action {
        BootstrapAction::Disable => {
            atomic_write(flag, b"disabled by operator\n", 0o600)?;
            println!("POST /bootstrap disabled ({} created)", flag.display());
            audit.log("bootstrap_disabled", Actor::Operator, &[]);
        }
        BootstrapAction::Enable => {
            match std::fs::remove_file(flag) {
                Ok(()) => println!("POST /bootstrap enabled ({} removed)", flag.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    println!("POST /bootstrap already enabled")
                }
                Err(e) => return Err(e.into()),
            }
            audit.log("bootstrap_enabled", Actor::Operator, &[]);
        }
    }
    Ok(())
}

/// Unlock the secret store, setting the passphrase when there is not one yet.
///
/// 0.2.15: the passphrase is typed here and sent over the relay's control socket, which lives on a
/// volume the dev container does not mount. It is never an argument or an environment variable —
/// either would put it in `ps`, and an argument would put it in shell history too.
///
/// 0.2.29: `--stdin` reads it from a pipe instead, so the host can feed it from its own keychain
/// (`sgw unlock-auto`) and a recreate needs nobody at the keyboard. Only the typing
/// changes — the passphrase still arrives over the same socket, and the gateway still has no way
/// to find it on its own.
pub async fn unlock(path: &Path, from_stdin: bool) -> anyhow::Result<()> {
    let paths = store_paths(path)?;
    let (_, state) = store::control::call(&paths, r#"{"op":"status"}"#).await?;
    match unlock_step(&state, from_stdin)? {
        UnlockStep::AlreadyUnlocked => {
            println!("the secret store is already unlocked");
            Ok(())
        }
        UnlockStep::SetTheFirstPassphrase => {
            eprintln!(
                "No secret store yet. Choose a passphrase.\n\
                 Nothing stored can be read without it, and there is no way to recover it — keep a\n\
                 copy of it somewhere a person can reach, and take an export once there is\n\
                 something in the store."
            );
            let first = store::control::prompt("New passphrase")?;
            let again = store::control::prompt("Again")?;
            if first.as_bytes() != again.as_bytes() {
                anyhow::bail!("the two did not match");
            }
            send_passphrase(&paths, PassphraseFor::NewStore, &first).await
        }
        UnlockStep::Open => {
            let pass = if from_stdin {
                store::control::passphrase_from_stdin()?
            } else {
                store::control::prompt("Passphrase")?
            };
            send_passphrase(&paths, PassphraseFor::ExistingStore, &pass).await
        }
    }
}

/// What `unlock` does with the state the store reports.
#[derive(Debug, PartialEq, Eq)]
enum UnlockStep {
    AlreadyUnlocked,
    SetTheFirstPassphrase,
    Open,
}

/// Separated from `unlock` so the one case that has to be refused can be tested: everything else
/// in `unlock` needs a control socket and a terminal.
///
/// `--stdin` is refused on a store that has no passphrase yet. The first one is chosen rather
/// than recalled, which is why it is typed twice and checked against itself; a pipe has no second
/// copy, and a mistyped passphrase written straight into a keychain hides the mistake rather than
/// catching it — the store would then be sealed with bytes nobody meant to choose.
fn unlock_step(state: &str, from_stdin: bool) -> anyhow::Result<UnlockStep> {
    match state {
        "unlocked" => Ok(UnlockStep::AlreadyUnlocked),
        "not initialised" if from_stdin => anyhow::bail!(
            "there is no secret store yet, and the first passphrase is chosen at a prompt that \
             asks for it twice. Run `sgw unlock` once, then `sgw keychain-set` \
             to store it"
        ),
        "not initialised" => Ok(UnlockStep::SetTheFirstPassphrase),
        _ => Ok(UnlockStep::Open),
    }
}

/// Which of the two a passphrase is being sent for.
///
/// A store with no passphrase yet has nothing to unwrap, so `unlock` fails on parameters that do
/// not exist — which is what 0.2.15 did. An enum rather than a string because sending the wrong one
/// *was* the bug, and the caller cannot be covered by a test: it reads from a terminal.
#[derive(Clone, Copy)]
enum PassphraseFor {
    NewStore,
    ExistingStore,
}

impl PassphraseFor {
    fn op(self) -> &'static str {
        match self {
            PassphraseFor::NewStore => "init",
            PassphraseFor::ExistingStore => "unlock",
        }
    }
}

async fn send_passphrase(
    sock: &Path,
    which: PassphraseFor,
    pass: &store::crypto::Secret,
) -> anyhow::Result<()> {
    let body = serde_json::json!({
        "op": which.op(),
        "passphrase": String::from_utf8_lossy(pass.as_bytes()),
    })
    .to_string();
    let (ok, message) = store::control::call(sock, &body).await?;
    if ok {
        println!("{message}");
        Ok(())
    } else {
        anyhow::bail!("{message}")
    }
}

/// Write the store out as a sealed envelope.
///
/// Defaults to stdout, so the operator's own redirect decides where it lands and the file never
/// has to be fetched back out of the container: `sgw store export > store.json`. `--out`
/// is for writing it inside the gateway, and creates the file 0600 because the operator's umask
/// is not something to rely on for this.
///
/// Sealed is not secret-free. The envelope is guarded by the passphrase alone — no machine, no
/// keychain — which is the property that makes it portable and the reason to say so on stderr.
pub async fn store_export(path: &Path, out: Option<&Path>) -> anyhow::Result<()> {
    use std::io::Write;

    let sock = store_paths(path)?;
    let (ok, message, data) = store::control::call_data(&sock, r#"{"op":"export"}"#).await?;
    if !ok {
        bail!("{message}");
    }
    let envelope = data.ok_or_else(|| anyhow!("the relay answered an export with no envelope"))?;
    let mut bytes = serde_json::to_vec(&envelope)?;
    bytes.push(b'\n');

    match out {
        Some(p) => {
            atomic_write(p, &bytes, 0o600)?;
            eprintln!("{message} to {}", p.display());
        }
        None => {
            std::io::stdout().write_all(&bytes)?;
            std::io::stdout().flush()?;
            eprintln!("{message}");
        }
    }
    eprintln!(
        "The export is sealed, and the passphrase is the only thing guarding it. \
         Keep it where that passphrase is not."
    );
    Ok(())
}

/// Replace an empty store with an envelope, read from stdin by default.
///
/// The envelope is not verified here and cannot be: verifying means having the key. The next
/// `unlock` with the passphrase the export was taken under is what checks the MAC, so a spliced
/// envelope fails there rather than quietly becoming the store.
pub async fn store_import(path: &Path, file: Option<&Path>) -> anyhow::Result<()> {
    use std::io::Read;

    let sock = store_paths(path)?;
    let text = match file {
        Some(p) => std::fs::read_to_string(p)
            .with_context(|| format!("cannot read the envelope at {}", p.display()))?,
        None => {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .context("cannot read the envelope from stdin. Redirect a file into it, or --in")?;
            s
        }
    };
    let envelope: serde_json::Value =
        serde_json::from_str(&text).context("the envelope is not JSON")?;

    let body = serde_json::json!({ "op": "import", "envelope": envelope }).to_string();
    let (ok, message) = store::control::call(&sock, &body).await?;
    println!("{message}");
    if ok {
        Ok(())
    } else {
        bail!("import refused")
    }
}

/// The namespace and name the upstream proxy credential is filed under. The Python gateway reads
/// the same pair when it generates Squid's config, so changing either is a breaking change across
/// two languages.
pub const PROXY_NAMESPACE: &str = crate::proxy_credential::NAMESPACE;
pub const PROXY_NAME: &str = crate::proxy_credential::NAME;

/// Put the corporate proxy's credential in the store.
///
/// #53: the two documented places for it — `.devcontainer/.env` and `config.yml` — are both in
/// the worktree, so the agent could read them. The store is on a volume dev does not mount and
/// the value is sealed, so a copied volume does not yield it either.
///
/// Typed, not passed as an argument: an argument reaches `ps` and the shell history.
pub async fn proxy_credential_set(path: &Path) -> anyhow::Result<()> {
    let sock = store_paths(path)?;
    eprintln!(
        "The upstream proxy's credential. It is stored sealed, so the gateway has to be\n\
         unlocked (sgw unlock) before Squid and the relay can use it — until then\n\
         they fall back to SEKIMORE_UPSTREAM_PROXY_* or config.yml, if either has one."
    );
    // #271: echo on for the username, and checked before the password is asked for, so a typo
    // costs one line rather than the whole entry and a 407 from the upstream.
    let user = store::control::prompt_visible("Proxy username")?;
    if let Err(why) = usable_username(&user) {
        bail!("{why}");
    }
    eprintln!("username: {user}");
    let pass = store::control::prompt("Proxy password")?;
    // #334: two per-person values — the ones config.yml refers to, or proxy_user / proxy_password
    let (ku, kp) = proxy_var_keys(path)?;
    // The password is a secret: `var get` will not print it back (the username is not)
    var_store(&sock, &ku, &user, false).await?;
    var_store(&sock, &kp, &String::from_utf8_lossy(pass.as_bytes()), true).await?;
    println!("stored {{{ku}}} and {{{kp}}}");
    // #271: the old wording told people to run `sgw restart` — stale since #193, where the
    // gateway's watcher took over and applies the credential to Squid on its own.
    println!(
        "Both the relay and Squid pick it up within seconds of the store being unlocked; \
         nothing has to be restarted."
    );
    Ok(())
}

/// Whether a string can be the upstream proxy's username (#271).
///
/// Squid puts it straight into `cache_peer ... login=<user>:<pass>`, a line of its config that
/// has no quoting: a space or a tab would end the option, and anything outside printable ASCII is
/// an IME conversion that came along for the ride. Refusing here is what the operator sees
/// instead of a 407 from the upstream with no clue which of the two values was wrong.
fn usable_username(username: &str) -> Result<(), String> {
    if username.is_empty() {
        return Err("the username is empty; nothing was stored".to_string());
    }
    if !username.chars().all(|c| c.is_ascii_graphic()) {
        // Debug, not Display: a trailing space or a tab is invisible otherwise, and those are
        // exactly the ones worth showing.
        return Err(format!(
            "the username {username:?} is not printable ASCII, so Squid cannot use it in \
             `login=`. An IME left on during typing is the usual cause — turn it off and \
             run this again. Nothing was stored"
        ));
    }
    Ok(())
}

/// Remove it. For a deployment that no longer sits behind a proxy, or one moving the value.
pub async fn proxy_credential_clear(path: &Path) -> anyhow::Result<()> {
    let sock = store_paths(path)?;
    let (ku, kp) = proxy_var_keys(path)?;
    // #334: the two per-person values, and the record from before them if it is still there
    let mut removed = 0;
    for (ns, name) in [
        (crate::vars::NAMESPACE, ku.as_str()),
        (crate::vars::NAMESPACE, kp.as_str()),
        (PROXY_NAMESPACE, PROXY_NAME),
    ] {
        let body = serde_json::json!({"op": "delete", "namespace": ns, "name": name}).to_string();
        let (ok, message, _, code) = store::control::call_coded(&sock, &body).await?;
        if ok {
            removed += 1;
        } else if code.as_deref() != Some(store::control::CODE_NOT_FOUND) {
            bail!("{message}");
        }
    }
    if removed == 0 {
        bail!("nothing was removed: no upstream proxy credential is stored");
    }
    println!("removed the upstream proxy credential");
    Ok(())
}

/// #334: the keys the proxy credential is kept under — the ones `upstream_proxy_username` /
/// `_password` refer to as `{name}`, or proxy_user / proxy_password.
fn proxy_var_keys(path: &Path) -> anyhow::Result<(String, String)> {
    let r = resolve(path)?;
    Ok(match r.proxy.as_ref() {
        Some(px) => crate::proxy_credential::var_keys(px),
        None => (
            crate::proxy_credential::VAR_USER.to_string(),
            crate::proxy_credential::VAR_PASSWORD.to_string(),
        ),
    })
}

/// `lock` and `status`, which need no passphrase.
pub async fn store_control(path: &Path, op: &str) -> anyhow::Result<()> {
    let paths = store_paths(path)?;
    let (ok, message) = store::control::call(&paths, &format!(r#"{{"op":"{op}"}}"#)).await?;
    println!("{}", paint_store_state(&message));
    // #208: one word, and only one. relay:verify and upgrade.sh read this output as the store's
    // state; the proxy credential line that 0.2.39 added here broke both. `check` is the command
    // for people, and it says the credential's state.
    if ok {
        Ok(())
    } else {
        anyhow::bail!("{message}")
    }
}

/// The store's state as `{"op":"status"}` words it: "unlocked" / "locked" / "not initialised".
/// A socket that cannot be reached is not a state — the caller gets the empty string and the
/// wording falls back to what the spec itself knows.
async fn store_state(sock: &Path) -> String {
    match store::control::call(sock, r#"{"op":"status"}"#).await {
        Ok((_, message)) => message,
        Err(_) => String::new(),
    }
}

/// #202: colours the store's own state word, and leaves anything else the socket says alone.
///
/// `lock` and `status` answer with one of three words; every other reply (an error, a message
/// from a future version) is a sentence we do not want to paint a random colour.
fn paint_store_state(message: &str) -> String {
    let tone = match message {
        "unlocked" => Tone::Good,
        "locked" => Tone::Bad,
        "not initialised" => Tone::Warn,
        _ => return message.to_string(),
    };
    paint(tone, message)
}

/// What to print for `credential:` (#194).
///
/// `ProxySpec::credential_source()` cannot tell a locked store from an empty one — both leave the
/// cell `None` — and those need opposite next steps. The store's own state decides, and only when
/// nothing was actually read: a credential already in hand is what the relay will present,
/// whatever the store says a moment later.
fn credential_status(state: &str, spec: &ProxySpec) -> String {
    let source = spec.credential_source();
    if source != "none" {
        // #202: the store is where it belongs (green); the environment and config.yml work but
        // are not what we would recommend (yellow). Ask the spec, not its wording — that is what
        // `credential_source()` itself branches on, and it can be reworded without notice.
        let tone = if spec.stored.get().is_some() {
            Tone::Good
        } else {
            Tone::Warn
        };
        return paint(tone, source);
    }
    // #202: only the leading word is painted — the remedy after the dash stays plain so it reads.
    let none = paint(Tone::Bad, &t("op.check.word.credential_none"));
    match state {
        "locked" | "not initialised" => tf(
            "op.check.proxy_credential_locked",
            &[("state", none.as_str())],
        ),
        "unlocked" => tf(
            "op.check.proxy_credential_unset",
            &[("state", none.as_str())],
        ),
        // No answer from the socket: no relay running, so there is no store to advise about.
        _ => none,
    }
}

/// The `egress:` line under `proxy:` in `check` (#212).
///
/// It answers "does dev's ordinary traffic go through this proxy?", which is not what any other
/// line here answers: `reach:` says the proxy is usable, and it is usable either way.
fn proxy_egress_line(mode: crate::config::DirectEgress) -> String {
    let label = pad_label(&t("op.check.proxy_egress"), 14);
    match mode {
        crate::config::DirectEgress::Allow => format!(
            "{label}{}",
            paint(Tone::Warn, &t("op.check.proxy_egress_direct"))
        ),
        crate::config::DirectEgress::Deny => format!(
            "{label}{}",
            paint(Tone::Good, &t("op.check.proxy_egress_squid"))
        ),
    }
}

/// The `reach:` line under `proxy:` in `check` (#206).
///
/// `store-status` does not get this: it answers a question about the secret store, and a network
/// round trip does not belong in it. `check` is the place that is meant to try things.
async fn proxy_reach_lines(px: &ProxySpec, target: &str) -> Vec<String> {
    // #205: on the via-Squid route the relay never speaks TLS to the upstream, so a rustls
    // handshake here would report a HandshakeFailure that no longer matters — and would call a
    // working path UNREACHABLE. Probe what the relay actually does: one CONNECT to the local
    // Squid, end to end through it.
    if let Some(sq) = px.via_squid {
        let outcome = crate::netutil::probe_via_squid(sq, target).await;
        let mut out = vec![squid_reach_line(&outcome)];
        // Only when the path is broken is what the upstream offers worth the five seconds: a
        // working route has already proved the question moot.
        if squid_probe_failed(&outcome) {
            CHECK_BAD.store(true, Ordering::Relaxed);
            out.extend(openssl_offers_lines(px).await);
        }
        return out;
    }
    let outcome = crate::netutil::probe_proxy(px).await;
    let mut out = vec![proxy_reach_line(&outcome)];
    // #205: the bare alert says only "no". Say what the "no" means and how to get out of it, then
    // let OpenSSL — which does have the RSA key exchange — report what the upstream actually
    // negotiates, so the operator need not run s_client by hand.
    if let Err(e) = &outcome {
        CHECK_BAD.store(true, Ordering::Relaxed);
        if crate::netutil::is_handshake_failure(e) {
            out.push(t("op.check.proxy_handshake_hint"));
            out.extend(openssl_offers_lines(px).await);
        }
    }
    out
}

/// The host the via-Squid probe sends its CONNECT to (#205).
///
/// The point is to walk the path real traffic walks, so it has to be a host the relay would
/// actually ask for: `api.github.com` when it is one of the passthrough's targets (it is the one
/// the GitHub API client uses, and the first thing an operator misses when this breaks),
/// otherwise the first target there is. With no targets at all, the upstream proxy's own host —
/// Squid will still try, and its answer still tells us whether the peer is reachable.
fn squid_probe_target(targets: &[crate::config::HttpsTarget], px: &ProxySpec) -> String {
    const PREFERRED: &str = "api.github.com";
    if targets.iter().any(|t| t.host == PREFERRED) {
        return PREFERRED.to_string();
    }
    if let Some(first) = targets.first() {
        return first.host.clone();
    }
    url::Url::parse(&px.url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| PREFERRED.to_string())
}

/// Whether the via-Squid probe says the path is broken, i.e. anything but an open tunnel (#205).
fn squid_probe_failed(outcome: &Result<crate::netutil::SquidProbe, String>) -> bool {
    !matches!(outcome, Ok(p) if p.status == "200")
}

/// Which fault a non-200 answer from the local Squid points at; each has its own remedy.
#[derive(Debug, PartialEq, Eq)]
enum SquidFailure {
    /// #275: the store holds the upstream's credential and is locked.
    StoreLocked,
    /// #456: Squid had no upstream proxy to send the request to — typically the `cache_peer`
    /// name did not resolve (after sleep or a VPN reconnect), so the peer counts as down.
    NoPeer,
    /// Squid tried the upstream proxy and failed, or the upstream turned the credential down.
    Peer,
    /// Squid refused the request itself.
    Refused,
}

/// Sorts a failed via-Squid probe into a [`SquidFailure`].
///
/// #456: with the only `cache_peer` unresolvable, Squid 6 counts the peer as down
/// (`neighborUp`: no addresses), peer selection finds no path under `never_direct`, and the
/// tunnel answers `ERR_CANNOT_FORWARD` with a 500 (`TunnelStateData::noteDestinationsEnd`),
/// logged as `TCP_TUNNEL/500 … HIER_NONE`. That is not the credential's fault, so it must not get
/// the credential advice. Without an `X-Squid-Error` header, a bare 500 is read the same way:
/// the upstream itself never answered. A 503 `ERR_CANNOT_FORWARD` is different: Squid did pick
/// the peer and the connection to it failed, which the existing peer advice covers.
fn squid_failure(p: &crate::netutil::SquidProbe) -> SquidFailure {
    match p.error_page.as_deref() {
        Some(crate::netutil::STORE_LOCKED_PAGE) => return SquidFailure::StoreLocked,
        None | Some("ERR_CANNOT_FORWARD") if p.status == "500" => return SquidFailure::NoPeer,
        _ => {}
    }
    // A 407 cannot be the local Squid's own (it asks for no credential): it is the upstream
    // turning down the credential Squid presented.
    if p.status == "407" || p.status.starts_with('5') {
        SquidFailure::Peer
    } else {
        SquidFailure::Refused
    }
}

/// The `reach:` line on the via-Squid route (#205), apart from the socket so it can be tested.
fn squid_reach_line(outcome: &Result<crate::netutil::SquidProbe, String>) -> String {
    let label = pad_label(&t("op.check.proxy_reach"), STATE_LABEL);
    let body = match outcome {
        Ok(p) if p.status == "200" => {
            let word = paint(Tone::Good, &t("op.check.word.proxy_reachable"));
            tf(
                "op.check.proxy_reach_squid",
                &[
                    ("state", word.as_str()),
                    ("endpoint", &p.endpoint),
                    ("target", &p.target),
                ],
            )
        }
        Ok(p) => {
            let word = paint(Tone::Bad, &t("op.check.word.proxy_unreachable"));
            // #275: Squid holding every request because the store has the credential and is
            // locked is neither its peer failing nor a refusal of this request: the remedy is
            // sgw unlock, and the line has to say so.
            // Otherwise, 502 / 503 is Squid saying it could not reach its peer — a different
            // fault from "Squid refused this request", and a different place to look.
            let key = match squid_failure(p) {
                SquidFailure::StoreLocked => "op.check.proxy_reach_squid_locked",
                SquidFailure::NoPeer => "op.check.proxy_reach_squid_no_peer",
                SquidFailure::Peer => "op.check.proxy_reach_squid_peer",
                SquidFailure::Refused => "op.check.proxy_reach_squid_refused",
            };
            tf(
                key,
                &[
                    ("state", word.as_str()),
                    ("endpoint", &p.endpoint),
                    ("target", &p.target),
                    ("status", &p.status_line),
                ],
            )
        }
        Err(e) => {
            let word = paint(Tone::Bad, &t("op.check.word.proxy_unreachable"));
            tf(
                "op.check.proxy_reach_squid_down",
                &[("state", word.as_str()), ("error", e)],
            )
        }
    };
    format!("{label}{body}")
}

/// The `reach:` line itself, apart from the socket, so its wording can be tested (#206).
fn proxy_reach_line(outcome: &Result<crate::netutil::ProbeReport, String>) -> String {
    let label = pad_label(&t("op.check.proxy_reach"), STATE_LABEL);
    let body = match outcome {
        Ok(report) => {
            // #202: paint the state word alone, never the values after it.
            let word = paint(Tone::Good, &t("op.check.word.proxy_reachable"));
            if report.tls {
                tf(
                    "op.check.proxy_reach_tls",
                    &[
                        ("state", word.as_str()),
                        ("protocol", &tls_version_name(report.protocol.as_deref())),
                        ("cipher", report.cipher.as_deref().unwrap_or("?")),
                    ],
                )
            } else {
                tf("op.check.proxy_reach_plain", &[("state", word.as_str())])
            }
        }
        Err(e) => {
            let word = paint(Tone::Bad, &t("op.check.word.proxy_unreachable"));
            tf(
                "op.check.proxy_reach_failed",
                &[("state", word.as_str()), ("error", e)],
            )
        }
    };
    format!("{label}{body}")
}

/// `rustls::ProtocolVersion`'s `Debug` spells TLS 1.3 `TLSv1_3`; the operator reads `TLS 1.3`.
fn tls_version_name(v: Option<&str>) -> String {
    match v {
        Some("TLSv1_3") => "TLS 1.3".into(),
        Some("TLSv1_2") => "TLS 1.2".into(),
        Some(other) => other.into(),
        None => "?".into(),
    }
}

/// Asks the `openssl` CLI what the upstream proxy negotiates with it (#206).
///
/// OpenSSL implements the RSA key exchange rustls does not, so where the relay gets
/// `HandshakeFailure` this still completes and names the protocol and cipher the proxy chose —
/// exactly the two lines the reporter got by hand. Best effort: no openssl, a timeout or a
/// non-zero exit all just leave the section out with a note.
async fn openssl_offers_lines(px: &ProxySpec) -> Vec<String> {
    let Ok(url) = url::Url::parse(&px.url) else {
        return Vec::new();
    };
    let Some(host) = url.host_str() else {
        return Vec::new();
    };
    let port = url.port_or_known_default().unwrap_or(3128);
    let endpoint = format!("{host}:{port}");
    // Not installed, or it hung: `openssl_brief` gives nothing, and we say where to look instead.
    let lines = crate::netutil::openssl_brief(host, port).await;
    if lines.is_empty() {
        return vec![tf(
            "op.check.proxy_offers_none",
            &[("endpoint", &endpoint), ("host", host)],
        )];
    }
    let mut out = vec![t("op.check.proxy_offers")];
    out.extend(lines.into_iter().map(|l| format!("    {l}")));
    out
}

fn store_paths(config: &Path) -> anyhow::Result<PathBuf> {
    Ok(resolve(config)?.paths.control_sock)
}

/// Change the store's passphrase, and with it the KDF if asked.
///
/// The KDF parameters are stored beside the wrapped DEK, so switching between Argon2id and PBKDF2
/// is the same one-row write. The records are not touched: their `alg` is a separate thing, and
/// changing *that* would mean re-sealing every value.
pub async fn change_passphrase(path: &Path, kdf: Option<&str>) -> anyhow::Result<()> {
    let sock = store_paths(path)?;
    let old = store::control::prompt("Current passphrase")?;
    let new = store::control::prompt("New passphrase")?;
    let again = store::control::prompt("Again")?;
    if new.as_bytes() != again.as_bytes() {
        anyhow::bail!("the two did not match");
    }
    if new.as_bytes() == old.as_bytes() {
        anyhow::bail!("the new passphrase is the old one");
    }
    let body = serde_json::json!({
        "op": "passphrase",
        "old": String::from_utf8_lossy(old.as_bytes()),
        "new": String::from_utf8_lossy(new.as_bytes()),
        "kdf": kdf,
    })
    .to_string();
    let (ok, message) = store::control::call(&sock, &body).await?;
    println!("{message}");
    if ok {
        Ok(())
    } else {
        anyhow::bail!("{message}")
    }
}

// ---- per-person values (#334) ----

/// The per-person values the config refers to, read once through the control socket. A one-shot
/// subcommand calls this before it builds an upstream ssh.
pub async fn primed_vars(r: &Resolved) -> crate::vars::Vars {
    let v = crate::vars::Vars::new();
    crate::vars::load(&v, &r.var_refs(), &secret_source_via_socket(r)).await;
    v
}

fn var_key(key: &str) -> anyhow::Result<&str> {
    let key = key.trim().trim_start_matches('{').trim_end_matches('}');
    if !crate::vars::valid_key(key) {
        bail!(
            "{key:?} is not a key: segments of letters, digits, `.`, `_` and `-` joined by `/` \
             (e.g. bastion, ghe.example.com/bastion)"
        );
    }
    Ok(key)
}

/// The value for `key`: the first line of stdin when it is piped, otherwise typed without echo.
/// Never an argument, which would reach `ps` and the shell history.
fn read_var_value(key: &str) -> anyhow::Result<String> {
    use std::io::BufRead;
    let value = if store::control::is_terminal(libc::STDIN_FILENO) {
        let s = store::control::prompt(&format!("Value for {{{key}}} (not echoed)"))?;
        String::from_utf8_lossy(s.as_bytes()).into_owned()
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_string()
    };
    if value.is_empty() {
        bail!("the value is empty; nothing was stored");
    }
    Ok(value)
}

async fn var_store(sock: &Path, key: &str, value: &str, secret: bool) -> anyhow::Result<()> {
    let mut writes = vec![(crate::vars::NAMESPACE, value)];
    if secret {
        writes.push((crate::vars::SECRET_NAMESPACE, "1"));
    }
    for (ns, v) in writes {
        let body =
            serde_json::json!({"op": "set", "namespace": ns, "name": key, "value": v}).to_string();
        let (ok, message) = store::control::call(sock, &body).await?;
        if !ok {
            eprintln!("{}", paint_err(Tone::Bad, &message));
            bail!("{{{key}}} was not stored");
        }
    }
    Ok(())
}

/// #859: the key `relay.signing_key.fingerprint` is, when it is written as `{name}`.
fn signing_var(r: &Resolved) -> Option<String> {
    r.relay
        .signing_key
        .as_ref()
        .and_then(crate::config::SigningKeyConfig::fingerprint_var)
}

/// #859: the value for `key` as it is stored. The signing key's has to be a fingerprint — the
/// gateway would otherwise offer no key, and that shows only when a commit goes unsigned — and a
/// whole `ssh-keygen -l` / `ssh-add -l` line is taken for the fingerprint in it, which is said.
/// Any other key's value is stored as it is.
fn stored_value(
    r: &Resolved,
    key: &str,
    value: &str,
    note: &mut dyn std::io::Write,
) -> anyhow::Result<String> {
    if signing_var(r).as_deref() != Some(key) {
        return Ok(value.to_string());
    }
    match crate::config::fingerprint_in(value) {
        Some((fp, false)) => Ok(fp),
        Some((fp, true)) => {
            let _ = writeln!(note, "took {fp} from the line given for {{{key}}}");
            Ok(fp)
        }
        // Not the value: a paste may hold anything
        None => bail!(
            "{{{key}}} is the signing key's fingerprint, and the value is not one: give the \
             SHA256:… that `ssh-keygen -lf <key>.pub` prints, or that whole line"
        ),
    }
}

/// The keys that are secret whatever was asked: the proxy password, under the key config names.
fn always_secret(r: &Resolved) -> Vec<String> {
    let (_, password) = match r.proxy.as_ref() {
        Some(px) => crate::proxy_credential::var_keys(px),
        None => (
            String::new(),
            crate::proxy_credential::VAR_PASSWORD.to_string(),
        ),
    };
    let mut out = vec![password];
    if !out
        .iter()
        .any(|k| k == crate::proxy_credential::VAR_PASSWORD)
    {
        out.push(crate::proxy_credential::VAR_PASSWORD.to_string());
    }
    out
}

/// The store's names, by namespace. Readable while locked: names only.
async fn stored_names(
    sock: &Path,
) -> anyhow::Result<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>> {
    let (ok, message, data) = store::control::call_data(sock, r#"{"op":"list"}"#).await?;
    if !ok {
        bail!("{message}");
    }
    let mut out: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        Default::default();
    for row in data.and_then(|d| d.as_array().cloned()).unwrap_or_default() {
        if let (Some(ns), Some(name)) = (row["namespace"].as_str(), row["name"].as_str()) {
            out.entry(ns.to_string())
                .or_default()
                .insert(name.to_string());
        }
    }
    Ok(out)
}

/// Whether `key` is write-only: marked with `var set --secret`, or the proxy password.
async fn is_secret(r: &Resolved, key: &str) -> anyhow::Result<bool> {
    if always_secret(r).iter().any(|k| k == key) {
        return Ok(true);
    }
    Ok(stored_names(&r.paths.control_sock)
        .await?
        .get(crate::vars::SECRET_NAMESPACE)
        .is_some_and(|s| s.contains(key)))
}

/// `var set [--secret] <key>`. Once secret, a key stays secret until it is deleted: a later set
/// without `--secret` keeps the mark, so the new value cannot be read back either.
pub async fn var_set(path: &Path, key: &str, secret: bool) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let key = var_key(key)?;
    if !r.var_refs().iter().any(|k| k == key) {
        eprintln!(
            "note: config.yml does not refer to {{{key}}}; it is stored anyway, and used once the \
             config does"
        );
    }
    let secret = secret || is_secret(&r, key).await?;
    let value = read_var_value(key)?;
    var_set_value(&r, key, &value, secret, &mut std::io::stderr()).await
}

/// `var set` once the value is read: checked for where it goes, stored, said.
async fn var_set_value(
    r: &Resolved,
    key: &str,
    value: &str,
    secret: bool,
    note: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    let value = stored_value(r, key, value, note)
        .map_err(|e| anyhow::anyhow!("{e}; nothing was stored"))?;
    var_store(&r.paths.control_sock, key, &value, secret).await?;
    // Not the value: whoever wants to see one asks for it with `var get`, and a secret one not at all
    if secret {
        println!("stored {{{key}}} as a secret (it can be replaced, not read back); the relay picks it up within seconds");
    } else {
        println!("stored {{{key}}}; the relay picks it up within seconds");
    }
    Ok(())
}

/// `var get <key>`: the value, on stdout. Only ever run by a person on the host, and refused for
/// a secret one (`var set --secret`, the proxy password).
///
/// A convenience boundary, not a cryptographic one: the gateway itself has to read the value to use
/// it, and whoever controls the host can reach it there. What this stops is the value being one
/// command away on the operator's terminal.
pub async fn var_get(path: &Path, key: &str) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let key = var_key(key)?;
    if is_secret(&r, key).await? {
        bail!(
            "{{{key}}} is a secret: it can be replaced (sgw var set {key}) or removed (sgw var delete {key}), not read back"
        );
    }
    match crate::vars::read(&[key.to_string()], &secret_source_via_socket(&r))
        .await
        .remove(key)
    {
        Some(crate::vars::State::Set(v)) => {
            println!("{v}");
            Ok(())
        }
        Some(crate::vars::State::Locked) => bail!("the secret store is locked: sgw unlock"),
        Some(crate::vars::State::Unavailable(why)) => bail!("{why}"),
        _ => bail!("{{{key}}} has no value: sgw var set {key}"),
    }
}

/// `var delete <key>`
pub async fn var_delete(path: &Path, key: &str) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let key = var_key(key)?;
    let body = serde_json::json!({
        "op": "delete", "namespace": crate::vars::NAMESPACE, "name": key
    })
    .to_string();
    let (ok, message) = store::control::call(&r.paths.control_sock, &body).await?;
    if !ok {
        bail!("{message}");
    }
    // and its secret mark, if it had one
    let mark = serde_json::json!({
        "op": "delete", "namespace": crate::vars::SECRET_NAMESPACE, "name": key
    })
    .to_string();
    let _ = store::control::call(&r.paths.control_sock, &mark).await;
    println!("deleted {{{key}}}");
    Ok(())
}

/// `var list`: every key the config refers to or the store holds, and whether it has a value.
/// Never a value. Works while the store is locked: the list holds names only.
pub async fn var_list(path: &Path) -> anyhow::Result<()> {
    let r = resolve(path)?;
    let names = stored_names(&r.paths.control_sock).await?;
    let stored = names
        .get(crate::vars::NAMESPACE)
        .cloned()
        .unwrap_or_default();
    let marked = names
        .get(crate::vars::SECRET_NAMESPACE)
        .cloned()
        .unwrap_or_default();
    let always = always_secret(&r);
    let refs = r.var_refs();
    let mut keys: Vec<String> = refs.clone();
    keys.extend(stored.iter().filter(|k| !refs.contains(k)).cloned());
    if keys.is_empty() {
        println!("no per-person values: config.yml refers to none and the store holds none");
        return Ok(());
    }
    for k in keys {
        let state = if stored.contains(&k) {
            "set"
        } else {
            "missing"
        };
        let secret = if marked.contains(&k) || always.contains(&k) {
            " (secret)"
        } else {
            ""
        };
        let note = if refs.contains(&k) {
            ""
        } else {
            "  (not referred to by config.yml)"
        };
        println!("{{{k}}}: {state}{secret}{note}");
    }
    Ok(())
}

/// For `login`: ask for every value the config refers to that the store lacks, then read them all.
/// A locked store is said once rather than per key.
async fn ask_missing_vars(r: &Resolved) -> anyhow::Result<crate::vars::Vars> {
    let terminal = store::control::is_terminal(libc::STDIN_FILENO);
    let mut ask = |prompt: &str| -> anyhow::Result<String> {
        let s = store::control::prompt(prompt)?;
        Ok(String::from_utf8_lossy(s.as_bytes()).into_owned())
    };
    ask_missing_vars_with(r, terminal, &mut ask, &mut std::io::stderr()).await
}

/// `ask_missing_vars`, with the terminal, the question and the notes given.
///
/// #859: the signing key's value is optional here. A person without a signing key can still log
/// in — commits from dev are then not signed, which is said — so an empty answer skips it, and a
/// login without a terminal does not fail on it. An answer that is not a fingerprint is asked
/// again rather than stored.
///
/// #894: so is a credential only optional sidecars refer to (`relay.sidecars.<name>.optional`):
/// a person who does not use the sidecar skips it, and the login goes on to the upstream.
async fn ask_missing_vars_with(
    r: &Resolved,
    terminal: bool,
    ask: &mut dyn FnMut(&str) -> anyhow::Result<String>,
    note: &mut dyn std::io::Write,
) -> anyhow::Result<crate::vars::Vars> {
    let refs = r.var_refs();
    let vars = primed_vars(r).await;
    if refs
        .iter()
        .any(|k| vars.state(k) == crate::vars::State::Locked)
    {
        bail!("config.yml refers to per-person values in the secret store, which is locked: sgw unlock");
    }
    let mut required = Vec::new();
    let mut signing = Vec::new();
    let mut sidecars = Vec::new();
    for k in refs
        .iter()
        .filter(|k| vars.state(k) == crate::vars::State::Missing)
    {
        match skippable(r, k) {
            Skippable::No => required.push(k),
            Skippable::Signing => signing.push(k),
            Skippable::Sidecars(names) => sidecars.push((k, names)),
        }
    }
    if required.is_empty() && signing.is_empty() && sidecars.is_empty() {
        return Ok(vars);
    }
    if !terminal {
        if !required.is_empty() {
            bail!(
                "config.yml refers to {} with no value yet; set each with sgw var set <key>",
                required
                    .iter()
                    .map(|k| format!("{{{k}}}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        for (k, names) in &sidecars {
            writeln!(
                note,
                "{}",
                optional_text("op.login.optional_unset", k, names)
            )?;
        }
        for k in &signing {
            writeln!(
                note,
                "{{{k}}} has no value: commits from dev are not signed until it has one (sgw var set {k})"
            )?;
        }
        return Ok(vars);
    }
    let always = always_secret(r);
    if !required.is_empty() {
        writeln!(
            note,
            "config.yml refers to per-person values that are not in the secret store yet:"
        )?;
        for k in required {
            let value = ask(&format!("Value for {{{k}}} (not echoed)"))?;
            if value.is_empty() {
                bail!("the value is empty; nothing was stored");
            }
            var_store(&r.paths.control_sock, k, &value, always.contains(k)).await?;
            writeln!(note, "stored {{{k}}}")?;
        }
    }
    for (k, names) in sidecars {
        let value = ask(&optional_text("op.login.optional_ask", k, &names))?;
        if value.trim().is_empty() {
            writeln!(
                note,
                "{}",
                optional_text("op.login.optional_skipped", k, &names)
            )?;
            continue;
        }
        var_store(&r.paths.control_sock, k, &value, always.contains(k)).await?;
        writeln!(note, "stored {{{k}}}")?;
    }
    for k in signing {
        loop {
            let value = ask(&format!(
                "Value for {{{k}}}: the SHA256:… of your signing key (ssh-keygen -lf <key>.pub), or empty to skip — commits from dev are then not signed"
            ))?;
            if value.trim().is_empty() {
                writeln!(
                    note,
                    "skipped {{{k}}}: commits from dev are not signed until it has a value (sgw var set {k})"
                )?;
                break;
            }
            match stored_value(r, k, &value, note) {
                Ok(fp) => {
                    var_store(&r.paths.control_sock, k, &fp, false).await?;
                    writeln!(note, "stored {{{k}}}")?;
                    break;
                }
                Err(e) => writeln!(note, "{e}; try again")?,
            }
        }
    }
    Ok(primed_vars(r).await)
}

/// #859 / #894: whether a per-person value may be left without one, and what then goes without.
#[derive(Debug, PartialEq)]
enum Skippable {
    /// Everything that refers to it needs it
    No,
    /// The signing key's fingerprint: commits from dev are not signed
    Signing,
    /// Only these optional sidecars refer to it: they are not used
    Sidecars(Vec<String>),
}

fn skippable(r: &Resolved, key: &str) -> Skippable {
    if signing_var(r).as_deref() == Some(key) {
        return Skippable::Signing;
    }
    match r.optional_var_refs().remove(key) {
        Some(names) => Skippable::Sidecars(names),
        None => Skippable::No,
    }
}

/// #894: one of the `op.login.optional_*` lines for `key`, which only the sidecars `names` use.
fn optional_text(id: &str, key: &str, names: &[String]) -> String {
    tf(
        id,
        &[
            ("sidecars", &names.join(" / ")),
            ("name", key),
            ("key", &format!("{{{key}}}")),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #739: unasked, only the steps over a second and then the total; asked, every step;
    /// nothing at all when everything was quick.
    #[test]
    fn timing_lines_say_the_slow_steps_and_the_total() {
        let steps = vec![
            ("proxy reach".to_string(), Duration::from_millis(1500)),
            (
                "sidecar jira /verify".to_string(),
                Duration::from_millis(200),
            ),
        ];
        assert_eq!(
            timing_lines(&steps, Duration::from_millis(1600), false),
            ["timing: proxy reach 1.5 s", "timing: total 1.6 s"]
        );
        assert_eq!(
            timing_lines(&steps, Duration::from_millis(1600), true),
            [
                "timing: proxy reach 1.5 s",
                "timing: sidecar jira /verify 0.2 s",
                "timing: total 1.6 s"
            ]
        );
        assert!(timing_lines(&steps[1..], Duration::from_millis(300), false).is_empty());
    }

    /// #524: `config` (and with it `sgw config` and `sgw verify`) refuses what the gateway
    /// refuses, with the gateway's own words, before a restart finds it.
    #[tokio::test]
    async fn config_reports_what_the_gateway_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yml");
        std::fs::write(
            &path,
            "allow_domains: [github.com]\nblock_ips: [10.0.0.0-10.0.255.255]\ndomain_handlers:\n  \
             github.com: {handler: git-relay}\nrelay:\n  project:\n    name: x\n    repos: []\n",
        )
        .unwrap();
        let e = config(&path).await.unwrap_err().to_string();
        assert!(
            e.contains("the gateway does not start with this configuration"),
            "{e}"
        );
        assert!(
            e.contains(
                "block_ips\n  Value error, IP range too large: 10.0.0.0-10.0.255.255 covers 65536 \
                 addresses, more than the 1024 a range may expand to. Write it as a CIDR, which \
                 is not expanded: 10.0.0.0/16"
            ),
            "{e}"
        );
    }

    #[test]
    fn permissions_are_one_line_per_resource_with_each_key_marked() {
        // #355: one line per key was 36 lines; the marks still say granted, denied and neither
        let v = |s: &[&str]| s.iter().map(|k| k.to_string()).collect::<Vec<_>>();
        let lines = permission_lines(
            &v(&["ci:read", "pr:close", "pr:create", "pr:merge"]),
            &v(&["pr:create", "pr:merge"]),
            &v(&["pr:merge"]),
        );
        assert_eq!(
            lines,
            v(&[
                "  ci        [ ]read",
                "  pr        [ ]close [x]create [-]merge"
            ])
        );
    }

    /// #479: the `upstream token:` line says what the upstream answered. Rejected is red, names
    /// the login, and fails `check`; a network failure is "not checked", never "rejected", and
    /// does not fail it; accepted names the login and nothing of the token.
    #[test]
    fn the_token_line_says_what_the_upstream_answered() {
        use super::super::color::set_for_tests;
        let when = "2026-11-22T15:36:06Z";
        let line = |a: &TokenAcceptance| token_line(a, "project,repo", when, "sgw login");
        set_for_tests(Some(false));
        let l = line(&TokenAcceptance::Accepted("octocat".into()));
        assert!(l.contains(&t("op.check.word.token_accepted")), "{l}");
        assert!(l.contains("octocat") && l.contains("project,repo") && l.contains(when));
        let l = line(&TokenAcceptance::Rejected);
        assert!(l.contains(&t("op.check.word.token_rejected")), "{l}");
        assert!(l.contains("401") && l.contains("`sgw login`"), "{l}");
        let l = line(&TokenAcceptance::NotChecked("no answer in 5s".into()));
        assert!(l.ends_with("no answer in 5s"), "{l}");
        assert!(!l.contains(&t("op.check.word.token_rejected")) && !l.contains("sgw login"));
        // The tone is what decides `check`'s exit (red sets CHECK_BAD); read it from the colour,
        // which is per thread, rather than from the process-wide flag other tests also move
        set_for_tests(Some(true));
        let painted = |tone, key: &str| paint(tone, &t(key));
        assert!(
            line(&TokenAcceptance::Rejected)
                .contains(&painted(Tone::Bad, "op.check.word.token_rejected")),
            "a rejected token fails check"
        );
        assert!(line(&TokenAcceptance::Accepted("octocat".into()))
            .contains(&painted(Tone::Good, "op.check.word.token_accepted")));
        assert!(
            line(&TokenAcceptance::NotChecked("no route".into()))
                .contains(&painted(Tone::Warn, "op.check.word.token_present")),
            "a network failure is not a verdict on the token"
        );
        set_for_tests(None);

        // The English wording, since the assertions above are locale-independent
        let en = |k: &str| crate::i18n::t_in("en", k);
        assert_eq!(
            en("op.check.token_accepted"),
            "  upstream token:  {state} as {login} (scope={scope}, obtained {when})"
        );
        assert!(en("op.check.token_rejected").contains("answered 401"));
        assert!(en("op.check.token_unchecked").contains("not checked"));
        assert_eq!(en("op.check.word.token_rejected"), "REJECTED");
    }

    /// #479: only a 401 is a rejection; any other failure leaves the question open.
    #[test]
    fn only_a_401_reads_as_rejected() {
        let status = |code| GhError::Status {
            method: "GET".into(),
            path: "/user".into(),
            status: code,
            body: "{}".into(),
        };
        assert_eq!(
            TokenAcceptance::from_whoami(Ok("octocat".into())),
            TokenAcceptance::Accepted("octocat".into())
        );
        assert_eq!(
            TokenAcceptance::from_whoami(Err(status(401))),
            TokenAcceptance::Rejected
        );
        for code in [403, 404, 500, 502, 503] {
            assert!(matches!(
                TokenAcceptance::from_whoami(Err(status(code))),
                TokenAcceptance::NotChecked(_)
            ));
        }
    }

    /// #371: a value missing or locked is red and fails `check`; one that is set is neither.
    #[test]
    fn a_value_that_is_not_there_fails_check() {
        use super::super::color::set_for_tests;
        use crate::vars::{State, Vars};
        let vars = Vars::new();
        vars.replace_all(std::collections::HashMap::from([
            ("bastion/user".to_string(), State::Set("me".into())),
            ("bastion/key".to_string(), State::Locked),
        ]));
        set_for_tests(Some(false));
        CHECK_BAD.store(false, Ordering::Relaxed);
        let set = values_line(&["bastion/user".into()], &vars);
        assert!(set.contains("{bastion/user}: set"), "{set}");
        assert!(!CHECK_BAD.load(Ordering::Relaxed));
        let line = values_line(
            &[
                "bastion/user".into(),
                "bastion/key".into(),
                "bastion/host".into(),
            ],
            &vars,
        );
        assert!(
            line.contains("{bastion/key}: locked") && line.contains("{bastion/host}: missing"),
            "{line}"
        );
        assert!(CHECK_BAD.load(Ordering::Relaxed));
        set_for_tests(None);
    }
    /// A config whose state dir is `dir`, and an unlocked store served on its control socket.
    async fn served_config(dir: &Path) -> (PathBuf, Resolved) {
        served_config_with(dir, "").await
    }

    /// `served_config`, with `extra` under `relay:`.
    async fn served_config_with(dir: &Path, extra: &str) -> (PathBuf, Resolved) {
        use crate::store::crypto::{Kdf, KdfParams, Secret};
        let cfg = dir.join("config.yml");
        std::fs::write(
            &cfg,
            format!(
                "domain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  state_dir: {}\n{extra}  project: {{ name: x }}\n",
                dir.display()
            ),
        )
        .unwrap();
        let r = resolve(&cfg).unwrap();
        let mut store = store::SecretStore::open(&dir.join("secrets-test.db")).unwrap();
        store
            .initialise(
                &Secret::new(b"pw".to_vec()),
                Kdf::Argon2id,
                KdfParams {
                    memory_kib: 8,
                    iterations: 1,
                    parallelism: 1,
                },
            )
            .unwrap();
        let sock = r.paths.control_sock.clone();
        let store = std::sync::Arc::new(tokio::sync::Mutex::new(store));
        tokio::spawn(async move {
            store::control::serve(sock, store, std::sync::Arc::new(|| {})).await
        });
        for _ in 0..100 {
            if r.paths.control_sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        (cfg, r)
    }

    const FP: &str = "SHA256:jKUukqk9WD+ycgT05yemhOEOxL4M5i+0l4Ibm7ZMqnw";
    const SIGNING: &str = "  signing_key:\n    fingerprint: \"{signing_key}\"\n";

    /// What the store holds for `key`, read as the gateway reads it.
    async fn stored(r: &Resolved, key: &str) -> crate::vars::State {
        crate::vars::read(&[key.to_string()], &secret_source_via_socket(r))
            .await
            .remove(key)
            .unwrap()
    }

    /// Answers given in turn, as a person at the terminal would; one more question fails.
    fn answers(list: &[&str]) -> impl FnMut(&str) -> anyhow::Result<String> {
        let mut left: std::collections::VecDeque<String> =
            list.iter().map(|s| s.to_string()).collect();
        move |_| {
            left.pop_front()
                .ok_or_else(|| anyhow::anyhow!("asked once too often"))
        }
    }

    /// #859: `sgw var set` of the signing key's value: a fingerprint is stored, the fingerprint in
    /// a whole `ssh-keygen -l` line is taken (and said), anything else is refused without being
    /// stored or said back. Another key's value is stored as it is.
    #[tokio::test]
    async fn var_set_checks_the_signing_keys_value_as_a_fingerprint() {
        use crate::vars::State;
        let dir = tempfile::tempdir().unwrap();
        let (_, r) = served_config_with(dir.path(), SIGNING).await;
        let mut note = Vec::new();
        var_set_value(&r, "signing_key", &format!("{FP}\n"), false, &mut note)
            .await
            .unwrap();
        assert_eq!(stored(&r, "signing_key").await, State::Set(FP.into()));
        assert!(note.is_empty(), "{}", String::from_utf8_lossy(&note));

        var_store(&r.paths.control_sock, "signing_key", "x", false)
            .await
            .unwrap();
        let line = format!("256 {FP} alice@example.com (ED25519)");
        var_set_value(&r, "signing_key", &line, false, &mut note)
            .await
            .unwrap();
        assert_eq!(stored(&r, "signing_key").await, State::Set(FP.into()));
        assert_eq!(
            String::from_utf8_lossy(&note),
            format!("took {FP} from the line given for {{signing_key}}\n")
        );

        let other = "SHA256:BPnhv9Y0VNYlhPNIiXwzhO9SAdWH9wgtxfOUtvGJkoA";
        for bad in [
            "sha256:jKUukqk9WD+ycgT05yemhOEOxL4M5i+0l4Ibm7ZMqnw",
            "SHA256:jKUukqk9WD+ycgT05yemhOEOxL4M5i",
            "MD5:16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48",
            "{other}",
            &format!("{FP} {other}"),
        ] {
            let e = var_set_value(&r, "signing_key", bad, false, &mut Vec::new())
                .await
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("is the signing key's fingerprint, and the value is not one")
                    && e.ends_with("nothing was stored")
                    && !e.contains(bad),
                "{bad}: {e}"
            );
            assert_eq!(
                stored(&r, "signing_key").await,
                State::Set(FP.into()),
                "{bad}"
            );
        }

        var_set_value(
            &r,
            "bastion",
            "alice@bastion.example.com",
            false,
            &mut Vec::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            stored(&r, "bastion").await,
            State::Set("alice@bastion.example.com".into())
        );
    }

    /// #859: at `sgw login` the signing key's value is optional. Without a terminal its absence is
    /// said and the login goes on; at one, an empty answer skips it, and an answer that is not a
    /// fingerprint is asked again, a whole `ssh-keygen -l` line giving its fingerprint.
    #[tokio::test]
    async fn login_asks_for_the_signing_key_and_goes_on_without_it() {
        use crate::vars::State;
        let dir = tempfile::tempdir().unwrap();
        let (_, r) = served_config_with(dir.path(), SIGNING).await;

        // ---- no terminal: said, not a failure ----
        let mut note = Vec::new();
        let vars = ask_missing_vars_with(&r, false, &mut answers(&[]), &mut note)
            .await
            .unwrap();
        assert_eq!(vars.state("signing_key"), State::Missing);
        assert_eq!(
            String::from_utf8_lossy(&note),
            "{signing_key} has no value: commits from dev are not signed until it has one (sgw var set signing_key)\n"
        );

        // ---- a terminal, skipped ----
        let mut note = Vec::new();
        ask_missing_vars_with(&r, true, &mut answers(&["  "]), &mut note)
            .await
            .unwrap();
        assert_eq!(stored(&r, "signing_key").await, State::Missing);
        assert!(
            String::from_utf8_lossy(&note).starts_with("skipped {signing_key}"),
            "{}",
            String::from_utf8_lossy(&note)
        );

        // ---- a terminal: a wrong answer, then a whole line ----
        let mut note = Vec::new();
        let vars = ask_missing_vars_with(
            &r,
            true,
            &mut answers(&[
                "sha256:nope",
                &format!("256 {FP} alice@example.com (ED25519)"),
            ]),
            &mut note,
        )
        .await
        .unwrap();
        let said = String::from_utf8_lossy(&note);
        assert!(
            said.contains("the value is not one: give the SHA256:")
                && said.contains("; try again\n")
                && !said.contains("nope"),
            "{said}"
        );
        assert!(
            said.contains(&format!(
                "took {FP} from the line given for {{signing_key}}\nstored {{signing_key}}\n"
            )),
            "{said}"
        );
        assert_eq!(vars.fingerprint("signing_key").unwrap(), FP);

        // ---- with the value there, nothing is asked ----
        ask_missing_vars_with(&r, true, &mut answers(&[]), &mut Vec::new())
            .await
            .unwrap();
    }

    /// #894: `notes` is needed; `wiki` is optional. `{shared/key}` is referred to by both, so it
    /// is needed too; only `{wiki/key}` may be left without a value.
    const SIDECARS: &str = "  sidecars:\n    notes:\n      socket: /run/s/notes.sock\n      resources: [notes]\n      credentials: { api_key: \"{notes/key}\", common: \"{shared/key}\" }\n    wiki:\n      socket: /run/s/wiki.sock\n      resources: [wiki]\n      optional: true\n      credentials: { api_key: \"{wiki/key}\", common: \"{shared/key}\" }\n";

    /// #894: the English of the lines `sgw login` says of an optional sidecar's credential (the
    /// tests below compare with the current language's).
    #[test]
    fn the_optional_sidecar_lines_say_what_to_run() {
        let en = |k: &str| crate::i18n::t_in("en", k);
        assert_eq!(
            en("op.login.optional_unset"),
            "{key} has no value: the optional sidecar {sidecars} is not used until it has one (sgw var set {name})"
        );
        assert_eq!(
            en("op.login.optional_skipped"),
            "skipped {key}: the optional sidecar {sidecars} is not used until it has a value (sgw var set {name})"
        );
        assert_eq!(
            en("op.login.optional_ask"),
            "Value for {key} (not echoed), or empty to skip — the optional sidecar {sidecars} is not used without it"
        );
    }

    /// #894: without a terminal, a needed value that is missing stops the login and is named; an
    /// optional sidecar's is not named there. Once the needed ones are set, the optional one is
    /// said in one line and the login goes on.
    #[tokio::test]
    async fn login_without_a_terminal_goes_on_without_an_optional_sidecars_credential() {
        use crate::vars::State;
        let dir = tempfile::tempdir().unwrap();
        let (_, r) = served_config_with(dir.path(), SIDECARS).await;

        let Err(e) = ask_missing_vars_with(&r, false, &mut answers(&[]), &mut Vec::new()).await
        else {
            panic!("a needed value is missing");
        };
        assert_eq!(
            e.to_string(),
            "config.yml refers to {notes/key}, {shared/key} with no value yet; set each with sgw var set <key>"
        );

        var_store(&r.paths.control_sock, "notes/key", "n", false)
            .await
            .unwrap();
        var_store(&r.paths.control_sock, "shared/key", "s", false)
            .await
            .unwrap();
        let mut note = Vec::new();
        let vars = ask_missing_vars_with(&r, false, &mut answers(&[]), &mut note)
            .await
            .unwrap();
        assert_eq!(vars.state("wiki/key"), State::Missing);
        assert_eq!(vars.state("notes/key"), State::Set("n".into()));
        assert_eq!(
            String::from_utf8_lossy(&note),
            format!(
                "{}\n",
                optional_text("op.login.optional_unset", "wiki/key", &["wiki".into()])
            )
        );
        if crate::i18n::lang() == "en" {
            assert_eq!(
                String::from_utf8_lossy(&note),
                "{wiki/key} has no value: the optional sidecar wiki is not used until it has one (sgw var set wiki/key)\n"
            );
        }

        // ---- with every value there, nothing is said or asked ----
        var_store(&r.paths.control_sock, "wiki/key", "w", false)
            .await
            .unwrap();
        let mut note = Vec::new();
        ask_missing_vars_with(&r, false, &mut answers(&[]), &mut note)
            .await
            .unwrap();
        ask_missing_vars_with(&r, true, &mut answers(&[]), &mut note)
            .await
            .unwrap();
        assert!(note.is_empty(), "{}", String::from_utf8_lossy(&note));
    }

    /// #894: at a terminal the needed values are asked first, and an empty one still stops the
    /// login; an optional sidecar's is asked after them, and an empty answer skips it.
    #[tokio::test]
    async fn login_at_a_terminal_lets_an_optional_sidecars_credential_be_skipped() {
        use crate::vars::State;
        let dir = tempfile::tempdir().unwrap();
        let (_, r) = served_config_with(dir.path(), SIDECARS).await;

        // ---- a needed one left empty stops it, before the optional one is asked ----
        let Err(e) = ask_missing_vars_with(&r, true, &mut answers(&[""]), &mut Vec::new()).await
        else {
            panic!("an empty needed value is stored");
        };
        assert_eq!(e.to_string(), "the value is empty; nothing was stored");

        // ---- the needed ones given, the optional one skipped ----
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let mut left: std::collections::VecDeque<&str> = ["n", "s", "  "].into();
        let seen = asked.clone();
        let mut ask = move |q: &str| -> anyhow::Result<String> {
            seen.lock().unwrap().push(q.to_string());
            left.pop_front()
                .map(str::to_string)
                .ok_or_else(|| anyhow::anyhow!("asked once too often"))
        };
        let mut note = Vec::new();
        let vars = ask_missing_vars_with(&r, true, &mut ask, &mut note)
            .await
            .unwrap();
        assert_eq!(
            *asked.lock().unwrap(),
            [
                "Value for {notes/key} (not echoed)".to_string(),
                "Value for {shared/key} (not echoed)".to_string(),
                optional_text("op.login.optional_ask", "wiki/key", &["wiki".into()]),
            ]
        );
        let said = String::from_utf8_lossy(&note);
        assert!(
            said.ends_with(&format!(
                "stored {{notes/key}}\nstored {{shared/key}}\n{}\n",
                optional_text("op.login.optional_skipped", "wiki/key", &["wiki".into()])
            )),
            "{said}"
        );
        assert_eq!(vars.state("notes/key"), State::Set("n".into()));
        assert_eq!(vars.state("wiki/key"), State::Missing);
        assert_eq!(stored(&r, "wiki/key").await, State::Missing);

        // ---- asked again next time, and a value given is stored ----
        let mut note = Vec::new();
        let vars = ask_missing_vars_with(&r, true, &mut answers(&["w"]), &mut note)
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&note), "stored {wiki/key}\n");
        assert_eq!(vars.state("wiki/key"), State::Set("w".into()));
    }

    /// #894: the signing key and an optional sidecar's credential, both missing, are both said
    /// and neither stops a login without a terminal; the signing key's words are as they were.
    #[tokio::test]
    async fn the_signing_key_and_an_optional_sidecar_are_both_skippable() {
        let dir = tempfile::tempdir().unwrap();
        let (_, r) = served_config_with(
            dir.path(),
            &format!(
                "{SIGNING}  sidecars:\n    wiki:\n      socket: /run/s/wiki.sock\n      resources: [wiki]\n      optional: true\n      credentials: {{ api_key: \"{{wiki/key}}\" }}\n"
            ),
        )
        .await;
        assert_eq!(skippable(&r, "signing_key"), Skippable::Signing);
        assert_eq!(
            skippable(&r, "wiki/key"),
            Skippable::Sidecars(vec!["wiki".into()])
        );
        let mut note = Vec::new();
        ask_missing_vars_with(&r, false, &mut answers(&[]), &mut note)
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&note),
            format!(
                "{}\n{{signing_key}} has no value: commits from dev are not signed until it has one (sgw var set signing_key)\n",
                optional_text("op.login.optional_unset", "wiki/key", &["wiki".into()])
            )
        );
    }

    /// #894: `check` of an optional built-in sidecar with no value for its credential: a warning
    /// naming what sets it up, never red (`check` exits 0 for it), and the sidecar is not asked.
    /// One that is not optional, or whose value is locked, stays red.
    #[tokio::test]
    async fn check_warns_of_an_optional_sidecar_without_its_credential() {
        use super::super::color::set_for_tests;
        use crate::vars::{State, Vars};
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.yml");
        std::fs::write(
            &cfg,
            format!(
                "allow_domains: [github.com, jira.example.com]\ndomain_handlers:\n  github.com: {{ handler: github }}\n  jira.example.com: {{ handler: https-relay }}\nrelay:\n  state_dir: {}\n  sidecars:\n    jira:\n      plugin: jira\n      host: jira.example.com\n      deployment: datacenter\n      optional: true\n      credentials: {{ token: \"{{jira/token}}\" }}\n    jira-ops:\n      plugin: jira\n      host: jira.example.com\n      deployment: datacenter\n      credentials: {{ token: \"{{ops/token}}\" }}\n  project: {{ name: x }}\n",
                dir.path().display(),
            ),
        )
        .unwrap();
        let r = resolve(&cfg).unwrap();
        let vars = Vars::new();
        vars.replace_all(std::collections::HashMap::from([
            ("jira/token".to_string(), State::Missing),
            ("ops/token".to_string(), State::Missing),
        ]));
        let lines = |name: &'static str| {
            let r = &r;
            let vars = &vars;
            async move { builtin_lines(r, name, &r.relay.sidecars[name], vars).await }
        };
        set_for_tests(Some(true));
        let warn = paint(Tone::Warn, &t("op.check.word.sidecar_unset"));
        let bad = paint(Tone::Bad, &t("op.check.word.error"));

        let optional = lines("jira").await;
        assert_eq!(optional.len(), 1, "{optional:?}");
        assert!(
            optional[0].contains(&warn)
                && optional[0].contains("{jira/token}")
                && optional[0].contains("sgw var set jira/token")
                && !optional[0].contains(&bad),
            "{optional:?}"
        );
        // not optional: asked, and red (its socket is not there)
        let needed = lines("jira-ops").await;
        assert!(needed[0].contains(&bad), "{needed:?}");

        // optional, with a value that is there or locked: asked like any other
        vars.replace_all(std::collections::HashMap::from([(
            "jira/token".to_string(),
            State::Locked,
        )]));
        let locked = lines("jira").await;
        assert!(locked[0].contains(&bad), "{locked:?}");
        set_for_tests(None);

        set_for_tests(Some(false));
        vars.replace_all(std::collections::HashMap::from([(
            "jira/token".to_string(),
            State::Missing,
        )]));
        let plain = lines("jira").await;
        set_for_tests(None);
        if crate::i18n::lang() == "en" {
            assert_eq!(
                plain,
                ["  sidecar jira:  not set up — no value for {jira/token}; it is optional and not used until set (sgw var set jira/token)"]
            );
        }
    }

    /// #334: a value set as a secret cannot be read back, stays a secret when it is replaced
    /// without `--secret`, and stops being one only when it is deleted. The proxy password is a
    /// secret whatever was asked; an ordinary value reads back.
    #[tokio::test]
    async fn a_secret_value_is_not_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, r) = served_config(dir.path()).await;
        let sock = r.paths.control_sock.clone();

        var_store(&sock, "bastion", "alice@bastion.example.com", false)
            .await
            .unwrap();
        assert!(var_get(&cfg, "bastion").await.is_ok());
        assert!(!is_secret(&r, "bastion").await.unwrap());

        var_store(&sock, "token", "s3cret", true).await.unwrap();
        let e = var_get(&cfg, "token").await.unwrap_err().to_string();
        assert!(e.contains("is a secret") && !e.contains("s3cret"), "{e}");
        var_store(
            &sock,
            "token",
            "replaced",
            is_secret(&r, "token").await.unwrap(),
        )
        .await
        .unwrap();
        assert!(is_secret(&r, "token").await.unwrap(), "the mark stays");
        assert!(var_get(&cfg, "token").await.is_err());

        var_store(&sock, "proxy_password", "p", false)
            .await
            .unwrap();
        assert!(var_get(&cfg, "proxy_password").await.is_err());

        var_delete(&cfg, "token").await.unwrap();
        assert!(
            !is_secret(&r, "token").await.unwrap(),
            "deleting takes the mark too"
        );
    }

    /// #230: the yes/no is read as bytes and judged leniently — a task runner's carriage
    /// return or stray bytes must not turn a `yes` into a `no`.
    #[test]
    fn a_yes_survives_what_a_terminal_wraps_around_it() {
        assert!(answer_is_yes(b"yes\n"));
        assert!(answer_is_yes(b"  Y\r\n"));
        assert!(answer_is_yes(b"YES"));
        assert!(!answer_is_yes(b"no\n"));
        assert!(!answer_is_yes(b""));
        assert!(!answer_is_yes(b"yes please\n"), "only the bare word");
        assert!(!answer_is_yes(b"nyes\n"));
        assert!(
            answer_is_yes(b"yes\xff\n"),
            "a stray byte after the word is not a no"
        );
        assert!(
            answer_is_yes(b"\x1b[200~yes\x1b[201~\n"),
            "bracketed paste around the word"
        );
    }

    /// #230: a key step that saved nothing stops the login, and the error says how to take the
    /// key without the question.
    #[test]
    fn login_stops_when_a_key_was_not_saved() {
        assert!(require_saved(true, "bastion.example.net", 2222, "ghe.example.com").is_ok());
        let e = require_saved(false, "bastion.example.net", 2222, "ghe.example.com").unwrap_err();
        let m = e.to_string();
        assert!(m.contains("bastion.example.net:2222"), "{m}");
        assert!(
            m.contains("keyscan bastion.example.net --port 2222 --upstream ghe.example.com"),
            "{m}"
        );
    }

    /// #221: which way `keyscan` goes. Through the bastion only for the upstream host itself —
    /// a bastion is scanned directly (that is how its key gets in), and so is anything else.
    #[test]
    fn the_route_is_the_bastion_only_for_the_upstream_host() {
        let dir = tempfile::tempdir().unwrap();
        let kh = dir.path().join("known_hosts");
        let jumped = OpenSshUpstream::new("ghe.example.com", 2222, &kh, None)
            .with_options(vec!["ProxyJump=user@bastion.example.net:2222".into()]);
        assert_eq!(
            scan_route(&jumped, "ghe.example.com", 2222),
            ScanRoute::ViaBastion
        );
        assert_eq!(
            scan_route(&jumped, "GHE.Example.COM", 2222),
            ScanRoute::ViaBastion,
            "hostnames are case-insensitive"
        );
        // the bastion itself, which has to be reachable directly or nothing works
        assert_eq!(
            scan_route(&jumped, "bastion.example.net", 2222),
            ScanRoute::Direct
        );
        // the same name on another port is not this upstream
        assert_eq!(
            scan_route(&jumped, "ghe.example.com", 22),
            ScanRoute::Direct
        );
        // some third machine the operator is checking
        assert_eq!(
            scan_route(&jumped, "other.example.com", 22),
            ScanRoute::Direct
        );
        // no ProxyJump at all
        let plain = OpenSshUpstream::new("github.com", 22, &kh, None);
        assert_eq!(scan_route(&plain, "github.com", 22), ScanRoute::Direct);
    }

    /// #221: the scratch file ssh wrote holds the target's key — and, when a hop was recorded
    /// there too, keys that are not the target's. Only the target's count, one per type.
    #[test]
    fn only_the_targets_keys_come_out_of_the_scratch_file() {
        let text = "\
[bastion.example.net]:2222 ssh-ed25519 AAAAbastion\n\
[ghe.example.com]:2222 ssh-ed25519 AAAAghe\n\
[ghe.example.com]:2222 ecdsa-sha2-nistp256 AAAAghe2\n\
[ghe.example.com]:2222 ssh-ed25519 AAAAduplicate\n";
        let got = keys_from_scratch(text, "ghe.example.com", 2222);
        assert_eq!(
            got,
            vec![
                "ssh-ed25519 AAAAghe".to_string(),
                "ecdsa-sha2-nistp256 AAAAghe2".to_string(),
            ],
            "the bastion's key is not the upstream's, and one key per type"
        );
        // port 22 is written bare
        let plain = "github.com ssh-ed25519 AAAAgh\ngitlab.com ssh-ed25519 AAAAgl\n";
        assert_eq!(
            keys_from_scratch(plain, "github.com", 22),
            vec!["ssh-ed25519 AAAAgh".to_string()]
        );
        assert!(keys_from_scratch(plain, "example.org", 22).is_empty());
        // the same name on another port is another host key entry, not this one
        assert!(
            keys_from_scratch(
                "ghe.example.com ssh-ed25519 AAAAport22\n",
                "ghe.example.com",
                2222
            )
            .is_empty(),
            "a bare name is port 22 and nothing else"
        );
        // comment lines and `# host:port SSH-2.0-…` banners are not keys
        assert!(keys_from_scratch(
            "# ghe.example.com:2222 SSH-2.0-OpenSSH_9.6\n",
            "ghe.example.com",
            2222
        )
        .is_empty());
    }

    /// The adversarial case for `--stdin`: a passphrase nobody confirmed becoming the one the
    /// store is created with. Nothing would look wrong at the time — the store opens with it —
    /// and the mistake surfaces as a keychain entry nobody can reproduce.
    #[test]
    fn a_piped_passphrase_is_refused_on_a_store_that_has_none_yet() {
        let err = unlock_step("not initialised", true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("sgw unlock"), "say what to run instead: {err}");
        // and the three that are allowed through
        assert_eq!(
            unlock_step("not initialised", false).unwrap(),
            UnlockStep::SetTheFirstPassphrase
        );
        assert_eq!(unlock_step("locked", true).unwrap(), UnlockStep::Open);
        assert_eq!(
            unlock_step("unlocked", true).unwrap(),
            UnlockStep::AlreadyUnlocked
        );
    }

    #[test]
    fn parse_keyscan_output_keeps_keys_and_drops_comments() {
        let text = "# bastion.example.com:22 SSH-2.0-OpenSSH_9.6\n\
bastion.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n\
[ghe.example.com]:2222 ecdsa-sha2-nistp256 AAAAE2VjZHNh extra-comment\n\
garbage line\n";
        let got = parse_keyscan(text);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "bastion.example.com");
        assert!(got[0].1.starts_with("ssh-ed25519 AAAAC3"));
        assert_eq!(
            got[1],
            (
                "[ghe.example.com]:2222".to_string(),
                "ecdsa-sha2-nistp256 AAAAE2VjZHNh".to_string()
            )
        );
    }

    /// #194: the reporter's `check` said "credential: none" while the store held one and was
    /// merely locked, which reads as "nothing registered" and sends the operator to the wrong
    /// command. The store's state is what tells the two apart.
    #[test]
    fn a_locked_store_and_an_empty_one_do_not_read_the_same() {
        let bare = |user: Option<&str>| ProxySpec {
            url: "http://proxy.example:8080".into(),
            username: user.map(str::to_string),
            password: None,
            stored: Default::default(),
            via_squid: None,
            direct_egress: crate::config::DirectEgress::Allow,
        };

        let locked = credential_status("locked", &bare(None));
        let unset = credential_status("unlocked", &bare(None));
        assert_ne!(locked, unset);
        assert!(locked.contains("sgw unlock"), "say what to run: {locked}");
        assert!(
            unset.contains("sgw proxy-credential"),
            "say what to run: {unset}"
        );
        // A store that was never created is as unreadable as a locked one, and the way out is
        // the same command.
        assert_eq!(credential_status("not initialised", &bare(None)), locked);

        // No relay answering at all: there is no store to advise about, so the bare word and no
        // remedy. #202 took the word out of the locale, so read it from there too.
        assert_eq!(
            credential_status("", &bare(None)),
            t("op.check.word.credential_none")
        );

        // A credential in hand is what gets presented, whatever the store says a moment later.
        let from_env = bare(Some("alice"));
        assert_eq!(
            credential_status("locked", &from_env),
            from_env.credential_source()
        );
        let from_store = bare(None);
        from_store.stored.set(Some(("bob".into(), "sekret".into())));
        assert_eq!(
            credential_status("unlocked", &from_store),
            "the secret store (sgw proxy-credential)"
        );
    }

    /// #202: the state words carry a colour when stdout is a terminal, and the line is
    /// byte-identical without one. `check` and `store-status` are read by scripts too.
    #[test]
    fn the_state_words_are_coloured_only_when_colour_is_on() {
        use super::super::color::set_for_tests;

        set_for_tests(Some(false));
        assert_eq!(paint_store_state("unlocked"), "unlocked");
        assert_eq!(paint_store_state("locked"), "locked");
        assert_eq!(paint_store_state("not initialised"), "not initialised");

        set_for_tests(Some(true));
        assert_eq!(paint_store_state("unlocked"), "\x1b[32munlocked\x1b[0m");
        assert_eq!(paint_store_state("locked"), "\x1b[31mlocked\x1b[0m");
        assert_eq!(
            paint_store_state("not initialised"),
            "\x1b[33mnot initialised\x1b[0m"
        );
        // Anything the socket says that is not one of the three states stays plain.
        assert_eq!(paint_store_state("no such op"), "no such op");

        let bare = |user: Option<&str>| ProxySpec {
            url: "http://proxy.example:8080".into(),
            username: user.map(str::to_string),
            password: None,
            stored: Default::default(),
            via_squid: None,
            direct_egress: crate::config::DirectEgress::Allow,
        };
        // The store is where the credential belongs; the environment works but is not advised.
        let from_store = bare(None);
        from_store.stored.set(Some(("bob".into(), "sekret".into())));
        assert_eq!(
            credential_status("unlocked", &from_store),
            "\x1b[32mthe secret store (sgw proxy-credential)\x1b[0m"
        );
        assert_eq!(
            credential_status("unlocked", &bare(Some("alice"))),
            "\x1b[33mSEKIMORE_UPSTREAM_PROXY_* or config.yml\x1b[0m"
        );
        // Only the leading word is painted; the remedy after the dash stays plain.
        let locked = credential_status("locked", &bare(None));
        assert!(
            locked.starts_with("\x1b[31m") && locked.contains("\x1b[0m — "),
            "paint the word, not the remedy: {locked:?}"
        );
        assert!(!locked.trim_end().ends_with("\x1b[0m"), "{locked:?}");

        set_for_tests(None);
    }

    /// #212: `check` used to say nothing about whether dev's ordinary traffic goes through the
    /// upstream proxy at all. A 200 through Squid proves nothing -- a direct request gets one too.
    #[test]
    fn the_egress_line_says_which_traffic_uses_the_proxy() {
        use super::super::color::set_for_tests;
        use crate::config::DirectEgress;
        set_for_tests(Some(true));

        // Allowed: legitimate, and probably not what was wanted, so yellow with the remedy.
        let allow = proxy_egress_line(DirectEgress::Allow);
        assert!(
            allow.starts_with("  egress:     \u{1b}[33m"),
            "the warning is yellow: {allow}"
        );
        assert!(
            allow.contains(&t("op.check.proxy_egress_direct")),
            "{allow}"
        );
        // Whatever the locale, the warning names the setting that closes the hole -- the whole
        // point is that the operator can act on the line without looking anything up.
        assert!(
            allow.contains("proxy.direct_egress: deny"),
            "name the setting that fixes it: {allow}"
        );

        // Denied: green, and it says what is in force rather than what to do.
        let deny = proxy_egress_line(DirectEgress::Deny);
        assert!(deny.starts_with("  egress:     \u{1b}[32m"), "{deny}");
        assert!(deny.contains(&t("op.check.proxy_egress_squid")), "{deny}");
        assert!(
            !deny.contains("direct_egress: deny"),
            "nothing to fix: {deny}"
        );

        set_for_tests(Some(false));
        assert_eq!(
            proxy_egress_line(DirectEgress::Deny),
            format!("  egress:     {}", t("op.check.proxy_egress_squid"))
        );
        // under `sgw config`, `proxy:`, `route:` and `egress:` line up
        assert_eq!(
            pad_label(&t("op.check.proxy_egress"), 14).len(),
            pad_label(&t("op.check.proxy"), 14).len()
        );

        set_for_tests(None);
    }

    /// #206: `check` used never to touch the upstream proxy. The line it prints now.
    #[test]
    fn the_reach_line_says_what_the_handshake_got() {
        use super::super::color::set_for_tests;
        use crate::netutil::ProbeReport;
        set_for_tests(Some(true));

        // The state word is whatever the locale calls it; the shape around it is what is fixed.
        let ok_word = t("op.check.word.proxy_reachable");
        let bad_word = t("op.check.word.proxy_unreachable");

        let good = Ok(ProbeReport {
            endpoint: "gw.example:3129".into(),
            tls: true,
            protocol: Some("TLSv1_3".into()),
            cipher: Some("TLS13_AES_256_GCM_SHA384".into()),
        });
        let line = proxy_reach_line(&good);
        assert_eq!(
            line,
            format!(
                "    reach:         \u{1b}[32m{ok_word}\u{1b}[0m (TLS 1.3, TLS13_AES_256_GCM_SHA384)"
            )
        );

        // An `http://` proxy: TCP only, and the line says so rather than inventing a version.
        let plain = Ok(ProbeReport {
            endpoint: "gw.example:3128".into(),
            tls: false,
            protocol: None,
            cipher: None,
        });
        let line = proxy_reach_line(&plain);
        assert!(
            line.contains(&format!("\u{1b}[32m{ok_word}\u{1b}[0m (")),
            "{line}"
        );
        assert!(line.contains("TCP"), "{line}");
        assert!(
            !line.contains("TLS 1."),
            "a plain proxy has no version: {line}"
        );

        // The failure the reporter hit: red word, plain error after it.
        let bad: Result<ProbeReport, String> =
            Err("TLS to the proxy failed: received fatal alert: HandshakeFailure".into());
        let line = proxy_reach_line(&bad);
        assert!(
            line.starts_with(&format!(
                "    reach:         \u{1b}[31m{bad_word}\u{1b}[0m — "
            )),
            "{line}"
        );
        assert!(line.contains("HandshakeFailure"), "{line}");
        // Only the state word is painted, so the layout is the same without colour.
        assert!(!line.trim_end().ends_with("\u{1b}[0m"), "{line}");

        set_for_tests(Some(false));
        assert_eq!(
            proxy_reach_line(&good),
            format!("    reach:         {ok_word} (TLS 1.3, TLS13_AES_256_GCM_SHA384)")
        );
        // #371: under `state:`, `proxy:` sits indented like every other line, and `reach:` under it
        assert_eq!(
            pad_label(&format!("  {}", t("op.check.proxy")), STATE_LABEL).len(),
            pad_label(&t("op.check.proxy_reach"), STATE_LABEL).len()
        );

        set_for_tests(None);
    }

    /// #205: the via-Squid route's own `reach:` line. A 200 is green; a 5xx says Squid could not
    /// reach its peer, which sends the operator somewhere else entirely than a refusal does.
    #[test]
    fn the_squid_reach_line_says_which_hop_failed() {
        use super::super::color::set_for_tests;
        use crate::netutil::SquidProbe;
        set_for_tests(Some(false));

        let ok_word = t("op.check.word.proxy_reachable");
        let bad_word = t("op.check.word.proxy_unreachable");
        let probe = |status: &str, line: &str| SquidProbe {
            endpoint: "127.0.0.1:3128".into(),
            target: "api.github.com".into(),
            status: status.into(),
            status_line: line.into(),
            error_page: None,
        };

        let open = Ok(probe("200", "HTTP/1.1 200 Connection established"));
        let line = squid_reach_line(&open);
        assert!(line.starts_with("    reach:         "), "{line}");
        assert!(line.contains(&ok_word), "{line}");
        assert!(line.contains("127.0.0.1:3128"), "{line}");
        assert!(line.contains("api.github.com:443"), "{line}");
        assert!(!squid_probe_failed(&open));
        // No rustls handshake is reported: on this route the relay never takes one, and saying
        // TLS 1.2 / TLS 1.3 here would name a hop the relay does not make.
        assert!(!line.contains("TLS 1."), "{line}");

        // Squid answered, but could not reach the upstream proxy.
        let peer = Ok(probe("503", "HTTP/1.1 503 Service Unavailable"));
        let line = squid_reach_line(&peer);
        assert!(line.contains(&bad_word), "{line}");
        assert!(line.contains("503 Service Unavailable"), "{line}");
        assert!(squid_probe_failed(&peer));

        // Squid refused the request itself: a different remedy, so a different sentence. The
        // wording is the locale's, and only that the two differ is ours to pin down.
        let refused = Ok(probe("403", "HTTP/1.1 403 Forbidden"));
        let other = squid_reach_line(&refused);
        assert!(other.contains("403 Forbidden"), "{other}");
        // #275: a 503 that carries the gateway's own page name is the store holding the
        // credential: neither the peer nor a refusal, and the line names sgw unlock
        let mut held = probe("503", "HTTP/1.1 503 Service Unavailable");
        held.error_page = Some(crate::netutil::STORE_LOCKED_PAGE.into());
        let held = Ok(held);
        let locked = squid_reach_line(&held);
        assert!(locked.contains("sgw unlock"), "{locked}");
        assert!(locked.contains(&bad_word), "{locked}");
        assert!(squid_probe_failed(&held));
        assert_ne!(
            locked.replace("503 Service Unavailable", ""),
            line.replace("503 Service Unavailable", "")
        );
        assert_ne!(
            line.replace("503 Service Unavailable", ""),
            other.replace("403 Forbidden", ""),
            "a 5xx is Squid's peer, a 4xx is Squid itself; say which"
        );
        assert!(squid_probe_failed(&refused));

        // Nothing listening on the loopback port: the error itself, and not a status line.
        let down: Result<SquidProbe, String> = Err("Connection refused (os error 111)".into());
        let line = squid_reach_line(&down);
        assert!(line.contains("Connection refused"), "{line}");
        assert!(line.contains(&bad_word), "{line}");
        assert!(squid_probe_failed(&down));

        // The English wording each case is meant to produce, since the assertions above are
        // deliberately locale-independent and would pass on a sentence that says nothing.
        let en = |k: &str| crate::i18n::t_in("en", k);
        assert!(en("op.check.proxy_reach_squid").contains("via Squid"));
        assert!(
            en("op.check.proxy_reach_squid_peer").contains("could not reach the upstream proxy")
        );
        assert!(en("op.check.proxy_reach_squid_down").contains("Squid is not listening"));
        assert!(en("op.check.proxy_route_squid").contains("via the local Squid"));
        assert!(en("op.check.proxy_route_direct").contains("rustls"));

        // Only the state word carries colour, as on the direct route.
        set_for_tests(Some(true));
        let line = squid_reach_line(&open);
        assert!(
            line.starts_with(&format!("    reach:         \u{1b}[32m{ok_word}\u{1b}[0m")),
            "{line}"
        );
        assert!(!line.trim_end().ends_with("\u{1b}[0m"), "{line}");

        set_for_tests(None);
    }

    /// #456: Squid's own error page decides which remedy the line names. An unresolvable
    /// `cache_peer` is not the credential's fault and must not be told to check it.
    #[test]
    fn a_squid_with_no_peer_to_use_is_not_blamed_on_the_credential() {
        use super::super::color::set_for_tests;
        use crate::netutil::{squid_error_page, SquidProbe};
        set_for_tests(Some(false));

        // Squid's reply head as it arrives, read the way `probe_via_squid` reads it.
        let probe = |head: &str| {
            let line = head.lines().next().unwrap().trim().to_string();
            SquidProbe {
                endpoint: "127.0.0.1:3128".into(),
                target: "api.github.com".into(),
                status: line.split_whitespace().nth(1).unwrap().into(),
                status_line: line,
                error_page: squid_error_page(head),
            }
        };
        // Squid 6.13 with its only cache_peer unresolved (TCP_TUNNEL/500 … HIER_NONE)
        let no_peer = probe(
            "HTTP/1.1 500 Internal Server Error\r\nServer: squid/6.13\r\nMime-Version: 1.0\r\n\
             Content-Type: text/html;charset=utf-8\r\nX-Squid-Error: ERR_CANNOT_FORWARD 0\r\n\
             Connection: close\r\n\r\n",
        );
        assert_eq!(squid_failure(&no_peer), SquidFailure::NoPeer);
        assert_eq!(
            squid_failure(&probe(
                "HTTP/1.1 503 Service Unavailable\r\nX-Squid-Error: 503:ERR_CANNOT_FORWARD 0\r\n\r\n"
            )),
            SquidFailure::Peer,
            "a 503 is Squid having tried the peer and failed to connect"
        );
        // no header at all: a bare 500 still means the upstream never answered
        assert_eq!(
            squid_failure(&probe("HTTP/1.1 500 Internal Server Error\r\n\r\n")),
            SquidFailure::NoPeer
        );
        // the upstream turned the credential down: the credential advice stays
        assert_eq!(
            squid_failure(&probe(
                "HTTP/1.1 407 Proxy Authentication Required\r\nServer: squid\r\n\r\n"
            )),
            SquidFailure::Peer
        );
        // an error page we do not single out keeps the old wording
        assert_eq!(
            squid_failure(&probe(
                "HTTP/1.1 503 Service Unavailable\r\nX-Squid-Error: ERR_CONNECT_FAIL 111\r\n\r\n"
            )),
            SquidFailure::Peer
        );
        assert_eq!(
            squid_failure(&probe(
                "HTTP/1.1 403 Forbidden\r\nX-Squid-Error: ERR_ACCESS_DENIED 0\r\n\r\n"
            )),
            SquidFailure::Refused
        );
        assert_eq!(
            squid_failure(&probe(
                "HTTP/1.1 503 Service Unavailable\r\nX-Squid-Error: 503:ERR_SEKIMORE_STORE_LOCKED 0\r\n\r\n"
            )),
            SquidFailure::StoreLocked
        );

        let line = squid_reach_line(&Ok(no_peer));
        assert!(line.contains("sgw restart"), "{line}");
        assert!(line.contains("500 Internal Server Error"), "{line}");
        let en = |k: &str| crate::i18n::t_in("en", k);
        let no_peer_en = en("op.check.proxy_reach_squid_no_peer");
        assert!(no_peer_en.contains("could not resolve or reach the upstream proxy host"));
        assert!(!no_peer_en.contains("credential"), "{no_peer_en}");

        set_for_tests(None);
    }

    /// #205: the probe has to ask for a host the relay would really ask for, or it proves nothing
    /// about the path real traffic takes.
    #[test]
    fn the_squid_probe_prefers_the_github_api_host() {
        use crate::config::{HandlerKind, HttpsTarget};
        let target = |domain: &str, host: &str| HttpsTarget {
            domain: domain.into(),
            host: host.into(),
            max_upload: None,
            kind: HandlerKind::Github,
        };
        let px = ProxySpec {
            url: "https://gw.example.net:3129".into(),
            username: None,
            password: None,
            stored: Default::default(),
            via_squid: Some(3128),
            direct_egress: crate::config::DirectEgress::Allow,
        };
        let with = |targets: Vec<HttpsTarget>| squid_probe_target(&targets, &px);

        // The one the GitHub API client uses, wherever it sits in the list.
        assert_eq!(
            with(vec![
                target("registry.npmjs.org", "registry.npmjs.org"),
                target("github.com", "api.github.com"),
            ]),
            "api.github.com"
        );
        // Otherwise the first target there is.
        assert_eq!(
            with(vec![target("registry.npmjs.org", "registry.npmjs.org")]),
            "registry.npmjs.org"
        );
        // Nothing relayed at all: ask for the upstream proxy's own host, so Squid still has to
        // reach its peer to answer.
        assert_eq!(with(Vec::new()), "gw.example.net");
    }

    /// #271: a real gateway ended up with `login=<kana>amakata:...` because the username was read
    /// with echo off and an IME conversion went in unseen.
    #[test]
    fn a_username_squid_can_use_is_printable_ascii() {
        assert!(usable_username("amakata").is_ok());
        assert!(
            usable_username(r"DOMAIN\user").is_ok(),
            "a backslash is 0x5C"
        );
        assert!(usable_username("a.b-c").is_ok());

        assert!(usable_username("").is_err());
        let ime = usable_username("\u{3042}\u{307e}amakata").unwrap_err();
        assert!(
            ime.contains("IME"),
            "the message names the usual cause: {ime}"
        );
        assert!(
            ime.contains("\u{3042}\u{307e}amakata"),
            "the message shows the value: {ime}"
        );
        assert!(
            usable_username("ama kata").is_err(),
            "a space ends the option"
        );
        assert!(usable_username("ama\tkata").is_err(), "a tab does too");
    }

    #[test]
    fn rustls_version_names_are_spelled_for_a_person() {
        assert_eq!(tls_version_name(Some("TLSv1_3")), "TLS 1.3");
        assert_eq!(tls_version_name(Some("TLSv1_2")), "TLS 1.2");
        // Anything rustls starts reporting later goes through as it is, rather than becoming "?".
        assert_eq!(tls_version_name(Some("TLSv1_4")), "TLSv1_4");
        assert_eq!(tls_version_name(None), "?");
    }
}
