//! Steps 1–9 and 12: everything the relay side of the dev container needs, the way
//! `sekimore_relay_setup` in agent-setup.sh wrote it. Run as root; the agent user owns the result.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context};

use super::files::{
    chmod, chown, chown_all, ensure_dir, hostname, is_root, on_path, read_or_empty, run,
    write_atomic, MarkedBlock, Owner,
};
use super::Settings;
use crate::api::types::{ApiRequest, BootstrapRequest, BootstrapResponse, SigningReport};
use crate::cli::agent::standalone::parse_env;

pub const SSH_CONFIG_MARK: MarkedBlock = MarkedBlock {
    begin: "# >>> sekimore-relay >>>",
    end: "# <<< sekimore-relay <<<",
};

/// One upstream as the ssh config and known_hosts see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub domain: String,
    pub port: u16,
}

/// `domain:port,domain:port` ↔ the list. The first is the default.
pub fn parse_domains(s: &str) -> Vec<Upstream> {
    s.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|e| {
            let (d, p) = e.rsplit_once(':').unwrap_or((e, ""));
            Upstream {
                domain: d.to_string(),
                port: p.parse().unwrap_or(22),
            }
        })
        .collect()
}

pub fn domains_string(v: &[Upstream]) -> String {
    v.iter()
        .map(|u| format!("{}:{}", u.domain, u.port))
        .collect::<Vec<_>>()
        .join(",")
}

/// The default domain first; a list that omits it gets it in front.
pub fn with_default_first(mut v: Vec<Upstream>, default: &str, ssh_port: u16) -> Vec<Upstream> {
    if v.is_empty() {
        return vec![Upstream {
            domain: default.to_string(),
            port: ssh_port,
        }];
    }
    if !v.iter().any(|u| u.domain == default) {
        v.insert(
            0,
            Upstream {
                domain: default.to_string(),
                port: ssh_port,
            },
        );
    }
    v
}

/// known_hosts without the entries for `hosts` (a name matches when it is one of the
/// comma-separated names in a line's first field). What `ssh-keygen -R` did, without the
/// `.old` file.
pub fn known_hosts_without(text: &str, hosts: &[String]) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let first = line.split_whitespace().next().unwrap_or("");
        let named = first.split(',').any(|n| hosts.iter().any(|h| h == n));
        if line.starts_with('#') || !named {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// #521: the gateway's version, out of what ssh-keyscan printed: the relay's SSH banner as a
/// comment line (`# 10.0.0.2:22 SSH-2.0-sekimore-relay_0.3.0-alpha.8`), on stderr up to OpenSSH 9
/// and on stdout from OpenSSH 10. The relay has sent its version there since its first release,
/// so a gateway of any age answers, and nothing new is asked of it. Only a SemVer version is
/// taken; nothing else the gateway sent is ever printed.
pub fn banner_version(keyscan_output: &str) -> Option<String> {
    const BANNER: &str = "SSH-2.0-sekimore-relay_";
    keyscan_output.lines().find_map(|l| {
        let rest = &l[l.find(BANNER)? + BANNER.len()..];
        let v = rest.split_whitespace().next()?;
        crate::version::ver_key(v).map(|_| v.to_string())
    })
}

/// #521: the one line `setup` prints when the gateway is on another version than this dev
/// container (`own`, the base's `sgw-agent`). Rebuild Container moves dev only, so an older gateway
/// is the usual case and its fix is `sgw recreate`; a newer one means dev was not rebuilt, or the
/// two pins differ. `sgw verify` checks both against the pins, and dev's DNS.
pub fn version_notice(gateway: &str, own: &str) -> Option<String> {
    if gateway == own {
        return None;
    }
    let what = format!("the gateway runs {gateway}, this dev container {own}");
    Some(if crate::version::ver_lt(gateway, own) {
        format!("[agent] WARNING: {what}: Rebuild Container moves only dev. On the host: sgw recreate, then sgw verify")
    } else {
        format!("[agent] WARNING: {what}: dev was not rebuilt, or the project pins differ. On the host: sgw verify")
    })
}

/// The keyscan output with each key line's first field replaced by `hostnames`.
pub fn known_hosts_lines(keyscan: &str, hostnames: &str) -> String {
    let mut out = String::new();
    for line in keyscan.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let mut f = line.split_whitespace();
        let _ = f.next();
        let rest: Vec<&str> = f.collect();
        out.push_str(hostnames);
        for r in rest {
            out.push(' ');
            out.push_str(r);
        }
        out.push('\n');
    }
    out
}

pub fn ssh_config_block(ups: &[Upstream], keyfile: &Path) -> String {
    let mut s = String::new();
    for u in ups {
        s.push_str(&format!(
            "Host {}\n  User git\n  Port {}\n  IdentityFile {}\n  IdentitiesOnly yes\n",
            u.domain,
            u.port,
            keyfile.display()
        ));
    }
    s
}

/// The root-owned git config file `~/.gitconfig` includes last (#145).
pub fn signing_gitconfig(signers: &Path, key: Option<&Path>) -> String {
    let gpgsign = key.is_some();
    let mut s = String::from(
        "# Written by sgw-agent setup on every start. ~/.gitconfig includes this last, so\n\
         # these win over anything written above them later (the Dev Containers extension copies the\n\
         # host's user.* in). Do not change them: see the agent guide.\n",
    );
    s.push_str(&format!(
        "[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tallowedSignersFile = {}\n",
        signers.display()
    ));
    // #756: with no key, an empty one, so a `git commit -S` fails rather than reach for a key
    // the Dev Containers extension copied in from the host
    let k = key.map(|k| k.display().to_string()).unwrap_or_default();
    s.push_str(&format!("[user]\n\tsigningkey = {k}\n"));
    s.push_str(&format!(
        "[commit]\n\tgpgsign = {gpgsign}\n[tag]\n\tgpgsign = {gpgsign}\n"
    ));
    s
}

pub struct Outcome {
    pub git_domains: String,
    pub token: bool,
    pub signing: Signing,
    pub sig_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signing {
    Gateway { socket: String, public: String },
    None,
}

fn http(secs: u64) -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(secs))
        .build()?)
}

/// Whether the relay answers on the gateway.
pub async fn relay_present(endpoint: &str) -> bool {
    let Ok(c) = http(3) else { return false };
    match c.get(format!("{endpoint}/healthz")).send().await {
        Ok(r) => r.status().is_success(),
        Err(_) => false,
    }
}

async fn token_valid(endpoint: &str, token: &str) -> bool {
    let Ok(c) = http(5) else { return false };
    matches!(
        c.post(format!("{endpoint}/whoami"))
            .bearer_auth(token)
            .json(&ApiRequest::default())
            .send()
            .await,
        Ok(r) if r.status().is_success()
    )
}

/// #330: the relays this project can use, from the gateway, saved beside the env file for the CLI
/// to build its commands and the guide from. A failure keeps the copy already there: the CLI goes
/// on with what it knew rather than with nothing. Returns what is saved now.
async fn save_relays(
    endpoint: &str,
    token: &str,
    file: &Path,
    owner: &Owner,
) -> crate::forge::command::RelayList {
    use crate::forge::command::RelayList;
    let kept = || -> RelayList {
        std::fs::read(file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    };
    let fetched: anyhow::Result<RelayList> = async {
        let resp: crate::api::types::ApiResponse = http(10)?
            .post(format!("{endpoint}/relays"))
            .bearer_auth(token)
            .json(&ApiRequest::default())
            .send()
            .await?
            .json()
            .await?;
        if !resp.ok {
            anyhow::bail!("{}", resp.error.unwrap_or_default());
        }
        Ok(serde_json::from_value(resp.raw.unwrap_or_default())?)
    }
    .await;
    let list = match fetched {
        Ok(l) => l,
        Err(e) => {
            println!(
                "[agent] relay: WARNING: could not read the relays from the gateway ({e:#}); keeping {}",
                file.display()
            );
            return kept();
        }
    };
    let text = serde_json::to_string_pretty(&list).unwrap_or_default();
    if let Err(e) = write_atomic(file, &(text + "\n"), 0o644).and_then(|_| chown(file, owner)) {
        println!(
            "[agent] relay: WARNING: could not write {}: {e:#}",
            file.display()
        );
    }
    for r in list.relays.iter().filter(|r| r.kind == "command") {
        match &r.reason {
            None => println!(
                "[agent] relay: sidecar {}: {} command(s) allowed",
                r.name,
                r.commands.iter().filter(|c| c.granted).count()
            ),
            Some(why) => println!("[agent] relay: sidecar {} is not available: {why}", r.name),
        }
    }
    list
}

async fn bootstrap(endpoint: &str, public_key: &str) -> Option<BootstrapResponse> {
    let c = http(10).ok()?;
    c.post(format!("{endpoint}/bootstrap"))
        .json(&BootstrapRequest {
            public_key: public_key.to_string(),
            label: Some(hostname()),
        })
        .send()
        .await
        .ok()?
        .json::<BootstrapResponse>()
        .await
        .ok()
}

/// #339: tell the gateway dev's uid, for the signing socket's owner, and say what it answers.
/// #881: and the signing key as it is now, which a gateway before #881 does not send (None).
/// Its line is said only when a key is configured — or, from a gateway before #881, when the last
/// start was given a socket, as before: without one, the setup says so itself.
async fn signing_owner(
    endpoint: &str,
    token: &str,
    uid: u32,
    had_socket: bool,
) -> Option<SigningReport> {
    // the gateway asks the host's agent for the key, which may wait on a hardware key's touch
    let c = http(20).ok()?;
    let req = ApiRequest {
        uid: Some(uid),
        ..ApiRequest::default()
    };
    match c
        .post(format!("{endpoint}/signing/owner"))
        .bearer_auth(token)
        .json(&req)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            let resp = r.json::<crate::api::types::ApiResponse>().await.ok()?;
            let say = match &resp.signing {
                Some(s) => s.state != "off",
                None => had_socket,
            };
            if let Some(m) = resp.message.filter(|_| say) {
                println!("[agent] relay: {m}");
            }
            resp.signing
        }
        Ok(r) => {
            log::debug!("signing/owner: HTTP {}", r.status());
            None
        }
        Err(e) => {
            log::debug!("signing/owner: {e}");
            None
        }
    }
}

/// `ssh-add -L` against a socket: the exit status decides, not the output (an empty agent prints
/// "The agent has no identities." on stdout and exits 1).
fn agent_keys(ssh_add: &str, socket: &str) -> Option<String> {
    let o = Command::new(ssh_add)
        .arg("-L")
        .env("SSH_AUTH_SOCK", socket)
        .output()
        .ok()?;
    if !o.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn keygen(ssh_keygen: &str, path: &Path, comment: &str) -> anyhow::Result<()> {
    run(Command::new(ssh_keygen)
        .args(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f"])
        .arg(path))
    .with_context(|| format!("ssh-keygen {}", path.display()))?;
    Ok(())
}

fn git_global(home: &Path, args: &[&str]) -> anyhow::Result<()> {
    run(Command::new("git")
        .env("HOME", home)
        .arg("config")
        .arg("--global")
        .args(args))
    .with_context(|| format!("git config --global {}", args.join(" ")))?;
    Ok(())
}

/// Step 8: git's signing settings where a later write to ~/.gitconfig cannot undo them (#145).
fn git_signing(owner: &Owner, file: &Path, key: Option<&Path>) -> anyhow::Result<()> {
    let home = &owner.home;
    let signers = home.join(".config/git/allowed_signers");
    write_atomic(file, &signing_gitconfig(&signers, key), 0o644)?;
    if is_root() {
        std::os::unix::fs::chown(file, Some(0), Some(0)).ok();
    }
    let gpgsign = if key.is_some() { "true" } else { "false" };
    git_global(home, &["gpg.format", "ssh"])?;
    git_global(
        home,
        &["gpg.ssh.allowedSignersFile", &signers.display().to_string()],
    )?;
    // #756: empty with no key, which also takes out one an earlier setup generated. Written
    // either way, so the Dev Containers extension rewrites this line rather than append one
    // after the include
    let k = key.map(|k| k.display().to_string()).unwrap_or_default();
    git_global(home, &["user.signingkey", &k])?;
    git_global(home, &["commit.gpgsign", gpgsign])?;
    git_global(home, &["tag.gpgsign", gpgsign])?;
    // the include, last and once
    let re = regex_escape(&file.display().to_string());
    let _ = Command::new("git")
        .env("HOME", home)
        .args([
            "config",
            "--global",
            "--unset-all",
            "include.path",
            &format!("^{re}$"),
        ])
        .output();
    let gc = home.join(".gitconfig");
    let mut text = read_or_empty(&gc);
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("[include]\n\tpath = {}\n", file.display()));
    std::fs::write(&gc, text).context("write ~/.gitconfig")?;
    chown(&gc, owner)?;
    Ok(())
}

fn regex_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if "[]\\.*^$/+?(){}|".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Step 12: the HTTPS git credential helper the Dev Containers extension writes on every start
/// goes; git goes over the gateway's SSH.
pub fn drop_credential_helper(owner: &Owner) {
    let mut removed = Vec::new();
    for scope in ["system", "global"] {
        let mut c = Command::new("git");
        c.env("HOME", &owner.home);
        c.args([
            "config",
            &format!("--{scope}"),
            "--get-all",
            "credential.helper",
        ]);
        let Ok(o) = c.output() else { continue };
        let v = String::from_utf8_lossy(&o.stdout);
        if v.contains("vscode-remote-containers") || v.contains("vscode-server") {
            let _ = Command::new("git")
                .env("HOME", &owner.home)
                .args([
                    "config",
                    &format!("--{scope}"),
                    "--unset-all",
                    "credential.helper",
                ])
                .output();
            let _ = Command::new("git")
                .env("HOME", &owner.home)
                .args(["config", &format!("--{scope}"), "credential.helper", ""])
                .output();
            removed.push(scope);
        }
    }
    if !removed.is_empty() {
        println!(
            "[agent] took out the VS Code HTTPS git credential helper ({}); git goes over the gateway's SSH. SEKIMORE_ALLOW_CREDENTIAL_HELPER=1 keeps it",
            removed.join(" ")
        );
    }
}

pub async fn setup(s: &Settings, gw: Ipv4Addr) -> anyhow::Result<Option<Outcome>> {
    let endpoint = format!("http://{gw}:{}", s.api_port);
    if !relay_present(&endpoint).await {
        println!(
            "[agent] relay: no relay on {gw}:{}, skipping (gateway without git-relay)",
            s.api_port
        );
        return Ok(None);
    }
    for c in [s.ssh_keygen.as_str(), s.ssh_keyscan.as_str(), "git"] {
        if !on_path(c) {
            bail!("'{c}' not found (install openssh-client and git in the agent image)");
        }
    }
    let owner = s.owner()?;
    let home = owner.home.clone();
    let keydir = s.keydir(&home);
    let env_file = &s.env_file;

    ensure_dir(&home.join(".ssh"), 0o700)?;
    ensure_dir(&keydir, 0o700)?;
    chown(&home.join(".ssh"), &owner)?;
    chown(&keydir, &owner)?;
    if let Some(d) = env_file.parent() {
        ensure_dir(d, 0o755)?;
    }

    // ---- the disposable key ----
    let key = keydir.join("id_ed25519");
    if !key.is_file() {
        keygen(
            &s.ssh_keygen,
            &key,
            &format!("sekimore-agent@{}", hostname()),
        )?;
    }
    chown_all(&keydir, &owner)?;
    chmod(&key, 0o600)?;
    chmod(&keydir.join("id_ed25519.pub"), 0o644)?;
    let pub_line = read_or_empty(&keydir.join("id_ed25519.pub"))
        .trim()
        .to_string();

    // ---- the project token ----
    let old: Vec<(String, String)> = parse_env(&read_or_empty(env_file));
    let get = |k: &str| {
        old.iter()
            .find(|(kk, _)| kk == k)
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
    };
    let mut token = get("SEKIMORE_TOKEN");
    let mut token_expires = get("SEKIMORE_TOKEN_EXPIRES");
    let mut repo = get("SEKIMORE_REPO");
    let mut git_domain = get("SEKIMORE_GIT_DOMAIN");
    let mut git_domains = get("SEKIMORE_GIT_DOMAINS")
        .map(|v| parse_domains(&v))
        .unwrap_or_default();
    let mut sig_sock = get("SEKIMORE_SIGNING_SOCK");
    let mut sig_fp = get("SEKIMORE_SIGNING_KEY");
    let mut sig_mode = get("SEKIMORE_SIGNING_MODE");
    // #859: why the gateway offers no key, when it knows (a per-person value with no value)
    let mut sig_problem: Option<String> = None;
    match &token {
        Some(t) if token_valid(&endpoint, t).await => {
            println!("[agent] relay: existing project token is still valid, keeping it");
        }
        _ => {
            token = None;
            if s.bootstrap_manual {
                println!(
                    "[agent] relay: bootstrap is manual; the operator must put SEKIMORE_TOKEN into {}",
                    env_file.display()
                );
            } else {
                match bootstrap(&endpoint, &pub_line).await {
                    Some(r) if r.token.as_deref().is_some_and(|t| !t.is_empty()) => {
                        println!("[agent] relay: registered the disposable key and received a project token");
                        token = r.token.clone();
                        token_expires = r.token_expires.clone();
                        if repo.is_none() {
                            repo = r.repos.first().cloned();
                        }
                        if let Some(d) = r.git_domain.clone().filter(|d| !d.is_empty()) {
                            git_domain = Some(d);
                        }
                        if !r.git_domains.is_empty() {
                            git_domains = r
                                .git_domains
                                .iter()
                                .map(|g| Upstream {
                                    domain: g.domain.clone(),
                                    port: g.ssh_port,
                                })
                                .collect();
                        }
                        // assigned unconditionally: a gateway that stopped offering a signing key
                        // clears the cached socket instead of leaving dev pointed at it
                        sig_sock = r
                            .signing
                            .as_ref()
                            .map(|b| b.socket.clone())
                            .filter(|v| !v.is_empty());
                        sig_fp = r
                            .signing
                            .as_ref()
                            .map(|b| b.fingerprint.clone())
                            .filter(|v| !v.is_empty());
                        // #756: a gateway that offers no key still says what the project asks
                        sig_mode = r
                            .signing
                            .as_ref()
                            .map(|b| b.mode.clone())
                            .or_else(|| r.signing_mode.clone())
                            .filter(|v| !v.is_empty());
                        sig_problem = r.signing_problem.clone().filter(|v| !v.is_empty());
                    }
                    other => {
                        let why = other
                            .and_then(|r| r.error)
                            .unwrap_or_else(|| "no answer".to_string());
                        println!("[agent] relay: WARNING: bootstrap did not return a token: {why}");
                        println!("[agent] relay:   the operator can register the key and issue a token on the gateway:");
                        println!("[agent] relay:     sekimore-relay add-key \"{pub_line}\" && sekimore-relay token");
                    }
                }
            }
        }
    }
    let git_domain = git_domain
        .or_else(|| s.git_domain.clone())
        .unwrap_or_else(|| "github.com".to_string());
    let git_domains = with_default_first(git_domains, &git_domain, s.ssh_port);

    // #339: tell the gateway which uid the dev user has, every start, so the signing socket can
    // belong to it — Dev Containers gives the user the host's uid on Linux, and a socket made for
    // 1000 would shut a 501 out. A gateway that predates this answers 404, and nothing changes.
    // #881: asked whatever the last start was told, and answered with the signing key as it is
    // now — a start that kept its token would otherwise go on with the socket and fingerprint an
    // earlier one saved, and blame ssh-add for a key the gateway cannot read (a store locked, a
    // `{name}` unset). What it says replaces what `/bootstrap` or the env file said.
    let mut sig_state: Option<String> = None;
    if let Some(t) = &token {
        if let Some(r) = signing_owner(&endpoint, t, owner.uid, sig_sock.is_some()).await {
            let block = r.signing.as_ref();
            sig_sock = block
                .map(|b| b.socket.clone())
                .or(r.socket.clone())
                .filter(|v| !v.is_empty());
            sig_fp = block
                .map(|b| b.fingerprint.clone())
                .or(r.fingerprint.clone())
                .filter(|v| !v.is_empty());
            sig_mode = Some(r.mode.clone()).filter(|v| !v.is_empty()).or(sig_mode);
            sig_problem = r.problem.clone();
            sig_state = Some(r.state);
        }
    }
    // ---- the signing key (#59) ----
    let signing = match &sig_sock {
        Some(sock) if Path::new(sock).exists() && is_socket(sock) => {
            match agent_keys(&s.ssh_add, sock) {
                Some(listed) => {
                    let public = listed.lines().next().unwrap_or("").to_string();
                    let f = keydir.join("signing.pub");
                    std::fs::write(&f, format!("{public}\n"))?;
                    chmod(&f, 0o644)?;
                    chown(&f, &owner)?;
                    Signing::Gateway {
                        socket: sock.clone(),
                        public,
                    }
                }
                None => {
                    println!(
                        "[agent] relay: WARNING: the gateway's signing socket holds no key{}.",
                        sig_fp
                            .as_ref()
                            .map(|f| format!(" ({f})"))
                            .unwrap_or_default()
                    );
                    println!("[agent] relay:   The operator has to ssh-add it on the host. Commits will NOT be signed.");
                    Signing::None
                }
            }
        }
        Some(sock) => {
            println!("[agent] relay: WARNING: the gateway named a signing socket ({sock}) that is not in this container.");
            println!("[agent] relay:   Mount the shared volume into the dev service (docker-compose.relay.yml). Commits will NOT be signed.");
            Signing::None
        }
        None => {
            // #756: commits are signed with the operator's key on the host or not at all; this
            // container never makes a key of its own
            println!("[agent] relay: WARNING: the gateway offers no signing key. Commits will NOT be signed.");
            match &sig_problem {
                // #859: the key is configured as a per-person value that has none yet. #881:
                // locked, unset or malformed, each in its own words; this setup asks again on
                // every run, so sgw refresh picks the key up. One before #881 learns it only from
                // /bootstrap, which a start that keeps its token does not ask
                Some(why) => {
                    println!("[agent] relay:   {why}.");
                    match sig_state.as_deref() {
                        // the store answered with something no command here fixes
                        Some("unreadable") => println!(
                            "[agent] relay:   The gateway's log says why, on the host: sgw logs."
                        ),
                        Some(_) => println!("[agent] relay:   Then, on the host: sgw refresh."),
                        None => println!("[agent] relay:   Then Rebuild Container."),
                    }
                }
                None => println!("[agent] relay:   On the host: set relay.signing_key in config.yml, ssh-add that key, sgw recreate, then Rebuild Container."),
            }
            Signing::None
        }
    };
    // #756: dev signs with no key of its own. The private half of one an earlier setup generated
    // goes; its .pub stays, with allowed_signers, to verify the commits it signed
    let generated = keydir.join("signing_ed25519");
    if std::fs::symlink_metadata(&generated).is_ok() {
        match std::fs::remove_file(&generated) {
            Ok(()) => println!(
                "[agent] relay: NOTE: deleted {}, a signing key an earlier sgw-agent setup generated. Its .pub stays, to verify the commits it signed.",
                generated.display()
            ),
            Err(e) => println!(
                "[agent] relay: WARNING: could not delete {}, a signing key an earlier sgw-agent setup generated: {e}",
                generated.display()
            ),
        }
    }

    // ---- the env file ----
    let mut text = String::from("# generated by sgw-agent setup — re-run the setup to refresh\n");
    text.push_str(&format!("SEKIMORE_IP={gw}\nSEKIMORE_ENDPOINT={endpoint}\n"));
    text.push_str(&format!("SEKIMORE_GIT_DOMAIN={git_domain}\n"));
    text.push_str(&format!(
        "SEKIMORE_GIT_DOMAINS={}\n",
        domains_string(&git_domains)
    ));
    if let Some(r) = &repo {
        text.push_str(&format!("SEKIMORE_REPO={r}\n"));
    }
    if let Some(t) = &token {
        text.push_str(&format!("SEKIMORE_TOKEN={t}\n"));
        if let Some(e) = &token_expires {
            text.push_str(&format!("SEKIMORE_TOKEN_EXPIRES={e}\n"));
        }
    }
    text.push_str(&format!(
        "SEKIMORE_AGENT_KEY={}\n",
        keydir.join("id_ed25519.pub").display()
    ));
    // #330: where the relays are saved, beside this file
    let relays_file = env_file
        .parent()
        .unwrap_or(Path::new("/etc/sekimore-agent"))
        .join("relays.json");
    text.push_str(&format!("SEKIMORE_RELAYS_FILE={}\n", relays_file.display()));
    if let Some(sock) = &sig_sock {
        text.push_str(&format!("SEKIMORE_SIGNING_SOCK={sock}\n"));
        if let Some(f) = &sig_fp {
            text.push_str(&format!("SEKIMORE_SIGNING_KEY={f}\n"));
        }
    }
    if let Some(m) = &sig_mode {
        text.push_str(&format!("SEKIMORE_SIGNING_MODE={m}\n"));
    }
    if let Signing::Gateway { socket, .. } = &signing {
        // not an authentication path: the socket refuses everything that is not an SSHSIG blob
        text.push_str(&format!("SSH_AUTH_SOCK={socket}\n"));
    }
    write_atomic(env_file, &text, 0o600)?;
    chown(env_file, &owner)?;

    // ---- known_hosts ----
    let kh = home.join(".ssh/known_hosts");
    let mut khtext = read_or_empty(&kh);
    let mut drop: Vec<String> = vec![gw.to_string()];
    for u in &git_domains {
        drop.push(u.domain.clone());
        if u.port != 22 {
            drop.push(format!("[{}]:{}", u.domain, u.port));
            drop.push(format!("[{gw}]:{}", u.port));
        }
    }
    khtext = known_hosts_without(&khtext, &drop);
    let mut gateway_version: Option<String> = None;
    for u in &git_domains {
        let mut scan = String::new();
        for i in 0..3 {
            if i > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let out = Command::new(&s.ssh_keyscan)
                .args(["-T", "3", "-p", &u.port.to_string(), &gw.to_string()])
                .output();
            if let Some(o) = out.ok().filter(|o| o.status.success()) {
                let out = String::from_utf8_lossy(&o.stdout);
                if !out.trim().is_empty() {
                    if gateway_version.is_none() {
                        gateway_version = banner_version(&out)
                            .or_else(|| banner_version(&String::from_utf8_lossy(&o.stderr)));
                    }
                    scan = out.into_owned();
                    break;
                }
            }
        }
        if scan.trim().is_empty() {
            bail!(
                "relay on {gw}:{} (for {}) did not answer ssh-keyscan",
                u.port,
                u.domain
            );
        }
        let hostnames = if u.port == 22 {
            format!("{},{gw}", u.domain)
        } else {
            format!("[{}]:{},[{gw}]:{}", u.domain, u.port, u.port)
        };
        khtext.push_str(&known_hosts_lines(&scan, &hostnames));
    }
    std::fs::write(&kh, khtext).context("write known_hosts")?;
    if let Some(line) = gateway_version
        .as_deref()
        .and_then(|v| version_notice(v, env!("CARGO_PKG_VERSION")))
    {
        println!("{line}");
    }
    chown(&kh, &owner)?;
    chmod(&kh, 0o644)?;

    // ---- ~/.ssh/config ----
    let cfg = home.join(".ssh/config");
    let block = ssh_config_block(&git_domains, &key);
    write_atomic(
        &cfg,
        &SSH_CONFIG_MARK.replace(&read_or_empty(&cfg), &block),
        0o600,
    )?;
    chown(&cfg, &owner)?;

    // ---- git: sign with the key the gateway offers, or not at all ----
    let gitdir = home.join(".config/git");
    ensure_dir(&gitdir, 0o755)?;
    if home.join(".config").is_dir() {
        chown(&home.join(".config"), &owner)?;
    }
    chown(&gitdir, &owner)?;
    let signers = gitdir.join("allowed_signers");
    if !signers.is_file() {
        std::fs::write(&signers, "")?;
    }
    let (signkey, signing_pub): (Option<PathBuf>, Option<String>) = match &signing {
        Signing::Gateway { public, .. } => (Some(keydir.join("signing.pub")), Some(public.clone())),
        Signing::None => (None, None),
    };
    let gitconfig = env_file
        .parent()
        .unwrap_or(Path::new("/etc/sekimore-agent"))
        .join("gitconfig");
    git_signing(&owner, &gitconfig, signkey.as_deref())?;
    if let Some(p) = &signing_pub {
        let sigpub: String = p.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
        let principal = std::env::var("GIT_COMMITTER_EMAIL")
            .or_else(|_| std::env::var("GIT_AUTHOR_EMAIL"))
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "*".to_string());
        let cur = read_or_empty(&signers);
        if !cur.contains(&sigpub) {
            std::fs::write(
                &signers,
                format!("{cur}{principal} namespaces=\"git\" {sigpub}\n"),
            )?;
        }
    }
    chown(&signers, &owner)?;

    // ---- the agent guide where each tool reads it ----
    let required = sig_mode.as_deref() == Some("required");
    // #330: the relays, for the CLI's commands and for the guide below
    let relays = match &token {
        Some(t) => save_relays(&endpoint, t, &relays_file, &owner).await,
        None => Default::default(),
    };
    let sidecar_guides = crate::cli::agent::sidecars::guides(&relays);
    if let Err(e) = super::instructions::write(
        &owner,
        &s.instructions,
        s.guide_lang.as_deref(),
        required,
        &sidecar_guides,
    ) {
        println!("[agent] relay: WARNING: could not write agent instructions: {e:#}");
    }

    println!(
        "[agent] relay: ready — git via {} → {gw}, API {endpoint}, env {} {}",
        domains_string(&git_domains),
        env_file.display(),
        if token.is_some() {
            "(token issued)"
        } else {
            "(NO token)"
        }
    );
    if required && signing_pub.is_none() {
        println!("[agent] relay: ERROR: this project is signing: required and there is no key to sign with.");
        println!("[agent] relay:   Every push to a branch will be refused until the operator fixes the signing key above.");
    }
    match &signing {
        Signing::Gateway { socket, public } => {
            println!(
                "[agent] relay: commits are signed through the gateway's filtered agent ({socket})"
            );
            println!("[agent] relay:   {public}");
        }
        Signing::None => println!(
            "[agent] relay: commits are NOT signed (commit.gpgsign false); see the warning above"
        ),
    }
    Ok(Some(Outcome {
        git_domains: domains_string(&git_domains),
        token: token.is_some(),
        signing,
        sig_mode: sig_mode.unwrap_or_default(),
    }))
}

fn is_socket(path: &str) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path)
        .map(|m| m.file_type().is_socket())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_round_trip_and_the_default_goes_first() {
        let v = parse_domains("github.com:22,ghe.example.com:2222");
        assert_eq!(
            v[1],
            Upstream {
                domain: "ghe.example.com".into(),
                port: 2222
            }
        );
        assert_eq!(domains_string(&v), "github.com:22,ghe.example.com:2222");
        assert_eq!(parse_domains("github.com")[0].port, 22);
        let v = with_default_first(parse_domains("ghe.example.com:2222"), "github.com", 22);
        assert_eq!(domains_string(&v), "github.com:22,ghe.example.com:2222");
        assert_eq!(
            domains_string(&with_default_first(vec![], "github.com", 22)),
            "github.com:22"
        );
    }

    /// #521: the version comes off the relay's banner in keyscan's output, and nothing else
    #[test]
    fn the_gateways_version_is_read_off_the_ssh_banner_and_nothing_else() {
        let stderr = "# 10.0.0.2:22 SSH-2.0-sekimore-relay_0.3.0-alpha.7\n# 10.0.0.2:22 SSH-2.0-sekimore-relay_0.3.0-alpha.7\n";
        assert_eq!(banner_version(stderr).as_deref(), Some("0.3.0-alpha.7"));
        assert_eq!(
            banner_version("# 10.0.0.2:22 SSH-2.0-sekimore-relay_0.2.85\r\n").as_deref(),
            Some("0.2.85")
        );
        assert_eq!(
            banner_version("# 10.0.0.2:22 SSH-2.0-sekimore-relay_0.3.0-beta.1\n").as_deref(),
            Some("0.3.0-beta.1")
        );
        // no version, another server, or something that is not a version: nothing
        for bad in [
            "",
            "# 10.0.0.2:22 SSH-2.0-sekimore-relay\n",
            "# 10.0.0.2:22 SSH-2.0-OpenSSH_9.6\n",
            "# 10.0.0.2:22 SSH-2.0-sekimore-relay_latest\n",
            "# 10.0.0.2:22 SSH-2.0-sekimore-relay_0.3.0;rm -rf /\n",
            "# 10.0.0.2:22 SSH-2.0-sekimore-relay_0.3.0-\x1b[31mred\n",
            "# 10.0.0.2:22 SSH-2.0-sekimore-relay_1.2\n",
        ] {
            assert_eq!(banner_version(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_version_notice_names_the_fix_for_each_direction() {
        assert_eq!(version_notice("0.3.0-alpha.8", "0.3.0-alpha.8"), None);
        assert_eq!(
            version_notice("0.3.0-alpha.7", "0.3.0-alpha.8").as_deref(),
            Some("[agent] WARNING: the gateway runs 0.3.0-alpha.7, this dev container 0.3.0-alpha.8: Rebuild Container moves only dev. On the host: sgw recreate, then sgw verify")
        );
        assert_eq!(
            version_notice("0.2.85", "0.3.0-alpha.8").as_deref(),
            Some("[agent] WARNING: the gateway runs 0.2.85, this dev container 0.3.0-alpha.8: Rebuild Container moves only dev. On the host: sgw recreate, then sgw verify")
        );
        assert_eq!(
            version_notice("0.3.0", "0.3.0-alpha.8").as_deref(),
            Some("[agent] WARNING: the gateway runs 0.3.0, this dev container 0.3.0-alpha.8: dev was not rebuilt, or the project pins differ. On the host: sgw verify")
        );
    }

    #[test]
    fn known_hosts_entries_are_replaced_by_name_and_keyscan_lines_renamed() {
        let kh = "github.com,10.0.0.2 ssh-ed25519 AAAA1\n# comment\nother.example ssh-ed25519 AAAA2\n[ghe.example.com]:2222,[10.0.0.2]:2222 ssh-ed25519 AAAA3\n";
        let out = known_hosts_without(
            kh,
            &[
                "10.0.0.2".into(),
                "github.com".into(),
                "[ghe.example.com]:2222".into(),
            ],
        );
        assert_eq!(out, "# comment\nother.example ssh-ed25519 AAAA2\n");
        let scan = "# 10.0.0.2:22 SSH-2.0-sekimore-relay\n10.0.0.2 ssh-ed25519 AAAAKEY comment\n";
        assert_eq!(
            known_hosts_lines(scan, "github.com,10.0.0.2"),
            "github.com,10.0.0.2 ssh-ed25519 AAAAKEY comment\n"
        );
    }

    #[test]
    fn the_root_owned_gitconfig_turns_signing_off_without_a_key() {
        let on = signing_gitconfig(
            Path::new("/h/.config/git/allowed_signers"),
            Some(Path::new("/k/signing.pub")),
        );
        assert!(
            on.contains("\tsigningkey = /k/signing.pub\n") && on.contains("\tgpgsign = true\n"),
            "{on}"
        );
        let off = signing_gitconfig(Path::new("/h/.config/git/allowed_signers"), None);
        assert!(
            off.contains("[user]\n\tsigningkey = \n")
                && off.contains("[commit]\n\tgpgsign = false\n"),
            "{off}"
        );
    }
}
