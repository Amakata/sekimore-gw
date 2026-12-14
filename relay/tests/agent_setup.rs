//! `sgw-agent setup` end to end (#257): as a process, against the real API server, a fake Web UI
//! for `/api/proxy-env`, a fake `ssh-keyscan`, a temporary HOME and env-file directory. Run
//! twice: the second run keeps the token and changes nothing.
mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use common::*;
use sekimore_relay::config::BootstrapMode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The Web UI's `/api/proxy-env`, answering with or without a proxy as the flag says.
async fn fake_webui(configured: Arc<AtomicBool>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            let c = configured.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = if c.load(Ordering::SeqCst) {
                    r#"{"configured":true,"port":3128,"no_proxy":["api.github.com","localhost"],"direct_egress":"deny"}"#
                } else {
                    r#"{"configured":false,"port":0,"no_proxy":[],"direct_egress":"allow"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

struct Bench {
    dir: tempfile::TempDir,
    home: PathBuf,
    env_file: PathBuf,
    root: PathBuf,
    keyscan: PathBuf,
    /// #742: where the gateway's sgw-agent is installed
    bin: PathBuf,
}

fn bench() -> Bench {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let root = dir.path().join("root");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::write(root.join("etc/environment"), "PATH=/usr/bin\n").unwrap();
    let keyscan = dir.path().join("ssh-keyscan");
    std::fs::write(
        &keyscan,
        "#!/usr/bin/env bash\nhost=\"${@: -1}\"\necho \"# $host:22 SSH-2.0-sekimore-relay\"\necho \"$host ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\"\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&keyscan, std::fs::Permissions::from_mode(0o755)).unwrap();
    Bench {
        env_file: dir.path().join("etc/env"),
        bin: dir.path().join("opt/bin"),
        dir,
        home,
        root,
        keyscan,
    }
}

async fn setup(b: &Bench, api_port: u16, webui_port: u16) -> (i32, String, String) {
    setup_with(b, api_port, webui_port, &[]).await
}

/// As `setup`, with more of the environment a project's .env and compose hand dev.
async fn setup_with(
    b: &Bench,
    api_port: u16,
    webui_port: u16,
    extra: &[(&str, &str)],
) -> (i32, String, String) {
    let me = sekimore_relay::agent_setup::files::current_user().unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_sgw-agent"));
    for k in [
        "SEKIMORE_TOKEN",
        "SEKIMORE_TOKEN_EXPIRES",
        "SEKIMORE_ENDPOINT",
        "SEKIMORE_REPO",
        "SEKIMORE_IP",
        "SEKIMORE_KEY_DIR",
        "SEKIMORE_BOOTSTRAP",
        "SEKIMORE_GIT_DOMAIN",
        "SEKIMORE_AGENT_INSTRUCTIONS",
        "SEKIMORE_SIGNING_KEY_COMMENT",
        "GIT_AUTHOR_EMAIL",
    ] {
        c.env_remove(k);
    }
    c.env("HOME", &b.home)
        .env("SEKIMORE_LANG", "en")
        .env("SEKIMORE_AGENT_USER", &me.name)
        .env("SEKIMORE_AGENT_HOME", &b.home)
        .env("SEKIMORE_AGENT_ENV_FILE", &b.env_file)
        .env("SEKIMORE_PROXY_ENV_ROOT", &b.root)
        .env("SEKIMORE_RELAY_API_PORT", api_port.to_string())
        .env("SEKIMORE_WEBUI_PORT", webui_port.to_string())
        .env("SEKIMORE_SSH_KEYSCAN", &b.keyscan)
        .env("SEKIMORE_PROJECT", "case-a")
        .env("SEKIMORE_ALLOW_CREDENTIAL_HELPER", "1")
        .env("SEKIMORE_AGENT_BIN_DIR", &b.bin)
        .env("SEKIMORE_TEST_AGENT_SIGNING_KEYS", test_key_b64())
        .env_remove("SGW_AGENT_SETUP_HANDED_OVER")
        .env("GIT_COMMITTER_EMAIL", "agent@example.invalid")
        .args(["setup", "--gateway", "127.0.0.1"]);
    for (k, v) in extra {
        c.env(k, v);
    }
    let out = tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// #756: what setup says when the gateway names no signing socket.
const NO_KEY_WARNING: &str = "[agent] relay: WARNING: the gateway offers no signing key. Commits will NOT be signed.\n[agent] relay:   On the host: set relay.signing_key in config.yml, ssh-add that key, sgw recreate, then Rebuild Container.\n";

/// What git in dev would use: every config file, includes followed. Empty when unset.
fn git_get(home: &Path, key: &str) -> String {
    let o = Command::new("git")
        .args(["config", "--get", key])
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_CONFIG_GLOBAL")
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn text(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_writes_everything_and_a_second_run_changes_nothing() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let configured = Arc::new(AtomicBool::new(true));
    let webui = fake_webui(configured.clone()).await;
    let b = bench();

    // #287: the skill under its former name, as 0.2.53 wrote it, goes away with the rename
    let old_skill = b.home.join(".claude/skills/sekimore-relay");
    std::fs::create_dir_all(&old_skill).unwrap();
    std::fs::write(
        old_skill.join("SKILL.md"),
        "---\nname: sekimore-relay\ndescription: old\n---\n",
    )
    .unwrap();

    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains("registered the disposable key and received a project token"),
        "{out}"
    );
    assert!(
        out.contains("[agent] relay: ready — git via github.com:22 → 127.0.0.1"),
        "{out}"
    );
    // #756: no signing key from the gateway, so none at all, and the host-side fix is named
    assert!(out.contains(NO_KEY_WARNING), "{out}");
    assert!(
        out.contains("[agent] relay: commits are NOT signed (commit.gpgsign false)"),
        "{out}"
    );
    assert!(!out.contains("NOTE: deleted"), "{out}");

    // the env file, the way agent-setup.sh wrote it
    let env = text(&b.env_file);
    assert_eq!(mode(&b.env_file), 0o600);
    for needle in [
        "SEKIMORE_IP=127.0.0.1\n",
        &format!("SEKIMORE_ENDPOINT=http://127.0.0.1:{}\n", f.addr.port()),
        "SEKIMORE_GIT_DOMAIN=github.com\n",
        "SEKIMORE_GIT_DOMAINS=github.com:22\n",
        "SEKIMORE_REPO=LibOrg/awesome-lib\n",
        "SEKIMORE_TOKEN=skm_",
        "SEKIMORE_TOKEN_EXPIRES=",
        &format!(
            "SEKIMORE_AGENT_KEY={}/.ssh/sekimore/id_ed25519.pub\n",
            b.home.display()
        ),
    ] {
        assert!(env.contains(needle), "{needle:?} missing in {env}");
    }
    assert!(
        !env.contains("SSH_AUTH_SOCK="),
        "no gateway socket, so none exported: {env}"
    );
    // #330: the relays, saved beside the env file for the CLI, and the env file says where
    let relays = b.dir.path().join("etc/relays.json");
    assert!(
        env.contains(&format!("SEKIMORE_RELAYS_FILE={}\n", relays.display())),
        "{env}"
    );
    let saved: sekimore_relay::forge::command::RelayList =
        serde_json::from_str(&text(&relays)).unwrap();
    assert_eq!(saved.relays[0].name, "github");
    assert!(saved.relays[0].available);

    // the keys
    let keydir = b.home.join(".ssh/sekimore");
    assert_eq!(mode(&keydir.join("id_ed25519")), 0o600);
    assert_eq!(mode(&keydir.join("id_ed25519.pub")), 0o644);
    assert!(
        !keydir.join("signing_ed25519").exists(),
        "no key is made here"
    );
    assert!(!keydir.join("signing.pub").exists());

    // known_hosts and ~/.ssh/config
    let kh = text(&b.home.join(".ssh/known_hosts"));
    assert!(
        kh.contains("github.com,127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKE"),
        "{kh}"
    );
    let cfg = text(&b.home.join(".ssh/config"));
    assert_eq!(mode(&b.home.join(".ssh/config")), 0o600);
    assert!(
        cfg.contains("# >>> sekimore-relay >>>\nHost github.com\n  User git\n  Port 22\n"),
        "{cfg}"
    );
    assert!(
        cfg.contains(&format!(
            "IdentityFile {}\n",
            keydir.join("id_ed25519").display()
        )),
        "{cfg}"
    );

    // signing off, from a file ~/.gitconfig includes last (#145)
    let gitconfig = text(&b.dir.path().join("etc/gitconfig"));
    assert!(
        gitconfig.contains("[user]\n\tsigningkey = \n"),
        "{gitconfig}"
    );
    assert!(gitconfig.contains("gpgsign = false"), "{gitconfig}");
    let global = text(&b.home.join(".gitconfig"));
    assert!(
        global.trim_end().ends_with(&format!(
            "[include]\n\tpath = {}",
            b.dir.path().join("etc/gitconfig").display()
        )),
        "{global}"
    );
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "false");
    assert_eq!(git_get(&b.home, "user.signingkey"), "");
    assert_eq!(text(&b.home.join(".config/git/allowed_signers")), "");

    // the guide for Claude Code and Codex
    let skill = text(&b.home.join(".claude/skills/sgw-agent/SKILL.md"));
    assert!(
        skill.starts_with("---\nname: sgw-agent\n") && skill.contains("sgw-agent whoami"),
        "{skill}"
    );
    assert!(
        !old_skill.exists(),
        "the skill under its former name is removed (#287)"
    );
    assert!(
        out.contains("removed the skill under its former name"),
        "{out}"
    );
    assert!(
        !skill.contains("Signing is required here"),
        "not a signing: required project"
    );
    let agents = text(&b.home.join(".codex/AGENTS.md"));
    assert!(
        agents.contains("<!-- >>> sekimore-relay >>> -->") && agents.contains("`sgw-agent guide`"),
        "{agents}"
    );

    // the proxy environment, from the Web UI's answer
    let profile = text(&b.root.join("etc/profile.d/sekimore-proxy.sh"));
    assert!(
        profile.contains("export HTTP_PROXY=\"http://127.0.0.1:3128\""),
        "{profile}"
    );
    assert!(text(&b.root.join("etc/environment")).contains("NO_PROXY=\"api.github.com,localhost\""));

    // the token in the env file is one the relay accepts: sgw-agent whoami runs with it
    let mut w = Command::new(env!("CARGO_BIN_EXE_sgw-agent"));
    w.env_remove("SEKIMORE_TOKEN")
        .env_remove("SEKIMORE_REPO")
        .env("SEKIMORE_AGENT_ENV_FILE", &b.env_file)
        .env("SEKIMORE_LANG", "en")
        .arg("whoami");
    let who = tokio::task::spawn_blocking(move || w.output().unwrap())
        .await
        .unwrap();
    assert!(
        who.status.success(),
        "{}",
        String::from_utf8_lossy(&who.stderr)
    );

    // ---- the second run: nothing changes, the token is kept, the proxy is gone ----
    // #287: a directory under the former name that is not ours, or holds more, is left alone
    std::fs::create_dir_all(&old_skill).unwrap();
    std::fs::write(
        old_skill.join("SKILL.md"),
        "---\nname: sekimore-relay\n---\n",
    )
    .unwrap();
    std::fs::write(old_skill.join("notes.md"), "mine\n").unwrap();
    configured.store(false, Ordering::SeqCst);
    let before = [
        text(&b.env_file),
        cfg.clone(),
        kh.clone(),
        gitconfig.clone(),
        agents.clone(),
        text(&keydir.join("id_ed25519.pub")),
    ];
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains("existing project token is still valid, keeping it"),
        "{out}"
    );
    let after = [
        text(&b.env_file),
        text(&b.home.join(".ssh/config")),
        text(&b.home.join(".ssh/known_hosts")),
        text(&b.dir.path().join("etc/gitconfig")),
        text(&b.home.join(".codex/AGENTS.md")),
        text(&keydir.join("id_ed25519.pub")),
    ];
    assert_eq!(before, after, "a second run must change nothing");
    assert!(
        old_skill.join("notes.md").is_file(),
        "a directory with a person's file in it is not deleted for a rename (#287)"
    );
    assert!(out.contains("left alone"), "{out}");
    let global = text(&b.home.join(".gitconfig"));
    assert_eq!(
        global.matches("[include]").count(),
        1,
        "the include is there once: {global}"
    );
    assert_eq!(text(&b.home.join(".config/git/allowed_signers")), "");
    assert!(!keydir.join("signing_ed25519").exists());
    assert!(
        !b.root.join("etc/profile.d/sekimore-proxy.sh").exists(),
        "no proxy any more"
    );
    assert_eq!(text(&b.root.join("etc/environment")), "PATH=/usr/bin\n");
}

/// #521: a gateway on another version than this dev container is named in one line, with the
/// command; one on the same version, or one whose banner carries no version, says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_of_another_version_is_named_with_the_command() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let webui = fake_webui(Arc::new(AtomicBool::new(true))).await;
    let own = env!("CARGO_PKG_VERSION");
    // the banner as OpenSSH 9 prints it (stderr) and as OpenSSH 10 does (stdout)
    for (banner, to, expected) in [
        ("SSH-2.0-sekimore-relay_0.2.85", ">&2", true),
        ("SSH-2.0-sekimore-relay_0.2.85", "", true),
        (
            &format!("SSH-2.0-sekimore-relay_{own}") as &str,
            ">&2",
            false,
        ),
        ("SSH-2.0-sekimore-relay", "", false),
    ] {
        let b = bench();
        std::fs::write(
            &b.keyscan,
            format!("#!/usr/bin/env bash\nhost=\"${{@: -1}}\"\necho \"# $host:22 {banner}\" {to}\necho \"$host ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\"\n"),
        )
        .unwrap();
        let (code, out, err) = setup(&b, f.addr.port(), webui).await;
        assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
        let lines: Vec<&str> = out
            .lines()
            .filter(|l| l.contains("the gateway runs"))
            .collect();
        if expected {
            assert_eq!(
                lines,
                [format!("[agent] WARNING: the gateway runs 0.2.85, this dev container {own}: Rebuild Container moves only dev. On the host: sgw recreate, then sgw verify")],
                "{out}"
            );
        } else {
            assert!(lines.is_empty(), "{banner}: {out}");
            assert!(!out.contains("the gateway runs"), "{banner}: {out}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_relay_setup_still_writes_the_proxy_environment_and_exits_zero() {
    let configured = Arc::new(AtomicBool::new(true));
    let webui = fake_webui(configured).await;
    let b = bench();
    // a port nothing listens on: no relay
    let (code, out, _) = setup(&b, 1, webui).await;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("no relay on 127.0.0.1:1, skipping"), "{out}");
    assert!(b.root.join("etc/profile.d/sekimore-proxy.sh").exists());
    assert!(!b.env_file.exists());
}

/// #320: the env file the last run wrote names the gateway (`SEKIMORE_IP`), and sgw-agent loads
/// that file into its environment before parsing. Taking it as `--gateway` skipped
/// /etc/resolv.conf on every start after the first, so a restarted dev kept Docker's 127.0.0.11.
/// Without the flag, setup goes to the scan, which needs root: a non-root run stops there.
#[test]
fn the_env_files_sekimore_ip_is_not_taken_as_the_gateway() {
    if sekimore_relay::agent_setup::files::is_root() {
        eprintln!("skipped: as root this would scan and write /etc/resolv.conf");
        return;
    }
    let b = bench();
    std::fs::create_dir_all(b.env_file.parent().unwrap()).unwrap();
    std::fs::write(&b.env_file, "SEKIMORE_IP=127.0.0.1\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sgw-agent"))
        .env_remove("SEKIMORE_ENV_OVERRIDE")
        .env("SEKIMORE_IP", "127.0.0.1")
        .env("SEKIMORE_AGENT_ENV_FILE", &b.env_file)
        .env("HOME", &b.home)
        .env("SEKIMORE_LANG", "en")
        .arg("setup")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(
        out.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("setup has to run as root"),
        "went past the scan with a gateway it was never given: {stdout}\n{stderr}"
    );
}

/// #742: what the fake gateway serves at `/api/agent` and `/api/agent/sgw-agent`; `None`, a 404
/// for both, as a gateway before #742 answers.
type Answer = Option<(String, Vec<u8>)>;
type Served = Arc<std::sync::Mutex<Answer>>;

/// The Web UI routed by path: `/api/proxy-env` (no proxy) and the two agent routes.
async fn fake_gateway(served: Served) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(serve_on(l, served));
    port
}

async fn serve_on(l: tokio::net::TcpListener, served: Served) {
    {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            let served = served.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                let agent = served.lock().unwrap().clone();
                let (status, body): (&str, Vec<u8>) = match (path.as_str(), agent) {
                    ("/api/proxy-env", _) => (
                        "200 OK",
                        br#"{"configured":false,"port":0,"no_proxy":[],"direct_egress":"allow"}"#
                            .to_vec(),
                    ),
                    ("/api/agent", Some((meta, _))) => ("200 OK", meta.into_bytes()),
                    ("/api/agent/sgw-agent", Some((_, bin))) => ("200 OK", bin),
                    _ => ("404 Not Found", b"not found".to_vec()),
                };
                let mut resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                resp.extend(body);
                let _ = s.write_all(&resp).await;
            });
        }
    }
}

/// A stand-in for the gateway's sgw-agent: `--version` says `says`, and `setup` leaves its
/// arguments and the hand-over mark in `$HOME/handed-over`, then exits with `code`.
fn fake_agent(says: &str, code: i32) -> Vec<u8> {
    format!(
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo \"sgw-agent {says}\"; exit 0; fi\necho \"$* $SGW_AGENT_SETUP_HANDED_OVER\" > \"$HOME/handed-over\"\nexit {code}\n"
    )
    .into_bytes()
}

/// #751: the release key of these tests; setup is told to trust it alone
/// (`SEKIMORE_TEST_AGENT_SIGNING_KEYS`, under test-hooks).
fn test_key() -> &'static ring::signature::Ed25519KeyPair {
    static KEY: std::sync::OnceLock<ring::signature::Ed25519KeyPair> = std::sync::OnceLock::new();
    KEY.get_or_init(another_key)
}

fn another_key() -> ring::signature::Ed25519KeyPair {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

fn test_key_b64() -> String {
    use base64::Engine;
    use ring::signature::KeyPair;
    base64::engine::general_purpose::STANDARD.encode(test_key().public_key())
}

/// `/api/agent` as a gateway from 0.3.2 on answers it: version, sha256, size, arch and the
/// release signature over the version, the arch and the sha256 (`scripts/sign-sgw-agent.sh`).
fn meta_signed_by(key: &ring::signature::Ed25519KeyPair, bin: &[u8], version: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    let sha = hex::encode(sha2::Sha256::digest(bin));
    let arch = std::env::consts::ARCH;
    let msg = format!(
        "sekimore-gw sgw-agent signature v1\nversion {version}\narch {arch}\nsha256 {sha}\n"
    );
    let sig = base64::engine::general_purpose::STANDARD.encode(key.sign(msg.as_bytes()));
    format!(
        r#"{{"version":"{version}","sha256":"{sha}","size":{},"arch":"{arch}","signature":"{sig}"}}"#,
        bin.len()
    )
}

fn meta_for(bin: &[u8], version: &str) -> String {
    meta_signed_by(test_key(), bin, version)
}

/// `/api/agent` as a gateway from 0.3.2-beta.5 and before answers it, and as an unsigned build
/// (local, preview) does: no `signature` field.
fn meta_unsigned(bin: &[u8], version: &str) -> String {
    use sha2::Digest;
    format!(
        r#"{{"version":"{version}","sha256":"{}","size":{},"arch":"{}"}}"#,
        hex::encode(sha2::Sha256::digest(bin)),
        bin.len(),
        std::env::consts::ARCH
    )
}

fn installed_version(b: &Bench) -> Option<String> {
    let out = Command::new(b.bin.join("sgw-agent"))
        .arg("--version")
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// #742: setup installs the gateway's sgw-agent ahead of the image's and hands the rest of the
/// setup to it; the next start finds it in place and downloads nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_installs_the_gateways_sgw_agent_and_hands_over_to_it() {
    let bin = fake_agent("9.9.9", 0);
    let served: Served = Arc::new(std::sync::Mutex::new(Some((meta_for(&bin, "9.9.9"), bin))));
    let webui = fake_gateway(served).await;
    let b = bench();
    // what an interrupted start left
    std::fs::create_dir_all(&b.bin).unwrap();
    std::fs::write(b.bin.join(".sgw-agent.new.999"), b"half").unwrap();
    let (code, out, err) = setup(&b, 1, webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    let own = env!("CARGO_PKG_VERSION");
    assert!(!b.bin.join(".sgw-agent.new.999").exists());
    // #521: the base's own version is still named, on this start and every one after
    let notice = format!("[agent] WARNING: the gateway runs 9.9.9, this dev container {own}");
    assert!(out.contains(&notice), "{out}");
    assert!(
        out.contains(&format!(
            "[agent] sgw-agent: installed the gateway's 9.9.9 ({}); this image has {own}",
            b.bin.join("sgw-agent").display()
        )),
        "{out}"
    );
    assert_eq!(installed_version(&b).as_deref(), Some("sgw-agent 9.9.9"));
    assert_eq!(mode(&b.bin.join("sgw-agent")), 0o755);
    assert_eq!(mode(&b.bin), 0o755);
    // the rest of the setup is the gateway's: its own setup ran, told not to fetch again
    assert_eq!(
        text(&b.home.join("handed-over")),
        "setup --gateway 127.0.0.1 1\n"
    );
    assert!(
        !out.contains("Setup complete"),
        "this image's setup went on: {out}"
    );

    std::fs::remove_file(b.home.join("handed-over")).unwrap();
    let (code, out, _) = setup(&b, 1, webui).await;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("the gateway's 9.9.9 is in place"), "{out}");
    assert!(out.contains(&notice), "{out}");
    assert!(b.home.join("handed-over").exists(), "{out}");
}

/// #742: what does not match what the gateway published is refused, an earlier install goes, and
/// this image's own setup runs to the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_corrupt_or_mismatched_sgw_agent_is_refused_and_the_images_own_is_kept() {
    let good = fake_agent("9.9.9", 0);
    let mut altered = good.clone();
    altered.extend(b"# altered\n");
    let wrong_arch = meta_for(&good, "9.9.9").replace(std::env::consts::ARCH, "sparc");
    let cases: Vec<(&str, Answer, &str)> = vec![
        (
            "altered in transit",
            Some((meta_for(&good, "9.9.9"), altered.clone())),
            "more than the",
        ),
        (
            "says another version",
            Some((
                meta_for(&fake_agent("9.9.8", 0), "9.9.9"),
                fake_agent("9.9.8", 0),
            )),
            "not sgw-agent 9.9.9",
        ),
        (
            "same length, other bytes",
            Some((meta_for(&good, "9.9.9"), fake_agent("9.9.7", 0))),
            "does not match the published",
        ),
        (
            "another arch",
            Some((wrong_arch, good.clone())),
            "is for sparc",
        ),
        ("an older gateway", None, "HTTP 404"),
        (
            "not the answer",
            Some(("{\"configured\":false}".into(), good.clone())),
            "not the answer expected",
        ),
    ];
    for (what, answer, why) in cases {
        let b = bench();
        // an install from an earlier start, which no longer matches the gateway
        std::fs::create_dir_all(&b.bin).unwrap();
        std::fs::write(b.bin.join("sgw-agent"), fake_agent("9.9.1", 0)).unwrap();
        let webui = fake_gateway(Arc::new(std::sync::Mutex::new(answer))).await;
        let (code, out, err) = setup(&b, 1, webui).await;
        assert_eq!(code, 0, "{what}: stdout: {out}\nstderr: {err}");
        let line = out
            .lines()
            .find(|l| l.starts_with("[agent] sgw-agent: keeping this image's"))
            .unwrap_or_else(|| panic!("{what}: {out}"));
        assert!(
            line.contains("and removed the one installed before"),
            "{what}: {line}"
        );
        assert!(line.contains(why), "{what}: {line}");
        assert!(!b.bin.join("sgw-agent").exists(), "{what}");
        assert!(!b.home.join("handed-over").exists(), "{what}: handed over");
        assert!(out.contains("[agent] Setup complete"), "{what}: {out}");
        let left: Vec<_> = std::fs::read_dir(&b.bin).unwrap().collect();
        assert!(left.is_empty(), "{what}: {left:?}");
    }
}

/// A stand-in for the gateway's sgw-agent that leaves a mark in `ran` whenever it is run at all
/// (`--version` included, which setup runs with an empty environment).
fn marking_agent(says: &str, ran: &Path) -> Vec<u8> {
    format!(
        "#!/bin/sh\necho \"$*\" >> '{}'\nif [ \"$1\" = --version ]; then echo \"sgw-agent {says}\"; exit 0; fi\nexit 0\n",
        ran.display()
    )
    .into_bytes()
}

/// #751: a signature that is missing, made with another key, or over other bytes is refused
/// before anything the gateway sent runs; an earlier install goes, and this image's setup runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsigned_or_badly_signed_sgw_agent_is_never_run() {
    use sha2::Digest;
    let probe = tempfile::tempdir().unwrap();
    let ran = probe.path().join("ran");
    let evil = marking_agent("9.9.9", &ran);
    let good = fake_agent("9.9.9", 0);
    // the signed meta of `good`, its hash and size swapped for `evil`'s
    let swapped = meta_for(&good, "9.9.9")
        .replace(
            &hex::encode(sha2::Sha256::digest(&good)),
            &hex::encode(sha2::Sha256::digest(&evil)),
        )
        .replace(
            &format!("\"size\":{}", good.len()),
            &format!("\"size\":{}", evil.len()),
        );
    let cases: Vec<(&str, Answer, &str)> = vec![
        (
            "unsigned: a gateway from before the signature, or a local or preview build",
            Some((meta_unsigned(&evil, "9.9.9"), evil.clone())),
            "the gateway's sgw-agent is not signed",
        ),
        (
            "signed with a key this image does not trust",
            Some((meta_signed_by(&another_key(), &evil, "9.9.9"), evil.clone())),
            "does not verify with any key this image trusts",
        ),
        (
            "a signed meta with the hash of other bytes",
            Some((swapped, evil.clone())),
            "does not verify with any key this image trusts",
        ),
        (
            "the signature of another version",
            Some((
                meta_for(&evil, "9.9.8").replace("\"9.9.8\"", "\"9.9.9\""),
                evil.clone(),
            )),
            "does not verify with any key this image trusts",
        ),
    ];
    for (what, answer, why) in cases {
        let b = bench();
        std::fs::create_dir_all(&b.bin).unwrap();
        std::fs::write(b.bin.join("sgw-agent"), fake_agent("9.9.1", 0)).unwrap();
        let webui = fake_gateway(Arc::new(std::sync::Mutex::new(answer))).await;
        let (code, out, err) = setup(&b, 1, webui).await;
        assert_eq!(code, 0, "{what}: stdout: {out}\nstderr: {err}");
        let line = out
            .lines()
            .find(|l| l.starts_with("[agent] sgw-agent: keeping this image's"))
            .unwrap_or_else(|| panic!("{what}: {out}"));
        assert!(line.contains(why), "{what}: {line}");
        assert!(
            line.contains("and removed the one installed before"),
            "{what}: {line}"
        );
        assert!(!ran.exists(), "{what}: the gateway's file was run");
        assert!(!b.bin.join("sgw-agent").exists(), "{what}");
        assert!(out.contains("[agent] Setup complete"), "{what}: {out}");
    }
}

/// #751: an install from an earlier start whose bytes the gateway still serves, but now unsigned
/// (the gateway was moved to an unsigned build), is not kept on the hash alone, nor run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_install_the_gateway_no_longer_signs_is_removed_without_running_it() {
    let probe = tempfile::tempdir().unwrap();
    let ran = probe.path().join("ran");
    let bin = marking_agent("9.9.9", &ran);
    let b = bench();
    std::fs::create_dir_all(&b.bin).unwrap();
    std::fs::write(b.bin.join("sgw-agent"), &bin).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        b.bin.join("sgw-agent"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let webui = fake_gateway(Arc::new(std::sync::Mutex::new(Some((
        meta_unsigned(&bin, "9.9.9"),
        bin,
    )))))
    .await;
    let (code, out, _) = setup(&b, 1, webui).await;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("is not signed"), "{out}");
    assert!(!ran.exists(), "the installed copy was run");
    assert!(!b.bin.join("sgw-agent").exists(), "{out}");
}

/// #751: any signed release verifies, an older one than this image's too: it is installed and
/// handed the setup, with a WARNING naming both versions on every start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_signed_sgw_agent_is_installed_with_a_warning() {
    let own = env!("CARGO_PKG_VERSION");
    let bin = fake_agent("0.2.85", 0);
    let webui = fake_gateway(Arc::new(std::sync::Mutex::new(Some((
        meta_for(&bin, "0.2.85"),
        bin,
    )))))
    .await;
    let b = bench();
    let warning = format!(
        "[agent] WARNING: sgw-agent 0.2.85 from the gateway is older than this image's {own}; it is a signed release and is the agent's command"
    );
    let (code, out, _) = setup(&b, 1, webui).await;
    assert_eq!(code, 0, "{out}");
    assert!(out.lines().any(|l| l == warning), "{out}");
    assert!(out.contains("installed the gateway's 0.2.85"), "{out}");
    assert!(b.home.join("handed-over").exists(), "{out}");
    // the next start keeps it, and says so again
    let (code, out, _) = setup(&b, 1, webui).await;
    assert_eq!(code, 0, "{out}");
    assert!(out.lines().any(|l| l == warning), "{out}");
    assert!(out.contains("the gateway's 0.2.85 is in place"), "{out}");
}

/// #751: a newer one says nothing of the sort.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_signed_sgw_agent_is_installed_without_the_older_warning() {
    let bin = fake_agent("9.9.9", 0);
    let webui = fake_gateway(Arc::new(std::sync::Mutex::new(Some((
        meta_for(&bin, "9.9.9"),
        bin,
    )))))
    .await;
    let b = bench();
    let (code, out, _) = setup(&b, 1, webui).await;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("installed the gateway's 9.9.9"), "{out}");
    assert!(!out.contains("is older than this image's"), "{out}");
}

/// #751: what the release build does, end to end: `scripts/sign-sgw-agent.sh` signs with an
/// OpenSSL key, refuses a key the list does not hold, and setup accepts what it printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signature_from_the_release_script_is_accepted_by_setup() {
    let t = tempfile::tempdir().unwrap();
    let key = t.path().join("key.pem");
    let run = |c: &mut Command| {
        let o = c.output().unwrap();
        assert!(
            o.status.success(),
            "{c:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        o.stdout
    };
    run(Command::new("openssl")
        .args(["genpkey", "-algorithm", "ed25519", "-out"])
        .arg(&key));
    let der = run(Command::new("openssl")
        .args(["pkey", "-pubout", "-outform", "DER", "-in"])
        .arg(&key));
    let public = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(&der[der.len() - 32..])
    };
    let keys = t.path().join("keys.txt");
    std::fs::write(&keys, format!("# a comment\n{public}\n")).unwrap();
    let bin = fake_agent("9.9.9", 0);
    let file = t.path().join("sgw-agent");
    std::fs::write(&file, &bin).unwrap();
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../scripts/sign-sgw-agent.sh");
    let sig = run(Command::new(script)
        .arg(&file)
        .args(["9.9.9", std::env::consts::ARCH])
        .arg(&key)
        .arg(&keys));
    let sig = String::from_utf8(sig).unwrap().trim().to_string();
    // a list without the signing key: the build fails rather than ship what no dev accepts
    let other = t.path().join("other.txt");
    std::fs::write(&other, format!("{}\n", test_key_b64())).unwrap();
    let o = Command::new(script)
        .arg(&file)
        .args(["9.9.9", std::env::consts::ARCH])
        .arg(&key)
        .arg(&other)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("verifies with no key"));

    let meta = meta_unsigned(&bin, "9.9.9").replace('}', &format!(",\"signature\":\"{sig}\"}}"));
    let webui = fake_gateway(Arc::new(std::sync::Mutex::new(Some((meta, bin))))).await;
    let b = bench();
    let me = sekimore_relay::agent_setup::files::current_user().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sgw-agent"))
        .env("HOME", &b.home)
        .env("SEKIMORE_LANG", "en")
        .env("SEKIMORE_AGENT_USER", &me.name)
        .env("SEKIMORE_AGENT_HOME", &b.home)
        .env("SEKIMORE_AGENT_ENV_FILE", &b.env_file)
        .env("SEKIMORE_PROXY_ENV_ROOT", &b.root)
        .env("SEKIMORE_RELAY_API_PORT", "1")
        .env("SEKIMORE_WEBUI_PORT", webui.to_string())
        .env("SEKIMORE_AGENT_BIN_DIR", &b.bin)
        .env("SEKIMORE_TEST_AGENT_SIGNING_KEYS", &public)
        .env_remove("SGW_AGENT_SETUP_HANDED_OVER")
        .args(["setup", "--gateway", "127.0.0.1"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("installed the gateway's 9.9.9"), "{stdout}");
}

/// #742: a gateway on this image's version: nothing to install, and an earlier install goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_on_this_version_leaves_the_images_own() {
    let own = env!("CARGO_PKG_VERSION");
    let bin = fake_agent(own, 0);
    let webui = fake_gateway(Arc::new(std::sync::Mutex::new(Some((
        meta_for(&bin, own),
        bin,
    )))))
    .await;
    let b = bench();
    std::fs::create_dir_all(&b.bin).unwrap();
    std::fs::write(b.bin.join("sgw-agent"), fake_agent("9.9.1", 0)).unwrap();
    let (code, out, _) = setup(&b, 1, webui).await;
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(&format!(
            "[agent] sgw-agent: the gateway runs {own}, as this image does"
        )),
        "{out}"
    );
    assert!(!b.bin.join("sgw-agent").exists());
    assert!(out.contains("[agent] Setup complete"), "{out}");
}

/// #742: the gateway's sgw-agent installs but its setup fails: it is removed, and this image's
/// setup runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_sgw_agent_whose_setup_fails_is_removed() {
    let bin = fake_agent("9.9.9", 3);
    let webui = fake_gateway(Arc::new(std::sync::Mutex::new(Some((
        meta_for(&bin, "9.9.9"),
        bin,
    )))))
    .await;
    let b = bench();
    let (code, out, _) = setup(&b, 1, webui).await;
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("the gateway's sgw-agent failed the setup (exit 3)"),
        "{out}"
    );
    assert!(b.home.join("handed-over").exists(), "{out}");
    assert!(!b.bin.join("sgw-agent").exists());
    assert!(out.contains("[agent] Setup complete"), "{out}");
}

/// #742: the installed copy, run as `setup` by hand (it is first on PATH), keeps itself rather
/// than seeing its own version and removing the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_installed_copy_run_by_hand_keeps_itself() {
    let own = env!("CARGO_PKG_VERSION");
    let real = std::fs::read(env!("CARGO_BIN_EXE_sgw-agent")).unwrap();
    let served: Served = Arc::new(std::sync::Mutex::new(Some((
        meta_for(&real, own),
        real.clone(),
    ))));
    let webui = fake_gateway(served.clone()).await;
    let b = bench();
    std::fs::create_dir_all(&b.bin).unwrap();
    let copy = b.bin.join("sgw-agent");
    std::fs::write(&copy, &real).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(&copy)
        .env("HOME", &b.home)
        .env("SEKIMORE_LANG", "en")
        .env("SEKIMORE_AGENT_HOME", &b.home)
        .env("SEKIMORE_AGENT_ENV_FILE", &b.env_file)
        .env("SEKIMORE_PROXY_ENV_ROOT", &b.root)
        .env("SEKIMORE_RELAY_API_PORT", "1")
        .env("SEKIMORE_WEBUI_PORT", webui.to_string())
        .env("SEKIMORE_AGENT_BIN_DIR", &b.bin)
        .env("SEKIMORE_TEST_AGENT_SIGNING_KEYS", test_key_b64())
        .env_remove("SGW_AGENT_SETUP_HANDED_OVER")
        .args(["setup", "--gateway", "127.0.0.1"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("this is the gateway's"), "{stdout}");
    assert!(copy.exists(), "removed itself: {stdout}");

    // the gateway has moved on: the copy stays, and names the command that installs the new one
    let other = fake_agent("9.9.9", 0);
    *served.lock().unwrap() = Some((meta_for(&other, "9.9.9"), other));
    let out = Command::new(&copy)
        .env("HOME", &b.home)
        .env("SEKIMORE_LANG", "en")
        .env("SEKIMORE_AGENT_HOME", &b.home)
        .env("SEKIMORE_AGENT_ENV_FILE", &b.env_file)
        .env("SEKIMORE_PROXY_ENV_ROOT", &b.root)
        .env("SEKIMORE_RELAY_API_PORT", "1")
        .env("SEKIMORE_WEBUI_PORT", webui.to_string())
        .env("SEKIMORE_AGENT_BIN_DIR", &b.bin)
        .env("SEKIMORE_TEST_AGENT_SIGNING_KEYS", test_key_b64())
        .env_remove("SGW_AGENT_SETUP_HANDED_OVER")
        .args(["setup", "--gateway", "127.0.0.1"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "this copy is {own}, the gateway runs 9.9.9: run /usr/local/bin/sgw-agent setup"
        )),
        "{stdout}"
    );
    assert!(copy.exists(), "{stdout}");
}

/// #742 end to end with the real binary: this image "on" 0.0.1, the gateway serving the real
/// sgw-agent of this build. It is installed, answers --version as published, and the setup it is
/// handed runs to the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_real_sgw_agent_is_installed_and_runs_the_setup() {
    let own = env!("CARGO_PKG_VERSION");
    let real = std::fs::read(env!("CARGO_BIN_EXE_sgw-agent")).unwrap();
    let webui = fake_gateway(Arc::new(std::sync::Mutex::new(Some((
        meta_for(&real, own),
        real.clone(),
    )))))
    .await;
    let b = bench();
    let me = sekimore_relay::agent_setup::files::current_user().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sgw-agent"))
        .env("HOME", &b.home)
        .env("SEKIMORE_LANG", "en")
        .env("SEKIMORE_AGENT_USER", &me.name)
        .env("SEKIMORE_AGENT_HOME", &b.home)
        .env("SEKIMORE_AGENT_ENV_FILE", &b.env_file)
        .env("SEKIMORE_PROXY_ENV_ROOT", &b.root)
        .env("SEKIMORE_RELAY_API_PORT", "1")
        .env("SEKIMORE_WEBUI_PORT", webui.to_string())
        .env("SEKIMORE_AGENT_BIN_DIR", &b.bin)
        .env("SEKIMORE_TEST_AGENT_SIGNING_KEYS", test_key_b64())
        .env("SEKIMORE_TEST_AGENT_OWN_VERSION", "0.0.1")
        .env_remove("SGW_AGENT_SETUP_HANDED_OVER")
        .args(["setup", "--gateway", "127.0.0.1"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains(&format!("installed the gateway's {own}")),
        "{stdout}"
    );
    assert_eq!(std::fs::read(b.bin.join("sgw-agent")).unwrap(), real);
    assert_eq!(installed_version(&b), Some(format!("sgw-agent {own}")));
    // the handed-over setup is the real one, and it does not fetch again
    assert_eq!(
        stdout.matches("[agent] Starting agent setup...").count(),
        2,
        "{stdout}"
    );
    assert_eq!(stdout.matches("[agent] sgw-agent:").count(), 1, "{stdout}");
    assert!(stdout.contains("[agent] Setup complete"), "{stdout}");
}

/// #742: a Web UI that starts listening a few seconds after setup asks is waited for; the install
/// from the last start is not dropped for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_web_ui_that_listens_late_is_waited_for() {
    let bin = fake_agent("9.9.9", 0);
    let served: Served = Arc::new(std::sync::Mutex::new(Some((meta_for(&bin, "9.9.9"), bin))));
    // a port nothing listens on now, listened on three seconds later
    let (sock, addr) = refusing_port();
    let port = addr.port();
    let b = bench();
    let late = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        serve_on(listen_late(sock), served).await;
    });
    let (code, out, _) = setup(&b, 1, port).await;
    late.abort();
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("installed the gateway's 9.9.9"), "{out}");
}

// ---- #756: commits are signed with the host's key or not at all ----

/// What an earlier version left in dev when the gateway offered no signing key: a key it
/// generated in the key volume, and ~/.gitconfig and the file it includes pointing git at it
/// with signing on, and its public half in allowed_signers. Returns the private key's path and
/// the .pub's and allowed_signers' contents.
fn seed_generated_key(b: &Bench) -> (PathBuf, String, String) {
    let keydir = b.home.join(".ssh/sekimore");
    std::fs::create_dir_all(&keydir).unwrap();
    let key = keydir.join("signing_ed25519");
    let o = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", ""])
        .args([
            "-C",
            "sekimore-agent-signing: case-a / Taro Test <taro@example.com>",
        ])
        .arg("-f")
        .arg(&key)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let public = keydir.join("signing_ed25519.pub");
    let included = b.dir.path().join("etc/gitconfig");
    std::fs::create_dir_all(included.parent().unwrap()).unwrap();
    let block = format!(
        "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = {}\n[commit]\n\tgpgsign = true\n[tag]\n\tgpgsign = true\n",
        public.display()
    );
    std::fs::write(&included, &block).unwrap();
    std::fs::write(
        b.home.join(".gitconfig"),
        format!("{block}[include]\n\tpath = {}\n", included.display()),
    )
    .unwrap();
    assert_eq!(
        git_get(&b.home, "user.signingkey"),
        public.display().to_string()
    );
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "true");
    let gitdir = b.home.join(".config/git");
    std::fs::create_dir_all(&gitdir).unwrap();
    let signers = format!(
        "taro@example.com namespaces=\"git\" {}\n",
        text(&public)
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    );
    std::fs::write(gitdir.join("allowed_signers"), &signers).unwrap();
    (key, text(&public), signers)
}

/// #756: the NOTE setup prints when it deletes the private half of a key an earlier one generated.
fn deleted_note(key: &Path) -> String {
    format!(
        "[agent] relay: NOTE: deleted {}, a signing key an earlier sgw-agent setup generated. Its .pub stays, to verify the commits it signed.\n",
        key.display()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_generated_private_key_is_deleted_without_a_signing_socket() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    let webui = fake_webui(Arc::new(AtomicBool::new(false))).await;
    let b = bench();
    let (key, public, signers) = seed_generated_key(&b);
    // a .env from before still sets the variables that named the generated key: nothing breaks
    let (code, out, err) = setup_with(
        &b,
        f.addr.port(),
        webui,
        &[("SEKIMORE_SIGNING_KEY_COMMENT", "my agent key")],
    )
    .await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains(NO_KEY_WARNING), "{out}");
    assert!(out.contains(&deleted_note(&key)), "{out}");
    assert!(!out.contains("WARNING: relay setup failed"), "{out}");
    // the private half gone; the public half and allowed_signers kept, to verify old commits;
    // and git no longer signs with it
    assert!(!key.exists(), "the private key is deleted");
    assert_eq!(text(&key.with_extension("pub")), public);
    assert_eq!(text(&b.home.join(".config/git/allowed_signers")), signers);
    assert_eq!(git_get(&b.home, "user.signingkey"), "");
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "false");
    assert_eq!(git_get(&b.home, "tag.gpgsign"), "false");
    assert!(!text(&b.home.join(".gitconfig")).contains("signing_ed25519"));
    assert!(!text(&b.dir.path().join("etc/gitconfig")).contains("signing_ed25519"));
    assert!(!text(&b.env_file).contains("SSH_AUTH_SOCK="));

    // the host's user.signingkey, which the Dev Containers extension copies in after every
    // start: the empty one setup includes last wins, so nothing here signs with it
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    // nothing left to delete: no NOTE again
    assert!(!out.contains("NOTE: deleted"), "{out}");
    assert_eq!(text(&key.with_extension("pub")), public);
    let set = Command::new("git")
        .args([
            "config",
            "--global",
            "user.signingkey",
            "key::ssh-ed25519 AAAAHOST",
        ])
        .env("HOME", &b.home)
        .status()
        .unwrap();
    assert!(set.success());
    assert!(text(&b.home.join(".gitconfig")).contains("key::ssh-ed25519 AAAAHOST"));
    assert_eq!(git_get(&b.home, "user.signingkey"), "");
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "false");
    unsigned_work_goes_through(&b);
}

/// #756, no key: `git commit` and `git tag -a` work and sign nothing, and a `git commit -S` fails
/// rather than sign with some other key.
fn unsigned_work_goes_through(b: &Bench) {
    let repo = b.dir.path().join("unsigned");
    std::fs::create_dir_all(&repo).unwrap();
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(&repo)
            .env("HOME", &b.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_GLOBAL")
            .env("GIT_AUTHOR_NAME", "agent")
            .env("GIT_AUTHOR_EMAIL", "agent@example.invalid")
            .env("GIT_COMMITTER_NAME", "agent")
            .env("GIT_COMMITTER_EMAIL", "agent@example.invalid")
            .env_remove("SSH_AUTH_SOCK")
            .output()
            .unwrap()
    };
    let ok = |args: &[&str]| {
        let o = git(args);
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    ok(&["init", "-q"]);
    ok(&["commit", "-q", "--allow-empty", "-m", "m"]);
    assert!(!ok(&["cat-file", "commit", "HEAD"]).contains("SSH SIGNATURE"));
    ok(&["tag", "-a", "v1", "-m", "v1"]);
    assert!(!ok(&["cat-file", "tag", "v1"]).contains("SSH SIGNATURE"));
    ok(&["tag", "v1-light"]);
    let o = git(&["commit", "-q", "-S", "--allow-empty", "-m", "s"]);
    assert!(!o.status.success(), "git commit -S must not find a key");
}

/// #756: a `signing: required` project whose gateway offers no key: /bootstrap still says what
/// the project asks, and setup says every push will be refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_required_project_without_a_key_is_told_every_push_will_be_refused() {
    let mut project = project_case_a(&["pr:create"]);
    project.repos[0].signing = sekimore_relay::policy::SigningMode::Required;
    let f = start_api(project, BootstrapMode::Auto, true).await;
    let webui = fake_webui(Arc::new(AtomicBool::new(false))).await;
    let b = bench();
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains(NO_KEY_WARNING), "{out}");
    assert!(
        out.contains("[agent] relay: ERROR: this project is signing: required and there is no key to sign with.\n"),
        "{out}"
    );
    assert!(text(&b.env_file).contains("SEKIMORE_SIGNING_MODE=required\n"));
    let skill = text(&b.home.join(".claude/skills/sgw-agent/SKILL.md"));
    assert!(skill.contains("## Signing is required here"), "{skill}");
    assert!(
        skill.contains("report it to the operator and stop"),
        "{skill}"
    );
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "false");
}

/// A real ssh-agent standing in for the host's, killed when dropped.
struct HostAgent {
    _dir: tempfile::TempDir,
    sock: PathBuf,
    pid: String,
    /// the operator's signing key, for the test to add to the agent; dev never sees this path
    key: PathBuf,
    public: String,
}

impl Drop for HostAgent {
    fn drop(&mut self) {
        let _ = Command::new("ssh-agent")
            .arg("-k")
            .env("SSH_AGENT_PID", &self.pid)
            .output();
    }
}

impl HostAgent {
    fn ssh_add(&self, args: &[&str]) {
        let o = Command::new("ssh-add")
            .args(args)
            .env("SSH_AUTH_SOCK", &self.sock)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
}

fn host_agent() -> Option<HostAgent> {
    for tool in ["ssh-agent", "ssh-add", "ssh-keygen"] {
        let found = Command::new("sh")
            .args(["-c", &format!("command -v {tool}")])
            .output()
            .is_ok_and(|o| o.status.success());
        if !found {
            assert!(
                std::env::var_os("SEKIMORE_E2E_REQUIRED").is_none(),
                "{tool} is not available and SEKIMORE_E2E_REQUIRED is set"
            );
            eprintln!("skipped: {tool} is not available");
            return None;
        }
    }
    // a Unix socket path is limited to ~100 bytes, so not under a long TMPDIR
    let dir = tempfile::Builder::new()
        .prefix("ha")
        .tempdir_in("/tmp")
        .unwrap();
    let sock = dir.path().join("agent.sock");
    let key = dir.path().join("operator_ed25519");
    let o = Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "operator signing key",
            "-f",
        ])
        .arg(&key)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = Command::new("ssh-agent")
        .arg("-a")
        .arg(&sock)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let pid = String::from_utf8_lossy(&o.stdout)
        .split("SSH_AGENT_PID=")
        .nth(1)
        .and_then(|r| r.split(';').next())
        .expect("ssh-agent prints its pid")
        .to_string();
    Some(HostAgent {
        public: text(&dir.path().join("operator_ed25519.pub"))
            .trim()
            .to_string(),
        sock,
        pid,
        key,
        _dir: dir,
    })
}

/// The gateway's filtered socket in front of `host`, as `relay.signing_key` sets it up.
fn filtered_socket(host: &HostAgent) -> Arc<sekimore_relay::git::agent_proxy::SigningAgent> {
    use sekimore_relay::config::{SigningKeyConfig, SigningKeySource};
    let o = Command::new("ssh-keygen")
        .arg("-lf")
        .arg(host.key.with_extension("pub"))
        .output()
        .unwrap();
    let fingerprint = String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_string();
    let cfg = SigningKeyConfig {
        source: SigningKeySource::Agent,
        fingerprint,
        namespace: "git".into(),
        timeout: std::time::Duration::from_secs(15),
        socket: host.sock.with_file_name("signing-agent.sock"),
        // the test runs as whoever it runs as; chown to another uid would need root
        socket_uid: Some(
            sekimore_relay::agent_setup::files::current_user()
                .unwrap()
                .uid,
        ),
    };
    cfg.validate().unwrap();
    Arc::new(sekimore_relay::git::agent_proxy::SigningAgent::new(
        &cfg,
        host.sock.clone(),
        Arc::new(sekimore_relay::audit::Audit::disabled()),
    ))
}

/// A commit made the way the agent makes one: plain `git commit`, the env file's SSH_AUTH_SOCK.
/// Returns whether the commit carries a signature.
fn commit_is_signed(b: &Bench) -> bool {
    let repo = b.dir.path().join(format!(
        "repo-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&repo).unwrap();
    let sock = text(&b.env_file)
        .lines()
        .find_map(|l| l.strip_prefix("SSH_AUTH_SOCK=").map(str::to_string))
        .unwrap_or_default();
    let git = |args: &[&str]| {
        let mut c = Command::new("git");
        c.args(args)
            .current_dir(&repo)
            .env("HOME", &b.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_GLOBAL")
            .env("GIT_AUTHOR_NAME", "agent")
            .env("GIT_AUTHOR_EMAIL", "agent@example.invalid")
            .env("GIT_COMMITTER_NAME", "agent")
            .env("GIT_COMMITTER_EMAIL", "agent@example.invalid")
            .env("SSH_AUTH_SOCK", &sock);
        c.output().unwrap()
    };
    assert!(git(&["init", "-q"]).status.success());
    let o = git(&["commit", "-q", "--allow-empty", "-m", "m"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&git(&["cat-file", "commit", "HEAD"]).stdout)
        .contains("-----BEGIN SSH SIGNATURE-----")
}

/// The gateway's socket with the host's key in it, and that key leaving the host agent; an old
/// generated key in the volume all along.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_signs_with_the_hosts_key_through_the_socket_and_with_nothing_else() {
    let Some(host) = host_agent() else { return };
    host.ssh_add(&[host.key.to_str().unwrap()]);
    let signing = filtered_socket(&host);
    let listener = signing.bind().unwrap();
    let sock = signing.socket().to_path_buf();
    tokio::spawn(signing.clone().run(listener));
    let f = start_api_signing(
        project_case_a(&["pr:create"]),
        BootstrapMode::Auto,
        true,
        vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
        None,
        Forge::BuiltIn,
        |_| Default::default(),
        Some(signing),
    )
    .await;
    let webui = fake_webui(Arc::new(AtomicBool::new(false))).await;
    let b = bench();
    let (key, public, signers) = seed_generated_key(&b);
    let keydir = b.home.join(".ssh/sekimore");

    // ---- socket with the key ----
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains(&format!(
            "[agent] relay: commits are signed through the gateway's filtered agent ({})\n[agent] relay:   {}\n",
            sock.display(),
            host.public
        )),
        "{out}"
    );
    assert!(out.contains(&deleted_note(&key)), "{out}");
    assert!(!out.contains("WARNING"), "{out}");
    assert_eq!(text(&keydir.join("signing.pub")).trim(), host.public);
    assert_eq!(
        git_get(&b.home, "user.signingkey"),
        keydir.join("signing.pub").display().to_string()
    );
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "true");
    assert!(text(&b.env_file).contains(&format!("SSH_AUTH_SOCK={}\n", sock.display())));
    assert!(!key.exists(), "the old private key is deleted");
    assert_eq!(text(&key.with_extension("pub")), public);
    let allowed = text(&b.home.join(".config/git/allowed_signers"));
    assert!(allowed.starts_with(&signers), "{allowed}");
    assert!(
        commit_is_signed(&b),
        "a plain git commit signs through the socket"
    );

    // ---- the socket without the key: the host agent lost it ----
    // (this run keeps its token, so it reuses the socket the last one was given)
    host.ssh_add(&["-D"]);
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains("[agent] relay: WARNING: the gateway's signing socket holds no key (SHA256:"),
        "{out}"
    );
    assert!(
        out.contains("[agent] relay:   The operator has to ssh-add it on the host. Commits will NOT be signed.\n"),
        "{out}"
    );
    assert!(!out.contains("NOTE: deleted"), "{out}");
    assert_eq!(git_get(&b.home, "user.signingkey"), "");
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "false");
    assert!(!text(&b.env_file).contains("SSH_AUTH_SOCK="));
    assert!(!commit_is_signed(&b), "a commit goes through, unsigned");
    assert!(!key.exists());
    assert_eq!(text(&key.with_extension("pub")), public);
}

/// The host agent does not hold the configured key when dev asks: `/bootstrap` names no socket,
/// but `/signing/owner` does (#881), so setup says the key is missing from the host's agent —
/// not that config.yml lacks one — and a setup that keeps its token signs once it is added.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configured_key_the_host_has_not_added_is_no_signing_key() {
    let Some(host) = host_agent() else { return };
    let signing = filtered_socket(&host);
    let listener = signing.bind().unwrap();
    tokio::spawn(signing.clone().run(listener));
    let f = start_api_signing(
        project_case_a(&["pr:create"]),
        BootstrapMode::Auto,
        true,
        vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
        None,
        Forge::BuiltIn,
        |_| Default::default(),
        Some(signing),
    )
    .await;
    let webui = fake_webui(Arc::new(AtomicBool::new(false))).await;
    let b = bench();
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains(&format!(
            "[agent] relay: WARNING: the gateway's signing socket holds no key ({}).\n[agent] relay:   The operator has to ssh-add it on the host. Commits will NOT be signed.\n",
            host_fingerprint(&host)
        )),
        "{out}"
    );
    assert!(!out.contains(NO_KEY_WARNING), "{out}");
    assert!(!b.home.join(".ssh/sekimore/signing_ed25519").exists());
    assert_eq!(git_get(&b.home, "user.signingkey"), "");
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "false");
    assert!(!commit_is_signed(&b));

    // The operator adds the key on the host. A start that keeps its token does not ask
    // /bootstrap again; #881: it asks /signing/owner, which names the socket now
    host.ssh_add(&[host.key.to_str().unwrap()]);
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains("existing project token is still valid"),
        "{out}"
    );
    assert!(
        out.contains("[agent] relay: commits are signed through the gateway's filtered agent"),
        "{out}"
    );
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "true");
    assert!(commit_is_signed(&b));
}

/// #881: `/signing/owner` says whose the socket is against the uid dev reported: dev's user when
/// it follows (or is fixed to the same uid), and a warning naming both uids and socket_uid when
/// config.yml fixes it to another — git in dev, not root, cannot open it then. The state comes
/// with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_owner_says_whose_the_socket_is_against_dev_s_uid() {
    let Some(host) = host_agent() else { return };
    host.ssh_add(&[host.key.to_str().unwrap()]);
    // fixed (socket_uid) to the uid the test runs as
    let signing = filtered_socket(&host);
    let me = signing.socket_uid();
    let listener = signing.bind().unwrap();
    tokio::spawn(signing.clone().run(listener));
    let f = start_api_signing(
        project_case_a(&["pr:create"]),
        BootstrapMode::Auto,
        true,
        vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
        None,
        Forge::BuiltIn,
        |_| Default::default(),
        Some(signing),
    )
    .await;
    let owner = |uid: u32| {
        let addr = f.addr;
        let token = f.token.clone();
        async move {
            let req = sekimore_relay::api::types::ApiRequest {
                uid: Some(uid),
                ..Default::default()
            };
            let (code, resp) = post(addr, "/signing/owner", Some(&token), &req).await;
            assert_eq!(code, 200, "{resp:?}");
            resp
        }
    };
    let resp = owner(me).await;
    assert_eq!(
        resp.message.as_deref(),
        Some(format!("the signing socket belongs to dev's user (uid {me})").as_str())
    );
    let report = resp.signing.unwrap();
    assert_eq!(report.state, "ready");
    assert_eq!(report.signing.unwrap().fingerprint, host_fingerprint(&host));

    let resp = owner(me + 1).await;
    assert_eq!(
        resp.message.as_deref(),
        Some(format!(
            "WARNING: the signing socket belongs to uid {me}, as relay.signing_key.socket_uid in config.yml sets it, and dev's user is uid {}: git in dev cannot open it, and git commit fails to sign. On the host, take socket_uid out of config.yml (the socket then follows dev's user) and sgw restart",
            me + 1
        ).as_str())
    );

    // #881: dev's user is root: not refused, the owner left alone, and the state still said
    let resp = owner(0).await;
    assert_eq!(
        resp.message.as_deref(),
        Some(format!("the signing socket stays with uid {me}: dev's user is root, which opens it whatever its owner").as_str())
    );
    assert_eq!(resp.signing.unwrap().state, "ready");

    // the host's agent loses the key: the socket and the fingerprint, and why
    host.ssh_add(&["-D"]);
    let report = owner(me).await.signing.unwrap();
    assert_eq!(report.state, "not_in_agent");
    assert_eq!(report.fingerprint, Some(host_fingerprint(&host)));
    assert!(report.socket.is_some() && report.signing.is_none());
    assert!(report.problem.unwrap().contains("ssh-add"));
}

/// `ssh-keygen -lf` of the host's signing key.
fn host_fingerprint(host: &HostAgent) -> String {
    let o = Command::new("ssh-keygen")
        .arg("-lf")
        .arg(host.key.with_extension("pub"))
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_string()
}

/// #859: the gateway as config.yml sets it up — the project and `relay.signing_key` loaded and
/// resolved as `serve` loads them, and the signing socket built from them over the per-person
/// values in `vars`, which the test fills as the store's refresher would.
async fn gateway_from_config(
    host: &HostAgent,
    fingerprint: &str,
    repo_signing: &str,
    vars: &sekimore_relay::vars::Vars,
) -> ApiFixture {
    let yml = format!(
        "domain_handlers:\n  github.com: {{ handler: git-relay }}\nrelay:\n  signing_key:\n    fingerprint: \"{fingerprint}\"\n    socket: {}\n    socket_uid: {}\n  project:\n    name: case-a\n    repos:\n      - {{ name: LibOrg/awesome-lib, mode: read-write{repo_signing} }}\n",
        host.sock.with_file_name("signing-agent.sock").display(),
        sekimore_relay::agent_setup::files::current_user()
            .unwrap()
            .uid,
    );
    let r = sekimore_relay::config::parse(Path::new("config.yml"), &yml)
        .unwrap()
        .resolve()
        .unwrap();
    let signing = Arc::new(
        sekimore_relay::git::agent_proxy::SigningAgent::new(
            r.relay.signing_key.as_ref().unwrap(),
            host.sock.clone(),
            Arc::new(sekimore_relay::audit::Audit::disabled()),
        )
        .with_vars(vars.clone()),
    );
    let listener = signing.bind().unwrap();
    tokio::spawn(signing.clone().run(listener));
    start_api_signing(
        r.project.clone(),
        BootstrapMode::Auto,
        true,
        vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
        None,
        Forge::BuiltIn,
        |_| Default::default(),
        Some(signing),
    )
    .await
}

/// whoami's message, as `sgw-agent whoami` prints it.
async fn whoami(f: &ApiFixture) -> String {
    let (code, resp) = post(
        f.addr,
        "/whoami",
        Some(&f.token),
        &sekimore_relay::api::types::ApiRequest::default(),
    )
    .await;
    assert_eq!(code, 200);
    resp.message.unwrap()
}

/// The `signing:` line of a whoami message, or none.
fn signing_line(msg: &str) -> Option<&str> {
    msg.lines().find(|l| l.starts_with("signing:"))
}

fn set_var(vars: &sekimore_relay::vars::Vars, state: sekimore_relay::vars::State) {
    vars.replace_all(std::collections::HashMap::from([(
        "signing_key".to_string(),
        state,
    )]));
}

/// #881: `fingerprint: "{signing_key}"`, and dev's setup run again with the token it kept — as
/// `sgw restart` and `sgw refresh` run it — on a gateway whose store is locked, then unlocked,
/// then holds no value, a malformed one, and a good one whose key the host's agent lacks. Each
/// is said in its own words; only the last asks for ssh-add. The setup after the unlock signs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setup_that_keeps_its_token_says_why_a_per_person_key_does_not_sign() {
    use sekimore_relay::vars::State;
    let Some(host) = host_agent() else { return };
    host.ssh_add(&[host.key.to_str().unwrap()]);
    let fp = host_fingerprint(&host);
    let vars = sekimore_relay::vars::Vars::new();
    let f = gateway_from_config(&host, "{signing_key}", "", &vars).await;
    let webui = fake_webui(Arc::new(AtomicBool::new(false))).await;
    let b = bench();
    let ssh_add = "ssh-add";
    let refresh = "[agent] relay:   Then, on the host: sgw refresh.\n";
    let no_key =
        "[agent] relay: WARNING: the gateway offers no signing key. Commits will NOT be signed.\n";
    let run = || async {
        let (code, out, err) = setup(&b, f.addr.port(), webui).await;
        assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
        out
    };

    // ---- signing, as before the restart ----
    set_var(&vars, State::Set(fp.clone()));
    let out = run().await;
    assert!(
        out.contains("[agent] relay: commits are signed through the gateway's filtered agent"),
        "{out}"
    );

    // ---- the gateway restarted: the store is locked. The token is kept ----
    set_var(&vars, State::Locked);
    let out = run().await;
    assert!(
        out.contains("existing project token is still valid"),
        "{out}"
    );
    let locked = "{signing_key} is in the secret store, which is locked; the operator unlocks it on the host running docker: sgw unlock";
    assert!(
        out.contains(&format!("{no_key}[agent] relay:   {locked}.\n{refresh}")),
        "{out}"
    );
    assert!(!out.contains(ssh_add), "{out}");
    assert!(!out.contains("holds no key"), "{out}");
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "false");
    assert!(!text(&b.env_file).contains("SSH_AUTH_SOCK="));
    assert!(!commit_is_signed(&b));

    // ---- unlocked: the next setup, keeping its token, signs again ----
    set_var(&vars, State::Set(fp.clone()));
    let out = run().await;
    assert!(
        out.contains("existing project token is still valid"),
        "{out}"
    );
    assert!(
        out.contains("[agent] relay: commits are signed through the gateway's filtered agent"),
        "{out}"
    );
    assert!(!out.contains("WARNING"), "{out}");
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "true");
    assert!(commit_is_signed(&b));

    // ---- unset ----
    set_var(&vars, State::Missing);
    let out = run().await;
    let unset = "{signing_key} has no value in the secret store; the operator sets it on the host running docker: sgw var set signing_key (or sgw login, which asks for every missing one)";
    assert!(
        out.contains(&format!("{no_key}[agent] relay:   {unset}.\n{refresh}")),
        "{out}"
    );
    assert!(!out.contains(ssh_add), "{out}");
    assert!(!commit_is_signed(&b));

    // ---- malformed: the value is not said back ----
    set_var(&vars, State::Set(format!("{fp} trailing words")));
    let out = run().await;
    let malformed = "the value of {signing_key} is not a key fingerprint: it must be the SHA256:… that `ssh-keygen -lf <key>.pub` prints, and nothing else; fix it on the host running docker: sgw var set signing_key";
    assert!(
        out.contains(&format!("{no_key}[agent] relay:   {malformed}.\n{refresh}")),
        "{out}"
    );
    assert!(!out.contains("trailing words"), "{out}");
    assert!(!out.contains(ssh_add), "{out}");
    assert!(!commit_is_signed(&b));

    // ---- unreadable: the store answered otherwise; the gateway's log, not a refresh ----
    set_var(
        &vars,
        State::Unavailable("database disk image is malformed".into()),
    );
    let out = run().await;
    assert!(
        out.contains(&format!(
            "{no_key}[agent] relay:   {{signing_key}} cannot be read from the secret store: database disk image is malformed.\n[agent] relay:   The gateway's log says why, on the host: sgw logs.\n"
        )),
        "{out}"
    );
    assert!(!out.contains(refresh), "{out}");
    assert!(!out.contains(ssh_add), "{out}");

    // ---- the value is good, and the host's agent lacks the key: only now ssh-add ----
    set_var(&vars, State::Set(fp.clone()));
    host.ssh_add(&["-D"]);
    let out = run().await;
    assert!(
        out.contains(&format!(
            "[agent] relay: WARNING: the gateway's signing socket holds no key ({fp}).\n[agent] relay:   The operator has to ssh-add it on the host. Commits will NOT be signed.\n"
        )),
        "{out}"
    );
    assert!(!out.contains(no_key), "{out}");
    assert!(!commit_is_signed(&b));
    // and added back, the next setup signs without a new token
    host.ssh_add(&[host.key.to_str().unwrap()]);
    let out = run().await;
    assert!(
        out.contains("[agent] relay: commits are signed through the gateway's filtered agent"),
        "{out}"
    );
    assert!(commit_is_signed(&b));
}

/// #881: the store itself, as `serve` keeps the values: `{signing_key}` in a locked store, then
/// the store unlocked and nothing else — no lock, set or delete to tell the values. The setup run
/// right after (as `sgw restart` runs it) signs, inside the refresher's 5 s tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setup_right_after_the_store_is_unlocked_signs() {
    use sekimore_relay::store::crypto::{Kdf, KdfParams, Secret};
    let Some(host) = host_agent() else { return };
    host.ssh_add(&[host.key.to_str().unwrap()]);
    let fp = host_fingerprint(&host);
    let pass = Secret::new(b"test".to_vec());
    let mut s = sekimore_relay::store::SecretStore::open_in_memory().unwrap();
    s.initialise(
        &pass,
        Kdf::Argon2id,
        KdfParams {
            memory_kib: 8,
            iterations: 1,
            parallelism: 1,
        },
    )
    .unwrap();
    s.set(
        sekimore_relay::vars::NAMESPACE,
        "signing_key",
        fp.as_bytes(),
    )
    .unwrap();
    s.lock();
    let store = Arc::new(tokio::sync::Mutex::new(s));
    let vars = sekimore_relay::vars::Vars::new();
    sekimore_relay::vars::spawn_refresher(
        vars.clone(),
        vec!["signing_key".into()],
        sekimore_relay::github::upstream_token::SecretSource::InProcess(store.clone()),
    );
    let f = gateway_from_config(&host, "{signing_key}", "", &vars).await;
    let webui = fake_webui(Arc::new(AtomicBool::new(false))).await;
    let b = bench();

    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains("{signing_key} is in the secret store, which is locked"),
        "{out}"
    );
    assert!(!commit_is_signed(&b));

    store.lock().await.unlock(&pass).unwrap();
    let started = std::time::Instant::now();
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains("[agent] relay: commits are signed through the gateway's filtered agent"),
        "{out}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(commit_is_signed(&b));
}

/// #859, #858: `fingerprint: "{signing_key}"`. With a value, whoami says the key is ok on a project
/// that does not require signing, and dev signs; unset or malformed, whoami and setup say which
/// value to set and how, never the value, and dev does not sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_per_person_signing_key_is_reported_set_unset_or_malformed_at_whoami_and_setup() {
    use sekimore_relay::vars::State;
    let Some(host) = host_agent() else { return };
    host.ssh_add(&[host.key.to_str().unwrap()]);
    let fp = host_fingerprint(&host);
    let vars = sekimore_relay::vars::Vars::new();
    let f = gateway_from_config(&host, "{signing_key}", "", &vars).await;
    let webui = fake_webui(Arc::new(AtomicBool::new(false))).await;

    // ---- set ----
    set_var(&vars, State::Set(format!("{fp}\n")));
    let msg = whoami(&f).await;
    assert_eq!(
        signing_line(&msg),
        Some(format!("signing: optional — {fp} ok").as_str()),
        "{msg}"
    );
    let b = bench();
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains("[agent] relay: commits are signed through the gateway's filtered agent"),
        "{out}"
    );
    assert!(commit_is_signed(&b));

    // ---- unset ----
    set_var(&vars, State::Missing);
    let unset = "{signing_key} has no value in the secret store; the operator sets it on the host running docker: sgw var set signing_key (or sgw login, which asks for every missing one)";
    let msg = whoami(&f).await;
    assert_eq!(
        signing_line(&msg),
        Some(format!("signing: optional — {unset}; commits will not sign").as_str()),
        "{msg}"
    );
    let b = bench();
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains(&format!(
            "[agent] relay: WARNING: the gateway offers no signing key. Commits will NOT be signed.\n[agent] relay:   {unset}.\n[agent] relay:   Then, on the host: sgw refresh.\n"
        )),
        "{out}"
    );
    assert!(
        !out.contains("set relay.signing_key in config.yml"),
        "{out}"
    );
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "false");
    assert!(!commit_is_signed(&b));

    // ---- malformed: the value is not said back ----
    let bad = format!("{fp} trailing words");
    set_var(&vars, State::Set(bad.clone()));
    let malformed = "the value of {signing_key} is not a key fingerprint: it must be the SHA256:… that `ssh-keygen -lf <key>.pub` prints, and nothing else; fix it on the host running docker: sgw var set signing_key";
    let msg = whoami(&f).await;
    assert_eq!(
        signing_line(&msg),
        Some(format!("signing: optional — {malformed}; commits will not sign").as_str()),
        "{msg}"
    );
    assert!(!msg.contains("trailing words"), "{msg}");
    let b = bench();
    let (code, out, err) = setup(&b, f.addr.port(), webui).await;
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        out.contains(&format!("[agent] relay:   {malformed}.\n")),
        "{out}"
    );
    assert!(!out.contains("trailing words"), "{out}");
    assert_eq!(git_get(&b.home, "commit.gpgsign"), "false");
    assert!(!commit_is_signed(&b));
}

/// #858: whoami's signing line for a fingerprint written in config.yml: ok or not in the host
/// agent, on a project that requires signing and on one that does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whoami_says_the_signing_state_whenever_a_key_is_configured() {
    let Some(host) = host_agent() else { return };
    let fp = host_fingerprint(&host);
    let vars = sekimore_relay::vars::Vars::new();
    let optional = gateway_from_config(&host, &fp, "", &vars).await;
    let required = gateway_from_config(&host, &fp, ", signing: required", &vars).await;
    // `signing: off` is whoami's word for "no key": a repository that says nothing about signing
    // still has its commits signed with the key, and reads optional
    let repo_off = gateway_from_config(&host, &fp, ", signing: off", &vars).await;
    let missing = format!(
        "{fp} is NOT in the gateway's agent — ask the operator to ssh-add it on the host; commits will not sign"
    );
    assert_eq!(
        signing_line(&whoami(&optional).await),
        Some(format!("signing: optional — {missing}").as_str())
    );
    assert_eq!(
        signing_line(&whoami(&required).await),
        Some(format!("signing: required — {missing}").as_str())
    );
    host.ssh_add(&[host.key.to_str().unwrap()]);
    assert_eq!(
        signing_line(&whoami(&optional).await),
        Some(format!("signing: optional — {fp} ok").as_str())
    );
    assert_eq!(
        signing_line(&whoami(&required).await),
        Some(format!("signing: required — {fp} ok").as_str())
    );
    assert_eq!(
        signing_line(&whoami(&repo_off).await),
        Some(format!("signing: optional — {fp} ok").as_str())
    );
}

/// #858: without `relay.signing_key`, whoami says `signing: off` — and, on a project that
/// requires signing, that no key is offered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whoami_says_signing_off_without_a_key() {
    let f = start_api(project_case_a(&["pr:create"]), BootstrapMode::Auto, true).await;
    assert_eq!(signing_line(&whoami(&f).await), Some("signing: off"));
    let mut project = project_case_a(&["pr:create"]);
    project.repos[0].signing = sekimore_relay::policy::SigningMode::Required;
    let f = start_api(project, BootstrapMode::Auto, true).await;
    assert_eq!(
        signing_line(&whoami(&f).await),
        Some("signing: required — no signing key is offered by the gateway — ask the operator; commits will not sign")
    );
}
