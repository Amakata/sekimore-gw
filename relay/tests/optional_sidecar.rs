//! #894: a sidecar only some people use (`relay.sidecars.<name>.optional`), through the commands a
//! person runs on the host: `sekimore-relay login` (what `sgw login` runs) without a terminal and
//! `sekimore-relay check` (`sgw check`), against a real secret store on the control socket.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use sekimore_relay::store::{self, crypto};

/// `jira` is optional and `ops` is not; both are Jira Data Center plugins, whose socket is not
/// there (`check` asks the one it asks, and it does not answer).
fn config(dir: &Path, proxy_port: u16, sidecars: &str) -> PathBuf {
    let at = dir.join("config.yml");
    std::fs::write(
        &at,
        format!(
            "allow_domains: [github.com, jira.example.com]\n\
             domain_handlers:\n  github.com: {{ handler: github }}\n  jira.example.com: {{ handler: https-relay }}\n\
             proxy:\n  enabled: true\n  upstream_proxy: 127.0.0.1:{proxy_port}\n\
             relay:\n  state_dir: {}\n  sidecars:\n{sidecars}  project: {{ name: x }}\n",
            dir.display()
        ),
    )
    .unwrap();
    at
}

const JIRA: &str = "    jira: { plugin: jira, host: jira.example.com, deployment: datacenter, optional: true, credentials: { token: \"{jira/token}\" } }\n";
const OPS: &str = "    ops: { plugin: jira, host: jira.example.com, deployment: datacenter, credentials: { token: \"{ops/token}\" } }\n";

/// An unlocked store on `dir`'s control socket, holding `values`.
async fn store_with(dir: &Path, values: &[(&str, &str)]) {
    let mut s = store::SecretStore::open(&dir.join("secrets-test.db")).unwrap();
    s.initialise(
        &crypto::Secret::new(b"pw".to_vec()),
        crypto::Kdf::Argon2id,
        crypto::KdfParams {
            memory_kib: 8,
            iterations: 1,
            parallelism: 1,
        },
    )
    .unwrap();
    let sock = dir.join("control.sock");
    let s = Arc::new(tokio::sync::Mutex::new(s));
    let at = sock.clone();
    tokio::spawn(async move { store::control::serve(at, s, Arc::new(|| {})).await });
    for _ in 0..200 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    for (k, v) in values {
        let body = serde_json::json!({"op": "set", "namespace": sekimore_relay::vars::NAMESPACE, "name": k, "value": v}).to_string();
        let (ok, message) = store::control::call(&sock, &body).await.unwrap();
        assert!(ok, "{message}");
    }
}

/// A port nothing listens on: the upstream proxy the login reaches GitHub through, so a login
/// that gets that far fails at once, saying so.
fn refusing_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// `sekimore-relay <args>` on `config`, with no terminal: (exit code, stdout, stderr).
async fn relay(config: &Path, args: &[&str]) -> (i32, String, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"));
    c.env("SEKIMORE_CONFIG_PATH", config)
        .env("SEKIMORE_LANG", "en")
        .env("NO_COLOR", "1")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .stdin(std::process::Stdio::null())
        .args(args);
    // the store runs on this runtime; the child must not block one of its threads
    let out = tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The login reached GitHub (through the proxy that refuses): nothing before it stopped it.
fn reached_github(stderr: &str) -> bool {
    stderr.contains("the relay reaches github.com through the proxy")
}

#[tokio::test(flavor = "multi_thread")]
async fn login_without_a_terminal_skips_an_optional_sidecar_and_goes_on_to_github() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path(), refusing_port(), &format!("{JIRA}{OPS}"));
    store_with(dir.path(), &[("ops/token", "t")]).await;
    let (code, _, stderr) = relay(&cfg, &["login"]).await;
    assert_ne!(code, 0, "the refusing proxy fails the device flow");
    assert!(
        stderr.contains("{jira/token} has no value: the optional sidecar jira is not used until it has one (sgw var set jira/token)\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("with no value yet"), "{stderr}");
    assert!(reached_github(&stderr), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn login_without_a_terminal_stops_on_a_needed_credential_only() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path(), refusing_port(), &format!("{JIRA}{OPS}"));
    store_with(dir.path(), &[]).await;
    let (code, _, stderr) = relay(&cfg, &["login"]).await;
    assert_eq!(code, 1);
    assert!(
        stderr.contains(
            "config.yml refers to {ops/token} with no value yet; set each with sgw var set <key>"
        ),
        "{stderr}"
    );
    assert!(!reached_github(&stderr), "{stderr}");
}

/// A reference an optional and a needed sidecar share is needed.
#[tokio::test(flavor = "multi_thread")]
async fn login_without_a_terminal_stops_on_a_reference_a_needed_sidecar_shares() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(
        dir.path(),
        refusing_port(),
        &format!("{JIRA}{}", OPS.replace("{ops/token}", "{jira/token}")),
    );
    store_with(dir.path(), &[]).await;
    let (code, _, stderr) = relay(&cfg, &["login"]).await;
    assert_eq!(code, 1);
    assert!(
        stderr.contains("config.yml refers to {jira/token} with no value yet"),
        "{stderr}"
    );
    assert!(!stderr.contains("optional sidecar"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn login_without_a_terminal_says_nothing_when_every_value_is_set() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path(), refusing_port(), &format!("{JIRA}{OPS}"));
    store_with(dir.path(), &[("ops/token", "t"), ("jira/token", "j")]).await;
    let (_, _, stderr) = relay(&cfg, &["login"]).await;
    assert!(!stderr.contains("has no value"), "{stderr}");
    assert!(reached_github(&stderr), "{stderr}");
}

/// `check` says the optional sidecar is not set up, as a warning with what sets it up, and does
/// not ask it; the needed one is asked and red. (`check` exits 1 here for the needed one and the
/// missing upstream token; the unit tests hold that the warning is not painted red, which is what
/// sets the exit status.)
#[tokio::test(flavor = "multi_thread")]
async fn check_warns_of_an_optional_sidecar_without_its_credential() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path(), refusing_port(), &format!("{JIRA}{OPS}"));
    store_with(dir.path(), &[("ops/token", "t")]).await;
    let (_, stdout, _) = relay(&cfg, &["check"]).await;
    assert!(
        stdout.contains("  sidecar jira:  not set up — no value for {jira/token}; it is optional and not used until set (sgw var set jira/token)\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("sidecar jira:  ERROR"), "{stdout}");
    assert!(!stdout.contains("redact jira:"), "{stdout}");
    assert!(stdout.contains("  sidecar ops:  ERROR"), "{stdout}");

    // with the value set, it is asked like any other
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path(), refusing_port(), &format!("{JIRA}{OPS}"));
    store_with(dir.path(), &[("ops/token", "t"), ("jira/token", "j")]).await;
    let (_, stdout, _) = relay(&cfg, &["check"]).await;
    assert!(stdout.contains("  sidecar jira:  ERROR"), "{stdout}");
    assert!(!stdout.contains("not set up"), "{stdout}");
}
