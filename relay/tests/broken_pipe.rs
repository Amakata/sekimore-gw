//! #495: a command whose reader goes away (`| head -1`) ends the way `ls` does — killed by
//! SIGPIPE, with nothing on stderr — instead of panicking in `println!`. The long-running side
//! keeps SIGPIPE ignored, so its writes to sockets and children return EPIPE.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};

/// Run `cmd` with stdout on a pipe. With `first_line`, read one line and then close the reader,
/// as `head -1` does; otherwise close it before the command writes anything. The command's
/// output has to outlast the pipe's buffer for the first form to be sure of meeting the close.
fn into_a_closing_reader(mut cmd: Command, first_line: bool) -> (ExitStatus, String, String) {
    let (reader, writer) = std::io::pipe().unwrap();
    // closed before the child starts: closed after, a child quicker than this thread has written
    // its few lines into the pipe's buffer already and exits 0 (seen with test binaries run side
    // by side)
    let reader = if first_line {
        Some(reader)
    } else {
        drop(reader);
        None
    };
    cmd.stdout(writer)
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    let mut child = cmd.spawn().unwrap();
    // the Command holds the parent's copy of the write end; only the child's may remain
    drop(cmd);
    let mut line = String::new();
    if let Some(reader) = reader {
        BufReader::new(reader).read_line(&mut line).unwrap();
    }
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    (child.wait().unwrap(), line, stderr)
}

/// What every one-shot command promises: no panic, and the exit a shell reads as SIGPIPE (141).
fn assert_ended_by_sigpipe(what: &str, st: ExitStatus, stderr: &str) {
    assert!(!stderr.contains("panicked"), "{what}: {stderr}");
    assert!(!stderr.contains("Broken pipe"), "{what}: {stderr}");
    assert_eq!(st.signal(), Some(libc::SIGPIPE), "{what}: {st:?}\n{stderr}");
}

/// A relay API that answers every request with one message of `lines` lines.
fn relay_answering(lines: usize) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let message: String = (0..lines).map(|i| format!("line {i:06}\n")).collect();
    let body = serde_json::json!({"ok": true, "message": message.trim_end()}).to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            // the request: headers, then Content-Length bytes of body
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut b = vec![0u8; len];
            let _ = r.read_exact(&mut b);
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

fn agent_env(dir: &Path, addr: std::net::SocketAddr) -> std::path::PathBuf {
    let env_file = dir.join("env");
    std::fs::write(
        &env_file,
        format!(
            "SEKIMORE_ENDPOINT=http://{addr}\nSEKIMORE_TOKEN=sk-test\nSEKIMORE_TOKEN_EXPIRES=2999-01-01T00:00:00Z\nSEKIMORE_REPO=ExampleOrg/app\n"
        ),
    )
    .unwrap();
    env_file
}

fn sgw_agent(env_file: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sgw-agent"));
    c.env_remove("SEKIMORE_TOKEN")
        .env_remove("SEKIMORE_TOKEN_EXPIRES")
        .env_remove("SEKIMORE_ENDPOINT")
        .env_remove("SEKIMORE_ENV_OVERRIDE")
        .env_remove("SEKIMORE_REPO")
        .env_remove("SEKIMORE_TEST_SIGPIPE_PROBE")
        .env(
            "SEKIMORE_RELAYS_FILE",
            env_file.with_file_name("no-relays.json"),
        )
        .env("SEKIMORE_AGENT_ENV_FILE", env_file)
        .env("SEKIMORE_LANG", "en")
        .args(args);
    c
}

/// A configuration whose `config` listing is far longer than a pipe holds: one line per repo.
fn relay_config(dir: &Path, repos: usize) -> std::path::PathBuf {
    let mut text = format!(
        "allow_domains: [github.com]\ndomain_handlers:\n  github.com: {{ handler: github }}\nrelay:\n  state_dir: {}\n  project:\n    name: x\n    repos:\n",
        dir.join("state").display()
    );
    for i in 0..repos {
        text.push_str(&format!(
            "      - {{ name: ExampleOrg/app-{i:05}, mode: read-write }}\n"
        ));
    }
    let path = dir.join("config.yml");
    std::fs::write(&path, text).unwrap();
    path
}

fn relay(config: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"));
    c.env("SEKIMORE_CONFIG_PATH", config)
        .env("SEKIMORE_LANG", "en")
        .env_remove("SEKIMORE_TEST_SIGPIPE_PROBE")
        .args(args);
    c
}

#[test]
fn the_agent_cli_ends_by_sigpipe_when_its_reader_closes_after_the_first_line() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = agent_env(dir.path(), relay_answering(200_000));
    let (st, line, stderr) = into_a_closing_reader(sgw_agent(&env_file, &["whoami"]), true);
    assert_eq!(line, "line 000000\n", "{stderr}");
    assert_ended_by_sigpipe("sgw-agent whoami", st, &stderr);
}

/// The relays file `sgw-agent setup` saves: one command sidecar, `notes`, with `note list`.
fn relays_with_a_command_sidecar(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("relays.json");
    std::fs::write(
        &path,
        serde_json::json!({"relays": [{
            "name": "notes", "kind": "command", "available": true,
            "commands": [{"name": "note list", "about": "List the notes",
                          "permission": "notes:read", "granted": true}]
        }]})
        .to_string(),
    )
    .unwrap();
    path
}

/// A command sidecar's command is built from the relays file, not the CLI's own tree, and takes
/// the same path: one request to the relay, its answer printed.
#[test]
fn a_command_sidecars_command_ends_by_sigpipe_when_its_reader_closes_after_the_first_line() {
    let dir = tempfile::tempdir().unwrap();
    let env_file = agent_env(dir.path(), relay_answering(200_000));
    let mut c = sgw_agent(&env_file, &["notes", "note", "list"]);
    c.env(
        "SEKIMORE_RELAYS_FILE",
        relays_with_a_command_sidecar(dir.path()),
    );
    let (st, line, stderr) = into_a_closing_reader(c, true);
    assert_eq!(line, "line 000000\n", "{stderr}");
    assert_ended_by_sigpipe("sgw-agent notes note list", st, &stderr);
}

#[test]
fn a_relay_listing_ends_by_sigpipe_when_its_reader_closes_after_the_first_line() {
    let dir = tempfile::tempdir().unwrap();
    let config = relay_config(dir.path(), 5_000);
    let (st, line, stderr) = into_a_closing_reader(relay(&config, &["config"]), true);
    assert!(!line.is_empty(), "{stderr}");
    assert_ended_by_sigpipe("sekimore-relay config", st, &stderr);
}

#[cfg(feature = "host")]
#[test]
fn sgw_listings_end_by_sigpipe_when_nobody_reads() {
    // A group alone prints its commands, before sgw looks for a project or docker. `sgw` is
    // refused inside a dev container; `DEVCONTAINER` is cleared as tests/sgw.rs does.
    let mut c = Command::new(env!("CARGO_BIN_EXE_sgw"));
    c.env_remove("DEVCONTAINER")
        .env_remove("SGW_FORCE")
        .env("SEKIMORE_LANG", "en")
        .arg("store");
    let (st, _, stderr) = into_a_closing_reader(c, false);
    assert_ended_by_sigpipe("sgw store", st, &stderr);
}

/// Which disposition each command was given, as the command itself sees it. A binary without the
/// probe would run the command itself (`serve` forever), so it gets a few seconds and is killed.
fn probed(mut cmd: Command) -> String {
    let mut child = cmd
        .env("SEKIMORE_TEST_SIGPIPE_PROBE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    err.lines()
        .find_map(|l| l.strip_prefix("sigpipe: "))
        .unwrap_or_else(|| panic!("no probe line: {err}"))
        .to_string()
}

#[cfg(feature = "test-hooks")]
#[test]
fn serve_and_the_commands_that_hold_sockets_keep_sigpipe_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let config = relay_config(dir.path(), 1);
    // serve writes to sockets and to its children's pipes; check, unlock and var reach the
    // store's control socket; keyscan and login run ssh. The 0.3 commands: gateway, ready and
    // sidecar are long-running or talk to sockets; maint writes with its errors ignored (no panic
    // to avoid), and its siblings of db-stats change the database and the reload state
    for args in [
        &["serve"][..],
        &["check"],
        &["unlock"],
        &["store-status"],
        &["var", "list"],
        &["keyscan", "github.com"],
        &["login"],
        &["gateway"],
        &["ready"],
        &["sidecar", "github", "--socket", "/nonexistent/github.sock"],
        &["maint", "db-stats"],
        &["maint", "reload-status"],
    ] {
        assert_eq!(probed(relay(&config, args)), "ignored", "{args:?}");
    }
    for args in [&["config"][..], &["tokens"], &["agent", "whoami"]] {
        assert_eq!(probed(relay(&config, args)), "default", "{args:?}");
    }

    let env_file = agent_env(dir.path(), relay_answering(1));
    assert_eq!(probed(sgw_agent(&env_file, &["whoami"])), "default");
    assert_eq!(probed(sgw_agent(&env_file, &["setup"])), "ignored");
    let mut sidecar_cmd = sgw_agent(&env_file, &["notes", "note", "list"]);
    sidecar_cmd.env(
        "SEKIMORE_RELAYS_FILE",
        relays_with_a_command_sidecar(dir.path()),
    );
    assert_eq!(probed(sidecar_cmd), "default");
}

#[cfg(all(feature = "test-hooks", feature = "host"))]
#[test]
fn sgw_keeps_sigpipe_ignored_where_it_writes_to_a_child() {
    let sgw = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sgw"));
        c.env_remove("DEVCONTAINER")
            .env_remove("SGW_FORCE")
            .env("SEKIMORE_LANG", "en")
            .args(args);
        c
    };
    // the unlock commands write a passphrase to `docker exec -i`
    for args in [&["unlock-auto"][..], &["recreate"], &["whoami"]] {
        assert_eq!(probed(sgw(args)), "ignored", "{args:?}");
    }
    for args in [
        &["port", "sekimore-gw"][..],
        &["id", "sekimore-gw"],
        &["project"],
    ] {
        assert_eq!(probed(sgw(args)), "default", "{args:?}");
    }
}
