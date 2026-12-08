//! `entrypoint.sh` and `scripts/start-gateway.sh`: that the Rust core starts and the removed
//! Python one cannot be asked for (`SEKIMORE_CORE`), and how `sekimore-relay gateway --core` (the
//! log followers and the core) is kept running — started again when it exits, with a line naming
//! the exit code, never in a hot loop, and not at all once the script is told to stop. The same level as the tests of `scripts/start-relay.sh`
//! in `webui.rs`: the script run by bash with stand-ins.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("scripts/start-gateway.sh")
}

/// A stand-in `sekimore-relay` that logs each start and then runs `body`.
fn stand_in(dir: &Path, body: &str) -> (PathBuf, PathBuf) {
    let calls = dir.join("calls");
    let bin = dir.join("sekimore-relay");
    std::fs::write(
        &bin,
        format!("#!/bin/sh\necho \"$$ $*\" >> {}\n{body}\n", calls.display()),
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    (bin, calls)
}

/// The loop with `bin` as the gateway and the stand-ins of [`tools`] (a firewall that answers,
/// one stray Squid) beside it, in `bin`'s directory.
fn run(bin: &Path) -> Child {
    let (tools_dir, _) = tools(bin.parent().unwrap(), 0);
    run_core(bin, &tools_dir)
}

fn calls(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(String::from)
        .collect()
}

fn wait_until(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn stop(mut child: Child) -> String {
    send_signal(child.id(), "TERM");
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "the script did not stop on SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    err
}

fn send_signal(pid: u32, sig: &str) {
    Command::new("kill")
        .args([&format!("-{sig}"), &pid.to_string()])
        .status()
        .unwrap();
}

#[test]
fn start_gateway_skips_when_the_binary_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new("bash")
        .arg(script())
        .arg("--core")
        .env("SEKIMORE_RELAY_BIN", dir.path().join("nope"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("missing, skipping"));
}

/// A gateway that exits (a panic aborts it with 134) is started again, with the orchestrator's
/// config.yml, and the exit is said on stderr with its code.
#[test]
fn start_gateway_restarts_it_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let (bin, log) = stand_in(dir.path(), "exit 134");
    let child = run(&bin);
    wait_until("a second start", 10, || calls(&log).len() >= 2);
    let err = stop(child);
    let first = &calls(&log)[0];
    assert!(
        first.ends_with(" -v --config /var/lib/sekimore/config.yml gateway --core"),
        "{first}"
    );
    assert!(
        err.contains("[gateway] sekimore-relay gateway --core exited (rc=134);"),
        "{err}"
    );
    assert!(err.contains("starting it again in 2s"), "{err}");
}

/// One that cannot start (it exits at once, every time) is not run in a hot loop: the delay
/// doubles after each short run, 2s, 4s, 8s… up to 60s. In seven seconds that is three starts
/// (at 0s, 2s, 6s), where a fixed 2s would have made four.
#[test]
fn start_gateway_backs_off_from_one_that_cannot_start() {
    let dir = tempfile::tempdir().unwrap();
    let (bin, log) = stand_in(dir.path(), "exit 1");
    let child = run(&bin);
    std::thread::sleep(Duration::from_secs(7));
    let n = calls(&log).len();
    let err = stop(child);
    assert_eq!(n, 3, "{err}");
    assert!(
        err.contains("again in 2s") && err.contains("again in 4s") && err.contains("again in 8s"),
        "{err}"
    );
}

/// SIGTERM stops the loop at once, the running gateway with it, and nothing is started again —
/// whether it comes while the gateway runs or during the delay.
#[test]
fn start_gateway_stops_on_sigterm_and_starts_nothing_more() {
    let dir = tempfile::tempdir().unwrap();
    // runs until it is told to stop
    let (bin, log) = stand_in(dir.path(), "exec sleep 30");
    let child = run(&bin);
    wait_until("the gateway to start", 10, || !calls(&log).is_empty());
    let started = Instant::now();
    let err = stop(child);
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(!err.contains("exited"), "{err}");
    let pid = calls(&log)[0].split(' ').next().unwrap().to_string();
    // the gateway went with it
    wait_until("the gateway to end", 5, || {
        !Path::new(&format!("/proc/{pid}")).exists()
            || std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|s| s.contains(") Z "))
    });
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(calls(&log).len(), 1);

    // during the delay
    let dir = tempfile::tempdir().unwrap();
    let (bin, log) = stand_in(dir.path(), "exit 1");
    let child = run(&bin);
    wait_until("the first exit", 10, || !calls(&log).is_empty());
    std::thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    stop(child);
    assert!(started.elapsed() < Duration::from_secs(2));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(calls(&log).len(), 1);
}

// ---- --core: the Rust core under the loop --------------------------------------------------

/// Stand-ins for the commands the loop runs in core mode: `iptables-legacy` (answering with
/// `rc`), `pgrep` (a Squid the first time it is asked, then none) and `pkill`, each logging its
/// command line.
fn tools(dir: &Path, iptables_rc: i32) -> (PathBuf, PathBuf) {
    let bin = dir.join("tools");
    std::fs::create_dir_all(&bin).unwrap();
    let log = dir.join("tools.log");
    let write = |name: &str, body: &str| {
        let p = bin.join(name);
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\necho \"{name} $*\" >> {}\n{body}\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    write("iptables-legacy", &format!("exit {iptables_rc}"));
    let asked = dir.join("asked");
    write(
        "pgrep",
        &format!(
            "if [ -e {a} ]; then exit 1; fi; [ \"$*\" = \"-x squid\" ] && touch {a} && echo 4242 && exit 0; exit 1",
            a = asked.display()
        ),
    );
    write("pkill", "exit 0");
    (bin, log)
}

fn run_core(bin: &Path, tools: &Path) -> Child {
    Command::new("bash")
        .arg(script())
        .arg("--core")
        .env("SEKIMORE_RELAY_BIN", bin)
        .env(
            "PATH",
            format!("{}:{}", tools.display(), std::env::var("PATH").unwrap()),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// With --core the binary is asked for the core; after it exits the default deny is set again
/// and a Squid it left is stopped before the next start; the line says what is down.
#[test]
fn start_gateway_core_restarts_it_with_the_default_deny_and_no_stray_squid() {
    let dir = tempfile::tempdir().unwrap();
    let (bin, log) = stand_in(dir.path(), "exit 134");
    let (tools_dir, tools_log) = tools(dir.path(), 0);
    let child = run_core(&bin, &tools_dir);
    wait_until("a second start", 10, || calls(&log).len() >= 2);
    let err = stop(child);
    let first = &calls(&log)[0];
    assert!(
        first.ends_with(" -v --config /var/lib/sekimore/config.yml gateway --core"),
        "{first}"
    );
    assert!(
        err.contains(
            "[gateway] sekimore-relay gateway --core exited (rc=134); DNS does not answer"
        ),
        "{err}"
    );
    let t = calls(&tools_log);
    // after the exit: the deny; before the next start: a Squid left is stopped (one is, here)
    let kill = t
        .iter()
        .position(|l| l == "pkill -KILL -x squid")
        .expect("Squid stopped");
    let deny = t
        .iter()
        .position(|l| l == "iptables-legacy -P FORWARD DROP")
        .expect("the default deny set");
    assert!(
        t.contains(&"iptables-legacy -P INPUT DROP".to_string()),
        "{t:?}"
    );
    assert!(deny < kill, "{t:?}");
    assert!(
        err.contains("stopping the Squid the last run left (pid 4242)"),
        "{err}"
    );
}

/// A gateway that cannot set even the default deny after the core exits is not kept up: the
/// loop exits 1 (the container stops), and nothing is started again.
#[test]
fn start_gateway_core_stops_when_the_default_deny_cannot_be_set() {
    let dir = tempfile::tempdir().unwrap();
    let (bin, log) = stand_in(dir.path(), "exit 1");
    let (tools_dir, _) = tools(dir.path(), 1);
    let mut child = run_core(&bin, &tools_dir);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline, "the loop kept running");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(1));
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert!(err.contains("cannot set the default deny"), "{err}");
    assert_eq!(calls(&log).len(), 1);
}

/// SIGTERM waits for the core's cleanup before the script (PID 1 in the image) ends.
#[test]
fn start_gateway_core_waits_for_the_cleanup_on_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let cleaned = dir.path().join("cleaned");
    let (bin, log) = stand_in(
        dir.path(),
        &format!(
            "trap 'sleep 1; touch {}; exit 0' TERM\nwhile true; do sleep 0.1; done",
            cleaned.display()
        ),
    );
    let (tools_dir, _) = tools(dir.path(), 0);
    let child = run_core(&bin, &tools_dir);
    wait_until("the core to start", 10, || !calls(&log).is_empty());
    std::thread::sleep(Duration::from_millis(200));
    let err = stop(child);
    assert!(
        cleaned.exists(),
        "the script ended before the cleanup: {err}"
    );
    assert!(!err.contains("exited"), "{err}");
    assert_eq!(calls(&log).len(), 1);
}

/// Without --core it starts nothing: the mode that ran the log followers alone went with the
/// Python core, and a caller still asking for it is told so rather than given half a gateway.
#[test]
fn start_gateway_refuses_to_run_without_core() {
    let dir = tempfile::tempdir().unwrap();
    let (bin, log) = stand_in(dir.path(), "exit 0");
    let out = Command::new("bash")
        .arg(script())
        .env("SEKIMORE_RELAY_BIN", &bin)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("usage: start-gateway.sh --core"), "{err}");
    assert!(calls(&log).is_empty());
}

// ---- entrypoint.sh: which core starts ------------------------------------------------------

/// `entrypoint.sh` run with stand-ins for what it starts (`ulogd`, `update-alternatives`,
/// `squid`, `python`, `scripts/start-relay.sh`, `scripts/start-gateway.sh`), each logging its
/// command line. Returns the exit code, the log, once the background ones have written, and
/// stderr.
fn entrypoint(core: Option<&str>) -> (Option<i32>, Vec<String>, String) {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let app = dir.path().join("app");
    let bin = dir.path().join("bin");
    std::fs::create_dir_all(app.join("scripts")).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    let stand = |path: PathBuf, name: &str| {
        std::fs::write(
            &path,
            format!("#!/bin/sh\necho \"{name} $*\" >> {}\n", log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    stand(app.join("scripts/start-relay.sh"), "start-relay.sh");
    stand(app.join("scripts/start-gateway.sh"), "start-gateway.sh");
    stand(bin.join("sekimore-relay"), "sekimore-relay");
    for name in ["ulogd", "update-alternatives", "squid", "python"] {
        stand(bin.join(name), name);
    }
    let mut cmd = Command::new("bash");
    cmd.arg(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("entrypoint.sh"),
    )
    .env("SEKIMORE_APP_DIR", &app)
    .env("SEKIMORE_ULOGD_BIN", bin.join("ulogd"))
    .env("SEKIMORE_RELAY_BIN", bin.join("sekimore-relay"))
    .env(
        "PATH",
        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
    )
    .env_remove("SEKIMORE_CORE")
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    if let Some(c) = core {
        cmd.env("SEKIMORE_CORE", c);
    }
    let out = cmd.output().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let mut lines = calls(&log);
    lines.sort();
    (
        out.status.code(),
        lines,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The Rust core by default: `start-gateway.sh --core`, and nothing runs `python`.
#[test]
fn entrypoint_starts_the_rust_core_by_default() {
    for core in [None, Some(""), Some("rust")] {
        let (code, lines, _) = entrypoint(core);
        assert_eq!(code, Some(0), "{core:?}");
        assert!(
            lines.contains(&"start-gateway.sh --core".to_string()),
            "{core:?}: {lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("python")),
            "{core:?}: {lines:?}"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("start-gateway.sh"))
                .count(),
            1,
            "{lines:?}"
        );
        assert!(lines.contains(&"start-relay.sh ".to_string()), "{lines:?}");
        // #793: the approved configuration is written before anything reads it
        assert!(
            lines.contains(&"sekimore-relay config-approvals materialize".to_string()),
            "{lines:?}"
        );
    }
}

/// #793: the configuration the host approved is written first: `materialize` runs (and ends)
/// before the relay or the core is started.
#[test]
fn entrypoint_writes_the_approved_configuration_before_starting_anything() {
    let (_, _, _) = entrypoint(None);
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("entrypoint.sh"),
    )
    .unwrap();
    let at = |s: &str| {
        text.find(s)
            .unwrap_or_else(|| panic!("{s} not in entrypoint.sh"))
    };
    let m = at("config-approvals materialize");
    assert!(
        m < at("start-relay.sh\" &"),
        "materialize after the relay starts"
    );
    assert!(
        m < at("start-gateway.sh\" --core"),
        "materialize after the core starts"
    );
}

/// SEKIMORE_CORE=python, the fallback 0.3.0-alpha.7 had: the Python core is gone, and asking for
/// it starts nothing at all — not the Rust core in its place — and says why.
#[test]
fn entrypoint_refuses_the_removed_python_core_and_says_why() {
    let (code, lines, err) = entrypoint(Some("python"));
    assert_eq!(code, Some(1));
    assert!(lines.is_empty(), "{lines:?}");
    assert!(
        err.contains("the Python core was removed in sekimore-gw 0.3.0-alpha.8"),
        "{err}"
    );
    assert!(err.contains("remove SEKIMORE_CORE"), "{err}");
}

/// Anything else starts nothing at all: no core, no relay, not even ulogd.
#[test]
fn entrypoint_refuses_an_unknown_core() {
    for core in ["Python", "rust ", "both"] {
        let (code, lines, err) = entrypoint(Some(core));
        assert_eq!(code, Some(1), "{core:?}");
        assert!(lines.is_empty(), "{core:?}: {lines:?}");
        assert!(err.contains("Not starting"), "{core:?}: {err}");
    }
}

// ---- scripts/no-python.sh: the image's `python` ------------------------------------------------

/// What an `sgw` from before 0.3.0-alpha.5 runs in the gateway — `python -m src.maint …`, and
/// `python -c …` to wait for it — finds `/usr/local/bin/python`, which is this script: it runs
/// nothing it is given, says to update `sgw`, and exits 127 as a missing command would.
#[test]
fn the_images_python_runs_nothing_and_says_to_update_sgw() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("scripts/no-python.sh");
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    for argv in [
        vec!["-m", "src.maint", "db-stats", "--json"],
        vec!["-c", &format!("open('{}', 'w')", marker.display()) as &str],
        vec![],
    ] {
        let out = Command::new("sh")
            .arg(&script)
            .args(&argv)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(127), "{argv:?}");
        assert!(out.stdout.is_empty(), "{argv:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("this gateway has no Python") && err.contains("sgw update"),
            "{argv:?}: {err}"
        );
    }
    assert!(!marker.exists());
}
