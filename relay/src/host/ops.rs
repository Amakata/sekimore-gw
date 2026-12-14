//! The operations, each a thin layer over `docker exec` into the gateway or the dev container.
//!
//! The commands that used to be `gw:*` and `relay:*` / `dev:*` mise tasks. A relay subcommand is
//! passed through with its arguments as they are; the only thing decided here is whether it
//! reads from the terminal (`Tty::Interactive`).

use anyhow::{bail, Context};

use crate::i18n::{t, tf};

use super::docker::{color_env, Docker, SidecarReport, Sides, Tty, DEV, GATEWAY};

/// The relay's subcommands that read from the person's terminal — a passphrase, a yes/no —
/// and so need `-t` whenever stdin is a terminal and refuse a pipe (#230). Everything else
/// follows the general rule.
pub const INTERACTIVE: &[&str] = &[
    "login",
    "logout",
    "unlock",
    "passphrase",
    "proxy-credential",
];

/// `unlock --stdin` is the one interactive command deliberately fed from a pipe.
pub fn relay_tty(argv: &[String]) -> Tty {
    match argv.first().map(String::as_str) {
        Some(sub) if INTERACTIVE.contains(&sub) => {
            if sub == "unlock" && argv.iter().any(|a| a == "--stdin") {
                Tty::Auto
            } else {
                Tty::Interactive
            }
        }
        _ => Tty::Auto,
    }
}

fn colours() -> Vec<(String, String)> {
    use std::io::IsTerminal;
    color_env(
        std::io::stdout().is_terminal(),
        std::env::var("SEKIMORE_COLOR").ok().as_deref(),
        std::env::var("NO_COLOR").ok().as_deref(),
    )
}

/// `sekimore-relay <argv…>` in the gateway. Empty argv is `check`, the way `sgw.sh gw` was.
pub fn relay(docker: &Docker, argv: &[String], no_tty: bool) -> anyhow::Result<i32> {
    let argv: Vec<String> = if argv.is_empty() {
        vec!["check".into()]
    } else {
        argv.to_vec()
    };
    let tty = if no_tty { Tty::Never } else { relay_tty(&argv) };
    let cid = docker.find_container(GATEWAY)?;
    let mut full = vec!["sekimore-relay".to_string()];
    full.extend(argv);
    docker.exec(&cid, None, tty, &colours(), &full)
}

/// #715: `sgw redact-test <file>`: the file is on the host, so it is read here and handed to the
/// gateway's `redact-test -` on stdin. Nothing leaves the gateway.
pub fn redact_test(
    docker: &Docker,
    sidecar: Option<&str>,
    file: &std::path::Path,
) -> anyhow::Result<i32> {
    let input = if file == std::path::Path::new("-") {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut b)?;
        b
    } else {
        std::fs::read(file).with_context(|| format!("read {}", file.display()))?
    };
    let cid = docker.find_container(GATEWAY)?;
    docker.exec_with_stdin(&cid, &redact_test_argv(sidecar), &input)
}

fn redact_test_argv(sidecar: Option<&str>) -> Vec<String> {
    let mut argv = vec!["sekimore-relay".to_string(), "redact-test".to_string()];
    if let Some(s) = sidecar {
        argv.extend(["--sidecar".to_string(), s.to_string()]);
    }
    argv.push("-".to_string());
    argv
}

/// Any command in the gateway, as root (`sgw shell`, the maintenance scripts, the audit log).
pub fn gateway(docker: &Docker, argv: &[String], tty: Tty) -> anyhow::Result<i32> {
    let cid = docker.find_container(GATEWAY)?;
    docker.exec(&cid, None, tty, &colours(), argv)
}

/// `maint <name> <args…>` in the gateway: the log DB and the reload window.
///
/// A gateway from 0.3.0-alpha.5 on has it in its relay (`sekimore-relay maint`); an older one only
/// as `python -m src.maint`, which this `sgw` keeps using for it. Which one is asked first,
/// without side effects ([`gateway_has_rust_maint`]), so a command is never run twice. A gateway
/// from 0.3.0-alpha.8 on has no Python at all: its `python` only tells an older `sgw` to update.
pub fn maint(docker: &Docker, name: &str, args: &[String], no_tty: bool) -> anyhow::Result<i32> {
    let cid = docker.find_container(GATEWAY)?;
    let argv = maint_argv(gateway_has_rust_maint(docker, &cid), name, args);
    docker.exec(
        &cid,
        None,
        if no_tty { Tty::Never } else { Tty::Auto },
        &colours(),
        &argv,
    )
}

/// `sekimore-relay maint --help` answers 0 in a gateway whose relay has `maint`; an older relay
/// refuses the word (clap's 2), and anything else — no relay, no container — is not a yes either.
pub fn gateway_has_rust_maint(docker: &Docker, cid: &str) -> bool {
    let probe = [
        "sekimore-relay".to_string(),
        "maint".to_string(),
        "--help".to_string(),
    ];
    matches!(docker.exec_capture(cid, None, &probe), Ok(c) if c.code == 0)
}

/// The argv of `maint <name> <args…>`: the relay's when the gateway has it, Python's otherwise.
pub fn maint_argv(rust: bool, name: &str, args: &[String]) -> Vec<String> {
    let mut argv: Vec<String> = if rust {
        vec!["sekimore-relay".into(), "maint".into()]
    } else {
        vec!["python".into(), "-m".into(), "src.maint".into()]
    };
    argv.push(name.into());
    argv.extend(args.iter().cloned());
    argv
}

/// `sgw signing-key`: the public key dev's commits are signed with — the host's, through the
/// gateway — or a line on stderr and exit 1 when none is in use (#756). `fix` is what to do on the
/// host ([`signing_fix`]).
pub fn signing_key_in_dev(fix: &str) -> String {
    // `fix` is sgw's own text and a key name, neither of which holds a quote
    format!(
        r#"k=$(git config --get user.signingkey 2>/dev/null)
if [ "$(git config --get commit.gpgsign 2>/dev/null)" = true ] && [ -n "$k" ] && [ -f "$k" ]; then cat "$k"; exit 0; fi
echo 'commit signing: not configured — {}' >&2
exit 1"#,
        fix.replace('\'', "")
    )
}

/// #859: the per-person value config.yml names as the signing key's fingerprint
/// (`relay.signing_key.fingerprint: "{signing_key}"`), if it does.
///
/// Only that one entry is read: a config.yml the gateway would refuse for another reason still
/// says what the signing key is.
pub fn signing_var(project: &super::project::Project) -> Option<String> {
    let text = super::config_gate::read_request(project).ok()?;
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text).ok()?;
    let fp = v.get("relay")?.get("signing_key")?.get("fingerprint")?;
    crate::config::fingerprint_var(fp.as_str()?)
}

/// What to do on the host when dev signs with nothing. #859: with a per-person fingerprint the key
/// is configured already, and this person's value is what is missing.
pub fn signing_fix(project: &super::project::Project) -> String {
    match signing_var(project) {
        Some(k) => format!(
            "on the host, sgw var set {k} (the SHA256:… of your signing key) and ssh-add that key, then sgw refresh"
        ),
        None => "on the host, set relay.signing_key in config.yml, ssh-add that key, sgw recreate, then Rebuild Container".to_string(),
    }
}

/// A command in the dev container as the vscode user; empty is a zsh.
pub fn dev(docker: &Docker, argv: &[String], no_tty: bool) -> anyhow::Result<i32> {
    let argv: Vec<String> = if argv.is_empty() {
        vec!["zsh".into()]
    } else {
        argv.to_vec()
    };
    let cid = docker.find_container(DEV)?;
    docker.exec(
        &cid,
        Some("vscode"),
        if no_tty { Tty::Never } else { Tty::Auto },
        &[],
        &argv,
    )
}

fn dev_sh(docker: &Docker, script: &str) -> anyhow::Result<i32> {
    dev(
        docker,
        &["sh".to_string(), "-c".to_string(), script.to_string()],
        true,
    )
}

pub fn logs(docker: &Docker, tail: u32) -> anyhow::Result<i32> {
    let cid = docker.find_container(GATEWAY)?;
    docker.run(&[
        "logs".into(),
        "-f".into(),
        "--tail".into(),
        tail.to_string(),
        cid,
    ])
}

/// #731: `docker restart` the gateway, then each sidecar, naming every container; then the
/// unlock step when the gateway was restarted. 1 when a sidecar is not running afterwards (named
/// on stderr), after the rest is done. #842: `config_changed` (a configuration approved for this
/// start) runs dev's setup again after the gateway, as `recreate` does: dev's `sgw-agent` keeps
/// the sidecars its last setup saw until then. #881: the unlock comes before that setup, which
/// reads the signing key's `{name}` from the store.
pub fn restart(
    docker: &Docker,
    project: &super::project::Project,
    no_tty: bool,
    sides: Sides,
    config_changed: bool,
) -> anyhow::Result<i32> {
    if sides.gateway {
        let cid = docker.find_container(GATEWAY)?;
        let rc = docker.run(&["restart".into(), cid.clone()])?;
        if rc != 0 {
            return Ok(rc);
        }
        println!("restarted: {GATEWAY} ({})", docker.container_name(&cid));
    }
    let mut rc = 0;
    if sides.sidecars {
        match docker.restart_sidecars(sides.gateway) {
            Ok(report) => rc = sidecars_outcome(&report, sides),
            // the gateway was restarted: its unlock still follows
            Err(e) if sides.gateway => {
                eprintln!("{e:#}");
                rc = 1;
            }
            Err(e) => return Err(e),
        }
    }
    if !sides.gateway {
        return Ok(rc);
    }
    // #362: a restarted gateway comes back with its store locked, and nothing said so. #881:
    // opened before dev's setup, which asks for the signing key a `{name}` holds
    let open = unlock_if_locked(docker, &project.name(), no_tty);
    if config_changed {
        // the setup reads the sidecars off the relay: one still starting would change nothing
        docker.wait_gateway_ready();
        if !open {
            signing_waits_for_unlock(project);
        }
        dev_setup(
            docker,
            "sgw.restart.dev_setup",
            "sgw.restart.dev_setup_failed",
        );
    }
    Ok(rc)
}

/// #881: dev's setup runs on a store left locked. With a per-person signing key it cannot read the
/// key, and says so in dev; this says what the operator runs afterwards. Nothing for a project
/// whose key, if any, is written in config.yml.
fn signing_waits_for_unlock(project: &super::project::Project) {
    if let Some(k) = signing_var(project) {
        println!(
            "{}",
            tf(
                "sgw.signing.waits_for_unlock",
                &[("key", &format!("{{{k}}}"))]
            )
        );
    }
}

/// dev's setup again (`SETUP_IN_DEV`), under the heading `heading`, when dev is up; a setup that
/// does not finish is said (`failed`, with `sgw refresh`).
fn dev_setup(docker: &Docker, heading: &str, failed: &str) {
    if docker.find_container(DEV).is_ok() {
        println!("{}", t(heading));
        match dev_sh(docker, SETUP_IN_DEV) {
            Ok(0) => {}
            _ => eprintln!("{}", t(failed)),
        }
    }
}

/// #731: the exit status once the sidecars are done: 1, with one line naming them, when any is
/// not running; 1 too when only the sidecars were asked for and compose could not say which
/// they are (said already).
fn sidecars_outcome(report: &SidecarReport, sides: Sides) -> i32 {
    let mut failed: Vec<&str> = Vec::new();
    for f in &report.failed {
        if !failed.contains(&f.as_str()) {
            failed.push(f);
        }
    }
    if !failed.is_empty() {
        eprintln!(
            "{}",
            tf("sgw.sidecars.failed", &[("services", &failed.join(" "))])
        );
        return 1;
    }
    i32::from(report.compose_unread && !sides.gateway)
}

/// The store's state word (`unlocked` / `locked` / `not initialised`), waiting a little for a
/// gateway that has just started to open its control socket. Empty when it never answered.
fn store_state(docker: &Docker) -> String {
    let argv = ["sekimore-relay".to_string(), "store-status".to_string()];
    for _ in 0..20 {
        // no gateway at all is not one still starting: the command after this says so
        let Ok(cid) = docker.find_container(GATEWAY) else {
            return String::new();
        };
        if let Ok(out) = docker.exec_capture(&cid, None, &argv) {
            let word = out.stdout.trim();
            if out.code == 0 && !word.is_empty() {
                return word.to_string();
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    String::new()
}

/// #362: the one unlock step. A store already open, or one with no passphrase yet, is left alone;
/// a locked one is opened from the keychain if a passphrase is stored there, else by asking on
/// this terminal, else the operator is told the command. Never fails the command it runs for:
/// a command that needs the store says so itself. #881: false when the store is left locked, so
/// what runs next can say what waits for `sgw unlock`; true when it is open, or was not locked.
/// False too when the gateway never answered: nothing says the store is open.
pub fn unlock_if_locked(docker: &Docker, project: &str, no_tty: bool) -> bool {
    match unlock_from_stored(docker, project) {
        Stored::Open => true,
        Stored::Unanswered => false,
        Stored::Locked if can_ask(no_tty) => unlock_on_terminal(docker, no_tty),
        Stored::Locked => {
            println!("{}", t("sgw.recreate.left_locked"));
            false
        }
    }
}

/// #881: where the unlock step left the store before anyone is asked anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stored {
    /// Open, or not locked (no passphrase yet)
    Open,
    /// Locked, and no stored passphrase opened it
    Locked,
    /// The gateway did not say
    Unanswered,
}

/// The unlock step without the terminal: the store's state, and a passphrase stored on this
/// host (the Keychain, the cred file) if it is locked. `SGW_NO_AUTO_UNLOCK` leaves it locked.
fn unlock_from_stored(docker: &Docker, project: &str) -> Stored {
    match store_state(docker).as_str() {
        "locked" => {}
        "" => return Stored::Unanswered,
        _ => return Stored::Open,
    }
    if std::env::var_os("SGW_NO_AUTO_UNLOCK").is_some() {
        return Stored::Locked;
    }
    // a Keychain that did not answer is said, then the terminal is asked as with none stored
    let found = super::passphrase::lookup_here(project)
        .map_err(|e| eprintln!("{e}"))
        .ok()
        .and_then(|(found, _)| found);
    if let Some(found) = found {
        println!("{}", tf("sgw.unlock_auto.from", &[("from", &found.from)]));
        let (argv, input) = super::passphrase::unlock_invocation(&found);
        if let Ok(cid) = docker.find_container(GATEWAY) {
            if matches!(docker.exec_with_stdin(&cid, &argv, &input), Ok(0)) {
                return Stored::Open;
            }
        }
    }
    Stored::Locked
}

/// Whether the unlock step may ask on this terminal.
fn can_ask(no_tty: bool) -> bool {
    use std::io::IsTerminal;
    !no_tty
        && std::env::var_os("SGW_NO_AUTO_UNLOCK").is_none()
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
}

/// The unlock step's last resort: the passphrase typed here. True when it opened the store.
fn unlock_on_terminal(docker: &Docker, no_tty: bool) -> bool {
    println!("{}", t("sgw.unlock.asking"));
    if matches!(relay(docker, &["unlock".to_string()], no_tty), Ok(0)) {
        return true;
    }
    println!("{}", t("sgw.recreate.left_locked"));
    false
}

/// #362: the relay commands that read or write the store. Run after the unlock step, so a locked
/// store is opened first instead of failing them.
pub fn needs_store(sub: &str, args: &[String]) -> bool {
    matches!(
        sub,
        "login" | "logout" | "whoami" | "var" | "proxy-credential" | "store-export"
    ) && !args.iter().any(|a| a == "-h" || a == "--help")
}

/// `recreate`, then the automatic unlock unless told not to (`--no-unlock`, or
/// `SGW_NO_AUTO_UNLOCK` in the environment). #731: the gateway and the sidecars, or the one side
/// `sides` names; dev's setup and the unlock follow the gateway's recreate only. 1 when a sidecar
/// is not running afterwards (named on stderr), after the rest is done. #881: the unlock comes
/// before dev's setup, which reads the signing key's `{name}` from the store.
pub fn recreate(
    docker: &Docker,
    project: &super::project::Project,
    no_unlock: bool,
    no_tty: bool,
    sides: Sides,
) -> anyhow::Result<i32> {
    let report = docker.recreate(sides)?;
    if !sides.gateway {
        return Ok(sidecars_outcome(&report, sides));
    }
    // `docker.recreate` has waited for the new gateway to answer
    let auto = !no_unlock && std::env::var_os("SGW_NO_AUTO_UNLOCK").is_none();
    // #362: the keychain or the cred file first — nobody is asked anything yet
    let stored = if auto {
        unlock_from_stored(docker, &project.name())
    } else {
        Stored::Locked
    };
    // #881: the terminal is asked only after dev's setup: an answer that comes late, or a Ctrl-C,
    // must not leave dev on the old gateway's address
    let ask = auto && stored == Stored::Locked && can_ask(no_tty);
    if stored == Stored::Locked && !ask {
        println!("{}", t("sgw.recreate.left_locked"));
    }
    if stored != Stored::Open && !ask {
        signing_waits_for_unlock(project);
    }
    // #274: a dev container already up keeps the old gateway's address in /etc/resolv.conf and
    // its default route; Docker may hand the new container another one. The setup points dev
    // at whatever answers on port 53 now, whether or not the store was opened
    dev_setup(
        docker,
        "sgw.recreate.dev_setup",
        "sgw.recreate.dev_setup_failed",
    );
    if ask {
        if unlock_on_terminal(docker, no_tty) {
            // the setup above could not read a per-person signing key; now it can
            if signing_var(project).is_some() {
                dev_setup(
                    docker,
                    "sgw.recreate.dev_setup_signing",
                    "sgw.recreate.dev_setup_failed",
                );
            }
        } else {
            signing_waits_for_unlock(project);
        }
    }
    Ok(sidecars_outcome(&report, sides))
}

/// The whole stack, dev container included, gone; the volumes stay. Also the way out of a start
/// that fails with "network … already exists".
pub fn down(docker: &Docker, project: &super::project::Project) -> anyhow::Result<i32> {
    docker.down(&project.compose_project_name())
}

/// The Web UI in a browser, at whatever host port the gateway publishes 8080 on. 127.0.0.1, not
/// localhost: the template publishes on IPv4 loopback only (#750), and localhost may try ::1 first.
pub fn web(docker: &Docker) -> anyhow::Result<i32> {
    let port = docker.port(GATEWAY, 8080)?;
    let url = format!("http://127.0.0.1:{port}");
    println!("{url}");
    // #799: the system's opener by its path, never one on PATH
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    if let Ok(mut c) = super::sysbin::command(opener) {
        let _ = c.arg(&url).status();
    }
    Ok(0)
}

/// The setup in dev, as root with the whole environment: `sgw-agent setup` (base 0.2.51 and
/// later), or agent-setup.sh with every SEKIMORE_* variable named to sudo on an older base.
pub const SETUP_IN_DEV: &str = r#"set -e
if [ -x /usr/local/bin/sgw-agent ] && [ -z "${SGW_AGENT_SETUP:-}" ]; then exec sudo -E /usr/local/bin/sgw-agent setup; fi
agent_setup=${SGW_AGENT_SETUP:-/usr/local/bin/sekimore-agent-setup.sh}
vars=$(env | sed -n "s/^\(SEKIMORE_[A-Za-z0-9_]*\)=.*/\1/p" | sort -u | paste -sd, -)
if [ -n "$vars" ]; then sudo --preserve-env="$vars" "$agent_setup"; else sudo "$agent_setup"; fi"#;

/// Run the gateway's agent setup again in dev, the way postStart does, so the ~/.ssh/config
/// Host blocks and the upstream proxy environment follow config.yml without Rebuild Container
/// (base #97).
pub fn refresh(docker: &Docker) -> anyhow::Result<i32> {
    println!("{}", t("sgw.refresh.setup"));
    let rc = dev_sh(docker, SETUP_IN_DEV)?;
    if rc != 0 {
        bail!(t("sgw.refresh.failed"));
    }
    println!();
    println!("{}", t("sgw.refresh.hosts"));
    let rc = dev_sh(
        docker,
        r#"b=$(sed -n "/^# >>> sekimore-relay >>>/,/^# <<< sekimore-relay <<</p" ~/.ssh/config 2>/dev/null)
if [ -n "$b" ]; then printf '%s\n' "$b"; printf '%s\n' "$b" | sed -n 's/^Host /wrote: Host /p'; else exit 3; fi"#,
    )?;
    if rc == 3 {
        println!("{}", t("sgw.refresh.no_hosts"));
    }
    println!();
    println!("{}", t("sgw.refresh.proxy"));
    let rc = dev_sh(
        docker,
        r#"test -f /etc/profile.d/sekimore-proxy.sh || exit 3
grep -E "^export (HTTP_PROXY|NO_PROXY)=" /etc/profile.d/sekimore-proxy.sh || true"#,
    )?;
    if rc == 3 {
        println!("{}", t("sgw.refresh.no_proxy"));
    } else {
        println!("{}", t("sgw.refresh.proxy_present"));
    }
    println!();
    println!("{}", t("sgw.refresh.done"));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #715: the file is sent on stdin (`-`); the gateway cannot see a host path.
    #[test]
    fn redact_test_hands_the_text_to_the_gateway_on_stdin() {
        assert_eq!(
            redact_test_argv(None),
            ["sekimore-relay", "redact-test", "-"]
        );
        assert_eq!(
            redact_test_argv(Some("wiki")),
            ["sekimore-relay", "redact-test", "--sidecar", "wiki", "-"]
        );
    }

    #[test]
    fn maint_runs_in_the_relay_when_the_gateway_has_it_and_in_python_otherwise() {
        let args = vec!["--json".to_string()];
        assert_eq!(
            maint_argv(true, "db-stats", &args),
            ["sekimore-relay", "maint", "db-stats", "--json"]
        );
        assert_eq!(
            maint_argv(false, "db-stats", &args),
            ["python", "-m", "src.maint", "db-stats", "--json"]
        );
    }

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_commands_that_read_from_the_terminal_are_interactive() {
        assert_eq!(
            relay_tty(&v(&["login", "--upstream", "x"])),
            Tty::Interactive
        );
        assert_eq!(relay_tty(&v(&["unlock"])), Tty::Interactive);
        assert_eq!(relay_tty(&v(&["passphrase"])), Tty::Interactive);
        assert_eq!(
            relay_tty(&v(&["proxy-credential", "set"])),
            Tty::Interactive
        );
        assert_eq!(relay_tty(&v(&["check"])), Tty::Auto);
        assert_eq!(relay_tty(&v(&["keyscan", "h"])), Tty::Auto);
        assert_eq!(
            relay_tty(&v(&["store-import"])),
            Tty::Auto,
            "fed from a pipe by design"
        );
    }

    #[test]
    fn unlock_from_stdin_is_the_exception() {
        assert_eq!(relay_tty(&v(&["unlock", "--stdin"])), Tty::Auto);
    }
}
