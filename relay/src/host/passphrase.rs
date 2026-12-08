//! The secret store's passphrase, from wherever this host already keeps secrets (0.2.29).
//!
//! `unlock-auto` reads it and feeds it to `sekimore-relay unlock --stdin` down a pipe: never an
//! argument, never an environment variable. `keychain-set` puts it there once. The gateway learns
//! nothing new — the passphrase still arrives over the control socket, exactly as when typed.

use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context};
use zeroize::Zeroizing;

use crate::i18n::{t, tf};

use super::docker::{Docker, GATEWAY};
use super::hostkey::{self, LOGIN_KEYCHAIN, SECURITY, SECURITY_NOT_FOUND};

pub const SERVICE: &str = "sekimore-gw";
pub const DEFAULT_DIR: &str = "/etc/sekimore";

/// Whether this host is a Mac. There the Keychain is asked through `/usr/bin/security` by its
/// path, and nothing is looked up on PATH (#783): a directory there can be one of the home's,
/// which dev can write, so a `secret-tool` found on a Mac's PATH can only be a planted one.
fn on_macos() -> bool {
    // the tests choose: "keychain" is a Mac with a fake `security` on PATH, anything else a host
    // with no Keychain; never the real login Keychain
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os("SGW_TEST_PASSPHRASE_KEYCHAIN") {
        return v == "keychain";
    }
    cfg!(target_os = "macos")
}

/// The `security` that reads and writes the macOS Keychain; None where there is no Keychain.
fn keychain_security() -> Option<&'static str> {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("SGW_TEST_PASSPHRASE_KEYCHAIN").is_some() {
        return on_macos().then_some("security");
    }
    on_macos().then_some(SECURITY)
}

/// Whether to ask the Secret Service: off a Mac, when `secret-tool` is installed.
fn secret_service() -> bool {
    !on_macos() && have("secret-tool")
}

/// Reads the Keychain with these arguments: Ok(Some) what it printed, Ok(None) no such item,
/// Err what it said otherwise (locked, no way to ask, `security` missing).
pub type KeychainRead<'a> = &'a dyn Fn(&[&str]) -> Result<Option<String>, String>;

/// [`KeychainRead`] through this `security`.
fn keychain_find(program: &str, args: &[&str]) -> Result<Option<String>, String> {
    let a =
        hostkey::security(Path::new(program), args, None).map_err(|e| format!("{program}: {e}"))?;
    match a.code {
        Some(0) => Ok(Some(a.out.to_string())),
        Some(SECURITY_NOT_FOUND) => Ok(None),
        _ => Err(hostkey::said(&a)),
    }
}

/// `security`'s arguments to read the passphrase, printed on its stdout, from the login keychain.
fn keychain_find_args(project: &str) -> [&str; 7] {
    [
        "find-generic-password",
        "-s",
        SERVICE,
        "-a",
        project,
        "-w",
        LOGIN_KEYCHAIN,
    ]
}

/// `security`'s arguments to store the passphrase. `-w` last, with no value: `security` asks
/// for it itself, echo off and with a retype; `-w <value>` would put the passphrase in `ps` for as
/// long as the command runs. No keychain can be named after it (it would be taken for the value),
/// so this writes the default keychain, and the read back from the login keychain judges it.
fn keychain_add_args(project: &str) -> [&str; 7] {
    [
        "add-generic-password",
        "-U",
        "-s",
        SERVICE,
        "-a",
        project,
        "-w",
    ]
}

/// Where a passphrase was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub value: Zeroizing<String>,
    pub from: String,
}

/// The backends, asked in this order: the macOS Keychain, the Secret Service, a
/// `systemd-creds` file (tied to this machine's TPM or host key, so a copied disk carries no
/// usable passphrase), a plain root-owned file (the file itself is the secret, so it is last).
/// `run` is the command runner, injected for the tests: it returns stdout when the command
/// succeeds with output, None otherwise. `tried` lists what was consulted, because a backend that
/// is installed but answered nothing wants a different remedy than a host with no backend.
/// `keychain`: None asks no Keychain. A Keychain that did not answer is the error, never "none
/// stored", on which `unlock-auto` would exit 0.
pub fn lookup(
    project: &str,
    dir: &Path,
    keychain: Option<KeychainRead>,
    secret_service: bool,
    exists: impl Fn(&Path) -> bool,
    run: impl Fn(&str, &[&str]) -> Option<String>,
) -> Result<(Option<Found>, Vec<String>), String> {
    let mut tried = Vec::new();
    let found = |value: Option<String>, from: &str| {
        value
            .map(|v| v.trim_end_matches(['\n', '\r']).to_string())
            .filter(|v| !v.is_empty())
            .map(|v| Found {
                value: Zeroizing::new(v),
                from: from.to_string(),
            })
    };
    if let Some(keychain) = keychain {
        tried.push("the macOS Keychain".to_string());
        if let Some(f) = found(
            keychain(&keychain_find_args(project))?,
            "the macOS Keychain",
        ) {
            return Ok((Some(f), tried));
        }
    }
    if secret_service {
        tried.push("the Secret Service".to_string());
        if let Some(f) = found(
            run(
                "secret-tool",
                &["lookup", "service", SERVICE, "project", project],
            ),
            "the Secret Service",
        ) {
            return Ok((Some(f), tried));
        }
    }
    let cred = dir.join(format!("{project}.passphrase.cred"));
    if exists(&cred) {
        let c = cred.display().to_string();
        tried.push(c.clone());
        // read as ourselves first, sudo -n after; never an interactive sudo, this runs inside
        // recreate where a password prompt would hang an unattended restart
        let out = run(
            "systemd-creds",
            &["decrypt", &format!("--name={SERVICE}"), &c, "-"],
        )
        .or_else(|| {
            run(
                "sudo",
                &[
                    "-n",
                    "systemd-creds",
                    "decrypt",
                    &format!("--name={SERVICE}"),
                    &c,
                    "-",
                ],
            )
        });
        if let Some(f) = found(out, &c) {
            return Ok((Some(f), tried));
        }
    }
    let plain = dir.join(format!("{project}.passphrase"));
    if exists(&plain) {
        let p = plain.display().to_string();
        tried.push(p.clone());
        let out = run("cat", &[&p]).or_else(|| run("sudo", &["-n", "cat", &p]));
        if let Some(f) = found(out, &p) {
            return Ok((Some(f), tried));
        }
    }
    Ok((None, tried))
}

/// [`lookup`] on this host, as `unlock-auto` and `recreate`'s unlock both ask. Err: the
/// Keychain did not answer, said for the operator.
pub fn lookup_here(project: &str) -> anyhow::Result<(Option<Found>, Vec<String>)> {
    let security = keychain_security();
    let read = |args: &[&str]| keychain_find(security.unwrap_or(SECURITY), args);
    lookup(
        project,
        &passphrase_dir(),
        security.map(|_| &read as KeychainRead),
        secret_service(),
        |p| p.exists(),
        run_capture,
    )
    .map_err(|e| anyhow::anyhow!(tf("sgw.keychain.unavailable", &[("error", &e)])))
}

/// The command runner `lookup` uses for real: stdout of a command that exited 0 with output.
pub fn run_capture(program: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !o.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&o.stdout).into_owned();
    (!s.trim().is_empty()).then_some(s)
}

pub fn have(program: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|d| d.join(program).is_file())
}

pub fn passphrase_dir() -> std::path::PathBuf {
    std::env::var("SGW_PASSPHRASE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from(DEFAULT_DIR))
}

/// The argv `unlock-auto` runs in the gateway, and what goes down its stdin. Separate from the
/// running so a test can hold the shape: the passphrase is in the input and nowhere in argv.
pub fn unlock_invocation(found: &Found) -> (Vec<String>, Zeroizing<Vec<u8>>) {
    let argv = vec![
        "sekimore-relay".to_string(),
        "unlock".to_string(),
        "--stdin".to_string(),
    ];
    let mut input = Zeroizing::new(found.value.as_bytes().to_vec());
    input.push(b'\n');
    (argv, input)
}

/// Exit 0 with nothing stored: `recreate` runs this unconditionally, and a host that never set
/// a passphrase up is not a failed recreate.
pub fn unlock_auto(docker: &Docker, project: &str) -> anyhow::Result<i32> {
    let (found, tried) = lookup_here(project)?;
    let Some(found) = found else {
        let asked = if tried.is_empty() {
            String::new()
        } else {
            format!(" (asked: {})", tried.join(", "))
        };
        println!(
            "{}",
            tf(
                "sgw.unlock_auto.none",
                &[("project", project), ("asked", &asked)]
            )
        );
        return Ok(0);
    };
    println!("{}", tf("sgw.unlock_auto.from", &[("from", &found.from)]));
    let cid = docker.find_container(GATEWAY)?;
    let (argv, input) = unlock_invocation(&found);
    docker.exec_with_stdin(&cid, &argv, &input)
}

/// What the read back after `keychain-set`'s add found. The add succeeded, so no item in the
/// login keychain means it went to another default keychain; a Keychain that did not answer
/// says why.
fn read_back(
    r: Result<Option<String>, String>,
    project: &str,
) -> anyhow::Result<Zeroizing<String>> {
    match r {
        Ok(Some(s)) => Ok(Zeroizing::new(s)),
        Ok(None) => bail!(tf("sgw.keychain.not_login", &[("project", project)])),
        Err(e) => bail!(tf("sgw.keychain.unavailable", &[("error", &e)])),
    }
}

/// Reads a line with the terminal's echo off. Only for a terminal: the callers refuse a pipe.
fn read_secret(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    use std::io::{BufRead, Write};
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    // SAFETY: plain termios calls on fd 0, restored before returning on every path
    let restore = unsafe {
        let mut term: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(0, &mut term) != 0 {
            bail!("stdin is not a terminal");
        }
        let orig = term;
        term.c_lflag &= !libc::ECHO;
        libc::tcsetattr(0, libc::TCSANOW, &term);
        orig
    };
    let mut line = String::new();
    let r = std::io::stdin().lock().read_line(&mut line);
    unsafe {
        libc::tcsetattr(0, libc::TCSANOW, &restore);
    }
    eprintln!();
    r?;
    Ok(Zeroizing::new(
        line.trim_end_matches(['\n', '\r']).to_string(),
    ))
}

/// Put the passphrase into this host's own secret store, once. Read back afterwards: a store
/// that silently did not happen looks exactly like one that did, until the next recreate.
pub fn keychain_set(project: &str) -> anyhow::Result<i32> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        bail!(tf("sgw.needs_tty", &[("cmd", "keychain-set")]));
    }
    let dir = passphrase_dir();
    if let Some(security) = keychain_security() {
        let st = Command::new(security)
            .args(keychain_add_args(project))
            .status()
            .context("run security")?;
        if !st.success() {
            bail!(tf("sgw.keychain.none", &[("project", project)]));
        }
        let stored = read_back(
            keychain_find(security, &keychain_find_args(project)),
            project,
        )?;
        println!(
            "{}",
            tf(
                "sgw.keychain.stored",
                &[
                    ("backend", "the macOS Keychain"),
                    ("project", project),
                    ("n", &stored.trim_end().chars().count().to_string())
                ]
            )
        );
        return Ok(0);
    }
    if secret_service() {
        // Typed twice. Nothing here can tell a mistyped passphrase from the right one, and
        // stored wrong it fails at every recreate from now on rather than at the keyboard.
        let pass = read_secret(&tf("sgw.keychain.prompt", &[("project", project)]))?;
        let again = read_secret(&t("sgw.keychain.again"))?;
        if pass.is_empty() {
            bail!(t("sgw.keychain.empty"));
        }
        if *pass != *again {
            bail!(t("sgw.keychain.mismatch"));
        }
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                &format!("--label={SERVICE} {project}"),
                "service",
                SERVICE,
                "project",
                project,
            ])
            .stdin(Stdio::piped())
            .spawn()
            .context("run secret-tool")?;
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().context("no stdin on secret-tool")?;
            let mut input = Zeroizing::new(pass.as_bytes().to_vec());
            input.push(b'\n');
            stdin.write_all(&input)?;
        }
        child.wait()?;
        let stored = run_capture(
            "secret-tool",
            &["lookup", "service", SERVICE, "project", project],
        )
        .map(Zeroizing::new);
        if stored.as_deref().map(|s| s.trim_end_matches('\n')) != Some(pass.as_str()) {
            bail!(tf("sgw.keychain.readback", &[("project", project)]));
        }
        println!(
            "{}",
            tf(
                "sgw.keychain.stored",
                &[
                    ("backend", "the Secret Service"),
                    ("project", project),
                    ("n", &pass.chars().count().to_string())
                ]
            )
        );
        return Ok(0);
    }
    eprintln!(
        "{}",
        tf(
            "sgw.keychain.no_backend",
            &[("dir", &dir.display().to_string()), ("project", project)]
        )
    );
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backends_are_asked_in_order_and_the_first_answer_wins() {
        let dir = Path::new("/etc/sekimore");
        // installed, holds nothing
        let keychain = |_: &[&str]| Ok(None);
        let (f, tried) = lookup(
            "proj",
            dir,
            Some(&keychain),
            true,
            |_| true,
            |prog, _| match prog {
                "secret-tool" => Some("s3cret\n".into()),
                _ => panic!("{prog} must not be asked once one answered"),
            },
        )
        .unwrap();
        assert_eq!(f.unwrap().from, "the Secret Service");
        assert_eq!(tried, vec!["the macOS Keychain", "the Secret Service"]);
    }

    #[test]
    fn the_files_come_last_and_sudo_is_only_ever_non_interactive() {
        let dir = Path::new("/etc/sekimore");
        let calls: std::cell::RefCell<Vec<String>> = Default::default();
        let (f, tried) = lookup(
            "proj",
            dir,
            None,
            false,
            |p| p == Path::new("/etc/sekimore/proj.passphrase"),
            |prog, args| {
                calls
                    .borrow_mut()
                    .push(format!("{prog} {}", args.join(" ")));
                if prog == "sudo" {
                    Some("from-root\n".into())
                } else {
                    None
                }
            },
        )
        .unwrap();
        assert_eq!(f.unwrap().value.as_str(), "from-root");
        assert_eq!(tried, vec!["/etc/sekimore/proj.passphrase"]);
        let calls = calls.into_inner();
        assert_eq!(calls[0], "cat /etc/sekimore/proj.passphrase");
        assert_eq!(calls[1], "sudo -n cat /etc/sekimore/proj.passphrase");
    }

    #[test]
    fn nothing_stored_says_what_was_asked() {
        let (f, tried) =
            lookup("proj", Path::new("/x"), None, false, |_| false, |_, _| None).unwrap();
        assert!(f.is_none());
        assert!(tried.is_empty());
    }

    /// #783: the Keychain is read from the login keychain by name, through `/usr/bin/security`
    /// by its path (a home directory on PATH is dev's to write).
    #[test]
    fn the_keychain_is_read_by_security_s_path_from_the_login_keychain() {
        assert_eq!(SECURITY, "/usr/bin/security");
        let calls: std::cell::RefCell<Vec<String>> = Default::default();
        let keychain = |args: &[&str]| {
            calls.borrow_mut().push(args.join("|"));
            Ok(Some("s3cret\n".to_string()))
        };
        let (f, _) = lookup(
            "my proj",
            Path::new("/x"),
            Some(&keychain),
            false,
            |_| false,
            |prog, _| panic!("{prog} run"),
        )
        .unwrap();
        assert_eq!(f.unwrap().value.as_str(), "s3cret");
        assert_eq!(
            calls.into_inner(),
            vec!["find-generic-password|-s|sekimore-gw|-a|my proj|-w|login.keychain"]
        );
    }

    /// #783: a Keychain that did not answer (locked, say) is an error, never "none stored",
    /// and nothing after it is asked.
    #[test]
    fn a_keychain_that_did_not_answer_is_not_none_stored() {
        let keychain = |_: &[&str]| {
            Err("security: SecKeychainSearchCopyNext: User interaction is not allowed.".to_string())
        };
        let e = lookup(
            "proj",
            Path::new("/x"),
            Some(&keychain),
            true,
            |_| true,
            |prog, _| panic!("{prog} asked after a Keychain that did not answer"),
        )
        .unwrap_err();
        assert!(e.contains("User interaction is not allowed"), "{e}");
    }

    /// keychain-set's read back: no item in the login keychain after a successful add is a
    /// keychain other than login; one that did not answer says what it said.
    #[test]
    fn keychain_set_s_read_back_tells_the_cases_apart() {
        assert_eq!(&*read_back(Ok(Some("pw".into())), "proj").unwrap(), "pw");
        let e = read_back(Ok(None), "proj").unwrap_err().to_string();
        assert!(
            e.contains("security default-keychain") && e.contains("sgw store passphrase"),
            "{e}"
        );
        let e = read_back(Err("security: locked".into()), "proj")
            .unwrap_err()
            .to_string();
        assert!(e.contains("security: locked"), "{e}");
    }

    /// `security` asks for the passphrase itself: `-w` is the last word, with no value after it,
    /// so the passphrase is in no argv.
    #[test]
    fn keychain_set_leaves_the_passphrase_to_security_s_own_prompt() {
        let args = keychain_add_args("proj");
        assert_eq!(args.last(), Some(&"-w"));
        assert_eq!(args.iter().filter(|a| **a == "-w").count(), 1);
    }

    /// The adversarial shape: the passphrase must reach only the command's stdin. An argv that
    /// carried it would show it in `ps` for as long as the unlock runs.
    #[test]
    fn the_passphrase_travels_down_stdin_and_nowhere_else() {
        let found = Found {
            value: Zeroizing::new("hunter2".into()),
            from: "test".into(),
        };
        let (argv, input) = unlock_invocation(&found);
        assert_eq!(argv, vec!["sekimore-relay", "unlock", "--stdin"]);
        assert!(!argv.iter().any(|a| a.contains("hunter2")));
        assert_eq!(&**input, b"hunter2\n");
    }
}
