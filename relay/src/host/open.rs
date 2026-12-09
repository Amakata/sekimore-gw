//! `sgw open`: VS Code without the operator's ssh-agent reaching it.
//!
//! The launchd dance (`vscode.sh`: unset `SSH_AUTH_SOCK` in launchd, start the app directly
//! rather than through `open`, check the app's environment afterwards, and put it back before a
//! Docker Desktop restart) is macOS-specific and long. It is embedded here as it is and run by
//! the system's bash with the system's PATH (#799), so `sgw` is one binary without porting it
//! line by line; the port waits for the day `open` has to differ per target (a sandbox is
//! reached with Remote-SSH, not this). VS Code itself is found here, never on PATH.

use std::path::{Path, PathBuf};

use anyhow::Context;

use super::docker::{Docker, GATEWAY};
use crate::i18n::{t, tf};

const VSCODE_SH: &str = include_str!("../../share/vscode.sh");

/// `mode`: None launches; `--check` and `--restore-agent-env` as the script takes them.
pub fn run(docker: &Docker, project_root: &Path, mode: Option<&str>) -> anyhow::Result<i32> {
    if mode.is_none() {
        println!("{}", t("sgw.open.title"));
        println!();
    }
    // #799: the system's bash, the script as an argument (no file in a temporary directory, which
    // on macOS is under /var/folders, shared with containers), the system's PATH
    let mut cmd = super::sysbin::command("bash").map_err(anyhow::Error::msg)?;
    // -p: no BASH_ENV / ENV file read and no function imported from the environment, which a
    // shell rc in the home could have set; and none of them handed on to what the script runs
    cmd.arg("-p").arg("-c").arg(VSCODE_SH).arg("vscode.sh");
    cmd.env_remove("BASH_ENV").env_remove("ENV");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("BASH_FUNC_") {
            cmd.env_remove(k);
        }
    }
    if let Some(m) = mode {
        cmd.arg(m);
    }
    cmd.env("SGW_OPEN_ROOT", project_root);
    // the script's hints then name sgw's commands, not the mise tasks
    cmd.env("SGW_CLI", "1");
    // VS Code gets the operator's PATH back: its Dev Containers extension runs docker from it
    cmd.env(
        "SGW_USER_PATH",
        std::env::var_os("PATH").unwrap_or_default(),
    );
    let judge = super::docker_bin::Judge::here();
    let explicit = std::env::var_os(VSCODE_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    match choose_vscode(explicit.as_deref(), &vscode_candidates(), &judge) {
        Ok(Some((p, how))) => {
            if explicit.is_some() {
                if let Some(why) = judge.untrusted(&p) {
                    eprintln!(
                        "{}",
                        tf(
                            "sgw.open.vscode_unprotected",
                            &[
                                ("path", &p.display().to_string()),
                                ("why", &why),
                                ("env", VSCODE_ENV)
                            ]
                        )
                    );
                }
            }
            cmd.env("SGW_VSCODE", p).env("SGW_VSCODE_HOW", how);
        }
        Ok(None) => {
            cmd.env_remove("SGW_VSCODE");
        }
        // only launching runs it; the reports go on without it
        Err(e) if mode.is_none() => anyhow::bail!(e),
        Err(e) => {
            eprintln!("{e}");
            cmd.env_remove("SGW_VSCODE");
        }
    }
    let st = cmd.status().context("run vscode.sh")?;
    let code = st.code().unwrap_or(1);
    if mode.is_some() || code != 0 {
        return Ok(code);
    }
    // The secret store: locked, the relay cannot take the upstream credentials out of it. When
    // the gateway is up, the unlock happens here, while the operator is at this terminal; when
    // it is not, it comes after "Reopen in Container" and is one of the next steps.
    println!();
    let mut unlock_later = true;
    if let Ok(cid) = docker.find_container(GATEWAY) {
        let state = docker
            .exec_capture(
                &cid,
                None,
                &["sekimore-relay".into(), "store-status".into()],
            )
            .map(|c| c.stdout.trim().to_string())
            .unwrap_or_default();
        if state == "unlocked" {
            println!("{}", t("sgw.open.store_unlocked"));
            unlock_later = false;
        } else if !state.is_empty() {
            println!("{}", tf("sgw.open.store_locked", &[("state", &state)]));
            match super::ops::relay(docker, &["unlock".into()], false) {
                Ok(0) => unlock_later = false,
                _ => eprintln!("{}", t("sgw.open.store_left_locked")),
            }
        }
    }
    println!();
    println!("{}", t("sgw.open.next_hdr"));
    println!("  1. {}", t("sgw.open.next_reopen"));
    // #793: the gateway runs nothing until config.yml is approved on this host
    println!("  2. {}", t("sgw.open.next_approve"));
    if unlock_later {
        println!("  3. {}", t("sgw.open.next_unlock"));
        println!("  4. {}", t("sgw.open.next_verify"));
    } else {
        println!("  3. {}", t("sgw.open.next_verify"));
    }
    Ok(0)
}

/// #799: where VS Code is looked for: on macOS the app (its `code` CLI is inside it, at
/// `Contents/Resources/app/bin/code`), elsewhere the `code` CLI. Never PATH, never the home.
#[cfg(target_os = "macos")]
const VSCODE_CANDIDATES: &[&str] = &[
    "/Applications/Visual Studio Code.app",
    "/Applications/Visual Studio Code - Insiders.app",
];
#[cfg(not(target_os = "macos"))]
const VSCODE_CANDIDATES: &[&str] = &[
    "/usr/bin/code",
    "/usr/share/code/bin/code",
    "/snap/bin/code",
    "/usr/bin/code-insiders",
    "/usr/share/code-insiders/bin/code-insiders",
    "/snap/bin/code-insiders",
];

/// The host's variable that names VS Code when it is elsewhere.
#[cfg(target_os = "macos")]
const VSCODE_ENV: &str = "SEKIMORE_VSCODE_APP";
#[cfg(not(target_os = "macos"))]
const VSCODE_ENV: &str = "SEKIMORE_VSCODE_CODE";

/// The candidates, unless the tests name their own.
fn vscode_candidates() -> Vec<PathBuf> {
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os("SGW_TEST_VSCODE_CANDIDATES") {
        return std::env::split_paths(&v)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
    }
    VSCODE_CANDIDATES.iter().map(PathBuf::from).collect()
}

/// VS Code to run, and how it was found: `explicit` (named on the host) as it is, else the first
/// candidate there that the dev container cannot have replaced. Ok(None): none is there. Err:
/// every one there is where the dev container can write it (the home, a shared directory), said
/// with how to name one anyway.
pub fn choose_vscode(
    explicit: Option<&Path>,
    candidates: &[PathBuf],
    judge: &super::docker_bin::Judge,
) -> Result<Option<(PathBuf, String)>, String> {
    if let Some(p) = explicit {
        if !p.is_absolute() {
            return Err(format!(
                "{VSCODE_ENV} must be an absolute path: {}",
                p.display()
            ));
        }
        return Ok(Some((p.to_path_buf(), VSCODE_ENV.to_string())));
    }
    let mut refused = None;
    for found in candidates.iter().filter(|c| c.exists()) {
        match judge.untrusted(found) {
            None => return Ok(Some((found.clone(), "fixed path".to_string()))),
            Some(why) => {
                refused.get_or_insert((found, why));
            }
        }
    }
    match refused {
        None => Ok(None),
        Some((found, why)) => Err(tf(
            "sgw.open.vscode_refused",
            &[
                ("path", &found.display().to_string()),
                ("why", &why),
                ("env", VSCODE_ENV),
            ],
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::docker_bin::Judge;

    /// #799: the first candidate there; one in the home refused, saying the variable that names
    /// it anyway; named on the host, run as named.
    #[test]
    fn vscode_is_a_fixed_path_outside_the_home_or_named_on_the_host() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let judge = Judge {
            homes: vec![home.clone()],
            shared: vec![],
        };
        let (gone, sys, mine) = (
            t.path().join("gone/code"),
            t.path().join("sys/code"),
            home.join(".local/bin/code"),
        );
        for p in [&sys, &mine] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "").unwrap();
        }
        assert_eq!(
            choose_vscode(None, &[gone.clone(), sys.clone()], &judge),
            Ok(Some((sys.clone(), "fixed path".into())))
        );
        assert_eq!(
            choose_vscode(None, std::slice::from_ref(&gone), &judge),
            Ok(None)
        );
        // a refused one is passed over for a trusted one after it
        assert_eq!(
            choose_vscode(None, &[mine.clone(), sys.clone()], &judge),
            Ok(Some((sys.clone(), "fixed path".into())))
        );
        let why = choose_vscode(None, &[gone.clone(), mine.clone()], &judge).unwrap_err();
        assert!(
            why.contains("in the home directory") && why.contains(VSCODE_ENV),
            "{why}"
        );
        assert_eq!(
            choose_vscode(Some(&mine), std::slice::from_ref(&sys), &judge),
            Ok(Some((mine.clone(), VSCODE_ENV.into())))
        );
        assert!(choose_vscode(Some(Path::new("code")), &[], &judge).is_err());
    }

    /// #799: the script is bash's argument, so its own process (and each subshell's) reads as the
    /// whole script in `ps`; not_self drops those lines, by marker and by pid, and keeps the rest.
    #[test]
    fn the_script_never_counts_its_own_shell_as_vs_code() {
        let def = VSCODE_SH
            .lines()
            .find(|l| l.starts_with("not_self() {"))
            .unwrap();
        let script = format!(
            "{def}\nprintf '%s\\n' \"  41 /bin/bash -p -c ... # sgw-vscode-sh-self ...\" \
             \"$$ /bin/bash -p -c ...\" \"  42 /usr/bin/code .\" | not_self"
        );
        let out = std::process::Command::new("/bin/bash")
            .args(["-c", &script])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "  42 /usr/bin/code .\n"
        );
        // every process listing goes through it
        let listings = VSCODE_SH.matches("ps -axo pid=,command=").count();
        assert_eq!(listings, 3);
        assert_eq!(VSCODE_SH.matches("| not_self").count(), 2, "one per branch");
    }

    #[test]
    fn the_embedded_script_is_the_distributed_one() {
        // relay/share/vscode.sh; a build embeds whatever is there
        assert!(super::VSCODE_SH.starts_with("#!/usr/bin/env bash"));
        assert!(super::VSCODE_SH.contains("--restore-agent-env"));
        // three lines by default, the full report for --check; the store and the next steps are
        // this module's, so the script has no mise task and no store call left
        assert!(super::VSCODE_SH.contains("report full"));
        // #799: the script is bash's argument, so a `pgrep -f` pattern must not match its own
        // text (Docker Desktop would always look running)
        assert!(super::VSCODE_SH.contains("pgrep -f 'com[.]docker[.]backend'"));
        assert!(!super::VSCODE_SH.contains("com.docker.backend"));
        // the dev container build needs this until docker/compose#14286 ships (#401); both launch lines carry it
        assert_eq!(
            super::VSCODE_SH
                .matches("VSCODE_CLI=1 BUILDX_BAKE_ENTITLEMENTS_FS=0 ")
                .count(),
            2
        );
        assert!(!super::VSCODE_SH.contains("mise run"));
        assert!(!super::VSCODE_SH.contains("store-status"));
    }
}
