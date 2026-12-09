//! #799: the system programs sgw runs on the host (bash for `sgw open`, `open` / `xdg-open`,
//! `ssh-add`, `pgrep`, and off a Mac the passphrase's `secret-tool`, `systemd-creds`, `sudo` and
//! `cat`), by their paths in the system's directories. Never looked up on the caller's PATH: on
//! Docker Desktop a privileged dev container can write the home, and directories of the home are
//! often on PATH (`~/.local/bin`, `~/.docker/bin`). The child gets the same directories as its
//! `PATH`, as docker does (#790).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::docker_bin::{Judge, CHILD_PATH};

/// The system's directories, in order, unless the tests name their own.
fn dirs() -> Vec<PathBuf> {
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os("SGW_TEST_SYSTEM_BIN_DIRS") {
        return std::env::split_paths(&v)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
    }
    std::env::split_paths(CHILD_PATH).collect()
}

/// `PATH` for a child: the system's directories.
pub fn child_path() -> OsString {
    std::env::join_paths(dirs()).unwrap_or_else(|_| CHILD_PATH.into())
}

fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The first `name` in `dirs` that is an executable file and that `judge` trusts. Err: why none
/// is run, for the operator.
pub fn find_in(name: &str, dirs: &[PathBuf], judge: &Judge) -> Result<PathBuf, String> {
    let mut refused = Vec::new();
    for d in dirs {
        let p = d.join(name);
        if !executable(&p) {
            continue;
        }
        match judge.untrusted(&p) {
            None => return Ok(p),
            Some(why) => refused.push(why),
        }
    }
    let looked = dirs
        .iter()
        .map(|d| d.display().to_string())
        .collect::<Vec<_>>()
        .join(":");
    if refused.is_empty() {
        Err(format!("no {name} in {looked}"))
    } else {
        Err(format!("{name} not run: {}", refused.join("; ")))
    }
}

/// This host's `name`, as [`find_in`] finds it.
pub fn find(name: &str) -> Result<PathBuf, String> {
    find_in(name, &dirs(), &Judge::here())
}

/// `name` by its path, with the system's `PATH`.
pub fn command(name: &str) -> Result<Command, String> {
    let p = find(name)?;
    let mut c = Command::new(p);
    c.env("PATH", child_path());
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn exe(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The first executable in the directories' order that is not in the home; a file that is
    /// not executable, or one in the home, is passed over, and none says why.
    #[test]
    fn the_first_trusted_executable_in_the_system_dirs_is_found() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let judge = Judge {
            homes: vec![home.clone()],
            shared: vec![],
        };
        let (a, b, c) = (t.path().join("a"), home.join("bin"), t.path().join("c"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::write(a.join("tool"), "not executable").unwrap();
        exe(&b.join("tool"));
        exe(&c.join("tool"));
        let dirs = vec![a.clone(), b.clone(), c.clone()];
        assert_eq!(find_in("tool", &dirs, &judge), Ok(c.join("tool")));
        let why = find_in("tool", &dirs[..2], &judge).unwrap_err();
        assert!(why.contains("in the home directory"), "{why}");
        let why = find_in("other", &dirs, &judge).unwrap_err();
        assert!(why.starts_with("no other in "), "{why}");
    }
}
