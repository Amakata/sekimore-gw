//! #800: whether sgw itself, and the programs it runs, are where the dev container (or anything
//! running as the operator) can replace them.
//!
//! On Docker Desktop a privileged dev container can write the operator's home (Issue #768), so
//! an sgw in `~/.local/bin` could be swapped for one that skips every check sgw makes on the
//! host. sgw is meant to be in a directory only root can write (install.sh puts it in
//! `/usr/local/bin`). These are warnings, said by `sgw check`, `sgw verify`, `sgw self-update`
//! and `sgw update --apply`: sgw still runs from wherever it is.
//!
//! - sgw (resolved): in the home or what Docker Desktop shares, writable by anyone (#790's
//!   `Judge`), or it or a directory above it writable by this user
//! - docker and its Compose plugin, and `/usr/bin/security` on macOS: #790's `Judge` only. A
//!   Docker.app dragged into `/Applications` is the user's, and `/Applications` is the admin
//!   group's, so "writable by you" would be said on nearly every Mac. A docker sgw would not run
//!   is refused by #790 already; the one named in `SGW_DOCKER` is said here

use std::path::{Path, PathBuf};

use crate::i18n::tf;

use super::docker_bin::{Compose, DockerBin, Judge};

fn canon(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

/// The groups this process is in.
fn my_groups() -> Vec<libc::gid_t> {
    // SAFETY: getgroups with 0 asks for the count; the second call writes at most `n` entries
    // into a buffer of that many
    unsafe {
        let n = libc::getgroups(0, std::ptr::null_mut());
        let mut gs = vec![0 as libc::gid_t; n.max(0) as usize];
        let got = libc::getgroups(n, gs.as_mut_ptr());
        gs.truncate(got.max(0) as usize);
        gs.push(libc::getegid());
        gs
    }
}

/// Why this user (`euid`, in `groups`), and not only root, can change `path` (resolved) or what
/// is in a directory above it: one of them is theirs, their group's with write, or anyone's.
/// For root, a path or directory above it that is not root's.
pub fn user_writable(path: &Path, euid: u32, groups: &[u32]) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let resolved = canon(path);
    // SAFETY: geteuid has no preconditions
    let running = unsafe { libc::geteuid() };
    for p in resolved.ancestors() {
        let Ok(m) = std::fs::metadata(p) else {
            continue;
        };
        let at = p.display();
        if euid == 0 {
            if m.uid() != 0 {
                return Some(format!("{at} is owned by uid {}, not root", m.uid()));
            }
        } else if m.uid() == euid {
            return Some(format!("{at} is yours"));
        }
        if m.mode() & 0o002 != 0 && !(m.is_dir() && m.mode() & 0o1000 != 0) {
            return Some(format!("{at} is writable by anyone"));
        }
        if euid != 0 && m.mode() & 0o020 != 0 && groups.contains(&m.gid()) {
            return Some(format!("{at} is writable by a group you are in"));
        }
        // what the mode bits do not say: an ACL (macOS) that lets this user write. Asked of
        // the kernel only for the user running, not for the `euid` a test passes
        let sticky = m.is_dir() && m.mode() & 0o1000 != 0;
        if euid != 0 && euid == running && !sticky && super::selfupdate::writable(p) {
            return Some(format!("{at} is writable by you"));
        }
        // run as root (sudo sgw), a group other than root's that can write is someone else
        if euid == 0 && m.mode() & 0o020 != 0 && m.gid() != 0 {
            return Some(format!("{at} is writable by group {}", m.gid()));
        }
    }
    None
}

/// Why `exe` (sgw) is not where only root can change it, or None.
pub fn sgw_finding(exe: &Path, judge: &Judge, euid: u32, groups: &[u32]) -> Option<String> {
    let resolved = canon(exe);
    judge
        .untrusted(&resolved)
        .or_else(|| user_writable(&resolved, euid, groups))
}

/// The sgw running: `SGW_TEST_EXE` in the tests (the built binary is in a directory of the
/// user's), else the executable, resolved.
fn this_exe() -> Option<PathBuf> {
    #[cfg(feature = "test-hooks")]
    if let Some(p) = std::env::var_os("SGW_TEST_EXE").filter(|v| !v.is_empty()) {
        return Some(canon(Path::new(&p)));
    }
    std::env::current_exe().ok().map(|p| canon(&p))
}

/// The warning for the sgw running, or None when only root can change it.
pub fn sgw_warning() -> Option<String> {
    let exe = this_exe()?;
    // SAFETY: geteuid has no preconditions
    let euid = unsafe { libc::geteuid() };
    let why = sgw_finding(&exe, &Judge::here(), euid, &my_groups())?;
    Some(tf(
        "sgw.exposure.sgw",
        &[
            ("why", &why),
            ("path", &exe.display().to_string()),
            ("rm", &super::approvals::quote(&exe.display().to_string())),
            (
                "install",
                &super::update::install_cmd(super::update::VERSION),
            ),
        ],
    ))
}

/// The programs sgw runs besides itself that the dev container could have replaced: docker
/// and Compose named by the operator (`SGW_DOCKER`) where #790 would refuse them, and, on
/// macOS, `security`.
pub fn program_findings(docker: Option<&DockerBin>, judge: &Judge) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(d) = docker.filter(|d| d.explicit) {
        if let Some(why) = judge.untrusted(&d.named) {
            out.push(format!("docker ({}, SGW_DOCKER): {why}", d.named.display()));
        }
        if let Ok(Compose::Docker(p) | Compose::Plugin(p)) = &d.compose {
            if let Some(why) = judge.untrusted(p) {
                out.push(format!("docker compose ({}): {why}", p.display()));
            }
        }
    }
    if cfg!(target_os = "macos") {
        let security = Path::new(super::hostkey::SECURITY);
        if let Some(why) = judge.untrusted(security) {
            out.push(format!("security ({}): {why}", security.display()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn me() -> (u32, Vec<u32>) {
        // SAFETY: no preconditions
        (unsafe { libc::geteuid() }, my_groups())
    }

    fn file(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "#!/bin/sh\n").unwrap();
    }

    fn judge(home: &Path) -> Judge {
        Judge {
            homes: vec![home.to_path_buf()],
            shared: vec![],
        }
    }

    /// A root-owned system binary is nobody else's to change.
    #[test]
    fn a_system_binary_is_root_s() {
        let (euid, groups) = me();
        let t = tempfile::tempdir().unwrap();
        assert_eq!(
            sgw_finding(Path::new("/usr/bin/env"), &judge(t.path()), euid, &groups),
            None
        );
    }

    /// In the home: said as the home, whatever else holds.
    #[test]
    fn sgw_in_the_home_is_said() {
        let (euid, groups) = me();
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let sgw = home.join(".local/bin/sgw");
        file(&sgw);
        let why = sgw_finding(&sgw, &judge(&home), euid, &groups).unwrap();
        assert!(why.contains("in the home directory"), "{why}");
    }

    /// A link is judged by what it resolves to: one outside the home into it is said.
    #[test]
    fn a_link_is_judged_by_its_target() {
        let (euid, groups) = me();
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let sgw = home.join("bin/sgw");
        file(&sgw);
        let link = t.path().join("elsewhere/sgw");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&sgw, &link).unwrap();
        let why = sgw_finding(&link, &judge(&home), euid, &groups).unwrap();
        assert!(why.contains("in the home directory"), "{why}");
    }

    /// Outside the home, a file or directory of this user's is said.
    #[test]
    fn outside_the_home_one_of_yours_is_said() {
        let (euid, groups) = me();
        if euid == 0 {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let sgw = t.path().join("opt/sgw");
        file(&sgw);
        let why = sgw_finding(&sgw, &judge(&t.path().join("home")), euid, &groups).unwrap();
        assert!(why.ends_with("is yours"), "{why}");
    }

    /// Ownership aside (judged as another user), group and world write are said; the sticky
    /// world-writable /tmp above is not.
    #[test]
    fn group_and_world_write_are_said() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("d");
        let sgw = dir.join("sgw");
        file(&sgw);
        let someone = 4_000_000_000;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let (_, groups) = me();
        let why = user_writable(&sgw, someone, &groups).unwrap();
        assert!(why.contains("writable by a group you are in"), "{why}");
        assert_eq!(user_writable(&sgw, someone, &[]), None, "not in the group");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let why = user_writable(&sgw, someone, &[]).unwrap();
        assert!(why.contains("writable by anyone"), "{why}");
    }

    /// Run as root, a path that is not root's is said.
    #[test]
    fn as_root_another_owner_is_said() {
        let (euid, _) = me();
        if euid == 0 {
            return;
        }
        let t = tempfile::tempdir().unwrap();
        let sgw = t.path().join("sgw");
        file(&sgw);
        let why = user_writable(&sgw, 0, &[]).unwrap();
        assert!(why.contains("not root"), "{why}");
    }

    /// docker named in SGW_DOCKER where #790 would refuse it is said; a fixed-path one is not
    /// judged again.
    #[test]
    fn docker_named_in_the_home_is_said() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let docker = home.join("bin/docker");
        file(&docker);
        let bin = |explicit| DockerBin {
            named: docker.clone(),
            path: docker.clone(),
            explicit,
            compose: Ok(Compose::Missing),
            config: PathBuf::from("/var/empty"),
            host: "unix:///var/run/docker.sock".into(),
            host_explicit: false,
        };
        let said = program_findings(Some(&bin(true)), &judge(&home));
        assert!(
            said.iter()
                .any(|l| l.starts_with("docker (") && l.contains("SGW_DOCKER")),
            "{said:?}"
        );
        let said = program_findings(Some(&bin(false)), &judge(&home));
        assert!(!said.iter().any(|l| l.starts_with("docker")), "{said:?}");
    }
}
