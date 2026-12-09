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

/// #814: Docker Desktop's settings files under a home, the current one first. Where Docker
/// Desktop keeps them and the key's name are from Docker Desktop 4.x as remembered, not from a
/// specification: `settings-store.json` (4.34 and later) spells it `FilesharingDirectories`,
/// the older `settings.json` `filesharingDirectories`; either is read, the case ignored.
fn desktop_settings_files(home: &Path) -> [PathBuf; 2] {
    let dir = home.join("Library/Group Containers/group.com.docker");
    [dir.join("settings-store.json"), dir.join("settings.json")]
}

/// What Docker Desktop shares with containers when its settings name nothing: the home's parent
/// among them.
const DESKTOP_DEFAULT_SHARES: &str = "/Users, /Volumes, /private, /tmp, /var/folders";

/// #814: Docker Desktop's File sharing list, as its settings file says.
#[derive(Debug, PartialEq, Eq)]
pub enum FileSharing {
    /// not a Mac: there is no such setting to read
    NotDesktop,
    /// no settings file in any home (another engine, or Docker Desktop never started)
    NoFile(PathBuf),
    /// the file, and what it lists
    Listed(PathBuf, Vec<String>),
    /// the file sets no list: Docker Desktop shares its default
    Default(PathBuf),
    /// the file, and why its list could not be read
    Unreadable(PathBuf, String),
}

/// The list in a settings file's text: Ok(None) the file has no list; Err what is wrong.
pub fn parse_file_sharing(text: &str) -> Result<Option<Vec<String>>, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("not JSON ({e})"))?;
    let obj = v.as_object().ok_or("not a JSON object")?;
    let Some((key, list)) = obj
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("filesharingDirectories"))
    else {
        return Ok(None);
    };
    let list = list
        .as_array()
        .ok_or_else(|| format!("{key} is not a list"))?;
    list.iter()
        .map(|e| {
            e.as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("{key} holds something other than a path"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// The entries of `shares` that hold one of `homes`: the home itself or a directory above it.
pub fn covering(shares: &[String], homes: &[PathBuf]) -> Vec<String> {
    shares
        .iter()
        .filter(|s| {
            let p = Path::new(s.as_str());
            p.is_absolute()
                && homes
                    .iter()
                    .any(|h| h.starts_with(p) || canon(h).starts_with(canon(p)))
        })
        .cloned()
        .collect()
}

/// Whether this host is a Mac, where Docker Desktop's File sharing is read. The tests choose
/// (`SGW_TEST_DESKTOP_MAC`: 1 a Mac, anything else not), so a Mac running them never reads its
/// own settings.
fn desktop_mac() -> bool {
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os("SGW_TEST_DESKTOP_MAC") {
        return v == "1";
    }
    cfg!(target_os = "macos")
}

/// The largest settings file read: Docker Desktop's is a few KiB.
const SETTINGS_MAX: u64 = 1 << 20;

/// A settings file's text. Only a regular file of a sane size: dev can write the home, and a
/// FIFO there would hang `sgw check`, a link to `/dev/zero` fill memory.
fn read_settings(file: &Path) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // non-blocking, so opening a FIFO returns at once; a regular file reads as ever
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(file)
        .map_err(|e| e.to_string())?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() {
        return Err("not a regular file".into());
    }
    let mut text = String::new();
    f.take(SETTINGS_MAX + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() as u64 > SETTINGS_MAX {
        return Err(format!("larger than {SETTINGS_MAX} bytes"));
    }
    Ok(text)
}

/// #814: Docker Desktop's File sharing on this host, from the first home that has its settings.
pub fn file_sharing(homes: &[PathBuf]) -> FileSharing {
    if !desktop_mac() {
        return FileSharing::NotDesktop;
    }
    let Some(first) = homes.first() else {
        return FileSharing::NotDesktop;
    };
    let Some(file) = homes
        .iter()
        .flat_map(|h| desktop_settings_files(h))
        .find(|f| f.exists())
    else {
        let [current, _] = desktop_settings_files(first);
        return FileSharing::NoFile(current);
    };
    match read_settings(&file).and_then(|t| parse_file_sharing(&t)) {
        Ok(Some(list)) => FileSharing::Listed(file, list),
        Ok(None) => FileSharing::Default(file),
        Err(why) => FileSharing::Unreadable(file, why),
    }
}

/// How far a [`file_sharing_said`] goes.
#[derive(Debug, PartialEq, Eq)]
pub enum Level {
    /// the settings file leaves the home out (a hint: dev can write that file)
    Ok,
    /// the home is shared, or may be
    Warn,
    /// nothing to read
    Skip,
}

/// #814: what `sgw verify` says of `sharing`, for `homes`.
pub fn file_sharing_said(sharing: &FileSharing, homes: &[PathBuf]) -> (Level, String) {
    let home = homes
        .first()
        .map(|h| h.display().to_string())
        .unwrap_or_default();
    let warn = |file: &Path, entries: &str| {
        (
            Level::Warn,
            tf(
                "sgw.exposure.file_sharing",
                &[
                    ("entries", entries),
                    ("home", &home),
                    ("file", &file.display().to_string()),
                ],
            ),
        )
    };
    match sharing {
        FileSharing::NotDesktop => (
            Level::Skip,
            "not a Mac: Docker Desktop's File sharing is read on macOS".into(),
        ),
        FileSharing::NoFile(f) => (
            Level::Skip,
            format!(
                "no Docker Desktop settings at {} (another engine, or Docker Desktop not started yet)",
                f.display()
            ),
        ),
        FileSharing::Default(f) => warn(
            f,
            &format!("no list set, so Docker Desktop's default ({DESKTOP_DEFAULT_SHARES})"),
        ),
        FileSharing::Unreadable(f, why) => warn(
            f,
            &format!(
                "a list sgw cannot read ({why}); Docker Desktop's default is {DESKTOP_DEFAULT_SHARES}"
            ),
        ),
        FileSharing::Listed(f, list) => {
            let hold = covering(list, homes);
            if !hold.is_empty() {
                return warn(f, &hold.join(", "));
            }
            let listed = if list.is_empty() {
                "nothing".to_string()
            } else {
                list.join(", ")
            };
            (
                Level::Ok,
                format!(
                    "Docker Desktop shares {listed}, none of which holds your home {home}. Read \
                     from {}, which is in your home and the dev container can write: a hint, not \
                     proof",
                    f.display()
                ),
            )
        }
    }
}

/// #814: the warning for `sgw check`, or None when the home is left out or nothing was read.
pub fn file_sharing_warning() -> Option<String> {
    let homes = Judge::here().homes;
    match file_sharing_said(&file_sharing(&homes), &homes) {
        (Level::Warn, w) => Some(w),
        _ => None,
    }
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

    /// #814: the list under either spelling of the key; none is the default; anything else is
    /// said as unreadable.
    #[test]
    fn the_file_sharing_list_is_read_under_either_spelling() {
        let list = |l: &[&str]| Ok(Some(l.iter().map(|s| s.to_string()).collect()));
        assert_eq!(
            parse_file_sharing(r#"{"FilesharingDirectories":["/Users","/tmp"]}"#),
            list(&["/Users", "/tmp"])
        );
        assert_eq!(
            parse_file_sharing(r#"{"filesharingDirectories":[]}"#),
            list(&[])
        );
        assert_eq!(parse_file_sharing(r#"{"AutoStart":true}"#), Ok(None));
        for bad in [
            "",
            "[]",
            r#"{"FilesharingDirectories":"/Users"}"#,
            r#"{"FilesharingDirectories":[1]}"#,
        ] {
            assert!(parse_file_sharing(bad).is_err(), "{bad}");
        }
    }

    /// #814: dev can write the home: a FIFO or a directory in the settings file's place is said
    /// as unreadable at once, never waited on.
    #[test]
    fn a_settings_file_that_is_not_a_file_is_not_waited_on() {
        let t = tempfile::tempdir().unwrap();
        let fifo = t.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid C string
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(read_settings(&fifo), Err("not a regular file".into()));
        assert_eq!(read_settings(t.path()), Err("not a regular file".into()));
        let big = t.path().join("big");
        std::fs::write(&big, vec![b' '; (SETTINGS_MAX + 1) as usize]).unwrap();
        assert!(read_settings(&big).unwrap_err().starts_with("larger than"));
    }

    /// #814: the home itself, or any directory above it, holds it; one inside it does not.
    #[test]
    fn a_share_holds_the_home_when_it_is_the_home_or_above_it() {
        let homes = [PathBuf::from("/Users/me")];
        let shares: Vec<String> = [
            "/",
            "/Users",
            "/Users/",
            "/Users/me",
            "/Users/me/src/p",
            "/Users/meg",
            "/private",
            "relative",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            covering(&shares, &homes),
            vec!["/", "/Users", "/Users/", "/Users/me"]
        );
    }
}
