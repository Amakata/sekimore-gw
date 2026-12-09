//! #790: which `docker` sgw runs, which Compose plugin, which daemon, and with what around it.
//!
//! On macOS a privileged dev container can write the user's home through Docker Desktop's
//! file sharing, and what Docker Desktop shares besides (`/tmp`, `/var/folders`, `/Volumes`).
//! Directories of the home are often on PATH (`~/.local/bin`, `~/.docker/bin`), so a `docker`
//! found on PATH could be dev's, and it would be handed the store's passphrase (`unlock-auto`,
//! `recreate` send it down `docker exec`'s stdin) and could fake any answer sgw trusts. The
//! Docker CLI's configuration is in the home too: its plugins (`~/.docker/cli-plugins`, and what
//! `cliPluginsExtraDirs` adds; `docker compose` is one), credential helpers, plugin hooks, and
//! its contexts, whose endpoint could be pointed at another daemon (`tcp://`) or at `ssh://`,
//! which runs ssh with the home's `~/.ssh/config`.
//!
//! So:
//!
//! - docker is one of a few fixed paths, never looked up on PATH. One that resolves into the
//!   home or into a shared directory, or that anyone could replace, is refused unless the
//!   operator names it in `SGW_DOCKER` (the host's environment, never a project's file)
//! - docker runs with `DOCKER_CONFIG` at a root-owned directory that is empty or not there, so
//!   nothing of the user's configuration is read and nobody else can write one; with `PATH`
//!   fixed to the system's directories; and with the daemon named in `DOCKER_HOST`, read once
//!   here: a `unix://` socket outside the home and the shared directories, or Docker Desktop's
//!   own socket. Any other endpoint needs `SGW_DOCKER_HOST`
//! - `docker compose` is the plugin in the CLI's system directories, judged like docker; failing
//!   that, a trusted one outside them (Docker Desktop's app bundle) is run by its path

use std::path::{Path, PathBuf};

use crate::i18n::tf;

/// Where docker is looked for, in this order.
#[cfg(target_os = "macos")]
const CANDIDATES: &[&str] = &[
    // Docker Desktop's link to the CLI in its app bundle (a per-user install links into the home
    // instead, which is refused); Homebrew on Intel
    "/usr/local/bin/docker",
    "/Applications/Docker.app/Contents/Resources/bin/docker",
    // Homebrew on Apple silicon
    "/opt/homebrew/bin/docker",
];
#[cfg(not(target_os = "macos"))]
const CANDIDATES: &[&str] = &["/usr/bin/docker", "/usr/local/bin/docker"];

/// Plugin directories outside the CLI's own list where a trusted Compose may be, run by its path
/// when the CLI's directories have none. Docker Desktop names its bundle's in the user's
/// `~/.docker/config.json`, which sgw does not read.
#[cfg(target_os = "macos")]
const PLUGIN_DIRS: &[&str] = &[
    "/Applications/Docker.app/Contents/Resources/cli-plugins",
    "/opt/homebrew/lib/docker/cli-plugins",
];
#[cfg(not(target_os = "macos"))]
const PLUGIN_DIRS: &[&str] = &[];

/// The directories the Docker CLI itself searches after `$DOCKER_CONFIG/cli-plugins` (its
/// built-in list on Unix), in its order.
const SYSTEM_PLUGIN_DIRS: &[&str] = &[
    "/usr/local/lib/docker/cli-plugins",
    "/usr/local/libexec/docker/cli-plugins",
    "/usr/lib/docker/cli-plugins",
    "/usr/libexec/docker/cli-plugins",
];

/// What Docker Desktop shares with containers by default besides the home: dev can write there.
#[cfg(target_os = "macos")]
const SHARED_DIRS: &[&str] = &[
    "/Volumes",
    "/tmp",
    "/private/tmp",
    "/var/folders",
    "/private/var/folders",
];
#[cfg(not(target_os = "macos"))]
const SHARED_DIRS: &[&str] = &[];

/// `DOCKER_CONFIG` for docker: the first that only root can have made, and that is empty.
const EMPTY_CONFIG: &[&str] = &["/var/empty", "/nonexistent"];

/// `PATH` for docker and Compose: the system's own directories.
pub const CHILD_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// The daemon when nothing names another.
const DEFAULT_HOST: &str = "unix:///var/run/docker.sock";

/// Judges a path: what dev can write, and what anyone can replace.
#[derive(Debug, Clone)]
pub struct Judge {
    /// the user's home, by `HOME` and by the password database
    pub homes: Vec<PathBuf>,
    /// directories Docker Desktop shares with containers
    pub shared: Vec<PathBuf>,
}

/// The user's home in the password database.
fn passwd_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: getpwuid_r writes into `pw` and `buf`, both ours and alive for the call; the
    // strings read after point into `buf`
    unsafe {
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0 as libc::c_char; 16 * 1024];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            libc::geteuid(),
            &mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &mut res,
        );
        if rc != 0 || res.is_null() || pw.pw_dir.is_null() {
            return None;
        }
        let dir = std::ffi::CStr::from_ptr(pw.pw_dir).to_bytes();
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(dir))).filter(|p| p.is_absolute())
    }
}

fn canon(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

impl Judge {
    /// This host's: `HOME` and the password database's home, the shared directories.
    pub fn here() -> Judge {
        let mut homes: Vec<PathBuf> = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .into_iter()
            .chain(passwd_home())
            .collect();
        homes.dedup();
        #[cfg(feature = "test-hooks")]
        if let Some(v) = std::env::var_os("SGW_TEST_SHARED_DIRS") {
            return Judge {
                homes,
                shared: std::env::split_paths(&v)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect(),
            };
        }
        // #814: and what Docker Desktop's settings list, when they could be read: the fixed
        // directories stay, since dev can rewrite that file
        let mut shared: Vec<PathBuf> = SHARED_DIRS.iter().map(PathBuf::from).collect();
        for p in super::exposure::listed_shares(&homes) {
            if !shared.contains(&p) {
                shared.push(p);
            }
        }
        Judge { homes, shared }
    }

    /// The home `p` is in, if any.
    fn home_of(&self, p: &Path) -> Option<PathBuf> {
        let resolved = canon(p);
        self.homes
            .iter()
            .map(|h| canon(h))
            .find(|h| resolved.starts_with(h) || p.starts_with(h))
    }

    /// Why `path` is not to be run or trusted without the operator naming it: no home is known
    /// to judge by; it resolves into the home or a shared directory; it, the directory holding
    /// it, or any directory above that anyone can rename things in, is writable by anyone.
    pub fn untrusted(&self, path: &Path) -> Option<String> {
        use std::os::unix::fs::PermissionsExt;
        if self.homes.is_empty() {
            return Some(
                "neither HOME nor the password database names a home directory to judge it by"
                    .into(),
            );
        }
        let resolved = canon(path);
        if let Some(home) = self.home_of(path) {
            return Some(format!(
                "{} is in the home directory {}, which the dev container can write",
                resolved.display(),
                home.display()
            ));
        }
        for s in &self.shared {
            let sc = canon(s);
            if resolved.starts_with(&sc) || path.starts_with(s) {
                return Some(format!(
                    "{} is in {}, which Docker Desktop shares with containers",
                    resolved.display(),
                    s.display()
                ));
            }
        }
        let mode = |p: &Path| std::fs::metadata(p).map(|m| m.permissions().mode()).ok();
        for p in [Some(resolved.as_path()), path.parent(), resolved.parent()]
            .into_iter()
            .flatten()
        {
            if mode(p).is_some_and(|m| m & 0o002 != 0) {
                return Some(format!("{} is writable by anyone", p.display()));
            }
        }
        // further up, a directory anyone can write and that is not sticky lets anyone rename
        // what is below it
        for a in resolved.ancestors().skip(2) {
            if mode(a).is_some_and(|m| m & 0o002 != 0 && m & 0o1000 == 0) {
                return Some(format!("{} is writable by anyone", a.display()));
            }
        }
        None
    }
}

/// How `docker compose` is run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compose {
    /// `docker compose`: the plugin docker finds in its own directories, at this path
    Docker(PathBuf),
    /// the plugin by its path, standalone (`<plugin> <args>`): one docker would not find
    Plugin(PathBuf),
    /// none found: `docker compose` as it is, and docker says so
    Missing,
}

/// The docker sgw runs, and how it runs it.
#[derive(Debug, Clone)]
pub struct DockerBin {
    /// the path that was chosen (a fixed one, or `SGW_DOCKER`)
    pub named: PathBuf,
    /// what it resolves to; the program run
    pub path: PathBuf,
    /// named in `SGW_DOCKER`
    pub explicit: bool,
    /// the Compose plugin: Err why it is refused
    pub compose: Result<Compose, String>,
    /// `DOCKER_CONFIG`: root's, empty or not there
    pub config: PathBuf,
    /// `DOCKER_HOST`
    pub host: String,
    /// named in `SGW_DOCKER_HOST`
    pub host_explicit: bool,
}

/// The candidates, unless the tests name their own.
fn candidates() -> Vec<PathBuf> {
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os("SGW_TEST_DOCKER_CANDIDATES") {
        return std::env::split_paths(&v).collect();
    }
    CANDIDATES.iter().map(PathBuf::from).collect()
}

/// A list of directories, unless the tests name their own in `hook`.
fn dir_list(_hook: &str, list: &[&str]) -> Vec<PathBuf> {
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os(_hook) {
        return std::env::split_paths(&v)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
    }
    list.iter().map(PathBuf::from).collect()
}

/// The docker to run: `explicit` (`SGW_DOCKER`) as named, else the first of `candidates` that is
/// there and trusted. Err: what to tell the operator.
pub fn choose(
    explicit: Option<&Path>,
    candidates: &[PathBuf],
    judge: &Judge,
) -> Result<(PathBuf, bool), String> {
    if let Some(p) = explicit {
        if !p.is_absolute() || !p.is_file() {
            return Err(tf(
                "sgw.docker.env_bad",
                &[("path", &p.display().to_string())],
            ));
        }
        return Ok((p.to_path_buf(), true));
    }
    let mut refused = Vec::new();
    for c in candidates.iter().filter(|c| c.is_file()) {
        match judge.untrusted(c) {
            None => return Ok((c.clone(), false)),
            Some(why) => refused.push(format!("{}: {why}", c.display())),
        }
    }
    if refused.is_empty() {
        let list: Vec<String> = candidates.iter().map(|c| c.display().to_string()).collect();
        return Err(tf("sgw.docker.none", &[("candidates", &list.join(", "))]));
    }
    Err(tf("sgw.docker.untrusted", &[("why", &refused.join("; "))]))
}

/// How `docker compose` runs with `docker` (resolved): the first `docker-compose` in the CLI's
/// own `system` directories, as docker would find it with an empty configuration, judged like
/// docker; else the first in `listed` (and the `cli-plugins` beside docker's `bin`: the app
/// bundle's) that is trusted, by its path. A docker the operator named takes the plugins beside
/// it and in the system directories as they are.
pub fn compose_plugin(
    docker: &Path,
    explicit: bool,
    system: &[PathBuf],
    listed: &[PathBuf],
    judge: &Judge,
) -> Result<Compose, String> {
    let plugin = |d: &Path| Some(d.join("docker-compose")).filter(|p| p.is_file());
    if let Some(found) = system.iter().find_map(|d| plugin(d)) {
        return match judge.untrusted(&found) {
            Some(why) if !explicit => Err(tf(
                "sgw.docker.compose_untrusted",
                &[("path", &found.display().to_string()), ("why", &why)],
            )),
            _ => Ok(Compose::Docker(found)),
        };
    }
    let beside = docker
        .parent()
        .and_then(Path::parent)
        .map(|d| d.join("cli-plugins"));
    if let Some(p) = beside.as_deref().and_then(plugin) {
        if explicit || judge.untrusted(&p).is_none() {
            return Ok(Compose::Plugin(p));
        }
    }
    Ok(listed
        .iter()
        .filter_map(|d| plugin(d))
        .find(|p| judge.untrusted(p).is_none())
        .map(Compose::Plugin)
        .unwrap_or(Compose::Missing))
}

/// `DOCKER_CONFIG` for docker: the first of `candidates` only root can have made (owned by root
/// and writable by no one else, or not there under such a directory) that holds nothing.
pub fn empty_config(candidates: &[PathBuf]) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    let roots = |p: &Path| {
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
    };
    for c in candidates {
        let ok = match std::fs::symlink_metadata(c) {
            Ok(_) => roots(c) && std::fs::read_dir(c).is_ok_and(|mut d| d.next().is_none()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => c.parent().is_some_and(roots),
            Err(_) => false,
        };
        if ok {
            return Ok(c.clone());
        }
    }
    let list: Vec<String> = candidates.iter().map(|c| c.display().to_string()).collect();
    Err(tf(
        "sgw.docker.no_empty_config",
        &[("candidates", &list.join(", "))],
    ))
}

/// The endpoint a context named `name` has in the configuration at `cfg`.
fn context_host(cfg: &Path, name: &str) -> Result<String, String> {
    use sha2::Digest;
    let id = hex::encode(sha2::Sha256::digest(name.as_bytes()));
    let meta = cfg.join("contexts/meta").join(id).join("meta.json");
    let text = std::fs::read_to_string(&meta)
        .map_err(|e| format!("context {name}: {}: {e}", meta.display()))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("context {name}: {e}"))?;
    v.pointer("/Endpoints/docker/Host")
        .and_then(|h| h.as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("context {name} names no docker endpoint"))
}

/// The daemon docker is to reach, read once: `explicit` (`SGW_DOCKER_HOST`) as it is; else
/// `DOCKER_HOST`, else the current context (`DOCKER_CONTEXT`, else the user's `config.json` in
/// `cfg`), else the default socket. Only a `unix://` socket is taken, outside the home and the
/// shared directories, or Docker Desktop's own socket in the home (`~/.docker/run/docker.sock`);
/// it is returned as resolved. Err: what to tell the operator.
pub fn endpoint(
    explicit: Option<&str>,
    docker_host: Option<&str>,
    context: Option<&str>,
    cfg: Option<&Path>,
    judge: &Judge,
) -> Result<(String, bool), String> {
    if let Some(h) = explicit {
        return Ok((h.to_string(), true));
    }
    let context = context.map(str::to_string).or_else(|| {
        let text = std::fs::read_to_string(cfg?.join("config.json")).ok()?;
        let v: serde_json::Value = serde_json::from_str(&text).ok()?;
        v.get("currentContext")?.as_str().map(str::to_string)
    });
    let raw = match (docker_host, context.as_deref()) {
        (Some(h), _) => h.to_string(),
        (None, None | Some("") | Some("default")) => DEFAULT_HOST.to_string(),
        (None, Some(name)) => {
            let Some(cfg) = cfg else {
                return Err(tf(
                    "sgw.docker.host_bad",
                    &[
                        ("host", name),
                        ("why", "no Docker configuration to read it from"),
                    ],
                ));
            };
            context_host(cfg, name)
                .map_err(|e| tf("sgw.docker.host_bad", &[("host", name), ("why", &e)]))?
        }
    };
    let bad = |why: &str| tf("sgw.docker.host_bad", &[("host", &raw), ("why", why)]);
    let Some(path) = raw.strip_prefix("unix://").map(PathBuf::from) else {
        return Err(bad(
            "only a unix:// socket is reached without SGW_DOCKER_HOST",
        ));
    };
    if !path.is_absolute() {
        return Err(bad("not an absolute path"));
    }
    let resolved = canon(&path);
    if std::fs::symlink_metadata(&resolved).is_ok() {
        use std::os::unix::fs::FileTypeExt;
        if !std::fs::metadata(&resolved).is_ok_and(|m| m.file_type().is_socket()) {
            return Err(bad("not a socket"));
        }
    }
    // Docker Desktop's socket is in the home; that exact one, as a socket, is taken
    if let Some(home) = judge.home_of(&path) {
        if resolved == home.join(".docker/run/docker.sock") {
            return Ok((format!("unix://{}", resolved.display()), false));
        }
    }
    if let Some(why) = judge.untrusted(&path) {
        return Err(bad(&why));
    }
    Ok((format!("unix://{}", resolved.display()), false))
}

/// The user's Docker configuration directory: `DOCKER_CONFIG`, else `~/.docker`. Read only for
/// the current context's endpoint.
fn user_config_dir() -> Option<PathBuf> {
    std::env::var_os("DOCKER_CONFIG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".docker"))
        })
}

/// The docker of this host, resolved as above.
pub fn resolve() -> Result<DockerBin, String> {
    let judge = Judge::here();
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let explicit = env("SGW_DOCKER").map(PathBuf::from);
    let (named, explicit) = choose(explicit.as_deref(), &candidates(), &judge)?;
    if explicit && judge.untrusted(&named).is_some() {
        // said once a run: one command makes several
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| {
            eprintln!(
                "{}",
                tf(
                    "sgw.docker.explicit_unprotected",
                    &[("path", &named.display().to_string())]
                )
            )
        });
    }
    let path = canon(&named);
    let compose = compose_plugin(
        &path,
        explicit,
        &dir_list("SGW_TEST_SYSTEM_PLUGIN_DIRS", SYSTEM_PLUGIN_DIRS),
        &dir_list("SGW_TEST_DOCKER_PLUGIN_DIRS", PLUGIN_DIRS),
        &judge,
    );
    let config = empty_config(&dir_list("SGW_TEST_EMPTY_CONFIG", EMPTY_CONFIG))?;
    let (host, host_explicit) = endpoint(
        env("SGW_DOCKER_HOST").as_deref(),
        env("DOCKER_HOST").as_deref(),
        env("DOCKER_CONTEXT").as_deref(),
        user_config_dir().as_deref(),
        &judge,
    )?;
    Ok(DockerBin {
        named,
        path,
        explicit,
        compose,
        config,
        host,
        host_explicit,
    })
}

impl DockerBin {
    /// The line `sgw check` says: which docker, Compose plugin and daemon.
    pub fn describe(&self) -> String {
        let docker = if self.named == self.path {
            self.path.display().to_string()
        } else {
            format!("{} -> {}", self.named.display(), self.path.display())
        };
        let how = if self.explicit {
            "SGW_DOCKER"
        } else {
            "fixed path"
        };
        let compose = match &self.compose {
            Ok(Compose::Docker(p)) | Ok(Compose::Plugin(p)) => p.display().to_string(),
            Ok(Compose::Missing) => "none found".to_string(),
            Err(e) => e.clone(),
        };
        let host = if self.host_explicit {
            format!("{} (SGW_DOCKER_HOST)", self.host)
        } else {
            self.host.clone()
        };
        tf(
            "sgw.docker.using",
            &[
                ("docker", &docker),
                ("how", how),
                ("compose", &compose),
                ("host", &host),
            ],
        )
    }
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

    fn judge(home: &Path) -> Judge {
        Judge {
            homes: vec![home.to_path_buf()],
            shared: vec![],
        }
    }

    /// The first candidate that is there and trusted; PATH plays no part.
    #[test]
    fn the_first_trusted_candidate_is_chosen() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let sys = t.path().join("sys/docker");
        exe(&sys);
        let missing = t.path().join("nowhere/docker");
        let (p, explicit) = choose(None, &[missing, sys.clone()], &judge(&home)).unwrap();
        assert_eq!(p, sys);
        assert!(!explicit);
    }

    /// A candidate that links into the home (a per-user Docker Desktop install, or dev's) is
    /// refused, and the message says how to name it; a later trusted one is taken instead.
    #[test]
    fn a_candidate_that_resolves_into_the_home_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let planted = home.join(".docker/bin/docker");
        exe(&planted);
        let link = t.path().join("usr-local-bin/docker");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&planted, &link).unwrap();
        let e = choose(None, std::slice::from_ref(&link), &judge(&home)).unwrap_err();
        assert!(
            e.contains(&link.display().to_string())
                && e.contains("home directory")
                && e.contains("SGW_DOCKER"),
            "{e}"
        );
        let sys = t.path().join("app/bin/docker");
        exe(&sys);
        assert_eq!(
            choose(None, &[link, sys.clone()], &judge(&home)).unwrap().0,
            sys
        );
    }

    /// A docker in a directory anyone can write, below one anyone can rename things in, or in a
    /// directory Docker Desktop shares, is refused; with no home known, everything is.
    #[test]
    fn what_anyone_or_a_container_can_write_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let open = t.path().join("open");
        exe(&open.join("docker"));
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = choose(None, &[open.join("docker")], &judge(&home)).unwrap_err();
        assert!(e.contains("writable by anyone"), "{e}");

        let up = t.path().join("up");
        exe(&up.join("a/bin/docker"));
        std::fs::set_permissions(&up, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = choose(None, &[up.join("a/bin/docker")], &judge(&home)).unwrap_err();
        assert!(
            e.contains(&format!("{} is writable by anyone", up.display())),
            "{e}"
        );
        // sticky above (as /tmp is): nobody else can rename what is ours there
        std::fs::set_permissions(&up, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(choose(None, &[up.join("a/bin/docker")], &judge(&home)).is_ok());

        let shared = t.path().join("shared");
        exe(&shared.join("bin/docker"));
        let j = Judge {
            homes: vec![home.clone()],
            shared: vec![shared.clone()],
        };
        let e = choose(None, &[shared.join("bin/docker")], &j).unwrap_err();
        assert!(e.contains("shares with containers"), "{e}");

        let sys = t.path().join("sys/docker");
        exe(&sys);
        let none = Judge {
            homes: vec![],
            shared: vec![],
        };
        let e = choose(None, std::slice::from_ref(&sys), &none).unwrap_err();
        assert!(e.contains("home directory to judge it by"), "{e}");
    }

    /// SGW_DOCKER is the operator's choice, in the home too; it must be an absolute path to a
    /// file. No candidate at all says where sgw looked and how to name one.
    #[test]
    fn sgw_docker_names_any_docker_and_must_be_an_absolute_file() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let mine = home.join(".docker/bin/docker");
        exe(&mine);
        assert_eq!(
            choose(Some(&mine), &[], &judge(&home)).unwrap(),
            (mine, true)
        );
        let e = choose(Some(Path::new("docker")), &[], &judge(&home)).unwrap_err();
        assert!(e.contains("SGW_DOCKER=docker"), "{e}");
        let e = choose(None, &[t.path().join("none/docker")], &judge(&home)).unwrap_err();
        assert!(
            e.contains("none/docker") && e.contains("PATH") && e.contains("SGW_DOCKER"),
            "{e}"
        );
    }

    /// Compose: the system directories' plugin through docker, judged like docker; else a
    /// trusted one beside docker or listed, by its path; never one in the home unless the
    /// operator named a docker there.
    #[test]
    fn the_compose_plugin_is_judged_like_docker() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let j = judge(&home);
        let planted = home.join(".docker/cli-plugins/docker-compose");
        exe(&planted);
        let docker = t.path().join("Docker.app/Contents/Resources/bin/docker");
        exe(&docker);
        let sys = t.path().join("sys");
        let empty = t.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        // nothing anywhere
        assert_eq!(
            compose_plugin(&docker, false, &[], &[], &j),
            Ok(Compose::Missing)
        );
        // only in the home: never found
        let in_home = home.join(".docker/cli-plugins");
        assert_eq!(
            compose_plugin(&docker, false, &[], std::slice::from_ref(&in_home), &j),
            Ok(Compose::Missing)
        );
        // a listed trusted one, by its path
        let brew = t.path().join("brew");
        exe(&brew.join("docker-compose"));
        assert_eq!(
            compose_plugin(
                &docker,
                false,
                std::slice::from_ref(&empty),
                &[in_home.clone(), brew.clone()],
                &j
            ),
            Ok(Compose::Plugin(brew.join("docker-compose")))
        );
        // the app bundle's, beside docker, first
        let bundle = t
            .path()
            .join("Docker.app/Contents/Resources/cli-plugins/docker-compose");
        exe(&bundle);
        assert_eq!(
            compose_plugin(&docker, false, &[], std::slice::from_ref(&brew), &j),
            Ok(Compose::Plugin(bundle))
        );
        // the system's, through docker; one there linking into the home is refused
        std::fs::create_dir_all(&sys).unwrap();
        std::os::unix::fs::symlink(&planted, sys.join("docker-compose")).unwrap();
        let e = compose_plugin(&docker, false, std::slice::from_ref(&sys), &[], &j).unwrap_err();
        assert!(e.contains("home directory"), "{e}");
        assert_eq!(
            compose_plugin(&docker, true, std::slice::from_ref(&sys), &[], &j),
            Ok(Compose::Docker(sys.join("docker-compose")))
        );
    }

    /// DOCKER_CONFIG is a directory only root can have made and that holds nothing, or one that
    /// is not there under such a directory; one of the user's never is.
    #[test]
    fn the_docker_config_is_root_s_and_empty() {
        let t = tempfile::tempdir().unwrap();
        let mine = t.path().join("mine");
        std::fs::create_dir_all(&mine).unwrap();
        let e = empty_config(&[mine.clone(), mine.join("absent")]).unwrap_err();
        assert!(e.contains(&mine.display().to_string()), "{e}");
        // "/" is root's and writable by no one else, here and on CI
        assert_eq!(
            empty_config(&[mine, PathBuf::from("/sgw-surely-not-there")]).unwrap(),
            PathBuf::from("/sgw-surely-not-there")
        );
        // root's but not empty
        assert!(empty_config(&[PathBuf::from("/usr")]).is_err());
    }

    fn socket(p: &Path) -> std::os::unix::net::UnixListener {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::net::UnixListener::bind(p).unwrap()
    }

    fn context(cfg: &Path, name: &str, host: &str) {
        use sha2::Digest;
        let id = hex::encode(sha2::Sha256::digest(name.as_bytes()));
        let dir = cfg.join("contexts/meta").join(id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("meta.json"),
            format!(r#"{{"Name":"{name}","Endpoints":{{"docker":{{"Host":"{host}"}}}}}}"#),
        )
        .unwrap();
        std::fs::write(
            cfg.join("config.json"),
            format!(r#"{{"currentContext":"{name}"}}"#),
        )
        .unwrap();
    }

    /// The daemon: a context rewritten to tcp:// or ssh://, a socket elsewhere in the home, or
    /// anything not a socket is refused; Docker Desktop's socket and a system one are taken;
    /// SGW_DOCKER_HOST names any.
    #[test]
    fn only_a_trusted_unix_socket_is_reached() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let cfg = home.join(".docker");
        let j = judge(&home);
        // none named: the default, as resolved
        assert_eq!(
            endpoint(None, None, None, None, &j).unwrap(),
            (
                format!(
                    "unix://{}",
                    canon(Path::new("/var/run/docker.sock")).display()
                ),
                false
            )
        );
        for h in ["tcp://10.0.0.5:2375", "ssh://me@elsewhere"] {
            context(&cfg, "desktop-linux", h);
            let e = endpoint(None, None, None, Some(&cfg), &j).unwrap_err();
            assert!(e.contains(h) && e.contains("SGW_DOCKER_HOST"), "{e}");
            let e = endpoint(None, Some(h), None, None, &j).unwrap_err();
            assert!(e.contains(h), "{e}");
        }
        // Docker Desktop's own socket, through its context or the /var/run link
        let desktop = cfg.join("run/docker.sock");
        let _l = socket(&desktop);
        context(
            &cfg,
            "desktop-linux",
            &format!("unix://{}", desktop.display()),
        );
        let want = format!("unix://{}", canon(&desktop).display());
        assert_eq!(endpoint(None, None, None, Some(&cfg), &j).unwrap().0, want);
        let link = t.path().join("var-run/docker.sock");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&desktop, &link).unwrap();
        assert_eq!(
            endpoint(
                None,
                Some(&format!("unix://{}", link.display())),
                None,
                None,
                &j
            )
            .unwrap()
            .0,
            want
        );
        // another socket in the home (dev's)
        let other = home.join("evil/docker.sock");
        let _o = socket(&other);
        let e = endpoint(
            None,
            Some(&format!("unix://{}", other.display())),
            None,
            None,
            &j,
        )
        .unwrap_err();
        assert!(e.contains("home directory"), "{e}");
        // a socket outside the home; a file that is no socket
        let sys = t.path().join("run/docker.sock");
        let _s = socket(&sys);
        assert!(endpoint(
            None,
            Some(&format!("unix://{}", sys.display())),
            None,
            None,
            &j
        )
        .is_ok());
        let file = t.path().join("run/file");
        std::fs::write(&file, "").unwrap();
        let e = endpoint(
            None,
            Some(&format!("unix://{}", file.display())),
            None,
            None,
            &j,
        )
        .unwrap_err();
        assert!(e.contains("not a socket"), "{e}");
        // DOCKER_CONTEXT over config.json; an unknown context is an error
        let e = endpoint(None, None, Some("nope"), Some(&cfg), &j).unwrap_err();
        assert!(e.contains("nope"), "{e}");
        // the operator's own choice
        assert_eq!(
            endpoint(Some("tcp://10.0.0.5:2375"), None, None, Some(&cfg), &j).unwrap(),
            ("tcp://10.0.0.5:2375".to_string(), true)
        );
    }
}
