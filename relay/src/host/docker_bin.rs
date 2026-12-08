//! #790: which `docker` sgw runs, and which Compose plugin that docker runs.
//!
//! On macOS a privileged dev container can write the user's home through Docker Desktop's
//! /Users share, and directories of the home are often on PATH (`~/.local/bin`, `~/.docker/bin`).
//! A `docker` found on PATH could then be dev's, and it would be handed the store's passphrase
//! (`unlock-auto`, `recreate` send it down `docker exec`'s stdin) and could fake any answer sgw
//! trusts. The Docker CLI also runs plugins from the home: `~/.docker/cli-plugins`, and whatever
//! `cliPluginsExtraDirs` in `~/.docker/config.json` names; `docker compose` is such a plugin.
//!
//! So:
//!
//! - docker is one of a few fixed paths outside the home, never looked up on PATH. A docker
//!   that resolves into the home or sits in a directory anyone can write is refused, unless the
//!   operator names it in `SGW_DOCKER` (the host's environment, never a project's file)
//! - docker runs with `DOCKER_CONFIG` set to a directory of sgw's own outside the home, whose
//!   `config.json` names only trusted plugin directories and keeps the user's current context
//!   (its `contexts` store is linked in). Credential helpers and plugin hooks from the user's
//!   configuration are therefore not used either
//! - the Compose plugin that docker would find is judged like docker itself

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

/// Plugin directories sgw names in its `config.json` (`cliPluginsExtraDirs`), when they are
/// there and trusted. Docker Desktop names its bundle's in the user's `~/.docker/config.json`,
/// which sgw does not use.
#[cfg(target_os = "macos")]
const PLUGIN_DIRS: &[&str] = &[
    "/Applications/Docker.app/Contents/Resources/cli-plugins",
    "/opt/homebrew/lib/docker/cli-plugins",
];
#[cfg(not(target_os = "macos"))]
const PLUGIN_DIRS: &[&str] = &[];

/// The directories the Docker CLI itself searches after the configured ones (its built-in list
/// on Unix). sgw cannot take them away, only judge what docker would find there.
const SYSTEM_PLUGIN_DIRS: &[&str] = &[
    "/usr/local/lib/docker/cli-plugins",
    "/usr/local/libexec/docker/cli-plugins",
    "/usr/lib/docker/cli-plugins",
    "/usr/libexec/docker/cli-plugins",
];

/// The docker sgw runs, and how it runs it.
#[derive(Debug, Clone)]
pub struct DockerBin {
    /// the path that was chosen (a fixed one, or `SGW_DOCKER`)
    pub named: PathBuf,
    /// what it resolves to; the program run
    pub path: PathBuf,
    /// named in `SGW_DOCKER`
    pub explicit: bool,
    /// the plugin directories sgw's `config.json` names
    pub plugin_dirs: Vec<PathBuf>,
    /// the Compose plugin docker would run: Ok(None) none found, Err why it is refused
    pub compose: Result<Option<PathBuf>, String>,
}

/// Why `path` is not to be run without the operator naming it: it resolves into the home, or it
/// or the directory holding it (as named, or resolved) is writable by anyone.
pub fn untrusted(path: &Path, home: Option<&Path>) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if let Some(home) = home {
        let home = home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
        if resolved.starts_with(&home) || path.starts_with(&home) {
            return Some(format!(
                "{} is in the home directory {}, which the dev container can write",
                resolved.display(),
                home.display()
            ));
        }
    }
    let writable =
        |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o002 != 0);
    for p in [Some(resolved.as_path()), path.parent(), resolved.parent()]
        .into_iter()
        .flatten()
    {
        if writable(p) {
            return Some(format!("{} is writable by anyone", p.display()));
        }
    }
    None
}

/// The user's home, as the judge of what dev can write: `HOME`, absolute.
fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// The candidates, unless the tests name their own.
fn candidates() -> Vec<PathBuf> {
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os("SGW_TEST_DOCKER_CANDIDATES") {
        return std::env::split_paths(&v).collect();
    }
    CANDIDATES.iter().map(PathBuf::from).collect()
}

/// sgw's plugin directories, unless the tests name their own.
fn plugin_dir_list() -> Vec<PathBuf> {
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os("SGW_TEST_DOCKER_PLUGIN_DIRS") {
        return std::env::split_paths(&v).collect();
    }
    PLUGIN_DIRS.iter().map(PathBuf::from).collect()
}

/// The docker to run: `explicit` (`SGW_DOCKER`) as named, else the first of `candidates` that is
/// there and trusted. Err: what to tell the operator.
pub fn choose(
    explicit: Option<&Path>,
    candidates: &[PathBuf],
    home: Option<&Path>,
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
        match untrusted(c, home) {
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

/// The plugin directories to name for `docker` (resolved): the `cli-plugins` beside its `bin`
/// (the app bundle's), then `listed`; each only when it is there and trusted, or when the
/// operator named this docker and it is the one beside it.
pub fn plugin_dirs(
    docker: &Path,
    explicit: bool,
    listed: &[PathBuf],
    home: Option<&Path>,
) -> Vec<PathBuf> {
    let beside = docker
        .parent()
        .and_then(Path::parent)
        .map(|d| d.join("cli-plugins"));
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(b) = beside.filter(|b| b.is_dir()) {
        if explicit || untrusted(&b, home).is_none() {
            dirs.push(b);
        }
    }
    for d in listed {
        if d.is_dir() && untrusted(d, home).is_none() && !dirs.contains(d) {
            dirs.push(d.clone());
        }
    }
    dirs
}

/// The Compose plugin docker would run, given sgw's plugin directories: the first
/// `docker-compose` in them, then in the CLI's own list. Err: it is not to be trusted.
pub fn compose_plugin(
    dirs: &[PathBuf],
    system: &[PathBuf],
    explicit: bool,
    home: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    let Some(found) = dirs
        .iter()
        .chain(system)
        .map(|d| d.join("docker-compose"))
        .find(|p| p.is_file())
    else {
        return Ok(None);
    };
    match untrusted(&found, home) {
        Some(why) if !explicit => Err(tf(
            "sgw.docker.compose_untrusted",
            &[("path", &found.display().to_string()), ("why", &why)],
        )),
        _ => Ok(Some(found)),
    }
}

/// The docker of this host, resolved as above.
pub fn resolve() -> Result<DockerBin, String> {
    let home = home();
    let explicit = std::env::var_os("SGW_DOCKER")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let (named, explicit) = choose(explicit.as_deref(), &candidates(), home.as_deref())?;
    let path = named.canonicalize().unwrap_or_else(|_| named.clone());
    let plugin_dirs = plugin_dirs(&path, explicit, &plugin_dir_list(), home.as_deref());
    let system: Vec<PathBuf> = SYSTEM_PLUGIN_DIRS.iter().map(PathBuf::from).collect();
    let compose = compose_plugin(&plugin_dirs, &system, explicit, home.as_deref());
    Ok(DockerBin {
        named,
        path,
        explicit,
        plugin_dirs,
        compose,
    })
}

/// The user's Docker configuration directory: `DOCKER_CONFIG`, else `~/.docker`.
fn user_config_dir() -> Option<PathBuf> {
    std::env::var_os("DOCKER_CONFIG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home().map(|h| h.join(".docker")))
}

/// sgw's own directory for its Docker configuration; removed when dropped.
#[derive(Debug)]
pub struct ConfigDir(PathBuf);

impl ConfigDir {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ConfigDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A new directory for sgw's Docker configuration, by a name no one had (made, never reused:
/// one already there fails), 0700, in the temporary directory (a per-user one on macOS), or in
/// `/tmp` when that is in the home.
fn private_dir(home: Option<&Path>) -> std::io::Result<ConfigDir> {
    use std::os::unix::fs::DirBuilderExt;
    let mut base = std::env::temp_dir();
    let canon = base.canonicalize().unwrap_or_else(|_| base.clone());
    if home.is_some_and(|h| canon.starts_with(h.canonicalize().unwrap_or_else(|_| h.to_path_buf())))
    {
        base = PathBuf::from("/tmp");
    }
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).map_err(std::io::Error::other)?;
    let dir = base.join(format!(
        "sgw-docker-{}-{}",
        std::process::id(),
        hex::encode(r)
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(ConfigDir(dir))
}

/// Writes `dir/config.json` (a new directory): `plugin_dirs` as the only extra plugin
/// directories, and the current context of the user's configuration in `user`, its `contexts`
/// linked in so the context still reaches the same daemon. Nothing else of the user's file is
/// carried over.
pub fn write_config(
    dir: &Path,
    user: Option<&Path>,
    plugin_dirs: &[PathBuf],
) -> std::io::Result<()> {
    let mut cfg = serde_json::Map::new();
    cfg.insert(
        "cliPluginsExtraDirs".into(),
        plugin_dirs
            .iter()
            .map(|d| serde_json::Value::String(d.display().to_string()))
            .collect(),
    );
    let context = user
        .and_then(|u| std::fs::read_to_string(u.join("config.json")).ok())
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v.get("currentContext")?.as_str().map(str::to_string))
        .filter(|c| !c.is_empty());
    if let Some(c) = context {
        cfg.insert("currentContext".into(), c.into());
    }
    std::fs::write(dir.join("config.json"), serde_json::to_vec_pretty(&cfg)?)?;
    if let Some(contexts) = user.map(|u| u.join("contexts")).filter(|c| c.is_dir()) {
        std::os::unix::fs::symlink(contexts, dir.join("contexts"))?;
    }
    Ok(())
}

/// sgw's Docker configuration directory, written for `plugin_dirs`.
pub fn config_dir(plugin_dirs: &[PathBuf]) -> Result<ConfigDir, String> {
    let said = |e: std::io::Error| tf("sgw.docker.config_dir", &[("error", &e.to_string())]);
    let dir = private_dir(home().as_deref()).map_err(said)?;
    write_config(dir.path(), user_config_dir().as_deref(), plugin_dirs).map_err(said)?;
    Ok(dir)
}

impl DockerBin {
    /// The line `sgw check` says: which docker, and which Compose plugin.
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
            Ok(Some(p)) => p.display().to_string(),
            Ok(None) => "none found".to_string(),
            Err(e) => e.clone(),
        };
        tf(
            "sgw.docker.using",
            &[("docker", &docker), ("how", how), ("compose", &compose)],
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

    /// The first candidate that is there and trusted; PATH plays no part.
    #[test]
    fn the_first_trusted_candidate_is_chosen() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let sys = t.path().join("sys/docker");
        exe(&sys);
        let missing = t.path().join("nowhere/docker");
        let (p, explicit) = choose(None, &[missing, sys.clone()], Some(&home)).unwrap();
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
        let e = choose(None, std::slice::from_ref(&link), Some(&home)).unwrap_err();
        assert!(
            e.contains(&link.display().to_string())
                && e.contains("home directory")
                && e.contains("SGW_DOCKER"),
            "{e}"
        );
        let sys = t.path().join("app/bin/docker");
        exe(&sys);
        assert_eq!(
            choose(None, &[link, sys.clone()], Some(&home)).unwrap().0,
            sys
        );
    }

    /// A docker in a directory anyone can write is refused.
    #[test]
    fn a_candidate_in_a_world_writable_directory_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let open = t.path().join("open");
        exe(&open.join("docker"));
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = choose(None, &[open.join("docker")], None).unwrap_err();
        assert!(e.contains("writable by anyone"), "{e}");
    }

    /// SGW_DOCKER is the operator's choice, in the home too; it must be an absolute path to a
    /// file. No candidate at all says where sgw looked and how to name one.
    #[test]
    fn sgw_docker_names_any_docker_and_must_be_an_absolute_file() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let mine = home.join(".docker/bin/docker");
        exe(&mine);
        assert_eq!(choose(Some(&mine), &[], Some(&home)).unwrap(), (mine, true));
        let e = choose(Some(Path::new("docker")), &[], None).unwrap_err();
        assert!(e.contains("SGW_DOCKER=docker"), "{e}");
        let e = choose(None, &[t.path().join("none/docker")], None).unwrap_err();
        assert!(
            e.contains("none/docker") && e.contains("PATH") && e.contains("SGW_DOCKER"),
            "{e}"
        );
    }

    /// Only trusted plugin directories are named: the app bundle's beside its docker and the
    /// listed ones, never one in the home, unless the operator named a docker there.
    #[test]
    fn plugin_directories_in_the_home_are_not_named() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let app = t.path().join("Docker.app/Contents/Resources");
        exe(&app.join("bin/docker"));
        std::fs::create_dir_all(app.join("cli-plugins")).unwrap();
        let brew = t.path().join("brew/lib/docker/cli-plugins");
        std::fs::create_dir_all(&brew).unwrap();
        let in_home = home.join(".docker/cli-plugins");
        std::fs::create_dir_all(&in_home).unwrap();
        let dirs = plugin_dirs(
            &app.join("bin/docker"),
            false,
            &[in_home.clone(), brew.clone(), t.path().join("absent")],
            Some(&home),
        );
        assert_eq!(dirs, vec![app.join("cli-plugins"), brew]);
        // a docker the operator named in the home: the plugins beside it come with it
        exe(&home.join(".docker/bin/docker"));
        let dirs = plugin_dirs(&home.join(".docker/bin/docker"), true, &[], Some(&home));
        assert_eq!(dirs, vec![in_home]);
    }

    /// The Compose plugin docker would find: sgw's directories first, then the system's; one
    /// that resolves into the home is refused unless the operator named the docker.
    #[test]
    fn the_compose_plugin_is_judged_like_docker() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let planted = home.join(".docker/cli-plugins/docker-compose");
        exe(&planted);
        let sys = t.path().join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        std::os::unix::fs::symlink(&planted, sys.join("docker-compose")).unwrap();
        let ours = t.path().join("ours");
        assert_eq!(
            compose_plugin(std::slice::from_ref(&ours), &[], false, Some(&home)),
            Ok(None)
        );
        let e = compose_plugin(
            std::slice::from_ref(&ours),
            std::slice::from_ref(&sys),
            false,
            Some(&home),
        )
        .unwrap_err();
        assert!(e.contains("home directory"), "{e}");
        assert!(compose_plugin(&[], std::slice::from_ref(&sys), true, Some(&home)).is_ok());
        exe(&ours.join("docker-compose"));
        assert_eq!(
            compose_plugin(std::slice::from_ref(&ours), &[sys], false, Some(&home)),
            Ok(Some(ours.join("docker-compose")))
        );
    }

    /// sgw's config.json names only sgw's plugin directories and the user's current context;
    /// the user's own plugin directories, credential helpers and hooks are not carried over.
    #[test]
    fn the_config_keeps_the_context_and_nothing_else_of_the_user_s() {
        let t = tempfile::tempdir().unwrap();
        let user = t.path().join("user");
        std::fs::create_dir_all(user.join("contexts/meta")).unwrap();
        std::fs::write(
            user.join("config.json"),
            r#"{"currentContext":"desktop-linux","cliPluginsExtraDirs":["/home/me/planted"],"credsStore":"desktop","plugins":{"x":{"hooks":"exec"}}}"#,
        )
        .unwrap();
        let dir = t.path().join("sgw");
        std::fs::create_dir_all(&dir).unwrap();
        write_config(&dir, Some(&user), &[PathBuf::from("/app/cli-plugins")]).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("config.json")).unwrap())
                .unwrap();
        assert_eq!(
            v,
            serde_json::json!({"cliPluginsExtraDirs":["/app/cli-plugins"],"currentContext":"desktop-linux"})
        );
        assert_eq!(
            std::fs::read_link(dir.join("contexts")).unwrap(),
            user.join("contexts")
        );
        // with no user configuration: no context, no link
        let dir = t.path().join("sgw2");
        std::fs::create_dir_all(&dir).unwrap();
        write_config(&dir, None, &[]).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("config.json")).unwrap())
                .unwrap();
        assert_eq!(v, serde_json::json!({"cliPluginsExtraDirs":[]}));
        assert!(std::fs::symlink_metadata(dir.join("contexts")).is_err());
    }

    /// sgw's directory is made for this user alone, and goes when sgw is done.
    #[test]
    fn the_private_directory_is_this_user_s_alone() {
        let dir = private_dir(None).unwrap();
        let path = dir.path().to_path_buf();
        let m = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o700);
        drop(dir);
        assert!(!path.exists());
    }
}
