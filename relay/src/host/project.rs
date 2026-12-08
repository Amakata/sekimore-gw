//! Which project `sgw` is working on: the directory that holds `.devcontainer/`.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context};

use crate::i18n::tf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    /// The project's root: the parent of `.devcontainer/`
    pub root: PathBuf,
    /// Where the compose files are. The compose labels name this directory, so it is how the
    /// stack's containers are found
    pub compose_dir: PathBuf,
}

impl Project {
    /// The name the host's secret stores file the passphrase under: the root's basename, the
    /// way `gw:keychain-set` did (`basename "$MISE_PROJECT_ROOT"`).
    pub fn name(&self) -> String {
        self.root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.root.display().to_string())
    }

    /// The compose project name the Dev Containers extension gives this stack when it starts it:
    /// `<root's basename>_devcontainer`, normalised the way compose does.
    pub fn compose_project_name(&self) -> String {
        devcontainer_project_name(&self.name())
    }
}

/// `<folder>_devcontainer` as compose normalises it: lower case, only `[a-z0-9_-]` kept, and a
/// leading `-` or `_` dropped. `My Proj.2` starts as `myproj2_devcontainer`.
pub fn devcontainer_project_name(folder: &str) -> String {
    let kept: String = folder
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let kept = kept.trim_start_matches(['-', '_']);
    format!("{kept}_devcontainer")
}

/// The name the template's samples used to give every project (#776). A project that has it
/// keeps it, but `sgw init` never writes it: two projects with it share their volumes.
pub const SAMPLE_NAME: &str = "sgw-sample";

/// The longest project name `init` derives or takes: the volume names end in it.
const NAME_MAX: usize = 40;

/// #776: the project's name (`DEVCONTAINER_ID`) `sgw init` derives from its directory `root`
/// (canonical): the basename made into what a volume name may end in — lower case, `[a-z0-9_.-]`,
/// any other run of characters one `-`, nothing but a letter or digit at either end. A basename
/// with nothing of that left (`案件`), or that is the sample name, is made unique by the path's
/// hash.
pub fn derive_name(root: &Path) -> String {
    let base = root
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let mut name = String::new();
    for c in base.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
            name.push(c);
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let trim = |s: &str| {
        s.trim_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_string()
    };
    let name = trim(&name);
    let name = trim(name.get(..NAME_MAX).unwrap_or(&name));
    let hash = || {
        let h = super::sgwtoml::sha256_hex(root.as_os_str().as_encoded_bytes());
        h.get(..8).unwrap_or(&h).to_string()
    };
    if name.is_empty() {
        format!("project-{}", hash())
    } else if name == SAMPLE_NAME {
        format!("{name}-{}", hash())
    } else {
        name
    }
}

/// #776: a name given with `sgw init --name`, as a volume name may end in it: a letter or digit
/// first, then letters, digits, `_`, `.` and `-`, at most [`NAME_MAX`]; never the sample name.
pub fn check_name(name: &str) -> anyhow::Result<()> {
    let ok = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && name.len() <= NAME_MAX
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if !ok {
        bail!(tf(
            "sgw.init.bad_name",
            &[("name", name), ("max", &NAME_MAX.to_string())]
        ));
    }
    if name == SAMPLE_NAME {
        bail!(tf("sgw.init.sample_name", &[("name", name)]));
    }
    Ok(())
}

/// What `sgw` refuses to do from inside the dev container: everything. The stack is run by the
/// Docker on the host, and `docker` in dev is the inner one.
pub fn refuse_inside_devcontainer(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<()> {
    if get("DEVCONTAINER").as_deref() == Some("true") && get("SGW_FORCE").is_none() {
        bail!(crate::i18n::t("sgw.inside"));
    }
    Ok(())
}

/// The root, from `--project`, else `SGW_PROJECT_ROOT`, else the first ancestor of `cwd` (itself
/// included) that has `.devcontainer/docker-compose.yml`.
///
/// Not `MISE_PROJECT_ROOT`, which the mise tasks set until 0.2.52: a VS Code that an older
/// `sgw open` started still hands it to its terminals, and it named another project than the
/// one the shell was in (#445).
pub fn discover(
    explicit: Option<&Path>,
    cwd: &Path,
    get: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<Project> {
    let root = if let Some(p) = explicit {
        p.to_path_buf()
    } else if let Some(v) = get("SGW_PROJECT_ROOT") {
        PathBuf::from(v)
    } else {
        let mut dir = Some(cwd);
        let mut found = None;
        while let Some(d) = dir {
            if d.join(".devcontainer").join("docker-compose.yml").is_file() {
                found = Some(d.to_path_buf());
                break;
            }
            dir = d.parent();
        }
        match found {
            Some(f) => f,
            None => bail!(tf("sgw.no_project", &[("dir", &cwd.display().to_string())])),
        }
    };
    let root = root
        .canonicalize()
        .with_context(|| tf("sgw.no_project", &[("dir", &root.display().to_string())]))?;
    let compose_dir = match get("SGW_COMPOSE_DIR") {
        Some(v) => PathBuf::from(v),
        None => root.join(".devcontainer"),
    };
    if !compose_dir.join("docker-compose.yml").is_file() {
        bail!(tf(
            "sgw.no_compose",
            &[("dir", &compose_dir.display().to_string())]
        ));
    }
    Ok(Project { root, compose_dir })
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_stack_is_named_the_way_dev_containers_names_it() {
        use super::devcontainer_project_name as n;
        assert_eq!(n("sgw-devcontainer"), "sgw-devcontainer_devcontainer");
        assert_eq!(n("My Proj.2"), "myproj2_devcontainer");
        assert_eq!(n("_hidden"), "hidden_devcontainer");
        assert_eq!(n("案件"), "_devcontainer");
    }

    use super::*;

    /// #776: what a volume name may end in, from any directory name
    #[test]
    fn the_name_init_derives_is_one_a_volume_name_may_end_in() {
        let n = |p: &str| derive_name(Path::new(p));
        assert_eq!(n("/home/me/sekimore-desk"), "sekimore-desk");
        assert_eq!(n("/home/me/My Project.v2"), "my-project.v2");
        assert_eq!(n("/home/me/  a  b  "), "a-b");
        assert_eq!(n("/home/me/案件 app"), "app");
        assert_eq!(n("/home/me/.hidden_"), "hidden");
        // nothing left: the path's hash, which differs from directory to directory
        let ja = n("/home/me/案件");
        assert!(
            ja.starts_with("project-") && ja.len() == "project-".len() + 8,
            "{ja}"
        );
        assert_ne!(ja, n("/home/other/案件"));
        assert_eq!(ja, n("/home/me/案件"), "the same directory, the same name");
        // never the sample's
        let s = n("/home/me/sgw-sample");
        assert!(s.starts_with("sgw-sample-") && s != SAMPLE_NAME, "{s}");
        let long = n(&format!("/x/{}", "a".repeat(60)));
        assert_eq!(long.len(), NAME_MAX);
        for name in [n("/x/A B.c"), ja, s, long] {
            check_name(&name).unwrap();
        }
    }

    #[test]
    fn a_name_given_is_taken_as_it_is_or_refused() {
        for good in ["app", "App-2", "a.b_c", "9"] {
            check_name(good).unwrap();
        }
        for bad in ["", "-app", "my app", "案件", "a/b", &"a".repeat(41)] {
            let e = check_name(bad).unwrap_err().to_string();
            assert!(e.contains("--name"), "{bad}: {e}");
        }
        let e = check_name(SAMPLE_NAME).unwrap_err().to_string();
        assert!(e.contains("sgw-sample"), "{e}");
    }

    fn project_at(dir: &Path) {
        std::fs::create_dir_all(dir.join(".devcontainer")).unwrap();
        std::fs::write(
            dir.join(".devcontainer/docker-compose.yml"),
            "services: {}\n",
        )
        .unwrap();
    }

    #[test]
    fn walks_up_from_a_subdirectory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        project_at(&root);
        let deep = root.join("src/deep");
        std::fs::create_dir_all(&deep).unwrap();
        let p = discover(None, &deep, |_| None).unwrap();
        assert_eq!(p.root, root.canonicalize().unwrap());
        assert_eq!(p.compose_dir, p.root.join(".devcontainer"));
        assert_eq!(p.name(), "proj");
    }

    #[test]
    fn the_environment_and_the_flag_win_over_the_walk() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        project_at(&a);
        project_at(&b);
        let by_env = discover(None, &a, |k| {
            (k == "SGW_PROJECT_ROOT").then(|| b.display().to_string())
        })
        .unwrap();
        assert_eq!(by_env.root, b.canonicalize().unwrap());
        let by_flag = discover(Some(&a), &b, |k| {
            (k == "SGW_PROJECT_ROOT").then(|| b.display().to_string())
        })
        .unwrap();
        assert_eq!(by_flag.root, a.canonicalize().unwrap());
    }

    #[test]
    fn a_leftover_mise_project_root_does_not_take_the_shell_elsewhere() {
        // #445: a terminal of a VS Code an older `sgw open` started, in another project
        let tmp = tempfile::tempdir().unwrap();
        let here = tmp.path().join("trustbank");
        let other = tmp.path().join("banyan");
        project_at(&here);
        project_at(&other);
        let p = discover(None, &here, |k| {
            (k == "MISE_PROJECT_ROOT").then(|| other.display().to_string())
        })
        .unwrap();
        assert_eq!(p.root, here.canonicalize().unwrap());
    }

    #[test]
    fn nothing_found_is_an_error_that_names_the_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let e = discover(None, tmp.path(), |_| None)
            .unwrap_err()
            .to_string();
        assert!(e.contains(&tmp.path().display().to_string()), "{e}");
    }

    #[test]
    fn inside_the_dev_container_it_refuses_unless_forced() {
        assert!(
            refuse_inside_devcontainer(|k| (k == "DEVCONTAINER").then(|| "true".into())).is_err()
        );
        assert!(refuse_inside_devcontainer(|k| match k {
            "DEVCONTAINER" => Some("true".into()),
            "SGW_FORCE" => Some("1".into()),
            _ => None,
        })
        .is_ok());
        assert!(refuse_inside_devcontainer(|_| None).is_ok());
    }
}
