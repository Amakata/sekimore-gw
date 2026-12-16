//! The project template, embedded (#234): `sgw init` writes it.
//!
//! The files are `relay/templates/devcontainer/` at the commit this binary was built from, byte
//! for byte. Their pins (the gateway image tag, the base's FROM) are this same version, which
//! `tests/unit/test_base_versions.py` holds them to, so nothing is rewritten on the way out. The
//! test below refuses a file that is on disk and not here, or here and not on disk. The
//! directory stays on disk as the readable copy, and `docs/template.md` describes it. Beside them
//! `init` writes `sgw.toml` (host::sgwtoml), the record `update` reads. No mise layer: sgw is the
//! operator's tool, and `.devcontainer/sgw/` is a thing of the past (#234 stage 3).

use std::path::Path;

use anyhow::{bail, Context};

pub struct Template {
    /// Where it goes, relative to the project root
    pub path: &'static str,
    pub content: &'static str,
    pub executable: bool,
}

macro_rules! template {
    ($path:literal) => {
        include_str!(concat!("../../templates/devcontainer/", $path))
    };
}

/// sgw's files (#741): written by `init`, and rewritten by every `sgw update --apply`, so a
/// project does not edit them; its own changes go in the files of `PROJECT` and `local`.
/// devcontainer.json is the template of the one sgw generates (`local::generate`). The
/// template's guide is `docs/template.md`, not a file a project gets.
pub const FILES: &[Template] = &[
    Template {
        path: ".devcontainer/.env.sample",
        content: template!(".devcontainer/.env.sample"),
        executable: false,
    },
    Template {
        path: ".devcontainer/Dockerfile",
        content: template!(".devcontainer/Dockerfile"),
        executable: false,
    },
    Template {
        path: ".devcontainer/config/config.sample.yml",
        content: template!(".devcontainer/config/config.sample.yml"),
        executable: false,
    },
    Template {
        path: ".devcontainer/config/squid/squid.conf.template",
        content: template!(".devcontainer/config/squid/squid.conf.template"),
        executable: false,
    },
    // #743: before devcontainer.json, which lists it. Written from sgw.toml's [plugins]
    // (`plugins::render`); this is the file with none
    Template {
        path: ".devcontainer/docker-compose.plugins.yml",
        content: template!(".devcontainer/docker-compose.plugins.yml"),
        executable: false,
    },
    Template {
        path: ".devcontainer/devcontainer.json",
        content: template!(".devcontainer/devcontainer.json"),
        executable: false,
    },
    Template {
        path: ".devcontainer/docker-compose.relay.yml",
        content: template!(".devcontainer/docker-compose.relay.yml"),
        executable: false,
    },
    Template {
        path: ".devcontainer/docker-compose.yml",
        content: template!(".devcontainer/docker-compose.yml"),
        executable: false,
    },
    Template {
        path: ".devcontainer/scripts/post-create.sh",
        content: template!(".devcontainer/scripts/post-create.sh"),
        executable: true,
    },
];

/// The project's own files that start from a template (#741): written when they are not there,
/// by `init` (forced or not) and, for `compose.local.yml`, by `update` too, because
/// devcontainer.json lists it and Dev Containers stops on a listed file that is missing. Never
/// rewritten, and not recorded in sgw.toml.
pub const PROJECT: &[Template] = &[
    Template {
        path: ".devcontainer/compose.local.yml",
        content: template!(".devcontainer/compose.local.yml"),
        executable: false,
    },
    Template {
        path: ".devcontainer/.gitignore",
        content: template!(".devcontainer/.gitignore"),
        executable: false,
    },
    Template {
        path: ".devcontainer/zsh-config/rc.d/99-splash.zsh",
        content: template!(".devcontainer/zsh-config/rc.d/99-splash.zsh"),
        executable: false,
    },
];

/// The files a project owns, each started from the sample beside it so the project can open
/// before anyone edits it: `.env` from `.env.sample` (the sample's README's step 3), and
/// `config.yml` from `config.sample.yml`. Neither is a template file — they are not in `FILES`,
/// so `sgw update` never writes one, with `--force` or without it, and `sgw.toml` records the
/// sample instead. `init` writes one only when it is absent, force or not: `config.yml` holds
/// the permission list, the repositories and the allowlist, and rewriting it would cut the
/// agent off from GitHub. The sample is what a project diffs its own file against after an
/// update.
pub const FROM_SAMPLE: &[(&str, &str)] = &[
    (".devcontainer/.env", ".devcontainer/.env.sample"),
    (
        ".devcontainer/config/config.yml",
        ".devcontainer/config/config.sample.yml",
    ),
];

/// The content of sgw's file at `path`; empty for a path that is not one.
pub fn template_of(path: &str) -> &'static str {
    FILES
        .iter()
        .find(|t| t.path == path)
        .map(|t| t.content)
        .unwrap_or_default()
}

/// What `init` did: written, and what it left alone because it was there.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub written: Vec<String>,
    pub existed: Vec<String>,
}

/// The files that `init` would have to overwrite in `root`.
pub fn conflicts(root: &Path) -> Vec<String> {
    FILES
        .iter()
        .map(|t| t.path)
        .chain(std::iter::once(super::sgwtoml::NAME))
        .filter(|p| std::fs::symlink_metadata(root.join(p)).is_ok())
        .map(str::to_string)
        .collect()
}

/// #776: the line of `.env.sample` that `init` gives the project's name in `.env`: the sample
/// names no project, since two projects with the same `DEVCONTAINER_ID` share their volumes, the
/// gateway's data among them.
pub const ENV_NAME_LINE: &str = "DEVCONTAINER_ID=\n";
/// The line of `config.sample.yml` `init` gives the project's name in `config.yml`. The sample
/// keeps its old name there: the equivalence harness holds the sample's reading to the Python
/// gateway's frozen record (`relay/tests/fixtures/oracle/config.json`), and no volume is named
/// by it.
pub const CONFIG_NAME_LINE: &str =
    "    name: sgw-sample   # sgw init writes the project's name here (DEVCONTAINER_ID in .env)\n";

/// The sample of `own` (`FROM_SAMPLE`) as `init` writes it for the project `name`.
fn from_sample(own: &str, sample: &str, name: &str) -> String {
    match own {
        ENV => sample.replacen(ENV_NAME_LINE, &format!("DEVCONTAINER_ID={name}\n"), 1),
        // quoted: a directory named `2024` or `true` is a number or a boolean to YAML, and the
        // relay reads the name as a string (`check_name`'s characters need no escaping)
        ".devcontainer/config/config.yml" => {
            sample.replacen(CONFIG_NAME_LINE, &format!("    name: \"{name}\"\n"), 1)
        }
        _ => sample.to_string(),
    }
}

/// The project's `.env`.
const ENV: &str = ".devcontainer/.env";

/// What `init` did: the files, and the project's name.
#[derive(Debug)]
pub struct Written {
    pub report: Report,
    /// The `DEVCONTAINER_ID` the project has now: the one given, or the one its `.env` had
    pub name: Option<String>,
    /// `.env` was there and kept, with its own name
    pub kept_env: bool,
}

/// Writes the template into `root` for the project `name` (#776: its `DEVCONTAINER_ID` in
/// `.env` and the relay's project name in `config.yml`, when init writes those). Refuses when
/// any of sgw's files exists, unless `force`; the files a project owns (`PROJECT`, and
/// `FROM_SAMPLE`: `.env` and `config.yml` from their samples) are written only when absent,
/// force or not. `debian` (#507) puts the base on that Debian's tag (`<version>-trixie`); None
/// keeps the plain tag, and writes the template byte for byte.
///
/// #741: `init --force` runs over a project, whose files dev can write: nothing is written
/// under a linked directory or through a link (`update::write_file`), and a devcontainer.json
/// generated from a `devcontainer.local.json` there is shown and asked about as `update` does
/// (`accept_local` says yes without asking).
pub fn write(
    root: &Path,
    name: &str,
    force: bool,
    debian: Option<&str>,
    accept_local: bool,
) -> anyhow::Result<Written> {
    let existing = conflicts(root);
    if !existing.is_empty() && !force {
        bail!(crate::i18n::tf(
            "sgw.init.exists",
            &[("files", &existing.join(", "))]
        ));
    }
    // #741: a devcontainer.local.json already there (init --force) is merged in, as update does;
    // one sgw cannot use stops init before anything is written
    let local = super::local::read_local(root).map_err(|e| anyhow::anyhow!(e.line()))?;
    let generated = super::local::generate(
        template_of(super::local::DEVCONTAINER_JSON),
        local.as_deref(),
    )
    .map_err(|e| anyhow::anyhow!(e.line()))?;
    let rels: Vec<&str> = PROJECT
        .iter()
        .chain(FILES)
        .map(|t| t.path)
        .chain(FROM_SAMPLE.iter().map(|(own, _)| *own))
        .chain(std::iter::once(super::sgwtoml::NAME))
        .collect();
    super::update::refuse_linked(root, &rels)?;
    if local.is_some() {
        // against what was confirmed on this host, not the devcontainer.json dev can write
        let change = super::update::line_diff(&super::update::accepted_json(root), &generated);
        if !change.is_empty() {
            super::update::print_local_change(&change, &mut |l| eprintln!("{l}"));
            if !accept_local && !super::update::ask(&crate::i18n::t("sgw.update.ask_local")) {
                bail!(crate::i18n::t("sgw.init.local_not_taken"));
            }
        }
    }
    // #743: `init --force` keeps the project's plugins, and writes their file from them
    let plugins = std::fs::read_to_string(root.join(super::sgwtoml::NAME))
        .map(|t| super::sgwtoml::SgwToml::parse(&t).plugins)
        .unwrap_or_default();
    let plugins_text = super::plugins::render(&plugins);
    let content_of = |t: &Template| -> String {
        if t.path == super::local::DEVCONTAINER_JSON {
            generated.clone()
        } else if t.path == super::plugins::FILE {
            plugins_text.clone()
        } else {
            t.content.to_string()
        }
    };
    let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
    let write = |rel: &str, content: &str, executable: bool| -> anyhow::Result<()> {
        super::update::write_file(&root.join(rel), content.as_bytes(), executable)
            .with_context(|| format!("write {rel}"))
    };
    let mut report = Report::default();
    // the project's first: devcontainer.json lists compose.local.yml
    for t in PROJECT {
        if exists(&root.join(t.path)) {
            report.existed.push(t.path.to_string());
            continue;
        }
        write(t.path, t.content, t.executable)?;
        report.written.push(t.path.to_string());
    }
    for t in FILES {
        write(
            t.path,
            &super::update::with_debian(&content_of(t), debian),
            t.executable,
        )?;
        report.written.push(t.path.to_string());
    }
    let mut kept_env = false;
    for (own, sample) in FROM_SAMPLE {
        if exists(&root.join(own)) {
            kept_env |= *own == ENV;
            report.existed.push((*own).to_string());
            continue;
        }
        write(own, &from_sample(own, template_of(sample), name), false)?;
        report.written.push((*own).to_string());
    }
    // the record is of the files without the Debian, so it is the same whichever was chosen
    let toml = root.join(super::sgwtoml::NAME);
    let mut record = super::sgwtoml::SgwToml::of_template();
    record.files.insert(
        super::local::DEVCONTAINER_JSON.to_string(),
        super::sgwtoml::sha256_hex(generated.as_bytes()),
    );
    record.files.insert(
        super::plugins::FILE.to_string(),
        super::sgwtoml::sha256_hex(plugins_text.as_bytes()),
    );
    record.plugins = plugins.clone();
    record.local = Some(std::collections::BTreeMap::from([(
        super::local::DEVCONTAINER_LOCAL.to_string(),
        super::local::sha_of(local.as_deref()),
    )]));
    super::update::write_file(&toml, record.render().as_bytes(), false)
        .with_context(|| format!("write {}", toml.display()))?;
    report.written.push(super::sgwtoml::NAME.to_string());
    // #741: what this host wrote and the person confirmed, signed beside the host's key
    let written: Vec<(&str, String)> = FILES
        .iter()
        .map(|t| (t.path, super::update::with_debian(&content_of(t), debian)))
        .collect();
    super::hostkey::update_record(root, |r| {
        r.accepted_local = local.clone();
        r.files = super::hostkey::shas(written.iter().map(|(p, c)| (*p, c.as_bytes())));
        // what this host had installed of the plugins kept
        r.plugins.retain(|i, s| {
            plugins
                .get(i)
                .is_some_and(|p| super::plugins::same_spec(p, s))
        });
    })?;
    let name = if kept_env {
        std::fs::read_to_string(root.join(ENV))
            .ok()
            .and_then(|t| super::verify::dotenv_value(&t, "DEVCONTAINER_ID"))
            .filter(|v| !v.is_empty())
    } else {
        Some(name.to_string())
    };
    Ok(Written {
        report,
        name,
        kept_env,
    })
}

/// The repository's template directory, for the test that holds the table to the disk.
#[cfg(test)]
fn template_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/devcontainer")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                walk(&p, root, out);
            } else {
                out.push(p.strip_prefix(root).unwrap().to_string_lossy().into_owned());
            }
        }
    }

    /// A file added to the template and not here would be missing from every new project; one
    /// here and not there is a template nothing on disk explains.
    #[test]
    fn the_table_is_the_template_on_disk() {
        let root = template_dir();
        let mut on_disk = Vec::new();
        walk(&root, &root, &mut on_disk);
        on_disk.retain(|p| !(p.starts_with("README") && p.ends_with(".md")));
        on_disk.sort();
        let mut here: Vec<String> = FILES
            .iter()
            .chain(PROJECT)
            .map(|t| t.path.to_string())
            .collect();
        here.sort();
        assert_eq!(here, on_disk);
        for t in FILES.iter().chain(PROJECT) {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(root.join(t.path))
                .unwrap()
                .permissions()
                .mode()
                & 0o111;
            assert_eq!(mode != 0, t.executable, "{}: executable bit", t.path);
            assert_eq!(
                std::fs::read_to_string(root.join(t.path)).unwrap(),
                t.content,
                "{}",
                t.path
            );
        }
    }

    #[test]
    fn the_pins_are_this_version() {
        let v = env!("CARGO_PKG_VERSION");
        let compose = FILES
            .iter()
            .find(|t| t.path == ".devcontainer/docker-compose.yml")
            .unwrap();
        assert!(
            compose
                .content
                .contains(&format!("ghcr.io/amakata/sekimore-gw:{v}")),
            "the sample pins another gateway than this build"
        );
        let dockerfile = FILES
            .iter()
            .find(|t| t.path == ".devcontainer/Dockerfile")
            .unwrap();
        assert!(dockerfile
            .content
            .contains(&format!("ghcr.io/amakata/sgw-devcontainer-base:{v}")));
    }

    /// #776: the samples name no project; the lines init puts the name on are in them
    #[test]
    fn the_samples_name_no_project_and_init_names_it() {
        let env = template_of(".devcontainer/.env.sample");
        let config = template_of(".devcontainer/config/config.sample.yml");
        assert!(env.contains(ENV_NAME_LINE), "{env}");
        assert!(config.contains(CONFIG_NAME_LINE));
        for t in FILES.iter().chain(PROJECT) {
            let content = t.content.replace(CONFIG_NAME_LINE, "");
            assert!(
                !content.contains(super::super::project::SAMPLE_NAME),
                "{} names the sample project",
                t.path
            );
        }
    }

    /// #776: a directory YAML would read as a number, a boolean or null still names the relay's
    /// project as a string: the config.yml init writes loads
    #[test]
    fn the_name_in_config_yml_is_read_as_a_string() {
        for name in ["2024", "1.0", "true", "null", "app"] {
            let tmp = tempfile::tempdir().unwrap();
            write(tmp.path(), name, false, None, false).unwrap();
            let path = tmp.path().join(".devcontainer/config/config.yml");
            let loaded = crate::config::load(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
            let relay = loaded.gateway.relay.expect("the sample's relay section");
            assert_eq!(relay.project.name, name);
        }
    }

    #[test]
    fn init_writes_everything_once_and_refuses_the_second_time() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let w = write(tmp.path(), "app", false, None, false).unwrap();
        assert_eq!(w.name.as_deref(), Some("app"));
        assert!(!w.kept_env);
        let r = w.report;
        assert_eq!(
            r.written.len(),
            FILES.len() + PROJECT.len() + FROM_SAMPLE.len() + 1,
            "compose.local.yml, .env, config.yml and sgw.toml included"
        );
        assert!(r.existed.is_empty());
        assert!(tmp.path().join(".devcontainer/.env").is_file());
        // init writes both: the project's own config.yml to run with, and the sample beside it
        assert!(tmp.path().join(".devcontainer/config/config.yml").is_file());
        assert!(tmp
            .path()
            .join(".devcontainer/config/config.sample.yml")
            .is_file());
        // #776: the project's files start as copies of the samples, with the project's name
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".devcontainer/config/config.yml")).unwrap(),
            std::fs::read_to_string(tmp.path().join(".devcontainer/config/config.sample.yml"))
                .unwrap()
                .replace(CONFIG_NAME_LINE, "    name: \"app\"\n"),
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(ENV)).unwrap(),
            template_of(".devcontainer/.env.sample")
                .replace(ENV_NAME_LINE, "DEVCONTAINER_ID=app\n"),
        );
        let post_create = tmp.path().join(".devcontainer/scripts/post-create.sh");
        assert_ne!(
            std::fs::metadata(&post_create)
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0
        );
        assert_eq!(
            std::fs::metadata(tmp.path().join("sgw.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert!(!tmp.path().join(".devcontainer/sgw").exists());
        assert!(!tmp.path().join("mise.toml").exists());
        // again: refused, and nothing changed
        std::fs::write(tmp.path().join(".devcontainer/.env"), "EDITED=1\n").unwrap();
        let e = write(tmp.path(), "app", false, None, false)
            .unwrap_err()
            .to_string();
        assert!(e.contains(".devcontainer/docker-compose.yml"), "{e}");
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".devcontainer/.env")).unwrap(),
            "EDITED=1\n"
        );
        // forced: the template files are rewritten, the project's own are not — losing
        // config.yml would take the permissions, the repositories and the allowlist with it
        let config = tmp.path().join(".devcontainer/config/config.yml");
        std::fs::write(&config, "name: mine\n").unwrap();
        let local = tmp.path().join(".devcontainer/compose.local.yml");
        std::fs::write(&local, "services: {}\n").unwrap();
        let w = write(tmp.path(), "other", true, None, false).unwrap();
        // the .env kept has no DEVCONTAINER_ID: none to say, and `other` is not written
        assert_eq!((w.name, w.kept_env), (None, true));
        let r = w.report;
        assert_eq!(
            r.existed,
            vec![
                ".devcontainer/compose.local.yml",
                ".devcontainer/.gitignore",
                ".devcontainer/zsh-config/rc.d/99-splash.zsh",
                ".devcontainer/.env",
                ".devcontainer/config/config.yml"
            ]
        );
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "services: {}\n");
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".devcontainer/.env")).unwrap(),
            "EDITED=1\n"
        );
        assert_eq!(std::fs::read_to_string(&config).unwrap(), "name: mine\n");
    }
}
