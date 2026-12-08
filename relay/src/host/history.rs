//! #741: sgw's compose files as each 0.3 release shipped them, for `sgw update --migrate`: a
//! project's edit is the difference from the template it was given (sgw.toml's `template`), not
//! from this version's, or every key sgw added or changed since would read as the project's.
//! Copied from the release tags, never edited. A release after these has this version's
//! template (`templates`) or none, and `--migrate` then moves only what it can tell.

macro_rules! release {
    ($v:literal) => {
        (
            $v,
            include_str!(concat!(
                "../../templates/history/",
                $v,
                "/docker-compose.yml"
            )),
            include_str!(concat!(
                "../../templates/history/",
                $v,
                "/docker-compose.relay.yml"
            )),
        )
    };
}

/// (version, docker-compose.yml, docker-compose.relay.yml)
const RELEASES: &[(&str, &str, &str)] = &[
    release!("0.3.0-alpha.1"),
    release!("0.3.0-alpha.2"),
    release!("0.3.0-alpha.3"),
    release!("0.3.0-alpha.4"),
    release!("0.3.0-alpha.5"),
    release!("0.3.0-alpha.6"),
    release!("0.3.0-alpha.7"),
    release!("0.3.0-alpha.8"),
    release!("0.3.0-alpha.9"),
    release!("0.3.0-alpha.10"),
    release!("0.3.0-alpha.11"),
    release!("0.3.0-beta.1"),
    release!("0.3.0-beta.2"),
    release!("0.3.0"),
    release!("0.3.1"),
    release!("0.3.2-beta.1"),
    release!("0.3.2-beta.2"),
    release!("0.3.2-beta.3"),
    release!("0.3.2-beta.4"),
    release!("0.3.2-beta.5"),
    release!("0.3.2-beta.6"),
];

/// The compose file at `path` (`.devcontainer/docker-compose.yml` or
/// `.devcontainer/docker-compose.relay.yml`) as release `version` shipped it.
pub fn compose_template(version: &str, path: &str) -> Option<&'static str> {
    let (_, compose, relay) = RELEASES.iter().find(|(v, ..)| *v == version)?;
    match path {
        ".devcontainer/docker-compose.yml" => Some(compose),
        ".devcontainer/docker-compose.relay.yml" => Some(relay),
        _ => None,
    }
}

/// The compose file at `path` as the template the project was given had it: the release
/// sgw.toml's `template` names (this version's template when it is this version), when the sha
/// recorded for the file is that release's, as written or with the pins moved (as
/// `update::file_state` reads it). None when there is no record, or no such release here. The
/// check is of consistency, not of who wrote it: sgw.toml is in the workspace.
pub fn given_template(
    path: &str,
    recorded: Option<&super::sgwtoml::SgwToml>,
) -> Option<&'static str> {
    use super::sgwtoml::sha256_hex;
    let r = recorded?;
    let sha = r.files.get(path)?;
    let v = r.template.as_str();
    let text = if v == super::update::VERSION {
        super::templates::template_of(path)
    } else {
        compose_template(v, path)?
    };
    let matches = *sha == sha256_hex(text.as_bytes())
        || *sha == sha256_hex(super::update::repin(text, v, v).0.as_bytes());
    matches.then_some(text)
}

/// [`given_template`], when this host's record (signed with its key, out of dev's reach) says
/// sgw wrote that template here: `written` is the sha the record holds for `path`, of the file
/// as written at the pins `gw`, `base` and `debian`. sgw.toml is in the workspace and names any
/// release dev likes; the record is not, so an older release goes unasked only where sgw itself
/// wrote it on this host.
pub fn written_template(
    path: &str,
    recorded: Option<&super::sgwtoml::SgwToml>,
    written: Option<&str>,
    (gw, base, debian): (&str, &str, Option<&str>),
) -> Option<&'static str> {
    let written = written?;
    given_template(path, recorded).filter(|t| {
        let text = super::update::render(t, gw, base, debian);
        super::sgwtoml::sha256_hex(text.as_bytes()) == written
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_release_has_both_files_at_its_own_pins() {
        for (v, compose, relay) in RELEASES {
            assert!(compose.contains("services:"), "{v}");
            assert!(relay.contains("services:"), "{v}");
            assert!(compose.contains(&format!("sekimore-gw:{v}")), "{v}");
        }
        assert!(compose_template("0.3.1", ".devcontainer/docker-compose.yml").is_some());
        assert!(compose_template("0.2.88", ".devcontainer/docker-compose.yml").is_none());
        assert!(compose_template("0.3.1", ".devcontainer/Dockerfile").is_none());
    }

    #[test]
    fn the_given_template_is_the_recorded_release_when_its_sha_is_that_releases() {
        use crate::host::sgwtoml::{sha256_hex, SgwToml};
        const P: &str = ".devcontainer/docker-compose.yml";
        let t031 = compose_template("0.3.1", P).unwrap();
        let rec = |template: &str, sha: &str| SgwToml {
            template: template.into(),
            files: [(P.to_string(), sha.to_string())].into(),
            ..SgwToml::default()
        };
        let sha031 = sha256_hex(t031.as_bytes());
        assert_eq!(given_template(P, Some(&rec("0.3.1", &sha031))), Some(t031));
        // another release's sha, a release not here, no record of the file, no sgw.toml
        let other = sha256_hex(compose_template("0.3.0", P).unwrap().as_bytes());
        assert_eq!(given_template(P, Some(&rec("0.3.1", &other))), None);
        assert_eq!(given_template(P, Some(&rec("0.2.99", &sha031))), None);
        assert_eq!(given_template(P, Some(&SgwToml::default())), None);
        assert_eq!(given_template(P, None), None);
        // this version: its own template
        let own = crate::host::templates::template_of(P);
        let v = crate::host::update::VERSION;
        assert_eq!(
            given_template(P, Some(&rec(v, &sha256_hex(own.as_bytes())))),
            Some(own)
        );
    }

    #[test]
    fn the_written_template_is_the_given_one_only_where_this_host_wrote_it() {
        use crate::host::sgwtoml::{sha256_hex, SgwToml};
        use crate::host::update::{render, VERSION};
        const P: &str = ".devcontainer/docker-compose.yml";
        let t031 = compose_template("0.3.1", P).unwrap();
        let toml = SgwToml {
            template: "0.3.1".into(),
            files: [(P.to_string(), sha256_hex(t031.as_bytes()))].into(),
            ..SgwToml::default()
        };
        let pins = ("0.3.1", "0.3.1", None);
        let as_written = sha256_hex(render(t031, "0.3.1", "0.3.1", None).as_bytes());
        assert_eq!(
            written_template(P, Some(&toml), Some(&as_written), pins),
            Some(t031)
        );
        // the record says this version's file was written (sgw.toml rewritten since), or
        // nothing was: not 0.3.1's
        let own = templates_own(P);
        let own_written = sha256_hex(render(own, VERSION, VERSION, None).as_bytes());
        assert_eq!(
            written_template(P, Some(&toml), Some(&own_written), pins),
            None
        );
        assert_eq!(written_template(P, Some(&toml), None, pins), None);
        // written at other pins than the files have now
        assert_eq!(
            written_template(P, Some(&toml), Some(&as_written), (VERSION, VERSION, None)),
            None
        );
    }

    fn templates_own(path: &str) -> &'static str {
        crate::host::templates::template_of(path)
    }
}
