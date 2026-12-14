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
    release!("0.3.2-beta.7"),
    release!("0.3.2-beta.8"),
    release!("0.3.2-beta.9"),
    release!("0.3.2-beta.10"),
    release!("0.3.2-beta.11"),
    release!("0.3.2-beta.12"),
    release!("0.3.2-beta.13"),
    release!("0.3.2-beta.14"),
    release!("0.3.2-beta.15"),
    release!("0.3.2-beta.16"),
    release!("0.3.2-beta.17"),
    release!("0.3.2-beta.18"),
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

/// The compose file at `path` as each release shipped it, and as this version has it: what
/// `--migrate` reads to tell sgw's own keys (#840).
pub fn shipped(path: &str) -> impl Iterator<Item = &'static str> + '_ {
    std::iter::once(super::templates::template_of(path)).chain(
        RELEASES
            .iter()
            .filter_map(move |(v, ..)| compose_template(v, path)),
    )
}

/// The compose file at `path` as the template the project was given had it: the release
/// sgw.toml's `template` names (this version's template when it is this version), when the sha
/// recorded for the file is that release's, as written or with the pins moved (as
/// `update::file_state` reads it). None when sgw.toml records no sha for the file, or names a
/// release this binary does not carry. The check is of consistency, not of who wrote it:
/// sgw.toml is in the workspace.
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

/// The compose file at `path` as sgw wrote it on this host, by this host's record (signed with
/// its key, out of dev's reach): this version's template or a release's, the one that rendered
/// at the pins `gw`, `base` and `debian` has the sha `written` the record holds for `path`. None
/// when there is no record, or no template here gives it (written at other pins, or by a release
/// this binary does not carry). sgw.toml is not read: dev can write it, and `--migrate` leaves
/// its `template` at the old release while the record holds this version's shas.
pub fn written_template(
    path: &str,
    written: Option<&str>,
    (gw, base, debian): (&str, &str, Option<&str>),
) -> Option<&'static str> {
    let written = written?;
    std::iter::once(super::templates::template_of(path))
        .chain(
            RELEASES
                .iter()
                .rev()
                .filter_map(|(v, ..)| compose_template(v, path)),
        )
        .find(|t| {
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
    fn the_written_template_is_the_one_whose_sha_at_the_pins_is_the_hosts_record() {
        use crate::host::sgwtoml::sha256_hex;
        use crate::host::update::{render, VERSION};
        for p in [
            ".devcontainer/docker-compose.yml",
            ".devcontainer/docker-compose.relay.yml",
        ] {
            let t031 = compose_template("0.3.1", p).unwrap();
            let own = crate::host::templates::template_of(p);
            let at = |t: &str, v: &str| sha256_hex(render(t, v, v, None).as_bytes());
            let p031 = ("0.3.1", "0.3.1", None);
            let pnow = (VERSION, VERSION, None);
            // written by 0.3.1's sgw at 0.3.1, or by this one at its own pins or at 0.3.1's (a
            // release whose file is the same at those pins is as good)
            let found = |sha: String, pins: (&str, &str, Option<&str>)| {
                written_template(p, Some(&sha), pins).map(|t| render(t, pins.0, pins.1, None))
            };
            let want = |t: &str, v: &str| Some(render(t, v, v, None));
            assert_eq!(found(at(t031, "0.3.1"), p031), want(t031, "0.3.1"));
            assert_eq!(found(at(own, VERSION), pnow), want(own, VERSION));
            assert_eq!(found(at(own, "0.3.1"), p031), want(own, "0.3.1"));
            // the pins moved since (the gateway raised), no record, a sha of nothing here
            assert_eq!(written_template(p, Some(&at(t031, "0.3.1")), pnow), None);
            assert_eq!(written_template(p, None, p031), None);
            assert_eq!(written_template(p, Some(&"0".repeat(64)), p031), None);
        }
    }

    /// The release before this one is carried here, so a project it wrote keeps its baseline
    /// under this binary (RELEASING.md, step 3): every 0.3 release in the changelog but this one.
    #[test]
    fn every_released_0_3_version_but_this_one_is_carried() {
        let changelog =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../CHANGELOG.md"))
                .unwrap();
        let missing: Vec<&str> = changelog
            .lines()
            .filter_map(|l| l.strip_prefix("## "))
            .filter_map(|l| l.split_whitespace().next())
            .filter(|v| v.starts_with("0.3"))
            .filter(|v| *v != crate::host::update::VERSION)
            .filter(|v| !RELEASES.iter().any(|(r, ..)| r == v))
            .collect();
        assert!(
            missing.is_empty(),
            "add these to relay/templates/history/ and RELEASES: {missing:?}"
        );
    }
}
