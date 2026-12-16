//! #741: sgw's compose files as each 0.3 release shipped them, for `sgw update --migrate`: a
//! project's edit is the difference from the template it was given (sgw.toml's `template`), not
//! from this version's, or every key sgw added or changed since would read as the project's.
//! Copied from the release tags, never edited. A release after these has this version's
//! template (`templates`) or none, and `--migrate` then moves only what it can tell.
//!
//! #888: and the 0.2 releases' files, for a 0.2 project's `--migrate` only (`given_template`):
//! never a template sgw writes, nor one this host's record is read against (no 0.2 sgw kept one).

use std::borrow::Cow;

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
    release!("0.3.2"),
    release!("0.3.3"),
    release!("0.3.4"),
    release!("0.3.5"),
];

macro_rules! v0_2 {
    ($v:literal, $f:literal) => {
        include_str!(concat!("../../templates/history/0.2/", $v, "/", $f))
    };
}

/// #888: the 0.2 releases whose `sgw init` and `sgw update` wrote sgw.toml (`version` and each
/// file's sha): 0.2.52, the first, to 0.2.89, the last of the line.
const PATCHES_0_2: std::ops::RangeInclusive<u32> = 52..=89;

/// #888: sgw's files as those releases shipped them, copied from the tags: each content once,
/// under the release that first shipped it (`0.2/<release>/`) and at its pins, and the same in
/// every release after it until the next entry. A release's file is that one with its pins moved
/// to the release (`templates/history/0.2/tags.sha256` holds each tag's sha, and the tests hold
/// them to it). The files a 0.2 project's `--migrate` reads against: the two compose files and
/// devcontainer.json.
const FILES_0_2: &[(&str, &[(u32, &str)])] = &[
    (
        ".devcontainer/docker-compose.yml",
        &[(52, v0_2!("0.2.52", "docker-compose.yml"))],
    ),
    (
        ".devcontainer/docker-compose.relay.yml",
        &[
            (52, v0_2!("0.2.52", "docker-compose.relay.yml")),
            (54, v0_2!("0.2.54", "docker-compose.relay.yml")),
            (58, v0_2!("0.2.58", "docker-compose.relay.yml")),
            (59, v0_2!("0.2.59", "docker-compose.relay.yml")),
            (62, v0_2!("0.2.62", "docker-compose.relay.yml")),
        ],
    ),
    (
        ".devcontainer/devcontainer.json",
        &[
            (52, v0_2!("0.2.52", "devcontainer.json")),
            (69, v0_2!("0.2.69", "devcontainer.json")),
        ],
    ),
];

/// #888: the file at `path` as 0.2 release `version` shipped it; None for a version that is not
/// one of `PATCHES_0_2`, or a file not in `FILES_0_2`.
fn template_0_2(version: &str, path: &str) -> Option<String> {
    let patch = version.strip_prefix("0.2.")?;
    let n: u32 = patch.parse().ok()?;
    if !PATCHES_0_2.contains(&n) || n.to_string() != patch {
        return None;
    }
    let (_, files) = FILES_0_2.iter().find(|(p, _)| *p == path)?;
    let (_, text) = files.iter().rev().find(|(first, _)| *first <= n)?;
    Some(super::update::repin(text, version, version).0)
}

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

/// The file at `path` as the template the project was given had it: the release sgw.toml's
/// `template` names (this version's template when it is this version; #888: a 0.2 release's
/// files, `template_0_2`), when the sha recorded for the file is that release's, as written or
/// with the pins moved (as `update::file_state` reads it). None when sgw.toml records no sha for
/// the file, or names a release this binary does not carry the file of. The check is of
/// consistency, not of who wrote it: sgw.toml is in the workspace.
pub fn given_template(
    path: &str,
    recorded: Option<&super::sgwtoml::SgwToml>,
) -> Option<Cow<'static, str>> {
    use super::sgwtoml::sha256_hex;
    let r = recorded?;
    let sha = r.files.get(path)?;
    let v = r.template.as_str();
    let text: Cow<'static, str> = if v == super::update::VERSION {
        Cow::Borrowed(super::templates::template_of(path))
    } else if let Some(t) = compose_template(v, path) {
        Cow::Borrowed(t)
    } else {
        Cow::Owned(template_0_2(v, path)?)
    };
    let matches = *sha == sha256_hex(text.as_bytes())
        || *sha == sha256_hex(super::update::repin(&text, v, v).0.as_bytes());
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
        // #888: 0.2's files are a baseline only (`given_template`), never a release here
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
        assert_eq!(
            given_template(P, Some(&rec("0.3.1", &sha031))).as_deref(),
            Some(t031)
        );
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
            given_template(P, Some(&rec(v, &sha256_hex(own.as_bytes())))).as_deref(),
            Some(own)
        );
    }

    /// #888: each 0.2 release's files as its tag has them, by the sha `tags.sha256` holds (from
    /// `git show v<release>:relay/templates/devcontainer/<path> | sha256sum`), for every release
    /// from the first that wrote sgw.toml to the last of the line, and none outside it.
    #[test]
    fn each_0_2_release_s_files_are_its_tag_s() {
        use crate::host::sgwtoml::sha256_hex;
        let sums = include_str!("../../templates/history/0.2/tags.sha256");
        let mut seen = std::collections::BTreeSet::new();
        for line in sums.lines() {
            let (sha, at) = line.split_once("  ").unwrap();
            let (v, file) = at.split_once('/').unwrap();
            let path = format!(".devcontainer/{file}");
            let text = template_0_2(v, &path).unwrap_or_else(|| panic!("{at}"));
            assert_eq!(sha256_hex(text.as_bytes()), sha, "{at}");
            seen.insert(at);
        }
        assert_eq!(seen.len(), PATCHES_0_2.count() * FILES_0_2.len());
        // a 0.2 release after these (RELEASING.md, step 3) is added too
        let changelog =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../CHANGELOG.md"))
                .unwrap();
        let newest = changelog
            .lines()
            .filter_map(|l| l.strip_prefix("## 0.2."))
            .filter_map(|l| l.split_whitespace().next()?.parse::<u32>().ok())
            .max();
        assert_eq!(
            newest,
            Some(*PATCHES_0_2.end()),
            "add it to tags.sha256 and PATCHES_0_2"
        );
        for v in [
            "0.2.51",
            "0.2.90",
            "0.2.052",
            "0.2.86-trixie",
            "0.3.1",
            "0.2",
        ] {
            assert_eq!(
                template_0_2(v, ".devcontainer/docker-compose.yml"),
                None,
                "{v}"
            );
        }
        assert_eq!(template_0_2("0.2.86", ".devcontainer/Dockerfile"), None);
    }

    /// #888: a 0.2 project's file is read against its release's, when sgw.toml records that
    /// release and its sha; and 0.2's files are that baseline only: not a release of
    /// `compose_template`, not one whose variables are sgw's (`shipped`), nor a template the
    /// host's record is read against (`written_template`).
    #[test]
    fn a_0_2_release_is_the_given_template_and_nothing_else() {
        use crate::host::sgwtoml::{sha256_hex, SgwToml};
        use crate::host::update::render;
        let rec = |template: &str, path: &str, sha: &str| SgwToml {
            template: template.into(),
            files: [(path.to_string(), sha.to_string())].into(),
            ..SgwToml::default()
        };
        for (path, _) in FILES_0_2 {
            let t = template_0_2("0.2.86", path).unwrap();
            let sha = sha256_hex(t.as_bytes());
            assert_eq!(
                given_template(path, Some(&rec("0.2.86", path, &sha))).as_deref(),
                Some(t.as_str()),
                "{path}"
            );
            // another 0.2 release's name with this sha (one whose file differs, if only in the
            // pin), a release before sgw.toml
            let other = if path.ends_with("docker-compose.yml") {
                "0.2.85"
            } else {
                "0.2.60"
            };
            assert_eq!(
                given_template(path, Some(&rec(other, path, &sha))),
                None,
                "{path}"
            );
            assert_eq!(
                given_template(path, Some(&rec("0.2.51", path, &sha))),
                None,
                "{path}"
            );
            assert_eq!(compose_template("0.2.86", path), None, "{path}");
            assert!(shipped(path).all(|s| s != t), "{path}");
        }
        // the relay file as 0.2.52 to 0.2.53 had it, which no 0.3 release shipped: not a
        // template sgw wrote here
        const RELAY: &str = ".devcontainer/docker-compose.relay.yml";
        let t = template_0_2("0.2.52", RELAY).unwrap();
        let written = sha256_hex(render(&t, "0.2.52", "0.2.52", None).as_bytes());
        let pins = ("0.2.52", "0.2.52", None);
        assert_eq!(written_template(RELAY, Some(&written), pins), None);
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
