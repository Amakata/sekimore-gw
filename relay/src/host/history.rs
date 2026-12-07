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
}
