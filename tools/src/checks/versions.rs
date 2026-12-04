//! One version number for the gateway, the relay and the base image (#235).
//!
//! The base image lived in a repository of its own until 0.2.45, with a number of its own and a
//! `take` step that copied the gateway's number into its Dockerfile, its template, its READMEs
//! and its UPGRADING marker; four shell tests guarded those copies. Since the move into this
//! repository there is one number, and these rules are what remains of those four: every place
//! that writes a version writes that one.
//!
//! The number is `relay/Cargo.toml`'s `version` since 0.3.0-alpha.8 (#571). It was
//! `pyproject.toml`'s, until the Python left the repository.

use std::sync::LazyLock;

use regex::Regex;

/// Where the version is written first; everything below follows it.
pub const SOURCE: &str = "relay/Cargo.toml";
/// The base image's Dockerfile: the gateway image it takes.
pub const BASE_DOCKERFILE: &str = "base/Dockerfile";
/// The project template's compose (the gateway image), its relay overlay (the github sidecar
/// runs the gateway's image, #329) and its Dockerfile (the base image).
pub const TEMPLATE_COMPOSE: &str = "relay/templates/devcontainer/.devcontainer/docker-compose.yml";
pub const TEMPLATE_OVERLAY: &str =
    "relay/templates/devcontainer/.devcontainer/docker-compose.relay.yml";
pub const TEMPLATE_DOCKERFILE: &str = "relay/templates/devcontainer/.devcontainer/Dockerfile";
/// The base image's READMEs, which quote both images.
pub const BASE_READMES: [&str; 2] = ["base/README.md", "base/README.ja.md"];
pub const UPGRADING: [&str; 2] = ["UPGRADING.md", "UPGRADING.ja.md"];
/// One changelog for the gateway, the relay, the base and sgw (#253). base/CHANGELOG.md is the
/// base's own history up to 0.2.45 and gets nothing new.
pub const CHANGELOGS: [&str; 2] = ["CHANGELOG.md", "CHANGELOG.ja.md"];

const VERSION: &str = r"(\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?)";

fn re(s: &str) -> Regex {
    Regex::new(s).expect("regex")
}

static PACKAGE_VERSION: LazyLock<Regex> = LazyLock::new(|| re(r#"^version\s*=\s*"([^"]+)"\s*$"#));
static BASE_ARG: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?m)^ARG SEKIMORE_GW_IMAGE=ghcr\.io/amakata/sekimore-gw:(\S+)$"));
static GW_IMAGE: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"ghcr\.io/amakata/sekimore-gw:{VERSION}")));
static BASE_IMAGE: LazyLock<Regex> = LazyLock::new(|| {
    re(&format!(
        r"ghcr\.io/amakata/sgw-devcontainer-base:{VERSION}"
    ))
});
static MARKER: LazyLock<Regex> =
    LazyLock::new(|| re(&format!(r"^<!-- reviewed-up-to: {VERSION} -->")));
static HEADING: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"(?m)^## {VERSION}")));

/// The `version` of the `[package]` table of a Cargo.toml.
pub fn crate_version(cargo_toml: &str) -> Result<String, String> {
    let mut in_package = false;
    for line in cargo_toml.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package {
            if let Some(m) = PACKAGE_VERSION.captures(line) {
                return Ok(m[1].to_string());
            }
        }
    }
    Err(format!("{SOURCE} has no version in its [package] table"))
}

fn all(re: &Regex, text: &str) -> Vec<String> {
    re.captures_iter(text).map(|m| m[1].to_string()).collect()
}

/// base/Dockerfile takes the gateway of this very version: the two are released from one tag.
pub fn base_dockerfile_problem(dockerfile: &str, version: &str) -> Option<String> {
    let Some(m) = BASE_ARG.captures(dockerfile) else {
        return Some(format!(
            "{BASE_DOCKERFILE} has no ARG SEKIMORE_GW_IMAGE=ghcr.io/amakata/sekimore-gw:<version>"
        ));
    };
    (&m[1] != version).then(|| {
        format!(
            "{BASE_DOCKERFILE} takes gateway {} but {SOURCE} says {version}; the image and the \
             gateway are released from one tag, so the ARG names that tag",
            &m[1]
        )
    })
}

/// The template pins exactly this version of each image, once: the gateway in its compose and
/// its relay overlay, the base in its Dockerfile.
pub fn template_problems(
    compose: &str,
    overlay: &str,
    dockerfile: &str,
    version: &str,
) -> Vec<String> {
    let want = vec![version.to_string()];
    let mut out = Vec::new();
    for (name, found) in [
        (
            "the template's compose pins gateway",
            all(&GW_IMAGE, compose),
        ),
        (
            "the template's relay overlay pins the sidecar's gateway image",
            all(&GW_IMAGE, overlay),
        ),
        (
            "the template's Dockerfile pins base",
            all(&BASE_IMAGE, dockerfile),
        ),
        // #741: the base a Dockerfile.local builds on (build.args.SGW_BASE)
        (
            "the template's compose pins base (SGW_BASE)",
            all(&BASE_IMAGE, compose),
        ),
    ] {
        if found != want {
            out.push(format!("{name} {found:?}, not {version}"));
        }
    }
    out
}

/// A README of the base quotes images, and only of this version.
pub fn readme_problem(name: &str, text: &str, version: &str) -> Option<String> {
    let mut quoted: Vec<String> = all(&GW_IMAGE, text);
    quoted.extend(all(&BASE_IMAGE, text));
    quoted.sort();
    quoted.dedup();
    if quoted.is_empty() {
        return Some(format!(
            "{name} no longer quotes an image; drop it from this check if that is deliberate"
        ));
    }
    (quoted != [version]).then(|| format!("{name} quotes {quoted:?}, the version is {version}"))
}

/// UPGRADING has been reviewed up to exactly this version. Most releases ask nothing of a user;
/// what has to happen every time is the decision, and the marker records that it was made
/// (`upgrading.rs` fails when it is behind the image; this, when it is not this version).
pub fn upgrading_problem(name: &str, text: &str, version: &str) -> Option<String> {
    let first = text.lines().next().unwrap_or("");
    let Some(m) = MARKER.captures(first) else {
        return Some(format!(
            "{name} has no reviewed-up-to marker on its first line"
        ));
    };
    (&m[1] != version).then(|| {
        format!(
            "{name} is reviewed up to {}; decide whether {version} asks anything of the reader, \
             then move the marker",
            &m[1]
        )
    })
}

/// The changelog leads with this version.
pub fn changelog_problem(name: &str, text: &str, version: &str) -> Option<String> {
    let first = HEADING.captures(text).map(|m| m[1].to_string());
    (first.as_deref() != Some(version))
        .then(|| format!("{name} leads with {first:?}, not {version}"))
}
