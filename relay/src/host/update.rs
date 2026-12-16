//! `sgw update`: keep a project's gateway, base image and `.devcontainer/sgw/` current — the
//! former `upgrade.sh`, with one difference that removes most of it: what is written is
//! embedded. This build of `sgw` carries the template of its own version and its UPGRADING, so
//! the only question that needs the network is "which release of the project's line (#619) is
//! the newest?", and when that is not this sgw the answer is "install that sgw first", never a
//! file fetched from a tag.
//!
//! #741: sgw's files (`templates::FILES`) are rewritten with this version's on every `--apply`;
//! one the project edited stops the run before anything is written, naming where its change goes
//! (`local_for`), and `--force` overwrites it. devcontainer.json is generated from its template
//! and the project's `devcontainer.local.json` (`host::local`).
//!
//! The project's own files (`mise.toml`, `config.yml`, `.env`, `compose.local.yml`,
//! `Dockerfile.local`, …) are never written — not with `--force` either, because none is in
//! `templates::FILES`: what they need is said at the end, the way `upgrade.sh --owned` did. The
//! one exception is a missing `compose.local.yml`, which devcontainer.json lists. `config.yml` is
//! the one with a template, and the template is the file beside it, `config.sample.yml`
//! (`templates::FROM_SAMPLE`): `update` keeps the sample current so a project can diff its own
//! file against this version's menu, and `init` writes both.

use std::io::Write;
use std::path::Path;

use anyhow::{bail, Context};

use crate::i18n::{lang, t, tf};

use super::docker::{Docker, GATEWAY};
use super::project::Project;
use super::templates;

pub const GW_IMAGE: &str = "ghcr.io/amakata/sekimore-gw";
pub const BASE_IMAGE: &str = "ghcr.io/amakata/sgw-devcontainer-base";
/// The version this sgw moves a project to: its own.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const UPGRADING_EN: &str = include_str!("../../../UPGRADING.md");
const UPGRADING_JA: &str = include_str!("../../../UPGRADING.ja.md");
/// The files the mise-era `.devcontainer/sgw/` held (`upgrade.sh` wrote them). The migration
/// removes that directory only when it holds nothing else.
pub const OLD_DISTRIBUTED: &[&str] = &[
    "sgw.sh",
    "vscode.sh",
    "upgrade.sh",
    "post-start.sh",
    "tasks.mise.toml",
    "gateway.mise.toml",
    "MANIFEST",
];

pub fn upgrading(lang: &str) -> &'static str {
    if lang == "ja" {
        UPGRADING_JA
    } else {
        UPGRADING_EN
    }
}

// ---- versions -------------------------------------------------------------------------------

use crate::version::ver_key;
pub use crate::version::{is_prerelease, ver_lt};

/// `image: <GW_IMAGE>:X.Y.Z` in the compose file (quotes and a trailing comment allowed).
pub fn pinned_gateway(compose: &str) -> Option<String> {
    compose.lines().find_map(|line| {
        let l = line.split(" #").next().unwrap_or(line).trim();
        let rest = l.strip_prefix("image:")?.trim().trim_matches(['"', '\'']);
        let v = rest.strip_prefix(&format!("{GW_IMAGE}:"))?;
        ver_key(v).map(|_| v.to_string())
    })
}

/// #598: the newest of `pins` (a version, or none, and the file that pins it) above `sgw`, with
/// its file; `None` when `sgw` is as new as every pin. The first file wins a tie.
pub fn pin_above<'a>(sgw: &str, pins: &[(Option<String>, &'a str)]) -> Option<(String, &'a str)> {
    let mut newest: Option<(String, &str)> = None;
    for (pin, file) in pins {
        let Some(p) = pin.as_deref().filter(|p| ver_lt(sgw, p)) else {
            continue;
        };
        if newest.as_ref().is_none_or(|(n, _)| ver_lt(n, p)) {
            newest = Some((p.to_string(), file));
        }
    }
    newest
}

/// #598: a project's pins above this sgw — sgw.toml's version, or the compose file's gateway —
/// when the pins moved by a commit and not by `sgw update --apply`. Such an sgw runs an older
/// list of `verify`'s checks, and nothing else says so. A newer sgw than the pins is fine.
pub fn project_pin_above_sgw(project: &Project) -> Option<(String, &'static str)> {
    let read = |p: std::path::PathBuf| std::fs::read_to_string(p).ok();
    let toml = read(project.root.join(super::sgwtoml::NAME)).map(|s| SgwToml::parse(&s).version);
    let compose =
        read(project.compose_dir.join("docker-compose.yml")).and_then(|c| pinned_gateway(&c));
    pin_above(
        VERSION,
        &[
            (toml, super::sgwtoml::NAME),
            (compose, "docker-compose.yml"),
        ],
    )
}

/// #645: the tags docker-compose.relay.yml pins the sidecars at that are not the gateway's pin.
/// `sgw recreate` starts what the files pin, so only `sgw update --apply` moves such a sidecar.
pub fn sidecar_pins_off(relay_yml: &str, gw_pin: &str) -> Vec<String> {
    pins_of(relay_yml, GW_IMAGE)
        .into_iter()
        .filter(|t| t != gw_pin)
        .collect()
}

/// The files in `.devcontainer/` whose tags follow sgw.toml's `[sekimore] version` (#740). #743:
/// the plugins built into the gateway run its image, at its pin.
pub const PINNED_FILES: [&str; 4] = [
    "docker-compose.yml",
    "docker-compose.relay.yml",
    super::plugins::NAME,
    "Dockerfile",
];

/// #740: the tags `text` pins the gateway's image or the base at that are not `pin` (a base tag
/// on any Debian is on the pin when its version is).
pub fn pins_off(text: &str, pin: &str) -> Vec<String> {
    let mut off = pins_of(text, GW_IMAGE);
    // #741: docker-compose.yml pins both, the gateway and the base (SGW_BASE): a tag once
    for t in pins_of(text, BASE_IMAGE) {
        if !off.contains(&t) {
            off.push(t);
        }
    }
    off.retain(|t| split_debian(t).0 != pin);
    off
}

/// #740: a file of `PINNED_FILES` and the tags it pins off the project's version.
#[derive(Debug, PartialEq, Eq)]
pub struct PinOff {
    pub file: &'static str,
    pub tags: Vec<String>,
}

impl PinOff {
    /// The line `verify` prints (in English, like its other lines), without the hint.
    pub fn english(&self, pin: &str) -> String {
        format!(
            "{} pins {}, sgw.toml's [sekimore] version is {pin}",
            self.file,
            self.tags.join(", ")
        )
    }
}

/// #740: the project's version from sgw.toml's `[sekimore] version`, and every file that pins
/// anything else; None for a project without that line (from before #740), which `sgw update
/// --apply` gives one. A file that is not there is not looked at.
pub fn pin_drift(project: &Project) -> Option<(String, Vec<PinOff>)> {
    let toml = std::fs::read_to_string(project.root.join(super::sgwtoml::NAME)).ok()?;
    let toml = SgwToml::parse(&toml);
    if !toml.pinned || ver_key(&toml.version).is_none() {
        return None;
    }
    let off = PINNED_FILES
        .iter()
        .filter_map(|file| {
            let text = std::fs::read_to_string(project.compose_dir.join(file)).ok()?;
            let tags = pins_off(&text, &toml.version);
            (!tags.is_empty()).then_some(PinOff { file, tags })
        })
        .collect();
    Some((toml.version, off))
}

/// #740: sgw.toml's `[sekimore] version` when it is there and not a version: such a project is
/// not checked against it, and is said to be.
pub fn pin_unreadable(project: &Project) -> Option<String> {
    std::fs::read_to_string(project.root.join(super::sgwtoml::NAME))
        .ok()
        .map(|t| SgwToml::parse(&t))
        .filter(|t| t.pinned && ver_key(&t.version).is_none())
        .map(|t| t.version)
}

/// #598: `sgw recreate` and `sgw check` say, on stderr, when the project pins a newer version
/// than this sgw, and go on. #740: and each file pinned off sgw.toml's version; #645: in a
/// project from before #740, the sidecars pinned off the gateway.
pub fn warn_on_pins(project: &Project) {
    let warn = |line: String| {
        eprintln!(
            "{}",
            crate::cli::color::paint_err(crate::cli::color::Tone::Warn, &line)
        )
    };
    if let Some((pin, file)) = project_pin_above_sgw(project) {
        warn(tf(
            "sgw.sgw_older",
            &[("sgw", VERSION), ("pin", &pin), ("file", file)],
        ));
    }
    if let Some(v) = pin_unreadable(project) {
        warn(tf("sgw.pin_unreadable", &[("version", &v)]));
    }
    for line in local_warnings(&project.root) {
        warn(line);
    }
    if let Some((pin, off)) = pin_drift(project) {
        for o in off {
            warn(tf(
                "sgw.pin_off",
                &[
                    ("file", o.file),
                    ("tags", &o.tags.join(", ")),
                    ("pin", &pin),
                ],
            ));
        }
        return;
    }
    let read = |name: &str| std::fs::read_to_string(project.compose_dir.join(name)).ok();
    if let (Some(gw), Some(relay)) = (
        read("docker-compose.yml").and_then(|c| pinned_gateway(&c)),
        read("docker-compose.relay.yml"),
    ) {
        let off = sidecar_pins_off(&relay, &gw);
        if !off.is_empty() {
            warn(tf(
                "sgw.sidecar_pin_off",
                &[("pins", &off.join(", ")), ("gw", &gw)],
            ));
        }
    }
}

/// #741: what the project's files need before the next Rebuild: a compose.local.yml that
/// devcontainer.json lists and that is not there, a devcontainer.local.json changed since
/// devcontainer.json was generated from it, a Dockerfile.local in use without the base of the
/// project's version or the AI tools, and a file of sgw's the project edited (a Rebuild takes it
/// as it is, without sgw).
pub fn local_warnings(root: &Path) -> Vec<String> {
    use super::local::{COMPOSE_LOCAL, DEVCONTAINER_JSON, DEVCONTAINER_LOCAL};
    let mut out = Vec::new();
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap_or_default();
    let recorded = std::fs::read_to_string(root.join(super::sgwtoml::NAME))
        .ok()
        .map(|s| SgwToml::parse(&s));
    let generated = super::local::read_local(root).and_then(|local| {
        super::local::generate(templates::template_of(DEVCONTAINER_JSON), local.as_deref())
    });
    match generated {
        Err(e) => out.push(e.line()),
        Ok(generated) => {
            let gw = pinned_gateway(&read(".devcontainer/docker-compose.yml"))
                .unwrap_or_else(|| VERSION.to_string());
            let (base, debian) = pinned_base_tag(&read(".devcontainer/Dockerfile"))
                .unwrap_or_else(|| (VERSION.to_string(), None));
            let edited: Vec<&str> =
                sgw_files(root, recorded.as_ref(), &generated, &gw, &base, debian)
                    .iter()
                    .filter(|(_, st, ..)| *st == FileState::Edited)
                    .map(|(tpl, ..)| tpl.path)
                    .collect();
            if !edited.is_empty() {
                out.push(tf("sgw.local.edited", &[("files", &edited.join(", "))]));
            }
        }
    }
    // what this host did not confirm or write: dev can write the project's files and sgw.toml
    // to agree with each other, not the host's record
    if let Ok(Ok(generated)) = super::local::read_local(root).map(|local| {
        super::local::generate(templates::template_of(DEVCONTAINER_JSON), local.as_deref())
    }) {
        if generated != accepted_json(root) {
            out.push(tf(
                "sgw.local.not_confirmed",
                &[("file", DEVCONTAINER_LOCAL)],
            ));
        }
    }
    use super::hostkey::RecordState;
    let mut unread = false;
    let rec = match super::hostkey::record_state(root) {
        RecordState::Good(r) => Some(r),
        RecordState::Bad => {
            out.push(t("sgw.local.record_bad"));
            None
        }
        RecordState::Unread(e) => {
            out.push(tf("sgw.local.record_unread", &[("error", &e)]));
            unread = true;
            None
        }
        RecordState::None => None,
    };
    // no record of the files sgw wrote here: what is on disk cannot be told from what dev wrote
    if !unread && rec.as_ref().is_none_or(|r| r.files.is_empty()) {
        out.push(t("sgw.local.no_record"));
    }
    if let Some(rec) = rec {
        let changed: Vec<&str> = rec
            .files
            .iter()
            .filter(|(p, sha)| {
                std::fs::read(root.join(p))
                    .map(|b| sha256_hex(&b))
                    .ok()
                    .as_ref()
                    != Some(*sha)
            })
            .map(|(p, _)| p.as_str())
            .collect();
        if !changed.is_empty() {
            out.push(tf(
                "sgw.local.not_written_here",
                &[("files", &changed.join(", "))],
            ));
        }
    }
    let dcj = std::fs::read_to_string(root.join(DEVCONTAINER_JSON)).unwrap_or_default();
    let compose_local = std::fs::read_to_string(root.join(COMPOSE_LOCAL));
    if super::local::lists_compose_local(&dcj) && compose_local.is_err() {
        out.push(tf("sgw.local.compose_missing", &[("file", COMPOSE_LOCAL)]));
    }
    // #743: the plugins file, which this version's devcontainer.json lists
    if super::plugins::listed_in(&dcj) && !root.join(super::plugins::FILE).exists() {
        out.push(tf(
            "sgw.local.compose_missing",
            &[("file", super::plugins::FILE)],
        ));
    }
    if let Some(file) = compose_local
        .ok()
        .and_then(|c| super::local::dev_dockerfile(&c))
    {
        let rel = Path::new(".devcontainer").join(&file).display().to_string();
        if let Ok(text) = std::fs::read_to_string(root.join(&rel)) {
            let lacks = super::local::dockerfile_local_lacks(&text);
            if !lacks.is_empty() {
                out.push(tf(
                    "sgw.local.dockerfile_lacks",
                    &[("file", &rel), ("lines", &lacks.join(", "))],
                ));
            }
        }
    }
    if super::local::local_drift(root, recorded.as_ref()) {
        out.push(tf("sgw.local.drift", &[("file", DEVCONTAINER_LOCAL)]));
    }
    // #743: the built-in sidecars a plugin should run
    out.extend(super::plugins::warnings(root));
    out
}

/// `FROM [--flag …] <BASE_IMAGE>:X.Y.Z[-debian] [AS name]` in the Dockerfile: the version, without
/// the Debian (#507).
pub fn pinned_base(dockerfile: &str) -> Option<String> {
    pinned_base_tag(dockerfile).map(|(v, _)| v)
}

/// The same pin, read whole: the version and the Debian its tag names, `None` for the plain tag.
pub fn pinned_base_tag(dockerfile: &str) -> Option<(String, Option<&'static str>)> {
    dockerfile.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next()? != "FROM" {
            return None;
        }
        let image = words.find(|w| !w.starts_with("--"))?;
        let (v, debian) = split_debian(image.strip_prefix(&format!("{BASE_IMAGE}:"))?);
        ver_key(v).map(|_| (v.to_string(), debian))
    })
}

// ---- #507: the Debian a project's base is on -------------------------------------------------

/// The Debian releases the base image is published on, as its tags name them:
/// `<version>-bookworm` and `<version>-trixie`. The plain `<version>` is the bookworm image. A
/// project is on the one its FROM line names, and nothing here ever moves it to another.
pub const DEBIANS: [&str; 2] = ["bookworm", "trixie"];

/// A base tag as its version and the Debian it names: `0.3.0-alpha.5-trixie` →
/// (`0.3.0-alpha.5`, Some(`trixie`)), `0.3.0` → (`0.3.0`, None). Read off before the version is,
/// because `0.3.0-trixie` would otherwise pass for a SemVer prerelease.
pub fn split_debian(tag: &str) -> (&str, Option<&'static str>) {
    match tag.rsplit_once('-') {
        Some((v, d)) => match DEBIANS.iter().find(|x| **x == d) {
            Some(d) => (v, Some(d)),
            None => (tag, None),
        },
        None => (tag, None),
    }
}

/// The tag of `version` on `debian`: `0.3.0-trixie`, or the plain `0.3.0` for None.
pub fn base_tag(version: &str, debian: Option<&str>) -> String {
    match debian {
        Some(d) => format!("{version}-{d}"),
        None => version.to_string(),
    }
}

/// A template file as a project on `debian` has it: this version's base pin with the Debian's
/// suffix. The plain tag (None) is the template byte for byte.
pub fn with_debian(content: &str, debian: Option<&str>) -> String {
    match debian {
        None => content.to_string(),
        Some(_) => retag(content, BASE_IMAGE, VERSION, &base_tag(VERSION, debian)),
    }
}

/// `text` with the Debian suffix taken off every base pin: the file as it would be on the plain
/// tag. A project's file is compared with the template this way (`file_state`), so the Debian a
/// project chose is never read as an edit of the template. For a project on the plain tag it is
/// the file unchanged.
pub fn without_debian(text: &str) -> std::borrow::Cow<'_, str> {
    let needle = format!("{BASE_IMAGE}:");
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut rest = text;
    while let Some(i) = rest.find(&needle) {
        let start = i + needle.len();
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
            .unwrap_or(after.len());
        let tag = &after[..len];
        match split_debian(tag) {
            (v, Some(_)) if ver_key(v).is_some() => {
                out.push_str(v);
                changed = true;
            }
            _ => out.push_str(tag),
        }
        rest = &after[len..];
    }
    if !changed {
        return std::borrow::Cow::Borrowed(text);
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

/// `image:from` → `image:to`, only where the version ends where the tag ends: moving 0.2.1 →
/// 0.2.10 must leave an `0.2.19` alone.
pub fn retag(text: &str, image: &str, from: &str, to: &str) -> String {
    let needle = format!("{image}:{from}");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(&needle) {
        let after = &rest[i + needle.len()..];
        let ends = match after.chars().next() {
            None => true,
            // `-` and letters too: moving 0.3.0 must leave an `0.3.0-alpha.1` alone (#325)
            Some(c) => !(c.is_ascii_alphanumeric() || c == '.' || c == '-'),
        };
        out.push_str(&rest[..i]);
        if ends {
            out.push_str(&format!("{image}:{to}"));
        } else {
            out.push_str(&needle);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// #645: every tag `text` pins `image` at, once each, in order: the ones a version reads off,
/// with the Debian a base tag names (#507).
pub fn pins_of(text: &str, image: &str) -> Vec<String> {
    let needle = format!("{image}:");
    let mut tags: Vec<String> = Vec::new();
    for (i, _) in text.match_indices(&needle) {
        let after = &text[i + needle.len()..];
        let len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
            .unwrap_or(after.len());
        let tag = &after[..len];
        if ver_key(split_debian(tag).0).is_some() && !tags.iter().any(|t| t == tag) {
            tags.push(tag.to_string());
        }
    }
    tags
}

/// #645: `text` with every pin of the gateway's image moved to `gw` and every pin of the base
/// to `base` (on the Debian it names), whatever version each was on, and the moves made as
/// (image, from, to). A file's own pins are read off it: the forge sidecar's in
/// docker-compose.relay.yml can lag the gateway's.
pub fn repin(text: &str, gw: &str, base: &str) -> (String, Vec<(&'static str, String, String)>) {
    let mut out = text.to_string();
    let mut moved = Vec::new();
    for (image, to) in [(GW_IMAGE, gw), (BASE_IMAGE, base)] {
        for tag in pins_of(text, image) {
            let new = base_tag(to, split_debian(&tag).1);
            if tag != new {
                out = retag(&out, image, &tag, &new);
                moved.push((image, tag, new));
            }
        }
    }
    (out, moved)
}

/// The UPGRADING sections a move between two pairs of versions crosses. Headings are
/// `## X.Y.Z title` (a gateway version) or `## base X.Y.Z title`; ones inside code fences are
/// text. #631: a heading that names two lines and no version (`## From 0.2 to 0.3`, `## 0.2 から
/// 0.3 へ`) is the section of the move into the second line, and is crossed when the gateway moves
/// from below that line into it or past it. `body` prints them whole, otherwise only the heading.
pub fn sections(
    upgrading: &str,
    cur_gw: &str,
    new_gw: &str,
    cur_base: &str,
    new_base: &str,
    body: bool,
) -> String {
    let mut out = String::new();
    let mut fence = false;
    let mut on = false;
    for line in upgrading.lines() {
        if line.starts_with("```") {
            fence = !fence;
        }
        if !fence && line.starts_with("## ") {
            on = false;
            let mut words = line[3..].split_whitespace();
            let first = words.next().unwrap_or("");
            let (v, lo, hi) = if first == "base" {
                (words.next().unwrap_or(""), cur_base, new_base)
            } else {
                (first, cur_gw, new_gw)
            };
            let crossed = if ver_key(v).is_some() {
                !lo.is_empty() && ver_lt(lo, v) && !ver_lt(hi, v)
            } else {
                match (into_line(&line[3..]), line_of(cur_gw), line_of(new_gw)) {
                    (Some(into), Some(from), Some(to)) => from < into && into <= to,
                    _ => false,
                }
            };
            if crossed {
                on = true;
                if !body {
                    out.push_str(&line[3..]);
                    out.push('\n');
                    continue;
                }
            }
        }
        if on && body {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// #631: the line a heading's move goes into, when the heading names exactly two lines (`X.Y`),
/// the lower first, and no version.
fn into_line(heading: &str) -> Option<Line> {
    let lines: Vec<Line> = heading
        .split_whitespace()
        .filter_map(|w| {
            let (a, b) = w.split_once('.')?;
            let num = |p: &str| -> Option<u64> {
                (!p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
                    .then(|| p.parse().ok())
                    .flatten()
            };
            Some((num(a)?, num(b)?))
        })
        .collect();
    match lines.as_slice() {
        [from, into] if from < into => Some(*into),
        _ => None,
    }
}

// ---- #619: the line a project is on ---------------------------------------------------------

use crate::version as semver;

/// A line, `X.Y`.
pub type Line = (u64, u64);

/// A version's line: `0.2.87` → (0, 2), `0.3.0-alpha.11` → (0, 3). SemVer throughout this
/// section (`crate::version`), so a prerelease can be named and is told from a release.
pub fn line_of(v: &str) -> Option<Line> {
    semver::ver_key(v).map(|k| (k.core.0, k.core.1))
}

pub fn line_str(l: Line) -> String {
    format!("{}.{}", l.0, l.1)
}

/// What `sgw update --to` names: a line (`0.3`), or a version in full (`0.3.0`,
/// `0.3.0-alpha.11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum To {
    Line(Line),
    Version(String),
}

impl To {
    pub fn parse(s: &str) -> Option<To> {
        let s = s.strip_prefix('v').unwrap_or(s);
        if semver::ver_key(s).is_some() {
            return Some(To::Version(s.to_string()));
        }
        let digits = |p: &str| -> Option<u64> {
            (!p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
                .then(|| p.parse().ok())
                .flatten()
        };
        let (a, b) = s.split_once('.')?;
        Some(To::Line((digits(a)?, digits(b)?)))
    }
}

/// The newest version among `tags` that `keep` takes (`latest`, `0.2`, `sha256-…` are not
/// versions).
fn newest(tags: &[String], keep: impl Fn(&semver::Ver) -> bool) -> Option<String> {
    tags.iter()
        .filter_map(|t| semver::ver_key(t).map(|k| (k, t)))
        .filter(|(k, _)| keep(k))
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, t)| t.clone())
}

/// The newest release of `line` among the gateway's tags; prereleases count only with `pre`.
pub fn newest_in_line(tags: &[String], line: Line, pre: bool) -> Option<String> {
    newest(tags, |k| {
        (k.core.0, k.core.1) == line && (pre || k.pre.is_empty())
    })
}

/// The newest release on a line above `line`: what the notice offers. Releases only: a line
/// with nothing but prereleases is not offered.
pub fn newer_line(tags: &[String], line: Line) -> Option<String> {
    newest(tags, |k| (k.core.0, k.core.1) > line && k.pre.is_empty())
}

/// The UPGRADING of a release, at its tag: what to read before moving to its line.
pub fn upgrading_url(version: &str, lang: &str) -> String {
    let file = if lang == "ja" {
        "UPGRADING.ja.md"
    } else {
        "UPGRADING.md"
    };
    format!("https://github.com/Amakata/sekimore-gw/blob/v{version}/{file}")
}

/// install.sh of this sgw's release, installing `version`. Never `releases/latest/download/`:
/// that is the newest stable release's script, which during a prerelease line is an older one;
/// nor the script of `version`, which for one before 0.3.2-beta.9 installs into the home
/// (#800). `-q` first: curl reads no `~/.curlrc`, which dev can write.
pub fn install_cmd(version: &str) -> String {
    let v = version.trim_start_matches('v');
    format!(
        "curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v{VERSION}/install.sh | sh -s -- --version {v}"
    )
}

/// What `sgw update` moves a project to (#619).
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    /// the line the project is on, or the one `--to` names
    pub line: Line,
    /// the version the project moves to; None when the releases could not be read and this sgw
    /// is on another line
    pub want: Option<String>,
    /// `--to` named the version in full, so the pins may go down to it
    pub named: bool,
    /// the newest release of a newer line, for the one-line notice
    pub newer_line: Option<String>,
}

/// What this sgw does about a plan.
#[derive(Debug, PartialEq, Eq)]
pub enum Role {
    /// it is the version the project moves to, and writes its files
    Writes,
    /// the project moves to this sgw version: `--apply` installs it first
    First(String),
    /// this sgw is on a newer line than the project (it is not replaced by an older one unless
    /// `--to` names it), or the project's releases could not be read: nothing is written
    Other(Option<String>),
}

impl Plan {
    pub fn role(&self, sgw: &str) -> Role {
        match &self.want {
            Some(w) if w == sgw => Role::Writes,
            Some(w) if self.named || semver::ver_lt(sgw, w) => Role::First(w.clone()),
            w => Role::Other(w.clone()),
        }
    }
}

/// #630: `sgw update` never moves a project down a line, not even to a version named in full.
/// The older line's sgw cannot be trusted to read the newer line's pins (0.2.87 refuses a
/// prerelease tag, after it has been installed), and what it would write is its own template over
/// a project whose `config.yml` and other own files it does not touch. Going back is the commit
/// from before the move; the refusal comes before anything is installed, and says those steps.
fn down_a_line(to: &str, project: &str, target: Line, example: &str) -> String {
    tf(
        "sgw.update.to_down_line",
        &[
            ("to", to),
            ("line", &line_str(line_of(project).unwrap_or_default())),
            ("to_line", &line_str(target)),
            ("example", example),
            ("upgrading", &upgrading_url(project, crate::i18n::lang())),
        ],
    )
}

/// The plan for a project at `project` (the newer of sgw.toml's version and the gateway pin),
/// with `releases` the gateway's tags on GHCR, or why they could not be read. Without `--to` the
/// project stays on its line: the newest release of it, or this sgw when that is newer still
/// (an unreleased build). A project on a prerelease is offered its line's newer prereleases; one
/// on a release is offered a prerelease only when `--to` names it. An Err is a refusal, worded
/// for the operator.
pub fn plan(
    project: &str,
    to: Option<&To>,
    releases: Result<&[String], &str>,
    sgw: &str,
) -> Result<Plan, String> {
    let cur =
        line_of(project).ok_or_else(|| format!("the project's version {project} is not X.Y.Z"))?;
    let pre = semver::is_prerelease(project);
    let on = |line: Line, pre: bool, tags: &[String]| -> Option<String> {
        let mine = (line_of(sgw) == Some(line) && (pre || !semver::is_prerelease(sgw)))
            .then(|| sgw.to_string());
        match (newest_in_line(tags, line, pre), mine) {
            (Some(n), Some(m)) if !semver::ver_lt(&m, &n) => Some(m),
            (Some(n), _) => Some(n),
            (None, m) => m,
        }
    };
    let no_list = |e: &str| tf("sgw.update.to_no_list", &[("error", e)]);
    match to {
        None => Ok(match releases {
            Ok(tags) => Plan {
                line: cur,
                want: on(cur, pre, tags),
                named: false,
                newer_line: newer_line(tags, cur),
            },
            Err(_) => Plan {
                line: cur,
                want: on(cur, pre, &[]),
                named: false,
                newer_line: None,
            },
        }),
        Some(To::Line(l)) => {
            if *l < cur {
                let example = releases
                    .ok()
                    .and_then(|tags| {
                        newest_in_line(tags, *l, false).or_else(|| newest_in_line(tags, *l, true))
                    })
                    .unwrap_or_else(|| format!("{}.Z", line_str(*l)));
                return Err(down_a_line(&line_str(*l), project, *l, &example));
            }
            let tags = releases.map_err(no_list)?;
            // the project's own line keeps its prereleases; another line's are only named
            let want = match on(*l, pre && *l == cur, tags) {
                Some(w) => w,
                None => {
                    let to = line_str(*l);
                    return Err(match newest_in_line(tags, *l, true) {
                        Some(p) => tf("sgw.update.to_pre_only", &[("to", &to), ("version", &p)]),
                        None => tf("sgw.update.to_none", &[("to", &to)]),
                    });
                }
            };
            Ok(Plan {
                line: *l,
                want: Some(want),
                named: false,
                newer_line: newer_line(tags, *l),
            })
        }
        Some(To::Version(v)) => {
            let line = line_of(v).expect("To::Version holds a version");
            if line < cur {
                return Err(down_a_line(v, project, line, v));
            }
            let mut newer = None;
            if v != sgw {
                let tags = releases.map_err(no_list)?;
                if !tags.iter().any(|t| t == v) {
                    return Err(tf("sgw.update.to_unpublished", &[("to", v)]));
                }
                newer = newer_line(tags, line);
            } else if let Ok(tags) = releases {
                newer = newer_line(tags, line);
            }
            Ok(Plan {
                line,
                want: Some(v.clone()),
                named: true,
                newer_line: newer,
            })
        }
    }
}

// ---- the template's files -------------------------------------------------------------------

pub use super::sgwtoml::{sha256_hex, SgwToml};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState {
    /// the file is what this run would write
    Same,
    /// the file is as sgw wrote it, and this version writes it otherwise: overwritten
    Changes,
    /// #741: the project edited it. sgw rewrites its files on every update, so the edit has to
    /// go into the project's own file first (`--force` overwrites)
    Edited,
    /// the file is not there: written
    Missing,
}

/// #741: what `update` does with one of sgw's files. `current` is the file on disk, `target`
/// what this run would write (this version's content, the pins at the versions the project
/// moves to, on its Debian), `want` the same at this version's pins on the plain tag (what
/// sgw.toml records), `recorded` the sha sgw.toml holds for it and `template` the version that
/// record is of.
///
/// A file is sgw's as written, whatever its pins and Debian, when it is this version's content
/// with every pin moved to this version, or when its sha (pins moved to the recorded version, or
/// left as they are) is the one recorded: an older sgw recorded the template of its version, and
/// moved the pins in the file to the project's version (#645, #740). Anything else is an edit.
/// No record is read as "edited" unless the file is this version's.
pub fn file_state(
    current: Option<&str>,
    target: &str,
    want: &str,
    recorded: Option<&str>,
    template: &str,
) -> FileState {
    let Some(cur) = current else {
        return FileState::Missing;
    };
    if cur == target {
        return FileState::Same;
    }
    let plain = without_debian(cur);
    if repin(&plain, VERSION, VERSION).0 == want {
        return FileState::Changes;
    }
    if let Some(r) = recorded {
        if r == sha256_hex(plain.as_bytes())
            || (ver_key(template).is_some()
                && r == sha256_hex(repin(&plain, template, template).0.as_bytes()))
        {
            return FileState::Changes;
        }
    }
    FileState::Edited
}

/// #741: `want` (a template file at this version's pins, on the plain tag) as a project on
/// `gw` / `base` and `debian` has it.
pub fn render(want: &str, gw: &str, base: &str, debian: Option<&str>) -> String {
    let pinned = repin(want, gw, base).0;
    match debian {
        None => pinned,
        Some(_) => retag(&pinned, BASE_IMAGE, base, &base_tag(base, debian)),
    }
}

/// #741: where a project's change to one of sgw's files goes instead; None for a file that has
/// no such place (the Squid template), which only `--force` takes.
pub fn local_for(path: &str) -> Option<&'static str> {
    Some(match path {
        ".devcontainer/devcontainer.json" => super::local::DEVCONTAINER_LOCAL,
        ".devcontainer/docker-compose.yml"
        | ".devcontainer/docker-compose.relay.yml"
        | super::plugins::FILE => super::local::COMPOSE_LOCAL,
        ".devcontainer/Dockerfile" => super::local::DOCKERFILE_LOCAL,
        ".devcontainer/scripts/post-create.sh" => super::local::POST_CREATE_LOCAL,
        ".devcontainer/config/config.sample.yml" => ".devcontainer/config/config.yml",
        ".devcontainer/.env.sample" => ".devcontainer/.env",
        _ => return None,
    })
}

/// One of sgw's files as `update` finds it: the template, its state, what it is at this version
/// (what sgw.toml records) and what is written.
pub type SgwFile = (&'static templates::Template, FileState, String, String);

/// #741: each of sgw's files in `root` against what this version writes for a project on `gw`,
/// `base` and `debian`; devcontainer.json is `generated`, and the plugins file (#743) is written
/// from sgw.toml's `[plugins]` (`recorded`).
pub fn sgw_files(
    root: &Path,
    recorded: Option<&SgwToml>,
    generated: &str,
    gw: &str,
    base: &str,
    debian: Option<&str>,
) -> Vec<SgwFile> {
    let rec_template = recorded.map(|r| r.template.as_str()).unwrap_or_default();
    templates::FILES
        .iter()
        .map(|tpl| {
            let want = if tpl.path == super::local::DEVCONTAINER_JSON {
                generated.to_string()
            } else if tpl.path == super::plugins::FILE {
                let listed = recorded.map(|r| r.plugins.clone()).unwrap_or_default();
                super::plugins::render(&super::plugins::for_update(root, &listed).0)
            } else {
                tpl.content.to_string()
            };
            let target = render(&want, gw, base, debian);
            let current = std::fs::read(root.join(tpl.path))
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            let rec = recorded
                .and_then(|r| r.files.get(tpl.path))
                .map(String::as_str);
            let st = file_state(current.as_deref(), &target, &want, rec, rec_template);
            (tpl, st, want, target)
        })
        .collect()
}

/// #741: how devcontainer.json changes, line by line (`line_diff`), against what the person last
/// confirmed on this host (`accepted_json`), when this run writes it or it is there already
/// (`states`: `sgw_files`; an edited one only with `force`). Not against devcontainer.json on
/// disk: dev can write that, devcontainer.local.json and sgw.toml to match, and then nothing
/// would be asked.
pub fn local_change(root: &Path, states: &[SgwFile], force: bool) -> Vec<String> {
    let Some((_, st, _, target)) = states
        .iter()
        .find(|(tpl, ..)| tpl.path == super::local::DEVCONTAINER_JSON)
    else {
        return Vec::new();
    };
    let tpl = templates::template_of(super::local::DEVCONTAINER_JSON);
    match st {
        FileState::Edited if !force => Vec::new(),
        // the template alone holds nothing of the project's to confirm
        _ if super::local::generate(tpl, None).ok().as_ref() == Some(target) => Vec::new(),
        _ => line_diff(&accepted_json(root), target),
    }
}

/// devcontainer.json from this version's template and the devcontainer.local.json last confirmed
/// on this host (`hostkey::Record`): the template alone when none was.
pub fn accepted_json(root: &Path) -> String {
    let tpl = templates::template_of(super::local::DEVCONTAINER_JSON);
    let accepted = super::hostkey::load_record(root).and_then(|r| r.accepted_local);
    super::local::generate(tpl, accepted.as_deref())
        .or_else(|_| super::local::generate(tpl, None))
        .unwrap_or_else(|_| tpl.to_string())
}

/// The lines of `a` that `b` drops (`- `) and the lines it adds (`+ `), in order: a longest
/// common subsequence, without context. For a file of a few dozen lines.
pub fn line_diff(a: &str, b: &str) -> Vec<String> {
    let a: Vec<&str> = a.lines().collect();
    let b: Vec<&str> = b.lines().collect();
    let (n, m) = (a.len(), b.len());
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if i < n && (j == m || lcs[i + 1][j] >= lcs[i][j + 1]) {
            out.push(format!("- {}", a[i]));
            i += 1;
        } else {
            out.push(format!("+ {}", b[j]));
            j += 1;
        }
    }
    out
}

/// The change `local_change` found, under a line that says where it comes from.
pub fn print_local_change(change: &[String], out: &mut dyn FnMut(String)) {
    out(tf(
        "sgw.update.local_change",
        &[
            ("file", super::local::DEVCONTAINER_JSON),
            ("local", super::local::DEVCONTAINER_LOCAL),
        ],
    ));
    for line in change {
        // shown as the file has it, without what a terminal would act on
        let line: String = line
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        out(format!("    {line}"));
    }
}

/// #741: what the edited files of sgw's need before they are rewritten, line by line.
fn print_edited(edited: &[&str], out: &mut dyn FnMut(String)) {
    out(t("sgw.update.edited_hdr"));
    for path in edited {
        out(format!("  - {}", edited_line(path)));
    }
    out(t("sgw.update.edited_next"));
}

/// The state word of an edited file of sgw's, in the table.
fn edited_word(path: &str) -> String {
    match local_for(path) {
        Some(local) => tf("sgw.update.f_edited", &[("local", local)]),
        None => t("sgw.update.f_edited_nowhere"),
    }
}

/// The line that says where an edited file's change goes.
fn edited_line(path: &str) -> String {
    match local_for(path) {
        Some(local) if path == ".devcontainer/Dockerfile" => tf(
            "sgw.update.edited_dockerfile",
            &[("file", path), ("local", local)],
        ),
        Some(local) => tf("sgw.update.edited_to", &[("file", path), ("local", local)]),
        None => tf("sgw.update.edited_nowhere", &[("file", path)]),
    }
}

/// mise.toml without the lines the mise layer needed: the includes of `.devcontainer/sgw/` and
/// the `SGW` path. The project's own tasks stay. None when nothing had to go.
pub fn mise_without_sgw(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut dropped = false;
    for line in text.lines() {
        let t = line.trim_start();
        let is_include = t.starts_with("includes") && t.contains(".devcontainer/sgw/");
        let is_sgw = t.starts_with("SGW") && t.contains(".devcontainer/sgw/sgw.sh");
        if is_include || is_sgw {
            dropped = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if dropped {
        Some(out)
    } else {
        None
    }
}

/// Only comments, blank lines and table headers: nothing of the project's own.
pub fn mise_has_nothing_own(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .all(|l| l.is_empty() || l.starts_with('#') || (l.starts_with('[') && l.ends_with(']')))
}

/// `path` is the sample of a file the project already has (`templates::FROM_SAMPLE`). A project
/// that predates the split has `config.yml` and no `config.sample.yml`, and the sample is what
/// it diffs its own file against: `update` says so when it writes the missing one.
pub fn is_wanted_sample(root: &Path, path: &str) -> bool {
    templates::FROM_SAMPLE
        .iter()
        .any(|(own, sample)| *sample == path && root.join(own).exists())
}

/// What the project's own files need; `update` never writes them.
pub fn owned_notes(root: &Path) -> Vec<String> {
    let mut notes = Vec::new();
    // the includes and the SGW line, the way the migration reads them — a comment that still
    // mentions .devcontainer/sgw/ (the template's old header) is not a reason to say it again
    let mise = std::fs::read_to_string(root.join("mise.toml")).unwrap_or_default();
    if mise_without_sgw(&mise).is_some() {
        notes.push(t("sgw.update.r_include"));
    }
    let mut left: Vec<String> = [
        ".devcontainer/sgw",
        ".devcontainer/scripts/sgw.sh",
        ".devcontainer/scripts/vscode.sh",
        ".devcontainer/gateway.mise.toml",
    ]
    .into_iter()
    .filter(|p| root.join(p).exists())
    .map(str::to_string)
    .collect();
    // #741: what an older sgw put beside an edited file; nothing reads it any more
    left.extend(
        templates::FILES
            .iter()
            .map(|t| format!("{}.sgw-new", t.path))
            .filter(|p| root.join(p).exists()),
    );
    if !left.is_empty() {
        notes.push(tf("sgw.update.r_leftover", &[("files", &left.join(" "))]));
    }
    notes
}

// ---- GHCR: is there a newer release than this sgw? ------------------------------------------

/// The `rel="next"` target of a Link header.
pub fn next_link(header: &str) -> Option<String> {
    header.split(',').find_map(|part| {
        let part = part.trim();
        if !part.contains("rel=\"next\"") {
            return None;
        }
        let start = part.find('<')? + 1;
        let end = part.find('>')?;
        Some(part[start..end].to_string())
    })
}

/// Every tag of an image on GHCR, every page.
pub async fn tags_on_ghcr(image: &str) -> anyhow::Result<Vec<String>> {
    let (host, name) = image.split_once('/').context("image without a registry")?;
    if host != "ghcr.io" {
        bail!(tf("sgw.update.registry", &[("image", image)]));
    }
    let base = std::env::var("SGW_REGISTRY_URL").unwrap_or_else(|_| format!("https://{host}"));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    // #619: a refusal (a rate limit, an outage) is an error, not an empty list of tags
    let tok: serde_json::Value = client
        .get(format!("{base}/token?scope=repository:{name}:pull"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let token = tok["token"].as_str().unwrap_or("").to_string();
    let mut url = Some(format!("{base}/v2/{name}/tags/list?n=1000"));
    let mut tags: Vec<String> = Vec::new();
    let mut pages = 0;
    while let Some(u) = url.take() {
        if pages >= 50 {
            break;
        }
        pages += 1;
        let resp = client
            .get(&u)
            .bearer_auth(&token)
            .send()
            .await?
            .error_for_status()?;
        let link = resp
            .headers()
            .get("link")
            .and_then(|v| v.to_str().ok())
            .and_then(next_link);
        let body: serde_json::Value = resp.json().await?;
        if let Some(arr) = body["tags"].as_array() {
            tags.extend(arr.iter().filter_map(|t| t.as_str()).map(str::to_string));
        }
        // the token goes with every page, so only ever to this registry
        url = link.and_then(|l| {
            if l.starts_with('/') {
                Some(format!("{base}{l}"))
            } else if l.starts_with(&format!("{base}/")) {
                Some(l)
            } else {
                None
            }
        });
    }
    Ok(tags)
}

// ---- #378: the language images a project's Dockerfile copies from ---------------------------

/// The prefix of a language image (`ghcr.io/amakata/sgw-lang-php`).
pub const LANG_IMAGE: &str = "ghcr.io/amakata/sgw-lang-";
/// What this sgw knows the language images follow: lang/versions.yml as of its release.
const LANG_VERSIONS: &str = include_str!("../../../lang/versions.yml");

/// The tracked lines (`php` → `["8.3"]`) of a versions.yml. A version on one of them is raised
/// to its newest patch; any other (a legacy pin, Python 2.7) is left where the project put it.
pub fn tracked_lines(versions_yml: &str) -> Vec<(String, String)> {
    #[derive(serde::Deserialize, Default)]
    struct File {
        #[serde(default)]
        track: std::collections::BTreeMap<String, Vec<String>>,
    }
    let f: File = serde_yaml_ng::from_str(versions_yml).unwrap_or_default();
    f.track
        .into_iter()
        .flat_map(|(lang, lines)| lines.into_iter().map(move |l| (lang.clone(), l)))
        .collect()
}

/// A language image a Dockerfile's `FROM` names: the image and its tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LangPin {
    pub image: String,
    pub tag: String,
}

/// Every `FROM [--flag …] ghcr.io/amakata/sgw-lang-<lang>:<tag> [AS name]` with a literal tag.
/// A tag written through an ARG (`${PHP}-bookworm`) is the project's to move.
pub fn lang_pins(dockerfile: &str) -> Vec<LangPin> {
    dockerfile
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "FROM" {
                return None;
            }
            let image = words.find(|w| !w.starts_with("--"))?;
            let (name, tag) = image.split_once(':')?;
            (name.starts_with(LANG_IMAGE) && !tag.contains('$')).then(|| LangPin {
                image: name.to_string(),
                tag: tag.to_string(),
            })
        })
        .collect()
}

/// A language image tag, read: the version, the revision if it names one, the distribution.
pub type LangTag<'a> = ((u64, u64, u64), Option<u64>, &'a str);

/// `8.3.26-1-bookworm` → (`8.3.26`, Some(1), `bookworm`); `8.3.26-bookworm` → (…, None, …).
pub fn lang_tag(tag: &str) -> Option<LangTag<'_>> {
    let mut parts = tag.split('-');
    let version = ver_key(parts.next()?)?.core;
    let rest: Vec<&str> = parts.collect();
    match rest.as_slice() {
        [suffix] if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_lowercase()) => {
            Some((version, None, suffix))
        }
        [rev, suffix] if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_lowercase()) => {
            Some((version, Some(rev.parse().ok()?), suffix))
        }
        _ => None,
    }
}

/// The tag a pinned tag moves to, if any: the newest patch of the same minor line (and, for a
/// tag that names a revision, the newest revision of it), on the same distribution — only where
/// that line is tracked. A tag keeps its form: with a revision or without.
pub fn newer_lang_tag(
    lang: &str,
    pinned: &str,
    tags: &[String],
    tracked: &[(String, String)],
) -> Option<String> {
    let (v, rev, suffix) = lang_tag(pinned)?;
    let line = format!("{}.{}", v.0, v.1);
    if !tracked.iter().any(|(l, t)| l == lang && *t == line) {
        return None;
    }
    let best = tags
        .iter()
        .filter_map(|t| lang_tag(t).map(|parsed| (t, parsed)))
        .filter(|(_, (tv, trev, ts))| {
            *ts == suffix && (tv.0, tv.1) == (v.0, v.1) && trev.is_some() == rev.is_some()
        })
        .max_by_key(|(_, (tv, trev, _))| (*tv, trev.unwrap_or(0)))?;
    let (_, (bv, brev, _)) = best;
    ((bv, brev.unwrap_or(0)) > (v, rev.unwrap_or(0))).then(|| best.0.clone())
}

/// The language of an image name (`…/sgw-lang-php` → `php`).
pub fn lang_of(image: &str) -> &str {
    image.strip_prefix(LANG_IMAGE).unwrap_or(image)
}

/// #480: the version table, each column as wide as its widest cell. A fixed width of 10 lost its
/// columns to a prerelease (`0.3.0-alpha.2`). Widths are display columns: the Japanese headers
/// (`いま`, `最新`) take two each per character. The last column is not padded.
fn columns(rows: &[[String; 4]]) -> String {
    use crate::cli::operator::{display_width, pad_label};
    let mut widths = [0usize; 3];
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(display_width(cell));
        }
    }
    let mut out = String::new();
    for row in rows {
        let mut line = String::new();
        for (w, cell) in widths.iter().zip(row) {
            line.push_str(&pad_label(cell, *w));
            line.push(' ');
        }
        line.push_str(&row[3]);
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

// ---- the run ---------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Check,
    Apply,
    Notes,
    Owned,
}

pub struct Options {
    pub mode: Mode,
    /// `--yes`: recreate the gateway without asking
    pub yes: bool,
    /// `--force`: overwrite a template file the project edited when this version changes it too
    pub force: bool,
    /// `--accept-local`: write the devcontainer.json generated from a changed
    /// devcontainer.local.json without asking (#741)
    pub accept_local: bool,
    /// `--offline`: do not ask GHCR whether a newer release exists
    pub offline: bool,
    /// `--to`: the line or version to move to, in place of the project's own line (#619)
    pub to: Option<(String, To)>,
    /// `--notes --since X.Y.Z`: the sections from that version on, in place of the pins (#631):
    /// after `--apply` the pins are the new version, and nothing is "between" any more
    pub since: Option<String>,
    /// #741: `--approve <hash12>`: the compose settings that weaken isolation, approved
    pub approve: Option<String>,
    /// #793: `--approve-config <sha24>`: config.yml, approved as the configuration to run
    pub approve_config: Option<String>,
    /// `--no-tty`: never ask, the approval included
    pub no_tty: bool,
}

/// The variable `selfupdate::reexec` hands the second run: the version of the sgw it replaced.
pub const UPDATED_FROM: &str = "SGW_UPDATED_FROM";

pub fn run(docker: &Docker, project: &Project, opts: Options) -> anyhow::Result<i32> {
    let result = run_update(docker, project, opts);
    // #630: this sgw was installed by the command a moment ago, and the command stopped: the
    // operator is left with another sgw and an unchanged project, so say how to put it back
    if super::selfupdate::already_updated() && !matches!(result, Ok(0)) {
        if let Err(e) = &result {
            use crate::cli::color::{paint_err, Tone};
            eprintln!("{} {e:#}", paint_err(Tone::Bad, "sgw:"));
        }
        let line = match std::env::var(UPDATED_FROM)
            .ok()
            .filter(|v| ver_key(v).is_some())
        {
            Some(from) => tf(
                "sgw.update.rerun_failed",
                &[("sgw", VERSION), ("from", &from)],
            ),
            None => tf("sgw.update.rerun_failed_unknown", &[("sgw", VERSION)]),
        };
        eprintln!("{line}");
        return Ok(1);
    }
    result
}

fn run_update(docker: &Docker, project: &Project, opts: Options) -> anyhow::Result<i32> {
    let root = &project.root;
    let compose_path = project.compose_dir.join("docker-compose.yml");
    let dockerfile_path = project.compose_dir.join("Dockerfile");
    let rel = |p: &Path| p.strip_prefix(root).unwrap_or(p).display().to_string();
    let l = lang();

    if opts.mode == Mode::Owned {
        return print_owned(root);
    }

    let compose = std::fs::read_to_string(&compose_path).unwrap_or_default();
    let dockerfile = std::fs::read_to_string(&dockerfile_path).unwrap_or_default();
    let cur_gw = pinned_gateway(&compose).ok_or_else(|| {
        anyhow::anyhow!(tf(
            "sgw.update.unpinned",
            &[("image", GW_IMAGE), ("file", &rel(&compose_path))]
        ))
    })?;
    // #507: the Debian the project is on goes with every tag it is moved to, and comes back off
    // for the version comparisons
    let (cur_base, debian) = pinned_base_tag(&dockerfile).ok_or_else(|| {
        anyhow::anyhow!(tf(
            "sgw.update.unpinned",
            &[("image", BASE_IMAGE), ("file", &rel(&dockerfile_path))]
        ))
    })?;
    let toml_path = root.join(super::sgwtoml::NAME);
    let recorded = std::fs::read_to_string(&toml_path)
        .ok()
        .map(|s| SgwToml::parse(&s));
    // #740: sgw.toml's `[sekimore] version`, where the project has one, is its version and the
    // source of every pin in the files
    let pinned = recorded
        .as_ref()
        .filter(|r| r.pinned && ver_key(&r.version).is_some())
        .map(|r| r.version.clone());
    // #619: the line is the project's, read off its pins — the newest of sgw.toml's version, the
    // gateway's and the base's — never this sgw's: one sgw serves every project on the host
    let mut project_ver = cur_gw.clone();
    for v in [
        recorded.as_ref().map(|r| r.version.clone()),
        Some(cur_base.clone()),
    ]
    .into_iter()
    .flatten()
    {
        if ver_key(&v).is_some() && semver::ver_lt(&project_ver, &v) {
            project_ver = v;
        }
    }
    // a refusal for the operator: nothing is written, and the next step is named
    let refuse = |line: String| -> anyhow::Result<i32> {
        eprintln!("{line}");
        eprintln!("{}", t("sgw.update.unchanged"));
        Ok(1)
    };
    let not_notes = opts.mode != Mode::Notes;
    // #740: the gateway and the base go to one version, so a base on a newer line than the
    // gateway is moved only to a version named: the gateway would otherwise change lines without
    // its UPGRADING (#619). A base on an older line moves up with the gateway, as it always did
    if opts.to.is_none() && not_notes && line_of(&cur_gw) < line_of(&cur_base) {
        return refuse(tf(
            "sgw.update.lines_apart",
            &[("gw", &cur_gw), ("base", &base_tag(&cur_base, debian))],
        ));
    }
    // #740: files that pin another version than sgw.toml's are moved to it, as `--to <version>`
    // would: the version is changed in sgw.toml (by hand or by `--to`), and the files follow.
    // Only up, and within the line: a file newer than the version, or a version on another line
    // than the files, is moved only with `--to` named. Not to a version older than this sgw
    // either: that sgw may be one from before #740, which writes sgw.toml without [sekimore] and
    // [plugins]; the plain update moves every pin up to one version instead
    let drift = pin_drift(project).map(|(_, off)| off).unwrap_or_default();
    let mut implied: Option<(String, To)> = None;
    if let (Some(p), None, false, true) = (&pinned, &opts.to, drift.is_empty(), not_notes) {
        let newer: Vec<String> = drift
            .iter()
            .flat_map(|o| {
                o.tags
                    .iter()
                    .filter(|t| ver_lt(p, split_debian(t).0))
                    .map(move |t| format!("{} {t}", o.file))
            })
            .collect();
        if !newer.is_empty() {
            return refuse(tf(
                "sgw.update.files_newer",
                &[("files", &newer.join(", ")), ("pin", p)],
            ));
        }
        if line_of(p) != line_of(&cur_gw) {
            return refuse(tf(
                "sgw.update.pin_other_line",
                &[
                    ("pin", p),
                    ("line", &line_str(line_of(p).unwrap_or_default())),
                    ("files", &line_str(line_of(&cur_gw).unwrap_or_default())),
                    ("upgrading", &upgrading_url(p, l)),
                ],
            ));
        }
        if ver_lt(p, VERSION) {
            println!(
                "{}",
                tf("sgw.update.pin_below_sgw", &[("pin", p), ("sgw", VERSION)])
            );
        } else {
            implied = Some((p.clone(), To::Version(p.clone())));
        }
    }
    let to_arg = opts.to.as_ref().or(implied.as_ref());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    // #619: every release, not "the newest": staying on a line needs the list
    let releases: Result<Vec<String>, String> = if opts.offline {
        Err("--offline".to_string())
    } else {
        rt.block_on(tags_on_ghcr(GW_IMAGE))
            .map_err(|e| format!("{e:#}"))
    };
    // #740: said first: it is why this run goes where it goes, or is refused
    if let (Some((pin, _)), false) = (&implied, opts.mode == Mode::Notes) {
        let files: Vec<&str> = drift.iter().map(|o| o.file).collect();
        println!(
            "{}",
            tf(
                "sgw.update.follow_pin",
                &[("pin", pin), ("files", &files.join(", "))]
            )
        );
    }
    let to = to_arg.map(|(_, to)| to);
    let plan = match plan(
        &project_ver,
        to,
        releases.as_deref().map_err(String::as_str),
        VERSION,
    ) {
        Ok(p) => p,
        Err(refusal) => {
            eprintln!("{refusal}");
            eprintln!("{}", t("sgw.update.unchanged"));
            return Ok(1);
        }
    };
    if let (Err(e), None, false) = (&releases, to, opts.offline) {
        eprintln!(
            "{}",
            tf("sgw.update.no_newest", &[("image", GW_IMAGE), ("error", e)])
        );
    }
    let role = plan.role(VERSION);
    let first = match &role {
        Role::First(v) => Some(v.clone()),
        _ => None,
    };
    // the command as the operator runs it next: with the same --to
    let apply_cmd = match &opts.to {
        Some((arg, _)) => format!("sgw update --apply --to {arg}"),
        None => "sgw update --apply".to_string(),
    };
    // Within this sgw's line, a project can still go part of the way — to this sgw's version —
    // when the newer sgw cannot be installed. Another line, or a version named, cannot.
    let partial = matches!(&role, Role::First(w) if !plan.named && line_of(w) == line_of(VERSION));
    let writes = role == Role::Writes || partial;

    // What this sgw writes is its own version. A project ahead of it is not walked backwards,
    // unless --to named this version in full
    let (new_gw, new_base) = if !writes {
        (cur_gw.clone(), cur_base.clone())
    } else if plan.named {
        (VERSION.to_string(), VERSION.to_string())
    } else {
        // #740: one version for both, which sgw.toml records: the newest of this sgw's and the
        // two pins, so neither goes backwards and the pin is what the files say
        let mut v = VERSION.to_string();
        for cur in [&cur_gw, &cur_base] {
            if ver_lt(&v, cur) {
                v = cur.clone();
            }
        }
        (v.clone(), v)
    };
    // #741: the Dockerfile dev is built from: Dockerfile.local when compose.local.yml selects it
    let lang_file = std::fs::read_to_string(root.join(super::local::COMPOSE_LOCAL))
        .ok()
        .and_then(|c| super::local::dev_dockerfile(&c))
        .map(|f| project.compose_dir.join(f))
        .unwrap_or_else(|| dockerfile_path.clone());
    let lang_text = std::fs::read_to_string(&lang_file).unwrap_or_default();
    let mut lang_rows: Vec<(LangPin, Option<String>)> = Vec::new();
    if !opts.offline {
        // #378: each language image the Dockerfile copies from, raised within its tracked line
        let tracked = tracked_lines(LANG_VERSIONS);
        for pin in lang_pins(&lang_text) {
            match rt.block_on(tags_on_ghcr(&pin.image)) {
                Ok(tags) => {
                    let to = newer_lang_tag(lang_of(&pin.image), &pin.tag, &tags, &tracked);
                    lang_rows.push((pin, to));
                }
                Err(e) => eprintln!(
                    "{}",
                    tf(
                        "sgw.update.no_newest",
                        &[("image", &pin.image), ("error", &format!("{e:#}"))]
                    )
                ),
            }
        }
    }
    let lang_moves: Vec<&(LangPin, Option<String>)> =
        lang_rows.iter().filter(|(_, to)| to.is_some()).collect();

    // #294: the project moves to another sgw's version. With --apply, become it first and run
    // this command again as it, so the pins are raised by the sgw of the release the project
    // moves to. A self-update that fails within this sgw's line leaves the note below and the
    // old behaviour; one to another line, or to a version named, stops here.
    // #741: devcontainer.json is generated from the template and the project's
    // devcontainer.local.json; one sgw cannot use stops the run before anything is written
    // The file is read once: what is generated, shown, written and recorded is the same text
    let local_text = match super::local::read_local(root) {
        Ok(text) => text,
        Err(e) if not_notes => return refuse(e.line()),
        Err(_) => None,
    };
    let generated = match super::local::generate(
        templates::template_of(super::local::DEVCONTAINER_JSON),
        local_text.as_deref(),
    ) {
        Ok(g) => g,
        Err(e) if not_notes => return refuse(e.line()),
        Err(_) => String::new(),
    };
    if opts.mode == Mode::Apply {
        let now = sgw_files(
            root,
            recorded.as_ref(),
            &generated,
            &cur_gw,
            &cur_base,
            debian,
        );
        // #741: a file of sgw's the project edited stops --apply before anything is installed
        // or written: the sgw of a newer release would stop on the same edit, after replacing
        // this one
        let edited: Vec<&str> = now
            .iter()
            .filter(|(_, st, ..)| *st == FileState::Edited)
            .map(|(tpl, ..)| tpl.path)
            .collect();
        if !edited.is_empty() && !opts.force {
            print_edited(&edited, &mut |l| eprintln!("{l}"));
            eprintln!("{}", t("sgw.update.unchanged"));
            return Ok(1);
        }
        // #741: a devcontainer.json from a changed devcontainer.local.json is asked about in the
        // run that writes it; with no one to ask, the run stops here, before the self-update,
        // unless --accept-local says yes
        use std::io::IsTerminal;
        let change = local_change(root, &now, opts.force);
        if !change.is_empty() && !opts.accept_local && !std::io::stdin().is_terminal() {
            print_local_change(&change, &mut |l| eprintln!("{l}"));
            eprintln!("{}", t("sgw.update.local_no_tty"));
            eprintln!("{}", t("sgw.update.unchanged"));
            return Ok(1);
        }
    }
    // #800: an sgw the dev container could replace, said once a run (self-update says it when
    // it runs): an sgw before 0.3.2-beta.9 updated itself in the home and ran this one there
    if opts.mode == Mode::Apply && (super::selfupdate::already_updated() || first.is_none()) {
        if let Some(w) = super::exposure::sgw_warning() {
            eprintln!("{w}");
        }
    }
    if opts.mode == Mode::Apply && !super::selfupdate::already_updated() {
        if let Some(v) = &first {
            println!(
                "{}",
                tf(
                    "sgw.update.self_updating",
                    &[("version", v), ("sgw", VERSION)]
                )
            );
            // where this sgw runs from, read before it is replaced: on Linux, after the rename
            // the running binary's path reads as "… (deleted)"
            let exe = super::selfupdate::current_exe()?;
            match super::selfupdate::run(Some(v)) {
                Ok(_) => {
                    let to = to_arg.map(|(arg, _)| arg.as_str());
                    return Err(super::selfupdate::reexec(&exe, to));
                }
                // #800: root's sgw is replaced by the install script; the command is run again
                // after it, so nothing goes on with this sgw
                Err(e) if e.downcast_ref::<super::selfupdate::RootDir>().is_some() => {
                    eprintln!("{e}");
                    eprintln!("{}", t("sgw.update.unchanged"));
                    return Ok(1);
                }
                Err(e) if partial => eprintln!(
                    "{}",
                    tf(
                        "sgw.update.self_update_failed",
                        &[("error", &format!("{e:#}"))]
                    )
                ),
                Err(e) => {
                    eprintln!(
                        "{}",
                        tf(
                            "sgw.update.first_failed",
                            &[
                                ("version", v),
                                ("sgw", VERSION),
                                ("error", &format!("{e:#}")),
                                ("install", &install_cmd(v)),
                            ]
                        )
                    );
                    eprintln!("{}", t("sgw.update.unchanged"));
                    return Ok(1);
                }
            }
        }
    }

    // #631: a move another sgw writes: its template's files and its UPGRADING sections come with
    // that sgw, and this one cannot show them. Said, with where to read them, rather than an empty
    // list that reads as "nothing to do"
    let elsewhere = match &plan.want {
        Some(v) if !writes && *v != cur_gw && opts.since.is_none() => Some(v.clone()),
        _ => None,
    };
    let elsewhere_note = |v: &str| -> String {
        let mut s = tf(
            "sgw.update.elsewhere",
            &[
                ("sgw", VERSION),
                ("version", v),
                ("upgrading", &upgrading_url(v, l)),
            ],
        );
        if let (Some(from), Some(into)) = (line_of(&cur_gw), line_of(v)) {
            if from < into {
                s.push('\n');
                s.push_str(&tf(
                    "sgw.update.elsewhere_line",
                    &[("from", &line_str(from)), ("to", &line_str(into))],
                ));
            }
        }
        s
    };

    if opts.mode == Mode::Notes {
        if let Some(v) = &elsewhere {
            println!("{}", elsewhere_note(v));
            return Ok(0);
        }
        let (lo_gw, lo_base) = match &opts.since {
            Some(since) => (since.as_str(), since.as_str()),
            None => (cur_gw.as_str(), cur_base.as_str()),
        };
        let out = sections(upgrading(l), lo_gw, &new_gw, lo_base, &new_base, true);
        if out.trim().is_empty() {
            println!("{}", t("sgw.update.notes_none"));
        } else {
            print!("{out}");
        }
        return Ok(0);
    }

    // ---- the report ----
    // #634: a move to an older version (named with --to) is not an "update"
    let state = |cur: &str, new: &str| {
        if cur == new {
            t("sgw.update.up_to_date")
        } else if ver_lt(new, cur) {
            t("sgw.update.older")
        } else {
            t("sgw.update.update")
        }
    };
    let mut table: Vec<[String; 4]> = vec![[
        String::new(),
        t("sgw.update.col_pinned"),
        t("sgw.update.col_newest"),
        String::new(),
    ]];
    // #390: a release newer than this sgw is what the project moves to, through `--apply`; showing
    // this sgw's own version as the newest read as "nothing to do"
    // #619: or the version --to names, below the pin; or, for an sgw on another line than the
    // project, that line's newest, which this sgw does not write
    let row = |cur: &str, new: &str| -> (String, String) {
        match &role {
            Role::First(v) if v != cur && ver_lt(v, cur) => {
                (v.clone(), t("sgw.update.older_sgw_first"))
            }
            Role::First(v) if v != cur => (v.clone(), t("sgw.update.update_sgw_first")),
            Role::Other(v) => (
                v.clone().unwrap_or_else(|| "?".to_string()),
                t("sgw.update.row_other"),
            ),
            _ => (new.to_string(), state(cur, new)),
        }
    };
    for (what, cur, new, debian) in [
        ("gateway", &cur_gw, &new_gw, None),
        ("base", &cur_base, &new_base, debian),
    ] {
        let (newest, st) = row(cur, new);
        // the base's tags as the project writes them: the Debian it is on shows (#507)
        table.push([
            what.to_string(),
            base_tag(cur, debian),
            base_tag(&newest, debian),
            st,
        ]);
    }
    for (pin, to) in &lang_rows {
        let to = to.as_deref().unwrap_or(&pin.tag);
        table.push([
            lang_of(&pin.image).to_string(),
            pin.tag.clone(),
            to.to_string(),
            state(&pin.tag, to),
        ]);
    }
    print!("{}", columns(&table));
    match &role {
        Role::Writes => {}
        Role::First(v) => {
            println!(
                "{}",
                tf(
                    "sgw.update.newer_sgw",
                    &[
                        ("version", v),
                        ("sgw", VERSION),
                        ("cmd", &apply_cmd),
                        ("install", &install_cmd(v)),
                    ]
                )
            );
        }
        Role::Other(Some(v)) => println!(
            "{}",
            tf(
                "sgw.update.other_line",
                &[
                    ("sgw", VERSION),
                    ("sgw_line", &line_str(line_of(VERSION).unwrap_or_default())),
                    ("line", &line_str(plan.line)),
                    ("install", &install_cmd(v)),
                    // a line with only prereleases is moved to by naming one
                    (
                        "to",
                        &if semver::is_prerelease(VERSION) {
                            VERSION.to_string()
                        } else {
                            line_str(line_of(VERSION).unwrap_or_default())
                        },
                    ),
                ]
            )
        ),
        Role::Other(None) => println!(
            "{}",
            tf(
                "sgw.update.other_line_unknown",
                &[
                    ("sgw", VERSION),
                    ("line", &line_str(plan.line)),
                    ("releases", &super::selfupdate::releases_url()),
                ]
            )
        ),
    }
    // #619: a newer line is offered, in one line, and never taken without --to
    if let Some(n) = &plan.newer_line {
        let newer = line_str(line_of(n).unwrap_or_default());
        println!(
            "{}",
            tf(
                "sgw.update.newer_line",
                &[
                    ("line", &newer),
                    ("version", n),
                    ("current", &line_str(plan.line)),
                    ("upgrading", &upgrading_url(n, l)),
                ]
            )
        );
    }
    // nothing this sgw writes is the project's next version: say what comes first and stop
    if !writes {
        println!();
        if opts.mode == Mode::Apply {
            eprintln!("{}", t("sgw.update.unchanged"));
            return Ok(1);
        }
        if first.is_some() {
            if let Some(v) = &elsewhere {
                println!("{}", elsewhere_note(v));
            }
            println!(
                "{}",
                tf("sgw.update.next_apply_sgw", &[("cmd", &apply_cmd)])
            );
        }
        return Ok(0);
    }
    // #743: a plugin installed here that sgw.toml no longer lists is kept (sgw_files writes the
    // file with it too), and said
    let (plugins_all, plugins_kept) = super::plugins::for_update(
        root,
        &recorded
            .as_ref()
            .map(|r| r.plugins.clone())
            .unwrap_or_default(),
    );
    println!();
    if !plugins_kept.is_empty() {
        let kept: Vec<String> = plugins_kept
            .iter()
            .map(|(i, s)| super::approvals::escape(&format!("{i} = \"{s}\"")))
            .collect();
        println!(
            "{}",
            tf("sgw.plugin.kept", &[("plugins", &kept.join(", "))])
        );
    }
    println!("{}", t("sgw.update.files_hdr"));
    let states = sgw_files(
        root,
        recorded.as_ref(),
        &generated,
        &new_gw,
        &new_base,
        debian,
    );
    for (tpl, st, ..) in &states {
        let word = match st {
            FileState::Same => t("sgw.update.f_same"),
            FileState::Changes => t("sgw.update.f_changes"),
            FileState::Edited if opts.force => t("sgw.update.f_forced"),
            FileState::Edited => edited_word(tpl.path),
            // a sample of a file the project has, and no sample yet: every project that
            // predates the split is in this state, and the sample is what it diffs against
            FileState::Missing if is_wanted_sample(root, tpl.path) => t("sgw.update.f_sample_new"),
            FileState::Missing => t("sgw.update.f_missing"),
        };
        println!("  {:<46} {word}", tpl.path);
    }
    // #741: the project's compose.local.yml, which devcontainer.json lists: written when missing
    let compose_local = root.join(super::local::COMPOSE_LOCAL);
    let local_missing = !compose_local.exists();
    if local_missing {
        println!(
            "  {:<46} {}",
            super::local::COMPOSE_LOCAL,
            t("sgw.update.f_local_new")
        );
    }
    let edited: Vec<&str> = states
        .iter()
        .filter(|(_, st, ..)| *st == FileState::Edited)
        .map(|(tpl, ..)| tpl.path)
        .collect();
    // #741: what devcontainer.json takes from devcontainer.local.json, shown before it is written
    let change = local_change(root, &states, opts.force);
    if !change.is_empty() {
        print_local_change(&change, &mut |l| println!("  {l}"));
    }
    // the mise layer, where a project still has it
    let old_dir = project.compose_dir.join("sgw");
    let migrate = old_dir.is_dir();
    let mut foreign: Vec<String> = Vec::new();
    if migrate {
        for e in std::fs::read_dir(&old_dir)? {
            let name = e?.file_name().to_string_lossy().into_owned();
            if !OLD_DISTRIBUTED.contains(&name.as_str()) {
                foreign.push(name);
            }
        }
        foreign.sort();
        println!("  {}", t("sgw.update.m_dir"));
        if !foreign.is_empty() {
            println!(
                "  {}",
                tf("sgw.update.m_foreign", &[("files", &foreign.join(" "))])
            );
        }
    }
    let mise_path = root.join("mise.toml");
    let mise_new = std::fs::read_to_string(&mise_path)
        .ok()
        .and_then(|text| mise_without_sgw(&text));
    if mise_new.is_some() {
        println!("  {}", t("sgw.update.m_mise"));
    }
    if pinned.is_none() {
        println!("  {}", t("sgw.update.m_pin"));
    }
    println!();
    let notes = sections(upgrading(l), &cur_gw, &new_gw, &cur_base, &new_base, false);
    if notes.trim().is_empty() {
        println!("{}", t("sgw.update.notes_none"));
    } else {
        println!("{}", t("sgw.update.notes_hdr"));
        for line in notes.lines() {
            println!("  {line}");
        }
    }
    println!();

    let to_write: Vec<&SgwFile> = states
        .iter()
        .filter(|(_, st, ..)| match st {
            FileState::Same => false,
            FileState::Edited => opts.force,
            FileState::Changes | FileState::Missing => true,
        })
        .collect();
    // #740: the project's version is the gateway's new tag, which every other pin moves to; the
    // record is of this sgw's template; the plugins are carried over as they are. #741: every
    // file of sgw's is recorded as this version has it, and the devcontainer.local.json
    // devcontainer.json is generated from
    let toml_new = SgwToml {
        version: new_gw.clone(),
        template: VERSION.to_string(),
        pinned: true,
        plugins: plugins_all.clone(),
        files: states
            .iter()
            .map(|(tpl, _, want, _)| (tpl.path.to_string(), sha256_hex(want.as_bytes())))
            .collect(),
        local: Some(std::collections::BTreeMap::from([(
            super::local::DEVCONTAINER_LOCAL.to_string(),
            super::local::sha_of(local_text.as_deref()),
        )])),
    };
    // a newer language image is the project's to take (Dockerfile.local): said, never applied
    let up_to_date = cur_gw == new_gw
        && cur_base == new_base
        && to_write.is_empty()
        && edited.is_empty()
        && !local_missing
        && !migrate
        && mise_new.is_none()
        && std::fs::read_to_string(&toml_path).ok().as_deref() == Some(toml_new.render().as_str());

    if opts.mode == Mode::Check {
        let owned = owned_notes(root);
        if !owned.is_empty() {
            println!("{}", t("sgw.update.owned_hdr"));
            for n in &owned {
                println!("  - {n}");
            }
            println!();
        }
        if !edited.is_empty() && !opts.force {
            print_edited(&edited, &mut |l| println!("{l}"));
            println!();
        }
        // #390: a newer release first: the project is current only against this sgw
        if !edited.is_empty() && !opts.force {
            // the next step is the one edited_lines named
        } else if first.is_some() && cur_gw == new_gw {
            println!(
                "{}",
                tf("sgw.update.next_apply_sgw", &[("cmd", &apply_cmd)])
            );
        } else if up_to_date
            && super::approvals::first_start_pending(
                docker,
                project,
                super::approvals::Files::Next {
                    gw: &new_gw,
                    base: &new_base,
                    debian,
                    dry: true,
                    install: None,
                },
            )
        {
            // #899: the files are current, but --apply still asks what the first start runs
            println!("{}", t("sgw.update.all_current"));
            println!("{}", tf("sgw.update.first_pending", &[("cmd", &apply_cmd)]));
        } else if up_to_date {
            println!("{}", t("sgw.update.all_current"));
        } else {
            println!("{}", tf("sgw.update.next_apply", &[("cmd", &apply_cmd)]));
        }
        return Ok(0);
    }

    // ---- apply ----
    if migrate && !foreign.is_empty() {
        eprintln!(
            "{}",
            tf(
                "sgw.update.m_foreign_stop",
                &[("files", &foreign.join(" "))]
            )
        );
        eprintln!("{}", t("sgw.update.unchanged"));
        return Ok(1);
    }
    // #741: an edited file of sgw's would lose the edit: nothing is written until it is moved
    // into the project's own file, or --force says to overwrite it
    if !edited.is_empty() && !opts.force {
        print_edited(&edited, &mut |l| eprintln!("{l}"));
        eprintln!("{}", t("sgw.update.unchanged"));
        return Ok(1);
    }
    if let (Some(v), true) = (&first, cur_gw == new_gw) {
        // nothing this sgw can render is newer than what the project has
        println!(
            "{}",
            tf("sgw.update.next_sgw", &[("install", &install_cmd(v))])
        );
        return Ok(0);
    }
    // #741: dev can write devcontainer.local.json, and VS Code on the host reads what is
    // generated from it: the operator says yes to what was shown above (--accept-local: already)
    if !change.is_empty() && !opts.accept_local && !ask(&t("sgw.update.ask_local")) {
        eprintln!("{}", t("sgw.update.unchanged"));
        return Ok(1);
    }
    // #741: what the next start uses — sgw's files as this run writes them, and the project's
    // compose.local.yml — checked for settings that weaken isolation before anything is written
    // or recreated. Nothing written or recreated needs no check
    let mut approved_now: Option<String> = None;
    // #899: files current, but the data volume the next start mounts is not there yet, or this
    // host approved none of config.yml (a new host): checked all the same, so what the first
    // start runs is approved and recorded now
    let mut next_files = super::approvals::Files::Next {
        gw: &new_gw,
        base: &new_base,
        debian,
        dry: false,
        install: None,
    };
    // #899: a configuration recorded for a gateway that runs (restarted only by sgw), and a
    // data volume found another's (the command fails, though it went on)
    let mut config_recorded = false;
    let mut refused_volume: Option<String> = None;
    let first_start =
        up_to_date && super::approvals::first_start_pending(docker, project, next_files);
    // #908: sgw.toml's plugins this host has not installed, asked about apart: installed, they
    // are sgw's in the check below as in restart's and verify's after it (one approval);
    // not, they stay the project's there, as before
    let install = if !up_to_date || first_start {
        plugins_to_install(root, &plugins_all, &new_gw, opts.no_tty)
    } else {
        std::collections::BTreeMap::new()
    };
    if let super::approvals::Files::Next { install: i, .. } = &mut next_files {
        *i = (!install.is_empty()).then_some(&install);
    }
    if !up_to_date || first_start {
        let gate = super::approvals::Gate {
            docker,
            project,
            files: next_files,
            approve: opts.approve.as_deref(),
            no_tty: opts.no_tty,
            cmd: super::approvals::command_line(),
            preapproved: None,
            approve_config: opts.approve_config.as_deref(),
            config_changed: Default::default(),
            refused_volume: Default::default(),
        };
        let verdict = gate.before();
        config_recorded = gate.config_changed.get();
        refused_volume = gate.refused_volume.borrow_mut().take();
        match verdict {
            Ok(super::approvals::Verdict::Go(h)) => approved_now = Some(h),
            Ok(super::approvals::Verdict::Stop(code)) => {
                eprintln!("{}", t("sgw.update.unchanged"));
                return Ok(code);
            }
            Err(e) => {
                eprintln!("{e:#}");
                eprintln!("{}", t("sgw.update.unchanged"));
                return Ok(1);
            }
        }
        // #908: as `sgw plugin install` records them; the file and sgw.toml are written below
        if !install.is_empty() {
            super::hostkey::update_record(root, |r| {
                r.plugins
                    .extend(install.iter().map(|(i, s)| (i.clone(), s.clone())));
            })?;
            let names: Vec<&str> = install.keys().map(String::as_str).collect();
            println!(
                "{}",
                tf(
                    "sgw.update.plugins_installed",
                    &[("plugins", &names.join(", "))]
                )
            );
        }
    }
    let mut remain: Vec<String> = Vec::new();
    if up_to_date {
        println!("{}", t("sgw.update.all_current"));
    } else {
        let mut rels: Vec<&str> = to_write.iter().map(|(tpl, ..)| tpl.path).collect();
        rels.extend([
            super::local::COMPOSE_LOCAL,
            super::sgwtoml::NAME,
            "mise.toml",
        ]);
        refuse_linked(root, &rels)?;
        // first: devcontainer.json lists it, and Dev Containers stops on a listed file that is
        // not there
        if local_missing {
            let tpl = templates::PROJECT
                .iter()
                .find(|t| t.path == super::local::COMPOSE_LOCAL)
                .context("compose.local.yml in the template")?;
            write_file(&compose_local, tpl.content.as_bytes(), false)?;
            println!(
                "{}",
                tf("sgw.update.wrote", &[("file", super::local::COMPOSE_LOCAL)])
            );
        }
        for (tpl, _, _, target) in &to_write {
            let path = root.join(tpl.path);
            let before = std::fs::read_to_string(&path).unwrap_or_default();
            write_file(&path, target.as_bytes(), tpl.executable)?;
            println!("{}", tf("sgw.update.wrote", &[("file", tpl.path)]));
            // the tags the file moved, as the operator reads them
            for (image, from, to) in repin(&before, &new_gw, &new_base).1 {
                let what = if image == BASE_IMAGE {
                    "base"
                } else if tpl.path.ends_with("/docker-compose.yml") {
                    "gateway"
                } else {
                    "sidecars"
                };
                println!(
                    "{}",
                    tf(
                        "sgw.update.tag",
                        &[
                            ("what", what),
                            ("from", &from),
                            ("to", &to),
                            ("file", tpl.path)
                        ]
                    )
                );
            }
            // the sample moved, so this version's menu differs from what the project's own
            // file was copied from: say which two files to diff, once, here
            if let Some((own, _)) = templates::FROM_SAMPLE.iter().find(|(_, s)| *s == tpl.path) {
                if root.join(own).exists() {
                    remain.push(tf(
                        "sgw.update.r_sample",
                        &[("own", own), ("sample", tpl.path)],
                    ));
                }
            }
        }
        if migrate {
            std::fs::remove_dir_all(&old_dir)
                .with_context(|| format!("remove {}", old_dir.display()))?;
            println!("{}", t("sgw.update.m_removed"));
        }
        if let Some(text) = &mise_new {
            write_file(&mise_path, text.as_bytes(), false)?;
            println!("{}", t("sgw.update.m_mise_done"));
            if mise_has_nothing_own(text) {
                remain.push(t("sgw.update.r_mise_empty"));
            }
        }
        write_file(&toml_path, toml_new.render().as_bytes(), false)?;
        println!(
            "{}",
            tf("sgw.update.wrote", &[("file", super::sgwtoml::NAME)])
        );
    }
    // #741: what this host wrote and the person confirmed, signed beside the host's key
    super::hostkey::update_record(root, |r| {
        r.accepted_local = local_text.clone();
        r.files = super::hostkey::shas(
            states
                .iter()
                .map(|(tpl, _, _, target)| (tpl.path, target.as_bytes())),
        );
    })?;
    // #378, #741: a language image is pinned in the project's own Dockerfile.local, which sgw
    // never writes: the newer tag is the project's to take
    for (pin, to) in &lang_moves {
        remain.push(tf(
            "sgw.update.r_lang",
            &[
                ("image", &pin.image),
                ("from", &pin.tag),
                ("to", to.as_deref().unwrap_or(&pin.tag)),
                ("file", &rel(&lang_file)),
            ],
        ));
    }
    if cur_base == new_base
        && to_write.iter().any(|(tpl, ..)| {
            tpl.path.ends_with("/Dockerfile")
                || tpl.path == super::local::DEVCONTAINER_JSON
                || tpl.path.ends_with("/docker-compose.yml")
        })
    {
        remain.push(t("sgw.update.r_rebuild_files"));
    }
    println!();

    if cur_gw != new_gw {
        if docker.find_container(GATEWAY).is_ok() {
            let go = opts.yes || ask(&tf("sgw.update.ask_recreate", &[("version", &new_gw)]));
            // #741: the stack's own files, checked again: approved a moment ago, or asked
            let gate = super::approvals::Gate {
                docker,
                project,
                files: super::approvals::Files::Stack,
                approve: None,
                no_tty: opts.no_tty,
                cmd: "sgw recreate".to_string(),
                preapproved: approved_now.as_deref(),
                approve_config: opts.approve_config.as_deref(),
                config_changed: Default::default(),
                refused_volume: Default::default(),
            };
            let held = if go {
                match gate.before() {
                    Ok(super::approvals::Verdict::Go(h)) => Some(h),
                    Ok(super::approvals::Verdict::Stop(_)) => None,
                    Err(e) => {
                        eprintln!("{e:#}");
                        None
                    }
                }
            } else {
                None
            };
            if go && held.is_none() {
                remain.push(t("sgw.update.r_recreate"));
            } else if let Some(hash) = held {
                let both = super::docker::Sides::from_flags(false, false);
                let done = super::ops::recreate(docker, project, false, false, both);
                if gate.after(&hash, "sgw recreate") != 0 {
                    remain.push(t("sgw.update.r_verify"));
                }
                match done {
                    Ok(0) => {}
                    // #731: the gateway is up; a sidecar is not, and was named
                    Ok(_) => remain.push(t("sgw.update.r_sidecars")),
                    Err(e) => {
                        eprintln!("{e:#}");
                        remain.push(t("sgw.update.r_recreate"));
                    }
                }
            } else {
                remain.push(t("sgw.update.r_recreate"));
                remain.push(t("sgw.update.r_unlock"));
            }
        } else {
            remain.push(tf("sgw.update.r_gw_down", &[("version", &new_gw)]));
        }
    }
    if cur_base != new_base {
        remain.push(tf(
            "sgw.update.r_rebuild",
            &[("version", &base_tag(&new_base, debian))],
        ));
    }
    if !notes.trim().is_empty() {
        // #631: after this run the pins are the new version, so a plain --notes has nothing
        // between; --since names where the move started
        remain.push(tf("sgw.update.r_notes", &[("since", &cur_gw)]));
    }
    // #899: the gateway that runs keeps what it ran until restarted (a recreate above restarts it)
    if config_recorded && cur_gw == new_gw && docker.find_container(GATEWAY).is_ok() {
        remain.push(t("sgw.update.r_restart_config"));
    }
    if let Some(v) = &refused_volume {
        remain.push(tf("sgw.update.r_volume_refused", &[("volume", v)]));
    }
    if !up_to_date {
        remain.push(t("sgw.update.r_commit"));
    }
    remain.extend(owned_notes(root));
    println!("{}", t("sgw.update.remain"));
    if remain.is_empty() {
        println!("  {}", t("sgw.update.r_none"));
    } else {
        for r in &remain {
            println!("  - {r}");
        }
    }
    Ok(if refused_volume.is_some() { 1 } else { 0 })
}

fn print_owned(root: &Path) -> anyhow::Result<i32> {
    let owned = owned_notes(root);
    if owned.is_empty() {
        println!("{}", t("sgw.update.owned_none"));
    } else {
        println!("{}", t("sgw.update.owned_hdr"));
        for n in &owned {
            println!("  - {n}");
        }
    }
    Ok(0)
}

/// #741: the first directory between `root` and the file `rel` that is a link, if any: the
/// project is in the workspace, which dev can write, and a write under a linked directory lands
/// where dev pointed it on the host.
pub fn linked_dir(root: &Path, rel: &str) -> Option<String> {
    let mut at = root.to_path_buf();
    let parent = Path::new(rel).parent()?;
    for part in parent.components() {
        at.push(part);
        if std::fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
            return Some(at.strip_prefix(root).unwrap_or(&at).display().to_string());
        }
    }
    None
}

/// #741: stops, naming the directory, when one of `rels` under `root` is under a linked
/// directory (`linked_dir`). Called before the first write, so nothing is half written.
pub fn refuse_linked(root: &Path, rels: &[&str]) -> anyhow::Result<()> {
    match rels.iter().find_map(|r| linked_dir(root, r)) {
        Some(dir) => anyhow::bail!(tf("sgw.linked_dir", &[("dir", &dir)])),
        None => Ok(()),
    }
}

/// A temporary name beside the file, then a rename over it: atomic. The directory is in the
/// workspace, which dev can write: the temporary file is created new (a link dev left at its
/// name is removed, not written through), and the rename replaces a link at `path` rather
/// than writing where it points.
pub fn write_file(path: &Path, content: &[u8], executable: bool) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.new"));
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("remove {}", tmp.display()))
        }
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(if executable { 0o755 } else { 0o644 })
        .open(&tmp)
        .with_context(|| format!("write {}", tmp.display()))?;
    f.write_all(content)
        .with_context(|| format!("write {}", tmp.display()))?;
    drop(f);
    std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(())
}

/// #908: the plugins `plugins` (sgw.toml's, which dev can write) lists that this host has not
/// installed, said one a line, and asked whether to install them here. Yes: instance → what the
/// record will hold. No, or no one to ask: none, and the command that installs each.
fn plugins_to_install(
    root: &Path,
    plugins: &std::collections::BTreeMap<String, String>,
    gw: &str,
    no_tty: bool,
) -> std::collections::BTreeMap<String, String> {
    let pending = super::plugins::not_installed_here(root, plugins, gw);
    if pending.is_empty() {
        return std::collections::BTreeMap::new();
    }
    println!("{}", t("sgw.update.plugins_pending"));
    for p in &pending {
        println!(
            "  {}",
            tf(
                "sgw.update.plugins_line",
                &[
                    ("name", &p.instance),
                    ("kind", &p.kind),
                    ("spec", &super::approvals::escape(&p.spec)),
                ]
            )
        );
    }
    if !no_tty && ask(&t("sgw.update.ask_plugins")) {
        return pending
            .iter()
            .map(|p| (p.instance.clone(), p.recorded()))
            .collect();
    }
    let cmds: Vec<String> = pending.iter().map(|p| p.install_cmd()).collect();
    println!(
        "{}",
        tf(
            "sgw.update.plugins_not_installed",
            &[("cmds", &cmds.join("; "))]
        )
    );
    std::collections::BTreeMap::new()
}

pub fn ask(prompt: &str) -> bool {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return false;
    }
    print!("{prompt}");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// A link dev left at the file's name or at the temporary one is replaced, never written
    /// through.
    #[test]
    fn write_file_replaces_links_rather_than_following_them() {
        let d = tempfile::tempdir().unwrap();
        let outside = d.path().join("outside");
        let ws = d.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        let target = ws.join("compose.local.yml");
        std::os::unix::fs::symlink(&outside, &target).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join(".compose.local.yml.new")).unwrap();
        write_file(&target, b"x\n", false).unwrap();
        assert!(!outside.exists(), "written through a link");
        assert!(!std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "x\n");
    }

    #[test]
    fn a_line_diff_is_the_lines_dropped_and_added_in_order() {
        assert_eq!(
            line_diff("a\nb\nc\nd\n", "a\nx\nc\nd\ne\n"),
            strings(&["- b", "+ x", "+ e"])
        );
        assert!(line_diff("a\nb\n", "a\nb\n").is_empty());
        assert_eq!(line_diff("", "a\n"), strings(&["+ a"]));
        assert_eq!(line_diff("a\n", ""), strings(&["- a"]));
    }

    /// #480: a prerelease is wider than the old fixed column, and the Japanese headers are double
    /// width; every column still starts where its header does.
    #[test]
    fn the_version_table_is_as_wide_as_what_it_holds() {
        let row = |a: &str, b: &str, c: &str, d: &str| -> [String; 4] {
            [a.into(), b.into(), c.into(), d.into()]
        };
        let out = columns(&[
            row("", "いま", "最新", ""),
            row("gateway", "0.3.0-alpha.2", "0.3.0-alpha.2", "最新"),
            row("base", "0.2.9", "0.3.0-alpha.2", "更新あり"),
        ]);
        assert_eq!(
            out,
            "        いま          最新\n\
             gateway 0.3.0-alpha.2 0.3.0-alpha.2 最新\n\
             base    0.2.9         0.3.0-alpha.2 更新あり\n"
        );
        use crate::cli::operator::display_width;
        let lines: Vec<&str> = out.lines().collect();
        let col = |line: &str, needle: &str| display_width(&line[..line.find(needle).unwrap()]);
        assert_eq!(col(lines[0], "最新"), col(lines[2], "0.3.0-alpha.2"));
    }

    /// #630: a project moved to a 0.3 prerelease is read by this sgw, which has to say how to go
    /// back from there; and moving a pin leaves a longer tag that starts the same alone.
    #[test]
    fn a_prerelease_pin_is_read() {
        let compose = format!("services:\n  sekimore-gw:\n    image: {GW_IMAGE}:0.3.0-beta.1\n");
        assert_eq!(pinned_gateway(&compose).as_deref(), Some("0.3.0-beta.1"));
        let df = format!("FROM {BASE_IMAGE}:0.3.0-beta.1\n");
        assert_eq!(pinned_base(&df).as_deref(), Some("0.3.0-beta.1"));
        assert!(ver_lt("0.2.87", "0.3.0-beta.1") && ver_lt("0.3.0-beta.1", "0.3.0"));
        assert_eq!(
            retag("x:0.3.0-beta.1 x:0.3.0", "x", "0.3.0", "0.3.1"),
            "x:0.3.0-beta.1 x:0.3.1"
        );
    }

    /// #378: the language images a Dockerfile copies from, with literal tags only.
    #[test]
    fn a_dockerfile_s_language_images_are_found() {
        let df = "FROM ghcr.io/amakata/sgw-lang-php:8.3.26-1-bookworm AS php\nFROM --platform=linux/arm64 ghcr.io/amakata/sgw-lang-python:2.7.18-bookworm AS py\nFROM ghcr.io/amakata/sgw-lang-php:${PHP}-bookworm AS php2\nFROM ghcr.io/amakata/sgw-devcontainer-base:0.2.67\n# FROM ghcr.io/amakata/sgw-lang-node:22.21.1-1-bookworm\n";
        assert_eq!(
            lang_pins(df),
            vec![
                LangPin {
                    image: "ghcr.io/amakata/sgw-lang-php".into(),
                    tag: "8.3.26-1-bookworm".into()
                },
                LangPin {
                    image: "ghcr.io/amakata/sgw-lang-python".into(),
                    tag: "2.7.18-bookworm".into()
                },
            ]
        );
    }

    /// #378: within a tracked line, to its newest patch, keeping the tag's form; never across a
    /// line, never on an untracked one, never onto another distribution.
    #[test]
    fn a_language_tag_moves_within_its_tracked_line_only() {
        let tracked = vec![("php".to_string(), "8.3".to_string())];
        let tags = strings(&[
            "8.3.26-bookworm",
            "8.3.26-1-bookworm",
            "8.3.33-1-bookworm",
            "8.3.33-bookworm",
            "8.3.35-1-bookworm",
            "8.3.35-2-bookworm",
            "8.3.35-bookworm",
            "8.4.1-1-bookworm",
            "8.3.40-1-trixie",
            "latest",
        ]);
        let up = |pinned: &str| newer_lang_tag("php", pinned, &tags, &tracked);
        assert_eq!(
            up("8.3.26-1-bookworm").as_deref(),
            Some("8.3.35-2-bookworm")
        );
        assert_eq!(up("8.3.26-bookworm").as_deref(), Some("8.3.35-bookworm"));
        assert_eq!(up("8.3.35-2-bookworm"), None, "already the newest");
        assert_eq!(
            up("8.3.35-1-bookworm").as_deref(),
            Some("8.3.35-2-bookworm"),
            "a raised revision"
        );
        // not tracked: a legacy pin stays put
        assert_eq!(
            newer_lang_tag(
                "python",
                "2.7.18-1-bookworm",
                &strings(&["2.7.19-1-bookworm"]),
                &tracked
            ),
            None
        );
        assert_eq!(
            newer_lang_tag(
                "php",
                "8.2.1-1-bookworm",
                &strings(&["8.2.9-1-bookworm"]),
                &tracked
            ),
            None
        );
    }

    /// #378: what this sgw knows is tracked comes from the lang/versions.yml it was built with.
    #[test]
    fn the_tracked_lines_are_read_from_versions_yml() {
        assert_eq!(
            tracked_lines("track:\n  php: [\"8.3\"]\npin:\n  python:\n    \"2.7.18\": 1\n"),
            vec![("php".to_string(), "8.3".to_string())]
        );
        assert!(tracked_lines(LANG_VERSIONS).iter().any(|(l, _)| l == "php"));
        assert_eq!(tracked_lines("pin: {}\n"), vec![]);
    }

    #[test]
    fn the_pins_are_read_the_way_upgrade_sh_read_them() {
        let compose = "services:\n  sekimore-gw:\n    image: \"ghcr.io/amakata/sekimore-gw:0.2.46\"   # pinned\n";
        assert_eq!(pinned_gateway(compose).as_deref(), Some("0.2.46"));
        assert_eq!(
            pinned_gateway("    image: ghcr.io/amakata/sekimore-gw:latest\n"),
            None
        );
        assert_eq!(
            pinned_gateway("    image: ghcr.io/amakata/sekimore-gw@sha256:abc\n"),
            None
        );
        assert_eq!(
            pinned_base("FROM ghcr.io/amakata/sgw-devcontainer-base:0.2.46 AS dev\n").as_deref(),
            Some("0.2.46")
        );
        assert_eq!(
            pinned_base(
                "FROM --platform=linux/arm64 ghcr.io/amakata/sgw-devcontainer-base:0.2.9\n"
            )
            .as_deref(),
            Some("0.2.9")
        );
        assert_eq!(pinned_base("FROM python:3.13\n"), None);
    }

    #[test]
    fn retag_stops_where_the_version_ends() {
        let s = "a: ghcr.io/amakata/sekimore-gw:0.2.1\nb: ghcr.io/amakata/sekimore-gw:0.2.19 # keep\nc: \"ghcr.io/amakata/sekimore-gw:0.2.1\"\n";
        let out = retag(s, GW_IMAGE, "0.2.1", "0.2.10");
        assert_eq!(out, "a: ghcr.io/amakata/sekimore-gw:0.2.10\nb: ghcr.io/amakata/sekimore-gw:0.2.19 # keep\nc: \"ghcr.io/amakata/sekimore-gw:0.2.10\"\n");
    }

    #[test]
    fn versions_compare_numerically() {
        assert!(ver_lt("0.2.9", "0.2.10"));
        assert!(!ver_lt("0.2.10", "0.2.9"));
        assert!(!ver_lt("0.2.10", "0.2.10"));
        assert!(!ver_lt("latest", "0.2.10"));
        // `latest`, `0.2`, `sha256-…`, `0.2.11-rc1` are not versions
        let tags = [
            "0.2.1",
            "0.2.9",
            "0.2.10",
            "0.2",
            "latest",
            "0.2.11-rc1",
            "sha256-abc",
        ]
        .map(String::from);
        assert_eq!(
            newest_in_line(&tags, (0, 2), false).as_deref(),
            Some("0.2.10")
        );
        assert_eq!(
            newest_in_line(&tags, (0, 2), true).as_deref(),
            Some("0.2.11-rc1")
        );
        assert_eq!(newest_in_line(&[], (0, 2), false), None);
    }

    #[test]
    fn a_prerelease_sorts_below_its_release_and_by_semver() {
        let order = [
            "0.2.61",
            "0.3.0-alpha.1",
            "0.3.0-alpha.2",
            "0.3.0-alpha.10",
            "0.3.0-alpha.beta",
            "0.3.0-beta.1",
            "0.3.0-rc.1",
            "0.3.0",
            "0.3.1",
        ];
        for w in order.windows(2) {
            assert!(ver_lt(w[0], w[1]), "{} < {}", w[0], w[1]);
            assert!(!ver_lt(w[1], w[0]), "!({} < {})", w[1], w[0]);
        }
        assert!(!ver_lt("0.3.0-alpha.1", "0.3.0-alpha.1"));
        assert!(is_prerelease("0.3.0-alpha.1"));
        assert!(!is_prerelease("0.3.0"));
        // Not versions: an empty or odd identifier, a leading zero, build metadata, a short core
        for bad in [
            "0.3.0-",
            "0.3.0-alpha..1",
            "0.3.0-alpha.01",
            "0.3.0-al_pha",
            "0.3.0+build",
            "0.3-alpha.1",
            "00.3.0",
        ] {
            assert!(ver_key(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_release_sgw_is_not_offered_a_prerelease_and_a_prerelease_sgw_is() {
        let tags = [
            "0.2.61",
            "0.2.62",
            "0.3.0-alpha.1",
            "0.3.0-alpha.2",
            "0.2",
            "latest",
        ]
        .map(String::from);
        // #619: a line's prereleases count only with `pre`, and never for a newer line's notice
        assert_eq!(
            newest_in_line(&tags, (0, 2), false).as_deref(),
            Some("0.2.62")
        );
        assert_eq!(
            newest_in_line(&tags, (0, 3), true).as_deref(),
            Some("0.3.0-alpha.2")
        );
        assert_eq!(newest_in_line(&tags, (0, 3), false), None);
        assert_eq!(newer_line(&tags, (0, 2)), None);
        // Once 0.3.0 is out, it outranks every alpha
        let tags = ["0.3.0-alpha.2", "0.3.0", "0.3.0-rc.1"].map(String::from);
        assert_eq!(
            newest_in_line(&tags, (0, 3), true).as_deref(),
            Some("0.3.0")
        );
    }

    #[test]
    fn a_prerelease_pin_is_read_and_moved_whole() {
        let compose = "    image: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.1 # pinned\n";
        assert_eq!(pinned_gateway(compose).as_deref(), Some("0.3.0-alpha.1"));
        let dockerfile = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.1\n";
        assert_eq!(pinned_base(dockerfile).as_deref(), Some("0.3.0-alpha.1"));
        assert_eq!(
            retag(compose, GW_IMAGE, "0.3.0-alpha.1", "0.3.0-alpha.2"),
            "    image: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.2 # pinned\n"
        );
        // Moving 0.3.0 must not rewrite the release's prefix inside an alpha pin, nor alpha.1
        // inside alpha.10
        let s = "a: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.1\nb: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.10\n";
        assert_eq!(retag(s, GW_IMAGE, "0.3.0", "0.3.1"), s);
        assert_eq!(
            retag(s, GW_IMAGE, "0.3.0-alpha.1", "0.3.0"),
            "a: ghcr.io/amakata/sekimore-gw:0.3.0\nb: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.10\n"
        );
    }

    /// #507: the Debian is read off the end of a base tag, before the version, and nothing else is.
    #[test]
    fn a_base_tag_names_its_debian_and_the_plain_tag_none() {
        assert_eq!(split_debian("0.3.0"), ("0.3.0", None));
        assert_eq!(split_debian("0.3.0-trixie"), ("0.3.0", Some("trixie")));
        assert_eq!(split_debian("0.3.0-bookworm"), ("0.3.0", Some("bookworm")));
        assert_eq!(
            split_debian("0.3.0-alpha.5-trixie"),
            ("0.3.0-alpha.5", Some("trixie"))
        );
        assert_eq!(split_debian("0.3.0-alpha.5"), ("0.3.0-alpha.5", None));
        assert_eq!(split_debian("0.3.0-bullseye"), ("0.3.0-bullseye", None));
        let df = |tag: &str| format!("FROM ghcr.io/amakata/sgw-devcontainer-base:{tag} AS dev\n");
        assert_eq!(
            pinned_base_tag(&df("0.3.0-alpha.5-trixie")),
            Some(("0.3.0-alpha.5".to_string(), Some("trixie")))
        );
        assert_eq!(
            pinned_base_tag(&df("0.3.0-bookworm")),
            Some(("0.3.0".to_string(), Some("bookworm")))
        );
        assert_eq!(
            pinned_base_tag(&df("0.2.71")),
            Some(("0.2.71".to_string(), None))
        );
        assert_eq!(pinned_base(&df("0.3.1-trixie")).as_deref(), Some("0.3.1"));
        assert_eq!(base_tag("0.3.1", Some("trixie")), "0.3.1-trixie");
        assert_eq!(base_tag("0.3.1", None), "0.3.1");
        // the version compares as the version: 0.3.0-trixie is not a prerelease below 0.3.0
        assert!(!ver_lt(split_debian("0.3.0-trixie").0, "0.3.0"));
    }

    /// #507: moving a pin keeps its suffix; the plain tag stays plain.
    #[test]
    fn a_base_pin_moves_on_its_own_debian() {
        let df = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.5-trixie\nFROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.5 AS plain\n";
        assert_eq!(
            retag(
                df,
                BASE_IMAGE,
                &base_tag("0.3.0-alpha.5", Some("trixie")),
                &base_tag("0.3.0-alpha.6", Some("trixie"))
            ),
            "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.6-trixie\nFROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.5 AS plain\n"
        );
        assert_eq!(
            retag(df, BASE_IMAGE, "0.3.0-alpha.5", "0.3.0-alpha.6"),
            "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.5-trixie\nFROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.6 AS plain\n",
            "the plain pin moves, and the trixie one is not taken for it"
        );
    }

    /// #507: a file is compared without the Debian, so the template written for trixie reads as
    /// the template; the plain template is left as it is.
    #[test]
    fn the_recorded_form_takes_the_debian_off_and_nothing_else() {
        let tpl = templates::FILES
            .iter()
            .find(|t| t.path == ".devcontainer/Dockerfile")
            .unwrap()
            .content;
        assert_eq!(with_debian(tpl, None), tpl, "the plain tag is the template");
        let trixie = with_debian(tpl, Some("trixie"));
        assert!(trixie.contains(&format!("{BASE_IMAGE}:{VERSION}-trixie\n")));
        assert_eq!(without_debian(&trixie), tpl);
        assert_eq!(without_debian(&with_debian(tpl, Some("bookworm"))), tpl);
        assert!(matches!(without_debian(tpl), std::borrow::Cow::Borrowed(_)));
        // other tags, other images and an unknown suffix are left as they are
        let s = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.5\nFROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-bullseye\nFROM ghcr.io/amakata/sgw-lang-php:8.3.33-1-bookworm\n";
        assert_eq!(without_debian(s), s);
        assert_eq!(
            without_debian("x ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.5-bookworm y"),
            "x ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.5 y"
        );
    }

    #[test]
    fn the_sections_up_to_a_prerelease() {
        let upg = "## 0.2.62 last of 0.2\n## 0.3.0-alpha.1 first alpha\n## 0.3.0-alpha.2 second\n## 0.3.0 release\n";
        let heads = sections(
            upg,
            "0.2.61",
            "0.3.0-alpha.2",
            "0.2.61",
            "0.3.0-alpha.2",
            false,
        );
        assert_eq!(
            heads,
            "0.2.62 last of 0.2\n0.3.0-alpha.1 first alpha\n0.3.0-alpha.2 second\n"
        );
    }

    // ---- #619: a project stays on its line ----

    fn published() -> Vec<String> {
        strings(&[
            "0.2.85",
            "0.2.86",
            "0.2.87",
            "0.3.0",
            "0.3.1",
            "0.4.0-alpha.1",
            "0.2",
            "0.3",
            "latest",
        ])
    }

    /// The operator's case: a project on a release moves onto a prerelease of a newer line only
    /// when the prerelease is named; the line alone names it back; and from then on it is on a
    /// prerelease and is offered its line's newer ones. A line of prereleases is never noticed.
    #[test]
    fn a_prerelease_is_taken_only_when_named_and_then_followed() {
        let tags = strings(&["0.2.87", "0.3.0-alpha.10", "0.3.0-alpha.11"]);
        let p = plan("0.2.87", None, Ok(&tags), "0.2.87").unwrap();
        assert_eq!((p.role("0.2.87"), p.newer_line), (Role::Writes, None));
        let err = plan("0.2.87", Some(&To::Line((0, 3))), Ok(&tags), "0.2.87").unwrap_err();
        assert!(
            err.contains("no release yet") && err.contains("name it in full: --to 0.3.0-alpha.11"),
            "{err}"
        );
        let to = To::parse("0.3.0-alpha.11").unwrap();
        let p = plan("0.2.87", Some(&to), Ok(&tags), "0.2.87").unwrap();
        assert_eq!(p.role("0.2.87"), Role::First("0.3.0-alpha.11".into()));
        // on the prerelease: its line's newer prereleases, then the release
        let more = strings(&["0.3.0-alpha.11", "0.3.0-alpha.12"]);
        let p = plan("0.3.0-alpha.11", None, Ok(&more), "0.3.0-alpha.11").unwrap();
        assert_eq!(
            p.role("0.3.0-alpha.11"),
            Role::First("0.3.0-alpha.12".into())
        );
        let p = plan(
            "0.3.0-alpha.11",
            Some(&To::Line((0, 3))),
            Ok(&more),
            "0.3.0-alpha.11",
        )
        .unwrap();
        assert_eq!(p.want.as_deref(), Some("0.3.0-alpha.12"));
        let out = strings(&["0.3.0-alpha.12", "0.3.0", "0.4.0-alpha.1"]);
        let p = plan("0.3.0-alpha.12", None, Ok(&out), "0.3.0-alpha.12").unwrap();
        assert_eq!((p.want.as_deref(), p.newer_line), (Some("0.3.0"), None));
        // a project on a release of the line is not offered the next one's prereleases
        let p = plan(
            "0.3.0",
            None,
            Ok(&strings(&["0.3.0", "0.3.1-alpha.1"])),
            "0.3.0",
        )
        .unwrap();
        assert_eq!(p.role("0.3.0"), Role::Writes);
    }

    /// The first beta: `beta` sorts above every `alpha`, below `rc` and the release, and a project on
    /// alpha.11 is offered it, as a 0.2.87 sgw is told to move to it by name.
    #[test]
    fn a_beta_is_newer_than_the_alphas_and_is_followed() {
        let tags = strings(&["0.2.87", "0.3.0-alpha.10", "0.3.0-alpha.11", "0.3.0-beta.1"]);
        assert!(ver_lt("0.3.0-alpha.11", "0.3.0-beta.1"));
        assert!(ver_lt("0.3.0-beta.1", "0.3.0-beta.2"));
        assert!(ver_lt("0.3.0-beta.2", "0.3.0-beta.10"));
        assert!(ver_lt("0.3.0-beta.1", "0.3.0-rc.1"));
        assert!(ver_lt("0.3.0-rc.1", "0.3.0"));
        assert!(is_prerelease("0.3.0-beta.1"));
        assert_eq!(line_of("0.3.0-beta.1"), Some((0, 3)));
        // plain `sgw update` on alpha.11 (this sgw is alpha.11 too)
        let p = plan("0.3.0-alpha.11", None, Ok(&tags), "0.3.0-alpha.11").unwrap();
        assert_eq!(p.role("0.3.0-alpha.11"), Role::First("0.3.0-beta.1".into()));
        // `sgw update --to 0.3.0-beta.1` from a 0.2.87 project and sgw
        let to = To::parse("0.3.0-beta.1").unwrap();
        assert_eq!(to, To::Version("0.3.0-beta.1".into()));
        let p = plan("0.2.87", Some(&to), Ok(&tags), "0.2.87").unwrap();
        assert_eq!(p.role("0.2.87"), Role::First("0.3.0-beta.1".into()));
        // a release project is still not offered the beta; the line names the newest prerelease
        let p = plan("0.2.87", None, Ok(&tags), "0.2.87").unwrap();
        assert_eq!(p.role("0.2.87"), Role::Writes);
        let err = plan("0.2.87", Some(&To::Line((0, 3))), Ok(&tags), "0.2.87").unwrap_err();
        assert!(err.contains("name it in full: --to 0.3.0-beta.1"), "{err}");
        // the Debian suffix after a beta label
        assert_eq!(
            split_debian("0.3.0-beta.1-trixie"),
            ("0.3.0-beta.1", Some("trixie"))
        );
        assert_eq!(split_debian("0.3.0-beta.1"), ("0.3.0-beta.1", None));
    }

    /// 0.3.0 among the tags published when it was cut: what each project and `sgw` decides once
    /// the 0.3 line has its first release.
    #[test]
    fn the_first_release_of_a_line_is_taken_by_its_prereleases_and_offered_to_the_older_line() {
        let mut tags = strings(&["0.2", "0.3", "0", "latest", "0.2.86", "0.2.87", "0.2.88"]);
        tags.extend((1..=11).map(|n| format!("0.3.0-alpha.{n}")));
        tags.extend(strings(&["0.3.0-beta.1", "0.3.0-beta.2", "0.3.0"]));
        // a project on beta.2, its sgw beta.2: plain `sgw update` moves to the release
        let p = plan("0.3.0-beta.2", None, Ok(&tags), "0.3.0-beta.2").unwrap();
        assert_eq!(p.role("0.3.0-beta.2"), Role::First("0.3.0".into()));
        let p = plan("0.3.0-beta.2", None, Ok(&tags), "0.3.0").unwrap();
        assert_eq!((p.role("0.3.0"), p.newer_line), (Role::Writes, None));
        // a project on 0.3.0 is offered no prerelease, of its line or the next
        let mut later = tags.clone();
        later.extend(strings(&["0.3.1-beta.1", "0.4.0-alpha.1"]));
        let p = plan("0.3.0", None, Ok(&later), "0.3.0").unwrap();
        assert_eq!((p.role("0.3.0"), p.newer_line), (Role::Writes, None));
        // a 0.2.88 project stays on 0.2 and is told of 0.3.0
        let p = plan("0.2.88", None, Ok(&tags), "0.2.88").unwrap();
        assert_eq!(p.role("0.2.88"), Role::Writes);
        assert_eq!(p.newer_line.as_deref(), Some("0.3.0"));
        // `--to 0.3` now names the release, from the 0.2.88 sgw and the 0.2.87 one
        for sgw in ["0.2.88", "0.2.87"] {
            let p = plan("0.2.88", Some(&To::Line((0, 3))), Ok(&tags), sgw).unwrap();
            assert_eq!(p.role(sgw), Role::First("0.3.0".into()), "{sgw}");
        }
        // the 0.3.0 sgw it installs, run again with `--to 0.3`, writes
        let p = plan("0.2.88", Some(&To::Line((0, 3))), Ok(&tags), "0.3.0").unwrap();
        assert_eq!(p.role("0.3.0"), Role::Writes);
        // ... and without `--to` (installed by an sgw older than 0.2.87), writes nothing
        let p = plan("0.2.86", None, Ok(&tags), "0.3.0").unwrap();
        assert_eq!(p.role("0.3.0"), Role::Other(Some("0.2.88".into())));
        // `sgw self-update` without `--version`: a release stays on its line's releases, a
        // prerelease takes the release
        assert_eq!(
            newest_in_line(&later, (0, 3), false).as_deref(),
            Some("0.3.0")
        );
        assert_eq!(
            newest_in_line(&tags, (0, 3), true).as_deref(),
            Some("0.3.0")
        );
    }

    #[test]
    fn to_is_a_line_or_a_version_in_full() {
        assert_eq!(
            To::parse("0.3.0-alpha.11"),
            Some(To::Version("0.3.0-alpha.11".into()))
        );
        assert_eq!(To::parse("0.3"), Some(To::Line((0, 3))));
        assert_eq!(To::parse("v0.3"), Some(To::Line((0, 3))));
        assert_eq!(To::parse("0.3.1"), Some(To::Version("0.3.1".into())));
        assert_eq!(To::parse("v0.2.87"), Some(To::Version("0.2.87".into())));
        for bad in [
            "", "0", "0.", ".3", "0.3.", "0.x", "latest", "0.3.1.2", "+0.3",
        ] {
            assert_eq!(To::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_project_stays_on_its_line_and_a_newer_line_is_offered() {
        let tags = published();
        // an older sgw of the line: the newest of the line, installed first
        let p = plan("0.2.80", None, Ok(&tags), "0.2.86").unwrap();
        assert_eq!(p.line, (0, 2));
        assert_eq!(p.want.as_deref(), Some("0.2.87"));
        assert_eq!(p.newer_line.as_deref(), Some("0.3.1"));
        assert_eq!(p.role("0.2.86"), Role::First("0.2.87".into()));
        // the newest sgw of the line writes
        let p = plan("0.2.80", None, Ok(&tags), "0.2.87").unwrap();
        assert_eq!(p.role("0.2.87"), Role::Writes);
        // an unreleased build newer than the line's newest is the line's newest
        let p = plan("0.2.80", None, Ok(&tags), "0.2.88").unwrap();
        assert_eq!(p.role("0.2.88"), Role::Writes);
        // nothing newer: no notice
        let p = plan("0.3.0", None, Ok(&tags), "0.3.1").unwrap();
        assert_eq!((p.want.as_deref(), p.newer_line), (Some("0.3.1"), None));
    }

    /// The line is the project's, not the binary's: an sgw of a newer line does not move a
    /// project off its line, nor replace itself with an older sgw; an sgw of an older line is
    /// moved up to the project's.
    #[test]
    fn an_sgw_on_another_line_than_the_project() {
        let tags = published();
        let p = plan("0.2.86", None, Ok(&tags), "0.3.1").unwrap();
        assert_eq!(p.want.as_deref(), Some("0.2.87"));
        assert_eq!(p.role("0.3.1"), Role::Other(Some("0.2.87".into())));
        let p = plan("0.3.0", None, Ok(&tags), "0.2.87").unwrap();
        assert_eq!(p.role("0.2.87"), Role::First("0.3.1".into()));
        // the releases unread: this sgw's own version when it is on the line, nothing otherwise
        let p = plan("0.2.80", None, Err("HTTP 429"), "0.2.86").unwrap();
        assert_eq!(p.role("0.2.86"), Role::Writes);
        assert_eq!(p.newer_line, None);
        let p = plan("0.2.80", None, Err("HTTP 429"), "0.3.1").unwrap();
        assert_eq!(p.role("0.3.1"), Role::Other(None));
    }

    #[test]
    fn to_moves_up_a_line_and_never_down_one() {
        let tags = published();
        let p = plan("0.2.87", Some(&To::Line((0, 3))), Ok(&tags), "0.2.87").unwrap();
        assert_eq!(p.role("0.2.87"), Role::First("0.3.1".into()));
        assert!(!p.named);
        let p = plan(
            "0.2.87",
            Some(&To::Version("0.3.0".into())),
            Ok(&tags),
            "0.2.87",
        )
        .unwrap();
        assert_eq!(p.role("0.2.87"), Role::First("0.3.0".into()));
        assert!(p.named);
        // the same line as the project: as without --to
        let p = plan("0.2.80", Some(&To::Line((0, 2))), Ok(&tags), "0.2.87").unwrap();
        assert_eq!(p.role("0.2.87"), Role::Writes);
        // #630: down a line, refused before anything is installed, with the line or the version,
        // from a release or a prerelease, by the newer sgw or the older one: the way back instead
        for (project, to, sgw, example) in [
            ("0.3.1", To::Line((0, 2)), "0.3.1", "0.2.87"),
            ("0.3.1", To::Version("0.2.87".into()), "0.3.1", "0.2.87"),
            (
                "0.3.0-beta.1",
                To::Version("0.2.86".into()),
                "0.3.0-beta.1",
                "0.2.86",
            ),
            (
                "0.3.0-beta.1",
                To::Version("0.2.87".into()),
                "0.2.87",
                "0.2.87",
            ),
        ] {
            let err = plan(project, Some(&to), Ok(&tags), sgw).unwrap_err();
            assert!(
                err.contains("does not move a project down a line")
                    && err.contains(&format!("sgw self-update --version {example}"))
                    && err.contains("git switch")
                    && err.contains(&format!("blob/v{project}/UPGRADING")),
                "{err}"
            );
        }
        // with the releases unread, too
        assert!(
            plan("0.3.1", Some(&To::Line((0, 2))), Err("HTTP 503"), "0.3.1")
                .unwrap_err()
                .contains("sgw self-update --version 0.2.Z")
        );
        // down within the line, named, is still a move
        let p = plan(
            "0.3.1",
            Some(&To::Version("0.3.0".into())),
            Ok(&tags),
            "0.3.1",
        )
        .unwrap();
        assert_eq!(p.role("0.3.1"), Role::First("0.3.0".into()));
        // a version named in full is written by that sgw, below the pins too
        let p = plan(
            "0.2.87",
            Some(&To::Version("0.2.85".into())),
            Ok(&tags),
            "0.2.85",
        )
        .unwrap();
        assert_eq!(p.role("0.2.85"), Role::Writes);
        assert!(p.named);
        // not published, no such line, the list unread
        assert!(plan(
            "0.2.87",
            Some(&To::Version("0.3.2".into())),
            Ok(&tags),
            "0.2.87"
        )
        .unwrap_err()
        .contains("0.3.2"));
        assert!(plan("0.2.87", Some(&To::Line((0, 4))), Ok(&tags), "0.2.87")
            .unwrap_err()
            .contains("0.4"));
        assert!(
            plan("0.2.87", Some(&To::Line((0, 3))), Err("HTTP 503"), "0.2.87")
                .unwrap_err()
                .contains("HTTP 503")
        );
        // ... which a version this sgw is needs no list for
        let p = plan(
            "0.2.80",
            Some(&To::Version("0.2.87".into())),
            Err("x"),
            "0.2.87",
        )
        .unwrap();
        assert_eq!(p.role("0.2.87"), Role::Writes);
    }

    /// #631: the section of the move into a line, in either language, is crossed when the gateway
    /// moves into that line, and not within a line or back down.
    #[test]
    fn the_section_of_a_move_into_a_line_is_crossed_on_that_move() {
        let en = "## From 0.2 to 0.3\nsteps\n### What does not carry over from 0.2\ntable\n## 0.2.87 last\n## 0.3.0-alpha.1 first\n";
        let ja = "## 0.2 から 0.3 へ\n手順\n## 0.3.0-alpha.1 first\n";
        assert_eq!(
            sections(
                en,
                "0.2.86",
                "0.3.0-beta.1",
                "0.2.86",
                "0.3.0-beta.1",
                false
            ),
            "From 0.2 to 0.3\n0.2.87 last\n0.3.0-alpha.1 first\n"
        );
        let body = sections(en, "0.2.87", "0.3.1", "0.2.87", "0.3.1", true);
        assert!(body.starts_with("## From 0.2 to 0.3\nsteps\n### What does not carry over"));
        assert_eq!(
            sections(ja, "0.2.87", "0.3.0", "0.2.87", "0.3.0", false),
            "0.2 から 0.3 へ\n0.3.0-alpha.1 first\n"
        );
        for (from, to) in [
            ("0.3.0-alpha.1", "0.3.0-beta.1"),
            ("0.2.80", "0.2.87"),
            ("0.3.0", "0.2.87"),
        ] {
            assert!(
                !sections(en, from, to, from, to, false).contains("From"),
                "{from} → {to}"
            );
        }
        // a heading that only mentions lines in another shape is not one
        assert_eq!(into_line("Going back to 0.2"), None);
        assert_eq!(into_line("From 0.3 to 0.2"), None);
        assert_eq!(into_line("From 0.2 to 0.3"), Some((0, 3)));
    }

    #[test]
    fn the_sections_between_two_versions_and_no_others() {
        let upg = "# Upgrading\n## 0.2.1 old\nbody-0.2.1\n## 0.2.9 nine\nbody-0.2.9\n```bash\n## 0.2.9 not a heading\n```\n## 0.2.10 ten\nbody-0.2.10\n## 0.2.11 eleven\nbody-0.2.11\n## base 0.2.19 b19\n## base 0.2.20 b20\nbody-b20\n";
        let heads = sections(upg, "0.2.1", "0.2.10", "0.2.19", "0.2.20", false);
        assert_eq!(heads, "0.2.9 nine\n0.2.10 ten\nbase 0.2.20 b20\n");
        let body = sections(upg, "0.2.1", "0.2.10", "0.2.19", "0.2.20", true);
        assert!(
            body.contains("body-0.2.9")
                && body.contains("## 0.2.9 not a heading")
                && body.contains("body-b20")
        );
        assert!(
            !body.contains("body-0.2.1\n") && !body.contains("body-0.2.11"),
            "{body}"
        );
        assert_eq!(
            sections(upg, "0.2.10", "0.2.10", "0.2.20", "0.2.20", false),
            ""
        );
    }

    #[test]
    fn a_file_of_sgw_s_is_as_written_or_edited_whatever_its_pins() {
        use FileState::*;
        let v = VERSION;
        let want = format!("image: {GW_IMAGE}:{v}\nFROM {BASE_IMAGE}:{v}\nkeep: 1\n");
        let target = render(&want, "9.9.9", "9.9.9", Some("trixie"));
        assert_eq!(
            target,
            format!("image: {GW_IMAGE}:9.9.9\nFROM {BASE_IMAGE}:9.9.9-trixie\nkeep: 1\n")
        );
        assert_eq!(file_state(None, &target, &want, None, ""), Missing);
        assert_eq!(file_state(Some(&target), &target, &want, None, ""), Same);
        // this version's content on other pins (ahead of this sgw, behind it, on a Debian):
        // sgw's, with or without a record
        for pins in ["0.2.40", "10.0.0", "0.3.0-alpha.1"] {
            let cur =
                format!("image: {GW_IMAGE}:{pins}\nFROM {BASE_IMAGE}:{pins}-trixie\nkeep: 1\n");
            assert_eq!(
                file_state(Some(&cur), &target, &want, None, ""),
                Changes,
                "{pins}"
            );
        }
        // an older template, as the older sgw recorded it: its pins moved later (#645, #740)
        let old = format!("image: {GW_IMAGE}:0.3.0\nFROM {BASE_IMAGE}:0.3.0\nkeep: 0\n");
        let rec = sha256_hex(old.as_bytes());
        let moved = old.replace(":0.3.0", ":0.3.1");
        assert_eq!(
            file_state(Some(&old), &target, &want, Some(&rec), "0.3.0"),
            Changes
        );
        assert_eq!(
            file_state(Some(&moved), &target, &want, Some(&rec), "0.3.0"),
            Changes,
            "the pins moved since the record"
        );
        // edited: in more than the pins
        let mine = old.replace("keep: 0", "keep: mine");
        assert_eq!(
            file_state(Some(&mine), &target, &want, Some(&rec), "0.3.0"),
            Edited
        );
        assert_eq!(
            file_state(Some(&mine), &target, &want, None, ""),
            Edited,
            "no record"
        );
        // an older sgw recorded this version's sha for a file it left alone as edited
        let rec_new = sha256_hex(want.as_bytes());
        let edited = want.replace("keep: 1", "keep: mine");
        assert_eq!(
            file_state(Some(&edited), &target, &want, Some(&rec_new), v),
            Edited
        );
    }

    #[test]
    fn every_pin_moves_from_whatever_version_it_is_on() {
        let text = "image: ghcr.io/amakata/sekimore-gw:0.3.0\n\
                    image: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.11 # sidecar\n\
                    FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.2-trixie\n\
                    image: ghcr.io/amakata/sekimore-gw:${TAG}\n";
        assert_eq!(
            pins_of(text, GW_IMAGE),
            vec!["0.3.0".to_string(), "0.3.0-alpha.11".to_string()]
        );
        let (out, moved) = repin(text, "0.3.1", "0.3.1");
        assert_eq!(
            out,
            "image: ghcr.io/amakata/sekimore-gw:0.3.1\n\
             image: ghcr.io/amakata/sekimore-gw:0.3.1 # sidecar\n\
             FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.1-trixie\n\
             image: ghcr.io/amakata/sekimore-gw:${TAG}\n"
        );
        assert_eq!(moved.len(), 3);
        assert_eq!(repin(&out, "0.3.1", "0.3.1"), (out.clone(), vec![]));
    }

    /// #595: a built-in command sidecar the operator adds to docker-compose.relay.yml by hand
    /// moves with the gateway, as the forge sidecar does.
    /// #740: a tag is off the project's version unless it is that version, on any Debian.
    #[test]
    fn pins_off_the_version_are_read_off_both_images() {
        let text = "image: ghcr.io/amakata/sekimore-gw:0.3.2\n\
                    image: ghcr.io/amakata/sekimore-gw:0.3.1\n\
                    FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.2-trixie\n\
                    FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.2-beta.1-bookworm\n\
                    FROM ghcr.io/amakata/sgw-lang-ruby:3.3\n";
        assert_eq!(
            pins_off(text, "0.3.2"),
            strings(&["0.3.1", "0.3.2-beta.1-bookworm"])
        );
        assert!(pins_off("", "0.3.2").is_empty());
        // a prerelease version on another Debian is on it; the release of it is not
        let pre = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.2-beta.1-trixie\n\
                   image: ghcr.io/amakata/sekimore-gw:0.3.2-beta.1\n\
                   image: ghcr.io/amakata/sekimore-gw:0.3.2\n";
        assert_eq!(pins_off(pre, "0.3.2-beta.1"), strings(&["0.3.2"]));
    }

    #[test]
    fn a_hand_added_built_in_sidecar_follows_the_gateway() {
        let relay = "services:\n  sekimore-github:\n    image: ghcr.io/amakata/sekimore-gw:0.3.1\n  sekimore-redmine:\n    image: ghcr.io/amakata/sekimore-gw:0.3.1\n    entrypoint: [sekimore-relay, sidecar, redmine]\n";
        let (out, moved) = repin(relay, "0.3.2", "0.3.2");
        assert_eq!(out.matches("sekimore-gw:0.3.2").count(), 2, "{out}");
        assert!(!out.contains("0.3.1"), "{out}");
        assert_eq!(moved.len(), 1, "one tag, moved everywhere it is written");
        assert!(sidecar_pins_off(&out, "0.3.2").is_empty());
    }

    #[test]
    fn the_mise_layer_leaves_mise_toml_and_the_projects_tasks_stay() {
        let text = "# mine\n[task_config]\nincludes = [\".devcontainer/sgw/tasks.mise.toml\", \".devcontainer/sgw/gateway.mise.toml\"]\n\n[env]\nSGW = \"{{config_root}}/.devcontainer/sgw/sgw.sh\"\n\n[tasks.mine]\nrun = \"echo\"\n";
        let out = mise_without_sgw(text).unwrap();
        assert_eq!(
            out,
            "# mine\n[task_config]\n\n[env]\n\n[tasks.mine]\nrun = \"echo\"\n"
        );
        assert!(!mise_has_nothing_own(&out));
        assert!(mise_has_nothing_own("# only\n[task_config]\n\n[env]\n"));
        assert_eq!(mise_without_sgw("[tasks.mine]\nrun = \"echo\"\n"), None);
    }

    #[test]
    fn upgrading_is_embedded_in_both_languages() {
        assert!(upgrading("en").starts_with("<!-- reviewed-up-to:"));
        assert!(upgrading("ja").contains("更新"));
    }

    #[test]
    fn the_next_page_comes_out_of_the_link_header() {
        assert_eq!(
            next_link("</v2/amakata/x/tags/list?last=y&n=1000>; rel=\"next\"").as_deref(),
            Some("/v2/amakata/x/tags/list?last=y&n=1000")
        );
        assert_eq!(
            next_link("<https://other/x>; rel=\"prev\", </v2/x?last=1>; rel=\"next\"").as_deref(),
            Some("/v2/x?last=1")
        );
        assert_eq!(next_link(""), None);
    }

    #[test]
    fn owned_notes_name_what_the_project_files_lack() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join(".devcontainer/scripts")).unwrap();
        std::fs::write(
            root.join("mise.toml"),
            "[task_config]\nincludes = [\".devcontainer/sgw/tasks.mise.toml\"]\n",
        )
        .unwrap();
        std::fs::write(root.join(".devcontainer/scripts/sgw.sh"), "").unwrap();
        // #741: an older sgw's .sgw-new beside a file, which nothing reads now
        std::fs::write(root.join(".devcontainer/Dockerfile.sgw-new"), "").unwrap();
        let notes = owned_notes(root);
        assert_eq!(notes.len(), 2, "{notes:?}");
        // the wording is the locale's; the path is in both
        assert!(notes[0].contains(".devcontainer/sgw/"), "{}", notes[0]);
        assert!(
            notes[1].contains(".devcontainer/scripts/sgw.sh .devcontainer/Dockerfile.sgw-new"),
            "{}",
            notes[1]
        );
        // the template's own files need nothing
        let tmp = tempfile::tempdir().unwrap();
        templates::write(tmp.path(), "app", false, None, false).unwrap();
        assert!(owned_notes(tmp.path()).is_empty());
        // a mise.toml whose comments still mention .devcontainer/sgw/ (the old template's
        // header) after the migration took the includes out: nothing to say
        std::fs::write(
            tmp.path().join("mise.toml"),
            "# The tasks come from .devcontainer/sgw/tasks.mise.toml\n[task_config]\n# .devcontainer/sgw/ is empty: `bash .devcontainer/sgw/upgrade.sh --sync` fills it.\n\n[tasks.mine]\nrun = \"echo\"\n",
        )
        .unwrap();
        assert!(
            owned_notes(tmp.path()).is_empty(),
            "{:?}",
            owned_notes(tmp.path())
        );
    }
}
