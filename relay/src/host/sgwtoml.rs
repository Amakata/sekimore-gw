//! `sgw.toml`: the project's version, and what `sgw init` and `sgw update` last wrote to it.
//! The project's, committed with the rest.
//!
//! #740: `[sekimore] version` is the one pin of a project: the gateway's and the sidecars' image
//! tags, the base image's `FROM` tag and the `sgw` the project is updated with are that version.
//! The tags in `.devcontainer/` are written from it by `sgw update --apply` (literal tags, so
//! Dev Containers and plain `docker compose` read them without sgw); `sgw check`, `recreate` and
//! `verify` say when a file pins anything else. `[plugins]` is kept for `sgw plugin` (#743): a
//! plugin's name and version, carried over as it is. `[files]` holds the sha256 of each
//! template file as written, so `update` can tell a file the project edited from one a new
//! version changes; `template` is the version whose template those shas are of.
//!
//! A file from before #740 has a top-level `version` and no `[sekimore]`: it is both the
//! project's version and the template's, and `pinned` is false. Such a project keeps working as
//! before; `sgw update --apply` writes the new shape.
//!
//! #507: the sha is of the file with the Debian suffix taken off the base pin
//! (`update::without_debian`): a project on `<version>-trixie` records what a project on the plain
//! tag does, and its choice of Debian is not an edit.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

pub const NAME: &str = "sgw.toml";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SgwToml {
    /// the project's version: `[sekimore] version`, or the top-level `version` of a file from
    /// before #740
    pub version: String,
    /// the version whose template `files` records; the project's version when not written apart
    pub template: String,
    /// `[sekimore] version` was there (#740): the version is the source of the files' pins
    pub pinned: bool,
    /// `[plugins]`: plugin name → version (#743), kept as read
    pub plugins: BTreeMap<String, String>,
    /// template path → sha256 of the content sgw wrote
    pub files: BTreeMap<String, String>,
    /// #741 `[local]`: the project's file → sha256 of it when sgw last generated from it
    /// (`local::NONE` when it was not there); None when the table is not in the file
    pub local: Option<BTreeMap<String, String>>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// `line` up to its first `#` outside quotes: a TOML comment, however it is spaced.
fn without_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, '#') => return &line[..i],
            _ => {}
        }
    }
    line
}

impl SgwToml {
    /// The shapes this file has: `template = "…"` and the legacy `version = "…"` at the top,
    /// `version = "…"` under `[sekimore]`, `name = "version"` under `[plugins]` and
    /// `"path" = "sha"` under `[files]`. Anything else is skipped, so a hand edit cannot make
    /// parsing fail.
    pub fn parse(text: &str) -> SgwToml {
        let mut t = SgwToml::default();
        let mut legacy = String::new();
        let mut section = String::new();
        for line in text.lines() {
            let line = without_comment(line).trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[') {
                section = name.trim_end_matches(']').trim().to_string();
                if section == "local" {
                    t.local.get_or_insert_with(BTreeMap::new);
                }
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim().trim_matches(['"', '\'']);
            let v = v.trim().trim_matches(['"', '\'']);
            match (section.as_str(), k) {
                ("", "version") => legacy = v.to_string(),
                ("", "template") => t.template = v.to_string(),
                ("sekimore", "version") => {
                    t.version = v.to_string();
                    t.pinned = true;
                }
                ("plugins", _) => {
                    t.plugins.insert(k.to_string(), v.to_string());
                }
                ("files", _) => {
                    t.files.insert(k.to_string(), v.to_string());
                }
                ("local", _) => {
                    t.local
                        .get_or_insert_with(BTreeMap::new)
                        .insert(k.to_string(), v.to_string());
                }
                _ => {}
            }
        }
        if !t.pinned {
            t.version = legacy.clone();
        }
        if t.template.is_empty() {
            t.template = if legacy.is_empty() {
                t.version.clone()
            } else {
                legacy
            };
        }
        t
    }

    /// Always the #740 shape. An sgw from before #740 reads `[sekimore] version` as its
    /// `version` (it took that key from any section but `[files]`) and skips the rest.
    pub fn render(&self) -> String {
        let mut s = String::from(
            "# The project's version (#740): the gateway, the sidecars, the base image and sgw are all\n\
             # [sekimore] version. Change it here or with `sgw update --to X.Y.Z`; the tags in\n\
             # .devcontainer/ follow on `sgw update --apply`. No comment on the version line: an older\n\
             # sgw reads the line whole. The rest is sgw's record: do not edit it.\n",
        );
        s.push_str(&format!("template = \"{}\"\n\n", self.template));
        s.push_str(&format!("[sekimore]\nversion = \"{}\"\n\n", self.version));
        s.push_str("[plugins]\n");
        for (name, v) in &self.plugins {
            s.push_str(&format!("\"{name}\" = \"{v}\"\n"));
        }
        s.push_str("\n[files]\n");
        for (p, sha) in &self.files {
            s.push_str(&format!("\"{p}\" = \"{sha}\"\n"));
        }
        // #741: no key named `version` here: an older sgw reads that from any table but [files]
        if let Some(local) = &self.local {
            s.push_str("\n[local]\n");
            for (p, sha) in local {
                s.push_str(&format!("\"{p}\" = \"{sha}\"\n"));
            }
        }
        s
    }

    /// The template of this binary, as `init` writes it.
    pub fn of_template() -> SgwToml {
        let v = env!("CARGO_PKG_VERSION").to_string();
        SgwToml {
            version: v.clone(),
            template: v,
            pinned: true,
            plugins: BTreeMap::new(),
            files: super::templates::FILES
                .iter()
                .map(|t| (t.path.to_string(), sha256_hex(t.content.as_bytes())))
                .collect(),
            local: Some(BTreeMap::from([(
                super::local::DEVCONTAINER_LOCAL.to_string(),
                super::local::NONE.to_string(),
            )])),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_round_trips_and_skips_what_it_does_not_know() {
        let mut t = SgwToml {
            version: "0.3.3".into(),
            template: "0.3.2".into(),
            pinned: true,
            ..SgwToml::default()
        };
        t.plugins.insert("jira".into(), "0.1.0".into());
        t.files
            .insert(".devcontainer/Dockerfile".into(), "aa".into());
        t.files
            .insert(".devcontainer/config/config.yml".into(), "bb".into());
        t.local = Some(BTreeMap::from([(
            ".devcontainer/devcontainer.local.json".to_string(),
            "cc".to_string(),
        )]));
        let text = t.render();
        assert!(text.starts_with("# The project's version (#740)"));
        assert_eq!(SgwToml::parse(&text), t);
        for v in [
            "version = \"0.3.3\"# by hand",
            "version = '0.3.3'\t# by hand",
            "version=\"0.3.3\"",
        ] {
            let p = SgwToml::parse(&format!("[sekimore]\n{v}\n"));
            assert_eq!(p.version, "0.3.3", "{v}");
        }
        let hand = "[sekimore]\nversion = \"0.3.3\" # moved by hand\nnote = 1\n[files]\n\".devcontainer/Dockerfile\" = \"aa\"\n[other]\n\"x\" = \"y\"\nversion = \"9.9.9\"\n";
        let p = SgwToml::parse(hand);
        assert_eq!((p.version.as_str(), p.pinned), ("0.3.3", true));
        assert_eq!(p.template, "0.3.3");
        assert_eq!(p.files.len(), 1);
        assert_eq!(SgwToml::parse(""), SgwToml::default());
    }

    /// A file from before #740: its one version is the project's and the template's, unpinned.
    #[test]
    fn a_file_from_before_the_pin_reads_as_it_did() {
        let old = "# Written by sgw init and sgw update\nversion = \"0.2.52\"\n\n[files]\n\".devcontainer/Dockerfile\" = \"aa\"\n";
        let p = SgwToml::parse(old);
        assert_eq!(p.version, "0.2.52");
        assert_eq!(p.template, "0.2.52");
        assert!(!p.pinned);
        assert!(p.plugins.is_empty());
        assert_eq!(p.files.len(), 1);
    }

    /// What an sgw from before #740 reads off the new shape: it took `version` from any section
    /// but `[files]`, the last one winning, and so reads the project's version.
    #[test]
    fn an_older_sgw_reads_the_pin_as_its_version() {
        let mut t = SgwToml::of_template();
        t.version = "0.3.9".into();
        t.plugins.insert("confluence".into(), "0.2.0".into());
        let mut old_version = String::new();
        let mut in_files = false;
        for line in t.render().lines() {
            let line = line.trim();
            if line.starts_with('[') {
                in_files = line == "[files]";
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if !in_files && k.trim().trim_matches('"') == "version" {
                    old_version = v.trim().trim_matches('"').to_string();
                }
            }
        }
        assert_eq!(old_version, "0.3.9");
    }

    #[test]
    fn the_template_of_this_binary_is_every_template_file() {
        let t = SgwToml::of_template();
        assert_eq!(t.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(t.template, env!("CARGO_PKG_VERSION"));
        assert!(t.pinned);
        assert_eq!(t.files.len(), super::super::templates::FILES.len());
        assert!(t.files.contains_key(".devcontainer/docker-compose.yml"));
    }
}
