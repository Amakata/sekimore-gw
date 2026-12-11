//! What a project receives on the 0.3 line keeps what the 0.2 line gives it (#629).
//!
//! 0.3.0 is the 0.2-compatible version: a project moved from the newest 0.2 must lose nothing. The
//! files it receives are the template `sgw init` / `sgw update` write and the base image its
//! Dockerfile builds on. Both lines change them, and `next` takes `main`'s by merging; a conflict
//! resolved as "next's version wins" silently dropped 0.2.73's Rust toolchain and the scoped
//! attestation switch from the 0.3 template, which nobody saw until a project lost them.
//!
//! So `tools/tests/fixtures/line-0.2.txt` holds those files as the newest merged 0.2 release has
//! them (the `line-snapshot` tool writes it), and the test fails on every line of it that the files
//! on this branch no longer have, unless [`DELIBERATE`] lists that line with the reason 0.3 drops
//! it. Lines are compared in order (a longest common subsequence), after:
//!
//! - the version pins (`sekimore-gw:<v>`, `sgw-devcontainer-base:<v>`) are made one placeholder,
//!   since every release moves them;
//! - each line is trimmed, and a line with no letter or digit (blank, `#`, `# ----`) is left out:
//!   losing one loses nothing.
//!
//! Added lines are never a failure: the 0.3 line may give a project more.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

/// The snapshot of the 0.2 line, relative to the repository root.
pub const SNAPSHOT: &str = "tools/tests/fixtures/line-0.2.txt";

/// What the snapshot covers: the paths under these, as `git ls-tree` names them. The template is
/// every file `sgw init` writes; base/Dockerfile and base/scripts/ are what the base image puts in
/// every project's container.
pub const COVERED: [&str; 3] = [
    "relay/templates/devcontainer/",
    "base/Dockerfile",
    "base/scripts/",
];

/// The changelog whose newest `## 0.2.N` heading names the 0.2 release last merged into this
/// branch: a merge of `main` brings that section, and the snapshot has to move with it.
pub const CHANGELOG: &str = "CHANGELOG.md";

const HEADER: &str = "# sgw line snapshot: ";
const FILE_MARK: &str = "===== file: ";

/// A line of the 0.2 line that 0.3 drops on purpose. `lines` are compared trimmed, after the pins
/// are replaced; an empty `lines` ([`WHOLE_FILE`]) means the file itself is gone.
pub struct Deliberate {
    pub path: &'static str,
    pub why: &'static str,
    pub lines: &'static [&'static str],
}

/// `lines` for a file 0.3 removes as a whole.
pub const WHOLE_FILE: &[&str] = &[];

/// Every difference 0.3 keeps from the 0.2 line on purpose. Before adding an entry, take the 0.2
/// change instead if 0.3 has no reason of its own to differ: a project moved from 0.2 would lose
/// it. Each entry names the reason, so a reviewer can tell a decision from a conflict resolved the
/// easy way.
pub const DELIBERATE: &[Deliberate] = &[
    // ---- base/Dockerfile ----
    Deliberate {
        path: "base/Dockerfile",
        why: "#507: one Dockerfile builds bookworm and trixie; ARG DEBIAN picks the upstream image, \
              and the apt list names dnsutils through a variable (bind9-dnsutils on trixie). \
              bookworm images hold what they held",
        lines: &[
            "#   - mcr.microsoft.com/devcontainers/base:bookworm  (provides vscode user uid=1000, git, sudo, etc.)",
            "FROM mcr.microsoft.com/devcontainers/base:bookworm",
            "RUN apt-get update && apt-get install -y --no-install-recommends \\",
            "dnsutils \\",
        ],
    },
    Deliberate {
        path: "base/Dockerfile",
        why: "#377: /usr/local/share stays root's, so nothing a project installs there is the \
              agent's to change; UPGRADING's \"What does not carry over from 0.2\" lists it",
        lines: &[
            "# Ensure default vscode user has access to /usr/local/share",
            "RUN chown -R ${USERNAME}:${USERNAME} /usr/local/share",
            "# ~/.local/share/mise/installs (the mise-store volume), and wins for the same version. Not under",
            "# /usr/local/share: that is handed to the user below, and mise refuses a system directory a user",
            "# owns. Only an environment variable sets it.",
        ],
    },
    Deliberate {
        path: "base/Dockerfile",
        why: "#377: 0.3 drops the installs-default staging (a copy in the mise-store volume would \
              win over a newer image); the template has not used it since 0.2.73 (#444), and \
              UPGRADING lists it",
        lines: &[
            "# The older way still works: install into ~/.local/share/mise/installs (the user's data",
            "# directory) and stage a copy at ~/.local/share/mise/installs-default",
            "# so a devcontainer that mounts an empty volume there can restore via:",
            "#   rsync -a --ignore-existing \\",
            "#     ~/.local/share/mise/installs-default/ \\",
            "#     ~/.local/share/mise/installs/",
            "#   mise reshim",
        ],
    },
    // ---- base/scripts ----
    Deliberate {
        path: "base/scripts/check-upgrading.py",
        why: "#571: no Python in the repository; tools/tests/upgrading.rs is the same check",
        lines: WHOLE_FILE,
    },
    Deliberate {
        path: "base/scripts/sgw-post-start",
        why: "#377: /usr/local/share is root's, so post-start no longer hands it to the user",
        lines: &[
            "for d in ${SGW_OWNED_DIRS:-\"$HOME/.claude\" \"$HOME/.local/share/mise\" \"$HOME/.local/share/mise/installs\" /commandhistory /pnpm-store /usr/local/share}; do",
        ],
    },
    // ---- the template ----
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/config/config.sample.yml",
        why: "0.3.0-alpha.8: the gateway has no Python; `sgw gw reload-follow` / `reload-freeze` \
              are the same commands",
        lines: &[
            "#   docker compose exec sekimore-gw python -m src.maint reload-follow 30m",
            "#   docker compose exec sekimore-gw python -m src.maint reload-freeze   # before starting an agent",
        ],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/docker-compose.yml",
        why: "#750: the Web UI answers without authentication, so the host publishes it on its \
              loopback only (\"127.0.0.1:8080:8080\"); `sgw verify` warns on a project that \
              still publishes it on every interface",
        lines: &["- \"8080:8080\""],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/Dockerfile",
        why: "#741: sgw rewrites its Dockerfile on every update, so the comments that said to \
              edit it say where the change goes instead (a build arg in compose.local.yml, or a \
              Dockerfile.local)",
        lines: &[
            "# sgw-sample devcontainer image",
            "# Builds on sgw-devcontainer-base. Only project-specific extras go here.",
            "# Base tools (zsh, mise, aws-cli, docker, sekimore agent-setup script, ...)",
            "# are already baked in.",
            "# out and should be uncommented together with the PHP install lines below.",
            "# Uncomment the following lines to enable PHP build deps:",
            "# Adjust versions to taste (x.y.z, not `latest`), or remove the ones you don't need.",
            "# Uncomment to enable it (also uncomment the PHP build deps above):",
            "# Uncomment to enable PHP (and add php@${PHP_VERSION} to `mise use -g` below):",
            "# rustup on RUSTUP_HOME. Change it here and rebuild. cargo's registry and build cache stay in",
            "# the user's ~/.cargo.",
        ],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/docker-compose.relay.yml",
        why: "#741: devcontainer.json is sgw's and its dockerComposeFile is protected, so the \
              overlay stays listed; without the relay, config.yml alone changes",
        lines: &[
            "# List it after docker-compose.yml in devcontainer.json's dockerComposeFile.",
            "# Without the relay, drop it from there and delete domain_handlers: / relay: from",
            "# config/config.yml.",
        ],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/docker-compose.relay.yml",
        why: "#756, #858: dev on 0.3 never generates a signing key; without relay.signing_key its \
              commits are not signed, and the comment says so",
        lines: &[
            "#       - Without relay.signing_key, this volume goes unused (dev generates a key as before).",
        ],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/devcontainer.json",
        why: "#741: the project's own compose settings, compose.local.yml, are listed after \
              sgw's two files",
        lines: &["\"dockerComposeFile\": [\"docker-compose.yml\", \"docker-compose.relay.yml\"],"],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/scripts/post-create.sh",
        why: "#377: 0.3 drops the installs-default restore (0.2.87's comment says so); only a \
              Dockerfile from before 0.2.73's template stages a copy, and UPGRADING's \"What does \
              not carry over from 0.2\" tells it to move to /opt/mise",
        lines: &[
            "# Restore mise installs from an image-staged copy: only for an image that still",
            "# stages one. The template's Dockerfile installs its languages into /opt/mise,",
            "# which the mise-store volume does not hide, and stages nothing, so this is",
            "# skipped (#444).",
            "# Why it stays: `sgw update` replaces this file, an unedited one, while a",
            "# Dockerfile the project edited keeps staging ~/.local/share/mise/installs-default",
            "# (the older way, docs/languages.md). docker-compose mounts the mise-store volume",
            "# onto ~/.local/share/mise/installs, which hides what such an image installed",
            "# there; on the first start the volume is empty, and this copies the staged copy",
            "# back. Later starts find it filled and rsync is a no-op. 0.3 drops it.",
            "if [ -d \"$HOME/.local/share/mise/installs-default\" ]; then",
            "echo \"Restoring mise installs from installs-default...\"",
            "mkdir -p \"$HOME/.local/share/mise/installs\"",
            "rsync -a --ignore-existing \\",
            "\"$HOME/.local/share/mise/installs-default/\" \\",
            "\"$HOME/.local/share/mise/installs/\"",
            "fi",
        ],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/.env.sample",
        why: "#776: the sample's DEVCONTAINER_ID named every project sgw-sample, so their volumes \
              collided; `sgw init` writes the project's own name into .env instead",
        lines: &[
            "# Replace with a name of this project's own. Volumes are keyed by it.",
            "DEVCONTAINER_ID=sgw-sample",
        ],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/docker-compose.yml",
        why: "#776: an empty DEVCONTAINER_ID named every such project's volumes alike \
              (gateway-data-); compose now stops on it",
        lines: &["name: gateway-data-${DEVCONTAINER_ID}"],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/config/config.sample.yml",
        why: "#776: `sgw init` writes the project's name into config.yml; the line says so, and \
              the header names no project",
        lines: &["# Sample Configuration for sgw-sample", "name: sgw-sample"],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/devcontainer.json",
        why: "#776: sgw's devcontainer.json names no project; a project names its container in \
              devcontainer.local.json",
        lines: &["\"name\": \"sgw-sample | Secure Dev Environment\","],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/scripts/post-create.sh",
        why: "#776: sgw's files name no project",
        lines: &["echo \"=== sgw-sample devcontainer post-create ===\""],
    },
    Deliberate {
        path: "relay/templates/devcontainer/.devcontainer/zsh-config/rc.d/99-splash.zsh",
        why: "#776: the template's files name no project",
        lines: &["echo \"║     sgw-sample Dev Environment          ║\""],
    },
];

static PIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(sekimore-gw|sgw-devcontainer-base):\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?")
        .expect("regex")
});
static CHANGELOG_02: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^## 0\.2\.(\d+)\b").expect("regex"));

/// The snapshot: the release it was taken from, and each file's path and text.
#[derive(Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub version: String,
    pub files: Vec<(String, String)>,
}

/// Whether `path` is one the snapshot covers.
pub fn covered(path: &str) -> bool {
    COVERED
        .iter()
        .any(|c| path == *c || (c.ends_with('/') && path.starts_with(c)))
}

/// Writes a snapshot of `files` taken from release `version` (`0.2.87`).
pub fn render(version: &str, files: &[(String, String)]) -> String {
    let mut out = format!(
        "{HEADER}{version}\n# Written by `cargo run -q --bin line-snapshot -- <tag>` in tools/; do not edit by hand (#629)\n"
    );
    for (path, text) in files {
        out.push_str(FILE_MARK);
        out.push_str(path);
        out.push('\n');
        out.push_str(text);
        if !text.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Reads what [`render`] wrote.
pub fn parse(text: &str) -> Result<Snapshot, String> {
    let mut lines = text.split_inclusive('\n');
    let version = lines
        .next()
        .and_then(|l| l.trim_end().strip_prefix(HEADER))
        .ok_or_else(|| format!("{SNAPSHOT}: the first line must be `{HEADER}<version>`"))?
        .to_string();
    let mut files: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some(path) = line.strip_prefix(FILE_MARK) {
            files.push((path.trim_end().to_string(), String::new()));
        } else if let Some((_, text)) = files.last_mut() {
            text.push_str(line);
        } else if !line.starts_with('#') {
            return Err(format!(
                "{SNAPSHOT}: text before the first `{FILE_MARK}` line"
            ));
        }
    }
    Ok(Snapshot { version, files })
}

/// A line as it is compared: pins made one placeholder, trimmed. None for a line with no letter or
/// digit.
pub fn normalize(line: &str) -> Option<String> {
    let t = line.trim();
    if !t.chars().any(char::is_alphanumeric) {
        return None;
    }
    Some(PIN.replace_all(t, "${1}:<version>").into_owned())
}

fn normalized(text: &str) -> Vec<String> {
    text.lines().filter_map(normalize).collect()
}

/// The lines of `old` that `new` does not keep, in order: those outside a longest common
/// subsequence of the two, compared as [`normalize`] makes them.
pub fn lost(old: &str, new: &str) -> Vec<String> {
    let a = normalized(old);
    let b = normalized(new);
    // lcs[i][j]: the longest common subsequence of a[i..] and b[j..]
    let mut lcs = vec![vec![0u32; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < a.len() {
        if j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < b.len() && lcs[i][j + 1] >= lcs[i + 1][j] {
            j += 1;
        } else {
            out.push(a[i].clone());
            i += 1;
        }
    }
    out
}

/// What the files of this branch (`read`: a covered path to its text, None when it is gone) lose
/// against `snapshot`, less what `deliberate` excuses; then the entries of `deliberate` that
/// excuse nothing, which would otherwise stay as a blanket permission.
pub fn problems(
    snapshot: &Snapshot,
    read: impl Fn(&str) -> Option<String>,
    deliberate: &[Deliberate],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut used: BTreeSet<(usize, usize)> = BTreeSet::new();
    let excuse = |path: &str, line: Option<&str>, used: &mut BTreeSet<(usize, usize)>| {
        for (e, d) in deliberate.iter().enumerate() {
            if d.path != path {
                continue;
            }
            match line {
                None if d.lines.is_empty() => {
                    used.insert((e, 0));
                    return true;
                }
                Some(l) => {
                    if let Some(k) = d
                        .lines
                        .iter()
                        .position(|x| normalize(x).as_deref() == Some(l))
                    {
                        used.insert((e, k));
                        return true;
                    }
                }
                None => {}
            }
        }
        false
    };
    for (path, old) in &snapshot.files {
        match read(path) {
            None => {
                if !excuse(path, None, &mut used) {
                    out.push(format!(
                        "{path}: the 0.2 line has this file and this branch does not"
                    ));
                }
            }
            Some(new) => {
                for l in lost(old, &new) {
                    if !excuse(path, Some(&l), &mut used) {
                        out.push(format!("{path}: lost from {}: {l}", snapshot.version));
                    }
                }
            }
        }
    }
    for (e, d) in deliberate.iter().enumerate() {
        let n = d.lines.len().max(1);
        for k in 0..n {
            if !used.contains(&(e, k)) {
                let what = d.lines.get(k).copied().unwrap_or("<the whole file>");
                out.push(format!(
                    "DELIBERATE entry for {} excuses nothing (the line is kept, or the snapshot no longer has it): {what}",
                    d.path
                ));
            }
        }
    }
    out
}

/// The pins inside the snapshot that are not its own version: it was not taken whole from one
/// release.
pub fn foreign_pins(snapshot: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    for (path, text) in &snapshot.files {
        for l in text.lines() {
            for m in PIN.find_iter(l) {
                let v = m.as_str().rsplit(':').next().unwrap_or("");
                if v != snapshot.version {
                    out.push(format!("{path}: {}", m.as_str()));
                }
            }
        }
    }
    out
}

/// The newest `## 0.2.N` heading of the changelog: the 0.2 release last merged into this branch.
pub fn newest_02(changelog: &str) -> Option<String> {
    CHANGELOG_02
        .captures_iter(changelog)
        .filter_map(|c| c[1].parse::<u32>().ok())
        .max()
        .map(|n| format!("0.2.{n}"))
}
