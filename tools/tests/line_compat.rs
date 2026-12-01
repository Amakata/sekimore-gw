//! The files a project receives on this line keep what the newest merged 0.2 release gives it
//! (#629): the rule on the repository, then on inputs broken on purpose.
//!
//! When it fails after a merge of `main` into `next`: take the 0.2 change into the 0.3 file. Only
//! when 0.3 has a reason of its own to differ, add the line to `DELIBERATE` in
//! tools/src/checks/line_compat.rs, with that reason. When it says the snapshot is older than the
//! changelog: `cargo run -q --bin line-snapshot -- v0.2.N > tests/fixtures/line-0.2.txt`.

use sekimore_tools::checks::line_compat::{
    covered, foreign_pins, lost, newest_02, normalize, parse, problems, render, Deliberate,
    Snapshot, CHANGELOG, DELIBERATE, SNAPSHOT, WHOLE_FILE,
};
use sekimore_tools::repo_root;

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn snapshot() -> Snapshot {
    parse(&read(SNAPSHOT)).unwrap()
}

#[test]
fn the_snapshot_is_the_newest_merged_02_release_whole() {
    let s = snapshot();
    assert_eq!(
        Some(s.version.clone()),
        newest_02(&read(CHANGELOG)),
        "{SNAPSHOT} is of {}, but {CHANGELOG} has a newer 0.2 release: a merge of main brought it. \
         In tools/: cargo run -q --bin line-snapshot -- v<that version> > tests/fixtures/line-0.2.txt",
        s.version
    );
    // a tripwire under the rule: a snapshot that lost the template would pass everything
    for must in [
        "relay/templates/devcontainer/.devcontainer/Dockerfile",
        "relay/templates/devcontainer/.devcontainer/docker-compose.yml",
        "base/Dockerfile",
        "base/scripts/sgw-post-start",
    ] {
        assert!(
            s.files.iter().any(|(p, _)| p == must),
            "{SNAPSHOT} has no {must}"
        );
    }
    assert!(
        s.files.iter().all(|(p, _)| covered(p)),
        "{SNAPSHOT} holds a path it does not cover"
    );
    let foreign = foreign_pins(&s);
    assert!(
        foreign.is_empty(),
        "{SNAPSHOT} is not one release's files: {foreign:#?}"
    );
}

#[test]
fn what_a_project_receives_keeps_the_02_lines() {
    let s = snapshot();
    let found = problems(
        &s,
        |p| std::fs::read_to_string(repo_root().join(p)).ok(),
        DELIBERATE,
    );
    assert!(
        found.is_empty(),
        "0.3.0 is the 0.2-compatible version, and a project moved from {} loses what this branch \
         dropped. Take the 0.2 change; only a difference 0.3 has a reason for goes in DELIBERATE \
         (tools/src/checks/line_compat.rs), with the reason:\n{}",
        s.version,
        found.join("\n")
    );
}

// ---- the rules on broken inputs ---------------------------------------------------------------

fn snap(files: &[(&str, &str)]) -> Snapshot {
    Snapshot {
        version: "0.2.87".into(),
        files: files
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect(),
    }
}

const OLD: &str = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.2.87\n\
# Rust: rustup into /opt/rustup\n\
ARG RUST_VERSION=1.99.1\n\
\n\
# ----\n\
USER vscode\n";

#[test]
fn it_ignores_the_pins_blank_lines_and_rules() {
    let new = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-beta.1-trixie\n\
  # Rust: rustup into /opt/rustup   \n\
ARG RUST_VERSION=1.99.1\n\
USER vscode\n\
# a line 0.3 adds\n";
    assert!(lost(OLD, new).is_empty(), "{:?}", lost(OLD, new));
    assert_eq!(normalize("#   ----  "), None);
    assert_eq!(
        normalize("  image: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.11"),
        Some("image: ghcr.io/amakata/sekimore-gw:<version>".into())
    );
}

#[test]
fn it_finds_a_dropped_block_and_an_edited_line() {
    let new = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0\nUSER vscode\n";
    assert_eq!(
        lost(OLD, new),
        vec!["# Rust: rustup into /opt/rustup", "ARG RUST_VERSION=1.99.1"]
    );
    let edited = OLD.replace("1.99.1", "1.98.0");
    assert_eq!(lost(OLD, &edited), vec!["ARG RUST_VERSION=1.99.1"]);
}

#[test]
fn it_counts_a_repeated_line_once_per_occurrence() {
    // a set would say `USER root` is still there; the order says one of the two is gone
    let old = "USER root\nRUN a\nUSER root\nRUN b\n";
    let new = "USER root\nRUN a\nRUN b\n";
    assert_eq!(lost(old, new), vec!["USER root"]);
}

#[test]
fn a_deliberate_entry_excuses_its_lines_and_no_other() {
    let s = snap(&[("t/Dockerfile", OLD)]);
    let new = "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0\nUSER vscode\n";
    let excused = [Deliberate {
        path: "t/Dockerfile",
        why: "test",
        lines: &["# Rust: rustup into /opt/rustup", "ARG RUST_VERSION=1.99.1"],
    }];
    assert!(problems(&s, |_| Some(new.into()), &excused).is_empty());
    let partly = [Deliberate {
        path: "t/Dockerfile",
        why: "test",
        lines: &["ARG RUST_VERSION=1.99.1"],
    }];
    let p = problems(&s, |_| Some(new.into()), &partly);
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(p[0].contains("lost from 0.2.87: # Rust"), "{p:?}");
    // another file's entry does not count
    let elsewhere = [Deliberate {
        path: "u/Dockerfile",
        why: "test",
        lines: &["# Rust: rustup into /opt/rustup", "ARG RUST_VERSION=1.99.1"],
    }];
    let p = problems(&s, |_| Some(new.into()), &elsewhere);
    assert_eq!(
        p.iter().filter(|l| l.contains("lost from")).count(),
        2,
        "{p:?}"
    );
}

#[test]
fn an_entry_that_excuses_nothing_fails() {
    let s = snap(&[("t/Dockerfile", OLD)]);
    let stale = [Deliberate {
        path: "t/Dockerfile",
        why: "test",
        lines: &["ARG RUST_VERSION=1.99.1"],
    }];
    let p = problems(&s, |_| Some(OLD.into()), &stale);
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(p[0].contains("excuses nothing"), "{p:?}");
}

#[test]
fn a_file_gone_is_lost_unless_listed_whole() {
    let s = snap(&[("base/scripts/x.sh", "echo hi\n")]);
    let p = problems(&s, |_| None, &[]);
    assert_eq!(p.len(), 1);
    assert!(p[0].contains("does not"), "{p:?}");
    let gone = [Deliberate {
        path: "base/scripts/x.sh",
        why: "test",
        lines: WHOLE_FILE,
    }];
    assert!(problems(&s, |_| None, &gone).is_empty());
    // listed whole, but still there: the entry is stale
    let p = problems(&s, |_| Some("echo hi\n".into()), &gone);
    assert_eq!(p.len(), 1);
    assert!(p[0].contains("excuses nothing"), "{p:?}");
}

#[test]
fn it_reads_back_what_it_writes() {
    let files = vec![
        ("base/Dockerfile".to_string(), "FROM x\n".to_string()),
        (
            "relay/templates/devcontainer/.devcontainer/.gitignore".to_string(),
            "no newline at the end".to_string(),
        ),
    ];
    let back = parse(&render("0.2.87", &files)).unwrap();
    assert_eq!(back.version, "0.2.87");
    assert_eq!(back.files[0], files[0]);
    assert_eq!(back.files[1].1, "no newline at the end\n");
    assert!(parse("FROM x\n").is_err());
}

#[test]
fn it_flags_a_snapshot_mixed_from_two_releases() {
    let s = snap(&[
        (
            "base/Dockerfile",
            "ARG SEKIMORE_GW_IMAGE=ghcr.io/amakata/sekimore-gw:0.2.87\n",
        ),
        (
            "relay/templates/devcontainer/.devcontainer/Dockerfile",
            "FROM ghcr.io/amakata/sgw-devcontainer-base:0.2.86\n",
        ),
    ]);
    assert_eq!(foreign_pins(&s).len(), 1);
}

#[test]
fn it_reads_the_newest_02_release_off_the_changelog() {
    // by number, not as text: 0.2.87 is newer than 0.2.9
    let c = "## 0.3.0-beta.1 (x)\n## 0.2.9 (x)\n## 0.2.87 (x)\n";
    assert_eq!(newest_02(c), Some("0.2.87".into()));
    assert_eq!(newest_02("## 0.3.0 (x)\n"), None);
    assert!(covered(
        "relay/templates/devcontainer/.devcontainer/Dockerfile"
    ));
    assert!(covered("base/Dockerfile"));
    assert!(!covered("base/README.md"));
    assert!(!covered("base/Dockerfile.old"));
}
