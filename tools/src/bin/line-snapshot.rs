//! Write the 0.2 line's snapshot that tools/tests/line_compat.rs holds the 0.3 line to (#629).
//!
//! ```text
//! line-snapshot v0.2.88 > tests/fixtures/line-0.2.txt
//! ```
//!
//! Reads the covered files (`checks::line_compat::COVERED`) at the tag from git, so the tag has to
//! be fetched (`git fetch origin --tags`). Run it from tools/ after every merge of `main` into
//! `next`, with the 0.2 release that merge brought.

use std::process::{Command, ExitCode};

use sekimore_tools::checks::line_compat::{covered, render};
use sekimore_tools::repo_root;

fn git(args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root())
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("git {}: {e}", args.join(" ")))
}

fn run(tag: &str) -> Result<String, String> {
    let version = tag
        .strip_prefix("v0.2.")
        .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        .map(|n| format!("0.2.{n}"))
        .ok_or_else(|| format!("{tag}: a 0.2 release tag, v0.2.N"))?;
    let listing = git(&["ls-tree", "-r", "--name-only", tag])?;
    let mut files = Vec::new();
    for path in listing.lines().filter(|p| covered(p)) {
        files.push((path.to_string(), git(&["show", &format!("{tag}:{path}")])?));
    }
    if files.is_empty() {
        return Err(format!("{tag}: none of the covered paths is there"));
    }
    Ok(render(&version, &files))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [tag] = args.as_slice() else {
        eprintln!("usage: line-snapshot v0.2.N > tests/fixtures/line-0.2.txt");
        return ExitCode::from(2);
    };
    match run(tag) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("line-snapshot: {e}");
            ExitCode::FAILURE
        }
    }
}
