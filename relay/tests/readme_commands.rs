//! #870: every `sgw …` command line quoted in a code block of the READMEs parses.
//!
//! The READMEs once said `sgw init --devcontainer` after the option had become `--target`. This
//! feeds each quoted line to the sgw clap parser (`try_get_matches_from`) and runs nothing.

#![cfg(feature = "host")]

use clap::{CommandFactory, FromArgMatches};
use sekimore_relay::host::cli::Cli;
use sekimore_relay::host::groups::{rewrite, Rewritten};

/// The `sgw …` lines inside fenced code blocks, as argv. Lines that do not start with `sgw` are
/// not sgw commands and are skipped; so is a line with an optional part (`[…]`). A `<placeholder>`
/// or `…` word is replaced with a dummy value, and a trailing `# comment` is dropped.
fn sgw_lines(md: &str) -> Vec<(usize, Vec<String>)> {
    let mut out = Vec::new();
    let mut fenced = false;
    for (n, line) in md.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if !fenced {
            continue;
        }
        let t = t.split(" #").next().unwrap_or(t).trim();
        let mut words = t.split_whitespace();
        if words.next() != Some("sgw") || t.contains('[') {
            continue;
        }
        let mut argv = vec!["sgw".to_string()];
        argv.extend(words.map(|w| {
            if w.contains('<') || w.contains('…') {
                "dummy".to_string()
            } else {
                w.trim_matches(|c| c == '"' || c == '\'').to_string()
            }
        }));
        out.push((n + 1, argv));
    }
    out
}

fn parses(argv: Vec<String>) -> Result<(), String> {
    let argv = match rewrite(argv) {
        Rewritten::Args(a) => a,
        Rewritten::GroupHelp(_) => return Ok(()),
        Rewritten::Unknown { group, leaf } => return Err(format!("unknown: {group} {leaf}")),
    };
    let matches = Cli::command()
        .try_get_matches_from(argv)
        .map_err(|e| e.to_string())?;
    Cli::from_arg_matches(&matches)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[test]
fn sgw_lines_picks_only_sgw_commands() {
    let md = "sgw init\n```bash\nsgw init --devcontainer # c\ncurl x | sh\n  sgw open <dir>\nsgw a [--b]\n```\n";
    let got = sgw_lines(md);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].1, ["sgw", "init", "--devcontainer"]);
    assert_eq!(got[1].1, ["sgw", "open", "dummy"]);
}

#[test]
fn the_removed_option_is_rejected() {
    let argv = ["sgw", "init", "--devcontainer"].map(String::from).to_vec();
    assert!(parses(argv).is_err());
}

#[test]
fn every_sgw_line_in_the_readmes_parses() {
    let mut total = 0;
    for file in ["README.md", "README.ja.md"] {
        let path = format!("{}/../{file}", env!("CARGO_MANIFEST_DIR"));
        let md = std::fs::read_to_string(&path).unwrap();
        let lines = sgw_lines(&md);
        assert!(!lines.is_empty(), "{file}: no sgw command found");
        for (n, argv) in lines {
            total += 1;
            if let Err(e) = parses(argv.clone()) {
                panic!("{file}:{n}: `{}` does not parse: {e}", argv.join(" "));
            }
        }
    }
    assert!(total >= 10, "only {total} sgw lines found");
}
