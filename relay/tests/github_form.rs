//! #834: the GitHub commands are `sgw-agent github <command>`; the same commands at the top level
//! are deprecated aliases until 0.4.0. At the agent's exit — the `sgw-agent` process: its stdout,
//! its stderr and its exit code — for listings, a view, a JSON answer, a refusal and `--help`.

mod common;

use common::*;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::policy::{Mode, Project};

const REPO: &str = "Paged/n45";

async fn start() -> (ApiFixture, AgentCli) {
    let project = Project::new("github-form")
        .with_repo(REPO, Mode::ReadWrite, &["main"])
        .grant("issue:read")
        .grant("pr:read")
        .grant("ci:read");
    let f = start_api_on(
        project,
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        Forge::BuiltIn,
    )
    .await;
    let cli = agent_cli(&f).await;
    (f, cli)
}

fn notice(word: &str) -> String {
    format!(
        "sgw-agent: \"{word} …\" at the top level is deprecated and goes away in 0.4.0; use \"sgw-agent github {word} …\" (the same command)\n"
    )
}

#[tokio::test]
async fn both_forms_print_the_same_stdout_and_only_the_old_one_a_notice_on_stderr() {
    let (_f, cli) = start().await;
    for args in [
        &["issue", "list"][..],
        &["issue", "list", "--json"],
        &["issue", "list", "--after", "2.0.20"],
        &["issue", "comments", "--number", "1", "--offset", "10"],
        &["pr", "status", "--number", "5"],
        &["pr", "status", "--number", "5", "--json"],
        &["ci", "runs", "--ref", "main"],
        // refused: issue:create is not granted. Same exit code, same (empty) stdout
        &["issue", "create", "--title", "t"],
        // a cursor that does not parse: refused
        &["issue", "list", "--after", "not-a-cursor"],
    ] {
        let mut old = vec!["--repo", REPO];
        old.extend_from_slice(args);
        let mut new = vec!["--repo", REPO, "github"];
        new.extend_from_slice(args);
        let (old_code, old_out, old_err) = sgw_agent(&cli, &old).await;
        let (new_code, new_out, new_err) = sgw_agent(&cli, &new).await;
        let shown = args.join(" ");
        assert_eq!(old_code, new_code, "{shown}: {old_err} / {new_err}");
        assert_eq!(old_out, new_out, "{shown}");
        assert!(!new_err.contains("deprecated"), "{shown}: {new_err}");
        // the notice, once and first; then whatever the new form printed
        assert_eq!(old_err, format!("{}{new_err}", notice(args[0])), "{shown}");
    }
    // the cases above are not all empty or all failures
    let (code, out, _) = sgw_agent(&cli, &["--repo", REPO, "github", "issue", "list"]).await;
    assert_eq!(code, 0);
    assert!(out.starts_with('#'), "{out}");
    let (code, _, err) = sgw_agent(
        &cli,
        &["--repo", REPO, "github", "issue", "create", "--title", "t"],
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("issue:create"), "{err}");
}

/// The global `--repo` after the command word, and `--repo` before `github`: the notice names
/// the command word, not a flag's value.
#[tokio::test]
async fn the_notice_names_the_command_wherever_the_flags_are() {
    let (_f, cli) = start().await;
    let (code, out, err) =
        sgw_agent(&cli, &["pr", "status", "--number", "5", "--repo", REPO]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(err, notice("pr"));
    let (code, new_out, err) = sgw_agent(
        &cli,
        &["github", "pr", "status", "--number", "5", "--repo", REPO],
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(err, "");
    assert_eq!(out, new_out);
    // whoami is not a GitHub command: no notice
    let (code, _, err) = sgw_agent(&cli, &["whoami"]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(err, "");
}

fn help(args: &[&str]) -> String {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sgw-agent"))
        .env("SEKIMORE_LANG", "en")
        .env("SEKIMORE_AGENT_ENV_FILE", "/nonexistent")
        .env("SEKIMORE_RELAYS_FILE", "/nonexistent")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn help_shows_github_first_and_marks_the_top_level_form_deprecated() {
    let top = help(&["--help"]);
    let line = |name: &str| {
        top.lines()
            .position(|l| l.trim_start().starts_with(&format!("{name} ")))
            .unwrap_or_else(|| panic!("no {name} in {top}"))
    };
    assert!(line("whoami") < line("github"), "{top}");
    for word in [
        "pr",
        "issue",
        "ci",
        "project",
        "release",
        "repo",
        "security",
        "milestone",
        "search",
    ] {
        assert!(line("github") < line(word), "{word}: {top}");
        let l = top.lines().nth(line(word)).unwrap();
        assert!(
            l.contains(&format!(
                "[deprecated: use github {word}; removed in 0.4.0]"
            )),
            "{l}"
        );
    }
    for gone in ["whoami", "guide", "github", "setup"] {
        let l = top.lines().nth(line(gone)).unwrap();
        assert!(!l.contains("deprecated"), "{l}");
    }
    // under github, nothing is deprecated
    let gh = help(&["github", "--help"]);
    assert!(gh.contains("pr ") && gh.contains("issue "), "{gh}");
    assert!(!gh.contains("deprecated"), "{gh}");
    let pr = help(&["github", "pr", "--help"]);
    assert!(!pr.contains("deprecated"), "{pr}");
    // the old form's own help says so
    let old = help(&["pr", "--help"]);
    assert!(
        old.starts_with("[deprecated: use github pr; removed in 0.4.0]"),
        "{old}"
    );
}
