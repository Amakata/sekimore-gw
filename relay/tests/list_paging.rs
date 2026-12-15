//! #827: no listing stops at a count of the relay's own. At the agent's exit — the `sgw-agent`
//! process, what it prints and its exit code — and at what reached the mock GitHub, for each
//! listing: nothing, exactly one page, more pages, and the last page. Every case runs with the
//! github forge relay built in and as a sidecar on a socket.
//!
//! A listing an agent reads comes back a page at a time and ends in a line naming the cursor of
//! the next; `--after` reads it, `--all` reads them all. A listing the relay reads to answer
//! something else is read to its end, or, past what one request may spend, refused in words.
//!
//! The repositories are `common::paging_fixture`'s: `Paged/n45` holds 45 of everything.

mod common;

use std::net::SocketAddr;

use common::paging_fixture::JOBS_RUN;
use common::*;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::policy::{Mode, Project};

fn project(repos: &[&str], grants: &[&str]) -> Project {
    let mut p = Project::new("paging");
    for r in repos {
        p = p.with_repo(r, Mode::ReadWrite, &["main"]);
    }
    for g in grants {
        p = p.grant(g);
    }
    p
}

async fn start(repos: &[&str], grants: &[&str], sidecar: bool) -> (ApiFixture, AgentCli) {
    let forge = if sidecar {
        Forge::Sidecar
    } else {
        Forge::BuiltIn
    };
    let f = start_api_on(
        project(repos, grants),
        BootstrapMode::Auto,
        true,
        vec![],
        None,
        forge,
    )
    .await;
    let cli = agent_cli(&f).await;
    (f, cli)
}

fn forges() -> [bool; 2] {
    [false, true]
}

async fn run(cli: &AgentCli, repo: &str, args: &[&str]) -> (i32, String, String) {
    let mut all = vec!["--repo", repo, "github"];
    all.extend_from_slice(args);
    sgw_agent(cli, &all).await
}

/// The GETs that reached GitHub on a path containing `needle`, without the API prefix.
fn gets(rec: &Recorder, needle: &str) -> Vec<String> {
    recorded(rec)
        .into_iter()
        .filter(|c| c.method == "GET" && c.path.contains(needle))
        .map(|c| c.path.trim_start_matches("/api/v3").to_string())
        .collect()
}

/// The issue numbers an `issue list` printed, in order.
fn issue_numbers(out: &str) -> Vec<u64> {
    out.lines()
        .filter_map(|l| l.strip_prefix('#')?.split(' ').next()?.parse().ok())
        .collect()
}

const MORE: &str = "(more on GitHub: --after ";

/// A gateway from before #827: every answer is a first page, without `page` or the window's
/// `offset`, whatever was asked.
async fn older_gateway() -> SocketAddr {
    fixed_gateway(serde_json::json!({"ok": true,
        "message": "#1 [open] item 1 (alice, 0 comments)",
        "raw": [{"number": 1, "title": "item 1", "updated_at": "2026-12-01T00:00:00Z"}],
        "window": {"end": "oldest", "count": 30, "more": false}}))
    .await
}

/// A gateway that answers every request with `body`.
async fn fixed_gateway(body: serde_json::Value) -> SocketAddr {
    use http_body_util::Full;
    use hyper::service::service_fn;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body = bytes::Bytes::from(body.to_string());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let body = body.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: hyper::Request<hyper::body::Incoming>| {
                    let body = body.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(body)))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn an_older_gateway_is_refused_rather_than_shown_as_the_page_asked_for() {
    let (_f, cli) = start(&["Paged/n45"], &["issue:read"], false).await;
    let old = older_gateway().await;
    std::fs::write(
        &cli.env_file,
        format!(
            "SEKIMORE_ENDPOINT=http://{old}\nSEKIMORE_TOKEN=t\nSEKIMORE_TOKEN_EXPIRES=2999-01-01T00:00:00Z\n"
        ),
    )
    .unwrap();
    for args in [
        &["issue", "list", "--after", "2.0.20"][..],
        &["issue", "list", "--all"][..],
        &["security", "alerts", "--all"][..],
    ] {
        let (code, out, err) = run(&cli, "Paged/n45", args).await;
        assert_eq!(code, 1, "{args:?}: {out}");
        assert!(err.contains("needs sekimore-gw 0.3.2-beta.13"), "{err}");
        assert!(out.is_empty(), "{out}");
    }
    let (code, _, err) = run(
        &cli,
        "Paged/n45",
        &["issue", "comments", "--number", "1", "--offset", "10"],
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("doesn't support --offset"), "{err}");
    // and without them, the first page is what it is
    let (code, out, _) = run(&cli, "Paged/n45", &["issue", "list"]).await;
    assert_eq!(code, 0);
    assert_eq!(out, "#1 [open] item 1 (alice, 0 comments)\n");
}

// ---- issue list ----

#[tokio::test]
async fn issue_list_of_none_says_none_and_no_more() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n0"], &["issue:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/n0", &["issue", "list"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, "no open issues\n");
        assert_eq!(
            gets(&f.recorder, "/issues"),
            ["/repos/Paged/n0/issues?state=open&per_page=20"]
        );
    }
}

#[tokio::test]
async fn issue_list_of_exactly_one_page_is_one_request_and_no_more_line() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n20"], &["issue:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/n20", &["issue", "list"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(issue_numbers(&out), (1..=20).collect::<Vec<_>>());
        assert!(!out.contains(MORE), "{out}");
        assert_eq!(gets(&f.recorder, "/issues").len(), 1);
    }
}

#[tokio::test]
async fn issue_list_with_more_names_the_next_page_and_after_reads_it_to_the_last() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n45"], &["issue:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/n45", &["issue", "list"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(issue_numbers(&out), (1..=20).collect::<Vec<_>>());
        // the more line comes after the lines 0.3.1 printed, which are unchanged
        assert_eq!(
            out.lines().last(),
            Some("(more on GitHub: --after 2.0.20 for the next page, or --all for every page)")
        );
        assert_eq!(
            out.lines().next(),
            Some("#1 [open] item 1 (alice, 0 comments)")
        );
        assert_eq!(gets(&f.recorder, "/issues").len(), 1);

        let (code, out, _) = run(&cli, "Paged/n45", &["issue", "list", "--after", "2.0.20"]).await;
        assert_eq!(code, 0);
        assert_eq!(issue_numbers(&out), (21..=40).collect::<Vec<_>>());
        assert!(out.contains("--after 3.0.20 "), "{out}");

        // The last page: what is left, and no more line
        let (code, out, _) = run(&cli, "Paged/n45", &["issue", "list", "--after", "3.0.20"]).await;
        assert_eq!(code, 0);
        assert_eq!(issue_numbers(&out), (41..=45).collect::<Vec<_>>());
        assert!(!out.contains(MORE), "{out}");
        assert_eq!(
            gets(&f.recorder, "/issues")[1..],
            [
                "/repos/Paged/n45/issues?state=open&per_page=20&page=2",
                "/repos/Paged/n45/issues?state=open&per_page=20&page=3"
            ]
        );
    }
}

#[tokio::test]
async fn issue_list_all_reads_every_page_one_request_each() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n45"], &["issue:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/n45", &["issue", "list", "--all"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(issue_numbers(&out), (1..=45).collect::<Vec<_>>());
        assert!(!out.contains(MORE), "{out}");
        assert_eq!(gets(&f.recorder, "/issues").len(), 3);
        // as JSON, one array of all of them; stdout is nothing else
        let (code, out, _) = run(&cli, "Paged/n45", &["issue", "list", "--all", "--json"]).await;
        assert_eq!(code, 0);
        let v: serde_json::Value = serde_json::from_str(&out).expect("one JSON array");
        assert_eq!(v.as_array().map(Vec::len), Some(45));
    }
}

/// #827 row 1: GitHub mixes pull requests into the issue listing. They are skipped as the page is
/// read, so a page is `--limit` issues, and the next page starts right after the last one shown
/// — in the middle of an upstream page — so none is lost or shown twice.
#[tokio::test]
async fn issue_list_fills_its_page_past_the_pull_requests_and_loses_none() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/m45"], &["issue:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/m45", &["issue", "list"]).await;
        assert_eq!(code, 0, "{err}");
        let first = issue_numbers(&out);
        assert_eq!(first.len(), 20, "{out}");
        assert!(first.iter().all(|n| n % 3 != 0), "{first:?}");
        assert_eq!(first.last(), Some(&29));
        assert!(out.contains("--after 2.9.20 "), "{out}");

        let (code, out, _) = run(&cli, "Paged/m45", &["issue", "list", "--all"]).await;
        assert_eq!(code, 0);
        let expected: Vec<u64> = (1..=45).filter(|n| n % 3 != 0).collect();
        assert_eq!(issue_numbers(&out), expected);
        assert!(!out.contains(MORE), "{out}");
        // The second page re-reads the upstream page it stopped in, and goes on to the third
        let pages = gets(&f.recorder, "/issues");
        assert!(pages.len() <= 6, "{pages:?}");
    }
}

#[tokio::test]
async fn issue_list_json_keeps_stdout_an_array_and_says_more_on_stderr() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/n45"], &["issue:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/n45", &["issue", "list", "--json"]).await;
        assert_eq!(code, 0, "{err}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("stdout is the array");
        assert_eq!(v.as_array().map(Vec::len), Some(20));
        assert!(err.contains("--after 2.0.20"), "{err}");
    }
}

#[tokio::test]
async fn a_cursor_the_relay_did_not_write_is_refused_before_github() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n45"], &["issue:read"], forge).await;
        for bad in ["2", "2.0.0", "0.0.20", "2.20.20", "x"] {
            let (code, _, err) = run(&cli, "Paged/n45", &["issue", "list", "--after", bad]).await;
            assert_eq!(code, 1, "{bad}");
            assert!(err.contains("--after takes the cursor"), "{err}");
        }
        assert!(gets(&f.recorder, "/issues").is_empty());
    }
}

/// #827: a page the budget ended before it found an issue says only where to go on, and `--all`
/// goes on to the end, where "no open issues" is the answer.
#[tokio::test]
async fn issue_list_of_only_pull_requests_goes_on_past_the_budget() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/p700"], &["issue:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/p700", &["issue", "list"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "(more on GitHub: --after 31.0.20 for the next page, or --all for every page)\n"
        );
        assert_eq!(gets(&f.recorder, "/issues").len(), 30);
        let (code, out, _) = run(&cli, "Paged/p700", &["issue", "list", "--all"]).await;
        assert_eq!(code, 0);
        assert_eq!(out, "no open issues\n");
    }
}

/// A cursor naming a larger page than the listing reads is refused: it would undo what keeps
/// one answer under the response cap.
#[tokio::test]
async fn a_cursor_with_a_larger_page_is_refused() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n45"], &["issue:read", "pr:read"], forge).await;
        let (code, _, err) = run(&cli, "Paged/n45", &["issue", "list", "--after", "2.0.31"]).await;
        assert_eq!(code, 1);
        assert!(err.contains("--after takes the cursor"), "{err}");
        let (code, _, _) = run(
            &cli,
            "Paged/n45",
            &["pr", "files", "--number", "5", "--after", "1.0.100"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(recorded(&f.recorder).is_empty());
    }
}

// ---- search ----

#[tokio::test]
async fn search_pages_and_says_where_githubs_own_ceiling_is() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/n0"], &["search:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n0", &["search", "is:open"]).await;
        assert_eq!(code, 0);
        assert_eq!(out, "no match in this project\n");

        let (_f, cli) = start(&["Paged/n20"], &["search:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n20", &["search", "is:open"]).await;
        assert_eq!(code, 0);
        assert_eq!(out.lines().count(), 20, "{out}");
        assert!(!out.contains(MORE), "{out}");

        let (f, cli) = start(&["Paged/n1500"], &["search:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n1500", &["search", "is:open"]).await;
        assert_eq!(code, 0);
        assert_eq!(
            out.lines().next(),
            Some("Paged/n1500#1 [open] item 1 (issue)")
        );
        assert!(out.contains("--after 2.0.20 "), "{out}");
        // GitHub serves 1000: page 50 of 20 is its last, and the note says what is past it
        let (code, out, _) = run(
            &cli,
            "Paged/n1500",
            &["search", "is:open", "--after", "50.0.20"],
        )
        .await;
        assert_eq!(code, 0);
        assert!(out.starts_with("Paged/n1500#981 "), "{out}");
        assert!(!out.contains(MORE), "{out}");
        assert!(
            out.contains("GitHub's search serves the first 1000 of its 1500 results"),
            "{out}"
        );
        assert!(gets(&f.recorder, "/search/issues")[1].ends_with("&per_page=20&page=50"));

        // A page size that does not divide 1000 would ask past it, which GitHub refuses: 30 is
        // read 25 at a time, and the page that ends on the 1000th is the last
        let (code, out, _) = run(
            &cli,
            "Paged/n1500",
            &["search", "is:open", "--limit", "30", "--after", "40.0.25"],
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(out.lines().filter(|l| l.starts_with("Paged/")).count(), 25);
        assert!(out.contains("Paged/n1500#1000 "), "{out}");
        assert!(!out.contains(MORE), "{out}");
        let sent = gets(&f.recorder, "/search/issues");
        assert!(
            sent.last().unwrap().ends_with("&per_page=25&page=40"),
            "{sent:?}"
        );
    }
}

// ---- releases ----

#[tokio::test]
async fn release_list_pages_to_the_last() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/n0"], &["release:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n0", &["release", "list"]).await;
        assert_eq!((code, out.trim()), (0, ""));

        let (f, cli) = start(&["Paged/n45"], &["release:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n45", &["release", "list"]).await;
        assert_eq!(code, 0);
        assert_eq!(
            out.lines().next(),
            Some("v0.0.45 https://github.example/releases/v0.0.45")
        );
        assert!(out.contains("--after 2.0.20 "), "{out}");
        let (_, out, _) = run(&cli, "Paged/n45", &["release", "list", "--after", "3.0.20"]).await;
        assert_eq!(out.lines().count(), 5, "{out}");
        assert!(out.contains("v0.0.1 [draft] "), "{out}");
        assert!(!out.contains(MORE));
        let (_, out, _) = run(&cli, "Paged/n45", &["release", "list", "--all"]).await;
        assert_eq!(out.lines().count(), 45, "{out}");
        assert_eq!(gets(&f.recorder, "/releases").len(), 1 + 1 + 3);
    }
}

/// #827 row 23: the draft the publish workflow left is found however many releases are newer.
#[tokio::test]
async fn a_draft_past_the_newest_hundred_is_still_found_and_published() {
    for forge in forges() {
        let (f, cli) = start(
            &["Paged/n250"],
            &["release:create", "release:publish"],
            forge,
        )
        .await;
        let (code, out, err) = run(
            &cli,
            "Paged/n250",
            &["release", "edit", "--tag", "v0.0.1", "--draft", "false"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(out.starts_with("published"), "{out}");
        let rec = recorded(&f.recorder);
        let patch = rec.iter().find(|c| c.method == "PATCH").expect("the edit");
        assert_eq!(patch.path, "/api/v3/repos/Paged/n250/releases/900001");
        // the by-tag lookup, then the listing to its third page
        let lists = gets(&f.recorder, "/releases?");
        assert_eq!(
            lists,
            [
                "/repos/Paged/n250/releases?per_page=100",
                "/repos/Paged/n250/releases?per_page=100&page=2",
                "/repos/Paged/n250/releases?per_page=100&page=3",
            ]
        );
    }
}

/// Past what one request reads, the lookup says so and writes nothing: never "no release".
#[tokio::test]
async fn a_draft_past_the_budget_is_refused_in_words_and_nothing_is_written() {
    for forge in forges() {
        let (f, cli) = start(
            &["Paged/n3100"],
            &["release:create", "release:publish"],
            forge,
        )
        .await;
        let (code, _, err) = run(
            &cli,
            "Paged/n3100",
            &["release", "edit", "--tag", "v0.0.1", "--draft", "false"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(
            err.contains("GitHub holds more than the relay reads"),
            "{err}"
        );
        assert!(!err.contains("no release for tag"), "{err}");
        assert!(!recorded(&f.recorder).iter().any(|c| c.method == "PATCH"));
    }
}

// ---- milestones ----

#[tokio::test]
async fn milestone_list_pages_and_a_milestone_past_the_first_page_filters() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/n0"], &["issue:read"], forge).await;
        let (_, out, _) = run(&cli, "Paged/n0", &["milestone", "list"]).await;
        assert_eq!(out, "no open milestones\n");

        let (f, cli) = start(&["Paged/n150"], &["issue:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n150", &["milestone", "list"]).await;
        assert_eq!(code, 0);
        assert_eq!(out.lines().next(), Some("m1 [open], 0 open / 0 closed"));
        assert!(out.contains("--after 2.0.30 "), "{out}");
        let (_, out, _) = run(
            &cli,
            "Paged/n150",
            &["milestone", "list", "--after", "5.0.30"],
        )
        .await;
        assert_eq!(out.lines().count(), 30);
        assert!(!out.contains(MORE), "{out}");

        // #827 row 22: found on the second page of a hundred, and used as the filter
        let (code, _, err) = run(
            &cli,
            "Paged/n150",
            &["issue", "list", "--milestone", "m150"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        let issues = gets(&f.recorder, "/issues?");
        assert!(issues[0].contains("&milestone=150"), "{issues:?}");
        let (code, _, err) = run(
            &cli,
            "Paged/n150",
            &["issue", "list", "--milestone", "m151"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("m151"), "{err}");
    }
}

// ---- security alerts: GitHub's own cursor ----

#[tokio::test]
async fn security_alerts_follow_dependabots_cursor() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/n0"], &["security:read"], forge).await;
        let (_, out, _) = run(&cli, "Paged/n0", &["security", "alerts"]).await;
        assert_eq!(out, "no open Dependabot alerts in Paged/n0\n");

        let (_f, cli) = start(&["Paged/n100"], &["security:read"], forge).await;
        let (_, out, _) = run(&cli, "Paged/n100", &["security", "alerts"]).await;
        assert_eq!(out.lines().count(), 100);
        assert!(!out.contains(MORE), "{out}");

        let (f, cli) = start(&["Paged/n150"], &["security:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n150", &["security", "alerts"]).await;
        assert_eq!(code, 0);
        assert!(out.starts_with("#150 [high] cargo/crate150 "), "{out}");
        assert!(out.contains("--after after=cursor%3A100 "), "{out}");
        let (code, out, _) = run(
            &cli,
            "Paged/n150",
            &["security", "alerts", "--after", "after=cursor%3A100"],
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(out.lines().count(), 50);
        assert!(out.starts_with("#50 "), "{out}");
        assert!(!out.contains(MORE), "{out}");
        let sent = gets(&f.recorder, "/dependabot/alerts");
        assert!(
            sent[1].ends_with("&state=open&after=cursor%3A100"),
            "{sent:?}"
        );
        // a cursor that would carry another parameter does not reach GitHub
        let (code, _, err) = run(
            &cli,
            "Paged/n150",
            &["security", "alerts", "--after", "after=x&state=all"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("--after takes the cursor"), "{err}");
        assert_eq!(gets(&f.recorder, "/dependabot/alerts").len(), 2);

        // --json: stdout the array, the way on stderr; --all: every page, one array
        let (_, out, err) = run(&cli, "Paged/n150", &["security", "alerts", "--json"]).await;
        let v: serde_json::Value = serde_json::from_str(&out).expect("stdout is the array");
        assert_eq!(v.as_array().map(Vec::len), Some(100));
        assert!(err.contains("--after after=cursor%3A100"), "{err}");
        let (code, out, _) = run(
            &cli,
            "Paged/n150",
            &["security", "alerts", "--all", "--json"],
        )
        .await;
        assert_eq!(code, 0);
        let v: serde_json::Value = serde_json::from_str(&out).expect("one array");
        assert_eq!(v.as_array().map(Vec::len), Some(150));
    }
}

// ---- repo vocabulary ----

#[tokio::test]
async fn repo_vocabulary_reads_every_page_of_each_list() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n150"], &["repo:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/n150", &["repo", "vocabulary"]).await;
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("label-1, "), "{out}");
        assert!(out.contains(", label-150\n"), "{out}");
        assert!(out.contains(", user-150\n"), "{out}");
        assert!(out.trim_end().ends_with(", m150"), "{out}");
        assert_eq!(gets(&f.recorder, "/labels").len(), 2);

        let (_f, cli) = start(&["Paged/n0"], &["repo:read"], forge).await;
        let (_, out, _) = run(&cli, "Paged/n0", &["repo", "vocabulary"]).await;
        assert!(out.starts_with("labels:     (none)\n"), "{out}");
    }
}

// ---- pr status / ci ----

#[tokio::test]
async fn pr_status_sees_a_failing_check_past_the_first_page() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/f150"], &["pr:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/f150", &["pr", "status", "--number", "5"]).await;
        assert_eq!(code, 0, "{err}");
        // the line 0.3.1 printed, with every check counted
        assert_eq!(
            out.lines().next(),
            Some("PR #5 [open] checks: failure (300 total)")
        );
        assert!(out.contains("✗ failure      check-150"), "{out}");
        assert_eq!(
            gets(&f.recorder, "/check-runs"),
            [
                "/repos/Paged/f150/commits/feedface/check-runs?per_page=100",
                "/repos/Paged/f150/commits/feedface/check-runs?per_page=100&page=2"
            ]
        );
        assert_eq!(gets(&f.recorder, "/status?").len(), 2);

        let (_f, cli) = start(&["Paged/n0"], &["pr:read"], forge).await;
        let (_, out, _) = run(&cli, "Paged/n0", &["pr", "status", "--number", "5"]).await;
        assert_eq!(out, "PR #5 [open] checks: none (0 total)\n");
    }
}

/// A listing that counts itself and holds more than its pages said: no status, rather than one
/// read from the first page.
#[tokio::test]
async fn pr_status_refuses_when_the_count_says_more_than_the_pages_held() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/s150"], &["pr:read"], forge).await;
        let (code, _, err) = run(&cli, "Paged/s150", &["pr", "status", "--number", "5"]).await;
        assert_eq!(code, 1);
        assert!(
            err.contains("the commit statuses of this pull request: GitHub counts 150 but its pages held 100"),
            "{err}"
        );
    }
}

/// Past the budget there is no status at all, rather than one that reads green.
#[tokio::test]
async fn pr_status_past_the_budget_is_refused_not_green() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/n3000"], &["pr:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/n3000", &["pr", "status", "--number", "5"]).await;
        assert_eq!(code, 1, "{out}");
        assert!(!out.contains("success"), "{out}");
        assert!(
            err.contains("the commit statuses of this pull request: GitHub holds more"),
            "{err}"
        );
    }
}

#[tokio::test]
async fn ci_runs_and_jobs_read_every_page() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n150"], &["ci:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/n150", &["ci", "runs", "--ref", "main"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(out.lines().count(), 150, "{out}");
        assert_eq!(gets(&f.recorder, "/actions/runs?").len(), 2);

        let run_id = (JOBS_RUN + 150).to_string();
        let (code, out, _) = run(&cli, "Paged/n150", &["ci", "jobs", "--run-id", &run_id]).await;
        assert_eq!(code, 0);
        assert_eq!(out.lines().count(), 150, "{out}");
        assert!(out.contains("job-150 [failure]"), "{out}");

        let none = JOBS_RUN.to_string();
        let (_, out, _) = run(&cli, "Paged/n150", &["ci", "jobs", "--run-id", &none]).await;
        assert_eq!(out, "no CI jobs for this PR\n");

        // a matrix past what one request reads: refused, and said
        let huge = (JOBS_RUN + 3100).to_string();
        let (code, _, err) = run(&cli, "Paged/n150", &["ci", "jobs", "--run-id", &huge]).await;
        assert_eq!(code, 1);
        assert!(
            err.contains("the jobs of this run: GitHub holds more"),
            "{err}"
        );
    }
}

// ---- pr files / pr diff ----

#[tokio::test]
async fn pr_files_pages_past_three_hundred() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/n0"], &["pr:read"], forge).await;
        let (_, out, _) = run(&cli, "Paged/n0", &["pr", "files", "--number", "5"]).await;
        assert_eq!(out, "PR #5 touches no files\n");

        let (_f, cli) = start(&["Paged/n30"], &["pr:read"], forge).await;
        let (_, out, _) = run(&cli, "Paged/n30", &["pr", "files", "--number", "5"]).await;
        // #834: the hint names the github form
        assert!(
            out.contains(
                "\n30 files, +30 -30. sgw-agent github pr diff --number 5 --path <path>\n"
            ),
            "{out}"
        );
        assert!(!out.contains(MORE), "{out}");

        let (f, cli) = start(&["Paged/n301"], &["pr:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n301", &["pr", "files", "--number", "5"]).await;
        assert_eq!(code, 0);
        assert!(out.contains("\n300+ files, +300 -300."), "{out}");
        assert!(
            out.ends_with("(more on GitHub: --after 11.0.30 for the next page)\n"),
            "{out}"
        );
        let (_, out, _) = run(
            &cli,
            "Paged/n301",
            &["pr", "files", "--number", "5", "--after", "11.0.30"],
        )
        .await;
        assert!(out.contains("src/f301.rs"), "{out}");
        assert!(out.contains("\n1 files, +1 -1."), "{out}");
        assert!(!out.contains(MORE), "{out}");
        assert_eq!(gets(&f.recorder, "/files").len(), 11);
    }
}

/// #827 row 11: `pr diff --path` finds the file wherever it is in the pull request.
#[tokio::test]
async fn pr_diff_finds_a_file_past_three_hundred() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n400"], &["pr:read"], forge).await;
        let (code, out, err) = run(
            &cli,
            "Paged/n400",
            &["pr", "diff", "--number", "5", "--path", "src/f350.rs"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(
            err.contains("== src/f350.rs  modified  +1 -1  (file 350/400)"),
            "{err}"
        );
        assert!(out.contains("new 350"), "{out}");
        // read up to the page holding it, not the rest
        assert_eq!(gets(&f.recorder, "/files").len(), 12);

        let (code, _, err) = run(
            &cli,
            "Paged/n400",
            &["pr", "diff", "--number", "5", "--path", "src/f999.rs"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("#5 does not touch src/f999.rs"), "{err}");
    }
}

// ---- pr list (GraphQL) ----

#[tokio::test]
async fn pr_list_pages_by_githubs_cursor() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/n0"], &["pr:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n0", &["pr", "list"]).await;
        assert_eq!((code, out.as_str()), (0, "no open pull requests\n"));

        let (_f, cli) = start(&["Paged/n20"], &["pr:read"], forge).await;
        let (_, out, _) = run(&cli, "Paged/n20", &["pr", "list"]).await;
        assert_eq!(issue_numbers(&out).len(), 20);
        assert!(!out.contains(MORE), "{out}");

        let (_f, cli) = start(&["Paged/n45"], &["pr:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n45", &["pr", "list"]).await;
        assert_eq!(code, 0);
        assert_eq!(issue_numbers(&out), (26..=45).rev().collect::<Vec<_>>());
        // the line 0.3.1 printed, and the more line after the last one
        assert_eq!(
            out.lines().next(),
            Some("#45 [open] pr 45 (alice, main ← sekimore/45)")
        );
        assert!(out.ends_with("--after P_20 for the next page, or --all for every page)\n"));
        let (_, out, _) = run(&cli, "Paged/n45", &["pr", "list", "--after", "P_40"]).await;
        assert_eq!(issue_numbers(&out), [5, 4, 3, 2, 1]);
        assert!(!out.contains(MORE), "{out}");
        let (_, out, _) = run(&cli, "Paged/n45", &["pr", "list", "--all"]).await;
        assert_eq!(issue_numbers(&out), (1..=45).rev().collect::<Vec<_>>());
    }
}

/// #827 rows 3 and 7: a filtered page ends in the middle of an upstream page, and the next
/// starts right after it; a filter that matches far back is reached page by page, each page
/// reading at most a thousand pull requests.
#[tokio::test]
async fn filtered_pr_list_goes_on_from_where_its_page_ended() {
    for forge in forges() {
        let (f, cli) = start(&["Paged/n45"], &["pr:read"], forge).await;
        let (code, out, err) = run(&cli, "Paged/n45", &["pr", "list", "--labels", "even"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            issue_numbers(&out),
            (6..=44).rev().filter(|n| n % 2 == 0).collect::<Vec<_>>()
        );
        assert!(out.contains("--after P_40 "), "{out}");
        let (_, out, _) = run(
            &cli,
            "Paged/n45",
            &["pr", "list", "--labels", "even", "--after", "P_40"],
        )
        .await;
        assert_eq!(issue_numbers(&out), [4, 2]);
        assert!(!out.contains(MORE), "{out}");
        drop(f);

        let (f, cli) = start(&["Paged/n3000"], &["pr:read"], forge).await;
        let (code, out, _) = run(&cli, "Paged/n3000", &["pr", "list", "--labels", "rare"]).await;
        assert_eq!(code, 0);
        // nothing in the first thousand, and where to go on
        assert_eq!(
            out,
            "(more on GitHub: --after P_1000 for the next page, or --all for every page)\n"
        );
        let graphql = || {
            recorded(&f.recorder)
                .iter()
                .filter(|c| c.path.contains("graphql"))
                .count()
        };
        assert_eq!(graphql(), 20);
        let (code, out, _) = run(
            &cli,
            "Paged/n3000",
            &["pr", "list", "--labels", "rare", "--all"],
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(issue_numbers(&out), [1]);
        assert_eq!(graphql(), 20 + 60);
    }
}

/// `--since` alone lists in creation order, which a cursor cannot go on in: the rest is said,
/// with the way to page through them.
#[tokio::test]
async fn pr_list_since_says_how_many_more_matched() {
    for forge in forges() {
        let (_f, cli) = start(&["Paged/n10"], &["pr:read"], forge).await;
        let (code, out, _) = run(
            &cli,
            "Paged/n10",
            &["pr", "list", "--since", "2026-12-01", "--limit", "3"],
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(issue_numbers(&out), [10, 9, 8]);
        assert!(
            out.ends_with(
                "(7 more updated since then; --sort updated lists them all, page by page)\n"
            ),
            "{out}"
        );
        let (_, out, _) = run(
            &cli,
            "Paged/n10",
            &[
                "pr",
                "list",
                "--since",
                "2026-12-01",
                "--sort",
                "updated",
                "--limit",
                "3",
            ],
        )
        .await;
        assert!(out.contains("--after P_3 "), "{out}");
    }
}

// ---- boards ----

/// #827 row 8: a board past what one `--all` request reads (1000) is read to its end: the CLI
/// asks again from the cursor each chunk ends at.
#[tokio::test]
async fn a_board_past_a_thousand_is_summed_and_filtered_whole() {
    for sidecar in forges() {
        let forge = if sidecar {
            Forge::Sidecar
        } else {
            Forge::BuiltIn
        };
        let f = start_api_on(
            project(&["LibOrg/awesome-lib"], &["project:read"]),
            BootstrapMode::Auto,
            true,
            vec![board(7, common::paging_fixture::BIG_BOARD)],
            None,
            forge,
        )
        .await;
        let cli = agent_cli(&f).await;
        let repo = "LibOrg/awesome-lib";
        let (code, out, err) = run(&cli, repo, &["project", "summary", "--board", "7"]).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.starts_with("2500 items\nby Status: Todo 1250, Done 1250\n"),
            "{out}"
        );
        assert!(!err.contains("stopped"), "{err}");
        let (code, out, err) = run(
            &cli,
            repo,
            &["project", "list", "--board", "7", "--status", "Done"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(out.lines().count(), 1250);
        assert!(out.contains("#2500 "), "{out}");
        let (code, out, _) = run(&cli, repo, &["project", "list", "--board", "7", "--all"]).await;
        assert_eq!(code, 0);
        assert_eq!(out.lines().count(), 2500);
    }
}

/// #827: a board of none, of one page, and of exactly ten: each page one request of the gateway,
/// and no request past the last.
#[tokio::test]
async fn boards_of_none_one_page_and_exactly_a_thousand() {
    for sidecar in forges() {
        let forge = if sidecar {
            Forge::Sidecar
        } else {
            Forge::BuiltIn
        };
        let f = start_api_on(
            project(&["LibOrg/awesome-lib"], &["project:read"]),
            BootstrapMode::Auto,
            true,
            vec![
                board(3, "PVT_n0"),
                board(4, "PVT_n50"),
                board(5, "PVT_n1000"),
            ],
            None,
            forge,
        )
        .await;
        let cli = agent_cli(&f).await;
        let repo = "LibOrg/awesome-lib";
        let item_reads = || {
            recorded(&f.recorder)
                .iter()
                .filter(|c| {
                    c.body
                        .get("query")
                        .and_then(|q| q.as_str())
                        .is_some_and(|q| q.contains("items(first:$first,after:$after)"))
                })
                .count()
        };
        let (code, out, err) = run(&cli, repo, &["project", "summary", "--board", "3"]).await;
        assert_eq!(code, 0, "{err}");
        assert!(out.starts_with("0 items\n"), "{out}");
        assert_eq!(item_reads(), 1);

        let (code, out, err) = run(&cli, repo, &["project", "summary", "--board", "4"]).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.starts_with("50 items\nby Status: Todo 25, Done 25\n"),
            "{out}"
        );
        assert_eq!(item_reads(), 2);

        let (code, out, err) = run(&cli, repo, &["project", "list", "--board", "5", "--all"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(out.lines().count(), 1000);
        assert!(err.is_empty(), "{err}");
        assert_eq!(item_reads(), 2 + 10);
    }
}

/// #827 row 25: every field of a board, a page of `--first` at a time.
#[tokio::test]
async fn project_fields_reads_every_page() {
    for forge in forges() {
        let f = start_api_on(
            project(&["LibOrg/awesome-lib"], &["project:read"]),
            BootstrapMode::Auto,
            true,
            vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
            None,
            if forge {
                Forge::Sidecar
            } else {
                Forge::BuiltIn
            },
        )
        .await;
        let cli = agent_cli(&f).await;
        let (code, out, err) = run(
            &cli,
            "LibOrg/awesome-lib",
            &["project", "fields", "--board", "2", "--first", "1"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("PVTF_status") && out.contains("PVTF_text"),
            "{out}"
        );
    }
}

// ---- comments: the middle of a long discussion ----

#[tokio::test]
async fn pr_comments_offset_reads_the_line_comments_past_the_window() {
    for forge in forges() {
        let (f, cli) = start(&["LibOrg/awesome-lib"], &["pr:read"], forge).await;
        // #6250 holds 250 line comments
        let (code, out, err) = run(
            &cli,
            "LibOrg/awesome-lib",
            &[
                "pr", "comments", "--number", "6250", "--limit", "100", "--offset", "200",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("line comment 201\n"), "{out}");
        assert!(out.contains("line comment 250"), "{out}");
        assert!(!out.contains("line comment 200\n"), "{out}");
        assert!(!out.contains("more on GitHub"), "{out}");
        let sent = gets(&f.recorder, "/pulls/6250/comments");
        assert_eq!(
            sent,
            ["/repos/LibOrg/awesome-lib/pulls/6250/comments?per_page=100&page=3"]
        );
    }
}

#[tokio::test]
async fn comments_offset_reaches_the_middle_and_the_last_page() {
    for forge in forges() {
        let (f, cli) = start(&["LibOrg/awesome-lib"], &["issue:read"], forge).await;
        let repo = "LibOrg/awesome-lib";
        // #8250 holds 250 comments
        let (code, out, err) = run(
            &cli,
            repo,
            &["issue", "comments", "--number", "8250", "--limit", "100"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("(the next 100 of each kind: --offset 100)"),
            "{out}"
        );
        let (code, out, _) = run(
            &cli,
            repo,
            &[
                "issue", "comments", "--number", "8250", "--limit", "100", "--offset", "100",
            ],
        )
        .await;
        assert_eq!(code, 0);
        assert!(out.contains("issue comment 101\n"), "{out}");
        assert!(out.contains("issue comment 200\n"), "{out}");
        assert!(!out.contains("issue comment 100\n"), "{out}");
        assert!(!out.contains("issue comment 201\n"), "{out}");
        assert!(out.contains("the next 100: --offset 200)"), "{out}");
        let (_, out, _) = run(
            &cli,
            repo,
            &[
                "issue", "comments", "--number", "8250", "--limit", "100", "--offset", "200",
            ],
        )
        .await;
        assert!(out.contains("issue comment 250\n") || out.ends_with("issue comment 250"));
        assert!(!out.contains("more on GitHub"), "{out}");
        // an offset inside a page: that page and the next
        let (_, out, _) = run(
            &cli,
            repo,
            &[
                "issue", "comments", "--number", "8250", "--limit", "10", "--offset", "95",
            ],
        )
        .await;
        assert!(out.contains("issue comment 96\n"), "{out}");
        assert!(out.contains("issue comment 105\n"), "{out}");
        assert!(!out.contains("issue comment 106\n"), "{out}");
        let sent = gets(&f.recorder, "/issues/8250/comments");
        assert!(
            sent.iter().any(|p| p.ends_with("per_page=100&page=3")),
            "{sent:?}"
        );
        // it counts from the oldest, so it does not go with --last
        let (code, _, _) = run(
            &cli,
            repo,
            &[
                "issue", "comments", "--number", "8250", "--last", "5", "--offset", "5",
            ],
        )
        .await;
        assert_eq!(code, 2);
    }
}

// ---- boards: archived items (#890) ----

/// #890: boards whose every third item is archived (`PVT_mix<N>`), on both forges.
async fn mixed_boards(sidecar: bool, grants: &[&str]) -> (ApiFixture, AgentCli) {
    let f = start_api_on(
        project(&["LibOrg/awesome-lib"], grants),
        BootstrapMode::Auto,
        true,
        vec![
            board(10, "PVT_mix0"),
            board(11, "PVT_mix60"),
            board(12, "PVT_mix90"),
            board(13, "PVT_mix9"),
        ],
        None,
        if sidecar {
            Forge::Sidecar
        } else {
            Forge::BuiltIn
        },
    )
    .await;
    let cli = agent_cli(&f).await;
    (f, cli)
}

/// The item numbers a `project list` printed, in order.
fn board_numbers(out: &str) -> Vec<u64> {
    out.lines()
        .filter_map(|l| l.split_once('#')?.1.split(' ').next()?.parse().ok())
        .collect()
}

/// The `archivedStates` each board read asked GitHub for; None where it did not ask.
fn archived_states(rec: &Recorder) -> Vec<Option<serde_json::Value>> {
    recorded(rec)
        .into_iter()
        .filter(|c| {
            c.body
                .get("query")
                .and_then(|q| q.as_str())
                .is_some_and(|q| q.contains("items(first:$first,after:$after"))
        })
        .map(|c| c.body.pointer("/variables/archived").cloned())
        .collect()
}

/// #890: `--archived` over none, exactly one page, more pages and the last page; each page one
/// request that asks GitHub for the archived items, and every line marked.
#[tokio::test]
async fn archived_items_of_none_one_page_more_and_the_last() {
    for sidecar in forges() {
        let (f, cli) = mixed_boards(sidecar, &["project:read"]).await;
        let repo = "LibOrg/awesome-lib";
        fn list<'a>(args: &[&'a str]) -> Vec<&'a str> {
            let mut all = vec!["project", "list"];
            all.extend_from_slice(args);
            all
        }

        for flag in ["--archived", "--include-archived"] {
            let (code, out, err) = run(&cli, repo, &list(&["--board", "10", flag])).await;
            assert_eq!((code, out.as_str(), err.as_str()), (0, "", ""), "{flag}");
        }

        // 60 items, 20 of them archived: exactly one page of the default 20
        let (code, out, err) = run(&cli, repo, &list(&["--board", "11", "--archived"])).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            board_numbers(&out),
            (1..=20).map(|k| k * 3).collect::<Vec<u64>>()
        );
        assert!(out.lines().all(|l| l.ends_with(" (archived)")), "{out}");
        assert!(err.is_empty(), "{err}");

        // 90 items, 30 archived: a page, the line naming the next, then the last
        let (code, out, err) = run(&cli, repo, &list(&["--board", "12", "--archived"])).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(out.lines().count(), 20);
        assert!(
            err.contains("20 of 30 items shown; the next page: --after I_20"),
            "{err}"
        );
        let (code, out, err) = run(
            &cli,
            repo,
            &list(&["--board", "12", "--archived", "--after", "I_20"]),
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            board_numbers(&out),
            (21..=30).map(|k| k * 3).collect::<Vec<u64>>()
        );
        assert!(err.is_empty(), "{err}");

        let (code, out, err) =
            run(&cli, repo, &list(&["--board", "12", "--archived", "--all"])).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(out.lines().count(), 30);
        assert!(err.is_empty(), "{err}");

        // every read asked for the archived items, and nothing else did
        let asked = archived_states(&f.recorder);
        assert_eq!(asked.len(), 2 + 1 + 2 + 1);
        assert_eq!(
            asked[1],
            Some(serde_json::json!(["ARCHIVED", "NOT_ARCHIVED"]))
        );
        assert!(
            asked
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != 1)
                .all(|(_, a)| a == &Some(serde_json::json!(["ARCHIVED"]))),
            "{asked:?}"
        );
    }
}

/// #890: archived and live items in one listing, paged by one cursor, filtered, as JSON, and
/// counted; the live listing stays what it was.
#[tokio::test]
async fn archived_and_live_items_mixed() {
    for sidecar in forges() {
        let (f, cli) = mixed_boards(sidecar, &["project:read"]).await;
        let repo = "LibOrg/awesome-lib";

        // without a flag: the items on the board, their lines unmarked, GitHub asked as before
        let (code, out, err) = run(&cli, repo, &["project", "list", "--board", "13"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(board_numbers(&out), [1, 2, 4, 5, 7, 8]);
        assert!(!out.contains("archived"), "{out}");
        assert_eq!(
            out.lines().next(),
            Some("LibOrg/awesome-lib#1 PVTI_big1  Status: Todo  item 1")
        );
        assert_eq!(archived_states(&f.recorder), [None]);
        let live_query = recorded(&f.recorder)
            .into_iter()
            .find_map(|c| c.body.get("query")?.as_str().map(str::to_string))
            .unwrap();
        assert!(!live_query.contains("isArchived"), "{live_query}");

        // both, a page of 6 and then the rest: only the archived lines are marked
        let (code, out, err) = run(
            &cli,
            repo,
            &[
                "project",
                "list",
                "--board",
                "13",
                "--include-archived",
                "--first",
                "6",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(board_numbers(&out), [1, 2, 3, 4, 5, 6]);
        let marked: Vec<u64> = board_numbers(
            &out.lines()
                .filter(|l| l.ends_with(" (archived)"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        assert_eq!(marked, [3, 6]);
        assert!(
            err.contains("6 of 9 items shown; the next page: --after I_6"),
            "{err}"
        );
        let (code, out, err) = run(
            &cli,
            repo,
            &[
                "project",
                "list",
                "--board",
                "13",
                "--include-archived",
                "--after",
                "I_6",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(board_numbers(&out), [7, 8, 9]);
        assert!(
            out.lines().last().unwrap().ends_with(" (archived)"),
            "{out}"
        );
        assert!(err.is_empty(), "{err}");

        // with a filter: the whole board of both, narrowed
        let (code, out, err) = run(
            &cli,
            repo,
            &[
                "project",
                "list",
                "--board",
                "13",
                "--include-archived",
                "--status",
                "Done",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(board_numbers(&out), [2, 4, 6, 8]);
        assert!(
            out.contains("#6 PVTI_big6  Status: Done  item 6 (archived)\n"),
            "{out}"
        );

        // --json says which is which, live items included
        let (code, out, err) = run(
            &cli,
            repo,
            &[
                "project",
                "list",
                "--board",
                "13",
                "--include-archived",
                "--all",
                "--json",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        let items: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        let archived: Vec<u64> = items
            .iter()
            .filter(|i| i["archived"] == true)
            .map(|i| i["number"].as_u64().unwrap())
            .collect();
        assert_eq!(items.len(), 9);
        assert_eq!(archived, [3, 6, 9]);
        assert!(items.iter().all(|i| i["archived"].is_boolean()), "{out}");

        let (code, out, err) = run(
            &cli,
            repo,
            &["project", "list", "--board", "13", "--archived", "--json"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        let items: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        assert_eq!(items.len(), 3);
        assert!(items.iter().all(|i| i["archived"] == true), "{out}");

        // summary counts what it is asked to
        let (code, out, err) = run(
            &cli,
            repo,
            &["project", "summary", "--board", "13", "--archived"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.starts_with("3 items\nby Status: Todo 2, Done 1\n"),
            "{out}"
        );

        // one or the other
        let (code, _, err) = run(
            &cli,
            repo,
            &[
                "project",
                "list",
                "--board",
                "13",
                "--archived",
                "--include-archived",
            ],
        )
        .await;
        assert_eq!(code, 2, "{err}");
    }
}

/// #890: `project archive` / `unarchive` under `project:update_item`, and refused without it.
#[tokio::test]
async fn archive_and_unarchive_take_update_item() {
    for sidecar in forges() {
        let (f, cli) = mixed_boards(sidecar, &["project:read", "project:update_item"]).await;
        let repo = "LibOrg/awesome-lib";
        for (cmd, mutation) in [
            ("archive", "archiveProjectV2Item"),
            ("unarchive", "unarchiveProjectV2Item"),
        ] {
            let (code, out, err) = run(
                &cli,
                repo,
                &["project", cmd, "--board", "13", "--item-id", "PVTI_big3"],
            )
            .await;
            assert_eq!(code, 0, "{err}");
            assert_eq!(out, format!("{cmd}d PVTI_big3\n"));
            let sent = recorded(&f.recorder)
                .into_iter()
                .rev()
                .find(|c| {
                    c.body
                        .get("query")
                        .and_then(|q| q.as_str())
                        .is_some_and(|q| q.contains("mutation"))
                })
                .unwrap();
            let q = sent.body["query"].as_str().unwrap();
            assert!(q.contains(&format!(" {mutation}(input:")), "{q}");
            assert_eq!(sent.body["variables"]["item"], "PVTI_big3");
            assert_eq!(sent.body["variables"]["project"], "PVT_mix9");
        }
        // the audit says which item on which board, not only the repository of the call
        let audit = std::fs::read_to_string(&f.audit_path).unwrap();
        for cmd in ["archive", "unarchive"] {
            let line = audit
                .lines()
                .find(|l| l.contains("\"api_ok\"") && l.contains(&format!("/project/{cmd}\"")))
                .unwrap_or_else(|| panic!("{audit}"));
            assert!(line.contains("\"item_id\":\"PVTI_big3\""), "{line}");
            assert!(line.contains("\"board\":\"13\""), "{line}");
        }

        let (f, cli) = mixed_boards(sidecar, &["project:read"]).await;
        let (code, out, err) = run(
            &cli,
            repo,
            &[
                "project",
                "archive",
                "--board",
                "13",
                "--item-id",
                "PVTI_big3",
            ],
        )
        .await;
        assert_eq!(code, 1, "{out}");
        assert!(err.contains("project:update_item"), "{err}");
        assert!(
            !recorded(&f.recorder).iter().any(|c| c
                .body
                .get("query")
                .and_then(|q| q.as_str())
                .is_some_and(|q| q.contains("mutation"))),
            "nothing reached GitHub"
        );
        let audit = std::fs::read_to_string(&f.audit_path).unwrap();
        let line = audit
            .lines()
            .find(|l| l.contains("\"api_error\"") && l.contains("/project/archive\""))
            .unwrap_or_else(|| panic!("{audit}"));
        assert!(line.contains("\"item_id\":\"PVTI_big3\""), "{line}");
    }
}

/// #890: a gateway before #890 ignores `archived` and lists the live board; its items say
/// nothing of being archived, so `--archived` is refused rather than shown that board.
#[tokio::test]
async fn archived_from_an_older_gateway_is_refused() {
    let (_f, cli) = start(&["LibOrg/awesome-lib"], &["project:read"], false).await;
    let old = fixed_gateway(
        serde_json::json!({"ok": true, "raw": {"data": {"node": {"title": "B",
        "items": {"totalCount": 1, "pageInfo": {"hasNextPage": false, "endCursor": "C"},
            "nodes": [{"id": "PVTI_1", "type": "ISSUE", "updatedAt": "2026-12-01T00:00:00Z",
                "content": {"number": 1, "title": "live", "updatedAt": "2026-12-01T00:00:00Z"},
                "fieldValues": {"nodes": []}}]}}}}}),
    )
    .await;
    std::fs::write(
        &cli.env_file,
        format!(
            "SEKIMORE_ENDPOINT=http://{old}\nSEKIMORE_TOKEN=t\nSEKIMORE_TOKEN_EXPIRES=2999-01-01T00:00:00Z\n"
        ),
    )
    .unwrap();
    let repo = "LibOrg/awesome-lib";
    for args in [
        &["project", "list", "--board", "2", "--archived"][..],
        &[
            "project",
            "list",
            "--board",
            "2",
            "--include-archived",
            "--all",
        ][..],
        &["project", "list", "--board", "2", "--archived", "--json"][..],
        &["project", "summary", "--board", "2", "--archived"][..],
    ] {
        let (code, out, err) = run(&cli, repo, args).await;
        assert_eq!(code, 1, "{args:?}: {out}");
        assert!(err.contains("needs sekimore-gw 0.3.4"), "{err}");
        assert!(out.is_empty(), "{out}");
    }
    // without the flags, the board is what it is
    let (code, out, _) = run(&cli, repo, &["project", "list", "--board", "2"]).await;
    assert_eq!(code, 0);
    assert!(out.contains("#1 PVTI_1  live"), "{out}");
}
