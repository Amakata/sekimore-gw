//! #826: sub-issues through the relay, at the agent's own exit: the `sgw-agent` process, what it
//! prints and its exit code, and what reached the mock GitHub. Every case runs with the github
//! forge relay built in and as a sidecar on a socket.

mod common;

use common::*;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::policy::{Mode, Project, RepoPolicy};

const AWESOME: &str = "LibOrg/awesome-lib";
const OTHER: &str = "LibOrg/other-lib";

/// Two read-write repositories on github.com, a read-only one, and one on the GHE.
fn project(grants: &[&str]) -> Project {
    let mut p = Project::new("case-a")
        .with_repo(AWESOME, Mode::ReadWrite, &["main"])
        .with_repo(OTHER, Mode::ReadWrite, &["main"])
        .with_repo("VendorOrg/reference-impl", Mode::ReadOnly, &[]);
    let mut ghe = RepoPolicy::new("Corp/tool", Mode::ReadWrite);
    ghe.host = "ghe.example.com".into();
    p.repos.push(ghe);
    for g in grants {
        p = p.grant(g);
    }
    p
}

const ALL: &[&str] = &["issue:read", "issue:update", "issue:create", "issue:label"];

async fn start(grants: &[&str], forge: Forge) -> (ApiFixture, AgentCli) {
    let f = start_api_on(
        project(grants),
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

fn forges() -> [Forge; 2] {
    [Forge::BuiltIn, Forge::Sidecar]
}

async fn run(cli: &AgentCli, args: &[&str]) -> (i32, String, String) {
    let mut all = vec!["--repo", AWESOME, "github"];
    all.extend_from_slice(args);
    sgw_agent(cli, &all).await
}

/// The calls that changed something upstream.
fn writes(rec: &Recorder) -> Vec<Recorded> {
    recorded(rec)
        .into_iter()
        .filter(|c| c.method != "GET")
        .collect()
}

/// The pages of a sub-issue listing that were read.
fn list_reads(rec: &Recorder) -> Vec<String> {
    recorded(rec)
        .into_iter()
        .filter(|c| c.method == "GET" && c.path.contains("/sub_issues"))
        .map(|c| c.path)
        .collect()
}

#[tokio::test]
async fn add_links_each_child_by_its_id_here_and_in_another_project_repository() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        let (code, out, err) = run(
            &cli,
            &[
                "issue",
                "sub",
                "add",
                "--number",
                "900",
                "--sub",
                "901",
                "--sub",
                "LibOrg/other-lib#902,#903",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "added #901 as a sub-issue of #900\n\
             added LibOrg/other-lib#902 as a sub-issue of #900\n\
             added #903 as a sub-issue of #900\n"
        );
        let w = writes(&f.recorder);
        assert_eq!(w.len(), 3, "{w:?}");
        for (call, (repo, n)) in w.iter().zip([(AWESOME, 901), (OTHER, 902), (AWESOME, 903)]) {
            assert_eq!(call.method, "POST");
            assert_eq!(
                call.path,
                "/api/v3/repos/LibOrg/awesome-lib/issues/900/sub_issues"
            );
            // the id, read from the child's own repository, never its number
            assert_eq!(
                call.body,
                serde_json::json!({"sub_issue_id": fixture_issue_id(repo, n)})
            );
        }
        let gets: Vec<String> = recorded(&f.recorder)
            .into_iter()
            .filter(|c| c.method == "GET")
            .map(|c| c.path)
            .collect();
        assert!(gets.contains(&"/api/v3/repos/LibOrg/other-lib/issues/902".to_string()));
        // the audit names the children, not only the parent's repository
        let audit = std::fs::read_to_string(f.dir.path().join("audit.jsonl")).unwrap();
        let line = audit
            .lines()
            .find(|l| l.contains("api_ok") && l.contains("/issue/sub/add"))
            .unwrap_or_else(|| panic!("{audit}"));
        assert!(line.contains("LibOrg/other-lib#902"), "{line}");
    }
}

#[tokio::test]
async fn remove_unlinks_with_the_singular_endpoint() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        let (code, out, err) = run(
            &cli,
            &[
                "issue",
                "sub",
                "remove",
                "--number",
                "900",
                "--sub",
                "LibOrg/other-lib#902",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "removed LibOrg/other-lib#902 from the sub-issues of #900\n"
        );
        let w = writes(&f.recorder);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].method, "DELETE");
        assert_eq!(
            w[0].path,
            "/api/v3/repos/LibOrg/awesome-lib/issues/900/sub_issue"
        );
        assert_eq!(
            w[0].body,
            serde_json::json!({"sub_issue_id": fixture_issue_id(OTHER, 902)})
        );
    }
}

#[tokio::test]
async fn list_reads_every_page_whatever_the_count() {
    for forge in forges() {
        let (f, cli) = start(&["issue:read"], forge).await;

        // none
        let (code, out, err) = run(&cli, &["issue", "sub", "list", "--number", "900"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, "#900 has no sub-issues\n");
        assert_eq!(list_reads(&f.recorder).len(), 1);

        // exactly one page: one request, no second one to find it empty
        f.recorder.lock().unwrap().clear();
        let (code, out, err) = run(&cli, &["issue", "sub", "list", "--number", "901"]).await;
        assert_eq!(code, 0, "{err}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 30, "{out}");
        assert_eq!(lines[0], "#10001 [open] sub 10001");
        assert_eq!(lines[2], "#10003 [closed] sub 10003");
        assert_eq!(list_reads(&f.recorder).len(), 1);

        // more than one page, ending on a short one: all of it, page by page
        f.recorder.lock().unwrap().clear();
        let (code, out, err) = run(&cli, &["issue", "sub", "list", "--number", "902"]).await;
        assert_eq!(code, 0, "{err}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 75, "{out}");
        assert_eq!(lines[74], "#10075 [closed] sub 10075");
        let reads = list_reads(&f.recorder);
        assert_eq!(reads.len(), 3, "{reads:?}");
        for (i, r) in reads.iter().enumerate() {
            assert!(r.ends_with(&format!("page={}", i + 1)), "{r}");
        }

        // --json: the same items, by name
        let (code, out, err) =
            run(&cli, &["issue", "sub", "list", "--number", "902", "--json"]).await;
        assert_eq!(code, 0, "{err}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["sub_issues"].as_array().unwrap().len(), 75);
        assert_eq!(v["sub_issues"][0]["repository"], AWESOME);
        assert_eq!(v["sub_issues"][0]["number"], 10001);
        assert_eq!(v["hidden"], 0);
    }
}

#[tokio::test]
async fn list_names_a_child_elsewhere_in_the_project_and_counts_one_outside_it() {
    for forge in forges() {
        let (_f, cli) = start(&["issue:read"], forge).await;
        let (code, out, err) = run(&cli, &["issue", "sub", "list", "--number", "903"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "#920 [open] sub 920\n\
             LibOrg/other-lib#921 [closed] sub 921\n\
             1 more in repositories this project cannot read, not shown\n"
        );
        let (_, json, _) = run(&cli, &["issue", "sub", "list", "--number", "903", "--json"]).await;
        assert!(!json.contains("Secret"), "{json}");
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["sub_issues"].as_array().unwrap().len(), 2);
        assert_eq!(v["hidden"], 1);
    }
}

#[tokio::test]
async fn create_with_a_parent_opens_then_links_the_new_issue() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        let (code, out, err) = run(
            &cli,
            &[
                "issue",
                "create",
                "--title",
                "t",
                "--labels",
                "bug",
                "--parent",
                "LibOrg/other-lib#900",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "#7 https://github.example/issues/7\nsub-issue of LibOrg/other-lib#900\n"
        );
        let w = writes(&f.recorder);
        assert_eq!(w.len(), 2, "{w:?}");
        assert_eq!(w[0].path, "/api/v3/repos/LibOrg/awesome-lib/issues");
        assert_eq!(w[0].body["labels"], serde_json::json!(["bug"]));
        assert_eq!(
            w[1].path,
            "/api/v3/repos/LibOrg/other-lib/issues/900/sub_issues"
        );
        // the id the create answered with
        assert_eq!(w[1].body, serde_json::json!({"sub_issue_id": 7007}));
    }
}

#[tokio::test]
async fn create_with_a_parent_that_is_missing_opens_nothing() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        let (code, _, err) = run(
            &cli,
            &["issue", "create", "--title", "t", "--parent", "999"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("404"), "{err}");
        assert!(writes(&f.recorder).is_empty());

        let (code, _, err) = run(
            &cli,
            &["issue", "create", "--title", "t", "--parent", "950"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("is a pull request"), "{err}");
        assert!(writes(&f.recorder).is_empty());
    }
}

#[tokio::test]
async fn a_child_outside_the_project_or_read_only_is_refused_before_github() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        for (child, why) in [
            ("Other/Secret#1", "not in project"),
            ("VendorOrg/reference-impl#3", "read-only"),
        ] {
            for verb in ["add", "remove"] {
                let (code, out, err) = run(
                    &cli,
                    &[
                        "issue", "sub", verb, "--number", "900", "--sub", "901", "--sub", child,
                    ],
                )
                .await;
                assert_eq!(code, 1, "{child} {verb}: {out}");
                assert!(err.contains(why), "{child} {verb}: {err}");
            }
            let (code, _, err) = run(
                &cli,
                &["issue", "create", "--title", "t", "--parent", child],
            )
            .await;
            assert_eq!(code, 1);
            assert!(err.contains(why), "{child}: {err}");
        }
        assert!(recorded(&f.recorder).is_empty(), "nothing reaches GitHub");
    }
}

#[tokio::test]
async fn a_child_on_another_upstream_is_refused_before_github() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        let (code, _, err) = run(
            &cli,
            &[
                "issue",
                "sub",
                "add",
                "--number",
                "900",
                "--sub",
                "ghe.example.com/Corp/tool#901",
            ],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("on its parent's server"), "{err}");
        assert!(recorded(&f.recorder).is_empty());
        assert!(recorded(&f.ghe_recorder).is_empty());
    }
}

#[tokio::test]
async fn each_needs_its_own_permission_and_a_refusal_reaches_nothing() {
    for forge in forges() {
        // reading is not linking
        let (f, cli) = start(&["issue:read"], forge).await;
        let (code, _, err) = run(
            &cli,
            &["issue", "sub", "add", "--number", "900", "--sub", "901"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("issue:update"), "{err}");
        // creating alone does not link
        let (code, _, err) = run(
            &cli,
            &["issue", "create", "--title", "t", "--parent", "900"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("issue:create"), "{err}");
        assert!(recorded(&f.recorder).is_empty());

        let (f, cli) = start(&["issue:create"], Forge::BuiltIn).await;
        let (code, _, err) = run(
            &cli,
            &["issue", "create", "--title", "t", "--parent", "900"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("issue:update"), "{err}");
        // linking alone does not create
        let (g, gcli) = start(&["issue:update"], Forge::BuiltIn).await;
        let (code, _, err) = run(
            &gcli,
            &["issue", "create", "--title", "t", "--parent", "900"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("issue:create"), "{err}");
        // listing is reading
        let (code, _, err) = run(&gcli, &["issue", "sub", "list", "--number", "901"]).await;
        assert_eq!(code, 1);
        assert!(err.contains("issue:read"), "{err}");
        assert!(recorded(&f.recorder).is_empty());
        assert!(recorded(&g.recorder).is_empty());
    }
}

#[tokio::test]
async fn a_server_without_sub_issues_says_so() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        // on the GHE, as `host/Org/Repo`
        let (code, _, err) = sgw_agent(
            &cli,
            &[
                "--repo",
                "ghe.example.com/Corp/tool",
                "github",
                "issue",
                "sub",
                "list",
                "--number",
                "960",
            ],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("does not support sub-issues"), "{err}");
        // the listing, then the probe that tells "no such server feature" from other 404s
        assert_eq!(list_reads(&f.ghe_recorder).len(), 2);
        assert!(recorded(&f.recorder).is_empty());

        // create --parent opens nothing on such a server
        let (code, _, err) = sgw_agent(
            &cli,
            &[
                "--repo",
                "ghe.example.com/Corp/tool",
                "github",
                "issue",
                "create",
                "--title",
                "t",
                "--parent",
                "960",
            ],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("does not support sub-issues"), "{err}");
        assert!(writes(&f.ghe_recorder).is_empty(), "nothing is opened");

        for verb in ["add", "remove"] {
            let (code, _, err) = sgw_agent(
                &cli,
                &[
                    "--repo",
                    "ghe.example.com/Corp/tool",
                    "github",
                    "issue",
                    "sub",
                    verb,
                    "--number",
                    "960",
                    "--sub",
                    "901",
                ],
            )
            .await;
            assert_eq!(code, 1);
            assert!(err.contains("does not support sub-issues"), "{verb}: {err}");
        }
        // an issue that is not there is not a server without sub-issues
        let (code, _, err) = run(&cli, &["issue", "sub", "list", "--number", "999"]).await;
        assert_eq!(code, 1);
        assert!(err.contains("404"), "{err}");
        assert!(!err.contains("does not support"), "{err}");
    }
}

#[tokio::test]
async fn githubs_own_refusal_and_what_was_done_before_it_are_shown() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        // #970 already has a parent: GitHub's words, and the one after it is not tried
        let (code, _, err) = run(
            &cli,
            &[
                "issue",
                "sub",
                "add",
                "--number",
                "900",
                "--sub",
                "901,970,902",
            ],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("Sub issue may only have one parent"), "{err}");
        assert!(
            err.contains("added #901 as a sub-issue of #900\n#970: "),
            "{err}"
        );
        assert_eq!(writes(&f.recorder).len(), 2);
    }
}

#[tokio::test]
async fn a_child_that_is_missing_or_a_pull_request_stops_the_command_before_any_link() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        for (bad, why) in [("999", "404"), ("950", "only an issue can be a sub-issue")] {
            for verb in ["add", "remove"] {
                let list = format!("901,{bad},902");
                let (code, _, err) = run(
                    &cli,
                    &["issue", "sub", verb, "--number", "900", "--sub", &list],
                )
                .await;
                assert_eq!(code, 1);
                assert!(
                    err.contains(&format!("#{bad}: ")) && err.contains(why),
                    "{err}"
                );
                assert!(!err.contains("added") && !err.contains("removed"), "{err}");
            }
        }
        assert!(writes(&f.recorder).is_empty());
    }
}

#[tokio::test]
async fn an_issue_opened_but_not_linked_is_named_so_it_is_not_opened_twice() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        let (code, out, err) = run(
            &cli,
            &["issue", "create", "--title", "t", "--parent", "971"],
        )
        .await;
        assert_eq!(code, 1, "{out}");
        assert!(
            err.contains(
                "opened #7 (https://github.example/issues/7) but did not make it a sub-issue of #971: "
            ),
            "{err}"
        );
        assert!(err.contains("Sub issue may only have one parent"), "{err}");
        let w = writes(&f.recorder);
        assert_eq!(w.len(), 2, "{w:?}");
        assert_eq!(w[0].path, "/api/v3/repos/LibOrg/awesome-lib/issues");
    }
}

#[tokio::test]
async fn adding_a_child_already_under_this_parent_changes_nothing() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        let (code, out, err) = run(
            &cli,
            &["issue", "sub", "add", "--number", "900", "--sub", "913,901"],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "#913 is already a sub-issue of #900\nadded #901 as a sub-issue of #900\n"
        );
        let w = writes(&f.recorder);
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(
            w[0].body,
            serde_json::json!({"sub_issue_id": fixture_issue_id(AWESOME, 901)})
        );
        // #913's parent is #900 of awesome-lib, not of other-lib: there it is linked again
        f.recorder.lock().unwrap().clear();
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "--repo",
                OTHER,
                "github",
                "issue",
                "sub",
                "add",
                "--number",
                "900",
                "--sub",
                "LibOrg/awesome-lib#913",
            ],
        )
        .await;
        assert_eq!(code, 0, "{err}");
        assert!(out.starts_with("added "), "{out}");
        assert_eq!(writes(&f.recorder).len(), 1);
    }
}

#[tokio::test]
async fn removing_a_child_that_is_not_linked_passes_githubs_404_on() {
    for forge in forges() {
        let (_f, cli) = start(ALL, forge).await;
        let (code, _, err) = run(
            &cli,
            &["issue", "sub", "remove", "--number", "900", "--sub", "914"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("HTTP 404"), "{err}");
        assert!(err.contains("is #914 a sub-issue of #900?"), "{err}");
        assert!(!err.contains("does not support"), "{err}");
    }
}

#[tokio::test]
async fn listing_a_pull_request_says_it_is_one() {
    for forge in forges() {
        let (_f, cli) = start(&["issue:read"], forge).await;
        let (code, _, err) = run(&cli, &["issue", "sub", "list", "--number", "950"]).await;
        assert_eq!(code, 1);
        assert!(err.contains("is a pull request"), "{err}");
        assert!(!err.contains("does not support"), "{err}");
    }
}

/// A repository whose `issue:read` the project withholds is outside, for what a parent shows.
#[tokio::test]
async fn a_repository_without_issue_read_is_not_shown_from_a_parent() {
    for forge in forges() {
        let mut p = project(&["issue:read"]);
        p.repos[1].deny = vec!["issue:read".into()];
        let f = start_api_on(p, BootstrapMode::Auto, true, vec![], None, forge).await;
        let cli = agent_cli(&f).await;
        let (code, out, err) = run(&cli, &["issue", "sub", "list", "--number", "903"]).await;
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            out,
            "#920 [open] sub 920\n2 more in repositories this project cannot read, not shown\n"
        );
        let (_, out, _) = run(&cli, &["issue", "view", "--number", "910"]).await;
        assert!(
            out.contains("\nparent: an issue in a repository outside this project\n"),
            "{out}"
        );
        assert!(!out.contains("other-lib"), "{out}");
    }
}

#[tokio::test]
async fn pull_requests_are_neither_parents_nor_children() {
    for forge in forges() {
        let (f, cli) = start(ALL, forge).await;
        let (code, _, err) = run(
            &cli,
            &["issue", "sub", "add", "--number", "950", "--sub", "901"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("only an issue has sub-issues"), "{err}");
        let (code, _, err) = run(
            &cli,
            &["issue", "sub", "add", "--number", "900", "--sub", "950"],
        )
        .await;
        assert_eq!(code, 1);
        assert!(err.contains("only an issue can be a sub-issue"), "{err}");
        assert!(writes(&f.recorder).is_empty());
    }
}

#[tokio::test]
async fn view_shows_the_parent_and_the_sub_issue_count() {
    for forge in forges() {
        let (_f, cli) = start(&["issue:read"], forge).await;
        let (code, out, err) = run(&cli, &["issue", "view", "--number", "910"]).await;
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("\nparent: LibOrg/other-lib#900\nsub-issues: 1 of 3 closed (33%)\n"),
            "{out}"
        );
        let (_, json, _) = run(&cli, &["issue", "view", "--number", "910", "--json"]).await;
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            v["parent"],
            serde_json::json!({"repository": OTHER, "number": 900})
        );
        assert_eq!(v["sub_issues"]["total"], 3);

        // a parent outside the project is said to exist, not named
        let (_, out, _) = run(&cli, &["issue", "view", "--number", "911"]).await;
        assert!(
            out.contains("\nparent: an issue in a repository outside this project\n"),
            "{out}"
        );
        assert!(!out.contains("Secret"), "{out}");
        let (_, json, _) = run(&cli, &["issue", "view", "--number", "911", "--json"]).await;
        assert!(!json.contains("Secret"), "{json}");

        // neither: the view is what it was
        let (_, out, _) = run(&cli, &["issue", "view", "--number", "912"]).await;
        assert!(
            !out.contains("parent:") && !out.contains("sub-issues:"),
            "{out}"
        );
        let (_, json, _) = run(&cli, &["issue", "view", "--number", "912", "--json"]).await;
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(
            v.get("parent").is_none() && v.get("sub_issues").is_none(),
            "{v}"
        );
        assert!(v.get("parent_outside_project").is_none(), "{v}");
    }
}

/// What a gateway from before #826 was asked.
type Asked = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// A gateway from before #826: every sub-issue endpoint is unknown to it, answered as its API
/// answers one (404, `unknown endpoint <path>`). It records the paths it was asked.
async fn gateway_before_826() -> (std::net::SocketAddr, Asked) {
    use http_body_util::Full;
    use hyper::service::service_fn;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let asked: Asked = Default::default();
    let seen = asked.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let path = req.uri().path().to_string();
                    seen.lock().unwrap().push(path.clone());
                    async move {
                        let body = serde_json::json!({"ok": false, "error": format!("unknown endpoint {path}")});
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(404)
                                .header("content-type", "application/json")
                                .body(Full::new(bytes::Bytes::from(body.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, asked)
}

/// #826: the new CLI against a gateway that predates sub-issues says which version it needs,
/// and `issue create --parent` asks only the new endpoint, so nothing is opened unlinked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_that_predates_sub_issues_is_named_and_nothing_is_opened() {
    let (addr, asked) = gateway_before_826().await;
    let dir = tempfile::tempdir().unwrap();
    let env_file = dir.path().join("env");
    std::fs::write(
        &env_file,
        format!(
            "SEKIMORE_ENDPOINT=http://{addr}\nSEKIMORE_TOKEN=skm_{}\nSEKIMORE_TOKEN_EXPIRES=2999-01-01T00:00:00Z\n",
            "1".repeat(64)
        ),
    )
    .unwrap();
    let cases: [&[&str]; 4] = [
        &["issue", "sub", "add", "--number", "900", "--sub", "901"],
        &["issue", "sub", "remove", "--number", "900", "--sub", "901"],
        &["issue", "sub", "list", "--number", "900"],
        &["issue", "create", "--title", "t", "--parent", "900"],
    ];
    for args in cases {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sgw-agent"));
        c.env_remove("SEKIMORE_TOKEN")
            .env_remove("SEKIMORE_TOKEN_EXPIRES")
            .env_remove("SEKIMORE_ENDPOINT")
            .env_remove("SEKIMORE_ENV_OVERRIDE")
            .env_remove("SEKIMORE_REPO")
            .env("SEKIMORE_AGENT_ENV_FILE", &env_file)
            .env("SEKIMORE_RELAYS_FILE", dir.path().join("relays.json"))
            .env("SEKIMORE_LANG", "en")
            .args(["--repo", AWESOME, "github"])
            .args(args);
        let out = tokio::task::spawn_blocking(move || c.output().unwrap())
            .await
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
        assert!(
            err.contains(
                "the gateway doesn't support sub-issues; it needs sekimore-gw 0.3.2-beta.13 or later"
            ),
            "{args:?}: {err}"
        );
    }
    // after a failure the CLI asks /whoami whether its token was the reason; nothing else
    let asked: Vec<String> = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p != "/whoami")
        .cloned()
        .collect();
    assert_eq!(
        asked,
        [
            "/issue/sub/add",
            "/issue/sub/remove",
            "/issue/sub/list",
            "/issue/sub/create"
        ]
    );
}
