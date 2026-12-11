//! #652: lists for team work. The rule the operator set: a 0.3.1 command line gives the same text
//! and the same `--json` keys (new keys may be added, and a line only gains what is appended at
//! its end); a new permission is refused unless granted, at every layer.
//!
//! Runs over both transports (`SEKIMORE_TEST_FORGE=socket` for the sidecar).

/// #652 took `milestone` as a first word of the CLI. A 0.3.1 configuration with a command
/// sidecar of that name loads as it did, and the sidecar keeps the name and its permissions.
#[test]
fn a_031_config_with_a_sidecar_named_milestone_still_loads() {
    let text = r#"
domain_handlers:
  github.com: { handler: github }
relay:
  project:
    name: case-cmd
    permissions: [pr:read, milestone:read]
    repos:
      - { name: Org/App, mode: read-write }
  sidecars:
    milestone: { socket: /run/sekimore/milestone.sock, resources: [milestone] }
"#;
    let r = sekimore_relay::config::parse(Path::new("test.yml"), text)
        .expect("a 0.3.1 configuration loads")
        .resolve()
        .expect("and resolves");
    assert_eq!(r.project.granted_commands(), ["milestone:read"]);
}

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use common::*;
use sekimore_relay::api::types::ApiRequest;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::policy::Project;

fn req(repo: &str) -> ApiRequest {
    ApiRequest {
        repo: repo.to_string(),
        ..Default::default()
    }
}

/// The keys of every item of a listing's `raw`.
fn keys_of(raw: &serde_json::Value) -> Vec<BTreeSet<String>> {
    raw.as_array()
        .expect("an array")
        .iter()
        .map(|i| i.as_object().expect("an object").keys().cloned().collect())
        .collect()
}

fn set(keys: &[&str]) -> BTreeSet<String> {
    keys.iter().map(|k| k.to_string()).collect()
}

/// A 0.3.1 line is kept as it was, or kept up to its closing `)` with the rest appended inside it.
fn keeps(old: &str, new: &str) -> bool {
    new == old
        || old
            .strip_suffix(')')
            .is_some_and(|head| new.starts_with(&format!("{head}, ")) && new.ends_with(')'))
}

fn assert_keeps(old: &[&str], msg: &str) {
    let new: Vec<&str> = msg.lines().collect();
    assert_eq!(new.len(), old.len(), "{msg}");
    for (o, n) in old.iter().zip(&new) {
        assert!(keeps(o, n), "0.3.1 printed {o:?}, now {n:?}");
    }
}

fn lines(resp: &sekimore_relay::api::types::ApiResponse) -> Vec<String> {
    resp.message
        .as_deref()
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

fn numbers(raw: &serde_json::Value) -> Vec<u64> {
    raw.as_array()
        .expect("array")
        .iter()
        .map(|i| i["number"].as_u64().unwrap())
        .collect()
}

// ---- what 0.3.1 printed, pinned ----

const ISSUE_KEYS_031: &[&str] = &[
    "number",
    "title",
    "state",
    "author",
    "labels",
    "assignees",
    "comments",
    "html_url",
];
const PR_KEYS_031: &[&str] = &[
    "number",
    "title",
    "state",
    "draft",
    "author",
    "head",
    "base",
    "assignees",
    "html_url",
];
const SEARCH_KEYS_031: &[&str] = &[
    "number",
    "title",
    "state",
    "kind",
    "repository",
    "author",
    "html_url",
    "updated_at",
];

#[tokio::test]
async fn a_031_issue_list_prints_what_031_printed() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let (code, resp) = post(
        f.addr,
        "/issue/list",
        Some(&f.token),
        &req("LibOrg/awesome-lib"),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    // Nothing new to say about these two, so not a character changes
    assert_eq!(
        resp.message.as_deref(),
        Some(
            "#47 [open] Crash on empty input (alice, 3 comments)\n\
             #52 [open] Retry the upload (alice, 0 comments, assignees: bob, carol)"
        )
    );
    let raw = resp.raw.expect("raw");
    for k in keys_of(&raw) {
        assert!(k.is_superset(&set(ISSUE_KEYS_031)), "{k:?}");
        assert!(k.is_superset(&set(&["milestone", "updated_at"])), "{k:?}");
    }
    // the same request upstream as 0.3.1 sent
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 1, "{rec:?}");
    assert_eq!(
        rec[0].path,
        "/api/v3/repos/LibOrg/awesome-lib/issues?state=open&per_page=20"
    );
}

#[tokio::test]
async fn a_031_pr_list_prints_what_031_printed() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        base: "main".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/pr/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let msg = resp.message.clone().unwrap_or_default();
    assert_keeps(
        &[
            "#41 [open] Older change (alice, main ← sekimore/topic)",
            "#43 [open, draft] Tidy the parser (alice, main ← sekimore/parser, assignees: bob)",
        ],
        &msg,
    );
    // #41 has nothing new: its line is 0.3.1's. #43 waits on carol and is approved.
    assert_eq!(
        lines(&resp),
        [
            "#41 [open] Older change (alice, main ← sekimore/topic)",
            "#43 [open, draft] Tidy the parser (alice, main ← sekimore/parser, assignees: bob, \
             review requested: carol, approved)",
        ]
    );
    let raw = resp.raw.expect("raw");
    for k in keys_of(&raw) {
        assert!(k.is_superset(&set(PR_KEYS_031)), "{k:?}");
        assert!(
            k.is_superset(&set(&[
                "labels",
                "milestone",
                "requested_reviewers",
                "review_decision",
                "updated_at"
            ])),
            "{k:?}"
        );
    }
    assert_eq!(raw[0]["review_decision"], "none");
    assert_eq!(raw[1]["review_decision"], "approved");
    assert_eq!(raw[1]["requested_reviewers"], serde_json::json!(["carol"]));
    // #730: one GraphQL read, the review decision with it, asking for no body
    let rec = recorded(&f.recorder);
    assert_eq!(rec.len(), 1, "{rec:?}");
    assert!(rec[0].path.ends_with("/graphql"), "{rec:?}");
    let v = &rec[0].body["variables"];
    assert_eq!(
        (v["first"].as_u64(), v["base"].as_str(), v["order"].as_str()),
        (Some(20), Some("main"), Some("CREATED_AT"))
    );
    let query = rec[0].body["query"].as_str().unwrap_or_default();
    assert!(!query.contains("body"), "{query}");
}

#[tokio::test]
async fn a_031_search_prints_what_031_printed() {
    let f = start_api(project_case_a(&["search:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        query: "is:open".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/search/issues", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_keeps(
        &[
            "LibOrg/awesome-lib#7 [open] in project, an issue (issue)",
            "LibOrg/awesome-lib#9 [open] in project, a pull request (pr)",
        ],
        &resp.message.clone().unwrap_or_default(),
    );
    assert_eq!(
        lines(&resp)[1],
        "LibOrg/awesome-lib#9 [open] in project, a pull request (pr, assignees: carol, milestone: 0.3.2)"
    );
    let raw = resp.raw.expect("raw");
    for k in keys_of(&raw) {
        assert!(k.is_superset(&set(SEARCH_KEYS_031)), "{k:?}");
        assert!(k.is_superset(&set(&["assignees", "milestone"])), "{k:?}");
    }
    // the updated time only when the query sorts by it
    let r = ApiRequest {
        query: "is:open sort:updated-desc".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (_, resp) = post(f.addr, "/search/issues", Some(&f.token), &r).await;
    assert!(
        lines(&resp)[0].ends_with("(issue, updated 2026-09-17)"),
        "{resp:?}"
    );
}

#[test]
fn the_check_for_kept_lines_is_not_vacuous() {
    assert!(keeps("#1 [open] t (a)", "#1 [open] t (a)"));
    assert!(keeps("#1 [open] t (a)", "#1 [open] t (a, milestone: x)"));
    assert!(!keeps("#1 [open] t (a)", "#1 [open] t (b)"));
    assert!(!keeps("#1 [open] t (a)", "#1 [open] t (a) milestone: x"));
    assert!(!keeps("#1 [open] t (a)", "#1 [open] t (ab)"));
}

// ---- issue list filters ----

async fn issue_list(
    f: &ApiFixture,
    r: ApiRequest,
) -> (u16, sekimore_relay::api::types::ApiResponse, String) {
    let before = recorded(&f.recorder).len();
    let (code, resp) = post(f.addr, "/issue/list", Some(&f.token), &r).await;
    let paths: Vec<String> = recorded(&f.recorder)[before..]
        .iter()
        .map(|x| x.path.clone())
        .collect();
    (code, resp, paths.last().cloned().unwrap_or_default())
}

#[tokio::test]
async fn issue_list_narrows_with_githubs_own_filters() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let base = || req("LibOrg/awesome-lib");
    // a milestone by title is asked for by its number
    let (code, resp, path) = issue_list(
        &f,
        ApiRequest {
            milestone: "0.3.2".into(),
            ..base()
        },
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(path.ends_with("&milestone=3"), "{path}");
    let (_, _, path) = issue_list(
        &f,
        ApiRequest {
            milestone: "none".into(),
            assignee: "none".into(),
            author: "alice".into(),
            since: "2026-11-01".into(),
            ..base()
        },
    )
    .await;
    assert_eq!(
        path,
        "/api/v3/repos/LibOrg/awesome-lib/issues?state=open&per_page=20&assignee=none\
         &creator=alice&milestone=none&since=2026-11-01T00%3A00%3A00Z"
    );
}

#[tokio::test]
async fn issue_list_sorted_by_update_says_the_milestone_and_when() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let (code, resp, path) = issue_list(
        &f,
        ApiRequest {
            sort: "updated".into(),
            ..req("LibOrg/awesome-lib")
        },
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert!(path.ends_with("&sort=updated&direction=desc"), "{path}");
    assert_eq!(
        lines(&resp),
        [
            "#52 [open] Retry the upload (alice, 0 comments, assignees: bob, milestone: 0.3.2, updated 2026-12-01)",
            "#47 [open] Crash on empty input (alice, 3 comments, updated 2026-11-02)",
        ]
    );
    let raw = resp.raw.unwrap();
    assert_eq!(raw[0]["milestone"], "0.3.2");
    assert_eq!(raw[1]["milestone"], serde_json::Value::Null);
    assert_eq!(raw[0]["updated_at"], "2026-12-01T09:00:00Z");
}

#[tokio::test]
async fn a_list_filter_that_cannot_be_honoured_is_refused_not_dropped() {
    let f = start_api(
        project_case_a(&["issue:read", "pr:read"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    // the agent's mistakes: nothing goes upstream
    for (path, r) in [
        (
            "/issue/list",
            ApiRequest {
                since: "last week".into(),
                ..req("LibOrg/awesome-lib")
            },
        ),
        (
            "/pr/list",
            ApiRequest {
                since: "2026-13".into(),
                ..req("LibOrg/awesome-lib")
            },
        ),
        (
            "/issue/list",
            ApiRequest {
                sort: "created".into(),
                ..req("LibOrg/awesome-lib")
            },
        ),
        (
            "/issue/list",
            ApiRequest {
                review_requested: "bob".into(),
                ..req("LibOrg/awesome-lib")
            },
        ),
        (
            "/issue/list",
            ApiRequest {
                draft_filter: Some(true),
                ..req("LibOrg/awesome-lib")
            },
        ),
    ] {
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 400, "{path} {r:?}: {resp:?}");
    }
    assert!(
        recorded(&f.recorder).is_empty(),
        "{:?}",
        recorded(&f.recorder)
    );
    // a milestone the repository does not have: looked up, then refused, never listed unfiltered
    for path in ["/issue/list", "/pr/list"] {
        let r = ApiRequest {
            milestone: "9.9.9".into(),
            ..req("LibOrg/awesome-lib")
        };
        let (code, resp) = post(f.addr, path, Some(&f.token), &r).await;
        assert_eq!(code, 400, "{path}: {resp:?}");
        assert!(resp
            .error
            .unwrap_or_default()
            .contains("no milestone titled \"9.9.9\""));
    }
    let rec = recorded(&f.recorder);
    assert!(
        rec.iter().all(|x| x.path.contains("/milestones?")),
        "only the milestones were read: {rec:?}"
    );
}

// ---- pr list filters ----

async fn pr_list(f: &ApiFixture, r: ApiRequest) -> (Vec<u64>, Vec<String>) {
    let (code, resp) = post(f.addr, "/pr/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{r:?}: {:?}", resp.error);
    let l = lines(&resp);
    (numbers(&resp.raw.unwrap()), l)
}

#[tokio::test]
async fn pr_list_narrows_in_the_relay() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let base = || req("LibOrg/awesome-lib");
    for (r, want) in [
        (
            ApiRequest {
                milestone: "0.3.2".into(),
                ..base()
            },
            vec![45, 43],
        ),
        (
            ApiRequest {
                milestone: "none".into(),
                ..base()
            },
            vec![41],
        ),
        (
            ApiRequest {
                assignee: "bob".into(),
                ..base()
            },
            vec![43],
        ),
        (
            ApiRequest {
                assignee: "none".into(),
                ..base()
            },
            vec![45, 41],
        ),
        (
            ApiRequest {
                author: "dave".into(),
                ..base()
            },
            vec![45],
        ),
        (
            ApiRequest {
                labels: vec!["bug".into()],
                ..base()
            },
            vec![45],
        ),
        (
            ApiRequest {
                review_requested: "carol".into(),
                ..base()
            },
            vec![43],
        ),
        (
            ApiRequest {
                review_requested: "@core".into(),
                ..base()
            },
            vec![45],
        ),
        (
            ApiRequest {
                draft_filter: Some(true),
                ..base()
            },
            vec![43],
        ),
        (
            ApiRequest {
                draft_filter: Some(false),
                ..base()
            },
            vec![45, 41],
        ),
        (
            ApiRequest {
                since: "2026-11-15".into(),
                ..base()
            },
            vec![45, 43],
        ),
        (
            ApiRequest {
                milestone: "0.3.2".into(),
                draft_filter: Some(false),
                ..base()
            },
            vec![45],
        ),
        (
            ApiRequest {
                author: "alice".into(),
                first: 1,
                ..base()
            },
            vec![43],
        ),
    ] {
        let (got, _) = pr_list(&f, r.clone()).await;
        assert_eq!(got, want, "{r:?}");
    }
    // #730: filtered, it reads pages of 50 and follows the cursor (the mock gives two a page)
    let rec = recorded(&f.recorder);
    let listing: Vec<_> = rec
        .iter()
        .filter(|x| {
            x.path.ends_with("/graphql") && x.body["query"].to_string().contains("pullRequests(")
        })
        .collect();
    assert_eq!(listing[0].body["variables"]["first"], 50, "{listing:?}");
    assert!(
        listing[0].body["variables"]["after"].is_null(),
        "{listing:?}"
    );
    assert!(
        listing
            .iter()
            .any(|x| x.body["variables"]["after"] == "PRC_2"),
        "{listing:?}"
    );
}

#[tokio::test]
async fn pr_list_says_who_it_waits_on_and_what_was_decided() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let (_, l) = pr_list(
        &f,
        ApiRequest {
            milestone: "0.3.2".into(),
            sort: "updated".into(),
            ..req("LibOrg/awesome-lib")
        },
    )
    .await;
    assert_eq!(
        l,
        [
            "#45 [open] Newest (dave, main ← sekimore/newest, milestone: 0.3.2, review requested: @core, \
             changes requested, updated 2026-12-01)",
            "#43 [open, draft] Tidy the parser (alice, main ← sekimore/parser, assignees: bob, \
             milestone: 0.3.2, review requested: carol, approved, updated 2026-11-20)",
        ]
    );
    let rec = recorded(&f.recorder);
    let listing = rec
        .iter()
        .find(|x| x.body["query"].to_string().contains("pullRequests("))
        .unwrap();
    assert_eq!(
        listing.body["variables"]["order"], "UPDATED_AT",
        "{listing:?}"
    );
}

// ---- milestone list ----

#[tokio::test]
async fn milestone_list_reads_with_issue_read() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        state: "all".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/milestone/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(
        lines(&resp),
        [
            "0.3.2 [open] due 2026-12-20, 4 open / 2 closed",
            "0.3.1 [closed], 0 open / 9 closed",
        ]
    );
    let raw = resp.raw.unwrap();
    for k in [
        "number",
        "title",
        "state",
        "due_on",
        "open_issues",
        "closed_issues",
        "html_url",
    ] {
        assert!(raw[0].get(k).is_some(), "{k}: {raw}");
    }
    assert!(recorded(&f.recorder)[0]
        .path
        .contains("/milestones?state=all&per_page=30"));

    // without issue:read, nothing upstream
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let (code, _) = post(f.addr, "/milestone/list", Some(&f.token), &r).await;
    assert_eq!(code, 403);
    assert!(recorded(&f.recorder).is_empty());
}

// ---- setting a milestone: issue:milestone / pr:milestone ----

fn patches(f: &ApiFixture) -> Vec<Recorded> {
    recorded(&f.recorder)
        .into_iter()
        .filter(|x| x.method == "PATCH")
        .collect()
}

fn set_to(number: u64, title: &str) -> ApiRequest {
    ApiRequest {
        number,
        milestone: title.into(),
        ..req("LibOrg/awesome-lib")
    }
}

#[tokio::test]
async fn issue_milestone_sets_and_clears_by_title() {
    let f = start_api(
        project_case_a(&["issue:milestone"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let (code, resp) = post(
        f.addr,
        "/issue/milestone",
        Some(&f.token),
        &set_to(47, "0.3.2"),
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(resp.message.as_deref(), Some("put #47 in milestone 0.3.2"));
    // a closed milestone is still a milestone
    let (code, _) = post(
        f.addr,
        "/issue/milestone",
        Some(&f.token),
        &set_to(47, "0.3.1"),
    )
    .await;
    assert_eq!(code, 200);
    let clear = ApiRequest {
        number: 47,
        clear_milestone: true,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/milestone", Some(&f.token), &clear).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let p = patches(&f);
    assert_eq!(p.len(), 3, "{p:?}");
    assert!(p
        .iter()
        .all(|x| x.path.ends_with("/repos/LibOrg/awesome-lib/issues/47")));
    assert_eq!(p[0].body, serde_json::json!({"milestone": 3}));
    assert_eq!(p[1].body, serde_json::json!({"milestone": 2}));
    assert_eq!(p[2].body, serde_json::json!({"milestone": null}));
}

#[tokio::test]
async fn a_milestone_that_does_not_exist_is_refused_not_created() {
    let f = start_api(
        project_case_a(&["issue:milestone"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let (code, resp) = post(
        f.addr,
        "/issue/milestone",
        Some(&f.token),
        &set_to(47, "0.4.0"),
    )
    .await;
    assert_eq!(code, 400, "{resp:?}");
    assert!(patches(&f).is_empty());
    assert!(
        recorded(&f.recorder).iter().all(|x| x.method == "GET"),
        "nothing created: {:?}",
        recorded(&f.recorder)
    );
    // neither a title nor --clear, or both: the agent's mistake
    for r in [
        ApiRequest {
            number: 47,
            ..req("LibOrg/awesome-lib")
        },
        ApiRequest {
            clear_milestone: true,
            ..set_to(47, "0.3.2")
        },
        set_to(0, "0.3.2"),
    ] {
        let (code, _) = post(f.addr, "/issue/milestone", Some(&f.token), &r).await;
        assert_eq!(code, 400, "{r:?}");
    }
}

#[tokio::test]
async fn setting_a_milestone_needs_its_own_permission() {
    // Neither editing a body, nor assigning, nor reading reaches it
    let f = start_api(
        project_case_a(&[
            "issue:update",
            "issue:assign",
            "pr:assign",
            "issue:read",
            "pr:read",
            "issue:label",
            "pr:label",
            "repo:read",
        ]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    for n in [47, 8] {
        let (code, resp) = post(
            f.addr,
            "/issue/milestone",
            Some(&f.token),
            &set_to(n, "0.3.2"),
        )
        .await;
        assert_eq!(code, 403, "#{n}: {resp:?}");
        assert!(resp.error.unwrap_or_default().contains("milestone"));
    }
    assert!(
        recorded(&f.recorder).is_empty(),
        "nothing upstream, not even the lookup"
    );
}

#[tokio::test]
async fn a_number_reaches_a_pull_request_only_under_pr_milestone() {
    // #8 is a pull request
    let f = start_api(
        project_case_a(&["issue:milestone"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let (code, resp) = post(
        f.addr,
        "/issue/milestone",
        Some(&f.token),
        &set_to(8, "0.3.2"),
    )
    .await;
    assert_eq!(code, 403, "{resp:?}");
    assert!(resp.error.unwrap_or_default().contains("pr:milestone"));
    assert!(patches(&f).is_empty());

    let f = start_api(project_case_a(&["pr:milestone"]), BootstrapMode::Auto, true).await;
    let (code, resp) = post(
        f.addr,
        "/issue/milestone",
        Some(&f.token),
        &set_to(8, "0.3.2"),
    )
    .await;
    assert_eq!(code, 200, "{resp:?}");
    let (code, _) = post(
        f.addr,
        "/issue/milestone",
        Some(&f.token),
        &set_to(47, "0.3.2"),
    )
    .await;
    assert_eq!(code, 403, "pr:milestone does not reach an issue");
    assert_eq!(patches(&f).len(), 1);
}

#[tokio::test]
async fn a_read_only_repository_keeps_its_milestones() {
    let f = start_api(
        project_case_a(&["issue:milestone", "pr:milestone"]),
        BootstrapMode::Auto,
        true,
    )
    .await;
    let r = ApiRequest {
        number: 47,
        milestone: "0.3.2".into(),
        ..req("VendorOrg/reference-impl")
    };
    let (code, resp) = post(f.addr, "/issue/milestone", Some(&f.token), &r).await;
    assert_eq!(code, 403, "{resp:?}");
    assert!(patches(&f).is_empty());
}

/// The layers of the configuration: the project, an upstream, a repository. A key not written
/// anywhere is not granted; a deny at any layer wins.
fn project_from(yaml_permissions: &str) -> Project {
    let text = format!(
        r#"
domain_handlers:
  github.com: {{ handler: git-relay }}
relay:
  project:
    name: layers
{yaml_permissions}
"#
    );
    sekimore_relay::config::parse(Path::new("test.yml"), &text)
        .unwrap()
        .resolve()
        .unwrap()
        .project
}

#[tokio::test]
async fn the_milestone_permissions_are_refused_at_every_layer_unless_granted() {
    let cases = [
        // not written anywhere: a project that grants every older issue and pr write
        (
            r#"    permissions: [issue:read, issue:update, issue:assign, issue:label, pr:assign, pr:label, pr:create]
    upstreams:
      github.com:
        repos:
          - { name: LibOrg/awesome-lib, mode: read-write }"#,
            false,
        ),
        // granted by the project
        (
            r#"    permissions: [issue:milestone]
    upstreams:
      github.com:
        repos:
          - { name: LibOrg/awesome-lib, mode: read-write }"#,
            true,
        ),
        // granted by the upstream layer
        (
            r#"    permissions: []
    upstreams:
      github.com:
        permissions: { allow: [issue:milestone] }
        repos:
          - { name: LibOrg/awesome-lib, mode: read-write }"#,
            true,
        ),
        // granted by the repository
        (
            r#"    permissions: []
    upstreams:
      github.com:
        repos:
          - { name: LibOrg/awesome-lib, mode: read-write, permissions: { allow: [issue:milestone] } }"#,
            true,
        ),
        // granted by the project, denied by the upstream layer
        (
            r#"    permissions: [issue:milestone]
    upstreams:
      github.com:
        permissions: { deny: [issue:milestone] }
        repos:
          - { name: LibOrg/awesome-lib, mode: read-write }"#,
            false,
        ),
        // granted by the upstream layer, denied by the repository
        (
            r#"    permissions: []
    upstreams:
      github.com:
        permissions: { allow: [issue:milestone] }
        repos:
          - { name: LibOrg/awesome-lib, mode: read-write, permissions: { deny: [issue:milestone] } }"#,
            false,
        ),
        // granted by the repository, denied by the project
        (
            r#"    permissions: { allow: [], deny: [issue:milestone] }
    upstreams:
      github.com:
        repos:
          - { name: LibOrg/awesome-lib, mode: read-write, permissions: { allow: [issue:milestone] } }"#,
            false,
        ),
    ];
    for (yaml, granted) in cases {
        let project = project_from(yaml);
        let f = start_api(project, BootstrapMode::Auto, true).await;
        let (code, resp) = post(
            f.addr,
            "/issue/milestone",
            Some(&f.token),
            &set_to(47, "0.3.2"),
        )
        .await;
        if granted {
            assert_eq!(code, 200, "{yaml}: {resp:?}");
            assert_eq!(patches(&f).len(), 1, "{yaml}");
        } else {
            assert_eq!(code, 403, "{yaml}: {resp:?}");
            assert!(patches(&f).is_empty(), "{yaml}");
        }
    }
}

// ---- #730: an answer past the response cap ----

/// The project of case A, with a repository on the second upstream (GitHub Enterprise).
fn project_with_ghe(grants: &[&str]) -> Project {
    let mut p = project_case_a(grants);
    let mut ghe =
        sekimore_relay::policy::RepoPolicy::new("Org/Repo", sekimore_relay::policy::Mode::ReadOnly);
    ghe.host = "ghe.example.com".into();
    p.repos.push(ghe);
    p
}

/// An upstream answer past the cap reaches the agent as one line naming the cap and what to do:
/// not a parse of the cut JSON, not a panic, and exit 1 — on github.com and on GitHub Enterprise.
#[tokio::test]
async fn a_pr_list_past_the_cap_is_an_error_naming_it_and_exits_1() {
    let f = start_api(project_with_ghe(&["pr:read"]), BootstrapMode::Auto, true).await;
    let cli = agent_cli(&f).await;
    for repo in ["LibOrg/awesome-lib", "ghe.example.com/Org/Repo"] {
        let (code, out, err) = sgw_agent(
            &cli,
            &[
                "github",
                "pr",
                "list",
                "--repo",
                repo,
                "--base",
                "oversized",
            ],
        )
        .await;
        assert_eq!(code, 1, "{repo}: {err}");
        assert!(out.is_empty(), "{repo}: {out}");
        assert!(
            // the configured cap, not the default, in both transports; a list can ask for fewer
            err.contains(
                "is larger than relay.limits.upstream_body_max_bytes (524288 bytes), which the \
                 operator sets in the gateway's config.yml; ask for fewer with --limit"
            ),
            "{repo}: {err}"
        );
        assert!(!err.contains("EOF while parsing"), "{repo}: {err}");
        assert!(!err.contains("panicked"), "{repo}: {err}");
        assert_eq!(err.lines().count(), 1, "{repo}: {err}");
    }
    // each upstream was asked once, over GraphQL, for the repository the agent named
    for (rec, owner, name) in [
        (&f.recorder, "LibOrg", "awesome-lib"),
        (&f.ghe_recorder, "Org", "Repo"),
    ] {
        let asked: Vec<_> = recorded(rec)
            .into_iter()
            .filter(|c| c.body["query"].to_string().contains("pullRequests("))
            .collect();
        assert_eq!(asked.len(), 1, "{asked:?}");
        let v = &asked[0].body["variables"];
        assert_eq!(
            (v["owner"].as_str(), v["name"].as_str()),
            (Some(owner), Some(name))
        );
    }
}

/// `--since` reads newest-updated first and stops at the first one older, instead of reading
/// every pull request ever opened; the lines still come in the order asked for (created).
#[tokio::test]
async fn pr_list_since_stops_reading_at_the_first_older_one() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let (got, _) = pr_list(
        &f,
        ApiRequest {
            since: "2026-11-25".into(),
            ..req("LibOrg/awesome-lib")
        },
    )
    .await;
    assert_eq!(got, [45]);
    let asked: Vec<_> = recorded(&f.recorder)
        .into_iter()
        .filter(|c| c.body["query"].to_string().contains("pullRequests("))
        .collect();
    // #43 on the first page is older: the second page is never asked for
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].body["variables"]["order"], "UPDATED_AT");
    // and with more than one passing, newest-created first, as without --since
    let (got, _) = pr_list(
        &f,
        ApiRequest {
            since: "2026-01-01".into(),
            ..req("LibOrg/awesome-lib")
        },
    )
    .await;
    assert_eq!(got, [45, 43, 41]);
}

/// #730: `--since` reads by update but shows by creation: #39 was opened first and updated
/// last, #50 opened last and not touched since October.
#[tokio::test]
async fn pr_list_since_shows_newest_opened_first_whatever_the_update_order() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let since = |sort: &str| ApiRequest {
        base: "rebased".into(),
        since: "2026-11-15".into(),
        sort: sort.into(),
        ..req("LibOrg/awesome-lib")
    };
    assert_eq!(pr_list(&f, since("")).await.0, [44, 39]);
    assert_eq!(pr_list(&f, since("updated")).await.0, [39, 44]);
    // and a limit keeps the newest opened, not the newest updated
    let (got, _) = pr_list(
        &f,
        ApiRequest {
            first: 1,
            ..since("")
        },
    )
    .await;
    assert_eq!(got, [44]);
}

/// A bug in sgw-agent is a line and exit 1, not SIGABRT and a core file (`panic = "abort"`).
#[tokio::test]
async fn a_panic_in_sgw_agent_is_a_line_and_exit_1() {
    let f = start_api(project_case_a(&["pr:read"]), BootstrapMode::Auto, true).await;
    let cli = agent_cli(&f).await;
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sgw-agent"));
    c.env_remove("SEKIMORE_TOKEN")
        .env_remove("SEKIMORE_ENDPOINT")
        .env("SEKIMORE_AGENT_ENV_FILE", &cli.env_file)
        .env("SEKIMORE_RELAYS_FILE", &cli.relays)
        .env_remove("RUST_BACKTRACE")
        .env("SEKIMORE_TEST_AGENT_PANIC", "1")
        .args(["github", "pr", "list", "--repo", "LibOrg/awesome-lib"]);
    let out = tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    // a signal has no code
    assert_eq!(out.status.code(), Some(1), "{err}");
    // where, and what, on one line
    assert!(
        err.starts_with("sgw-agent: internal error at src/cli/agent/standalone.rs:"),
        "{err}"
    );
    assert!(err.contains(": the test asked for a panic"), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
}

/// #730: `issue list` reads 30 at a time — the same issues one page of `--limit` held, without
/// one answer of a hundred bodies.
#[tokio::test]
async fn issue_list_reads_a_long_listing_in_pages() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        labels: vec!["paged".into()],
        first: 50,
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/issue/list", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let got = numbers(&resp.raw.unwrap());
    assert_eq!(got, (1051..=1100).rev().collect::<Vec<u64>>());
    let paths: Vec<String> = recorded(&f.recorder).into_iter().map(|c| c.path).collect();
    assert_eq!(paths.len(), 2, "{paths:?}");
    assert!(paths[0].ends_with("per_page=30&labels=paged"), "{paths:?}");
    assert!(paths[1].ends_with("&page=2"), "{paths:?}");
    // past the last page: what there is, and no page after the short one
    let (code, resp) = post(
        f.addr,
        "/issue/list",
        Some(&f.token),
        &ApiRequest { first: 100, ..r },
    )
    .await;
    assert_eq!(code, 200, "{:?}", resp.error);
    assert_eq!(numbers(&resp.raw.unwrap()).len(), 70);
    assert_eq!(recorded(&f.recorder).len(), 2 + 3);
}

/// #730: a page exactly as long as the limit is the last one asked for, and a limit past 100 is
/// read as 100.
#[tokio::test]
async fn issue_list_stops_at_the_limit_and_tops_out_at_100() {
    let f = start_api(project_case_a(&["issue:read"]), BootstrapMode::Auto, true).await;
    let r = |first| ApiRequest {
        labels: vec!["many".into()],
        first,
        ..req("LibOrg/awesome-lib")
    };
    for (first, items, calls) in [(30, 30, 1), (101, 100, 4)] {
        let before = recorded(&f.recorder).len();
        let (code, resp) = post(f.addr, "/issue/list", Some(&f.token), &r(first)).await;
        assert_eq!(code, 200, "{:?}", resp.error);
        assert_eq!(numbers(&resp.raw.unwrap()).len(), items, "--limit {first}");
        let paths: Vec<String> = recorded(&f.recorder)[before..]
            .iter()
            .map(|c| c.path.clone())
            .collect();
        assert_eq!(paths.len(), calls, "--limit {first}: {paths:?}");
        assert!(paths.iter().all(|p| p.contains("per_page=30")), "{paths:?}");
    }
}

/// #462: a ref is resolved in the `sha` media type, which answers the SHA alone; the JSON commit
/// carries every patch and a large merge went past the cap.
#[tokio::test]
async fn ci_runs_resolves_a_ref_without_reading_the_commit() {
    let f = start_api(project_case_a(&["ci:read"]), BootstrapMode::Auto, true).await;
    let r = ApiRequest {
        git_ref: "main".into(),
        ..req("LibOrg/awesome-lib")
    };
    let (code, resp) = post(f.addr, "/ci/runs", Some(&f.token), &r).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let rec = recorded(&f.recorder);
    let commit = rec
        .iter()
        .find(|c| c.path.contains("/commits/main"))
        .unwrap();
    assert!(
        commit
            .headers
            .iter()
            .any(|(k, v)| k == "accept" && v == "application/vnd.github.sha"),
        "{commit:?}"
    );
    assert!(
        rec.iter().any(|c| c
            .path
            .contains(&format!("/actions/runs?head_sha={RESOLVED_SHA}"))),
        "{rec:?}"
    );
}
