//! #652: lists for team work. The rule the operator set: a 0.3.1 command line gives the same text
//! and the same `--json` keys (new keys may be added); a new permission is refused unless granted.
//!
//! Runs over both transports (`SEKIMORE_TEST_FORGE=socket` for the sidecar).

mod common;

use common::*;
use sekimore_relay::api::types::ApiRequest;
use sekimore_relay::config::BootstrapMode;

fn req(repo: &str) -> ApiRequest {
    ApiRequest {
        repo: repo.to_string(),
        ..Default::default()
    }
}

/// The keys of every item of a listing's `raw`.
fn keys_of(raw: &serde_json::Value) -> Vec<std::collections::BTreeSet<String>> {
    raw.as_array()
        .expect("an array")
        .iter()
        .map(|i| i.as_object().expect("an object").keys().cloned().collect())
        .collect()
}

fn set(keys: &[&str]) -> std::collections::BTreeSet<String> {
    keys.iter().map(|k| k.to_string()).collect()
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
    let (code, resp) = post(f.addr, "/issue/list", Some(&f.token), &req("LibOrg/awesome-lib")).await;
    assert_eq!(code, 200, "{:?}", resp.error);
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
    assert_eq!(
        resp.message.as_deref(),
        Some(
            "#41 [open] Older change (alice, main ← sekimore/topic)\n\
             #43 [open, draft] Tidy the parser (alice, main ← sekimore/parser, assignees: bob)"
        )
    );
    let raw = resp.raw.expect("raw");
    for k in keys_of(&raw) {
        assert!(k.is_superset(&set(PR_KEYS_031)), "{k:?}");
    }
    let rec = recorded(&f.recorder);
    assert_eq!(
        rec[0].path,
        "/api/v3/repos/LibOrg/awesome-lib/pulls?state=open&per_page=20&base=main"
    );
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
    assert_eq!(
        resp.message.as_deref(),
        Some(
            "LibOrg/awesome-lib#7 [open] in project, an issue (issue)\n\
             LibOrg/awesome-lib#9 [open] in project, a pull request (pr)"
        )
    );
    let raw = resp.raw.expect("raw");
    for k in keys_of(&raw) {
        assert!(k.is_superset(&set(SEARCH_KEYS_031)), "{k:?}");
    }
}
