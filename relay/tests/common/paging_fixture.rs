//! #827: repositories whose every listing is `n` items long, served a page at a time the way
//! GitHub serves it, so a test picks a length by naming the repository: `Paged/n45` holds 45
//! issues, releases, milestones, labels, assignable users, Dependabot alerts, check runs, commit
//! statuses and workflow runs, and each of its pull requests touches 45 files. A run's jobs are
//! counted by its id: run `7_000_000 + k` has k jobs.
//!
//! - `Paged/m<n>`: its issue listing mixes pull requests in, every third item, as GitHub's does.
//! - `Paged/p<n>`: its issue listing is all pull requests.
//! - `Paged/f<n>`: the last check run failed.
//! - `Paged/s<n>`: its commit statuses come without a `Link` header, so only the count
//!   (`total_count`) says there are more than the first page.
//!
//! Page-numbered listings are [`super::rest_page`]'s: `per_page` (default 30, at most 100), a
//! `Link` header with `next`/`last`/`prev`/`first`, none when one page holds them all.
//! Dependabot alerts page by cursor: `after=` in the `next` link, as GitHub's do. The search
//! endpoint, as GitHub's, serves at most the first 1000 results and says `total_count`.

use hyper::StatusCode;
use serde_json::{json, Value};

/// #827: the board whose items run past what one `--all` request reads: 2500 items, a Status of
/// Todo or Done by turns. Any `PVT_n<N>` holds N such items.
pub const BIG_BOARD: &str = "PVT_n2500";

/// #827: GraphQL, as GitHub pages a connection: `first` and `after`, `pageInfo { hasNextPage
/// endCursor }`, and each node's own cursor under `edges`. A cursor here is `<prefix>_<k>`, "after
/// the k-th".
///
/// - `pullRequests` of `Paged/n<n>`: pull requests #n down to #1 (newest first, by creation and
///   by update alike). Even numbers carry the label `even`; #1 alone carries `rare`.
/// - the items of a board `PVT_n<N>` ([`BIG_BOARD`]), and #890 of `PVT_mix<N>`, whose every
///   third item is archived.
///
/// `Slow/…` serves what `Paged/…` does, each answer 300 ms late (see `mock_github`).
pub fn graphql(path: &str, body: &Value) -> Option<(StatusCode, Value)> {
    if path != "/api/graphql" {
        return None;
    }
    let query = body.get("query")?.as_str()?;
    let var = |k: &str| body.pointer(&format!("/variables/{k}"));
    let first = var("first").and_then(Value::as_u64).unwrap_or(0) as usize;
    let after = |prefix: &str| -> usize {
        var("after")
            .and_then(Value::as_str)
            .and_then(|c| c.strip_prefix(prefix)?.parse().ok())
            .unwrap_or(0)
    };
    if query.contains("pullRequests(") {
        let owner = var("owner")?.as_str()?;
        let name = var("name")?.as_str()?;
        if owner != "Paged" && owner != "Slow" {
            return None;
        }
        let n: usize = name.strip_prefix('n')?.parse().ok()?;
        let from = after("P_");
        let to = (from + first.min(100)).min(n);
        let nodes: Vec<Value> = (from..to)
            .map(|k| {
                let number = (n - k) as u64;
                let mut labels = Vec::new();
                if number % 2 == 0 {
                    labels.push(json!({"name": "even"}));
                }
                if number == 1 {
                    labels.push(json!({"name": "rare"}));
                }
                json!({"number": number, "url": format!("https://github.example/pr/{number}"),
                    "title": format!("pr {number}"), "state": "OPEN", "isDraft": false,
                    "author": {"__typename": "User", "login": "alice"},
                    "headRefName": format!("sekimore/{number}"), "baseRefName": "main",
                    "reviewDecision": null, "assignees": {"nodes": []},
                    "labels": {"nodes": labels}, "milestone": null,
                    "reviewRequests": {"nodes": []}, "updatedAt": stamp(number)})
            })
            .collect();
        let edges: Vec<Value> = (from + 1..=to)
            .map(|k| json!({"cursor": format!("P_{k}")}))
            .collect();
        return Some((
            StatusCode::OK,
            json!({"data": {"repository": {"pullRequests": {
                "pageInfo": {"hasNextPage": to < n, "endCursor": format!("P_{to}")},
                "edges": edges, "nodes": nodes}}}}),
        ));
    }
    // `PVT_n<N>`: N items, none archived. #890: `PVT_mix<N>`: N items, every third archived.
    let board = var("project").and_then(Value::as_str).and_then(|p| {
        if let Some(n) = p.strip_prefix("PVT_mix") {
            return Some((n.parse::<usize>().ok()?, 3));
        }
        Some((p.strip_prefix("PVT_n")?.parse::<usize>().ok()?, 0))
    });
    if let Some((n, every)) = board.filter(|_| query.contains("items(first:$first,after:$after")) {
        // #890: as `ProjectV2.items` does: `archivedStates` picks the items, its default is
        // [NOT_ARCHIVED], and the count and the cursors are of the items it picked
        let states: Vec<String> = if query.contains("archivedStates:$archived") {
            var("archived")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            vec!["NOT_ARCHIVED".into()]
        };
        let archived = |number: usize| every != 0 && number % every == 0;
        let asks_archived = query.contains("isArchived");
        let picked: Vec<usize> = (1..=n)
            .filter(|&k| {
                let state = if archived(k) {
                    "ARCHIVED"
                } else {
                    "NOT_ARCHIVED"
                };
                states.iter().any(|s| s == state)
            })
            .collect();
        let total = picked.len();
        let from = after("I_");
        let to = (from + first.min(100)).min(total);
        let nodes: Vec<Value> = picked[from.min(to)..to]
            .iter()
            .map(|&k| {
                let number = k as u64;
                let status = if number % 2 == 0 { "Done" } else { "Todo" };
                let mut node = json!({"id": format!("PVTI_big{number}"), "type": "ISSUE",
                    "updatedAt": stamp(number),
                    "content": {"number": number, "title": format!("item {number}"),
                        "repository": {"nameWithOwner": "LibOrg/awesome-lib"},
                        "issueState": "OPEN", "updatedAt": stamp(number),
                        "assignees": {"nodes": []}, "milestone": null, "labels": {"nodes": []}},
                    "fieldValues": {"nodes": [
                        {"__typename": "ProjectV2ItemFieldSingleSelectValue", "name": status,
                         "field": {"name": "Status"}}]}});
                // a field comes back only when the query asks for it, as GitHub does
                if asks_archived {
                    node["isArchived"] = json!(archived(k));
                }
                node
            })
            .collect();
        return Some((
            StatusCode::OK,
            json!({"data": {"node": {"title": "Big", "items": {
                "totalCount": total,
                "pageInfo": {"hasNextPage": to < total, "endCursor": format!("I_{to}")},
                "nodes": nodes}}}}),
        ));
    }
    None
}

/// The length a `Paged/<kind><n>` repository's listings have, and its kind.
fn paged_repo(path: &str) -> Option<(char, u64, &str)> {
    let rest = path
        .strip_prefix("/api/v3/repos/Paged/")
        .or_else(|| path.strip_prefix("/api/v3/repos/Slow/"))?;
    let (name, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let mut chars = name.chars();
    let kind = chars.next()?;
    let n = chars.as_str().parse().ok()?;
    Some((kind, n, tail))
}

/// Job ids `7_000_000 + k` count k jobs.
pub const JOBS_RUN: u64 = 7_000_000;

fn stamp(i: u64) -> String {
    format!(
        "2026-12-{:02}T{:02}:{:02}:00Z",
        1 + (i / 1440) % 28,
        (i / 60) % 24,
        i % 60
    )
}

pub fn issue(i: u64, pr: bool) -> Value {
    let mut v = json!({
        "number": i, "title": format!("item {i}"), "state": "open",
        "user": {"login": "alice"}, "labels": [], "assignees": [], "comments": 0,
        "html_url": format!("https://github.example/Paged/issues/{i}"),
        "milestone": null, "updated_at": stamp(i), "body": "text"
    });
    if pr {
        v["pull_request"] = json!({"url": format!("https://api.github.example/pulls/{i}")});
    }
    v
}

/// The answer, its status and `Link` header, for a `Paged/…` path; None for any other.
pub fn serve(method: &str, raw: &str) -> Option<(StatusCode, Value, Option<String>)> {
    let decoded = super::percent_decode(raw);
    let p = decoded.split('?').next().unwrap_or(&decoded);
    let query = decoded.split_once('?').map(|(_, q)| q).unwrap_or("");
    if method == "GET" && p == "/api/v3/search/issues" {
        return search(&decoded, query);
    }
    let (kind, n, tail) = paged_repo(p)?;
    let ok = |(v, l): (Value, Option<String>)| Some((StatusCode::OK, v, l));
    let page = |all: Vec<Value>| super::rest_page(&decoded, all, true);
    // Listings whose answer is an object holding the array: the page, wrapped
    let wrapped = |key: &str, all: Vec<Value>| {
        let total = all.len();
        let (items, link) = super::rest_page(&decoded, all, true);
        Some((
            StatusCode::OK,
            json!({ "total_count": total, key: items }),
            link,
        ))
    };
    match (method, tail) {
        ("GET", "issues") => ok(page(
            (1..=n)
                .map(|i| issue(i, kind == 'p' || (kind == 'm' && i % 3 == 0)))
                .collect(),
        )),
        ("GET", "releases") => ok(page(
            (1..=n)
                .rev()
                .map(|i| {
                    json!({"id": 900_000 + i, "tag_name": format!("v0.0.{i}"),
                        "name": format!("v0.0.{i}"),
                        "html_url": format!("https://github.example/releases/v0.0.{i}"),
                        // the oldest is the draft the publish workflow left behind
                        "draft": i == 1, "prerelease": false})
                })
                .collect(),
        )),
        // Published releases only, as GitHub's by-tag lookup: the drafts are not here
        ("GET", t) if t.starts_with("releases/tags/") => {
            let tag = t.trim_start_matches("releases/tags/");
            match tag
                .strip_prefix("v0.0.")
                .and_then(|i| i.parse::<u64>().ok())
            {
                Some(i) if (2..=n).contains(&i) => ok((
                    json!({"id": 900_000 + i, "tag_name": tag, "name": tag,
                        "html_url": format!("https://github.example/releases/{tag}"),
                        "draft": false, "prerelease": false}),
                    None,
                )),
                _ => Some((StatusCode::NOT_FOUND, json!({"message": "Not Found"}), None)),
            }
        }
        ("PATCH", t) if t.starts_with("releases/") => {
            let id: u64 = t.trim_start_matches("releases/").parse().ok()?;
            let i = id - 900_000;
            ok((
                json!({"id": id, "tag_name": format!("v0.0.{i}"),
                    "html_url": format!("https://github.example/releases/v0.0.{i}"),
                    "draft": false, "prerelease": false}),
                None,
            ))
        }
        ("GET", "milestones") => ok(page(
            (1..=n)
                .map(|i| {
                    json!({"number": i, "title": format!("m{i}"), "state": "open",
                        "due_on": null, "open_issues": 0, "closed_issues": 0,
                        "html_url": format!("https://github.example/milestone/{i}")})
                })
                .collect(),
        )),
        ("GET", "labels") => ok(page(
            (1..=n)
                .map(|i| json!({"name": format!("label-{i}")}))
                .collect(),
        )),
        ("GET", "assignees") => ok(page(
            (1..=n)
                .map(|i| json!({"login": format!("user-{i}")}))
                .collect(),
        )),
        ("GET", "dependabot/alerts") => ok(alerts(n, query, p)),
        ("GET", t) if t.starts_with("pulls/") && t.ends_with("/files") => ok(page(
            (1..=n)
                .map(|i| {
                    json!({"filename": format!("src/f{i}.rs"), "status": "modified",
                        "additions": 1, "deletions": 1,
                        "patch": format!("@@ -1 +1 @@\n-old {i}\n+new {i}")})
                })
                .collect(),
        )),
        ("GET", t) if t.starts_with("pulls/") && !t.contains("/comments") => {
            let number: u64 = t.trim_start_matches("pulls/").parse().ok()?;
            ok((
                json!({"number": number, "state": "open", "merged": false,
                    "mergeable": true, "changed_files": n,
                    "head": {"sha": "feedface"}, "base": {"ref": "main"}}),
                None,
            ))
        }
        ("GET", t) if t.ends_with("/check-runs") => wrapped(
            "check_runs",
            (1..=n)
                .map(|i| {
                    let failed = kind == 'f' && i == n;
                    json!({"name": format!("check-{i}"), "status": "completed",
                        "conclusion": if failed { "failure" } else { "success" },
                        "html_url": format!("https://github.example/runs/{i}")})
                })
                .collect(),
        ),
        ("GET", t) if t.ends_with("/status") => {
            let all: Vec<Value> = (1..=n)
                .map(|i| {
                    json!({"context": format!("status-{i}"), "state": "success",
                        "target_url": format!("https://ci.example/{i}")})
                })
                .collect();
            let total = all.len();
            let (items, link) = super::rest_page(&decoded, all, true);
            ok((
                json!({"state": "success", "sha": "feedface", "total_count": total,
                    "statuses": items}),
                link.filter(|_| kind != 's'),
            ))
        }
        ("GET", "actions/runs") => wrapped(
            "workflow_runs",
            (1..=n)
                .map(|i| {
                    json!({"id": JOBS_RUN + i, "name": format!("wf-{i}"), "event": "push",
                        "status": "completed", "conclusion": "success", "head_sha": "feedface",
                        "created_at": stamp(i),
                        "html_url": format!("https://github.example/actions/runs/{i}")})
                })
                .collect(),
        ),
        ("GET", t) if t.starts_with("actions/runs/") && t.ends_with("/jobs") => {
            let id: u64 = t
                .trim_start_matches("actions/runs/")
                .trim_end_matches("/jobs")
                .parse()
                .ok()?;
            let k = id.checked_sub(JOBS_RUN)?;
            wrapped(
                "jobs",
                (1..=k)
                    .map(|i| {
                        json!({"id": 800_000 + i, "name": format!("job-{i}"),
                            "status": "completed",
                            "conclusion": if i == k { "failure" } else { "success" }})
                    })
                    .collect(),
            )
        }
        _ => None,
    }
}

/// Dependabot alerts, newest first, paged by cursor: the `after` of the `next` link names the
/// last alert of the page, as an opaque, percent-encoded token.
fn alerts(n: u64, query: &str, p: &str) -> (Value, Option<String>) {
    let param = |key: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
    };
    let per: u64 = param("per_page").and_then(|v| v.parse().ok()).unwrap_or(30);
    // The token decodes to `cursor:<offset>`; the mock has already decoded it once
    let start: u64 = param("after")
        .and_then(|a| a.strip_prefix("cursor:"))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let items: Vec<Value> = (start + 1..=n)
        .take(per as usize)
        .map(|i| {
            let num = n + 1 - i;
            json!({"number": num, "state": "open", "html_url": format!("https://github.example/alerts/{num}"),
                "dependency": {"package": {"ecosystem": "cargo", "name": format!("crate{num}")},
                    "manifest_path": "Cargo.lock", "scope": "runtime"},
                "security_advisory": {"ghsa_id": format!("GHSA-{num}"), "summary": "bad", "severity": "high"},
                "security_vulnerability": {"first_patched_version": null}})
        })
        .collect();
    let end = start + items.len() as u64;
    let link = (end < n).then(|| {
        format!("<https://api.github.example{p}?per_page={per}&after=cursor%3A{end}>; rel=\"next\"")
    });
    (Value::Array(items), link)
}

/// The search: `repo:Paged/n<k>` in the query holds k results, of which GitHub serves the first
/// 1000.
fn search(decoded: &str, query: &str) -> Option<(StatusCode, Value, Option<String>)> {
    let q = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("q="))?
        .replace('+', " ");
    let repo = q
        .split_whitespace()
        .find_map(|w| w.strip_prefix("repo:Paged/"))?;
    let n: u64 = repo.get(1..)?.parse().ok()?;
    let served: Vec<Value> = (1..=n.min(1000))
        .map(|i| {
            let mut v = issue(i, false);
            v["repository_url"] = json!(format!("https://api.github.example/repos/Paged/{repo}"));
            v
        })
        .collect();
    let (items, link) = super::rest_page(decoded, served, true);
    Some((
        StatusCode::OK,
        json!({"total_count": n, "incomplete_results": false, "items": items}),
        link,
    ))
}
