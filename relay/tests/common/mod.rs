//! Shared fixtures for the integration tests: a temp state dir, a mock GitHub, API server startup, and HTTP helpers.
#![allow(dead_code)]

pub mod paging_fixture;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sekimore_relay::api::types::{ApiRequest, ApiResponse, BootstrapRequest, BootstrapResponse};
use sekimore_relay::api::{self, ApiContext, ResolvedBoard};
use sekimore_relay::audit::Audit;
use sekimore_relay::config::BootstrapMode;
use sekimore_relay::github::upstream_token::UpstreamTokenStore;
use sekimore_relay::github::GitHub;
use sekimore_relay::policy::{Mode, Project};
use sekimore_relay::ssh::authorized_keys::AuthorizedKeys;
use sekimore_relay::tokens::TokenStore;
use tokio::net::TcpListener;
use url::Url;

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: serde_json::Value,
}

pub type Recorder = Arc<Mutex<Vec<Recorded>>>;

/// Mock GitHub API: records requests and returns canned JSON.
pub async fn mock_github() -> (Url, Recorder) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rec: Recorder = Arc::new(Mutex::new(Vec::new()));
    let rec2 = rec.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let rec = rec2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rec = rec.clone();
                    async move {
                        let method = req.method().to_string();
                        let path = req
                            .uri()
                            .path_and_query()
                            .map(|p| p.to_string())
                            .unwrap_or_default();
                        let headers: Vec<(String, String)> = req
                            .headers()
                            .iter()
                            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                            .collect();
                        // #462: a commit asked for in the `sha` media type is its SHA alone
                        let wants_sha = headers
                            .iter()
                            .any(|(k, v)| k == "accept" && v == "application/vnd.github.sha");
                        let revoked = headers.iter().any(|(k, v)| {
                            k == "authorization" && v == &format!("Bearer {REVOKED_TOKEN}")
                        });
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let body: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                        // #827: a slow upstream, for a request's clock to run out on
                        if path.contains("/repos/Slow/")
                            || body.pointer("/variables/owner").and_then(|o| o.as_str())
                                == Some("Slow")
                        {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                        }
                        rec.lock().unwrap().push(Recorded {
                            method: method.clone(),
                            path: path.clone(),
                            headers,
                            body: body.clone(),
                        });
                        if let Some(location) = log_redirect(&method, &path) {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::FOUND)
                                    .header("location", location)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        // #479: a token GitHub no longer accepts, answered the way GitHub
                        // answers it (pretty-printed, so the error spans lines)
                        let mut link = None;
                        let (status, text) = if revoked {
                            (StatusCode::UNAUTHORIZED, BAD_CREDENTIALS.to_string())
                        } else if wants_sha && path.contains("/commits/") {
                            (StatusCode::OK, RESOLVED_SHA.to_string())
                        } else if let Some((status, json)) = paging_fixture::graphql(&path, &body) {
                            (status, json.to_string())
                        } else if let Some((status, json, l)) =
                            paging_fixture::serve(&method, &path)
                        {
                            link = l;
                            (status, json.to_string())
                        } else if let Some((status, json, l)) = sub_issues(&method, &path, &body) {
                            link = l;
                            (status, json.to_string())
                        } else if let Some((json, l)) = paged_listing(&method, &path) {
                            link = l;
                            (StatusCode::OK, json.to_string())
                        } else {
                            let (status, json) = canned(&method, &path, &body);
                            (status, json.to_string())
                        };
                        let mut resp = Response::builder()
                            .status(status)
                            .header("content-type", "application/json");
                        if let Some(l) = link {
                            resp = resp.header("link", l);
                        }
                        Ok::<_, std::convert::Infallible>(
                            resp.body(Full::new(Bytes::from(text))).unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (Url::parse(&format!("http://{addr}/api/v3")).unwrap(), rec)
}

/// #462: the SHA every ref resolves to.
pub const RESOLVED_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// #479: an upstream token the mock answers `401 Bad credentials` to, on every endpoint.
pub const REVOKED_TOKEN: &str = "gho_revoked";
/// GitHub's body for it.
pub const BAD_CREDENTIALS: &str = "{\n  \"message\": \"Bad credentials\",\n  \"documentation_url\": \"https://docs.github.com/rest\",\n  \"status\": \"401\"\n}";

/// Percent-decode a path so the mock can match on the tag or ref the caller meant. Real GitHub
/// decodes the segment too; what matters for the traversal tests is the *raw* path recorded in the
/// recorder, which stays encoded.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v as char);
                i += 3;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// Commits the mock upstream claims to hold (#59: `GET /repos/{repo}/git/commits/{sha}`).
///
/// A set rather than a canned answer because the two cases a test needs are opposites: a sha the
/// upstream really has, and one it does not. Shas are unique per test, so one set is enough for
/// the whole binary.
static UPSTREAM_COMMITS: std::sync::LazyLock<Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashSet::new()));

/// #485: job logs the mock upstream answers with a redirect to somewhere else, by job id — what
/// GitHub does with `GET /repos/{repo}/actions/jobs/{id}/logs`, sending the client on to a
/// storage host. Job ids are unique per test, so one map serves the whole binary.
static LOG_REDIRECTS: std::sync::LazyLock<Mutex<std::collections::HashMap<u64, String>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// Tell the mock to answer this job's log with a 302 to `location`.
pub fn upstream_redirects_log(job_id: u64, location: &str) {
    LOG_REDIRECTS
        .lock()
        .unwrap()
        .insert(job_id, location.to_string());
}

fn log_redirect(method: &str, path: &str) -> Option<String> {
    if method != "GET" {
        return None;
    }
    let p = path.split('?').next().unwrap_or(path);
    let id: u64 = p
        .strip_suffix("/logs")?
        .rsplit_once("/actions/jobs/")?
        .1
        .parse()
        .ok()?;
    LOG_REDIRECTS.lock().unwrap().get(&id).cloned()
}

/// #485: what the mock storage host answers, by path.
pub enum Stored {
    /// 200 with this body
    Body(Vec<u8>),
    /// 302 to this location
    Redirect(String),
}

static STORED: std::sync::LazyLock<Mutex<std::collections::HashMap<String, Arc<Stored>>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// Tell the mock storage host what to answer at `path`. Paths are unique per test.
pub fn storage_holds(path: &str, what: Stored) {
    STORED
        .lock()
        .unwrap()
        .insert(path.to_string(), Arc::new(what));
}

/// The name the fixture's storage host goes by: the gateway's fetcher (and nothing else) is told
/// where it is, the way only the gateway can reach a real one.
pub const STORAGE_HOST: &str = "storage.test";

/// #485: a storage host, where the mock upstream sends a job's log: records what it was asked
/// (headers included) and answers from `storage_holds`, 404 otherwise.
pub async fn mock_storage() -> (SocketAddr, Recorder) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rec: Recorder = Arc::new(Mutex::new(Vec::new()));
    let rec2 = rec.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let rec = rec2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rec = rec.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        rec.lock().unwrap().push(Recorded {
                            method: req.method().to_string(),
                            path: req
                                .uri()
                                .path_and_query()
                                .map(|p| p.to_string())
                                .unwrap_or_default(),
                            headers: req
                                .headers()
                                .iter()
                                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                                .collect(),
                            body: serde_json::Value::Null,
                        });
                        let what = STORED.lock().unwrap().get(&path).cloned();
                        let resp = match what.as_deref() {
                            Some(Stored::Body(b)) => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from(b.clone()))),
                            Some(Stored::Redirect(l)) => Response::builder()
                                .status(StatusCode::FOUND)
                                .header("location", l.as_str())
                                .body(Full::new(Bytes::new())),
                            None => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new())),
                        };
                        Ok::<_, std::convert::Infallible>(resp.unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, rec)
}

/// Tell the mock that the upstream holds this commit.
pub fn upstream_holds_commit(sha: &str) {
    UPSTREAM_COMMITS
        .lock()
        .unwrap()
        .insert(sha.to_ascii_lowercase());
}

/// The long review conversations, each one thread: where its ids start, how many comments it
/// holds, and whether a reply's `in_reply_to_id` names the comment before it (`true`) or the
/// one that opened the conversation (`false`). Which of the two GitHub sends is a manual check
/// (#778), so the join is tried against both.
///
/// - #410: 151 comments — longer than the hundred either end of the thread read holds, so
///   which end is read decides which come back joined directly
/// - #412 / #413: 250 — longer than both ends together, so the middle fifty are joined only
///   along their reply chain; #412 names the opener, #413 the comment before
fn long_thread(number: u64) -> Option<(u64, u64, bool)> {
    match number {
        410 => Some((9000, 151, true)),
        412 => Some((41_200_000, 250, false)),
        413 => Some((41_300_000, 250, true)),
        _ => None,
    }
}

/// The ids of a long conversation, oldest first; the first opened it.
pub fn long_thread_ids(number: u64) -> Vec<u64> {
    let (start, n, _) = long_thread(number).unwrap_or((0, 0, false));
    (start..start + n).collect()
}

/// One comment of a long conversation, as REST serves it.
fn long_thread_comment(number: u64, id: u64) -> serde_json::Value {
    let (start, _, previous) = long_thread(number).unwrap();
    let in_reply_to = match (id == start, previous) {
        (true, _) => serde_json::Value::Null,
        (false, true) => (id - 1).into(),
        (false, false) => start.into(),
    };
    serde_json::json!({
        "id": id, "user": {"login": "alice"},
        "body": format!("reply {id}"),
        "created_at": stamp(id - start),
        "path": "src/main.rs", "line": 120,
        "in_reply_to_id": in_reply_to,
        "pull_request_review_id": 902,
        "pull_request_url": format!("https://api.github.example/repos/LibOrg/awesome-lib/pulls/{number}")
    })
}

/// A timestamp `s` seconds into the morning, so that ordering by time is ordering by `s`.
fn stamp(s: u64) -> String {
    format!(
        "2026-09-18T{:02}:{:02}:{:02}Z",
        10 + s / 3600,
        (s / 60) % 60,
        s % 60
    )
}

/// #778: one page of a REST listing, the way GitHub serves one: `per_page` (default 30, at most
/// 100) items from the `page`th (default 1), counted from 1, an empty array past the end, and the
/// `Link` header that says where the other pages are — `prev`, `next`, `last`, `first`, each a
/// full URL with the same `per_page` and its own `page`, and no header at all when everything
/// fits on one page. `with_last: false` leaves `last` and `first` out, the shape of a listing
/// that cannot say where it ends.
fn rest_page(
    decoded: &str,
    all: Vec<serde_json::Value>,
    with_last: bool,
) -> (serde_json::Value, Option<String>) {
    let (path, query) = decoded.split_once('?').unwrap_or((decoded, ""));
    let param = |key: &str| -> Option<usize> {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))?
            .parse()
            .ok()
    };
    let per = param("per_page").unwrap_or(30).clamp(1, 100);
    let page = param("page").unwrap_or(1).max(1);
    let last = all.len().div_ceil(per).max(1);
    let url = |n: usize| format!("<https://api.github.example{path}?per_page={per}&page={n}>");
    let mut rels = Vec::new();
    if page > 1 {
        rels.push(format!("{}; rel=\"prev\"", url(page - 1)));
    }
    if page < last {
        rels.push(format!("{}; rel=\"next\"", url(page + 1)));
        if with_last {
            rels.push(format!("{}; rel=\"last\"", url(last)));
        }
    }
    if page > 1 && with_last {
        rels.push(format!("{}; rel=\"first\"", url(1)));
    }
    let items = all.into_iter().skip((page - 1) * per).take(per).collect();
    (
        serde_json::Value::Array(items),
        (!rels.is_empty()).then(|| rels.join(", ")),
    )
}

/// #778: the pull requests whose line comments run past one page. #(6000 + n) holds n line
/// comments, oldest first, each the start of its own conversation and each from a review the
/// reviews page does not reach — so the renderer has to print it where it falls. The i-th has
/// the id `paged_comment_id(number, i)`.
pub const PAGED_PRS: std::ops::RangeInclusive<u64> = 6000..=7999;
/// #778: the same, served with a `Link` header that has `next` but no `last`.
pub const PAGED_PRS_NO_LAST: std::ops::RangeInclusive<u64> = 20_000..=29_999;

/// The id of the i-th line comment on a paged pull request.
pub fn paged_comment_id(number: u64, i: u64) -> u64 {
    number * 10_000 + i
}

fn paged_line_comments(number: u64, n: u64) -> Vec<serde_json::Value> {
    (1..=n)
        .map(|i| {
            serde_json::json!({
                "id": paged_comment_id(number, i), "user": {"login": "alice"},
                "body": format!("line comment {i}"),
                "created_at": stamp(i),
                "path": "src/main.rs", "line": i,
                "pull_request_review_id": 700_000 + i,
                "pull_request_url": format!("https://api.github.example/repos/LibOrg/awesome-lib/pulls/{number}")
            })
        })
        .collect()
}

/// #778: the issues whose conversation runs past one page: #(8000 + n) holds n comments.
pub const PAGED_ISSUES: std::ops::RangeInclusive<u64> = 8000..=8999;

/// #778: #414 has all three sources, 150 of each, interleaved in time: the i-th conversation
/// comment, then the i-th review (with a body) and the line comment submitted with it.
pub const MIXED_PR: u64 = 414;

fn mixed_source(kind: &str) -> Vec<serde_json::Value> {
    (1..=150u64)
        .map(|i| match kind {
            "conversation" => serde_json::json!({"id": 41_400_000 + i, "user": {"login": "bob"},
                "body": format!("conversation {i}"), "created_at": stamp(3 * i)}),
            "reviews" => serde_json::json!({"id": 41_410_000 + i, "user": {"login": "alice"},
                "state": "COMMENTED", "body": format!("review {i}"),
                "submitted_at": stamp(3 * i + 1)}),
            _ => serde_json::json!({"id": 41_420_000 + i, "user": {"login": "alice"},
                "body": format!("line {i}"), "created_at": stamp(3 * i + 1),
                "path": "src/main.rs", "line": i,
                "pull_request_review_id": 41_410_000 + i,
                "pull_request_url": "https://api.github.example/repos/LibOrg/awesome-lib/pulls/414"}),
        })
        .collect()
}

/// #778: #411's one line comment, whose review conversation is the newest of more than the
/// relay walks from the front.
pub const FAR_THREAD_COMMENT: u64 = 41_100_001;

/// #778: one line comment, as `GET /pulls/comments/{id}` serves it, for the comments the paged
/// listings above hold.
fn line_comment(id: u64) -> Option<serde_json::Value> {
    let pr = id / 10_000;
    if PAGED_PRS.contains(&pr) || PAGED_PRS_NO_LAST.contains(&pr) {
        return paged_line_comments(pr, id % 10_000)
            .pop()
            .filter(|c| c["id"] == id);
    }
    for number in [410, 412, 413] {
        if long_thread_ids(number).contains(&id) {
            return Some(long_thread_comment(number, id));
        }
    }
    if id == FAR_THREAD_COMMENT {
        return Some(far_thread_comment());
    }
    mixed_source("inline").into_iter().find(|c| c["id"] == id)
}

fn far_thread_comment() -> serde_json::Value {
    serde_json::json!({"id": FAR_THREAD_COMMENT, "user": {"login": "alice"},
        "body": "the newest note", "created_at": stamp(1),
        "path": "src/main.rs", "line": 7, "pull_request_review_id": 902,
        "pull_request_url": "https://api.github.example/repos/LibOrg/awesome-lib/pulls/411"})
}

/// #826: the issues numbered here, in any repository, are the sub-issue fixtures.
pub const SUB_ISSUE_FIXTURES: std::ops::RangeInclusive<u64> = 900..=999;

/// #826: an issue's REST id in the fixtures. Never its number, so a link sent with the number
/// instead of the id is caught.
pub fn fixture_issue_id(repo: &str, number: u64) -> u64 {
    let base = match repo {
        "LibOrg/awesome-lib" => 1_000_000,
        "LibOrg/other-lib" => 2_000_000,
        _ => 3_000_000,
    };
    base + number
}

/// #826: how many sub-issues each fixture parent has. 901 fills exactly one page of the 30 the
/// relay asks for, 902 runs to three pages and ends on a short one.
pub fn fixture_sub_issue_count(parent: u64) -> Option<usize> {
    match parent {
        900 => Some(0),
        901 => Some(30),
        902 => Some(75),
        _ => None,
    }
}

/// #826: an issue as GitHub's REST answers it (the fields the relay reads, and `id`).
/// `parent_issue_url` and `sub_issues_summary` are from memory of GitHub's schema, not from a
/// recorded answer: a check on real GitHub is listed in the pull request.
fn fixture_issue(repo: &str, number: u64, state: &str) -> serde_json::Value {
    serde_json::json!({
        "id": fixture_issue_id(repo, number),
        "node_id": format!("I_{number}"),
        "number": number,
        "title": format!("sub {number}"),
        "state": state,
        "user": {"login": "alice"},
        "labels": [], "assignees": [], "comments": 0, "body": "",
        "repository_url": format!("https://api.github.example/repos/{repo}"),
        "html_url": format!("https://github.example/{repo}/issues/{number}"),
    })
}

/// #826: the sub-issue endpoints, ahead of everything else for the fixture numbers:
/// `GET /issues/N` (with `id`), `GET …/sub_issues` a page at a time with its `Link` header,
/// `POST …/sub_issues` and `DELETE …/sub_issue`. #950 is a pull request; #960's sub-issues
/// answer 404 as a server without them does while #960 itself is there (a pull request's, #950,
/// answer 404 too); a link to child #970, and any link to parent #971, is refused as GitHub
/// refuses one for a child that already has a parent; #913 is already a sub-issue of
/// LibOrg/awesome-lib#900; unlinking #914 answers 404 as a child that is not linked;
/// #999 does not exist.
fn sub_issues(
    method: &str,
    path: &str,
    body: &serde_json::Value,
) -> Option<(StatusCode, serde_json::Value, Option<String>)> {
    let decoded = percent_decode(path);
    let p = decoded.split('?').next().unwrap_or(&decoded);
    let rest = p.strip_prefix("/api/v3/repos/")?;
    let mut parts = rest.splitn(5, '/');
    let (owner, name, kind, number) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let tail = parts.next();
    if kind != "issues" {
        return None;
    }
    let number: u64 = number.parse().ok()?;
    if !SUB_ISSUE_FIXTURES.contains(&number) {
        return None;
    }
    let repo = format!("{owner}/{name}");
    let not_found = || {
        Some((
            StatusCode::NOT_FOUND,
            serde_json::json!({"message": "Not Found",
                "documentation_url": "https://docs.github.com/rest", "status": "404"}),
            None,
        ))
    };
    if number == 999 {
        return not_found();
    }
    match (method, tail) {
        ("GET", None) => {
            let mut iss = fixture_issue(&repo, number, "open");
            match number {
                950 => iss["pull_request"] = serde_json::json!({"url": "…"}),
                910 => {
                    iss["parent_issue_url"] = serde_json::json!(
                        "https://api.github.example/repos/LibOrg/other-lib/issues/900"
                    );
                    iss["sub_issues_summary"] =
                        serde_json::json!({"total": 3, "completed": 1, "percent_completed": 33});
                }
                911 => {
                    iss["parent_issue_url"] =
                        serde_json::json!("https://api.github.example/repos/Other/Secret/issues/5");
                }
                913 => {
                    iss["parent_issue_url"] = serde_json::json!(
                        "https://api.github.example/repos/LibOrg/awesome-lib/issues/900"
                    );
                }
                _ => {
                    iss["parent_issue_url"] = serde_json::Value::Null;
                    iss["sub_issues_summary"] =
                        serde_json::json!({"total": 0, "completed": 0, "percent_completed": 0});
                }
            }
            Some((StatusCode::OK, iss, None))
        }
        (_, Some("sub_issues") | Some("sub_issue")) if number == 960 || number == 950 => {
            not_found()
        }
        ("GET", Some("sub_issues")) => {
            let all: Vec<serde_json::Value> = match fixture_sub_issue_count(number) {
                Some(n) => (1..=n as u64)
                    .map(|i| {
                        let state = if i % 3 == 0 { "closed" } else { "open" };
                        fixture_issue(&repo, 10_000 + i, state)
                    })
                    .collect(),
                // the rest hold one child here, one in another of the project's repositories
                // and one outside the project
                None => vec![
                    fixture_issue(&repo, 920, "open"),
                    fixture_issue("LibOrg/other-lib", 921, "closed"),
                    fixture_issue("Other/Secret", 5, "open"),
                ],
            };
            let (json, link) = rest_page(&decoded, all, true);
            Some((StatusCode::OK, json, link))
        }
        ("POST", Some("sub_issues"))
            if number == 971
                || body["sub_issue_id"]
                    .as_u64()
                    .is_some_and(|id| id % 1_000_000 == 970) =>
        {
            Some((
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({"message": "Validation Failed",
                "errors": [{"resource": "Issue", "code": "custom", "field": "sub_issue_id",
                            "message": "Sub issue may only have one parent"}],
                "documentation_url": "https://docs.github.com/rest/issues/sub-issues#add-sub-issue",
                "status": "422"}),
                None,
            ))
        }
        ("POST", Some("sub_issues")) => Some((
            StatusCode::CREATED,
            fixture_issue(&repo, number, "open"),
            None,
        )),
        // a child that is not linked: GitHub's 404 for it (from memory; a real check is listed)
        ("DELETE", Some("sub_issue"))
            if body["sub_issue_id"]
                .as_u64()
                .is_some_and(|id| id % 1_000_000 == 914) =>
        {
            not_found()
        }
        ("DELETE", Some("sub_issue")) => {
            Some((StatusCode::OK, fixture_issue(&repo, number, "open"), None))
        }
        _ => None,
    }
}

/// #778: the listings served a page at a time with their `Link` header, ahead of `canned`.
fn paged_listing(method: &str, path: &str) -> Option<(serde_json::Value, Option<String>)> {
    if method != "GET" {
        return None;
    }
    let decoded = percent_decode(path);
    let p = decoded.split('?').next().unwrap_or(&decoded);
    if let Some(id) = p
        .split_once("/pulls/comments/")
        .and_then(|(_, id)| id.parse::<u64>().ok())
    {
        return line_comment(id).map(|c| (c, None));
    }
    let number_before =
        |suffix: &str| -> Option<u64> { p.strip_suffix(suffix)?.rsplit('/').next()?.parse().ok() };
    for (range, with_last) in [(PAGED_PRS, true), (PAGED_PRS_NO_LAST, false)] {
        if let Some(n) = number_before("/comments").filter(|n| range.contains(n)) {
            return Some(if p.contains("/pulls/") {
                rest_page(
                    &decoded,
                    paged_line_comments(n, n - range.start()),
                    with_last,
                )
            } else {
                rest_page(&decoded, Vec::new(), with_last)
            });
        }
        if number_before("/reviews").is_some_and(|n| range.contains(&n)) {
            return Some(rest_page(&decoded, Vec::new(), with_last));
        }
    }
    if let Some(n) = number_before("/comments").filter(|n| PAGED_ISSUES.contains(n)) {
        let all = (1..=n - PAGED_ISSUES.start())
            .map(|i| {
                serde_json::json!({"id": 800_000 + i, "user": {"login": "bob"},
                    "body": format!("issue comment {i}"), "created_at": stamp(i)})
            })
            .collect();
        return Some(rest_page(&decoded, all, true));
    }
    if number_before("/comments") == Some(MIXED_PR) {
        let kind = if p.contains("/pulls/") {
            "inline"
        } else {
            "conversation"
        };
        return Some(rest_page(&decoded, mixed_source(kind), true));
    }
    if number_before("/reviews") == Some(MIXED_PR) {
        return Some(rest_page(&decoded, mixed_source("reviews"), true));
    }
    // #730: 70 issues (`paged`) or 120 (`many`), served page by page as GitHub does, with the
    // `Link` header that says where the next page is (#827), for a listing read in pages
    if p.ends_with("/issues")
        && (decoded.contains("labels=paged") || decoded.contains("labels=many"))
    {
        let count = if decoded.contains("labels=many") {
            120
        } else {
            70
        };
        let all = (0..count)
            .map(|i| {
                serde_json::json!({"number": 1100 - i, "title": format!("issue {i}"),
                "state": "open", "user": {"login": "alice"}, "labels": [{"name": "paged"}],
                "comments": 0, "html_url": "https://github.example/issues/x"})
            })
            .collect();
        return Some(rest_page(&decoded, all, true));
    }
    if p.ends_with("/pulls/411/comments") {
        return Some(rest_page(&decoded, vec![far_thread_comment()], true));
    }
    // The long conversations. REST serves the oldest first, ascending by id, which is what
    // GitHub does when a caller sends neither `sort` nor `direction`. Every one of them has to
    // come back with a thread id, because every one of them is a comment a reader is shown.
    if let Some(n) = number_before("/comments").filter(|n| long_thread(*n).is_some()) {
        if p.contains("/pulls/") {
            let all = long_thread_ids(n)
                .into_iter()
                .map(|id| long_thread_comment(n, id))
                .collect();
            return Some(rest_page(&decoded, all, true));
        }
    }
    None
}

fn canned(method: &str, path: &str, body: &serde_json::Value) -> (StatusCode, serde_json::Value) {
    let decoded = percent_decode(path);
    let p = decoded.split('?').next().unwrap_or(&decoded);
    // 0.2.29 (#59): the boundary lookup. 404 unless a test said the upstream has it, which is
    // what a real upstream answers for a sha it does not hold.
    if method == "GET" {
        if let Some((_, sha)) = p.split_once("/git/commits/") {
            if UPSTREAM_COMMITS
                .lock()
                .unwrap()
                .contains(&sha.to_ascii_lowercase())
            {
                return (StatusCode::OK, serde_json::json!({"sha": sha}));
            }
            return (
                StatusCode::NOT_FOUND,
                serde_json::json!({"message": "Not Found"}),
            );
        }
    }
    // 0.2.7: search. The answer deliberately mixes in a repository outside the project, so the
    // filter in the client is actually exercised rather than assumed.
    if method == "GET" && p == "/api/v3/search/issues" {
        return (
            StatusCode::OK,
            serde_json::json!({"total_count": 3, "items": [
                {"number": 7, "title": "in project, an issue", "state": "open",
                 "repository_url": "https://api.github.example/repos/LibOrg/awesome-lib",
                 "user": {"login": "alice"}, "html_url": "https://github.example/LibOrg/awesome-lib/issues/7",
                 "updated_at": "2026-09-17T00:00:00Z"},
                {"number": 9, "title": "in project, a pull request", "state": "open",
                 "pull_request": {"url": "…"},
                 "repository_url": "https://api.github.example/repos/LibOrg/awesome-lib",
                 "user": {"login": "bob"}, "html_url": "https://github.example/LibOrg/awesome-lib/pull/9",
                 // #652: who has it and its milestone, which a search line shows
                 "assignees": [{"login": "carol", "id": 3}], "milestone": {"number": 3, "title": "0.3.2"},
                 "updated_at": "2026-09-17T01:00:00Z"},
                {"number": 1, "title": "OUTSIDE the project", "state": "open",
                 "repository_url": "https://api.github.example/repos/Other/Secret",
                 "user": {"login": "mallory"}, "html_url": "https://github.example/Other/Secret/issues/1",
                 "updated_at": "2026-09-17T02:00:00Z"}
            ]}),
        );
    }
    // #172: who the upstream token belongs to, so the relay can tell the agent's own comments
    // from a person's before editing or deleting one.
    if method == "GET" && p.ends_with("/user") {
        return (StatusCode::OK, serde_json::json!({"login": "agent-bot"}));
    }
    // #172: one comment, read before a write so its author can be checked. 4242 is the agent's
    // own; anything else belongs to a person and must be refused. Every comment sits on #8 (a
    // pull request), so an id named with another number must be refused too.
    // (700 and 701 are #345's, answered further down)
    if method == "GET" && !p.ends_with("/comments/700") && !p.ends_with("/comments/701") {
        if let Some((_, id)) = p.split_once("/comments/") {
            let login = if id == "4242" {
                "agent-bot"
            } else {
                "a-person"
            };
            return (
                StatusCode::OK,
                serde_json::json!({"id": id.parse::<u64>().unwrap_or(0),
                                   "user": {"login": login}, "body": "…",
                                   "issue_url": "https://github.example/api/repos/LibOrg/awesome-lib/issues/8",
                                   "pull_request_url": "https://github.example/api/repos/LibOrg/awesome-lib/pulls/8"}),
            );
        }
    }
    // #173: the files of a pull request, with their patches. logo.png has none (binary), which is
    // what the relay must say rather than render as empty.
    if method == "GET" && p.contains("/pulls/") && p.ends_with("/files") {
        return (
            StatusCode::OK,
            serde_json::json!([
                {"filename": "src/main.rs", "status": "modified", "additions": 2, "deletions": 1,
                 "patch": "@@ -38,4 +38,5 @@ fn check()\n ctx one\n-gone\n+added\n+more\n ctx two"},
                {"filename": "logo.png", "status": "modified", "additions": 0, "deletions": 0},
                {"filename": "README.md", "status": "added", "additions": 1, "deletions": 0,
                 "patch": "@@ -0,0 +1,1 @@\n+hello"}
            ]),
        );
    }
    // #158: the repository itself, read by `refs/pr/<branch>` to learn the base it opens against.
    // The path has exactly two segments after /repos/, which is what tells it apart from the
    // sub-resources below.
    if method == "GET" {
        if let Some(rest) = p.split_once("/repos/").map(|(_, r)| r) {
            if rest.split('/').count() == 2 {
                return (
                    StatusCode::OK,
                    serde_json::json!({"default_branch": "main"}),
                );
            }
        }
    }
    if method == "POST" && p.ends_with("/pulls") {
        if body.get("head").and_then(|h| h.as_str()) == Some("sekimore/main-dup0000") {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({"message": "Validation Failed", "errors": [{"message": "A pull request already exists"}]}),
            );
        }
        return (
            StatusCode::CREATED,
            serde_json::json!({"number": 42, "html_url": "https://github.example/pr/42", "node_id": "PR_42"}),
        );
    }
    // 0.2.8: reading a PR. The three comment sources are distinct paths, so they are matched
    // before the plain /pulls and /pulls/{n} below.
    if method == "GET" && p.ends_with("/reviews") {
        return (
            StatusCode::OK,
            serde_json::json!([
                // Out of order on purpose: the relay has to sort the three sources into one timeline.
                {"id": 901, "user": {"login": "alice"}, "state": "CHANGES_REQUESTED",
                 "body": "the null check is inverted", "submitted_at": "2026-09-17T10:00:00Z"},
                // No body and COMMENTED: only the envelope around its inline comments. It is kept
                // so they have somewhere to hang, and dropped again when it turns out to have none.
                {"id": 902, "user": {"login": "alice"}, "state": "COMMENTED",
                 "body": "", "submitted_at": "2026-09-17T10:05:00Z"}
            ]),
        );
    }
    if method == "GET" && p.ends_with("/pulls/7/comments") {
        return (
            StatusCode::OK,
            serde_json::json!([
                {"id": 2451, "user": {"login": "alice"}, "body": "this should be >=",
                 "created_at": "2026-09-17T10:05:00Z", "path": "src/main.rs", "line": 40,
                 "in_reply_to_id": 555, "pull_request_review_id": 902}
            ]),
        );
    }
    // 0.2.59: #409's line comment, whose review conversation the GraphQL mock puts on the second
    // page of `reviewThreads`. Its thread id is reachable only once the relay follows the cursor.
    if method == "GET" && p.ends_with("/pulls/409/comments") {
        return (
            StatusCode::OK,
            serde_json::json!([
                {"id": 7777, "user": {"login": "alice"}, "body": "and this one too",
                 "created_at": "2026-09-17T10:06:00Z", "path": "src/main.rs", "line": 80,
                 "pull_request_review_id": 902}
            ]),
        );
    }
    if method == "GET" && p.ends_with("/issues/7/comments") {
        return (
            StatusCode::OK,
            serde_json::json!([
                {"user": {"login": "bob"}, "body": "CI is red", "created_at": "2026-09-17T11:00:00Z"},
                {"user": {"login": "carol"}, "body": "first", "created_at": "2026-09-17T09:00:00Z"}
            ]),
        );
    }
    if method == "GET" && p.ends_with("/pulls/7") {
        return (
            StatusCode::OK,
            serde_json::json!({
                "number": 7, "title": "Add the thing", "body": "why it is needed",
                "state": "open", "draft": false, "merged": false,
                "head": {"ref": "sekimore/topic", "sha": "7777777",
                         "repo": {"full_name": "LibOrg/awesome-lib"}},
                "base": {"ref": "main"},
                "user": {"login": "alice"}, "html_url": "https://github.example/pr/7",
                "comments": 2, "review_comments": 1, "changed_files": 3,
                "additions": 40, "deletions": 5,
                "node_id": "PR_kwDO7"
            }),
        );
    }
    // #345: task lists. #60 is an issue whose body has a checklist with two "smoke test" items
    // under different parents; #61 is a pull request with one; comment 700 (someone else's) sits
    // on #60 and comment 701 on another number; #62's body changes between two reads.
    if method == "GET" && p.ends_with("/issues/60") {
        return (
            StatusCode::OK,
            serde_json::json!({"number": 60, "title": "Release", "user": {"login": "alice"},
                "body": TASK_BODY, "state": "open"}),
        );
    }
    if method == "GET" && p.ends_with("/issues/61") {
        return (
            StatusCode::OK,
            serde_json::json!({"number": 61, "title": "A PR", "user": {"login": "alice"},
                "body": "- [ ] tests pass\n", "state": "open",
                "pull_request": {"url": "https://github.example/api/pulls/61"}}),
        );
    }
    if method == "GET" && p.ends_with("/issues/62") {
        static READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = READS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        return (
            StatusCode::OK,
            serde_json::json!({"number": 62, "title": "Moving", "user": {"login": "alice"},
                "body": format!("- [ ] ship\n\nedited {n}\n"), "state": "open"}),
        );
    }
    if method == "GET" && p.ends_with("/issues/comments/700") {
        return (
            StatusCode::OK,
            serde_json::json!({"id": 700, "user": {"login": "carol"},
                "issue_url": "https://github.example/api/v3/repos/LibOrg/awesome-lib/issues/60",
                "body": "Reviewer checklist:\n- [ ] read the diff\n"}),
        );
    }
    if method == "GET" && p.ends_with("/issues/comments/701") {
        return (
            StatusCode::OK,
            serde_json::json!({"id": 701, "user": {"login": "carol"},
                "issue_url": "https://github.example/api/v3/repos/LibOrg/awesome-lib/issues/99",
                "body": "- [ ] elsewhere\n"}),
        );
    }
    // 0.2.8: the issues endpoint serves pull requests too; #8 is one, and issue list must drop it.
    if method == "GET" && p.ends_with("/issues/8") {
        return (
            StatusCode::OK,
            serde_json::json!({
                "number": 8, "title": "Really a PR", "body": "", "state": "open",
                "user": {"login": "alice"}, "labels": [], "assignees": [],
                "html_url": "https://github.example/pr/8", "comments": 0,
                "node_id": "PR_kwDO8",
                "pull_request": {"url": "https://github.example/api/pulls/8"}
            }),
        );
    }
    // 0.2.28: Dependabot alerts (#132)
    if method == "GET" && p.contains("/dependabot/alerts/") {
        return (
            StatusCode::OK,
            serde_json::json!({
                "number": 7, "state": "open",
                "dependency": {"package": {"ecosystem": "pip", "name": "urllib3"},
                               "manifest_path": "uv.lock", "scope": "runtime"},
                "security_advisory": {"ghsa_id": "GHSA-xxxx-yyyy-zzzz", "cve_id": "CVE-2026-0001",
                                      "severity": "high", "summary": "urllib3 redirects leak headers"},
                "security_vulnerability": {"first_patched_version": {"identifier": "2.6.0"}},
                "html_url": "https://github.example/security/dependabot/7"
            }),
        );
    }
    if method == "GET" && p.contains("/dependabot/alerts") {
        return (
            StatusCode::OK,
            serde_json::json!([
                {"number": 7, "state": "open",
                 "dependency": {"package": {"ecosystem": "pip", "name": "urllib3"},
                                "manifest_path": "uv.lock", "scope": "runtime"},
                 "security_advisory": {"ghsa_id": "GHSA-xxxx-yyyy-zzzz", "cve_id": "CVE-2026-0001",
                                       "severity": "high", "summary": "urllib3 redirects leak headers"},
                 "security_vulnerability": {"first_patched_version": {"identifier": "2.6.0"}},
                 "html_url": "https://github.example/security/dependabot/7"},
                {"number": 3, "state": "open",
                 "dependency": {"package": {"ecosystem": "cargo", "name": "rustls"},
                                "manifest_path": "relay/Cargo.lock", "scope": null},
                 "security_advisory": {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": null,
                                       "severity": "low", "summary": "rustls panics on a malformed hello"},
                 "security_vulnerability": {"first_patched_version": null},
                 "html_url": "https://github.example/security/dependabot/3"}
            ]),
        );
    }
    if method == "PATCH" && p.contains("/dependabot/alerts/") {
        return (
            StatusCode::OK,
            serde_json::json!({"number": 7, "state": body.get("state").cloned().unwrap_or_default()}),
        );
    }
    if method == "GET" && p.contains("/issues/") && !p.ends_with("/comments") {
        return (
            StatusCode::OK,
            serde_json::json!({
                "number": 47, "title": "Crash on empty input", "body": "steps to reproduce",
                "state": "open", "user": {"login": "alice"},
                "labels": [{"name": "bug"}, {"name": "p1"}],
                "assignees": [{"login": "bob"}],
                "html_url": "https://github.example/issues/47", "comments": 3,
                "node_id": "I_kwDO47"
            }),
        );
    }
    // #652: sorted by update, the listing carries what 0.3.1 did not show: a milestone, and when
    // #462: the runs on a commit
    if method == "GET" && p.ends_with("/actions/runs") {
        return (
            StatusCode::OK,
            serde_json::json!({"workflow_runs": [{"id": 77, "name": "relay", "event": "push",
                "status": "completed", "conclusion": "success", "head_sha": RESOLVED_SHA,
                "created_at": "2026-12-01T09:00:00Z", "html_url": "https://github.example/runs/77"}]}),
        );
    }
    if method == "GET" && p.ends_with("/issues") && decoded.contains("sort=updated") {
        return (
            StatusCode::OK,
            serde_json::json!([
                {"number": 52, "title": "Retry the upload", "state": "open",
                 "user": {"login": "alice"}, "labels": [], "comments": 0,
                 "assignees": [{"login": "bob"}],
                 "milestone": {"number": 3, "title": "0.3.2"},
                 "updated_at": "2026-12-01T09:00:00Z",
                 "html_url": "https://github.example/issues/52"},
                {"number": 47, "title": "Crash on empty input", "state": "open",
                 "user": {"login": "alice"}, "labels": [{"name": "bug"}], "comments": 3,
                 "updated_at": "2026-11-02T09:00:00Z",
                 "html_url": "https://github.example/issues/47"}
            ]),
        );
    }
    if method == "GET" && p.ends_with("/issues") {
        return (
            StatusCode::OK,
            serde_json::json!([
                {"number": 47, "title": "Crash on empty input", "state": "open",
                 "user": {"login": "alice"}, "labels": [{"name": "bug"}], "comments": 3,
                 "html_url": "https://github.example/issues/47"},
                // #644: an assigned issue. GitHub sends the whole user; the relay keeps the login.
                {"number": 52, "title": "Retry the upload", "state": "open",
                 "user": {"login": "alice"}, "labels": [], "comments": 0,
                 "assignees": [
                     {"login": "bob", "id": 2, "avatar_url": "https://avatars.example/u/2", "type": "User"},
                     {"login": "carol", "id": 3, "avatar_url": "https://avatars.example/u/3", "type": "User"}
                 ],
                 "html_url": "https://github.example/issues/52"},
                // A pull request served from the issues endpoint. issue list must not show it.
                {"number": 38, "title": "Add the thing", "state": "open",
                 "user": {"login": "alice"}, "labels": [], "comments": 0,
                 "html_url": "https://github.example/pr/38",
                 "pull_request": {"url": "https://github.example/api/pulls/38"}}
            ]),
        );
    }
    // #652: milestones. 0.3.2 is open and has a due date; 0.3.1 is closed and has none.
    if method == "GET" && p.ends_with("/milestones") {
        return (
            StatusCode::OK,
            serde_json::json!([
                {"number": 3, "title": "0.3.2", "state": "open", "due_on": "2026-12-20T08:00:00Z",
                 "open_issues": 4, "closed_issues": 2, "html_url": "https://github.example/milestone/3"},
                {"number": 2, "title": "0.3.1", "state": "closed", "due_on": null,
                 "open_issues": 0, "closed_issues": 9, "html_url": "https://github.example/milestone/2"}
            ]),
        );
    }
    // #730: whom #45 waits on, as REST names it
    if method == "GET" && p.ends_with("/pulls/45/requested_reviewers") {
        return (
            StatusCode::OK,
            serde_json::json!({"users": [], "teams": [{"slug": "core", "id": 9, "name": "Core"}]}),
        );
    }
    if method == "GET" && p.ends_with("/pulls") {
        return (
            StatusCode::OK,
            serde_json::json!([{"number": 41, "html_url": "https://github.example/pr/41", "node_id": "PR_41",
                               "title": "Older change", "state": "open", "draft": false,
                               "user": {"login": "alice"},
                               "head": {"ref": "sekimore/topic"}, "base": {"ref": "main"}},
                              // #644: an assigned one, with a reviewer requested that pr list
                              // does not show
                              {"number": 43, "html_url": "https://github.example/pr/43", "node_id": "PR_43",
                               "title": "Tidy the parser", "state": "open", "draft": true,
                               "user": {"login": "alice"},
                               "assignees": [{"login": "bob", "id": 2, "avatar_url": "https://avatars.example/u/2"}],
                               "requested_reviewers": [{"login": "carol", "id": 3}],
                               "head": {"ref": "sekimore/parser"}, "base": {"ref": "main"}}]),
        );
    }
    // 0.2.6: releases
    if method == "POST" && p.ends_with("/releases") {
        if body.get("tag_name").and_then(|t| t.as_str()) == Some("v9.9.9-missing") {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                serde_json::json!({"message": "Validation Failed", "errors": [{"code": "invalid", "field": "tag_name"}]}),
            );
        }
        let tag = body
            .get("tag_name")
            .and_then(|t| t.as_str())
            .unwrap_or("v0.0.0");
        return (
            StatusCode::CREATED,
            serde_json::json!({
                "id": 900,
                "tag_name": tag,
                "name": body.get("name").and_then(|n| n.as_str()).unwrap_or(tag),
                "html_url": format!("https://github.example/releases/{tag}"),
                "draft": body.get("draft").and_then(|d| d.as_bool()).unwrap_or(false),
                "prerelease": body.get("prerelease").and_then(|d| d.as_bool()).unwrap_or(false),
            }),
        );
    }
    if method == "GET" && p.contains("/releases/tags/") {
        // 0.2.49: GitHub's by-tag lookup answers with published releases only. v0.0.0-none has no
        // release at all; v3.0.0-workflow-draft has one, but it is still a draft, so this endpoint
        // is blind to it and only the listing below can find it (#247).
        if p.ends_with("/v0.0.0-none") || p.ends_with("/v3.0.0-workflow-draft") {
            return (
                StatusCode::NOT_FOUND,
                serde_json::json!({"message": "Not Found"}),
            );
        }
        let tag = p.rsplit('/').next().unwrap_or("v1.0.0");
        // 0.2.9: one tag whose release is still a draft, so `release edit` has something to publish.
        let draft = tag == "v2.0.0-draft";
        let id = if draft { 903 } else { 901 };
        return (
            StatusCode::OK,
            serde_json::json!({"id": id, "tag_name": tag, "name": tag, "html_url": format!("https://github.example/releases/{tag}"), "draft": draft, "prerelease": false}),
        );
    }
    if method == "GET" && p.ends_with("/releases") {
        return (
            StatusCode::OK,
            serde_json::json!([
                {"id": 902, "tag_name": "v1.1.0", "name": "v1.1.0", "html_url": "https://github.example/releases/v1.1.0", "draft": false, "prerelease": false},
                {"id": 901, "tag_name": "v1.0.0", "name": "v1.0.0", "html_url": "https://github.example/releases/v1.0.0", "draft": true, "prerelease": false},
                // 0.2.9 made drafts editable; the draft a publish workflow leaves behind is only
                // ever visible here, never through /releases/tags/ (#247).
                {"id": 904, "tag_name": "v3.0.0-workflow-draft", "name": "v3.0.0-workflow-draft", "html_url": "https://github.example/releases/v3.0.0-workflow-draft", "draft": true, "prerelease": false}
            ]),
        );
    }
    if method == "POST" && p.ends_with("/issues") {
        return (
            StatusCode::CREATED,
            serde_json::json!({"id": 7007, "number": 7, "html_url": "https://github.example/issues/7", "node_id": "I_7"}),
        );
    }
    if p == "/api/v3/user" {
        return (StatusCode::OK, serde_json::json!({"login": "operator"}));
    }
    if p == "/api/v3/meta" {
        return (
            StatusCode::OK,
            serde_json::json!({"ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"]}),
        );
    }
    if p == "/api/graphql" {
        // 0.2.7: the fields query asks for `fields(`; the items query does not.
        // 0.2.15: the items query now asks for `fieldValues(`, which must not be read as the
        // fields query — the two answers have different shapes.
        let query = body.get("query").and_then(|q| q.as_str()).unwrap_or("");
        // #730: `pr list`, over GraphQL. The base `main` is the listing 0.3.1 saw; no base is
        // what the filters pick from; the base `oversized` is an answer past the response cap.
        // At most two to a page, so a listing follows the cursor as a long one does on GitHub.
        // #41 has no review decision yet.
        if query.contains("pullRequests(") {
            let v = |k: &str| body.pointer(&format!("/variables/{k}")).cloned();
            // A team's fields need `read:org`, which the relay's token does not carry
            if query.contains("on Team") {
                return (
                    StatusCode::OK,
                    serde_json::json!({"errors": [{"type": "INSUFFICIENT_SCOPES",
                        "message": "Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org']"}]}),
                );
            }
            // Only a repository of a project: the authorized one, never another
            let repo = format!(
                "{}/{}",
                v("owner")
                    .and_then(|o| o.as_str().map(str::to_string))
                    .unwrap_or_default(),
                v("name")
                    .and_then(|n| n.as_str().map(str::to_string))
                    .unwrap_or_default()
            );
            if !["LibOrg/awesome-lib", "VendorOrg/reference-impl", "Org/Repo"]
                .contains(&repo.as_str())
            {
                return (
                    StatusCode::OK,
                    serde_json::json!({"data": {"repository": null}, "errors": [
                        {"type": "NOT_FOUND", "message": format!("Could not resolve to a Repository with the name '{repo}'.")}]}),
                );
            }
            let base = v("base").and_then(|b| b.as_str().map(str::to_string));
            if base.as_deref() == Some("oversized") {
                return (StatusCode::OK, serde_json::json!({"data": oversized()}));
            }
            let pr41 = serde_json::json!({"number": 41, "url": "https://github.example/pr/41",
                "title": "Older change", "state": "OPEN", "isDraft": false,
                "author": {"__typename": "User", "login": "alice"},
                "headRefName": "sekimore/topic", "baseRefName": "main", "reviewDecision": null,
                "assignees": {"nodes": []}, "labels": {"nodes": []}, "milestone": null,
                "reviewRequests": {"nodes": []}, "updatedAt": "2026-10-01T09:00:00Z"});
            let pr43 = serde_json::json!({"number": 43, "url": "https://github.example/pr/43",
                "title": "Tidy the parser", "state": "OPEN", "isDraft": true,
                "author": {"__typename": "User", "login": "alice"},
                "headRefName": "sekimore/parser", "baseRefName": "main", "reviewDecision": "APPROVED",
                "assignees": {"nodes": [{"login": "bob"}]}, "labels": {"nodes": []},
                "milestone": {"title": "0.3.2"},
                "reviewRequests": {"nodes": [{"requestedReviewer": {"__typename": "User", "login": "carol"}}]},
                "updatedAt": "2026-11-20T09:00:00Z"});
            let pr45 = serde_json::json!({"number": 45, "url": "https://github.example/pr/45",
                "title": "Newest", "state": "OPEN", "isDraft": false,
                "author": {"__typename": "User", "login": "dave"},
                "headRefName": "sekimore/newest", "baseRefName": "main",
                "reviewDecision": "CHANGES_REQUESTED",
                "assignees": {"nodes": []}, "labels": {"nodes": [{"name": "bug"}]},
                "milestone": {"title": "0.3.2"},
                // a team, whose name this query cannot have: REST gives it
                "reviewRequests": {"nodes": [{"requestedReviewer": {"__typename": "Team"}}]},
                "updatedAt": "2026-12-01T09:00:00Z"});
            // #730: opened long ago and updated lately, and the other way round, for --since
            let rebased = |n: u64, updated: &str| {
                serde_json::json!({"number": n, "url": format!("https://github.example/pr/{n}"),
                "title": format!("pr {n}"), "state": "OPEN", "isDraft": false,
                "author": {"__typename": "User", "login": "alice"},
                "headRefName": format!("sekimore/{n}"), "baseRefName": "rebased",
                "reviewDecision": null, "assignees": {"nodes": []}, "labels": {"nodes": []},
                "milestone": null, "reviewRequests": {"nodes": []}, "updatedAt": updated})
            };
            let mut all = match base.as_deref() {
                Some("main") => {
                    let mut pr43 = pr43;
                    // 0.3.1's listing: no milestone on #43
                    pr43["milestone"] = serde_json::Value::Null;
                    vec![pr41, pr43]
                }
                Some("rebased") => vec![
                    rebased(50, "2026-10-01T09:00:00Z"),
                    rebased(44, "2026-11-20T09:00:00Z"),
                    rebased(39, "2026-12-02T09:00:00Z"),
                ],
                _ => vec![pr45, pr43, pr41],
            };
            // As GitHub orders them: by the field asked for, newest first
            if v("order")
                .and_then(|o| o.as_str().map(str::to_string))
                .as_deref()
                == Some("UPDATED_AT")
            {
                all.sort_by(|a, b| b["updatedAt"].as_str().cmp(&a["updatedAt"].as_str()));
            }
            let first = v("first").and_then(|f| f.as_u64()).unwrap_or(0) as usize;
            let from: usize = v("after")
                .and_then(|a| {
                    a.as_str()
                        .and_then(|c| c.strip_prefix("PRC_")?.parse().ok())
                })
                .unwrap_or(0);
            let to = (from + first.min(2)).min(all.len());
            let nodes = all.get(from..to).unwrap_or_default().to_vec();
            // #827: each pull request's own cursor, the one to go on after it
            let edges: Vec<serde_json::Value> = (from + 1..=to)
                .map(|k| serde_json::json!({"cursor": format!("PRC_{k}")}))
                .collect();
            return (
                StatusCode::OK,
                serde_json::json!({"data": {"repository": {"pullRequests": {
                    "pageInfo": {"hasNextPage": to < all.len(), "endCursor": format!("PRC_{to}")},
                    "edges": edges,
                    "nodes": nodes}}}}),
            );
        }
        // 0.2.21: resolving a declared board to its node id. Asked on the first Projects request
        // now rather than at start-up, so the mock has to answer it (#99).
        if query.contains("projectV2(number:$number){ id }") {
            let owner = if query.contains("organization(login:") {
                "organization"
            } else {
                "user"
            };
            return (
                StatusCode::OK,
                serde_json::json!({"data": {owner: {"projectV2": {"id": "PVT_board2"}}}}),
            );
        }
        // 0.2.59: the review conversations of a pull request. Thread PRRT_one holds the line
        // comment the REST mock serves at /pulls/7/comments (2451) and is already settled, so the
        // renderer's "(resolved)" marker has something to mark. PRRT_two holds a comment id that
        // is in no REST page, which is the case where the join finds nothing.
        // #827: `pr resolve` asks the thread itself which pull request it is on. PRRT_elsewhere
        // is on a #7 of another repository; an id that is no thread answers as GitHub does
        if query.contains("node(id:$thread)") {
            let thread = body
                .pointer("/variables/thread")
                .and_then(|t| t.as_str())
                .unwrap_or("");
            let at = |n: u64, repo: &str| {
                serde_json::json!({"data": {"node": {"__typename": "PullRequestReviewThread",
                    "pullRequest": {"number": n, "repository": {"nameWithOwner": repo}}}}})
            };
            let answer = match thread {
                "PRRT_one" | "PRRT_two" => at(7, "LibOrg/awesome-lib"),
                "PRRT_page2" => at(409, "LibOrg/awesome-lib"),
                "PRRT_far_down" => at(408, "LibOrg/awesome-lib"),
                "PRRT_long" => at(410, "LibOrg/awesome-lib"),
                "PRRT_newest" => at(411, "LibOrg/awesome-lib"),
                "PRRT_elsewhere" => at(7, "Elsewhere/awesome-lib"),
                "PRRT_next_door" => at(8, "LibOrg/awesome-lib"),
                "PRRT_fork" => at(7, "LibOrg/awesome-lib-fork"),
                "PRRT_rate_limited" => {
                    serde_json::json!({"data": null, "errors": [{"type": "RATE_LIMITED",
                    "message": "API rate limit exceeded for installation ID 1."}]})
                }
                "IC_a_comment" => {
                    serde_json::json!({"data": {"node": {"__typename": "IssueComment"}}})
                }
                other => {
                    serde_json::json!({"data": {"node": null}, "errors": [{"type": "NOT_FOUND",
                    "path": ["node"],
                    "message": format!("Could not resolve to a node with the global id of '{other}'")}]})
                }
            };
            return (StatusCode::OK, answer);
        }
        if query.contains("reviewThreads(") {
            let number = body
                .pointer("/variables/number")
                .and_then(|n| n.as_u64())
                .unwrap_or(0);
            // The cursor the relay sends back. Null on the first page of a walk.
            let after = body.pointer("/variables/after").and_then(|a| a.as_str());
            let first_page = serde_json::json!([
                {"id": "PRRT_one", "isResolved": true,
                 "comments": {"nodes": [{"databaseId": 555}, {"databaseId": 2451}]}},
                {"id": "PRRT_two", "isResolved": false,
                 "comments": {"nodes": [{"databaseId": 9999}]}}
            ]);
            // #408 never runs out: every page says there is another one and hands back a fresh
            // cursor, so the walk ends only at the relay's own page budget. That is the pull
            // request where the relay has to say it could not see far enough rather than that
            // the thread is foreign.
            if number == 408 {
                let n: u32 = after
                    .and_then(|c| c.strip_prefix("CUR_408_"))
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(0);
                return (
                    StatusCode::OK,
                    serde_json::json!({"data": {"repository": {"pullRequest": {"reviewThreads": {
                        "pageInfo": {"hasNextPage": true, "endCursor": format!("CUR_408_{}", n + 1)},
                        "nodes": first_page,
                    }}}}}),
                );
            }
            // #409 has two pages. PRRT_page2 is on the second, and holds the comment the REST
            // mock serves at /pulls/409/comments (7777): a conversation that exists only past
            // the first page still has to be joinable and resolvable.
            if number == 409 {
                return (
                    StatusCode::OK,
                    match after {
                        None => {
                            serde_json::json!({"data": {"repository": {"pullRequest": {"reviewThreads": {
                                "pageInfo": {"hasNextPage": true, "endCursor": "CUR_409_1"},
                                "nodes": first_page,
                            }}}}})
                        }
                        Some("CUR_409_1") => {
                            serde_json::json!({"data": {"repository": {"pullRequest": {"reviewThreads": {
                                "pageInfo": {"hasNextPage": false, "endCursor": "CUR_409_2"},
                                "nodes": [
                                    {"id": "PRRT_page2", "isResolved": false,
                                     "comments": {"nodes": [{"databaseId": 7777}]}}
                                ],
                            }}}}})
                        }
                        Some(other) => serde_json::json!({"errors": [
                            {"message": format!("the mock was handed an unknown cursor {other:?}")}
                        ]}),
                    },
                );
            }
            // #410: one conversation, longer than any window either side asks for. The mock reads
            // `$comments` and honours the end the query asked for, so a test can tell `first`
            // from `last` — a mock that ignored the variable would pass under either, and the
            // whole question here is which end of a long thread the join reads.
            // #410, #412, #413: one conversation, longer than any window either side asks
            // for. The mock reads `$comments` and honours the end each part of the query asks
            // for, so a join that read the wrong end misses comments here.
            if long_thread(number).is_some() {
                let want = body
                    .pointer("/variables/comments")
                    .and_then(|c| c.as_u64())
                    .unwrap_or(100) as usize;
                let all = long_thread_ids(number);
                let as_nodes = |slice: &[u64]| -> Vec<serde_json::Value> {
                    slice
                        .iter()
                        .map(|id| serde_json::json!({"databaseId": id}))
                        .collect()
                };
                // #778: `comments(first:)` and, when the query asks for it under `latest`,
                // `comments(last:)` — each the end it names
                let oldest = as_nodes(&all[..want.min(all.len())]);
                let newest = as_nodes(&all[all.len().saturating_sub(want)..]);
                let mut thread = serde_json::json!({"id": "PRRT_long", "isResolved": false,
                    "comments": {"nodes": oldest}});
                if query.contains("latest: comments(last:") {
                    thread["latest"] = serde_json::json!({"nodes": newest});
                }
                return (
                    StatusCode::OK,
                    serde_json::json!({"data": {"repository": {"pullRequest": {"reviewThreads": {
                        "pageInfo": {"hasNextPage": false, "endCursor": serde_json::Value::Null,
                                     "hasPreviousPage": false, "startCursor": serde_json::Value::Null},
                        "nodes": [thread],
                    }}}}}),
                );
            }
            // #778: #411 has more review conversations than the relay walks from the front:
            // walked forward it never ends, and the conversation #411's one line comment is in
            // is never reached. Walked from the end (`last`/`before`), it is the newest.
            if number == 411 {
                if query.contains("reviewThreads(last:") {
                    let before = body.pointer("/variables/before").and_then(|a| a.as_str());
                    return (
                        StatusCode::OK,
                        match before {
                            None => {
                                serde_json::json!({"data": {"repository": {"pullRequest": {"reviewThreads": {
                                    "pageInfo": {"hasPreviousPage": true, "startCursor": "B411_1"},
                                    "nodes": [{"id": "PRRT_newest", "isResolved": false,
                                        "comments": {"nodes": [{"databaseId": FAR_THREAD_COMMENT}]},
                                        "latest": {"nodes": [{"databaseId": FAR_THREAD_COMMENT}]}}],
                                }}}}})
                            }
                            Some(_) => {
                                serde_json::json!({"data": {"repository": {"pullRequest": {"reviewThreads": {
                                    "pageInfo": {"hasPreviousPage": false, "startCursor": serde_json::Value::Null},
                                    "nodes": [],
                                }}}}})
                            }
                        },
                    );
                }
                let n: u32 = after
                    .and_then(|c| c.strip_prefix("CUR_411_"))
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(0);
                return (
                    StatusCode::OK,
                    serde_json::json!({"data": {"repository": {"pullRequest": {"reviewThreads": {
                        "pageInfo": {"hasNextPage": true, "endCursor": format!("CUR_411_{}", n + 1)},
                        "nodes": [{"id": format!("PRRT_old_{n}"), "isResolved": false,
                            "comments": {"nodes": [{"databaseId": 1}]}}],
                    }}}}}),
                );
            }
            // Everything else fits on one page, and says so.
            return (
                StatusCode::OK,
                serde_json::json!({"data": {"repository": {"pullRequest": {"reviewThreads": {
                    "pageInfo": {"hasNextPage": false, "endCursor": serde_json::Value::Null},
                    "nodes": first_page,
                }}}}}),
            );
        }
        // #890: archiving an item and bringing it back, as GitHub answers: the item
        if query.contains("archiveProjectV2Item(input:") {
            let field = if query.contains("unarchiveProjectV2Item(input:") {
                "unarchiveProjectV2Item"
            } else {
                "archiveProjectV2Item"
            };
            let item = body
                .pointer("/variables/item")
                .and_then(|t| t.as_str())
                .unwrap_or("PVTI_1");
            return (
                StatusCode::OK,
                serde_json::json!({"data": {field: {"item": {"id": item}}}}),
            );
        }
        if query.contains("resolveReviewThread(input:") {
            // Both mutations match; the key the relay reads back is the one it asked for.
            let field = if query.contains("unresolveReviewThread(input:") {
                "unresolveReviewThread"
            } else {
                "resolveReviewThread"
            };
            let thread = body
                .pointer("/variables/thread")
                .and_then(|t| t.as_str())
                .unwrap_or("PRRT_one");
            return (
                StatusCode::OK,
                serde_json::json!({"data": {field: {"thread": {
                    "id": thread, "isResolved": field == "resolveReviewThread"
                }}}}),
            );
        }
        let asks_for_fields = query.contains(" fields(first:");
        if asks_for_fields {
            // #827: paged by `first` / `after` as GitHub pages a connection
            let all = [
                serde_json::json!({"id": "PVTF_status", "name": "Status", "dataType": "SINGLE_SELECT",
                 "options": [{"id": "OPT_todo", "name": "Todo"}, {"id": "OPT_done", "name": "Done"}]}),
                serde_json::json!({"id": "PVTF_text", "name": "Notes", "dataType": "TEXT"}),
            ];
            let first = body
                .pointer("/variables/first")
                .and_then(|v| v.as_u64())
                .unwrap_or(50) as usize;
            let from: usize = body
                .pointer("/variables/after")
                .and_then(|v| v.as_str())
                .and_then(|c| c.strip_prefix("F_")?.parse().ok())
                .unwrap_or(0);
            let to = (from + first).min(all.len());
            return (
                StatusCode::OK,
                serde_json::json!({"data": {"node": {"title": "Board", "fields": {
                    "pageInfo": {"hasNextPage": to < all.len(), "endCursor": format!("F_{to}")},
                    "nodes": all[from..to]}}}}),
            );
        }
        // #344: a board read page by page. Three items, two to a page: the first page ends at
        // C1, and the cursor C1 brings the third. Only `--after` / `--all` and the paging test ask
        // with a page size of 2
        if query.contains("items(first:$first,after:$after)")
            && matches!(
                body.pointer("/variables/first").and_then(|v| v.as_u64()),
                Some(2) | Some(100)
            )
        {
            let item = |n: u64| {
                serde_json::json!({"id": format!("PVTI_p{n}"), "type": "ISSUE",
                "content": {"number": n, "title": format!("item {n}")}, "fieldValues": {"nodes": []}})
            };
            let after = body.pointer("/variables/after").and_then(|v| v.as_str());
            let (nodes, next) = match after {
                None => (vec![item(1), item(2)], Some("C1")),
                Some("C1") => (vec![item(3)], None),
                Some(_) => (vec![], None),
            };
            return (
                StatusCode::OK,
                serde_json::json!({"data": {"node": {"title": "Board", "items": {
                    "totalCount": 3,
                    "pageInfo": {"hasNextPage": next.is_some(), "endCursor": next},
                    "nodes": nodes}}}}),
            );
        }
        // #427: the repository comes back only when the query asks for it, as GitHub does
        let repository = query
            .contains("repository{ nameWithOwner }")
            .then(|| serde_json::json!({"nameWithOwner": "LibOrg/awesome-lib"}));
        return (
            StatusCode::OK,
            serde_json::json!({"data": {"addProjectV2ItemById": {"item": {"id": "PVTI_1"}}, "node": {"title": "Board", "items": {"nodes": [
                {"id": "PVTI_1", "type": "ISSUE",
                 "content": {"number": 7, "title": "in project, an issue", "repository": repository},
                 "fieldValues": {"nodes": [
                    // The built-in Title field repeats the title, and is dropped when rendering
                    {"__typename": "ProjectV2ItemFieldTextValue", "text": "in project, an issue", "field": {"name": "Title"}},
                    {"__typename": "ProjectV2ItemFieldSingleSelectValue", "name": "Todo", "field": {"name": "Status"}},
                    // A value type the query did not ask for: __typename alone, no field
                    {"__typename": "ProjectV2ItemFieldLabelValue"}
                 ]}}
            ]}}}}),
        );
    }
    // 0.2.9: merging with options, and deleting the head branch afterwards.
    if method == "PUT" && p.ends_with("/merge") {
        // A squash-only repository: exactly the case that made the old literal `{}` unusable.
        if p.contains("/pulls/405/")
            && body.get("merge_method").and_then(|m| m.as_str()) != Some("squash")
        {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                serde_json::json!({"message": "Merge commits are not allowed on this repository"}),
            );
        }
        if p.contains("/pulls/4506/") {
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                serde_json::json!({"message": "Pull Request is not mergeable"}),
            );
        }
        return (
            StatusCode::OK,
            serde_json::json!({"merged": true, "sha": "deadbeef", "message": "Pull Request successfully merged"}),
        );
    }
    if method == "DELETE" && p.contains("/git/refs/heads/") {
        return (StatusCode::NO_CONTENT, serde_json::Value::Null);
    }
    // 0.2.9: reopening and editing. PATCH on a pull request or an issue answers the new state.
    if method == "PATCH" && (p.contains("/pulls/") || p.contains("/issues/")) {
        return (
            StatusCode::OK,
            serde_json::json!({
                "number": 42,
                "state": body.get("state").and_then(|v| v.as_str()).unwrap_or("open"),
                "html_url": "https://github.example/pr/42"
            }),
        );
    }
    // 0.2.9: removing a label, and removing assignees.
    if method == "DELETE" && p.contains("/labels/") {
        return (StatusCode::OK, serde_json::json!([]));
    }
    if method == "DELETE" && p.ends_with("/assignees") {
        return (
            StatusCode::OK,
            serde_json::json!({"number": 47, "assignees": []}),
        );
    }
    // 0.2.9: editing a release. `id` 903 is the draft the edit tests publish.
    if method == "PATCH" && p.contains("/releases/") {
        let id: u64 = p
            .rsplit('/')
            .next()
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        return (
            StatusCode::OK,
            serde_json::json!({
                "id": id,
                "tag_name": "v2.0.0",
                "name": body.get("name").and_then(|n| n.as_str()).unwrap_or("v2.0.0"),
                "html_url": "https://github.example/releases/v2.0.0",
                "draft": body.get("draft").and_then(|d| d.as_bool()).unwrap_or(false),
                "prerelease": body.get("prerelease").and_then(|d| d.as_bool()).unwrap_or(false),
            }),
        );
    }
    // 0.2.9: re-running and cancelling a workflow run.
    if method == "POST"
        && (p.ends_with("/rerun") || p.ends_with("/rerun-failed-jobs") || p.ends_with("/cancel"))
    {
        return (StatusCode::CREATED, serde_json::json!({}));
    }
    if method == "POST" && p.ends_with("/requested_reviewers") {
        return (
            StatusCode::CREATED,
            serde_json::json!({"number": 42, "requested_reviewers": [{"login": "alice"}]}),
        );
    }
    // #553: any other pull request, as `pr merge` looks it up first. By default the agent's own:
    // base main, head sekimore/topic in the same repository. The 45xx numbers each move one thing
    // across a boundary the merge check draws.
    if method == "GET" {
        if let Some((repo, n)) = pull_request_path(p) {
            let (base, head, head_repo, sha, state, merged) = match n {
                4404 => {
                    return (
                        StatusCode::NOT_FOUND,
                        serde_json::json!({"message": "Not Found"}),
                    )
                }
                4500 => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({"message": "Server Error"}),
                    )
                }
                4501 => (
                    "release",
                    "sekimore/topic",
                    Some(repo.as_str()),
                    "c0ffee",
                    "open",
                    false,
                ),
                4502 => (
                    "feat/login",
                    "sekimore/topic",
                    Some(repo.as_str()),
                    "c0ffee",
                    "open",
                    false,
                ),
                4503 => (
                    "main",
                    "feature/teammate",
                    Some(repo.as_str()),
                    "c0ffee",
                    "open",
                    false,
                ),
                4504 => (
                    "main",
                    "sekimore/topic",
                    Some("attacker/awesome-lib"),
                    "c0ffee",
                    "open",
                    false,
                ),
                4505 => ("main", "sekimore/topic", None, "c0ffee", "open", false),
                4506 => (
                    "main",
                    "sekimore/topic",
                    Some(repo.as_str()),
                    "c0ffee",
                    "closed",
                    true,
                ),
                4507 => (
                    "main",
                    "sekimore/topic",
                    Some(repo.as_str()),
                    "",
                    "open",
                    false,
                ),
                4508 => (
                    "main",
                    "release",
                    Some("attacker/awesome-lib"),
                    "c0ffee",
                    "open",
                    false,
                ),
                _ => (
                    "main",
                    "sekimore/topic",
                    Some(repo.as_str()),
                    "c0ffee",
                    "open",
                    false,
                ),
            };
            let head_repo = head_repo.map(|r| serde_json::json!({"full_name": r}));
            let mut head = serde_json::json!({"ref": head, "repo": head_repo});
            if !sha.is_empty() {
                head["sha"] = serde_json::json!(sha);
            }
            return (
                StatusCode::OK,
                serde_json::json!({"number": n, "state": state, "merged": merged,
                    "base": {"ref": base}, "head": head}),
            );
        }
    }
    (StatusCode::OK, serde_json::json!({}))
}

/// `Org/Repo` and the number, when `p` is exactly `/api/v3/repos/Org/Repo/pulls/<n>`.
fn pull_request_path(p: &str) -> Option<(String, u64)> {
    let rest = p.strip_prefix("/api/v3/repos/")?;
    let mut parts = rest.split('/');
    let (org, repo, kind, n) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if kind != "pulls" || parts.next().is_some() {
        return None;
    }
    Some((format!("{org}/{repo}"), n.parse().ok()?))
}

pub fn project_case_a(grants: &[&str]) -> Project {
    let mut p = Project::new("case-a")
        .with_repo("LibOrg/awesome-lib", Mode::ReadWrite, &["main"])
        .with_repo("VendorOrg/reference-impl", Mode::ReadOnly, &[]);
    for g in grants {
        p = p.grant(g);
    }
    p
}

/// 0.2.9: the same project, but with `delete_merged_branch` on for the read-write repo — the
/// operator switch `pr merge --delete-branch` needs.
pub fn project_case_a_deleting_merged_branches(grants: &[&str]) -> Project {
    let mut p = project_case_a(grants);
    p.repos[0].delete_merged_branch = true;
    p
}

pub struct ApiFixture {
    pub dir: tempfile::TempDir,
    pub addr: SocketAddr,
    pub ctx: Arc<ApiContext>,
    pub recorder: Recorder,
    /// #291: what the second upstream (`ghe.example.com`) was asked; a board that lives there
    /// is asked there, whatever the anchor repository's upstream is
    pub ghe_recorder: Recorder,
    pub token: String,
    pub audit_path: std::path::PathBuf,
    /// The upstream token store, so a test can give the relay a token after start-up — which is
    /// what unlocking the secret store looks like from the relay's side (#99).
    pub tokens: Arc<UpstreamTokenStore>,
    /// #485: the storage host's address (it goes by `STORAGE_HOST` in URLs) and what it was asked
    pub storage: SocketAddr,
    pub storage_recorder: Recorder,
}

/// The Projects v2 board the fixture allows by default, so tests that are not about board scoping
/// do not have to care. Use `start_api_with_boards` to vary it.
pub const TEST_BOARD: &str = "PVT_board";
/// Its number, the way `relay.project.boards` and the board's URL write it.
pub const TEST_BOARD_NUMBER: u32 = 2;

/// A resolved board, as start-up would have produced it from `relay.project.boards`.
pub fn board(number: u32, id: &str) -> ResolvedBoard {
    ResolvedBoard {
        id: id.to_string(),
        number,
        label: format!("users/tester/projects/{number}"),
        upstream: "github.com".to_string(),
    }
}

pub async fn start_api(
    project: Project,
    bootstrap: BootstrapMode,
    upstream_token: bool,
) -> ApiFixture {
    start_api_with_boards(
        project,
        bootstrap,
        upstream_token,
        vec![board(TEST_BOARD_NUMBER, TEST_BOARD)],
    )
    .await
}

pub async fn start_api_with_boards(
    project: Project,
    bootstrap: BootstrapMode,
    upstream_token: bool,
    project_boards: Vec<ResolvedBoard>,
) -> ApiFixture {
    start_api_full(project, bootstrap, upstream_token, project_boards, None).await
}

/// As `start_api_with_boards`, and `locked` hands back the store so a test can lock it. Used by
/// the #99 regression: resolving a board needs the upstream token, so a locked store has to be
/// something the request path recovers from rather than a state it caches forever.
pub async fn start_api_full(
    project: Project,
    bootstrap: BootstrapMode,
    upstream_token: bool,
    project_boards: Vec<ResolvedBoard>,
    declared: Option<Vec<sekimore_relay::config::BoardRef>>,
) -> ApiFixture {
    let forge = if forge_over_socket() {
        Forge::Sidecar
    } else {
        Forge::BuiltIn
    };
    start_api_on(
        project,
        bootstrap,
        upstream_token,
        project_boards,
        declared,
        forge,
    )
    .await
}

/// #329: how an API fixture reaches the github forge relay.
pub enum Forge {
    BuiltIn,
    /// A real sidecar on a socket in the fixture's directory
    Sidecar,
    /// Whatever is (or is not) listening at this path; the test decides
    SocketAt(std::path::PathBuf),
}

pub async fn start_api_on(
    project: Project,
    bootstrap: BootstrapMode,
    upstream_token: bool,
    project_boards: Vec<ResolvedBoard>,
    declared: Option<Vec<sekimore_relay::config::BoardRef>>,
    forge: Forge,
) -> ApiFixture {
    start_api_with_commands(
        project,
        bootstrap,
        upstream_token,
        project_boards,
        declared,
        forge,
        |_| Default::default(),
    )
    .await
}

/// #366: the command sidecars the test runs, given the fixture's audit.
pub type Commands =
    std::collections::BTreeMap<String, Arc<sekimore_relay::forge::command::CommandSidecar>>;

pub async fn start_api_with_commands(
    project: Project,
    bootstrap: BootstrapMode,
    upstream_token: bool,
    project_boards: Vec<ResolvedBoard>,
    declared: Option<Vec<sekimore_relay::config::BoardRef>>,
    forge: Forge,
    commands: impl FnOnce(Arc<Audit>) -> Commands,
) -> ApiFixture {
    start_api_signing(
        project,
        bootstrap,
        upstream_token,
        project_boards,
        declared,
        forge,
        commands,
        None,
    )
    .await
}

/// #756: as `start_api_with_commands`, with the gateway's filtered signing agent, which
/// `/bootstrap` names to the dev container.
#[allow(clippy::too_many_arguments)]
pub async fn start_api_signing(
    project: Project,
    bootstrap: BootstrapMode,
    upstream_token: bool,
    project_boards: Vec<ResolvedBoard>,
    declared: Option<Vec<sekimore_relay::config::BoardRef>>,
    forge: Forge,
    commands: impl FnOnce(Arc<Audit>) -> Commands,
    signing: Option<Arc<sekimore_relay::git::agent_proxy::SigningAgent>>,
) -> ApiFixture {
    let dir = tempfile::tempdir().unwrap();
    let (api_base, recorder) = mock_github().await;
    let graphql = Url::parse(&format!(
        "{}/graphql",
        api_base.as_str().trim_end_matches("/api/v3").to_string() + "/api"
    ))
    .unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(Audit::new(Some(&audit_path), false).unwrap());
    // The token lives in the secret store (0.2.18). An unlocked in-memory one is the fixture's
    // equivalent of a gateway somebody has unlocked.
    let store = Arc::new(UpstreamTokenStore::in_memory(
        "upstream.test",
        &dir.path().join("upstream_token"),
    ));
    if upstream_token {
        store
            .save("upstream.test", "gho_test", "repo")
            .await
            .unwrap();
    }
    // The client the gateway builds, so it follows redirects the way the gateway's does (#485)
    let client = || {
        sekimore_relay::github::http::build_client(&sekimore_relay::github::http::HttpOptions {
            no_env_proxy: true,
            ..Default::default()
        })
        .unwrap()
    };
    let (storage, storage_recorder) = mock_storage().await;
    let fetcher = Arc::new(
        sekimore_relay::github::redirect::Fetcher::for_tests(
            audit.clone(),
            &[(STORAGE_HOST.to_string(), storage)],
        )
        .unwrap(),
    );
    let gh_api = (api_base.clone(), graphql.clone());
    let gh = Arc::new(
        GitHub::new(api_base, graphql, client(), store.clone(), audit.clone())
            .with_fetcher(fetcher.clone())
            .with_response_cap(UPSTREAM_CAP),
    );
    // #291: a second upstream, so a board declared on it can be seen to be asked there
    let (ghe_base, ghe_recorder) = mock_github().await;
    let ghe_graphql = Url::parse(&format!(
        "{}/graphql",
        ghe_base.as_str().trim_end_matches("/api/v3").to_string() + "/api"
    ))
    .unwrap();
    let ghe_api = (ghe_base.clone(), ghe_graphql.clone());
    let ghe = Arc::new(
        GitHub::new(
            ghe_base,
            ghe_graphql,
            client(),
            store.clone(),
            audit.clone(),
        )
        .with_fetcher(fetcher.clone())
        .with_response_cap(UPSTREAM_CAP),
    );
    let audit_for_commands = audit.clone();
    let tokens = TokenStore::new(&dir.path().join("tokens.json"));
    let (token, _) = tokens
        .issue(&project.name, Duration::from_secs(3600))
        .unwrap();
    let ctx = Arc::new(ApiContext {
        project,
        tokens,
        relays: relays_for(
            dir.path(),
            forge,
            vec![
                ("github.com", gh, gh_api),
                ("ghe.example.com", ghe, ghe_api),
            ],
            store.clone(),
            audit.clone(),
            fetcher,
        ),
        audit,
        keys: Arc::new(AuthorizedKeys::new(&dir.path().join("authorized_keys"), 8)),
        bootstrap,
        bootstrap_disabled_path: dir.path().join("bootstrap.disabled"),
        token_ttl: Duration::from_secs(3600),
        body_cap: 64 * 1024,
        rate: Mutex::new(VecDeque::new()),
        git_domain: "github.com".into(),
        upstream: "github.com".into(),
        git_domains: vec![],
        project_boards: match declared {
            Some(d) => sekimore_relay::api::ProjectBoards::new(d),
            None => sekimore_relay::api::ProjectBoards::already_resolved(project_boards),
        },
        signing_configured: signing.is_some(),
        signing,
        commands: commands(audit_for_commands),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(api::serve(ctx.clone(), listener));
    ApiFixture {
        dir,
        addr,
        ctx,
        recorder,
        ghe_recorder,
        token,
        audit_path,
        tokens: store,
        storage,
        storage_recorder,
    }
}

pub fn http() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

pub async fn post(
    addr: SocketAddr,
    path: &str,
    token: Option<&str>,
    body: &ApiRequest,
) -> (u16, ApiResponse) {
    let mut req = http().post(format!("http://{addr}{path}")).json(body);
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let body: ApiResponse = resp.json().await.unwrap();
    (status, body)
}

pub async fn post_bootstrap(addr: SocketAddr, key: &str) -> (u16, BootstrapResponse) {
    let resp = http()
        .post(format!("http://{addr}/bootstrap"))
        .json(&BootstrapRequest {
            public_key: key.to_string(),
            label: Some("test".into()),
        })
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap())
}

pub fn gen_pubkey() -> String {
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::PrivateKey;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
        .public_key()
        .to_openssh()
        .unwrap()
}

pub fn recorded(rec: &Recorder) -> Vec<Recorded> {
    rec.lock().unwrap().clone()
}

/// #328: a GitHub client as the built-in forge relay the gateway wraps it in.
pub fn built_in(gh: Arc<GitHub>) -> Arc<dyn sekimore_relay::forge::ForgeRelay> {
    Arc::new(sekimore_relay::forge::github::GitHubRelay::new(gh))
}

/// #329: which transport the API fixtures use. Unset, the github forge relay is built in; with
/// `SEKIMORE_TEST_FORGE=socket` every API call goes through a real sidecar on a Unix socket, so
/// the same suite proves both transports behave alike.
pub fn forge_over_socket() -> bool {
    std::env::var("SEKIMORE_TEST_FORGE").as_deref() == Ok("socket")
}

/// The relays an API fixture runs with, by `forge_over_socket`. Over the socket one sidecar serves
/// both upstreams, the way a deployment with github.com and a GHE would run it.
pub fn relays_for(
    dir: &std::path::Path,
    forge: Forge,
    upstreams: Vec<(&str, Arc<GitHub>, (Url, Url))>,
    tokens: Arc<UpstreamTokenStore>,
    audit: Arc<Audit>,
    fetcher: Arc<sekimore_relay::github::redirect::Fetcher>,
) -> sekimore_relay::forge::Relays {
    use sekimore_relay::forge::sidecar;
    let mut relays = sekimore_relay::forge::Relays::new();
    let sock = match forge {
        Forge::BuiltIn => {
            for (domain, gh, _) in upstreams {
                relays.insert(domain, built_in(gh));
            }
            return relays;
        }
        Forge::Sidecar => {
            let sock = dir.join("github.sock");
            let listener = sidecar::bind(&sock).unwrap();
            tokio::spawn(sidecar::run(
                listener,
                Arc::new(sidecar::Sidecar::new(None)),
            ));
            sock
        }
        Forge::SocketAt(p) => p,
    };
    let resources = [
        "pr", "issue", "project", "repo", "ci", "release", "search", "security",
    ]
    .map(String::from)
    .to_vec();
    for (domain, _, (api_base, graphql_base)) in upstreams {
        relays.insert(
            domain,
            Arc::new(sidecar::SocketRelay::new(
                "github",
                &sock,
                sidecar::UpstreamApi {
                    api_base,
                    graphql_base,
                    response_cap: Some(UPSTREAM_CAP),
                },
                tokens.clone(),
                audit.clone(),
                resources.clone(),
                fetcher.clone(),
            )),
        );
    }
    relays
}
/// #345: the checklist issue #60 carries.
pub const TASK_BODY: &str = "## Deploy\n\n- [ ] build\n- [x] push image\n- Staging\n  - [ ] smoke test\n- Production\n  - [ ] smoke test\n";

/// A socket bound to a loopback port and not listening. A connection to the port is refused, as
/// to a free one, and no other process can take the port while the socket is held. A port bound
/// with port 0 and let go could be, by another test binary running at the same time: its
/// listener, or its outgoing connection. The same as the crate's `netutil::test_port`.
pub fn refusing_port() -> (socket2::Socket, SocketAddr) {
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    sock.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let addr = sock.local_addr().unwrap().as_socket().unwrap();
    (sock, addr)
}

/// The socket of [`refusing_port`] listening from now on, as a server that comes up late.
pub fn listen_late(sock: socket2::Socket) -> TcpListener {
    sock.listen(128).unwrap();
    sock.set_nonblocking(true).unwrap();
    TcpListener::from_std(sock.into()).unwrap()
}

/// `sgw-agent <sidecar> …` as the agent runs it: the process, its stdout, stderr and exit code,
/// against the gateway's API, with the relays file `sgw-agent setup` would save.
pub struct AgentCli {
    _dir: tempfile::TempDir,
    pub env_file: std::path::PathBuf,
    pub relays: std::path::PathBuf,
}

pub async fn agent_cli(f: &ApiFixture) -> AgentCli {
    let dir = tempfile::tempdir().unwrap();
    let (code, resp) = post(f.addr, "/relays", Some(&f.token), &ApiRequest::default()).await;
    assert_eq!(code, 200, "{:?}", resp.error);
    let relays = dir.path().join("relays.json");
    std::fs::write(&relays, resp.raw.unwrap().to_string()).unwrap();
    let env_file = dir.path().join("env");
    std::fs::write(
        &env_file,
        format!(
            "SEKIMORE_ENDPOINT=http://{}\nSEKIMORE_TOKEN={}\nSEKIMORE_TOKEN_EXPIRES=2999-01-01T00:00:00Z\n",
            f.addr, f.token
        ),
    )
    .unwrap();
    AgentCli {
        _dir: dir,
        env_file,
        relays,
    }
}

pub async fn sgw_agent(cli: &AgentCli, args: &[&str]) -> (i32, String, String) {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sgw-agent"));
    c.env_remove("SEKIMORE_TOKEN")
        .env_remove("SEKIMORE_TOKEN_EXPIRES")
        .env_remove("SEKIMORE_ENDPOINT")
        .env_remove("SEKIMORE_ENV_OVERRIDE")
        .env_remove("SEKIMORE_REPO")
        .env("SEKIMORE_AGENT_ENV_FILE", &cli.env_file)
        .env("SEKIMORE_RELAYS_FILE", &cli.relays)
        .env("SEKIMORE_LANG", "en")
        .args(args);
    // the gateway runs on this runtime; the child must not block one of its threads
    let out = tokio::task::spawn_blocking(move || c.output().unwrap())
        .await
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// #730: the fixture's `relay.limits.api_body_max_bytes`, as the gateway hands it to its own
/// client and to a forge sidecar. Not the 1 MiB default, so a test can tell it is the one applied.
pub const UPSTREAM_CAP: usize = 512 * 1024;

/// #730: an answer past [`UPSTREAM_CAP`] and the 1 MiB default, as a listing of long bodies is.
pub fn oversized() -> serde_json::Value {
    let body = "あい".repeat(700);
    serde_json::Value::Array(
        (1..=400)
            .map(|n| serde_json::json!({"number": n, "title": "t", "body": body}))
            .collect(),
    )
}
