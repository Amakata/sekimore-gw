//! The github forge relay (#328): each agent-facing operation from the point the gateway holds the
//! policy's proof — the upstream calls and the shaping of their answer. What comes before (the
//! argument checks, the scope, `authorize`) is in `api::handlers`, and stays in the gateway.
//!
//! The same code serves both transports: built in, the gateway calls it here; as a sidecar (#329)
//! it is reached over a socket with the same request.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::{Answer, ForgeRelay, Grant, OpenPrError, OpenedPr, Query, ReleaseRef, Resolved};
use crate::api::types::{ApiRequest, ApiResponse, CommentPage, ListPage};
use crate::api::ApiError;
use crate::github::paging::{self, Budget, PageCursor};
use crate::github::{
    since_timestamp, CiLogPage, CommentItem, CommentWindow, GhError, GitHub, ListFilter,
    MilestoneFilter, SecurityAlert, COMMENTS_MAX, LIST_PAGE, PR_FILES_PER_PAGE, SEARCH_SERVES,
};
use crate::policy::{Action, Resource};

/// GitHub (github.com or a GHES), one upstream per instance.
pub struct GitHubRelay {
    gh: Arc<GitHub>,
    /// #485: where an operation whose upstream answer leaves the API host leaves the rest of its
    /// work, in a sidecar. `None` built in: the gateway's client follows it itself
    deferred: Option<Arc<Deferred>>,
}

impl GitHubRelay {
    pub fn new(gh: Arc<GitHub>) -> Self {
        GitHubRelay { gh, deferred: None }
    }

    /// #485: the sidecar's. An answer that leaves the API host is not followed here (the sidecar
    /// has no egress); the operation writes down what is left to do in `deferred` instead, for
    /// the gateway to finish.
    pub fn deferring(gh: Arc<GitHub>, deferred: Arc<Deferred>) -> Self {
        GitHubRelay {
            gh,
            deferred: Some(deferred),
        }
    }
}

/// #485: what is left of an operation once the upstream sent it to another host — the URL to
/// fetch, and what to make of the body. The gateway fetches it (`github::redirect::Fetcher`) and
/// finishes it with [`Continuation::finish`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fetch {
    pub url: Url,
    pub then: Continuation,
}

/// The operations that can be left for the gateway to finish, each with what it needs to shape
/// the answer. Nothing here reaches the upstream: the fetch carries no credential, and the rest is
/// paging.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Continuation {
    /// `ci log`: page the job's log
    CiLog {
        job_id: u64,
        job_name: String,
        conclusion: String,
        window: usize,
        before: Option<usize>,
    },
}

impl Continuation {
    /// The operation this finishes. The gateway takes a continuation only for the operation it
    /// asked for, so a sidecar cannot turn any call into a fetch.
    pub fn op(&self) -> &'static str {
        match self {
            Continuation::CiLog { .. } => "/ci/log",
        }
    }

    /// The answer, from what the fetch returned.
    pub fn finish(&self, body: &[u8]) -> ApiResponse {
        match self {
            Continuation::CiLog {
                job_id,
                job_name,
                conclusion,
                window,
                before,
            } => {
                let text = String::from_utf8_lossy(body);
                ci_log_response(&CiLogPage::of(
                    &text, *job_id, job_name, conclusion, *window, *before,
                ))
            }
        }
    }
}

/// #485: the slot a sidecar's [`GitHubRelay`] leaves a [`Fetch`] in, one per call.
#[derive(Default)]
pub struct Deferred(Mutex<Option<Fetch>>);

impl Deferred {
    pub fn take(&self) -> Option<Fetch> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Leave `fetch` for the gateway. What the operation returns meanwhile is not the answer: the
    /// sidecar replies with the fetch instead.
    fn leave(&self, fetch: Fetch) -> ApiError {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(fetch);
        ApiError {
            status: StatusCode::BAD_GATEWAY,
            message: "left for the gateway to fetch".into(),
        }
    }
}

#[async_trait]
impl ForgeRelay for GitHubRelay {
    async fn call(
        &self,
        op: &str,
        grants: &[Grant],
        req: &ApiRequest,
        resolved: &Resolved,
    ) -> Result<ApiResponse, ApiError> {
        let Some(g) = grants.first() else {
            return Err(ApiError::forbidden(format!("{op} arrived without a grant")));
        };
        let gh = self.gh.as_ref();
        match op {
            "/pr/create" => pr_create(gh, g, req).await,
            "/pr/comment" => pr_comment(gh, g, req).await,
            "/pr/reply" => pr_reply(gh, g, req).await,
            "/pr/comment-edit" | "/issue/comment-edit" => comment_edit(gh, g, req).await,
            "/pr/comment-delete" | "/issue/comment-delete" => comment_delete(gh, g, req).await,
            "/pr/draft" => pr_draft(gh, g, req).await,
            "/ci/dispatch" => ci_dispatch(gh, g, req).await,
            "/pr/review" => pr_review(gh, g, req).await,
            "/pr/resolve" => pr_resolve(gh, g, req).await,
            "/pr/merge" => pr_merge(gh, g, req, resolved).await,
            "/pr/close" => pr_close(gh, g, req).await,
            "/pr/reopen" => pr_reopen(gh, g, req).await,
            "/pr/update" => pr_update(gh, g, req).await,
            "/pr/status" => pr_status(gh, g, req).await,
            "/pr/view" => pr_view(gh, g, req).await,
            "/pr/comments" => pr_comments(gh, g, req).await,
            "/pr/files" => pr_files(gh, g, req).await,
            "/pr/diff" => pr_diff(gh, g, req).await,
            "/pr/list" => pr_list(gh, g, req).await,
            "/pr/request-review" => pr_request_review(gh, g, req).await,
            "/issue/view" => issue_view(gh, g, req, resolved).await,
            "/issue/comments" => issue_comments(gh, g, req).await,
            "/issue/list" => issue_list(gh, g, req).await,
            "/issue/create" => issue_create(gh, grants, req).await,
            "/issue/comment" => issue_comment(gh, g, req).await,
            "/issue/update" => issue_update(gh, g, req).await,
            "/issue/close" => issue_close(gh, g, req).await,
            "/issue/reopen" => issue_reopen(gh, g, req).await,
            "/issue/label" => issue_label(gh, g, req).await,
            "/issue/unlabel" => issue_unlabel(gh, g, req).await,
            "/issue/assign" => issue_assign(gh, g, req).await,
            "/issue/unassign" => issue_unassign(gh, g, req).await,
            "/issue/milestone" => issue_milestone(gh, g, req).await,
            "/issue/sub/add" => issue_sub_link(gh, grants, req, true).await,
            "/issue/sub/remove" => issue_sub_link(gh, grants, req, false).await,
            "/issue/sub/list" => issue_sub_list(gh, g, req, resolved).await,
            "/issue/sub/create" => issue_sub_create(gh, grants, req).await,
            "/milestone/list" => milestone_list(gh, g, req).await,
            "/project/add-item" => project_add_item(gh, g, req, resolved).await,
            "/project/update-item" => project_update_item(gh, g, req, resolved).await,
            "/project/archive" => project_archive(gh, g, req, resolved, true).await,
            "/project/unarchive" => project_archive(gh, g, req, resolved, false).await,
            "/project/list" => project_list(gh, g, req, resolved).await,
            "/project/fields" => project_fields(gh, g, req, resolved).await,
            "/search/issues" => search_issues(gh, g, req, resolved).await,
            "/repo/vocabulary" => repo_vocabulary(gh, g).await,
            "/release/create" => release_create(gh, g, req).await,
            "/release/view" => release_view(gh, g, req).await,
            "/release/list" => release_list(gh, g, req).await,
            "/release/edit" => release_edit(gh, g, req, resolved).await,
            "/ci/rerun" => ci_rerun(gh, g, req).await,
            "/ci/cancel" => ci_cancel(gh, g, req).await,
            "/ci/runs" => ci_runs(gh, g, req).await,
            "/ci/jobs" => ci_jobs(gh, g, req).await,
            "/ci/log" => ci_log(gh, g, req, self.deferred.as_deref()).await,
            "/security/alerts" => security_alerts(gh, g, req).await,
            "/security/alert" => security_alert(gh, g, req).await,
            "/security/dismiss" => security_dismiss(gh, g, req).await,
            "/security/reopen" => security_reopen(gh, g, req).await,
            "/issue/tasks" | "/pr/tasks" => task_list(gh, g, req).await,
            "/issue/check" | "/pr/check" => task_check(gh, g, req).await,
            // #594: 501 is what a sidecar built on this relay answers as unsupported
            _ => Err(ApiError {
                status: StatusCode::NOT_IMPLEMENTED,
                message: format!("unknown endpoint {op}"),
            }),
        }
    }

    async fn query(&self, query: &Query, grant: Option<&Grant>) -> Result<Answer, ApiError> {
        let gh = self.gh.as_ref();
        let need = || {
            grant.ok_or_else(|| ApiError::forbidden(format!("{query:?} arrived without a grant")))
        };
        Ok(match query {
            Query::NamesAPullRequest { number } => {
                Answer::Bool(gh.names_a_pull_request(need()?, *number).await?)
            }
            Query::ReleaseForEdit { tag } => Answer::Release(
                gh.get_release_for_edit(need()?, tag)
                    .await?
                    .map(|r| ReleaseRef {
                        id: r.id,
                        draft: r.draft,
                    }),
            ),
            Query::BoardId { org, user, number } => Answer::Id(
                gh.resolve_project_board(org.as_deref(), user.as_deref(), *number)
                    .await?,
            ),
            Query::DefaultBranch => Answer::Branch(gh.default_branch(need()?).await?),
            Query::CommitExists { sha } => Answer::Bool(gh.commit_exists(need()?, sha).await?),
            Query::IsAncestor { base, head } => {
                Answer::Bool(gh.is_ancestor(need()?, base, head).await?)
            }
            Query::MergeTarget { number } => {
                Answer::MergeTarget(gh.merge_target(need()?, *number).await?)
            }
        })
    }

    /// GitHub answers 422 to a pull request that already exists for this head and base; that is
    /// success for a push, so the open one is looked up and reported instead.
    async fn open_pr(
        &self,
        grant: &Grant,
        head: &str,
        base: &str,
        title: &str,
        body: &str,
    ) -> Result<OpenedPr, OpenPrError> {
        let gh = self.gh.as_ref();
        match gh
            .create_pull_request(grant, head, base, title, body, false)
            .await
        {
            Ok(r) => Ok(OpenedPr {
                number: r.number,
                url: r.html_url,
                existed: false,
            }),
            Err(GhError::Status { status: 422, .. }) => {
                match gh.find_pull_request(grant, head, base).await {
                    Ok(Some(existing)) => Ok(OpenedPr {
                        number: existing.number,
                        url: existing.html_url,
                        existed: true,
                    }),
                    Ok(None) => Err(OpenPrError::NotOpened(
                        "upstream returned 422 and no matching open PR was found".into(),
                    )),
                    Err(e) => Err(OpenPrError::LookupFailed(e.into())),
                }
            }
            Err(e) => Err(OpenPrError::CreateFailed(e.into())),
        }
    }
}

/// Nothing, or the string — so a call can tell "leave it alone" from "set it to empty".
fn opt(s: &str) -> Option<&str> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// How many to fetch: the agent's number, clamped, or the default when it asked for nothing.
fn limit_or(first: u32, default: u32) -> u32 {
    if first == 0 {
        default
    } else {
        first.clamp(1, 100)
    }
}

/// #827: the cursor `--after` carried, read the way the relay writes one; None for the first page.
///
/// A page larger than `per_page_max`, the listing's own, is no cursor the relay wrote: it would
/// undo what keeps one answer under the response cap.
fn page_cursor(req: &ApiRequest, per_page_max: usize) -> Result<Option<PageCursor>, ApiError> {
    let after = req.after.trim();
    if after.is_empty() {
        return Ok(None);
    }
    PageCursor::parse_within(after, per_page_max as u32)
        .map(Some)
        .ok_or_else(|| bad(paging::BAD_CURSOR))
}

/// #827: a page of a listing: its lines, the line that says where the rest is when GitHub holds
/// more, and the cursor itself for the agent CLI. `none` is said only when there is nothing at
/// all; an empty page with more after it is only the more line.
fn page_of(lines: Vec<String>, none: String, next: Option<String>) -> (String, ListPage) {
    let mut msg = if lines.is_empty() && next.is_none() {
        none
    } else {
        lines.join("\n")
    };
    if let Some(n) = &next {
        if !msg.is_empty() {
            msg.push('\n');
        }
        msg.push_str(&paging::more_line(n));
    }
    (msg, ListPage { next })
}

/// #778: which comments to read from each source: the newest `--last` when it is given, else the
/// oldest `--limit`. Not `limit_or`: a comment read is walked page by page, so its ceiling is
/// [`COMMENTS_MAX`], not one page.
///
/// #827: `--offset` skips the oldest that many first, so a discussion of any length can be read
/// through. It counts from the oldest, so it does not go with `--last`.
fn comments_window(req: &ApiRequest) -> Result<CommentWindow, ApiError> {
    let count = if req.first == 0 {
        30
    } else {
        req.first.clamp(1, COMMENTS_MAX)
    };
    Ok(if req.last != 0 {
        if req.offset != 0 {
            return Err(bad(
                "--offset counts from the oldest comment; it does not go with --last",
            ));
        }
        CommentWindow::Newest(req.last.clamp(1, COMMENTS_MAX))
    } else if req.offset != 0 {
        CommentWindow::Skip {
            offset: req.offset,
            count,
        }
    } else {
        CommentWindow::Oldest(count)
    })
}

/// #778: the window a comment read took, as the response carries it to the agent.
fn comment_page(window: CommentWindow, more: bool) -> CommentPage {
    let (end, count, offset) = match window {
        CommentWindow::Oldest(n) => ("oldest", n, 0),
        CommentWindow::Newest(n) => ("newest", n, 0),
        CommentWindow::Skip { offset, count } => ("oldest", count, offset),
    };
    CommentPage {
        end: end.into(),
        count,
        more,
        // #827: always said, so an agent can tell a gateway that took `--offset` from one that
        // predates it and read from the start
        offset: Some(offset),
    }
}

/// #778: the comment list, and a closing line when a source held more than was read. Without it
/// a window reads as the whole discussion, and the comments outside it as missing.
fn comments_message(
    items: &[CommentItem],
    more: bool,
    window: CommentWindow,
    none: String,
) -> String {
    let mut msg = if items.is_empty() {
        none
    } else {
        comment_lines(items)
    };
    if more {
        // #827: what 0.3.1 said is kept where it is still true, and the way on is a line of its
        // own: `--offset` reaches every comment past the window, whatever its length
        msg.push_str(&match window {
            CommentWindow::Oldest(n) if n < COMMENTS_MAX => format!(
                "\n\n(more on GitHub: this is the oldest {n} of each kind; \
                 read further with --limit, up to {COMMENTS_MAX})\n\
                 (the next {n} of each kind: --offset {n})"
            ),
            CommentWindow::Oldest(n) => format!(
                "\n\n(more on GitHub: this is the oldest {n} of each kind; \
                 the next {n}: --offset {n})"
            ),
            CommentWindow::Skip { offset, count } => format!(
                "\n\n(more on GitHub: these are {count} of each kind after the oldest {offset}; \
                 the next {count}: --offset {})",
                offset.saturating_add(count)
            ),
            CommentWindow::Newest(n) if n < COMMENTS_MAX => format!(
                "\n\n(more on GitHub: this is the newest {n} of each kind; \
                 read further with --last, up to {COMMENTS_MAX})"
            ),
            CommentWindow::Newest(n) => format!(
                "\n\n(more on GitHub: this is the newest {n} of each kind; \
                 the older ones, from the oldest on: --limit {n}, then --offset {n} and so on)"
            ),
        });
    }
    msg
}

/// The list state the gateway already checked (`api::handlers::list_state`); empty is `open`.
fn state_or_open(state: &str) -> &str {
    if state.is_empty() {
        "open"
    } else {
        state
    }
}

fn bad(msg: &str) -> ApiError {
    ApiError::bad_request(msg)
}

// ---- PR ----

async fn pr_create(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let pr = gh
        .create_pull_request(g, &req.head, &req.base, &req.title, &req.body, req.pr_draft)
        .await?;
    Ok(ApiResponse {
        number: Some(pr.number),
        url: Some(pr.html_url),
        node_id: Some(pr.node_id),
        ..Default::default()
    })
}

async fn pr_comment(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.comment_pull_request(g, req.number, &req.body).await?;
    Ok(ApiResponse::default())
}

async fn pr_reply(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let root = gh
        .reply_to_review_comment(g, req.number, req.comment_id, &req.body)
        .await?;
    // Said only when the answer went somewhere other than the id given
    let message = (root != req.comment_id).then(|| {
        format!(
            "comment {} is a reply; answered in its conversation, on #{root}",
            req.comment_id
        )
    });
    Ok(ApiResponse {
        message,
        ..Default::default()
    })
}

async fn pr_draft(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.set_pull_request_draft(g, req.number, req.pr_draft)
        .await?;
    Ok(ApiResponse {
        message: Some(format!(
            "PR #{} is now {}",
            req.number,
            if req.pr_draft {
                "a draft"
            } else {
                "ready for review"
            }
        )),
        ..Default::default()
    })
}

async fn ci_dispatch(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.dispatch_workflow(g, &req.workflow, &req.git_ref, &req.inputs)
        .await?;
    Ok(ApiResponse {
        message: Some(format!(
            "dispatched {} on {}; find the run with `ci runs --ref {}`",
            req.workflow, req.git_ref, req.git_ref
        )),
        ..Default::default()
    })
}

async fn comment_edit(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.update_comment(g, req.number, req.inline, req.comment_id, &req.body)
        .await?;
    Ok(ApiResponse::default())
}

async fn comment_delete(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.delete_comment(g, req.number, req.inline, req.comment_id)
        .await?;
    Ok(ApiResponse::default())
}

async fn pr_review(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.review_pull_request(g, req.number, &req.event, &req.body, &req.comments)
        .await?;
    Ok(ApiResponse::default())
}

async fn pr_resolve(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let want = !req.unresolve;
    let now = gh
        .resolve_review_thread(g, req.number, req.thread_id.trim(), want)
        .await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!(
            "{} {} on #{}",
            if now { "resolved" } else { "unresolved" },
            req.thread_id.trim(),
            req.number
        )),
        ..ApiResponse::ok()
    })
}

/// #553: merges the pull request the gateway checked, never one looked up here: the number and head
/// commit come from `resolved`, and the upstream refuses the merge if the head moved since.
async fn pr_merge(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    resolved: &Resolved,
) -> Result<ApiResponse, ApiError> {
    g.ensure(Resource::Pr, Action::Merge)?;
    let target = match &resolved.merge_target {
        Some(t) if t.number == req.number && !t.head_sha.is_empty() => t,
        _ => {
            return Err(ApiError {
                status: StatusCode::BAD_GATEWAY,
                message: format!(
                    "the merge of #{} arrived without the pull request the gateway checked; not merging (a gateway older than the github relay sidecar sends none: `sgw recreate` moves both to one version)",
                    req.number
                ),
            })
        }
    };
    let res = gh
        .merge_pull_request(
            g,
            target,
            opt(&req.method),
            opt(&req.title),
            opt(&req.body),
            req.delete_branch,
        )
        .await?;
    let msg = format!(
        "merged #{}{}{}",
        req.number,
        if req.method.is_empty() {
            String::new()
        } else {
            format!(" ({})", req.method)
        },
        if res.branch_deleted {
            format!(", deleted {}", res.branch)
        } else {
            String::new()
        }
    );
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(msg),
        raw: serde_json::to_value(&res).ok(),
        ..ApiResponse::ok()
    })
}

async fn pr_close(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.close_pull_request(g, req.number).await?;
    Ok(ApiResponse::default())
}

async fn pr_reopen(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.reopen_pull_request(g, req.number).await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!("reopened #{}", req.number)),
        ..ApiResponse::ok()
    })
}

async fn pr_update(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.update_pull_request(
        g,
        req.number,
        opt(&req.title),
        opt(&req.body),
        opt(&req.base),
    )
    .await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!("updated #{}", req.number)),
        ..ApiResponse::ok()
    })
}

async fn pr_status(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let st = gh.pull_request_status(g, req.number).await?;
    let raw = serde_json::to_value(&st).unwrap_or(Value::Null);
    let n = st.checks.len();
    let msg = format!(
        "PR #{} [{}{}] checks: {} ({} total)",
        st.number,
        st.state,
        if st.merged { ", merged" } else { "" },
        st.rollup,
        n
    );
    Ok(ApiResponse {
        ok: true,
        number: Some(st.number),
        raw: Some(raw),
        message: Some(msg),
        ..Default::default()
    })
}

/// Render one discussion entry. The body is whatever a human wrote: it is printed, never parsed.
/// #165: a review is one submission — a verdict, a body, and the line comments that came with
/// it — so it is shown as one thing, with its comments nested under it. Flat and sorted by time,
/// which is what this did before, left the reader to guess which comment belonged to which
/// review, and two reviewers landing in the same second made that guess unreliable.
fn comment_lines(items: &[CommentItem]) -> String {
    // The date alone is enough to follow a discussion; the time is in the JSON.
    let day = |c: &CommentItem| c.created_at.split('T').next().unwrap_or("").to_string();
    // Where an inline comment sits, and the id `pr reply` needs. The id appears only on the
    // lines that can be answered, so its presence is what says a reply is possible.
    // 0.2.59: and the conversation it sits in, which `pr resolve` takes. A thread id is long and
    // every comment in a thread repeats it, so it is printed once — on the first comment of that
    // thread this rendering reaches. Not on the thread's root: with a limit in play the root can
    // fall outside the page while a reply is inside it, and then the id would never be shown.
    // Only a settled thread is marked; an unmarked one is open.
    let mut seen_threads: std::collections::HashSet<String> = std::collections::HashSet::new();
    // #778: the reviews that are in this list. A line comment is nested under its review only
    // when that review is here to hold it; one whose review fell outside the window read is
    // printed where it falls, or its `#id` would be read and never shown.
    let reviews: std::collections::HashSet<u64> = items
        .iter()
        .filter(|c| c.kind == "review" || c.kind == "review_envelope")
        .filter_map(|c| c.review_id)
        .collect();
    let mut inline_tail = |c: &CommentItem| {
        let where_ = match (&c.path, c.line) {
            (Some(p), Some(l)) => format!("{p}:{l}"),
            (Some(p), None) => p.clone(),
            _ => "[inline]".to_string(),
        };
        let mut s = match c.id {
            Some(id) => format!("{where_}  #{id}"),
            None => where_,
        };
        if let Some(t) = c.thread_id.as_deref() {
            if seen_threads.insert(t.to_string()) {
                s.push_str(&format!("  thread {t}"));
                if c.resolved == Some(true) {
                    s.push_str(" (resolved)");
                }
            }
        }
        s
    };

    let mut out = String::new();
    let mut first = true;
    for c in items {
        match c.kind.as_str() {
            // An inline comment is printed under its review, below; one that belongs to no
            // review (a reply posted on its own) is printed where it falls.
            "inline" if c.review_id.is_some_and(|r| reviews.contains(&r)) => continue,
            // A review without an id cannot own anything: matching on None would make every
            // parentless inline comment belong to it, and to every other such review too.
            "review" | "review_envelope"
                if c.review_id.is_none() && c.kind == "review_envelope" =>
            {
                continue
            }
            "review" | "review_envelope" => {
                let children: Vec<_> = match c.review_id {
                    Some(rid) => items
                        .iter()
                        .filter(|x| x.kind == "inline" && x.review_id == Some(rid))
                        .collect(),
                    None => Vec::new(),
                };
                // An envelope exists only to hold line comments; with none it says nothing.
                if c.kind == "review_envelope" && children.is_empty() {
                    continue;
                }
                if !first {
                    out.push('\n');
                }
                out.push_str(&format!(
                    "{} {:<6} review {}\n",
                    day(c),
                    c.author,
                    c.state.clone().unwrap_or_default()
                ));
                for line in c.body.lines() {
                    out.push_str(&format!("  {line}\n"));
                }
                for ch in children {
                    out.push_str(&format!("    {}\n", inline_tail(ch)));
                    for line in ch.body.lines() {
                        out.push_str(&format!("      {line}\n"));
                    }
                }
            }
            _ => {
                let tail = if c.kind == "inline" {
                    inline_tail(c)
                } else {
                    "[comment]".to_string()
                };
                if !first {
                    out.push('\n');
                }
                out.push_str(&format!("{} {:<6} {tail}\n", day(c), c.author));
                for line in c.body.lines() {
                    out.push_str(&format!("  {line}\n"));
                }
            }
        }
        first = false;
    }
    out.trim_end().to_string()
}

async fn pr_view(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let pr = gh.pull_request_view(g, req.number).await?;
    let state = if pr.merged {
        "merged".to_string()
    } else if pr.draft {
        format!("{}, draft", pr.state)
    } else {
        pr.state.clone()
    };
    let msg = format!(
        "#{} {} [{}] {} ← {} by {}\n{} files +{} -{}, {} comments ({} on the diff)\n{}\n\n{}",
        pr.number,
        pr.title,
        state,
        pr.base,
        pr.head,
        pr.author,
        pr.changed_files,
        pr.additions,
        pr.deletions,
        pr.comments,
        pr.review_comments,
        pr.html_url,
        pr.body
    );
    Ok(ApiResponse {
        number: Some(pr.number),
        url: Some(pr.html_url.clone()),
        message: Some(msg.trim_end().to_string()),
        raw: serde_json::to_value(&pr).ok(),
        ..ApiResponse::ok()
    })
}

/// The conversation, the reviews and the comments on the diff, as one ordered list. Each of the
/// three is a separate GitHub endpoint, and reading one of them misses most of a review.
async fn pr_comments(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let window = comments_window(req)?;
    let read = gh.pull_request_comments(g, req.number, window).await?;
    let mut msg = comments_message(
        &read.items,
        read.more,
        window,
        format!("no comments on PR #{}", req.number),
    );
    if read.threads_cut {
        msg.push_str(
            "\n(a line comment without a thread may be in a review conversation past the ones \
             the relay reads; it can still be answered with pr reply)",
        );
    }
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(msg),
        raw: serde_json::to_value(&read.items).ok(),
        window: Some(comment_page(window, read.more)),
        ..ApiResponse::ok()
    })
}

/// #173: which files a pull request touches, and how much moved in each.
async fn pr_files(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (files, next) = gh
        .pull_request_files(g, req.number, page_cursor(req, PR_FILES_PER_PAGE as usize)?)
        .await?;
    let (add, del): (u64, u64) = files
        .iter()
        .fold((0, 0), |(a, d), f| (a + f.additions, d + f.deletions));
    let mut msg = files
        .iter()
        .map(|f| {
            format!(
                "{:<10} +{:<5} -{:<5} {}{}",
                f.status,
                f.additions,
                f.deletions,
                f.path,
                f.no_patch
                    .as_deref()
                    .map(|w| format!("  ({w})"))
                    .unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    if files.is_empty() && next.is_none() {
        msg = format!("PR #{} touches no files", req.number);
    } else {
        msg.push_str(&format!(
            "\n{}{} files, +{add} -{del}. sgw-agent github pr diff --number {} --path <path>",
            files.len(),
            // Say so rather than let a file the relay never listed look like one that is not there
            if next.is_some() { "+" } else { "" },
            req.number
        ));
    }
    // #827: and where the rest are
    if let Some(n) = &next {
        msg.push('\n');
        msg.push_str(&paging::more_line_paged(n));
    }
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(msg),
        raw: serde_json::to_value(&files).ok(),
        page: Some(ListPage { next }),
        ..ApiResponse::ok()
    })
}

/// #173: one file's patch, numbered the way `pr review --comment` wants.
async fn pr_diff(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let window = if req.window == 0 {
        400
    } else {
        req.window as usize
    };
    let page = gh
        .pull_request_diff(
            g,
            req.number,
            if req.file_path.is_empty() {
                None
            } else {
                Some(&req.file_path)
            },
            window,
            req.before.unwrap_or(0) as usize,
        )
        .await?;
    Ok(ApiResponse {
        number: Some(req.number),
        raw: serde_json::to_value(&page).ok(),
        ..ApiResponse::ok()
    })
}

async fn pr_list(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let state = state_or_open(&req.state);
    let after = req.after.trim();
    // #827: a GraphQL cursor, which goes to GitHub only as a variable; anything else is not one
    if after.len() > 512 || !after.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad(paging::BAD_CURSOR));
    }
    // #827: one clock for the milestone lookup and the listing
    let clock = Budget::standard();
    let f = list_filter(gh, g, req, &clock.sharing_clock(paging::WALK_PAGES)).await?;
    let page = gh
        .list_pull_requests(
            g,
            state,
            if req.base.is_empty() {
                None
            } else {
                Some(&req.base)
            },
            &f,
            limit_or(req.first, 20),
            (!after.is_empty()).then_some(after),
            &clock,
        )
        .await?;
    let prs = page.items;
    let shows_updated = shows_updated(req);
    let lines: Vec<String> = prs
        .iter()
        .map(|p| {
            format!(
                "#{} [{}{}] {} ({}, {} ← {}{}{}{}{}{})",
                p.number,
                p.state,
                if p.draft { ", draft" } else { "" },
                p.title,
                p.author,
                p.base,
                p.head,
                assignees_part(&p.assignees),
                milestone_part(&p.milestone),
                list_part("review requested", &p.requested_reviewers),
                match p.review_decision.as_deref() {
                    Some("approved") => ", approved",
                    Some("changes_requested") => ", changes requested",
                    _ => "",
                },
                updated_part(shows_updated, &p.updated_at),
            )
        })
        .collect();
    let (mut msg, list_page) = page_of(lines, format!("no {state} pull requests"), page.next);
    // #827: `--since` alone lists in creation order, which a cursor cannot go on in; the rest is
    // reached with `--sort updated`, newest-updated first, page by page
    if page.gather_more > 0 {
        msg.push_str(&format!(
            "\n({} more updated since then; --sort updated lists them all, page by page)",
            page.gather_more
        ));
    }
    if let Some(n) = page.gather_cut {
        msg.push_str(&format!(
            "\n(read {n} pull requests in this request without reaching the date, so this is not \
             all of them; --sort updated lists them all, page by page)"
        ));
    }
    Ok(ApiResponse {
        message: Some(msg),
        raw: serde_json::to_value(&prs).ok(),
        page: Some(list_page),
        ..ApiResponse::ok()
    })
}

/// #652: the filters of `issue list` / `pr list`, with a milestone title found by its number.
/// A title the repository does not have is the caller's mistake, not an unfiltered listing.
///
/// #827: a milestone by title is looked up within `budget`, the request's.
async fn list_filter(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    budget: &Budget,
) -> Result<ListFilter, ApiError> {
    let since = if req.since.is_empty() {
        String::new()
    } else {
        since_timestamp(&req.since).ok_or_else(|| ApiError::bad_request(SINCE_FORM))?
    };
    Ok(ListFilter {
        labels: req.labels.clone(),
        assignee: req.assignee.clone(),
        author: req.author.clone(),
        milestone: match req.milestone.as_str() {
            "" => MilestoneFilter::Any,
            "none" => MilestoneFilter::None,
            title => {
                let m = gh
                    .find_milestone(g, title, budget)
                    .await?
                    .ok_or_else(|| no_such_milestone(title, g))?;
                MilestoneFilter::Is {
                    number: m.number,
                    title: m.title,
                }
            }
        },
        review_requested: req.review_requested.clone(),
        draft: req.draft_filter,
        since,
        sort_updated: req.sort == "updated",
    })
}

/// #652: what `--since` takes, for the message that refuses anything else.
pub const SINCE_FORM: &str = "since must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ";

fn no_such_milestone(title: &str, g: &Grant) -> ApiError {
    ApiError::bad_request(format!(
        "{} has no milestone titled {title:?}; sgw-agent github milestone list --state all shows them",
        g.repo()
    ))
}

/// #652: a listing shows when each item was last updated only when that is what it was asked
/// about — sorted by it, or narrowed by it — so a 0.3.1 command line prints the lines it did.
fn shows_updated(req: &ApiRequest) -> bool {
    req.sort == "updated" || !req.since.is_empty()
}

fn updated_part(show: bool, updated_at: &str) -> String {
    if show && !updated_at.is_empty() {
        format!(", updated {}", updated_at.get(..10).unwrap_or(updated_at))
    } else {
        String::new()
    }
}

/// #652: `, milestone: 0.3.2`, or nothing for an item in none.
fn milestone_part(m: &Option<String>) -> String {
    m.as_deref()
        .map(|t| format!(", milestone: {t}"))
        .unwrap_or_default()
}

/// `, <label>: a, b`, or nothing for an empty list.
fn list_part(label: &str, v: &[String]) -> String {
    if v.is_empty() {
        String::new()
    } else {
        format!(", {label}: {}", v.join(", "))
    }
}

/// 0.2.7: ask people to review a pull request.
async fn pr_request_review(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    gh.request_reviewers(g, req.number, &req.reviewers, &req.team_reviewers)
        .await?;
    let mut who = req.reviewers.clone();
    who.extend(req.team_reviewers.iter().map(|t| format!("@{t}")));
    Ok(ApiResponse {
        message: Some(format!(
            "requested review on #{} from {}",
            req.number,
            who.join(", ")
        )),
        ..ApiResponse::ok()
    })
}

// ---- issues ----

/// #644: what a listing line says about who an item is assigned to — the label and separator
/// `issue view` uses — or nothing at all for an unassigned one, which is most of them.
fn assignees_part(logins: &[String]) -> String {
    list_part("assignees", logins)
}

/// One issue. GitHub serves pull requests from this endpoint too, so the answer says which it got
/// rather than presenting a PR as an issue; the payload is still returned.
async fn issue_view(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    resolved: &Resolved,
) -> Result<ApiResponse, ApiError> {
    let mut iss = gh.issue_view(g, req.number).await?;
    // #826: a parent outside the project is said to exist, not named
    if let Some(p) = &iss.parent {
        if !in_repos(resolved, g, &p.repository) {
            iss.parent = None;
            iss.parent_outside_project = true;
        }
    }
    let mut msg = format!(
        "#{} {} [{}] by {}",
        iss.number, iss.title, iss.state, iss.author
    );
    if !iss.labels.is_empty() {
        msg.push_str(&format!("\nlabels: {}", iss.labels.join(", ")));
    }
    if !iss.assignees.is_empty() {
        msg.push_str(&format!("\nassignees: {}", iss.assignees.join(", ")));
    }
    if let Some(p) = &iss.parent {
        msg.push_str(&format!(
            "\nparent: {}",
            issue_name(g.repo(), &p.repository, p.number)
        ));
    } else if iss.parent_outside_project {
        msg.push_str("\nparent: an issue in a repository outside this project");
    }
    if let Some(s) = &iss.sub_issues {
        msg.push_str(&format!(
            "\nsub-issues: {} of {} closed ({}%)",
            s.completed, s.total, s.percent_completed
        ));
    }
    msg.push_str(&format!("\n{} comments\n{}", iss.comments, iss.html_url));
    if iss.is_pull_request {
        msg.push_str("\nthis is a pull request, not an issue: sgw-agent github pr view --number ");
        msg.push_str(&iss.number.to_string());
    }
    if !iss.body.is_empty() {
        msg.push_str(&format!("\n\n{}", iss.body));
    }
    Ok(ApiResponse {
        number: Some(iss.number),
        url: Some(iss.html_url.clone()),
        message: Some(msg),
        raw: serde_json::to_value(&iss).ok(),
        ..ApiResponse::ok()
    })
}

async fn issue_comments(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let window = comments_window(req)?;
    let (items, more) = gh.issue_comments(g, req.number, window).await?;
    let msg = comments_message(
        &items,
        more,
        window,
        format!("no comments on issue #{}", req.number),
    );
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(msg),
        raw: serde_json::to_value(&items).ok(),
        window: Some(comment_page(window, more)),
        ..ApiResponse::ok()
    })
}

async fn issue_list(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let state = state_or_open(&req.state);
    let from = page_cursor(req, LIST_PAGE)?;
    // #827: one clock for the milestone lookup and the listing
    let clock = Budget::standard();
    let f = list_filter(gh, g, req, &clock.sharing_clock(paging::WALK_PAGES)).await?;
    let issues = gh
        .list_issues(g, state, &f, limit_or(req.first, 20), from, &clock)
        .await?;
    let shows_updated = shows_updated(req);
    let lines = issues
        .items
        .iter()
        .map(|i| {
            format!(
                "#{} [{}] {} ({}, {} comments{}{}{})",
                i.number,
                i.state,
                i.title,
                i.author,
                i.comments,
                assignees_part(&i.assignees),
                milestone_part(&i.milestone),
                updated_part(shows_updated, &i.updated_at),
            )
        })
        .collect();
    let (msg, page) = page_of(lines, format!("no {state} issues"), issues.next);
    Ok(ApiResponse {
        message: Some(msg),
        raw: serde_json::to_value(&issues.items).ok(),
        page: Some(page),
        ..ApiResponse::ok()
    })
}

/// #826: `#N` for an issue in `here`, `Org/Repo#N` for one elsewhere.
fn issue_name(here: &str, repo: &str, number: u64) -> String {
    if repo.eq_ignore_ascii_case(here) {
        format!("#{number}")
    } else {
        format!("{repo}#{number}")
    }
}

/// #826: whether `repo` is one of the project's repositories the gateway listed. A gateway
/// that listed none allows the grant's own repository only.
fn in_repos(resolved: &Resolved, g: &Grant, repo: &str) -> bool {
    if resolved.repos.is_empty() {
        return repo.eq_ignore_ascii_case(g.repo());
    }
    resolved.repos.iter().any(|r| r.eq_ignore_ascii_case(repo))
}

/// #826: `Org/Repo#N`, as the gateway rewrote what the agent named.
fn split_issue(s: &str) -> Result<(&str, u64), ApiError> {
    s.rsplit_once('#')
        .and_then(|(repo, n)| Some((repo, n.parse::<u64>().ok()?)))
        .filter(|(repo, _)| !repo.is_empty())
        .ok_or_else(|| ApiError::bad_request(format!("{s:?} is not Org/Repo#N")))
}

/// #826: the `issue:update` proof the gateway handed over for `repo`. Every issue the relay
/// touches is read or linked under the proof for its own repository, never another's.
fn update_grant<'g>(grants: &'g [Grant], repo: &str) -> Result<&'g Grant, ApiError> {
    grants
        .iter()
        .find(|g| g.is(Resource::Issue, Action::Update) && g.repo().eq_ignore_ascii_case(repo))
        .ok_or_else(|| ApiError::forbidden(format!("no issue:update proof for {repo}")))
}

/// #826: a child as a link needs it, read under its own repository's proof. A pull request is
/// refused: only an issue can be a sub-issue.
async fn sub_issue_target(
    gh: &GitHub,
    child: &Grant,
    number: u64,
) -> Result<crate::github::SubIssueTarget, ApiError> {
    let t = gh.sub_issue_target(child, number).await?;
    if t.is_pull_request {
        return Err(ApiError::bad_request(format!(
            "{}#{number} is a pull request; only an issue can be a sub-issue",
            child.repo()
        )));
    }
    Ok(t)
}

/// #826: `issue sub add` / `issue sub remove`. Every child is looked up first, so a number that
/// is missing or a pull request stops the command before anything changes; then they are
/// linked or unlinked in the order named. One GitHub refuses stops the rest, and the answer
/// says which were done before it.
async fn issue_sub_link(
    gh: &GitHub,
    grants: &[Grant],
    req: &ApiRequest,
    add: bool,
) -> Result<ApiResponse, ApiError> {
    let parent = &grants[0];
    parent.ensure(Resource::Issue, Action::Update)?;
    let mut children = Vec::new();
    let mut done: Vec<String> = Vec::new();
    for s in &req.sub_issues {
        let (repo, n) = split_issue(s)?;
        let child = update_grant(grants, repo)?;
        let name = issue_name(parent.repo(), child.repo(), n);
        let t = sub_issue_target(gh, child, n).await.map_err(|mut e| {
            e.message = format!("{name}: {}", e.message);
            e
        })?;
        // Already where it is asked to be: a second run of the same command changes nothing
        let linked_here = t.parent.as_ref().is_some_and(|p| {
            p.number == req.number && p.repository.eq_ignore_ascii_case(parent.repo())
        });
        if add && linked_here {
            done.push(format!("{name} is already a sub-issue of #{}", req.number));
            continue;
        }
        children.push((name, t.id));
    }
    for (name, id) in children {
        let step = if add {
            gh.add_sub_issue(parent, req.number, id).await
        } else {
            gh.remove_sub_issue(parent, req.number, id).await
        };
        if let Err(e) = step {
            // a 404 the server's support did not explain: most likely not linked here
            let hint = !add && matches!(e, GhError::Status { status: 404, .. });
            let mut e = ApiError::from(e);
            if hint {
                e.message
                    .push_str(&format!("; is {name} a sub-issue of #{}?", req.number));
            }
            e.message = if done.is_empty() {
                format!("{name}: {}", e.message)
            } else {
                format!("{}\n{name}: {}", done.join("\n"), e.message)
            };
            return Err(e);
        }
        done.push(if add {
            format!("added {name} as a sub-issue of #{}", req.number)
        } else {
            format!("removed {name} from the sub-issues of #{}", req.number)
        });
    }
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(done.join("\n")),
        ..ApiResponse::ok()
    })
}

/// #826: every sub-issue of an issue, one line each. One in a repository outside the project is
/// counted and not shown.
async fn issue_sub_list(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    resolved: &Resolved,
) -> Result<ApiResponse, ApiError> {
    let all = gh.sub_issues(g, req.number).await?;
    let total = all.len();
    let shown: Vec<_> = all
        .into_iter()
        .filter(|s| in_repos(resolved, g, &s.repository))
        .collect();
    let mut lines: Vec<String> = shown
        .iter()
        .map(|s| {
            format!(
                "{} [{}] {}",
                issue_name(g.repo(), &s.repository, s.number),
                s.state,
                s.title
            )
        })
        .collect();
    let hidden = total - shown.len();
    if hidden > 0 {
        lines.push(format!(
            "{hidden} more in repositories this project cannot read, not shown"
        ));
    }
    if lines.is_empty() {
        lines.push(format!("#{} has no sub-issues", req.number));
    }
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(lines.join("\n")),
        raw: Some(serde_json::json!({ "sub_issues": shown, "hidden": hidden })),
        ..ApiResponse::ok()
    })
}

/// #826: `issue create --parent`: open the issue, then link it. When the link fails the issue
/// stays, and the answer names it so it is not opened twice.
async fn issue_sub_create(
    gh: &GitHub,
    grants: &[Grant],
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    let create = &grants[0];
    let child = update_grant(grants, create.repo())?;
    let (parent_repo, parent_number) = split_issue(&req.parent_issue)?;
    let parent = update_grant(grants, parent_repo)?;
    let label_grant = grants[1..]
        .iter()
        .find(|x| x.is(Resource::Issue, Action::Label));
    let labels = label_grant.map(|a| (a, req.labels.as_slice()));
    // A server without sub-issues would take the issue and refuse the link: nothing is opened
    if !gh.sub_issues_supported(parent, parent_number).await? {
        return Err(ApiError::forbidden(crate::github::SUB_ISSUES_UNSUPPORTED));
    }
    let iss = gh
        .create_issue(create, &req.title, &req.body, labels)
        .await?;
    let parent_name = issue_name(create.repo(), parent.repo(), parent_number);
    let linked = async {
        let id = if iss.id != 0 {
            iss.id
        } else {
            gh.sub_issue_target(child, iss.number).await?.id
        };
        gh.add_sub_issue(parent, parent_number, id).await
    }
    .await;
    if let Err(e) = linked {
        let mut e = ApiError::from(e);
        e.message = format!(
            "opened #{} ({}) but did not make it a sub-issue of {parent_name}: {}",
            iss.number, iss.html_url, e.message
        );
        return Err(e);
    }
    Ok(ApiResponse {
        number: Some(iss.number),
        url: Some(iss.html_url.clone()),
        node_id: Some(iss.node_id),
        message: Some(format!(
            "#{} {}\nsub-issue of {parent_name}",
            iss.number, iss.html_url
        )),
        ..ApiResponse::ok()
    })
}

/// #652: put an issue or a pull request in a milestone the repository has, or take it out of
/// one. A title that names none is refused: GitHub would not create one, and neither does this.
async fn issue_milestone(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    let (number, msg) = if req.clear_milestone {
        (None, format!("cleared the milestone of #{}", req.number))
    } else {
        let m = gh
            .find_milestone(g, &req.milestone, &Budget::standard())
            .await?
            .ok_or_else(|| no_such_milestone(&req.milestone, g))?;
        (
            Some(m.number),
            format!("put #{} in milestone {}", req.number, m.title),
        )
    };
    gh.set_milestone(g, req.number, number).await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(msg),
        ..ApiResponse::ok()
    })
}

/// #652: the repository's milestones, with how far along each is.
async fn milestone_list(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let state = state_or_open(&req.state);
    let from = page_cursor(req, LIST_PAGE)?;
    let ms = gh
        .list_milestones(g, state, limit_or(req.first, 30), from)
        .await?;
    let lines = ms
        .items
        .iter()
        .map(|m| {
            format!(
                "{} [{}]{}, {} open / {} closed",
                m.title,
                m.state,
                m.due_on
                    .as_deref()
                    .map(|d| format!(" due {}", d.get(..10).unwrap_or(d)))
                    .unwrap_or_default(),
                m.open_issues,
                m.closed_issues
            )
        })
        .collect();
    let (msg, page) = page_of(lines, format!("no {state} milestones"), ms.next);
    Ok(ApiResponse {
        message: Some(msg),
        raw: serde_json::to_value(&ms.items).ok(),
        page: Some(page),
        ..ApiResponse::ok()
    })
}

/// Labels on creation are a second grant, `issue:label`, which the gateway adds only when the
/// request carries labels.
async fn issue_create(
    gh: &GitHub,
    grants: &[Grant],
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    let g = &grants[0];
    let label_grant = grants[1..]
        .iter()
        .find(|x| x.is(Resource::Issue, Action::Label));
    let labels = label_grant.map(|a| (a, req.labels.as_slice()));
    let iss = gh.create_issue(g, &req.title, &req.body, labels).await?;
    Ok(ApiResponse {
        number: Some(iss.number),
        url: Some(iss.html_url),
        node_id: Some(iss.node_id),
        ..Default::default()
    })
}

async fn issue_comment(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.comment_issue(g, req.number, &req.body).await?;
    Ok(ApiResponse::default())
}

async fn issue_update(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let title = (!req.title.is_empty()).then_some(req.title.as_str());
    let body = (!req.body.is_empty()).then_some(req.body.as_str());
    gh.update_issue(g, req.number, title, body).await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!("updated #{}", req.number)),
        ..ApiResponse::ok()
    })
}

async fn issue_close(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.close_issue(g, req.number).await?;
    Ok(ApiResponse::default())
}

async fn issue_reopen(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.reopen_issue(g, req.number).await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!("reopened #{}", req.number)),
        ..ApiResponse::ok()
    })
}

async fn issue_label(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.label_issue(g, req.number, &req.labels).await?;
    Ok(ApiResponse::default())
}

/// GitHub removes one label per request, so several names mean several calls. The names are
/// agent-supplied and land in the path; `unlabel_issue` is what keeps them inside the repository.
async fn issue_unlabel(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    for label in &req.labels {
        gh.unlabel_issue(g, req.number, label).await?;
    }
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!(
            "removed {} from #{}",
            req.labels.join(", "),
            req.number
        )),
        ..ApiResponse::ok()
    })
}

async fn issue_assign(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.assign_issue(g, req.number, &req.assignees).await?;
    Ok(ApiResponse::default())
}

async fn issue_unassign(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.unassign_issue(g, req.number, &req.assignees).await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!(
            "unassigned {} from #{}",
            req.assignees.join(", "),
            req.number
        )),
        ..ApiResponse::ok()
    })
}

// ---- task-list boxes (#345) ----

/// The comment a task list is in, when the request names one.
fn task_comment(req: &ApiRequest) -> Option<(u64, bool)> {
    (req.comment_id != 0).then_some((req.comment_id, req.inline))
}

fn task_place(req: &ApiRequest) -> String {
    match task_comment(req) {
        Some((id, _)) => format!("comment {id} on #{}", req.number),
        None => format!("#{}", req.number),
    }
}

async fn task_list(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let text = gh.task_text(g, req.number, task_comment(req)).await?;
    let all = crate::tasks::tasks(&text);
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(if all.is_empty() {
            format!("no task-list boxes in {}", task_place(req))
        } else {
            crate::tasks::render(&all)
        }),
        raw: serde_json::to_value(&all).ok(),
        ..ApiResponse::ok()
    })
}

/// Pick the item, flip its mark, write it back through `set_task_text`, which refuses anything but
/// that one mark or a text that changed since it was read. `raw` says what changed, for the
/// gateway's audit.
async fn task_check(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let comment = task_comment(req);
    let text = gh.task_text(g, req.number, comment).await?;
    let all = crate::tasks::tasks(&text);
    let pick = crate::tasks::Pick {
        matches: req.task_match.clone(),
        under: req.under.clone(),
        parent: req.parent.clone(),
        id: req.task_id.clone(),
    };
    let tasks_cmd = if g.is(Resource::Pr, Action::Check) {
        "pr tasks"
    } else {
        "issue tasks"
    };
    let task = match crate::tasks::pick(&all, &pick) {
        Ok(t) => t,
        Err(crate::tasks::PickError::NothingAsked) => {
            return Err(bad("--match <text> or --id is required"))
        }
        Err(crate::tasks::PickError::NoMatch) => {
            return Err(ApiError::bad_request(format!(
                "no task-list item in {} matches; `sgw-agent {tasks_cmd} --number {}` lists them",
                task_place(req),
                req.number
            )))
        }
        Err(crate::tasks::PickError::Several(v)) => {
            return Err(ApiError::bad_request(format!(
                "{} items in {} match; narrow it with --under <heading> or --parent <item>, or name one with --id:\n{}",
                v.len(),
                task_place(req),
                crate::tasks::render(&v)
            )))
        }
    };
    let want = !req.uncheck;
    let mark = if want { "[x]" } else { "[ ]" };
    let done = |changed: bool| serde_json::json!({"changed": changed, "item": task.text, "heading": task.heading});
    if task.checked == want {
        return Ok(ApiResponse {
            number: Some(req.number),
            message: Some(format!(
                "already {mark} {} in {}",
                task.text,
                task_place(req)
            )),
            raw: Some(done(false)),
            ..ApiResponse::ok()
        });
    }
    let now = crate::tasks::set(&text, task, want);
    gh.set_task_text(g, req.number, comment, &text, &now)
        .await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!("{mark} {} in {}", task.text, task_place(req))),
        raw: Some(done(true)),
        ..ApiResponse::ok()
    })
}

// ---- Projects ----

async fn project_add_item(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    r: &Resolved,
) -> Result<ApiResponse, ApiError> {
    let item = gh.add_project_item(g, &r.board_id, &req.content_id).await?;
    Ok(ApiResponse {
        item_id: Some(item),
        ..Default::default()
    })
}

async fn project_update_item(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    r: &Resolved,
) -> Result<ApiResponse, ApiError> {
    let value = req.value.clone().unwrap_or(Value::Null);
    gh.update_project_item_field(g, &r.board_id, &req.item_id, &req.field_id, value)
        .await?;
    Ok(ApiResponse::default())
}

/// #890: `project archive` / `project unarchive`.
async fn project_archive(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    r: &Resolved,
    archive: bool,
) -> Result<ApiResponse, ApiError> {
    let item = gh
        .archive_project_item(g, &r.board_id, &req.item_id, archive)
        .await?;
    let done = if archive { "archived" } else { "unarchived" };
    Ok(ApiResponse {
        message: Some(format!("{done} {item}")),
        item_id: Some(item),
        ..ApiResponse::ok()
    })
}

async fn project_list(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    r: &Resolved,
) -> Result<ApiResponse, ApiError> {
    // The gateway refused a page over 100 and folds `--all` from single pages (#344)
    let first = if req.first == 0 {
        20
    } else {
        req.first.min(100)
    };
    let after = (!req.after.trim().is_empty()).then(|| req.after.trim());
    let states = crate::github::ItemStates::parse(&req.archived).map_err(|e| bad(&e))?;
    let raw = gh
        .list_project_items(g, &r.board_id, first, after, states)
        .await?;
    Ok(ApiResponse {
        raw: Some(raw),
        ..Default::default()
    })
}

/// 0.2.7: the board's fields and their option ids, which `project update-item` needs.
async fn project_fields(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    r: &Resolved,
) -> Result<ApiResponse, ApiError> {
    // #827: a page size, now that every page is read; GitHub's most is 100
    let first = if req.first == 0 {
        50
    } else {
        req.first.min(100)
    };
    let raw = gh.list_project_fields(g, &r.board_id, first).await?;
    Ok(ApiResponse {
        raw: Some(raw),
        ..Default::default()
    })
}

/// 0.2.7: search issues and pull requests across the project. The gateway hands over the
/// project's repositories; the query is scoped to them and the results filtered back to them.
async fn search_issues(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    r: &Resolved,
) -> Result<ApiResponse, ApiError> {
    let limit = if req.first == 0 { 20 } else { req.first };
    let from = page_cursor(req, LIST_PAGE)?;
    let hits = gh
        .search_issues(g, &r.repos, &req.query, limit, from)
        .await?;
    // #652: the updated time when the query sorts by it, as `issue list --sort updated`
    let shows_updated = req.query.contains("sort:updated");
    let lines = hits
        .items
        .iter()
        .map(|h| {
            format!(
                "{}#{} [{}] {} ({}{}{}{})",
                h.repository,
                h.number,
                h.state,
                h.title,
                h.kind,
                assignees_part(&h.assignees),
                milestone_part(&h.milestone),
                updated_part(shows_updated, &h.updated_at),
            )
        })
        .collect();
    let last = hits.next.is_none();
    let (mut msg, page) = page_of(lines, "no match in this project".to_string(), hits.next);
    // #827: GitHub's search answers with its first 1000 results and names no page past them.
    // Said, so the end of what it serves is not taken for the end of what matches
    if let Some(total) = hits.total.filter(|t| last && *t > SEARCH_SERVES as u64) {
        msg.push_str(&format!(
            "\n(GitHub's search serves the first {SEARCH_SERVES} of its {total} results; \
             narrow the query for the rest)"
        ));
    }
    Ok(ApiResponse {
        message: Some(msg),
        raw: serde_json::to_value(&hits.items).ok(),
        page: Some(page),
        ..ApiResponse::ok()
    })
}

/// 0.2.9: the labels, assignees and milestones a repository defines, so `issue label` and
/// `issue assign` can use a value that exists instead of guessing at one.
async fn repo_vocabulary(gh: &GitHub, g: &Grant) -> Result<ApiResponse, ApiError> {
    let raw = gh.repo_vocabulary(g).await?;
    let line = |key: &str| {
        // #827: a list that could not be read says so; "(none)" would read as a repository
        // without any, and an agent creates the label it was not shown
        if let Some(e) = raw
            .pointer(&format!("/{key}/error"))
            .and_then(|e| e.as_str())
        {
            return format!("(not read: {e})");
        }
        raw.get(key)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "(none)".to_string())
    };
    Ok(ApiResponse {
        message: Some(format!(
            "labels:     {}\nassignees:  {}\nmilestones: {}",
            line("labels"),
            line("assignees"),
            line("milestones")
        )),
        raw: Some(raw),
        ..ApiResponse::ok()
    })
}

// ---- releases (0.2.6) ----

async fn release_create(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    // Without notes of its own a release would be empty, so ask GitHub to write them.
    let generate = req.generate_notes || req.body.is_empty();
    let rel = gh
        .create_release(
            g,
            &req.tag,
            opt(&req.title),
            opt(&req.body),
            generate,
            req.draft,
            req.prerelease,
        )
        .await?;
    let state = if rel.draft { " (draft)" } else { "" };
    Ok(ApiResponse {
        number: Some(rel.id),
        url: Some(rel.html_url.clone()),
        message: Some(format!("created release {}{}", rel.tag_name, state)),
        raw: serde_json::to_value(&rel).ok(),
        ..Default::default()
    })
}

async fn release_view(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    match gh.get_release_by_tag(g, &req.tag).await? {
        Some(rel) => Ok(ApiResponse {
            number: Some(rel.id),
            url: Some(rel.html_url.clone()),
            message: Some(format!(
                "{}{} {}",
                rel.tag_name,
                if rel.draft { " (draft)" } else { "" },
                rel.html_url
            )),
            raw: serde_json::to_value(&rel).ok(),
            ..Default::default()
        }),
        None => Ok(ApiResponse {
            message: Some(format!("no release for tag {}", req.tag)),
            ..ApiResponse::ok()
        }),
    }
}

async fn release_list(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let limit = if req.first == 0 { 20 } else { req.first };
    let from = page_cursor(req, LIST_PAGE)?;
    let rels = gh.list_releases(g, limit, from).await?;
    let lines = rels
        .items
        .iter()
        .map(|r| {
            format!(
                "{}{}{} {}",
                r.tag_name,
                if r.draft { " [draft]" } else { "" },
                if r.prerelease { " [prerelease]" } else { "" },
                r.html_url
            )
        })
        .collect();
    // Nothing to say for none, as before
    let (msg, page) = page_of(lines, String::new(), rels.next);
    Ok(ApiResponse {
        message: Some(msg),
        raw: serde_json::to_value(&rels.items).ok(),
        page: Some(page),
        ..ApiResponse::ok()
    })
}

/// The release and whether this edit publishes it were settled by the gateway, which looked the
/// release up to decide between `release:create` and `release:publish`.
async fn release_edit(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    r: &Resolved,
) -> Result<ApiResponse, ApiError> {
    let rel = gh
        .update_release(
            g,
            r.release_id,
            r.publishing,
            opt(&req.title),
            opt(&req.body),
            req.set_draft,
            req.set_prerelease,
        )
        .await?;
    Ok(ApiResponse {
        number: Some(rel.id),
        url: Some(rel.html_url.clone()),
        message: Some(format!(
            "{} {}{}",
            if r.publishing { "published" } else { "updated" },
            rel.tag_name,
            if rel.draft { " (draft)" } else { "" }
        )),
        raw: serde_json::to_value(&rel).ok(),
        ..ApiResponse::ok()
    })
}

// ---- CI ----

async fn ci_rerun(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.rerun_ci(g, req.run_id, req.all).await?;
    Ok(ApiResponse {
        message: Some(format!(
            "re-running {} of run {}",
            if req.all {
                "every job"
            } else {
                "the failed jobs"
            },
            req.run_id
        )),
        ..ApiResponse::ok()
    })
}

async fn ci_cancel(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    gh.cancel_ci(g, req.run_id).await?;
    Ok(ApiResponse {
        message: Some(format!("cancelled run {}", req.run_id)),
        ..ApiResponse::ok()
    })
}

async fn ci_runs(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let runs = gh.ci_runs(g, &req.git_ref).await?;
    let raw = serde_json::to_value(&runs).unwrap_or(Value::Null);
    let msg = runs
        .iter()
        .map(|r| {
            let st = if r.conclusion.is_empty() {
                r.status.as_str()
            } else {
                r.conclusion.as_str()
            };
            format!(
                "{} [{}] event={} run_id={} {}",
                r.name, st, r.event, r.id, r.created_at
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(ApiResponse {
        ok: true,
        raw: Some(raw),
        message: Some(if msg.is_empty() {
            format!("no workflow runs for ref {}", req.git_ref)
        } else {
            msg
        }),
        ..Default::default()
    })
}

async fn ci_jobs(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let jobs = if req.run_id != 0 {
        gh.ci_jobs_for_run(g, req.run_id).await?
    } else {
        gh.ci_jobs(g, req.number).await?
    };
    let raw = serde_json::to_value(&jobs).unwrap_or(Value::Null);
    let msg = jobs
        .iter()
        .map(|j| {
            let st = if j.conclusion.is_empty() {
                j.status.as_str()
            } else {
                j.conclusion.as_str()
            };
            format!("{} [{}] job_id={}", j.name, st, j.id)
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok(ApiResponse {
        ok: true,
        raw: Some(raw),
        message: Some(if msg.is_empty() {
            "no CI jobs for this PR".into()
        } else {
            msg
        }),
        ..Default::default()
    })
}

async fn ci_log(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
    deferred: Option<&Deferred>,
) -> Result<ApiResponse, ApiError> {
    let window = if req.window == 0 {
        200
    } else {
        req.window as usize
    };
    let before = req.before.map(|b| b as usize);
    // With no job_id given, pick the PR's failing job automatically (or the last job if none failed)
    let (job_id, name, concl) = if req.job_id != 0 {
        (req.job_id, String::new(), String::new())
    } else {
        if req.number == 0 && req.run_id == 0 {
            return Err(bad("number, run_id or job_id is required"));
        }
        let jobs = if req.run_id != 0 {
            gh.ci_jobs_for_run(g, req.run_id).await?
        } else {
            gh.ci_jobs(g, req.number).await?
        };
        let pick = jobs
            .iter()
            .find(|j| j.conclusion == "failure")
            .or_else(|| jobs.last())
            .ok_or_else(|| bad("no CI jobs for this PR"))?;
        (pick.id, pick.name.clone(), pick.conclusion.clone())
    };
    match gh
        .ci_job_log(g, job_id, &name, &concl, window, before)
        .await
    {
        Ok(page) => Ok(ci_log_response(&page)),
        Err(GhError::Elsewhere(url)) => match deferred {
            Some(d) => Err(d.leave(Fetch {
                url,
                then: Continuation::CiLog {
                    job_id,
                    job_name: name,
                    conclusion: concl,
                    window,
                    before,
                },
            })),
            None => Err(GhError::Elsewhere(url).into()),
        },
        Err(e) => Err(e.into()),
    }
}

fn ci_log_response(page: &CiLogPage) -> ApiResponse {
    ApiResponse {
        ok: true,
        raw: Some(serde_json::to_value(page).unwrap_or(Value::Null)),
        ..Default::default()
    }
}

// ---- Dependabot alerts (0.2.28, #132) ----

/// GitHub's own list; a dismissal without one of these is refused by the API too, but the
/// message here names them.
const DISMISS_REASONS: &[&str] = &[
    "fix_started",
    "inaccurate",
    "no_bandwidth",
    "not_used",
    "tolerable_risk",
];
/// GitHub's limit on `dismissed_comment`
const DISMISS_COMMENT_MAX: usize = 280;

fn alert_line(a: &SecurityAlert) -> String {
    let mut line = format!(
        "#{} [{}] {}/{} {}",
        a.number, a.severity, a.ecosystem, a.package, a.manifest_path
    );
    if !a.scope.is_empty() {
        line.push_str(&format!(" ({})", a.scope));
    }
    line.push(' ');
    line.push_str(&a.ghsa_id);
    if let Some(cve) = &a.cve_id {
        line.push_str(&format!(" {cve}"));
    }
    match &a.fixed_in {
        Some(v) => line.push_str(&format!(" fixed in {v}")),
        None => line.push_str(" no fix yet"),
    }
    if a.state != "open" {
        line.push_str(&format!(" [{}", a.state));
        if let Some(r) = &a.dismissed_reason {
            line.push_str(&format!(": {r}"));
        }
        line.push(']');
    }
    line.push_str(" — ");
    line.push_str(&a.summary);
    line
}

async fn security_alerts(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    let state = state_or_open(&req.state);
    // #827: Dependabot's own cursor, as the previous page printed it
    let after = req.after.trim();
    let after = if after.is_empty() {
        None
    } else {
        Some(paging::parse_param(after).ok_or_else(|| {
            bad("--after takes the cursor a previous page of alerts printed, unchanged")
        })?)
    };
    let alerts = gh.security_alerts(g, state, after.as_deref()).await?;
    let raw = serde_json::to_value(&alerts.items).unwrap_or(Value::Null);
    let (msg, page) = page_of(
        alerts.items.iter().map(alert_line).collect(),
        format!("no {state} Dependabot alerts in {}", req.repo),
        alerts.next,
    );
    Ok(ApiResponse {
        ok: true,
        raw: Some(raw),
        message: Some(msg),
        page: Some(page),
        ..Default::default()
    })
}

async fn security_alert(gh: &GitHub, g: &Grant, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let a = gh.security_alert(g, req.number).await?;
    let mut msg = alert_line(&a);
    if let Some(u) = &a.url {
        msg.push('\n');
        msg.push_str(u);
    }
    Ok(ApiResponse {
        ok: true,
        number: Some(a.number),
        url: a.url.clone(),
        raw: Some(serde_json::to_value(&a).unwrap_or(Value::Null)),
        message: Some(msg),
        ..Default::default()
    })
}

async fn security_dismiss(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    if !DISMISS_REASONS.contains(&req.reason.as_str()) {
        return Err(bad(
            "reason is one of fix_started / inaccurate / no_bandwidth / not_used / tolerable_risk",
        ));
    }
    if req.body.chars().count() > DISMISS_COMMENT_MAX {
        return Err(bad("comment is at most 280 characters"));
    }
    gh.security_alert_dismiss(g, req.number, &req.reason, &req.body)
        .await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!("dismissed alert #{} ({})", req.number, req.reason)),
        ..ApiResponse::ok()
    })
}

async fn security_reopen(
    gh: &GitHub,
    g: &Grant,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    gh.security_alert_reopen(g, req.number).await?;
    Ok(ApiResponse {
        number: Some(req.number),
        message: Some(format!("reopened alert #{}", req.number)),
        ..ApiResponse::ok()
    })
}

#[cfg(test)]
mod comment_rendering {
    use crate::github::CommentItem;

    fn item(kind: &str, author: &str, body: &str) -> CommentItem {
        CommentItem {
            kind: kind.into(),
            author: author.into(),
            created_at: "2026-09-24T10:00:00Z".into(),
            body: body.into(),
            state: None,
            path: None,
            line: None,
            in_reply_to_id: None,
            id: None,
            review_id: None,
            thread_id: None,
            resolved: None,
        }
    }
    fn review(author: &str, state: &str, body: &str, rid: u64) -> CommentItem {
        CommentItem {
            state: Some(state.into()),
            review_id: Some(rid),
            ..item("review", author, body)
        }
    }
    fn inline(
        author: &str,
        path: &str,
        line: u64,
        body: &str,
        id: u64,
        rid: Option<u64>,
    ) -> CommentItem {
        CommentItem {
            path: Some(path.into()),
            line: Some(line),
            id: Some(id),
            review_id: rid,
            ..item("inline", author, body)
        }
    }

    /// #165: one submission reads as one thing, whoever else reviewed in the same second.
    #[test]
    fn line_comments_sit_under_the_review_they_came_with() {
        let items = vec![
            item("comment", "alice", "looks fine"),
            review("bob", "CHANGES_REQUESTED", "two things", 1),
            inline("bob", "pack.rs", 142, "why is this safe?", 2451, Some(1)),
            review("carol", "APPROVED", "lgtm", 2),
            inline("carol", "policy.rs", 88, "nice", 2452, Some(2)),
        ];
        let out = super::comment_lines(&items);
        let bob = out.find("review CHANGES_REQUESTED").unwrap();
        let carol = out.find("review APPROVED").unwrap();
        let q = out.find("why is this safe?").unwrap();
        let n = out.find("nice").unwrap();
        assert!(
            bob < q && q < carol,
            "bob's comment must sit inside bob's review:\n{out}"
        );
        assert!(
            carol < n,
            "carol's comment must sit inside carol's review:\n{out}"
        );
        assert!(
            out.contains("      why is this safe?"),
            "nested deeper than its review:\n{out}"
        );
    }

    /// The id is what says "you can answer this", so it appears only where a reply is possible.
    #[test]
    fn only_the_lines_that_can_be_replied_to_carry_an_id() {
        let items = vec![
            item("comment", "alice", "looks fine"),
            review("bob", "COMMENTED", "a note", 1),
            inline("bob", "pack.rs", 142, "why?", 2451, Some(1)),
        ];
        let out = super::comment_lines(&items);
        assert!(out.contains("pack.rs:142  #2451"), "{out}");
        let conversation = out.lines().find(|l| l.contains("[comment]")).unwrap();
        assert!(
            !conversation.contains('#'),
            "a conversation comment needs no id: {conversation}"
        );
    }

    /// A COMMENTED review with no body is only an envelope; with nothing in it, it says nothing.
    #[test]
    fn an_empty_envelope_is_dropped_but_a_full_one_is_not() {
        let empty = vec![CommentItem {
            ..review("bob", "COMMENTED", "", 1)
        }];
        let mut e = empty.clone();
        e[0].kind = "review_envelope".into();
        assert_eq!(
            super::comment_lines(&e),
            "",
            "an envelope with no comments must not print"
        );

        let mut full = e.clone();
        full.push(inline("bob", "pack.rs", 1, "here", 99, Some(1)));
        let out = super::comment_lines(&full);
        assert!(
            out.contains("pack.rs:1  #99"),
            "its comments must still show:\n{out}"
        );
    }

    /// 0.2.59: `pr resolve` takes a thread id, and this is the only place one is shown. It is
    /// printed once per conversation — a node id is long and every reply in a thread repeats it —
    /// and on the first comment of the thread that is rendered rather than on the thread's root,
    /// because a limit can leave the root out while a reply is still on the page.
    #[test]
    fn a_thread_id_is_printed_once_per_conversation_with_its_state() {
        let threaded = |mut c: CommentItem, tid: &str, done: bool| {
            c.thread_id = Some(tid.into());
            c.resolved = Some(done);
            c
        };
        let items = vec![
            threaded(
                inline("bob", "pack.rs", 7, "why?", 42, None),
                "PRRT_a",
                false,
            ),
            threaded(
                inline("bob", "pack.rs", 7, "and also", 43, None),
                "PRRT_a",
                false,
            ),
            threaded(
                inline("carol", "policy.rs", 9, "settled", 44, None),
                "PRRT_b",
                true,
            ),
            // No thread at all: the join found nothing, and the line still prints as before.
            inline("dave", "main.rs", 1, "orphan", 45, None),
        ];
        let out = super::comment_lines(&items);
        assert!(
            out.contains("pack.rs:7  #42  thread PRRT_a"),
            "the first comment of a conversation carries its id:\n{out}"
        );
        assert_eq!(
            out.matches("PRRT_a").count(),
            1,
            "a thread id is not repeated on every reply:\n{out}"
        );
        assert!(
            out.contains("policy.rs:9  #44  thread PRRT_b (resolved)"),
            "a settled conversation says so:\n{out}"
        );
        assert!(
            !out.contains("PRRT_a (resolved)"),
            "an open one is left unmarked:\n{out}"
        );
        assert!(
            out.contains("main.rs:1  #45\n"),
            "a comment with no thread prints as it always did:\n{out}"
        );
    }

    /// A reply posted on its own belongs to no review, and still has to appear.
    #[test]
    fn an_inline_comment_with_no_review_is_not_lost() {
        let items = vec![inline("bob", "pack.rs", 7, "standalone", 42, None)];
        let out = super::comment_lines(&items);
        assert!(out.contains("pack.rs:7  #42"), "{out}");
        assert!(out.contains("standalone"), "{out}");
    }
}

#[cfg(test)]
mod boundary {
    use std::sync::Arc;

    use url::Url;

    use super::GitHubRelay;
    use crate::audit::Audit;
    use crate::forge::{ForgeRelay, Grant, Query, Resolved};
    use crate::github::upstream_token::UpstreamTokenStore;
    use crate::github::GitHub;
    use crate::policy::{Action, Mode, Project, Resource};

    /// A relay whose upstream does not resolve and whose token store is empty: anything that gets
    /// past the grant checks fails on the token, so a 403 here is the check, not the network.
    fn relay() -> GitHubRelay {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(UpstreamTokenStore::in_memory(
            "upstream.invalid",
            &dir.path().join("t"),
        ));
        std::mem::forget(dir);
        GitHubRelay::new(Arc::new(GitHub::new(
            Url::parse("https://upstream.invalid/api/v3").unwrap(),
            Url::parse("https://upstream.invalid/api/graphql").unwrap(),
            reqwest::Client::new(),
            store,
            Arc::new(Audit::disabled()),
        )))
    }

    #[tokio::test]
    async fn an_operation_without_a_grant_is_refused() {
        let e = relay()
            .call("/pr/close", &[], &Default::default(), &Resolved::default())
            .await
            .unwrap_err();
        assert_eq!(e.status, hyper::StatusCode::FORBIDDEN, "{}", e.message);
    }

    #[tokio::test]
    async fn a_repository_question_without_a_grant_is_refused() {
        let e = relay()
            .query(&Query::DefaultBranch, None)
            .await
            .unwrap_err();
        assert_eq!(e.status, hyper::StatusCode::FORBIDDEN, "{}", e.message);
    }

    /// The git path's reads take the push's own grant; an API grant for the same repository —
    /// even one as broad as `pr:merge` — does not stand in for it.
    #[tokio::test]
    async fn an_api_grant_does_not_answer_for_the_git_path() {
        let p = Project::new("case-a")
            .with_repo("Org/Repo", Mode::ReadWrite, &[])
            .grant("pr:merge");
        let auth = p
            .authorize("Org/Repo", Resource::Pr, Action::Merge)
            .unwrap();
        let g = Grant::for_test(&auth);
        for q in [
            Query::DefaultBranch,
            Query::CommitExists {
                sha: "a".repeat(40),
            },
            Query::IsAncestor {
                base: "a".repeat(40),
                head: "b".repeat(40),
            },
        ] {
            let e = relay().query(&q, Some(&g)).await.unwrap_err();
            assert_eq!(
                e.status,
                hyper::StatusCode::FORBIDDEN,
                "{q:?}: {}",
                e.message
            );
        }
    }

    /// A grant for one action does not drive another: the relay checks the kind it was handed.
    #[tokio::test]
    async fn a_grant_for_one_operation_does_not_drive_another() {
        let p = Project::new("case-a")
            .with_repo("Org/Repo", Mode::ReadWrite, &[])
            .grant("pr:read");
        let auth = p.authorize("Org/Repo", Resource::Pr, Action::Read).unwrap();
        let req = crate::api::types::ApiRequest {
            number: 1,
            ..Default::default()
        };
        let e = relay()
            .call(
                "/pr/merge",
                &[Grant::for_test(&auth)],
                &req,
                &Resolved::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(e.status, hyper::StatusCode::FORBIDDEN, "{}", e.message);
    }

    /// #553: the relay merges only the pull request the gateway checked. Without it (a gateway
    /// older than this relay), or with one for another number, nothing is merged; a token-store
    /// error here would mean the call got as far as the upstream.
    #[tokio::test]
    async fn a_merge_without_the_checked_pull_request_is_refused() {
        let p = Project::new("case-a")
            .with_repo("Org/Repo", Mode::ReadWrite, &[])
            .grant("pr:merge");
        let auth = p
            .authorize("Org/Repo", Resource::Pr, Action::Merge)
            .unwrap();
        let req = crate::api::types::ApiRequest {
            number: 7,
            ..Default::default()
        };
        let checked = |number: u64, sha: &str| Resolved {
            merge_target: Some(crate::github::MergeTarget {
                number,
                base: "main".into(),
                head: "sekimore/x".into(),
                head_repo: "Org/Repo".into(),
                head_sha: sha.into(),
            }),
            ..Resolved::default()
        };
        for resolved in [Resolved::default(), checked(8, "c0ffee"), checked(7, "")] {
            let e = relay()
                .call("/pr/merge", &[Grant::for_test(&auth)], &req, &resolved)
                .await
                .unwrap_err();
            assert_eq!(e.status, hyper::StatusCode::BAD_GATEWAY, "{resolved:?}");
            assert!(e.message.contains("not merging"), "{}", e.message);
        }
    }
}
