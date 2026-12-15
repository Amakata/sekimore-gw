//! Upstream (github.com / GHES) API client.
//!
//! The key point: **every method requires a `&Grant`**, which only the gateway makes, out of the
//! policy's own proof (`crate::forge`), so code that reaches upstream without passing a policy check
//! will not compile. For GraphQL (Projects v2) the relay builds the query itself, so agents never write GraphQL.
//!
//! ```compile_fail
//! # use sekimore_relay::github::GitHub;
//! # async fn f(gh: &GitHub) {
//! // You cannot call this with just a repository name, bypassing the policy check.
//! let _ = gh.create_pull_request("Attacker/evil", "x", "main", "t", "").await;
//! # }
//! ```

pub mod device_flow;
pub mod http;
pub mod paging;
pub mod redirect;
pub mod upstream_token;

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::audit::{Actor, Audit};
use crate::forge::Grant;
use crate::paths;
use crate::policy::{Action, Denied, Resource};
use http::{read_capped, read_limited, truncate};
use paging::{Budget, PageCursor};
use upstream_token::{TokenError, UpstreamTokenStore};

pub const API_VERSION: &str = "2022-11-28";
/// The largest JSON answer read from the upstream unless the operator says otherwise
/// (`relay.limits.upstream_body_max_bytes`, `GitHub::with_response_cap`), and its default
/// there. An answer past it is an error ([`GhError::TooLarge`]), never parsed cut short.
pub const RESPONSE_CAP: usize = 8 << 20;
/// CI logs are large. The relay truncates them to the tail before returning, but caps the fetch at 16 MiB.
pub const CI_LOG_CAP: usize = 16 << 20;
/// #173: how many files of a pull request are asked for at once. Every file's patch comes with it
/// whether or not it is wanted, and `rest` refuses an answer past `RESPONSE_CAP`, which the
/// operator may set lower, so the page is kept well inside it rather than GitHub's 100.
pub const PR_FILES_PER_PAGE: u32 = 30;
/// #173: how many such pages one `pr files` page reads: 300 files. #827: a pull request with
/// more goes on with `--after`; `pr diff --path` looks through all of them ([`paging::DIFF_PAGES`]).
const PR_FILES_PAGES: u32 = 10;
/// #173: the most diff lines one `pr diff` page returns, matching the cap on a CI log page.
const PR_DIFF_MAX_LINES: usize = 2000;

/// The most comments one page of a comment listing holds: GitHub's own maximum for a REST page.
const COMMENTS_PER_PAGE: u32 = 100;
/// #778: how many such pages a comment read walks for each source. A pull request with more
/// than a hundred line comments is an ordinary long review, and a comment the relay never read
/// is one the agent cannot answer — `pr reply` takes the id that `pr comments` prints. The walk
/// ends as soon as the caller's `--limit` is filled or a page comes back short, so a short
/// conversation still costs one request per source.
const COMMENTS_PAGES: u32 = 10;
/// #778: the most comments a read returns from each source, and so the ceiling on `--limit`.
pub const COMMENTS_MAX: u32 = COMMENTS_PER_PAGE * COMMENTS_PAGES;

/// #778: what a comment read of a pull request found.
#[derive(Debug, Default)]
pub struct CommentsRead {
    /// Oldest first, across the three sources
    pub items: Vec<CommentItem>,
    /// A source held more than the window took
    pub more: bool,
    /// A line comment is shown without a thread id, and the review conversations ran past the
    /// walk: its conversation may be one the relay did not read
    pub threads_cut: bool,
}

/// #778: which end of a discussion a comment read takes, and how many from each source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommentWindow {
    /// The oldest n: `--limit`, and what a read did before there was a choice
    Oldest(u32),
    /// The newest n: `--last`, where the comments still to be answered usually are
    Newest(u32),
    /// #827: n from the oldest, after skipping the first `offset` of them: `--offset`, which
    /// reaches the middle of a discussion longer than both ends together
    Skip { offset: u32, count: u32 },
}

/// #890: which items of a board `project list` reads, by their archived state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ItemStates {
    /// The items on the board: what GitHub lists when not asked otherwise
    #[default]
    Live,
    /// `--archived`: the archived items only
    Archived,
    /// `--include-archived`: both, in one listing with one cursor
    Both,
}

impl ItemStates {
    /// The request's `archived`: empty, `only` or `include`. Anything else is refused, rather
    /// than read as the live board.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "" => Ok(Self::Live),
            "only" => Ok(Self::Archived),
            "include" => Ok(Self::Both),
            other => Err(format!("archived takes only or include, not {other:?}")),
        }
    }

    /// The `archivedStates` argument of `ProjectV2.items`; None for the live board, which is
    /// GitHub's default and is asked without the argument.
    fn archived_states(self) -> Option<&'static [&'static str]> {
        match self {
            Self::Live => None,
            Self::Archived => Some(&["ARCHIVED"]),
            Self::Both => Some(&["ARCHIVED", "NOT_ARCHIVED"]),
        }
    }
}

/// The query of one page of a board's items: see [`GitHub::list_project_items`].
const PROJECT_ITEMS_QUERY: &str = r#"
query($project:ID!,$first:Int!,$after:String,$fields:Int!){
  node(id:$project){ ... on ProjectV2 { title
    items(first:$first,after:$after){ totalCount pageInfo{ hasNextPage endCursor } nodes{
      id type updatedAt
      content{
        ... on Issue       { number title repository{ nameWithOwner } issueState: state updatedAt
                             assignees(first:100){ nodes{ login } } milestone{ title } labels(first:100){ nodes{ name } } }
        ... on PullRequest { number title repository{ nameWithOwner } prState: state updatedAt
                             assignees(first:100){ nodes{ login } } milestone{ title } labels(first:100){ nodes{ name } } }
        ... on DraftIssue  { draftTitle: title updatedAt assignees(first:100){ nodes{ login } } }
      }
      fieldValues(first:$fields){ nodes{
        __typename
        ... on ProjectV2ItemFieldSingleSelectValue { name   field{ ... on ProjectV2FieldCommon { name } } }
        ... on ProjectV2ItemFieldTextValue         { text   field{ ... on ProjectV2FieldCommon { name } } }
        ... on ProjectV2ItemFieldNumberValue       { number field{ ... on ProjectV2FieldCommon { name } } }
        ... on ProjectV2ItemFieldDateValue         { date   field{ ... on ProjectV2FieldCommon { name } } }
        ... on ProjectV2ItemFieldIterationValue    { title startDate duration field{ ... on ProjectV2FieldCommon { name } } }
      } }
    } }
  } }
}"#;

/// #890: the board's item query, asking for the items `$archived` names and whether each is
/// archived. Built from the live query so the two cannot drift apart; each piece is checked to
/// have landed, since a `replacen` that finds nothing would send the live query unnoticed.
fn archived_items_query(live: &str) -> String {
    let mut q = live.to_string();
    for (from, to) in [
        (
            "$fields:Int!)",
            "$fields:Int!,$archived:[ProjectV2ItemArchivedState!])",
        ),
        (
            "items(first:$first,after:$after)",
            "items(first:$first,after:$after,archivedStates:$archived)",
        ),
        ("id type updatedAt\n", "id type updatedAt isArchived\n"),
    ] {
        let next = q.replacen(from, to, 1);
        debug_assert_ne!(next, q, "{from:?} is not in the board's item query");
        q = next;
    }
    q
}

/// 0.2.59: review conversations read per `reviewThreads` query. GitHub's own maximum for the
/// connection, and not derived from a caller's comment limit: the two count different things.
const THREADS_PER_PAGE: u32 = 100;
/// 0.2.59: how many such pages `pr comments` walks to join thread ids onto its line comments.
/// It costs nothing in the usual case: the walk ends as soon as a page says there is no next
/// one, so a pull request whose conversations fit on one page is still one request.
///
/// #827: a budget of one request, with the clock of [`paging::Budget`], not a count of the
/// conversations: `pr resolve` asks the thread itself which pull request it is on and walks
/// nothing, and a comment shown without its thread id says so.
const THREADS_PAGES: u32 = paging::WALK_PAGES;

#[derive(Debug)]
pub enum GhError {
    Denied(Denied),
    Token(TokenError),
    Http(reqwest::Error),
    Status {
        method: String,
        path: String,
        status: u16,
        body: String,
    },
    Parse(String),
    /// #730: the upstream's answer went past the response cap. Cut short it is not JSON, so it is
    /// not parsed; the reader is told which cap and what to do instead
    TooLarge {
        method: String,
        path: String,
        cap: usize,
        /// A listing, which `--limit` makes smaller ([`GhError::in_list`])
        list: bool,
    },
    Graphql(String),
    /// 0.2.34 (#172): the upstream would have allowed it and the relay would not. Its own variant
    /// so the audit can tell "we refused" apart from "GitHub refused"
    Refused(String),
    /// #485: the upstream answered with a redirect off its API host, and this client has no
    /// [`redirect::Fetcher`] to follow it with — a sidecar's, which has no egress. The caller
    /// hands the URL to the gateway, which does.
    Elsewhere(Url),
    /// #827: a listing the relay reads to the end ran past what one request may spend on it
    /// ([`paging::Budget`]). An error rather than the part that was read: a part passed off as
    /// the whole is the wrong answer
    Unfinished(String),
    /// #485: the fetch of an answer on another host failed in transport. `at` is `host[:port]`
    /// and the path; `error` has had its URL dropped, because the query on a storage host is a
    /// signature and reqwest prints the URL in full
    Offsite {
        at: String,
        error: reqwest::Error,
    },
}

impl fmt::Display for GhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GhError::Denied(d) => write!(f, "{d}"),
            GhError::Token(e) => write!(f, "{e}"),
            // #206: reqwest prints only its own layer, so a `HandshakeFailure` from the upstream
            // proxy arrived as "error sending request for url (…)" and said nothing. Walk the
            // chain, and when the alert is in there say what the proxy must offer.
            GhError::Http(e) => write!(f, "upstream request failed: {e}{}", handshake_hint(e)),
            // #479: every call carries the relay's own token, so a 401 is that token refused.
            // GitHub's own words stay; the agent cannot log in, so say who can
            GhError::Status {
                method,
                path,
                status: 401,
                body,
            } => write!(
                f,
                "{method} {path}: HTTP 401 ({}). {TOKEN_REJECTED}",
                upstream_message(body)
            ),
            GhError::Status {
                method,
                path,
                status,
                body,
            } => write!(f, "{method} {path}: HTTP {status} ({body})"),
            GhError::Parse(m) => write!(f, "parse upstream response: {m}"),
            GhError::TooLarge {
                method,
                path,
                cap,
                list,
            } => write!(
                f,
                "the answer from GitHub to {method} {path} is larger than \
                 relay.limits.upstream_body_max_bytes ({cap} bytes), which the operator sets in \
                 the gateway's config.yml{}",
                if *list {
                    "; ask for fewer with --limit"
                } else {
                    ""
                }
            ),
            GhError::Graphql(m) => write!(f, "graphql: {m}"),
            GhError::Refused(m) => write!(f, "{m}"),
            GhError::Unfinished(m) => write!(f, "{m}"),
            // The query is left out: on a storage host it is a signature
            GhError::Elsewhere(u) => write!(
                f,
                "the upstream sent this request on to {}, and this relay has no way to follow it",
                u.host_str().unwrap_or("another host")
            ),
            GhError::Offsite { at, error } => write!(
                f,
                "fetching {at} failed: {}{}",
                error_chain(error),
                handshake_hint(error)
            ),
        }
    }
}

impl std::error::Error for GhError {}

/// #479: what follows an upstream 401 wherever it is shown. `sgw verify` looks for it in the
/// agent's output, so it is one string, not prose repeated at each site. It must not contain
/// what the agent CLI takes for its own token's rejection (`is_token_error`).
pub const TOKEN_REJECTED: &str = "The upstream rejected the relay's own API token (expired or \
     revoked); the agent cannot renew it. Ask a human to run: sgw login";

impl GhError {
    /// #479: the upstream refused the relay's token. Every request the client makes carries it,
    /// so a 401 is about that token and nothing else.
    pub fn rejects_token(&self) -> bool {
        matches!(self, GhError::Status { status: 401, .. })
    }

    /// #730: an answer too large for a listing, where `--limit` is the agent's own way out.
    pub fn in_list(self) -> Self {
        match self {
            GhError::TooLarge {
                method, path, cap, ..
            } => GhError::TooLarge {
                method,
                path,
                cap,
                list: true,
            },
            e => e,
        }
    }
}

/// The `message` of a GitHub error body (`{"message": "Bad credentials", …}`), or the body with
/// its whitespace folded. GitHub pretty-prints some answers, and the line breaks left a reader
/// who sees only the last line with `}`.
fn upstream_message(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| body.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The `HandshakeFailure` hint for a reqwest error, or the empty string (#205, #206).
///
/// `Display` on a reqwest error shows one layer; the alert rustls raised is further down the
/// `source()` chain, so the whole chain is flattened before it is matched on.
fn handshake_hint(e: &reqwest::Error) -> &'static str {
    hint_for_chain(&error_chain(e))
}

/// Every layer of an error's `source()` chain, joined — what `Display` alone does not show.
fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        out.push_str(": ");
        out.push_str(&s.to_string());
        src = s.source();
    }
    out
}

fn hint_for_chain(chain: &str) -> &'static str {
    if crate::netutil::is_handshake_failure(chain) {
        crate::netutil::HANDSHAKE_HINT
    } else {
        ""
    }
}

impl From<Denied> for GhError {
    fn from(d: Denied) -> Self {
        GhError::Denied(d)
    }
}
impl From<TokenError> for GhError {
    fn from(e: TokenError) -> Self {
        GhError::Token(e)
    }
}
impl From<reqwest::Error> for GhError {
    fn from(e: reqwest::Error) -> Self {
        GhError::Http(e)
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PrResult {
    pub number: u64,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub node_id: String,
}

/// 0.2.9: what a merge did, so the caller can report it and know whether the branch went with it.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct MergeResult {
    pub merged: bool,
    pub sha: String,
    pub branch_deleted: bool,
    /// The head branch, as the upstream named it (never as the caller named it)
    pub branch: String,
}

/// #553: a pull request as `pr merge` checks it, from the upstream and never from the caller.
///
/// It crosses the sidecar socket twice: as the answer to `Query::MergeTarget`, and back in
/// `Resolved::merge_target` once the gateway has checked it. A field the other side leaves out
/// reads as empty: an empty head commit is not merged, and an empty head repository is a fork.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MergeTarget {
    pub number: u64,
    pub base: String,
    /// The head branch's name, in `head_repo`
    pub head: String,
    /// `Org/Repo` the head branch lives in; empty when the upstream no longer has it (a deleted fork)
    pub head_repo: String,
    pub head_sha: String,
}

/// 0.2.6: a GitHub release.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReleaseResult {
    #[serde(default)]
    pub id: u64,
    pub tag_name: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub published_at: Option<String>,
}

/// 0.2.7: one hit from a search. `repository` is `Org/Repo`, which is what scopes it to the project.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SearchHit {
    pub number: u64,
    pub title: String,
    pub state: String,
    /// "issue" or "pr" — the search API mixes both and the caller needs to tell them apart
    pub kind: String,
    pub repository: String,
    pub author: String,
    pub html_url: String,
    pub updated_at: String,
    /// #652: who has it and which milestone it is planned for, as on `IssueBrief`
    pub assignees: Vec<String>,
    pub milestone: Option<String>,
}

/// A single CI check on a PR (a check-run or commit status, normalized to one shape).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CheckItem {
    pub name: String,
    /// success / failure / pending / neutral / skipped / … (GitHub's conclusion / state, verbatim)
    pub state: String,
    pub source: String, // "check-run" | "status"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// A PR and the rollup of its checks.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PrStatus {
    pub number: u64,
    pub head_sha: String,
    pub state: String, // open / closed
    pub merged: bool,
    pub mergeable: Option<bool>,
    pub checks: Vec<CheckItem>,
    /// Rollup over all checks: success / failure / pending / none
    pub rollup: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct IssueResult {
    pub number: u64,
    /// #826: the issue's REST id, which linking a sub-issue takes rather than its number
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub node_id: String,
}

/// 0.2.8: the full view of a pull request (`pr view`).
///
/// `pull_request_status` fetches the same object but keeps only what a CI rollup needs, so this is
/// a separate read rather than a widening of that one.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PrView {
    pub number: u64,
    /// The GraphQL node id. `project add-item` takes one, and nothing else hands it out:
    /// without this, an item can only join a board in the same breath as being created.
    pub node_id: String,
    pub title: String,
    pub body: String,
    pub state: String, // open / closed
    pub draft: bool,
    pub merged: bool,
    pub head: String,
    pub base: String,
    pub author: String,
    pub html_url: String,
    pub comments: u64,
    pub review_comments: u64,
    pub changed_files: u64,
    pub additions: u64,
    pub deletions: u64,
}

/// 0.2.8: the full view of an issue (`issue view`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IssueView {
    pub number: u64,
    /// The GraphQL node id — see `PrView::node_id`.
    pub node_id: String,
    pub title: String,
    pub body: String,
    pub state: String,
    pub author: String,
    pub labels: Vec<String>,
    pub assignees: Vec<String>,
    pub html_url: String,
    pub comments: u64,
    /// GitHub serves pull requests from the issues endpoint too. True when this one is really a PR.
    pub is_pull_request: bool,
    /// #826: the issue this one is a sub-issue of, from `parent_issue_url`. Absent when it has
    /// none, and on a server that does not know sub-issues
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<IssueRef>,
    /// #826: the parent is in a repository outside the project, so which one is not said
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub parent_outside_project: bool,
    /// #826: how many sub-issues it has and how many are closed (`sub_issues_summary`). Absent
    /// when it has none
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_issues: Option<SubIssuesSummary>,
}

/// #826: an issue named by its repository and number.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IssueRef {
    pub repository: String,
    pub number: u64,
}

/// #826: GitHub's `sub_issues_summary` on an issue.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubIssuesSummary {
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub completed: u64,
    #[serde(default)]
    pub percent_completed: u64,
}

/// #826: what a link needs to know of the issue that becomes a sub-issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubIssueTarget {
    /// The REST id, which the link takes rather than the number
    pub id: u64,
    pub is_pull_request: bool,
    /// The parent it has now, from `parent_issue_url`
    pub parent: Option<IssueRef>,
}

/// #826: what a server without sub-issues is told as.
pub const SUB_ISSUES_UNSUPPORTED: &str = "this server does not support sub-issues (a GitHub \
     Enterprise Server from before sub-issues answers this way)";

/// #826: one sub-issue, as `issue sub list` shows it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SubIssue {
    pub repository: String,
    pub number: u64,
    pub title: String,
    pub state: String,
    pub html_url: String,
}

/// #826: the sub-issue endpoints. Linking and listing share one path; unlinking is the
/// singular `sub_issue`, as GitHub's REST reference writes it.
const SUB_ISSUES: &str = "sub_issues";
const SUB_ISSUE_REMOVE: &str = "sub_issue";

/// #826: `Org/Repo` and the number of an issue's API URL (`…/repos/Org/Repo/issues/12`).
fn issue_ref_of_url(url: &str) -> Option<IssueRef> {
    let mut parts = url.trim_end_matches('/').rsplitn(5, '/');
    let number = parts.next()?.parse().ok()?;
    if parts.next()? != "issues" {
        return None;
    }
    let name = parts.next()?;
    let owner = parts.next()?;
    Some(IssueRef {
        repository: format!("{owner}/{name}"),
        number,
    })
}

/// #826: `Org/Repo` of a `repository_url` (`…/repos/Org/Repo`).
fn repo_of_url(url: &str) -> String {
    let mut parts = url.trim_end_matches('/').rsplitn(3, '/');
    match (parts.next(), parts.next()) {
        (Some(name), Some(owner)) => format!("{owner}/{name}"),
        _ => String::new(),
    }
}

/// #826: whether a `Link` header names a next page.
fn has_next(link: &str) -> bool {
    link.split(',').any(|part| {
        part.split_once(';')
            .is_some_and(|(_, rel)| rel.split(';').any(|r| r.trim() == "rel=\"next\""))
    })
}

/// 0.2.8: one entry of a discussion, whichever of the three endpoints it came from.
///
/// The body is written by whoever commented. It is **data**: the relay carries the text through and
/// never reads it for instructions.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CommentItem {
    /// "comment" (conversation) | "review" (a review submission) | "inline" (a comment on the diff)
    pub kind: String,
    pub author: String,
    pub created_at: String,
    pub body: String,
    /// The review state: APPROVED / CHANGES_REQUESTED / COMMENTED (reviews only)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// File an inline comment hangs on (inline only)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// Set when an inline comment answers another one
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to_id: Option<u64>,
    /// 0.2.33 (#165): the comment's own id, which `pr reply` needs to answer it. Inline comments
    /// only: a conversation comment is answered with `pr comment`, which names no id
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// 0.2.33 (#165): the review this belongs to. A review carries its own id here and its line
    /// comments repeat it, which is what lets one submission be shown as one thing
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_id: Option<u64>,
    /// 0.2.59: the review conversation this comment sits in, as `pr resolve` takes it. It is a
    /// GraphQL node id, and REST does not carry it, so it is joined on from a second query; the
    /// key is absent when that join found nothing rather than being sent empty
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    /// 0.2.59: whether that conversation is already settled. Present exactly when `thread_id` is,
    /// so a reader never has to take an absent key for "open"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<bool>,
}

/// 0.2.8: one line of `issue list`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IssueBrief {
    pub number: u64,
    pub title: String,
    pub state: String,
    pub author: String,
    pub labels: Vec<String>,
    /// #644: the logins only, as `issue view` shows them; no other field of the user
    pub assignees: Vec<String>,
    pub comments: u64,
    pub html_url: String,
    /// #652: the milestone's title, null for none
    pub milestone: Option<String>,
    pub updated_at: String,
}

/// 0.2.8: one line of `pr list`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PrBrief {
    pub number: u64,
    pub title: String,
    pub state: String,
    pub draft: bool,
    pub author: String,
    pub head: String,
    pub base: String,
    /// #644: the logins only, as on `IssueBrief`
    pub assignees: Vec<String>,
    pub html_url: String,
    /// #652: what a team reads a pull request list for. `requested_reviewers` is whom it waits
    /// on — logins, and a team as `@slug` — a different question from who has taken it
    pub labels: Vec<String>,
    pub milestone: Option<String>,
    pub requested_reviewers: Vec<String>,
    /// `approved`, `changes_requested` or `none` (no decision yet, or none required)
    pub review_decision: Option<String>,
    pub updated_at: String,
}

/// #652: one milestone, for `milestone list` and for finding one by title.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Milestone {
    pub number: u64,
    pub title: String,
    pub state: String,
    pub due_on: Option<String>,
    pub open_issues: u64,
    pub closed_issues: u64,
    pub html_url: String,
}

/// #652: a milestone a listing is narrowed to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MilestoneFilter {
    #[default]
    Any,
    /// Items in no milestone
    None,
    /// The one with this number and title (GitHub filters issues by number; a pull request
    /// carries the title)
    Is { number: u64, title: String },
}

/// #652: what `issue list` / `pr list` narrow by besides the state. Empty is no filter;
/// `assignee` `none` is items nobody has. `since` is already `YYYY-MM-DDTHH:MM:SSZ`.
#[derive(Debug, Clone, Default)]
pub struct ListFilter {
    pub labels: Vec<String>,
    pub assignee: String,
    pub author: String,
    pub milestone: MilestoneFilter,
    pub review_requested: String,
    pub draft: Option<bool>,
    pub since: String,
    pub sort_updated: bool,
}

impl ListFilter {
    /// Whether a pull request passes. `pullRequests` filters on none of these, so the relay does.
    fn admits_pr(&self, p: &PrBrief) -> bool {
        let has = |v: &[String], who: &str| v.iter().any(|x| x.eq_ignore_ascii_case(who));
        (self.labels.iter().all(|l| has(&p.labels, l)))
            && match self.assignee.as_str() {
                "" => true,
                "none" => p.assignees.is_empty(),
                a => has(&p.assignees, a),
            }
            && (self.author.is_empty() || p.author.eq_ignore_ascii_case(&self.author))
            && match &self.milestone {
                MilestoneFilter::Any => true,
                MilestoneFilter::None => p.milestone.is_none(),
                MilestoneFilter::Is { title, .. } => p.milestone.as_deref() == Some(title),
            }
            && (self.review_requested.is_empty()
                || has(&p.requested_reviewers, &self.review_requested))
            && self.draft.is_none_or(|d| p.draft == d)
            && (self.since.is_empty() || p.updated_at.as_str() >= self.since.as_str())
    }

    /// Whether a pull request listing has to be read page by page and filtered here.
    fn narrows_prs(&self) -> bool {
        !self.labels.is_empty()
            || !self.assignee.is_empty()
            || !self.author.is_empty()
            || self.milestone != MilestoneFilter::Any
            || !self.review_requested.is_empty()
            || self.draft.is_some()
            || !self.since.is_empty()
    }
}

/// #827: upstream pages one filtered `pr list` page reads (of [`PR_PAGE`]), before it hands back
/// the cursor of where it stopped. Not a count of the listing: the next page reads on from there.
const PR_SCAN_PAGES: u32 = 20;

/// #827: a page of `pr list`.
#[derive(Debug, Default)]
pub struct PrPage {
    pub items: Vec<PrBrief>,
    /// What `--after` takes for the next page; None on the last
    pub next: Option<String>,
    /// `--since` without `--sort updated`: how many more matched than the page shows. They are
    /// put in creation order, so the rest cannot be handed out as a cursor
    pub gather_more: usize,
    /// The same, when the read stopped at its budget after this many pull requests, before it
    /// reached the date
    pub gather_cut: Option<usize>,
}
/// #730: items asked for at once by a REST listing (`issue list`, `search`). Each carries its
/// body, up to 64 KiB of text, so a page of GitHub's 100 can go past the response cap.
pub const LIST_PAGE: usize = 30;
/// #827: how many results GitHub's search serves at most, whatever the page.
pub const SEARCH_SERVES: usize = 1000;
/// #827: a page of a listing an agent reads, untyped, and where the next one starts.
#[derive(Debug, Default)]
struct Window {
    items: Vec<Value>,
    /// None when GitHub holds no more
    next: Option<PageCursor>,
    /// `total_count`, for a listing that carries one (search)
    total: Option<u64>,
}

/// #827: one page of a listing an agent reads, and where the next page starts.
#[derive(Debug, Clone)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// What `--after` takes to read the next page; None when this is the last
    pub next: Option<String>,
    /// How many GitHub counts in all, when it says
    pub total: Option<u64>,
}

/// #730: pull requests asked for at once. A line's fields come to a few hundred bytes, so a page
/// stays far inside the response cap.
const PR_PAGE: usize = 50;

pub struct GitHub {
    api_base: Url,
    graphql_base: Url,
    http: reqwest::Client,
    /// #328: where the bearer token comes from and where each upstream call is written down —
    /// the two things that stay in the gateway. Built in they are the secret store and the audit;
    /// a sidecar (#329) gets the call's credential and hands its records back.
    tokens: Arc<dyn TokenSource>,
    calls: Arc<dyn CallLog>,
    /// 0.2.34 (#172): who the token belongs to, read once. It cannot change without the token
    /// changing, and checking a comment's author on every edit would otherwise pay for it twice
    viewer: std::sync::OnceLock<String>,
    /// #485: how an answer that leaves the API host is followed. The gateway's client has one;
    /// a sidecar's has none, and hands the URL back as [`GhError::Elsewhere`]
    fetcher: Option<Arc<redirect::Fetcher>>,
    /// #228: the ledger edge every `api_call` is written on — direct, via the upstream proxy,
    /// or via the local Squid — decided once from the proxy config (`paths::github_route`).
    route: &'static str,
    /// #730: the largest JSON answer read (`relay.limits.api_body_max_bytes` on the gateway)
    response_cap: usize,
}

impl GitHub {
    pub fn new(
        api_base: Url,
        graphql_base: Url,
        http: reqwest::Client,
        tokens: Arc<UpstreamTokenStore>,
        audit: Arc<Audit>,
    ) -> Self {
        GitHub::with_sources(api_base, graphql_base, http, tokens, audit)
    }

    /// #329: a client whose token and call log come from the caller — the sidecar, which is handed
    /// the call's credential and hands its records back to the gateway.
    pub fn with_sources(
        api_base: Url,
        graphql_base: Url,
        http: reqwest::Client,
        tokens: Arc<dyn TokenSource>,
        calls: Arc<dyn CallLog>,
    ) -> Self {
        GitHub {
            api_base,
            graphql_base,
            http,
            tokens,
            calls,
            viewer: std::sync::OnceLock::new(),
            fetcher: None,
            route: paths::RELAY_GITHUB_API,
            response_cap: RESPONSE_CAP,
        }
    }

    /// #730: read JSON answers up to `cap` bytes instead of [`RESPONSE_CAP`].
    pub fn with_response_cap(mut self, cap: usize) -> Self {
        self.response_cap = cap;
        self
    }

    /// #485: follow an answer that leaves the API host with `fetcher` (the gateway's client).
    pub fn with_fetcher(mut self, fetcher: Arc<redirect::Fetcher>) -> Self {
        self.fetcher = Some(fetcher);
        self
    }

    /// Names the hop this client's calls take (see `paths::github_route`).
    pub fn with_route(mut self, route: &'static str) -> Self {
        self.route = route;
        self
    }

    /// #329: who the token belongs to, if a call has looked it up. A sidecar builds a client per
    /// call and carries this across, so it is asked once per token as the built-in client does.
    pub fn viewer(&self) -> Option<String> {
        self.viewer.get().cloned()
    }

    pub fn seed_viewer(&self, login: String) {
        let _ = self.viewer.set(login);
    }

    // ---- Pull Request ----

    pub async fn create_pull_request(
        &self,
        auth: &Grant,
        head: &str,
        base: &str,
        title: &str,
        body: &str,
        draft: bool,
    ) -> Result<PrResult, GhError> {
        auth.ensure(Resource::Pr, Action::Create)?;
        let out: Value = self
            .rest(
                "POST",
                &format!("/repos/{}/pulls", auth.repo()),
                Some(json!({
                    "title": title, "head": head, "base": base, "body": body,
                    // #169: a draft runs CI without asking anyone to look yet
                    "draft": draft,
                })),
            )
            .await?;
        serde_json::from_value::<PrResult>(out.clone()).map_err(|_| {
            GhError::Parse(format!(
                "PR not created: {}",
                out.get("message").and_then(Value::as_str).unwrap_or("?")
            ))
        })
    }

    /// 0.2.6: create a release for a tag that already exists upstream.
    ///
    /// `generate_notes` asks GitHub to build the body from the merged pull requests since the
    /// previous tag, which is what the CLI does by default. An explicit `body` is used as-is, and
    /// combines with `generate_notes`: GitHub appends the generated notes to it.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_release(
        &self,
        auth: &Grant,
        tag: &str,
        name: Option<&str>,
        body: Option<&str>,
        generate_notes: bool,
        draft: bool,
        prerelease: bool,
    ) -> Result<ReleaseResult, GhError> {
        auth.ensure(Resource::Release, Action::Create)?;
        let mut payload = json!({
            "tag_name": tag,
            "generate_release_notes": generate_notes,
            "draft": draft,
            "prerelease": prerelease,
        });
        // The tag is the name unless the caller says otherwise, so a release is never left untitled.
        payload["name"] = json!(name.unwrap_or(tag));
        if let Some(b) = body {
            payload["body"] = json!(b);
        }
        let out: Value = self
            .rest(
                "POST",
                &format!("/repos/{}/releases", auth.repo()),
                Some(payload),
            )
            .await?;
        serde_json::from_value::<ReleaseResult>(out.clone()).map_err(|_| {
            GhError::Parse(format!(
                "release not created: {}",
                out.get("message").and_then(Value::as_str).unwrap_or("?")
            ))
        })
    }

    /// 0.2.6: the release for one tag. `Ok(None)` when the tag has no release yet.
    pub async fn get_release_by_tag(
        &self,
        auth: &Grant,
        tag: &str,
    ) -> Result<Option<ReleaseResult>, GhError> {
        auth.ensure(Resource::Release, Action::Read)?;
        self.release_by_tag(auth.repo(), tag).await
    }

    /// The fetch behind `get_release_by_tag` and `get_release_for_edit`. Private, and reachable
    /// only from a method that has already proved something, so it adds no way around the policy.
    /// The tag is agent-supplied text in a path segment, hence `path_segment`.
    ///
    /// 0.2.49: a 404 falls back to the listing. `GET /releases/tags/{tag}` answers with published
    /// releases only, so the draft Release the publish workflow makes is invisible to it and
    /// `release edit --draft false` could never find the thing it exists to publish (#247). The
    /// listing does include drafts for a token allowed to edit them. It is the same repository and
    /// the same permission — only this one lookup widens, and the tag is compared, never
    /// interpolated, so the fallback carries no agent text into the URL at all.
    async fn release_by_tag(
        &self,
        repo: &str,
        tag: &str,
    ) -> Result<Option<ReleaseResult>, GhError> {
        // #827: the lookup and the listing it may fall back to, on one request's clock
        let budget = Budget::standard();
        match self
            .get_within(
                &format!("/repos/{repo}/releases/tags/{}", path_segment(tag)),
                &budget,
            )
            .await
        {
            Ok((v, _)) => Ok(serde_json::from_value::<ReleaseResult>(v).ok()),
            Err(GhError::Status { status: 404, .. }) => self.draft_by_tag(repo, tag, &budget).await,
            Err(e) => Err(e),
        }
    }

    /// 0.2.49: the release for a tag, found in the listing rather than by tag (#247).
    ///
    /// Only `release_by_tag` calls this, and only after the tag lookup came back 404, so whatever
    /// proved that call proves this one. A 404 here — a repository that is gone — stays `None`, so
    /// the caller still says "no release for tag …" rather than an upstream error.
    ///
    /// #827: every page until the tag is found, not the newest hundred: a release past them is
    /// still that tag's. A listing longer than one request reads is an error, never "no release".
    async fn draft_by_tag(
        &self,
        repo: &str,
        tag: &str,
        budget: &Budget,
    ) -> Result<Option<ReleaseResult>, GhError> {
        let mut found = None;
        let walk = self
            .rest_each(
                &format!("/repos/{repo}/releases?per_page=100"),
                None,
                "the releases searched for this tag",
                budget,
                |batch| {
                    found = batch
                        .into_iter()
                        .filter_map(|v| serde_json::from_value::<ReleaseResult>(v).ok())
                        .find(|r| r.tag_name == tag);
                    found.is_some()
                },
            )
            .await;
        match walk {
            Ok(()) => Ok(found),
            Err(GhError::Status { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// 0.2.6: the most recent releases, newest first. #827: a page of `limit`, from `from`, and
    /// the cursor of the next.
    pub async fn list_releases(
        &self,
        auth: &Grant,
        limit: u32,
        from: Option<PageCursor>,
    ) -> Result<Page<ReleaseResult>, GhError> {
        auth.ensure(Resource::Release, Action::Read)?;
        let window = self
            .rest_window(
                &format!("/repos/{}/releases?per_page={{per_page}}", auth.repo()),
                None,
                limit.clamp(1, 100) as usize,
                from,
                |_| true,
                &Budget::standard(),
                None,
            )
            .await?;
        Ok(Page {
            items: window
                .items
                .into_iter()
                .filter_map(|v| serde_json::from_value::<ReleaseResult>(v).ok())
                .collect(),
            next: window.next.map(|c| c.to_string()),
            total: None,
        })
    }

    /// 0.2.9: the release for a tag, for a caller that is about to edit it.
    ///
    /// `release edit` has to know the current draft state before it can tell whether the call
    /// publishes, and that lookup is part of the edit rather than a read of its own — demanding
    /// `release:read` to edit would make editing need two permissions. `release:create` is the
    /// floor for any edit, so that is what proves this one.
    pub async fn get_release_for_edit(
        &self,
        auth: &Grant,
        tag: &str,
    ) -> Result<Option<ReleaseResult>, GhError> {
        auth.ensure(Resource::Release, Action::Create)?;
        self.release_by_tag(auth.repo(), tag).await
    }

    /// 0.2.9: edit a release, and publish a draft.
    ///
    /// `release create --draft` used to be a one-way door: the agent could make a draft and had no
    /// way to finish it. Editing a release that stays a draft is `release:create`; taking it out of
    /// draft is `release:publish`, which is the boundary `--draft` exists to create. The caller
    /// decides which proof to bring by looking the release up first, so `release:publish` is
    /// demanded only when the call actually publishes.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_release(
        &self,
        auth: &Grant,
        release_id: u64,
        publishing: bool,
        name: Option<&str>,
        body: Option<&str>,
        draft: Option<bool>,
        prerelease: Option<bool>,
    ) -> Result<ReleaseResult, GhError> {
        auth.ensure(
            Resource::Release,
            if publishing {
                Action::Publish
            } else {
                Action::Create
            },
        )?;
        let mut payload = json!({});
        if let Some(n) = name {
            payload["name"] = json!(n);
        }
        if let Some(b) = body {
            payload["body"] = json!(b);
        }
        if let Some(d) = draft {
            payload["draft"] = json!(d);
        }
        if let Some(p) = prerelease {
            payload["prerelease"] = json!(p);
        }
        let out: Value = self
            .rest(
                "PATCH",
                &format!("/repos/{}/releases/{release_id}", auth.repo()),
                Some(payload),
            )
            .await?;
        serde_json::from_value::<ReleaseResult>(out.clone()).map_err(|_| {
            GhError::Parse(format!(
                "release not updated: {}",
                out.get("message").and_then(Value::as_str).unwrap_or("?")
            ))
        })
    }

    /// 0.2.9: re-run a workflow run, or only the jobs that failed.
    ///
    /// `ci:rerun` and not `ci:read`: this spends the account's Actions minutes and re-executes
    /// workflow code with the repository's secrets, which is a different authority from reading a
    /// log. The run id is a `u64` and cannot leave its path segment.
    pub async fn rerun_ci(&self, auth: &Grant, run_id: u64, all: bool) -> Result<(), GhError> {
        auth.ensure(Resource::Ci, Action::Rerun)?;
        let what = if all { "rerun" } else { "rerun-failed-jobs" };
        self.rest::<Value>(
            "POST",
            &format!("/repos/{}/actions/runs/{run_id}/{what}", auth.repo()),
            None,
        )
        .await?;
        Ok(())
    }

    /// 0.2.9: stop a workflow run. Same permission as re-running: both steer what CI is doing.
    pub async fn cancel_ci(&self, auth: &Grant, run_id: u64) -> Result<(), GhError> {
        auth.ensure(Resource::Ci, Action::Rerun)?;
        self.rest::<Value>(
            "POST",
            &format!("/repos/{}/actions/runs/{run_id}/cancel", auth.repo()),
            None,
        )
        .await?;
        Ok(())
    }

    /// Find an open PR with the same head/base, so a re-push to `refs/for` can report the existing PR.
    ///
    /// This reads, so `pr:read` is the right proof; the `refs/for` path holds `pr:create` and is
    /// accepted too, since creating a PR implies seeing the one that already exists.
    pub async fn find_pull_request(
        &self,
        auth: &Grant,
        head: &str,
        base: &str,
    ) -> Result<Option<PrResult>, GhError> {
        if auth.ensure(Resource::Pr, Action::Read).is_err() {
            auth.ensure(Resource::Pr, Action::Create)?;
        }
        let owner = auth.repo().split('/').next().unwrap_or("");
        let path = format!(
            "/repos/{}/pulls?state=open&head={}&base={}",
            auth.repo(),
            url_escape(&format!("{owner}:{head}")),
            url_escape(base)
        );
        let out: Vec<PrResult> = self.rest("GET", &path, None).await?;
        Ok(out.into_iter().next())
    }
}

/// One page of a CI log: a window counted back from the end.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CiLogPage {
    pub job_id: u64,
    pub job_name: String,
    pub conclusion: String,
    /// Total number of log lines for this job
    pub total_lines: usize,
    /// The range being returned, [start, end) as zero-based line numbers
    pub start: usize,
    pub end: usize,
    pub lines: Vec<String>,
    /// Whether older lines exist before this window; if so, --before start walks further back
    pub has_more_before: bool,
}

impl CiLogPage {
    /// The window of `text` ending just before `before` (`None`: the end), at most 2000 lines.
    /// #485: apart from the fetch, so the gateway can page a log it fetched for a sidecar.
    pub fn of(
        text: &str,
        job_id: u64,
        job_name: &str,
        conclusion: &str,
        window: usize,
        before: Option<usize>,
    ) -> Self {
        let all: Vec<&str> = text.lines().collect();
        let total = all.len();
        let window = window.clamp(1, 2000);
        let end = before.unwrap_or(total).min(total);
        let start = end.saturating_sub(window);
        let lines = all[start..end].iter().map(|s| s.to_string()).collect();
        CiLogPage {
            job_id,
            job_name: job_name.to_string(),
            conclusion: conclusion.to_string(),
            total_lines: total,
            start,
            end,
            lines,
            has_more_before: start > 0,
        }
    }
}

/// One file in a pull request, without its patch. What `pr files` answers with.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PrFile {
    pub path: String,
    /// added / modified / removed / renamed / copied / changed / unchanged
    pub status: String,
    pub additions: u64,
    pub deletions: u64,
    /// Set when GitHub sends no patch for this file: binary, or too large to diff
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_patch: Option<String>,
    /// The hunks, as GitHub sends them. Not serialized: `pr files` answers without patches, and
    /// `pr diff` renders them into `DiffLine`s
    #[serde(skip)]
    pub patch: Option<String>,
}

/// One line of a diff, carrying the number to quote it by.
///
/// #173: `pr review --comment path:line:body` takes GitHub's line number in the new file, and
/// nothing else in the relay could tell an agent what that number is. A deleted line has no
/// number in the new file, so `line` is None there — it cannot be commented on by line.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiffLine {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// add / del / ctx / hunk
    pub kind: String,
    pub text: String,
}

/// One page of one file's patch. Paged like `ci log`, but forwards from the top: a diff is read
/// from its first hunk, where a log is read from its last line.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PrDiffPage {
    pub path: String,
    pub status: String,
    pub additions: u64,
    pub deletions: u64,
    pub lines: Vec<DiffLine>,
    pub total_lines: usize,
    /// The range being returned, [start, end) as zero-based line numbers within this file's patch
    pub start: usize,
    pub end: usize,
    pub has_more_after: bool,
    /// The file after this one, when the pull request touches more than the one being shown
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_path: Option<String>,
    /// Set instead of `lines` when GitHub sends no patch for this file
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_patch: Option<String>,
    /// How many files the pull request touches, and which one this is (1-based)
    pub file_index: usize,
    pub file_count: usize,
}

/// An Actions run attached to a ref (tag / branch / SHA). Runs triggered by a tag push, such as Docker Publish,
/// have no PR, so they are reached through the ref rather than a PR number.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CiRun {
    pub id: u64,
    pub name: String,       // workflow name
    pub event: String,      // push / pull_request / workflow_dispatch …
    pub status: String,     // queued / in_progress / completed
    pub conclusion: String, // success / failure / "" (not finished)
    pub head_sha: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// One Dependabot alert (0.2.28, #132): what is vulnerable, how badly, and what fixes it. The
/// fields are the ones a triage reads; the whole object is in `raw` for anything else.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SecurityAlert {
    pub number: u64,
    pub state: String,    // open / dismissed / fixed / auto_dismissed
    pub severity: String, // low / medium / high / critical
    pub ecosystem: String,
    pub package: String,
    pub manifest_path: String,
    pub scope: String, // runtime / development / ""
    pub ghsa_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve_id: Option<String>,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dismissed_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl SecurityAlert {
    fn from_json(a: &Value) -> Self {
        let s = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("").to_string();
        let opt = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_string);
        let adv = a.get("security_advisory");
        let dep = a.get("dependency");
        let pkg = dep.and_then(|d| d.get("package"));
        SecurityAlert {
            number: a.get("number").and_then(Value::as_u64).unwrap_or(0),
            state: s(a.get("state")),
            severity: s(adv.and_then(|v| v.get("severity"))),
            ecosystem: s(pkg.and_then(|v| v.get("ecosystem"))),
            package: s(pkg.and_then(|v| v.get("name"))),
            manifest_path: s(dep.and_then(|v| v.get("manifest_path"))),
            scope: s(dep.and_then(|v| v.get("scope"))),
            ghsa_id: s(adv.and_then(|v| v.get("ghsa_id"))),
            cve_id: opt(adv.and_then(|v| v.get("cve_id"))),
            summary: s(adv.and_then(|v| v.get("summary"))),
            fixed_in: opt(a
                .get("security_vulnerability")
                .and_then(|v| v.get("first_patched_version"))
                .and_then(|v| v.get("identifier"))),
            dismissed_reason: opt(a.get("dismissed_reason")),
            url: opt(a.get("html_url")),
        }
    }
}

/// The CI jobs of a PR (to see which ones failed).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CiJob {
    pub id: u64,
    pub name: String,
    pub status: String,     // queued / in_progress / completed
    pub conclusion: String, // success / failure / "" (not finished)
}

impl GitHub {
    /// Summarize a PR's state and CI checks, covering both check-runs (GitHub Actions and friends) and commit statuses (external CI).
    pub async fn pull_request_status(
        &self,
        auth: &Grant,
        number: u64,
    ) -> Result<PrStatus, GhError> {
        auth.ensure(Resource::Pr, Action::Read)?;
        let repo = auth.repo();
        // #827: the pull request and both lists to their last page, on one request's clock. A
        // failing check on a page the relay did not read would let the rollup read green, so
        // past the budget there is no answer
        let budget = Budget::standard();
        let (pr, _) = self
            .get_within(&format!("/repos/{repo}/pulls/{number}"), &budget)
            .await?;
        let head_sha = pr
            .pointer("/head/sha")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let state = pr
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let merged = pr.get("merged").and_then(Value::as_bool).unwrap_or(false);
        let mergeable = pr.get("mergeable").and_then(Value::as_bool);

        let mut checks: Vec<CheckItem> = Vec::new();
        if !head_sha.is_empty() {
            // check-runs（GitHub Actions / Checks API）
            let runs = self
                .rest_all(
                    &format!("/repos/{repo}/commits/{head_sha}/check-runs?per_page=100"),
                    Some("check_runs"),
                    "the check runs of this pull request",
                    &budget,
                )
                .await?;
            for r in &runs {
                let name = r
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                // Use the conclusion once finished; while running, treat the status (queued / in_progress) as pending.
                let state = match r.get("conclusion").and_then(Value::as_str) {
                    Some(c) if !c.is_empty() => c.to_string(),
                    _ => "pending".to_string(),
                };
                checks.push(CheckItem {
                    name,
                    state,
                    source: "check-run".into(),
                    url: r
                        .get("html_url")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                });
            }
            // Commit statuses (the older Status API used by Travis and others: only the latest per context)
            let statuses = self
                .rest_all(
                    &format!("/repos/{repo}/commits/{head_sha}/status?per_page=100"),
                    Some("statuses"),
                    "the commit statuses of this pull request",
                    &budget,
                )
                .await?;
            for s in &statuses {
                checks.push(CheckItem {
                    name: s
                        .get("context")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    state: s
                        .get("state")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    source: "status".into(),
                    url: s
                        .get("target_url")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                });
            }
        }
        let rollup = rollup_state(&checks);
        Ok(PrStatus {
            number,
            head_sha,
            state,
            merged,
            mergeable,
            checks,
            rollup,
        })
    }
    /// 0.2.29 (#59): whether the upstream already holds this commit object.
    ///
    /// Asked while judging a push under `signing: required`. A pack carries only what the upstream
    /// lacks, so a sha the scan did not see is *supposed* to be history the upstream already has —
    /// but a commit hidden behind a delta whose base lives upstream looks exactly the same from
    /// inside the pack, and that is a way to push an unsigned commit past the check. The upstream
    /// is the only thing that can tell the two apart.
    ///
    /// Scoped by the push's own authorization rather than by an API permission: the question is
    /// about a commit in the repository this push was already allowed to write to, so
    /// `GitAuthorized` is exactly the proof it needs. Demanding `repo:read` instead would make
    /// `signing: required` refuse every push in a project that does not grant it.
    /// #289: whether `base` is an ancestor of `head` (or the same commit), by the compare
    /// endpoint: its `status` is `ahead` or `identical` exactly then. `per_page=1` keeps the
    /// answer to a page of one commit — the body otherwise carries every commit and file of the
    /// difference, which a large rewrite makes large. Two commits with no common history are a
    /// 404 here, which is "no".
    pub async fn is_ancestor(&self, auth: &Grant, base: &str, head: &str) -> Result<bool, GhError> {
        auth.ensure_git()?;
        for sha in [base, head] {
            if sha.len() != 40 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Ok(false);
            }
        }
        match self
            .rest::<Value>(
                "GET",
                &format!(
                    "/repos/{}/compare/{}...{}?per_page=1",
                    auth.repo(),
                    path_segment(base),
                    path_segment(head)
                ),
                None,
            )
            .await
        {
            Ok(v) => Ok(matches!(
                v.get("status").and_then(|s| s.as_str()),
                Some("ahead" | "identical")
            )),
            Err(GhError::Status {
                status: 404 | 422, ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub async fn commit_exists(&self, auth: &Grant, sha: &str) -> Result<bool, GhError> {
        auth.ensure_git()?;
        // The sha comes off the wire. A path segment is escaped everywhere else in this file for
        // the same reason, and this one is also checked to be a sha at all, because anything that
        // is not cannot name a commit and asking would only spend a call.
        if sha.len() != 40 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Ok(false);
        }
        match self
            .rest::<Value>(
                "GET",
                &format!("/repos/{}/git/commits/{}", auth.repo(), path_segment(sha)),
                None,
            )
            .await
        {
            Ok(_) => Ok(true),
            // 404 is "no such object"; 422 is what GitHub answers for a sha that is well-formed
            // but names something that is not a commit
            Err(GhError::Status {
                status: 404 | 422, ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// 0.3.0 (#158): the repository's default branch, for `refs/pr/<branch>`, which names no base.
    ///
    /// Read at pull-request time rather than when the push is planned: planning is offline and
    /// synchronous, and creating the pull request already calls the API.
    pub async fn default_branch(&self, auth: &Grant) -> Result<String, GhError> {
        auth.ensure_git()?;
        let r: Value = self
            .rest("GET", &format!("/repos/{}", auth.repo()), None)
            .await?;
        r.get("default_branch")
            .and_then(Value::as_str)
            .filter(|b| !b.is_empty())
            .map(str::to_string)
            .ok_or_else(|| GhError::Parse(format!("no default_branch for {}", auth.repo())))
    }

    /// Resolve a ref (tag name / branch name / SHA) to a SHA. `GET /repos/{repo}/commits/{ref}` accepts all three forms.
    ///
    /// #462: asked for in the `sha` media type, which answers the SHA alone. The JSON commit
    /// carries every file and patch, and a large merge went past the response cap.
    async fn resolve_sha(&self, repo: &str, git_ref: &str) -> Result<String, GhError> {
        let path = format!("/repos/{repo}/commits/{}", path_segment(git_ref));
        let token = self.tokens.token().await?;
        let req = self
            .http
            .get(self.api_url(&path))
            .bearer_auth(&token)
            .header(reqwest::header::USER_AGENT, http::USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github.sha")
            .header("X-GitHub-Api-Version", API_VERSION);
        let body = self.send_raw(req, "GET", &path).await?;
        let sha = String::from_utf8_lossy(&body).trim().to_string();
        if matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(sha)
        } else {
            Err(GhError::Parse(format!("no sha for ref {git_ref:?}")))
        }
    }

    /// Actions runs attached to a ref, newest first. Used to see runs with no PR, such as Docker Publish on a tag push.
    pub async fn ci_runs(&self, auth: &Grant, git_ref: &str) -> Result<Vec<CiRun>, GhError> {
        self.ci_runs_within(auth, git_ref, &Budget::standard())
            .await
    }

    /// #827: every run of the commit, to the last page, within `budget`.
    async fn ci_runs_within(
        &self,
        auth: &Grant,
        git_ref: &str,
        budget: &Budget,
    ) -> Result<Vec<CiRun>, GhError> {
        auth.ensure(Resource::Ci, Action::Read)?;
        let repo = auth.repo();
        let sha = self.resolve_sha(repo, git_ref).await?;
        let runs = self
            .rest_all(
                &format!("/repos/{repo}/actions/runs?head_sha={sha}&per_page=100"),
                Some("workflow_runs"),
                "the workflow runs of this commit",
                budget,
            )
            .await?;
        let mut out: Vec<CiRun> = Vec::new();
        for r in &runs {
            let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            out.push(CiRun {
                id: r.get("id").and_then(Value::as_u64).unwrap_or(0),
                name: s("name"),
                event: s("event"),
                status: s("status"),
                conclusion: s("conclusion"),
                head_sha: s("head_sha"),
                created_at: s("created_at"),
                url: r
                    .get("html_url")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            });
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(out)
    }

    /// The repository's Dependabot alerts (0.2.28, #132). `state` is GitHub's filter — open /
    /// dismissed / fixed / auto_dismissed — or `all` for no filter. Needs the `security_events`
    /// OAuth scope on the upstream token; without it GitHub answers 403 and this says so.
    ///
    /// #827: one page of a hundred, and where the next starts. Dependabot pages by a cursor of
    /// its own (`after=`), which is handed to the agent as the `Link` header gave it and checked
    /// on the way back ([`paging::parse_param`]); `after` is that, or None for the first page.
    pub async fn security_alerts(
        &self,
        auth: &Grant,
        state: &str,
        after: Option<&str>,
    ) -> Result<Page<SecurityAlert>, GhError> {
        auth.ensure(Resource::Security, Action::Read)?;
        let repo = auth.repo();
        let filter = if state == "all" {
            String::new()
        } else {
            format!("&state={state}")
        };
        let at = after.map(|a| format!("&{a}")).unwrap_or_default();
        let (v, link) = self
            .rest_page_and_link(&format!(
                "/repos/{repo}/dependabot/alerts?per_page=100&sort=created&direction=desc{filter}{at}"
            ))
            .await?;
        let next = if link.as_deref().is_some_and(has_next) {
            Some(
                link.as_deref()
                    .and_then(paging::next_param)
                    .ok_or_else(|| {
                        GhError::Unfinished(
                            "GitHub says there are more alerts but not how to ask for them".into(),
                        )
                    })?,
            )
        } else {
            None
        };
        Ok(Page {
            items: v
                .as_array()
                .map(|arr| arr.iter().map(SecurityAlert::from_json).collect())
                .unwrap_or_default(),
            next,
            total: None,
        })
    }

    pub async fn security_alert(
        &self,
        auth: &Grant,
        number: u64,
    ) -> Result<SecurityAlert, GhError> {
        auth.ensure(Resource::Security, Action::Read)?;
        let v: Value = self
            .rest(
                "GET",
                &format!("/repos/{}/dependabot/alerts/{number}", auth.repo()),
                None,
            )
            .await?;
        Ok(SecurityAlert::from_json(&v))
    }

    /// Set an alert aside. `reason` is one of GitHub's five; `comment` is optional and at most
    /// 280 characters — both are checked by the handler, and GitHub checks them again.
    pub async fn security_alert_dismiss(
        &self,
        auth: &Grant,
        number: u64,
        reason: &str,
        comment: &str,
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Security, Action::Dismiss)?;
        let mut body = json!({"state": "dismissed", "dismissed_reason": reason});
        if !comment.is_empty() {
            body["dismissed_comment"] = Value::String(comment.to_string());
        }
        self.rest::<Value>(
            "PATCH",
            &format!("/repos/{}/dependabot/alerts/{number}", auth.repo()),
            Some(body),
        )
        .await?;
        Ok(())
    }

    /// The inverse of dismissing, under the same authority.
    pub async fn security_alert_reopen(&self, auth: &Grant, number: u64) -> Result<(), GhError> {
        auth.ensure(Resource::Security, Action::Dismiss)?;
        self.rest::<Value>(
            "PATCH",
            &format!("/repos/{}/dependabot/alerts/{number}", auth.repo()),
            Some(json!({"state": "open"})),
        )
        .await?;
        Ok(())
    }

    /// The jobs of a run.
    pub async fn ci_jobs_for_run(&self, auth: &Grant, run_id: u64) -> Result<Vec<CiJob>, GhError> {
        self.ci_jobs_within(auth, run_id, &Budget::standard()).await
    }

    /// #827: every job of the run, to the last page, within `budget`. A large matrix runs past
    /// one page, and the failing job is as likely to be on the second.
    async fn ci_jobs_within(
        &self,
        auth: &Grant,
        run_id: u64,
        budget: &Budget,
    ) -> Result<Vec<CiJob>, GhError> {
        auth.ensure(Resource::Ci, Action::Read)?;
        let repo = auth.repo();
        let jobs = self
            .rest_all(
                &format!("/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"),
                Some("jobs"),
                "the jobs of this run",
                budget,
            )
            .await?;
        let mut out = Vec::new();
        for j in &jobs {
            let s = |k: &str| j.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            out.push(CiJob {
                id: j.get("id").and_then(Value::as_u64).unwrap_or(0),
                name: s("name"),
                status: s("status"),
                conclusion: s("conclusion"),
            });
        }
        Ok(out)
    }

    /// Jobs of the latest Actions runs for a PR's head commit. Used to get the job_id of a failing job.
    pub async fn ci_jobs(&self, auth: &Grant, number: u64) -> Result<Vec<CiJob>, GhError> {
        auth.ensure(Resource::Ci, Action::Read)?;
        let repo = auth.repo();
        // #827: one clock for the pull request, its runs and every run's jobs, which is what this
        // one request costs. Each list has a list's pages, so many workflows on one commit do
        // not crowd each other out; the clock is what bounds the whole
        let budget = Budget::standard();
        let (pr, _) = self
            .get_within(&format!("/repos/{repo}/pulls/{number}"), &budget)
            .await?;
        let head_sha = pr
            .pointer("/head/sha")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if head_sha.is_empty() {
            return Ok(Vec::new());
        }
        // A single SHA can have several workflow runs (relay.yml / test.yml / lint.yml …), so collect jobs from all of them.
        // If a workflow was re-run, keep only the newest one (first by descending created_at).
        let runs = self.ci_runs_within(auth, &head_sha, &budget).await?;
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut out = Vec::new();
        for run in &runs {
            if !seen.insert(run.name.clone()) {
                continue;
            }
            let jobs = budget.sharing_clock(paging::WALK_PAGES);
            for mut j in self.ci_jobs_within(auth, run.id, &jobs).await? {
                if !run.name.is_empty() {
                    j.name = format!("{} / {}", run.name, j.name);
                }
                out.push(j);
            }
        }
        Ok(out)
    }

    /// One page of a job's log: `window` lines ending just before `before`; `before=None` means from the end.
    /// GitHub returns job logs as one plain-text blob, so the relay splits it into lines and returns the window.
    pub async fn ci_job_log(
        &self,
        auth: &Grant,
        job_id: u64,
        job_name: &str,
        conclusion: &str,
        window: usize,
        before: Option<usize>,
    ) -> Result<CiLogPage, GhError> {
        auth.ensure(Resource::Ci, Action::Read)?;
        let repo = auth.repo();
        let text = self
            .rest_text("GET", &format!("/repos/{repo}/actions/jobs/{job_id}/logs"))
            .await?;
        Ok(CiLogPage::of(
            &text, job_id, job_name, conclusion, window, before,
        ))
    }

    /// #173: the files a pull request touches, without their patches.
    ///
    /// The cheap half of reading a diff: which files, and how much moved in each. `pr diff` then
    /// asks for one of them.
    ///
    /// The patches ride along whether or not they are wanted — GitHub has no way to ask for the
    /// list without them — so the page is kept small enough that a page of large ones still fits
    /// under `RESPONSE_CAP`, and each patch is dropped once its counts have been read.
    ///
    /// #827: up to [`PR_FILES_PAGES`] upstream pages from `from` (None: the first file), and the
    /// cursor of the next file when GitHub holds more.
    pub async fn pull_request_files(
        &self,
        auth: &Grant,
        number: u64,
        from: Option<PageCursor>,
    ) -> Result<(Vec<PrFile>, Option<String>), GhError> {
        auth.ensure(Resource::Pr, Action::Read)?;
        let window = self
            .rest_window(
                &format!(
                    "/repos/{}/pulls/{number}/files?per_page={{per_page}}",
                    auth.repo()
                ),
                None,
                (PR_FILES_PER_PAGE * PR_FILES_PAGES) as usize,
                from.or(Some(PageCursor {
                    page: 1,
                    skip: 0,
                    per_page: PR_FILES_PER_PAGE,
                })),
                |_| true,
                &Budget::new(PR_FILES_PAGES, paging::walk_time()),
                None,
            )
            .await?;
        let files = window
            .items
            .iter()
            .map(|v| PrFile {
                patch: None,
                ..pr_file(v)
            })
            .collect();
        Ok((files, window.next.map(|c| c.to_string())))
    }

    /// #173: one file's patch, with GitHub's line numbers, a window at a time.
    ///
    /// `path` names the file; without one the first file of the pull request is taken, so that an
    /// agent that knows only the number still gets something to read. Paged forward from `before`
    /// — here a start offset, not an end — because a diff is read from the top.
    pub async fn pull_request_diff(
        &self,
        auth: &Grant,
        number: u64,
        path: Option<&str>,
        window: usize,
        from: usize,
    ) -> Result<PrDiffPage, GhError> {
        auth.ensure(Resource::Pr, Action::Read)?;
        // #827: the files are read page by page until the one asked for and the one after it are
        // in hand — through the whole pull request if need be, within its own budget (GitHub
        // lists at most 3000 files). Only that file's patch is kept; the others' are dropped as
        // each page is read, so a long pull request costs requests, not memory
        let mut seen = 0usize;
        let mut target: Option<(usize, PrFile)> = None;
        let mut next_path: Option<String> = None;
        let mut stopped = false;
        let budget = Budget::new(paging::DIFF_PAGES, paging::walk_time());
        self.rest_each(
            &format!(
                "/repos/{}/pulls/{number}/files?per_page={PR_FILES_PER_PAGE}",
                auth.repo()
            ),
            None,
            &format!("the files of #{number}"),
            &budget,
            |batch| {
                for v in &batch {
                    seen += 1;
                    if target.is_some() {
                        next_path = Some(str_at(v, "filename"));
                        stopped = true;
                        return true;
                    }
                    let f = pr_file(v);
                    if path.is_none_or(|p| f.path == p) {
                        target = Some((seen, f));
                    }
                }
                false
            },
        )
        .await?;
        if seen == 0 {
            return Err(GhError::Refused(format!(
                "pull request #{number} touches no files"
            )));
        }
        let Some((file_index, f)) = target else {
            return Err(GhError::Refused(format!(
                "#{number} does not touch {}; sgw-agent github pr files --number {number} lists what it does",
                path.unwrap_or_default()
            )));
        };
        // Read to the end, the count is what was seen; stopped early, GitHub's own count
        let file_count = if stopped {
            let (pr, _) = self
                .get_within(&format!("/repos/{}/pulls/{number}", auth.repo()), &budget)
                .await?;
            (u64_at(&pr, "changed_files") as usize).max(seen)
        } else {
            seen
        };
        let all = f.patch.as_deref().map(parse_patch).unwrap_or_default();
        let total = all.len();
        let window = window.clamp(1, PR_DIFF_MAX_LINES);
        let start = from.min(total);
        let end = (start + window).min(total);
        Ok(PrDiffPage {
            path: f.path.clone(),
            status: f.status.clone(),
            additions: f.additions,
            deletions: f.deletions,
            lines: all[start..end].to_vec(),
            total_lines: total,
            start,
            end,
            has_more_after: end < total,
            next_path,
            no_patch: f.no_patch.clone(),
            file_index,
            file_count,
        })
    }

    pub async fn comment_pull_request(
        &self,
        auth: &Grant,
        number: u64,
        body: &str,
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Pr, Action::Comment)?;
        // PRs and issues share this endpoint, so the path cannot gate access; the caller's intent (the resource kind) decides.
        self.rest::<Value>(
            "POST",
            &format!("/repos/{}/issues/{number}/comments", auth.repo()),
            Some(json!({"body": body})),
        )
        .await?;
        Ok(())
    }

    /// #172: who the upstream token belongs to. Cached for the life of the client: it cannot
    /// change without the token changing, and every edit or delete would otherwise pay for it.
    async fn viewer_login(&self) -> Result<String, GhError> {
        if let Some(l) = self.viewer.get() {
            return Ok(l.clone());
        }
        let me: Value = self.rest("GET", "/user", None).await?;
        let login = me
            .get("login")
            .and_then(Value::as_str)
            .ok_or_else(|| GhError::Parse("no login for the upstream token".into()))?
            .to_string();
        let _ = self.viewer.set(login.clone());
        Ok(login)
    }

    /// #172: refuse to touch a comment the agent did not write, or one on another number.
    ///
    /// GitHub lets a token with write access edit or delete anyone's comment. An agent deleting a
    /// reviewer's note would be worse than anything this feature is for, so the author is read
    /// before the write and anything else is refused. The number is checked too: the caller was
    /// authorized for what `number` names, and a comment id is repo-wide, so without it an id from
    /// an issue would ride on a pull request's permission. Returns the path to write to.
    async fn own_comment(
        &self,
        auth: &Grant,
        number: u64,
        inline: bool,
        comment_id: u64,
    ) -> Result<String, GhError> {
        // A conversation comment and a line comment live in different namespaces
        let (kind, parent_field, parent_kind) = if inline {
            ("pulls", "/pull_request_url", "pulls")
        } else {
            ("issues", "/issue_url", "issues")
        };
        let path = format!("/repos/{}/{kind}/comments/{comment_id}", auth.repo());
        let c: Value = self.rest("GET", &path, None).await?;
        let parent = pointer_str(&c, parent_field);
        if !parent.ends_with(&format!("/{parent_kind}/{number}")) {
            return Err(GhError::Refused(format!(
                "comment {comment_id} is not on #{number}"
            )));
        }
        let author = pointer_str(&c, "/user/login");
        let me = self.viewer_login().await?;
        if author.is_empty() || !author.eq_ignore_ascii_case(&me) {
            return Err(GhError::Refused(format!(
                "comment {comment_id} was written by {}, not by this agent ({me}); \
                 only its own comments can be changed or removed",
                if author.is_empty() {
                    "someone else"
                } else {
                    &author
                }
            )));
        }
        Ok(path)
    }

    /// #172: correct a comment the agent posted on `number`. `inline` names a line comment.
    pub async fn update_comment(
        &self,
        auth: &Grant,
        number: u64,
        inline: bool,
        comment_id: u64,
        body: &str,
    ) -> Result<(), GhError> {
        let path = self.own_comment(auth, number, inline, comment_id).await?;
        self.rest::<Value>("PATCH", &path, Some(json!({"body": body})))
            .await?;
        Ok(())
    }

    /// #172: withdraw a comment the agent posted on `number`.
    pub async fn delete_comment(
        &self,
        auth: &Grant,
        number: u64,
        inline: bool,
        comment_id: u64,
    ) -> Result<(), GhError> {
        let path = self.own_comment(auth, number, inline, comment_id).await?;
        self.rest::<Value>("DELETE", &path, None).await?;
        Ok(())
    }

    /// #345: where a task list lives — the body of `number` (an issue or a pull request; GitHub
    /// serves both from the issues endpoints), or one of its comments, checked to sit on it.
    /// Anyone's comment: a box in a person's checklist is the point. Returns the path and the text.
    async fn task_text_at(
        &self,
        auth: &Grant,
        number: u64,
        comment: Option<(u64, bool)>,
    ) -> Result<(String, String), GhError> {
        let (path, parent) = match comment {
            None => (format!("/repos/{}/issues/{number}", auth.repo()), None),
            Some((id, inline)) => {
                let (kind, field) = if inline {
                    ("pulls", "/pull_request_url")
                } else {
                    ("issues", "/issue_url")
                };
                (
                    format!("/repos/{}/{kind}/comments/{id}", auth.repo()),
                    Some((field, kind, id)),
                )
            }
        };
        let v: Value = self.rest("GET", &path, None).await?;
        if let Some((field, kind, id)) = parent {
            if !pointer_str(&v, field).ends_with(&format!("/{kind}/{number}")) {
                return Err(GhError::Refused(format!(
                    "comment {id} is not on #{number}"
                )));
            }
        }
        Ok((path, pointer_str(&v, "/body").to_string()))
    }

    /// #345: the text a task list is in, for `issue tasks` / `pr tasks` and before a tick.
    pub async fn task_text(
        &self,
        auth: &Grant,
        number: u64,
        comment: Option<(u64, bool)>,
    ) -> Result<String, GhError> {
        auth.ensure_any(&[
            (Resource::Issue, Action::Read),
            (Resource::Pr, Action::Read),
            (Resource::Issue, Action::Check),
            (Resource::Pr, Action::Check),
        ])?;
        Ok(self.task_text_at(auth, number, comment).await?.1)
    }

    /// #345: write back a text that differs from `was` by one box. Refused when the text is no
    /// longer `was` — a person edited it meanwhile, and their edit is not to be overwritten — or
    /// when anything but one box mark would change.
    pub async fn set_task_text(
        &self,
        auth: &Grant,
        number: u64,
        comment: Option<(u64, bool)>,
        was: &str,
        now: &str,
    ) -> Result<(), GhError> {
        auth.ensure_any(&[
            (Resource::Issue, Action::Check),
            (Resource::Pr, Action::Check),
        ])?;
        if !crate::tasks::only_a_box_changed(was, now) {
            return Err(GhError::Refused(
                "the change is more than one task-list box; nothing was written".into(),
            ));
        }
        let (path, current) = self.task_text_at(auth, number, comment).await?;
        if current != was {
            return Err(GhError::Refused(
                "the text changed while the box was being ticked; nothing was written, run it again"
                    .into(),
            ));
        }
        self.rest::<Value>("PATCH", &path, Some(json!({"body": now})))
            .await?;
        Ok(())
    }

    /// #165: reply to a line comment, in the thread it belongs to. GitHub takes this on the
    /// pulls endpoint with `in_reply_to`; the conversation endpoint cannot address a thread.
    /// #168: start a `workflow_dispatch` run. `workflow_id` takes the file name, which is what a
    /// person writes. The response is 204 with no body, so the run is found afterwards with
    /// `ci runs --ref`.
    pub async fn dispatch_workflow(
        &self,
        auth: &Grant,
        workflow: &str,
        git_ref: &str,
        inputs: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Ci, Action::Dispatch)?;
        let mut payload = json!({"ref": git_ref});
        if !inputs.is_empty() {
            payload["inputs"] = json!(inputs);
        }
        self.rest::<Value>(
            "POST",
            &format!(
                "/repos/{}/actions/workflows/{}/dispatches",
                auth.repo(),
                path_segment(workflow)
            ),
            Some(payload),
        )
        .await?;
        Ok(())
    }

    /// #169: offer a draft for review, or put one back. REST does not serve either; GraphQL is
    /// the only way, and it wants the pull request's node id rather than its number.
    pub async fn set_pull_request_draft(
        &self,
        auth: &Grant,
        number: u64,
        draft: bool,
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Pr, Action::Create)?;
        let pr: Value = self
            .rest(
                "GET",
                &format!("/repos/{}/pulls/{number}", auth.repo()),
                None,
            )
            .await?;
        let node_id = pr
            .get("node_id")
            .and_then(Value::as_str)
            .ok_or_else(|| GhError::Parse(format!("no node_id for pull request {number}")))?;
        let (mutation, field) = if draft {
            ("convertPullRequestToDraft", "convertPullRequestToDraft")
        } else {
            (
                "markPullRequestReadyForReview",
                "markPullRequestReadyForReview",
            )
        };
        let query = format!(
            "mutation($id: ID!) {{ {mutation}(input: {{pullRequestId: $id}})              {{ pullRequest {{ isDraft }} }} }}"
        );
        let out = self.graphql(&query, json!({"id": node_id})).await?;
        out.pointer(&format!("/data/{field}/pullRequest/isDraft"))
            .and_then(Value::as_bool)
            .map(|_| ())
            .ok_or_else(|| GhError::Parse(format!("pull request {number} was not changed")))
    }

    pub async fn reply_to_review_comment(
        &self,
        auth: &Grant,
        number: u64,
        comment_id: u64,
        body: &str,
    ) -> Result<u64, GhError> {
        auth.ensure(Resource::Pr, Action::Comment)?;
        // #778: the comment is read first. It has to be a line comment on the pull request the
        // caller named — an id from another one would put the answer there — and a reply is
        // answered in its conversation, on the comment that opened it: GitHub takes no reply to
        // a reply, and REST names a reply's conversation by `in_reply_to_id`.
        let c: Value = self
            .rest(
                "GET",
                &format!("/repos/{}/pulls/comments/{comment_id}", auth.repo()),
                None,
            )
            .await?;
        if !pointer_str(&c, "/pull_request_url").ends_with(&format!("/pulls/{number}")) {
            return Err(GhError::Refused(format!(
                "comment {comment_id} is not a line comment on #{number}"
            )));
        }
        let root = c
            .get("in_reply_to_id")
            .and_then(Value::as_u64)
            .unwrap_or(comment_id);
        self.rest::<Value>(
            "POST",
            &format!("/repos/{}/pulls/{number}/comments", auth.repo()),
            Some(json!({"body": body, "in_reply_to": root})),
        )
        .await?;
        Ok(root)
    }

    pub async fn review_pull_request(
        &self,
        auth: &Grant,
        number: u64,
        event: &str,
        body: &str,
        comments: &[crate::api::types::ReviewComment],
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Pr, Action::Review)?;
        let mut payload = json!({"event": event, "body": body});
        // #167: the same endpoint takes the notes that hang on lines of the diff. Sent only when
        // there are some: an empty array is not the same as the key being absent to GitHub.
        if !comments.is_empty() {
            payload["comments"] = json!(comments
                .iter()
                .map(|c| {
                    let mut note = json!({"path": c.path, "line": c.line, "body": c.body});
                    // 0.2.59: a note over a range names its first line as well, `line` being its
                    // last. Sent only when there is one, for the same reason as above: an absent
                    // key is not a null one, and GitHub refuses start_line on a single line
                    if let Some(start) = c.start_line {
                        note["start_line"] = json!(start);
                    }
                    note
                })
                .collect::<Vec<_>>());
        }
        self.rest::<Value>(
            "POST",
            &format!("/repos/{}/pulls/{number}/reviews", auth.repo()),
            Some(payload),
        )
        .await?;
        Ok(())
    }

    /// 0.2.7: ask people to review a pull request. Separate permission from submitting a review,
    /// because this notifies humans rather than recording an opinion.
    pub async fn request_reviewers(
        &self,
        auth: &Grant,
        number: u64,
        reviewers: &[String],
        team_reviewers: &[String],
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Pr, Action::RequestReview)?;
        let mut body = json!({});
        if !reviewers.is_empty() {
            body["reviewers"] = json!(reviewers);
        }
        if !team_reviewers.is_empty() {
            body["team_reviewers"] = json!(team_reviewers);
        }
        self.rest::<Value>(
            "POST",
            &format!("/repos/{}/pulls/{number}/requested_reviewers", auth.repo()),
            Some(body),
        )
        .await?;
        Ok(())
    }

    /// #553: what `pr merge` has to know about a pull request before deciding to merge it — its
    /// base, where its head is, and the head commit to pin the merge to.
    ///
    /// Proves `pr:merge` rather than `pr:read`: it is the first step of a merge, and a project
    /// may grant the merge without the read.
    pub async fn merge_target(&self, auth: &Grant, number: u64) -> Result<MergeTarget, GhError> {
        auth.ensure(Resource::Pr, Action::Merge)?;
        let pr: Value = self
            .rest(
                "GET",
                &format!("/repos/{}/pulls/{number}", auth.repo()),
                None,
            )
            .await?;
        Ok(MergeTarget {
            number,
            base: pointer_str(&pr, "/base/ref"),
            head: pointer_str(&pr, "/head/ref"),
            head_repo: pointer_str(&pr, "/head/repo/full_name"),
            head_sha: pointer_str(&pr, "/head/sha"),
        })
    }

    /// 0.2.9: merge with the options a repository may require.
    ///
    /// A repository configured squash-only rejects the default merge commit with 405, so the method
    /// has to be selectable. `method` / `title` / `message` are sent only when given.
    ///
    /// `target` is what `merge_target` returned and the caller checked: the number it names is the
    /// one merged, and its head commit goes up as `sha`, so the upstream refuses the merge if the
    /// branch moved after the check (#553).
    ///
    /// `delete_branch` removes the head branch afterwards, and only after the merge actually
    /// succeeded, and only when the head is in this repository. The branch name is never taken
    /// from the caller: it comes from the pull request itself, so this cannot be turned into
    /// "delete an arbitrary ref". That is why it stays under
    /// `pr:merge` rather than the git-level `delete` flag — it completes the merge instead of
    /// deleting something of its own.
    pub async fn merge_pull_request(
        &self,
        auth: &Grant,
        target: &MergeTarget,
        method: Option<&str>,
        title: Option<&str>,
        message: Option<&str>,
        delete_branch: bool,
    ) -> Result<MergeResult, GhError> {
        auth.ensure(Resource::Pr, Action::Merge)?;
        let mut payload = json!({"sha": target.head_sha});
        if let Some(m) = method {
            payload["merge_method"] = json!(m);
        }
        if let Some(t) = title {
            payload["commit_title"] = json!(t);
        }
        if let Some(m) = message {
            payload["commit_message"] = json!(m);
        }
        let out: Value = self
            .rest(
                "PUT",
                &format!("/repos/{}/pulls/{}/merge", auth.repo(), target.number),
                Some(payload),
            )
            .await?;
        // false when the field is missing or not a bool: it gates the branch deletion below,
        // and a branch left standing after a merge is recoverable where a branch deleted
        // without one is not.
        let merged = out.get("merged").and_then(Value::as_bool).unwrap_or(false);
        // A head in another repository (a fork, under `merge_any_head`) is not ours to delete, and
        // its name, deleted here, would be a same-named branch of this repository.
        let head = if delete_branch && target.head_repo.eq_ignore_ascii_case(auth.repo()) {
            target.head.clone()
        } else {
            String::new()
        };
        let mut res = MergeResult {
            merged,
            sha: str_at(&out, "sha"),
            branch_deleted: false,
            branch: head.clone(),
        };
        // Only after a merge that actually happened, and only for a branch the upstream named.
        if delete_branch && merged && !head.is_empty() {
            self.rest::<Value>(
                "DELETE",
                &format!(
                    "/repos/{}/git/refs/heads/{}",
                    auth.repo(),
                    path_segment(&head)
                ),
                None,
            )
            .await?;
            res.branch_deleted = true;
        }
        Ok(res)
    }

    /// 0.2.9: the inverse of `close_pull_request`. Reopening is strictly less destructive than
    /// closing, so `pr:close` covers both.
    pub async fn reopen_pull_request(&self, auth: &Grant, number: u64) -> Result<(), GhError> {
        auth.ensure(Resource::Pr, Action::Close)?;
        self.rest::<Value>(
            "PATCH",
            &format!("/repos/{}/pulls/{number}", auth.repo()),
            Some(json!({"state": "open"})),
        )
        .await?;
        Ok(())
    }

    /// 0.2.9: edit a pull request's own metadata.
    ///
    /// `pr:create` is the authority for title and body — editing the PR you opened is the same
    /// thing you already did when you opened it. `base` is different: retargeting a PR at another
    /// branch is exactly what `bases` exists to stop, so the caller has to bring a proof obtained
    /// from `Project::authorize_pr(repo, new_base)`, the same check `pr create` runs.
    pub async fn update_pull_request(
        &self,
        auth: &Grant,
        number: u64,
        title: Option<&str>,
        body: Option<&str>,
        base: Option<&str>,
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Pr, Action::Create)?;
        let mut payload = json!({});
        if let Some(t) = title {
            payload["title"] = json!(t);
        }
        if let Some(b) = body {
            payload["body"] = json!(b);
        }
        if let Some(b) = base {
            payload["base"] = json!(b);
        }
        self.rest::<Value>(
            "PATCH",
            &format!("/repos/{}/pulls/{number}", auth.repo()),
            Some(payload),
        )
        .await?;
        Ok(())
    }

    pub async fn close_pull_request(&self, auth: &Grant, number: u64) -> Result<(), GhError> {
        auth.ensure(Resource::Pr, Action::Close)?;
        self.rest::<Value>(
            "PATCH",
            &format!("/repos/{}/pulls/{number}", auth.repo()),
            Some(json!({"state": "closed"})),
        )
        .await?;
        Ok(())
    }

    // ---- Issue ----

    /// Applying labels is a separate permission: doing so also requires `label_auth` (proof of `issue:label`).
    pub async fn create_issue(
        &self,
        auth: &Grant,
        title: &str,
        body: &str,
        labels: Option<(&Grant, &[String])>,
    ) -> Result<IssueResult, GhError> {
        auth.ensure(Resource::Issue, Action::Create)?;
        let mut payload = json!({"title": title, "body": body});
        if let Some((label_auth, labels)) = labels {
            label_auth.ensure(Resource::Issue, Action::Label)?;
            if label_auth.repo() != auth.repo() {
                return Err(Denied::NotPermitted {
                    resource: "issue",
                    action: "label",
                }
                .into());
            }
            payload["labels"] = json!(labels);
        }
        let out: Value = self
            .rest(
                "POST",
                &format!("/repos/{}/issues", auth.repo()),
                Some(payload),
            )
            .await?;
        serde_json::from_value::<IssueResult>(out.clone()).map_err(|_| {
            GhError::Parse(format!(
                "issue not created: {}",
                out.get("message").and_then(Value::as_str).unwrap_or("?")
            ))
        })
    }

    pub async fn comment_issue(
        &self,
        auth: &Grant,
        number: u64,
        body: &str,
    ) -> Result<(), GhError> {
        // A number reaches either kind (see numbered_write_scope); the proof already
        // matches whichever it turned out to be
        auth.ensure_any(&[
            (Resource::Issue, Action::Comment),
            (Resource::Pr, Action::Comment),
        ])?;
        self.rest::<Value>(
            "POST",
            &format!("/repos/{}/issues/{number}/comments", auth.repo()),
            Some(json!({"body": body})),
        )
        .await?;
        Ok(())
    }

    pub async fn close_issue(&self, auth: &Grant, number: u64) -> Result<(), GhError> {
        // A number reaches either kind (see numbered_write_scope); the proof already
        // matches whichever it turned out to be
        auth.ensure_any(&[
            (Resource::Issue, Action::Close),
            (Resource::Pr, Action::Close),
        ])?;
        self.rest::<Value>(
            "PATCH",
            &format!("/repos/{}/issues/{number}", auth.repo()),
            Some(json!({"state": "closed"})),
        )
        .await?;
        Ok(())
    }

    /// 0.2.9: the inverse of `close_issue`, under the same permission — reopening undoes a close
    /// rather than adding a new power.
    pub async fn reopen_issue(&self, auth: &Grant, number: u64) -> Result<(), GhError> {
        // A number reaches either kind (see numbered_write_scope); the proof already
        // matches whichever it turned out to be
        auth.ensure_any(&[
            (Resource::Issue, Action::Close),
            (Resource::Pr, Action::Close),
        ])?;
        self.rest::<Value>(
            "PATCH",
            &format!("/repos/{}/issues/{number}", auth.repo()),
            Some(json!({"state": "open"})),
        )
        .await?;
        Ok(())
    }

    pub async fn label_issue(
        &self,
        auth: &Grant,
        number: u64,
        labels: &[String],
    ) -> Result<(), GhError> {
        // A number reaches either kind (see numbered_write_scope); the proof already
        // matches whichever it turned out to be
        auth.ensure_any(&[
            (Resource::Issue, Action::Label),
            (Resource::Pr, Action::Label),
        ])?;
        self.rest::<Value>(
            "POST",
            &format!("/repos/{}/issues/{number}/labels", auth.repo()),
            Some(json!({"labels": labels})),
        )
        .await?;
        Ok(())
    }

    pub async fn assign_issue(
        &self,
        auth: &Grant,
        number: u64,
        assignees: &[String],
    ) -> Result<(), GhError> {
        // A number reaches either kind (see numbered_write_scope); the proof already
        // matches whichever it turned out to be
        auth.ensure_any(&[
            (Resource::Issue, Action::Assign),
            (Resource::Pr, Action::Assign),
        ])?;
        self.rest::<Value>(
            "POST",
            &format!("/repos/{}/issues/{number}/assignees", auth.repo()),
            Some(json!({"assignees": assignees})),
        )
        .await?;
        Ok(())
    }

    /// 0.2.9: take one label off an issue. Adding and removing are the same authority, `issue:label`.
    ///
    /// The label name is agent-supplied text that lands in the request PATH, so it goes through
    /// `path_segment` and not `url_escape`: a name of `../../../Other/Secret/issues/1/labels/x`
    /// would otherwise be resolved by the URL parser and reach a repository outside the project
    /// with the operator's token (the 0.2.7 traversal fix).
    pub async fn unlabel_issue(
        &self,
        auth: &Grant,
        number: u64,
        label: &str,
    ) -> Result<(), GhError> {
        // A number reaches either kind (see numbered_write_scope); the proof already
        // matches whichever it turned out to be
        auth.ensure_any(&[
            (Resource::Issue, Action::Label),
            (Resource::Pr, Action::Label),
        ])?;
        self.rest::<Value>(
            "DELETE",
            &format!(
                "/repos/{}/issues/{number}/labels/{}",
                auth.repo(),
                path_segment(label)
            ),
            None,
        )
        .await?;
        Ok(())
    }

    /// 0.2.9: take assignees off an issue. The logins travel in a JSON body, so no path escaping is
    /// involved.
    pub async fn unassign_issue(
        &self,
        auth: &Grant,
        number: u64,
        assignees: &[String],
    ) -> Result<(), GhError> {
        // A number reaches either kind (see numbered_write_scope); the proof already
        // matches whichever it turned out to be
        auth.ensure_any(&[
            (Resource::Issue, Action::Assign),
            (Resource::Pr, Action::Assign),
        ])?;
        self.rest::<Value>(
            "DELETE",
            &format!("/repos/{}/issues/{number}/assignees", auth.repo()),
            Some(json!({"assignees": assignees})),
        )
        .await?;
        Ok(())
    }

    // ---- Projects v2 (GraphQL only) ----

    pub async fn add_project_item(
        &self,
        auth: &Grant,
        project_id: &str,
        content_node_id: &str,
    ) -> Result<String, GhError> {
        auth.ensure(Resource::Project, Action::AddItem)?;
        const Q: &str = "mutation($project:ID!,$content:ID!){ addProjectV2ItemById(input:{projectId:$project,contentId:$content}){ item{ id } } }";
        let out = self
            .graphql(
                Q,
                json!({"project": project_id, "content": content_node_id}),
            )
            .await?;
        out.pointer("/data/addProjectV2ItemById/item/id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| GhError::Graphql("no item id in response".into()))
    }

    pub async fn update_project_item_field(
        &self,
        auth: &Grant,
        project_id: &str,
        item_id: &str,
        field_id: &str,
        value: Value,
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Project, Action::UpdateItem)?;
        const Q: &str = "mutation($project:ID!,$item:ID!,$field:ID!,$value:ProjectV2FieldValue!){ updateProjectV2ItemFieldValue(input:{projectId:$project,itemId:$item,fieldId:$field,value:$value}){ projectV2Item{ id } } }";
        self.graphql(
            Q,
            json!({"project": project_id, "item": item_id, "field": field_id, "value": value}),
        )
        .await?;
        Ok(())
    }

    /// 0.2.15: every item's field values come with it.
    ///
    /// Without them a write could not be read back: `update-item` answered `ok` and nothing said
    /// what the field now held, or whether it still held it. An agent asked to put a board in
    /// order could not see the board.
    /// One page of a board's items, oldest first, and where the next page starts
    /// (`items.pageInfo`). #344: `after` continues from a previous page's `endCursor`.
    /// #427: each issue and pull request comes with its repository, since a board spans several
    /// and `#12` alone does not say which one.
    /// #652: and its state, assignees, milestone, labels and update time, and each iteration
    /// value, for the board filters. A draft's title comes as `draftTitle`: under `title` it
    /// would change the line 0.3.1 printed for a draft, which has none.
    /// #890: `states` picks live items (GitHub's default), archived ones, or both, and then each
    /// item says which it is (`isArchived`). The live listing sends the query 0.3.2 sent, with
    /// neither, so it asks nothing a GitHub without them (an older GHE) would refuse.
    pub async fn list_project_items(
        &self,
        auth: &Grant,
        project_id: &str,
        first: u32,
        after: Option<&str>,
        states: ItemStates,
    ) -> Result<Value, GhError> {
        auth.ensure(Resource::Project, Action::Read)?;
        /// Field values fetched per item. #827: GitHub's most for a connection, and past the
        /// number of fields a board can have, so no value of an item is left out of the listing.
        /// The labels (at most 100 on an issue) and assignees (at most 10) are asked for the
        /// same way.
        const FIELDS_PER_ITEM: u32 = 100;
        let mut vars = json!({"project": project_id, "first": first, "after": after, "fields": FIELDS_PER_ITEM});
        let Some(wanted) = states.archived_states() else {
            return self.graphql(PROJECT_ITEMS_QUERY, vars).await;
        };
        vars["archived"] = json!(wanted);
        self.graphql(&archived_items_query(PROJECT_ITEMS_QUERY), vars)
            .await
    }

    /// #890: archive an item on a board, or bring it back. GitHub keeps an archived item with its
    /// field values; `project list --archived` lists it. Answers the item's id.
    pub async fn archive_project_item(
        &self,
        auth: &Grant,
        project_id: &str,
        item_id: &str,
        archive: bool,
    ) -> Result<String, GhError> {
        auth.ensure(Resource::Project, Action::UpdateItem)?;
        const ARCHIVE: &str = "mutation($project:ID!,$item:ID!){ archiveProjectV2Item(input:{projectId:$project,itemId:$item}){ item{ id } } }";
        const UNARCHIVE: &str = "mutation($project:ID!,$item:ID!){ unarchiveProjectV2Item(input:{projectId:$project,itemId:$item}){ item{ id } } }";
        let (q, key) = if archive {
            (ARCHIVE, "archiveProjectV2Item")
        } else {
            (UNARCHIVE, "unarchiveProjectV2Item")
        };
        let out = self
            .graphql(q, json!({"project": project_id, "item": item_id}))
            .await?;
        out.pointer(&format!("/data/{key}/item/id"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| GhError::Graphql("no item id in response".into()))
    }

    /// 0.2.7: the fields of a project board, with the option ids of every single-select.
    ///
    /// `project update-item` needs a `field_id`, and for a single-select the option's id rather
    /// than its name. Without this the ids had to come from a human, which made the update
    /// command unusable on its own.
    ///
    /// #827: every field, `first` a page, following the cursor: a field past the first page is
    /// one `update-item` could not be pointed at. Within one request's budget; past it, an error
    /// rather than a board with fields missing.
    pub async fn list_project_fields(
        &self,
        auth: &Grant,
        project_id: &str,
        first: u32,
    ) -> Result<Value, GhError> {
        auth.ensure(Resource::Project, Action::Read)?;
        const Q: &str = "query($project:ID!,$first:Int!,$after:String){ node(id:$project){ ... on ProjectV2 { title fields(first:$first,after:$after){ pageInfo{ hasNextPage endCursor } nodes{ ... on ProjectV2FieldCommon { id name dataType } ... on ProjectV2SingleSelectField { id name dataType options{ id name } } ... on ProjectV2IterationField { id name dataType configuration{ iterations{ id title } } } } } } } }";
        let budget = Budget::standard();
        let mut after: Option<String> = None;
        let mut first_answer: Option<Value> = None;
        let mut nodes: Vec<Value> = Vec::new();
        loop {
            if !budget.take() {
                return Err(GhError::Unfinished(format!(
                    "the fields of this board: GitHub holds more than the relay reads for one \
                     request ({}); the {} read so far are not all of them",
                    budget.describe(),
                    nodes.len()
                )));
            }
            let out = self
                .graphql_within(
                    Q,
                    json!({"project": project_id, "first": first, "after": after}),
                    &budget,
                )
                .await?;
            nodes.extend(
                out.pointer("/data/node/fields/nodes")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
            );
            let page = out.pointer("/data/node/fields/pageInfo");
            let more = page
                .and_then(|p| p.get("hasNextPage"))
                .and_then(Value::as_bool)
                == Some(true);
            let end = page
                .and_then(|p| p.get("endCursor"))
                .and_then(Value::as_str)
                .map(str::to_string);
            first_answer.get_or_insert(out);
            if !more || end.is_none() || end == after {
                break;
            }
            after = end;
        }
        // The first answer, with every page's fields under it
        let mut raw = first_answer.unwrap_or(Value::Null);
        if let Some(fields) = raw.pointer_mut("/data/node/fields") {
            fields["nodes"] = Value::Array(nodes);
            if let Some(o) = fields.as_object_mut() {
                o.remove("pageInfo");
            }
        }
        Ok(raw)
    }

    /// 0.2.7: resolve `orgs/<org>/projects/<n>` (or the user form) to its Projects v2 node id.
    ///
    /// The node id is what every Projects mutation takes, and it appears nowhere a person can copy
    /// it from, so the operator writes the board the way its URL reads and the relay looks it up
    /// once at startup. No agent proof: this runs before any agent is served, from the same place
    /// that reads the configuration.
    pub async fn resolve_project_board(
        &self,
        org: Option<&str>,
        user: Option<&str>,
        number: u32,
    ) -> Result<String, GhError> {
        const Q_ORG: &str = "query($login:String!,$number:Int!){ organization(login:$login){ projectV2(number:$number){ id } } }";
        const Q_USER: &str = "query($login:String!,$number:Int!){ user(login:$login){ projectV2(number:$number){ id } } }";
        let (q, login, owner_key) = match (org, user) {
            (Some(o), None) => (Q_ORG, o, "organization"),
            (None, Some(u)) => (Q_USER, u, "user"),
            _ => {
                return Err(GhError::Parse(
                    "project board needs exactly one of org / user".into(),
                ))
            }
        };
        let out = self
            .graphql(q, json!({"login": login, "number": number}))
            .await?;
        out.get("data")
            .and_then(|d| d.get(owner_key))
            .and_then(|o| o.get("projectV2"))
            .and_then(|p| p.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                GhError::Parse(format!(
                    "no Projects v2 board number {number} for {login}; check the number in its URL and that the upstream token can see it"
                ))
            })
    }

    /// 0.2.7: search issues and pull requests across the project's repositories.
    ///
    /// Unlike every other operation this is not addressed to one repository, so the project's
    /// repositories are appended to the query as `repo:` qualifiers. That is the scoping. The
    /// caller's own text is still their own — someone can write `repo:other/thing` and GitHub will
    /// honour it — so whatever comes back is filtered again against the project before it is
    /// returned. Two layers, because the first one is a request and the second one is a fact.
    pub async fn search_issues(
        &self,
        auth: &Grant,
        repos: &[String],
        query: &str,
        limit: u32,
        from: Option<PageCursor>,
    ) -> Result<Page<SearchHit>, GhError> {
        auth.ensure(Resource::Search, Action::Read)?;
        let scope: Vec<String> = repos.iter().map(|r| format!("repo:{r}")).collect();
        if scope.is_empty() {
            return Ok(Page {
                items: Vec::new(),
                next: None,
                total: None,
            });
        }
        // `a OR b` over repo: qualifiers is how the search API takes several repositories
        let scoped = format!("{query} {}", scope.join(" "));
        let path = format!(
            "/search/issues?q={}&per_page={{per_page}}",
            url_escape(&scoped)
        );
        // #827: a page of `limit` (GitHub's most, 100, at a time), and the cursor of the next.
        // GitHub's search itself stops at its first 1000 results; its `Link` header names no
        // page past them, so neither does the cursor
        let window = self
            .rest_window(
                &path,
                Some("items"),
                limit.clamp(1, 100) as usize,
                from,
                |_| true,
                &Budget::standard(),
                Some(SEARCH_SERVES),
            )
            .await?;
        let mut hits = Vec::new();
        for it in window.items {
            // repository_url is `…/repos/<owner>/<name>`; the search API gives no plain full name
            let repo = it
                .get("repository_url")
                .and_then(Value::as_str)
                .and_then(|u| {
                    let mut parts = u.rsplitn(3, '/');
                    let name = parts.next()?;
                    let owner = parts.next()?;
                    Some(format!("{owner}/{name}"))
                })
                .unwrap_or_default();
            if !repos.iter().any(|r| r.eq_ignore_ascii_case(&repo)) {
                // A result from outside the project: the query was scoped, so this means the
                // caller wrote their own repo: qualifier. Drop it rather than report it.
                continue;
            }
            hits.push(SearchHit {
                number: it.get("number").and_then(Value::as_u64).unwrap_or(0),
                title: it
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                state: it
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                kind: if it.get("pull_request").is_some() {
                    "pr".to_string()
                } else {
                    "issue".to_string()
                },
                repository: repo,
                author: it
                    .get("user")
                    .and_then(|u| u.get("login"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                html_url: it
                    .get("html_url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                updated_at: it
                    .get("updated_at")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                assignees: logins(it.get("assignees")),
                milestone: milestone_title(&it),
            });
        }
        Ok(Page {
            items: hits,
            next: window.next.map(|c| c.to_string()),
            total: window.total,
        })
    }

    /// 0.2.9: the vocabularies a repository defines — labels, the people who may be assigned, and
    /// the open milestones.
    ///
    /// `issue label` and `issue assign` take free text today, so an agent guesses: GitHub silently
    /// creates a label that does not exist, and 422s on an assignee who cannot be assigned. This is
    /// what `repo:read` is for; until now that key was declared and nothing checked it.
    ///
    /// #827: every page of each, not the first hundred: a label the agent is not shown is one it
    /// creates again. A list longer than one request reads is reported as that list's error,
    /// like any other failure, never as a shorter list.
    pub async fn repo_vocabulary(&self, auth: &Grant) -> Result<Value, GhError> {
        auth.ensure(Resource::Repo, Action::Read)?;
        // GitHub's largest page: these are names, small
        let n = 100;
        let repo = auth.repo();
        let clock = Budget::standard();
        // Three independent reads; a failure on one should not lose the others
        let labels = self
            .rest_all(
                &format!("/repos/{repo}/labels?per_page={n}"),
                None,
                "the labels",
                &clock,
            )
            .await
            .map(Value::from);
        let assignees = self
            .rest_all(
                &format!("/repos/{repo}/assignees?per_page={n}"),
                None,
                "the assignable users",
                &clock.sharing_clock(paging::WALK_PAGES),
            )
            .await
            .map(Value::from);
        let milestones = self
            .rest_all(
                &format!("/repos/{repo}/milestones?state=open&per_page={n}"),
                None,
                "the open milestones",
                &clock.sharing_clock(paging::WALK_PAGES),
            )
            .await
            .map(Value::from);
        // A failed read reports the failure rather than an empty list. This command exists so
        // an agent can reuse the labels a repository already has; told there are none, it
        // creates new ones, and GitHub accepts an unknown label name silently — the very
        // mistake the command is here to prevent.
        let field = |r: Result<Value, GhError>, key: &str| -> Value {
            match r {
                Ok(v) => json!(v
                    .as_array()
                    .map(|a| a
                        .iter()
                        .filter_map(|x| x.get(key).and_then(Value::as_str))
                        .map(str::to_string)
                        .collect::<Vec<_>>())
                    .unwrap_or_default()),
                Err(e) => json!({ "error": e.to_string() }),
            }
        };
        Ok(json!({
            "labels": field(labels, "name"),
            "assignees": field(assignees, "login"),
            "milestones": field(milestones, "title"),
        }))
    }

    // ---- For the operator (no proof required; never called from the agent path) ----

    /// Which upstream identity the relay acts as.
    pub async fn whoami(&self) -> Result<String, GhError> {
        let out: Value = self.rest("GET", "/user", None).await?;
        out.get("login")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| GhError::Parse("no login in /user".into()))
    }

    /// Upstream SSH host keys (`ssh_keys` from `GET /meta`). Used to generate known_hosts.
    pub async fn meta_ssh_keys(&self) -> Result<Vec<String>, GhError> {
        let out: Value = self.rest("GET", "/meta", None).await?;
        Ok(out
            .get("ssh_keys")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default())
    }

    // ---- Lower layer ----

    fn api_url(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.api_base.as_str().trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    async fn rest<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        payload: Option<Value>,
    ) -> Result<T, GhError> {
        let req = self.rest_request(method, path, payload).await?;
        self.send(req, method, path).await
    }

    /// #778: a GET of one page of a REST listing, and its `Link` header. GitHub sends none when
    /// the listing fits on one page.
    async fn rest_page_and_link(&self, path: &str) -> Result<(Value, Option<String>), GhError> {
        let req = self.rest_request("GET", path, None).await?;
        let (body, link) = self.send_raw_link(req, "GET", path).await?;
        let value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body)
                .map_err(|e| GhError::Parse(format!("{e}: {}", truncate(&body))))?
        };
        Ok((value, link))
    }

    /// #827: a GET of one page within `budget`'s time: cut off when the walk's time is up, so a
    /// slow upstream cannot hold one agent request past the agent's own wait. The page itself is
    /// not counted here; [`Budget::take`] is, before the walk asks for one.
    async fn get_within(
        &self,
        path: &str,
        budget: &Budget,
    ) -> Result<(Value, Option<String>), GhError> {
        let req = self
            .rest_request("GET", path, None)
            .await?
            .timeout(budget.time_left());
        let (body, link) = self.send_raw_link(req, "GET", path).await?;
        let value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body)
                .map_err(|e| GhError::Parse(format!("{e}: {}", truncate(&body))))?
        };
        Ok((value, link))
    }

    async fn rest_request(
        &self,
        method: &str,
        path: &str,
        payload: Option<Value>,
    ) -> Result<reqwest::RequestBuilder, GhError> {
        let token = self.tokens.token().await?;
        let m = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| GhError::Parse(e.to_string()))?;
        let mut req = self
            .http
            .request(m, self.api_url(path))
            .bearer_auth(&token)
            .header(reqwest::header::USER_AGENT, http::USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION);
        if let Some(p) = payload {
            req = req.json(&p);
        }
        Ok(req)
    }

    /// #827: one page of a REST listing an agent reads: up to `want` items that `keep` admits,
    /// starting at `from` (None: the start), and the cursor of the next page while GitHub holds
    /// more. `path` has `{per_page}` where the page size goes; `items` is the key the array is
    /// under, or None for an answer that is the array.
    ///
    /// #730: an upstream page is at most [`LIST_PAGE`] long, since each item can carry a long
    /// body; a page of `want` is read a few upstream pages at a time. Within `budget` — past it
    /// the page comes back short, with the cursor of where it stopped, so nothing is out of
    /// reach. The next upstream page is read only when the `Link` header names one, so a listing
    /// that fits on one page is one request.
    ///
    /// `serves` is how many items the upstream serves at most whatever the page (search: 1000).
    /// The page size then divides it, so the last page ends on it, and no page past it is asked
    /// for: GitHub refuses one.
    #[allow(clippy::too_many_arguments)]
    async fn rest_window(
        &self,
        path: &str,
        items: Option<&str>,
        want: usize,
        from: Option<PageCursor>,
        keep: impl Fn(&Value) -> bool,
        budget: &Budget,
        serves: Option<usize>,
    ) -> Result<Window, GhError> {
        let want = want.max(1);
        let natural = want.min(LIST_PAGE);
        let per_page = from.map_or_else(
            || match serves {
                Some(s) => (1..=natural).rev().find(|d| s % d == 0).unwrap_or(1) as u32,
                None => natural as u32,
            },
            |c| c.per_page,
        );
        let (mut page, mut skip) = from.map_or((1, 0), |c| (c.page, c.skip));
        let path = path.replace("{per_page}", &per_page.to_string());
        let mut out = Window::default();
        loop {
            if !budget.take() {
                out.next = Some(PageCursor {
                    page,
                    skip,
                    per_page,
                });
                return Ok(out);
            }
            // The first page is asked for as it always was
            let p = if page == 1 {
                path.clone()
            } else {
                format!("{path}&page={page}")
            };
            let (answer, link) = self
                .get_within(&p, budget)
                .await
                .map_err(GhError::in_list)?;
            if out.total.is_none() {
                out.total = answer.get("total_count").and_then(Value::as_u64);
            }
            let batch = match items {
                Some(k) => answer.get(k),
                None => Some(&answer),
            }
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
            let within = serves.is_none_or(|s| (page as usize) * (per_page as usize) < s);
            let more = within && link.as_deref().is_some_and(has_next);
            for (i, item) in batch.iter().enumerate().skip(skip as usize) {
                if !keep(item) {
                    continue;
                }
                out.items.push(item.clone());
                if out.items.len() == want {
                    out.next = if batch[i + 1..].iter().any(&keep) {
                        Some(PageCursor {
                            page,
                            skip: (i + 1) as u32,
                            per_page,
                        })
                    } else if more {
                        Some(PageCursor {
                            page: page + 1,
                            skip: 0,
                            per_page,
                        })
                    } else {
                        None
                    };
                    return Ok(out);
                }
            }
            if !more {
                return Ok(out);
            }
            page += 1;
            skip = 0;
        }
    }

    /// #827: every page of a REST listing the relay reads to answer something else, in order,
    /// until GitHub names no next page. `path` has a query string; `items` is the key the array
    /// is under, or None for an answer that is the array. `f` is handed each page and returns
    /// true to stop there (what it looked for is found).
    ///
    /// The next page is asked for with the `page=` or `after=` of the `Link` header's `next`, on
    /// this path. Past `budget` it is [`GhError::Unfinished`] naming `what`: the part that was
    /// read is not the answer.
    async fn rest_each(
        &self,
        path: &str,
        items: Option<&str>,
        what: &str,
        budget: &Budget,
        mut f: impl FnMut(Vec<Value>) -> bool,
    ) -> Result<(), GhError> {
        let mut next: Option<String> = None;
        let mut read = 0usize;
        let mut total: Option<u64> = None;
        loop {
            if !budget.take() {
                return Err(GhError::Unfinished(format!(
                    "{what}: GitHub holds more than the relay reads for one request ({}); \
                     the {read} read so far are not all of them, so there is no answer",
                    budget.describe()
                )));
            }
            let p = match &next {
                None => path.to_string(),
                Some(q) => format!("{path}&{q}"),
            };
            let (answer, link) = self.get_within(&p, budget).await?;
            if total.is_none() {
                total = answer.get("total_count").and_then(Value::as_u64);
            }
            let batch = match items {
                Some(k) => answer.get(k),
                None => Some(&answer),
            }
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
            read += batch.len();
            if f(batch) {
                return Ok(());
            }
            if !link.as_deref().is_some_and(has_next) {
                // A listing that counts itself and holds more than its pages gave: the pages
                // did not say where the rest is, and a part is not the answer
                if let Some(t) = total.filter(|t| (read as u64) < *t) {
                    return Err(GhError::Unfinished(format!(
                        "{what}: GitHub counts {t} but its pages held {read}, so there is no answer"
                    )));
                }
                return Ok(());
            }
            let Some(q) = link.as_deref().and_then(paging::next_param) else {
                return Err(GhError::Unfinished(format!(
                    "{what}: GitHub says there is a next page but not how to ask for it; the \
                     {read} read so far are not all of them, so there is no answer"
                )));
            };
            next = Some(q);
        }
    }

    /// #827: [`Self::rest_each`] to the end, every item.
    async fn rest_all(
        &self,
        path: &str,
        items: Option<&str>,
        what: &str,
        budget: &Budget,
    ) -> Result<Vec<Value>, GhError> {
        let mut out = Vec::new();
        self.rest_each(path, items, what, budget, |batch| {
            out.extend(batch);
            false
        })
        .await?;
        Ok(out)
    }

    /// #778: the oldest `limit` (at most [`COMMENTS_MAX`]) comments of a comment listing, walked
    /// a page at a time, and whether GitHub holds more than that. `path` has no query string.
    ///
    /// One more than `limit` is asked for, so "there are more" is told from "that was all"
    /// without a count GitHub does not give: a source that holds exactly `limit` costs one short
    /// page more when `limit` fills whole pages, and nothing more otherwise.
    ///
    /// #827: from `offset` on: the oldest `offset` are skipped, read as whole pages of GitHub's
    /// largest so that the offset falls inside one, so the walk costs what reading `limit` does
    /// plus at most one page.
    async fn comment_pages(
        &self,
        path: &str,
        limit: u32,
        offset: u32,
        clock: &Budget,
    ) -> Result<(Vec<Value>, bool), GhError> {
        let limit = limit.clamp(1, COMMENTS_MAX) as usize;
        // Fixed for the whole walk: `page` counts in pages of this size
        let per_page = if offset == 0 {
            (limit + 1).min(COMMENTS_PER_PAGE as usize)
        } else {
            COMMENTS_PER_PAGE as usize
        };
        let first = offset as usize / per_page + 1;
        let mut skip = offset as usize % per_page;
        let mut out = Vec::new();
        for page in first.. {
            let (answer, _) = self
                .get_within(&format!("{path}?per_page={per_page}&page={page}"), clock)
                .await
                .map_err(GhError::in_list)?;
            let got = answer.as_array().cloned().unwrap_or_default();
            let n = got.len();
            out.extend(got.into_iter().skip(skip));
            skip = 0;
            if n < per_page || out.len() > limit {
                break;
            }
        }
        let more = out.len() > limit;
        out.truncate(limit);
        Ok((out, more))
    }

    /// #778: one end of a comment listing.
    ///
    /// #827: each page on `clock`, the request's, so that one request reading three sources and
    /// the review conversations stays within the agent's wait.
    async fn comment_window(
        &self,
        path: &str,
        window: CommentWindow,
        clock: &Budget,
    ) -> Result<(Vec<Value>, bool), GhError> {
        match window {
            CommentWindow::Oldest(n) => self.comment_pages(path, n, 0, clock).await,
            CommentWindow::Newest(n) => self.comment_pages_last(path, n, clock).await,
            CommentWindow::Skip { offset, count } => {
                self.comment_pages(path, count, offset, clock).await
            }
        }
    }

    /// #778: the newest `last` (at most [`COMMENTS_MAX`]) comments of a comment listing, oldest
    /// of them first, and whether GitHub holds older ones. `path` has no query string.
    ///
    /// None of the three comment listings can be asked for newest first, so the walk goes from
    /// the end: the first page says in its `Link` header which page is the last, and the pages
    /// are read from there back, only as far as `last` (and one more, to tell whether there is
    /// more) needs. A listing of one page is that one request.
    async fn comment_pages_last(
        &self,
        path: &str,
        last: u32,
        clock: &Budget,
    ) -> Result<(Vec<Value>, bool), GhError> {
        let want = last.clamp(1, COMMENTS_MAX) as usize;
        let per_page = COMMENTS_PER_PAGE;
        let page_at = |page: u32| format!("{path}?per_page={per_page}&page={page}");
        let (first, link) = self
            .get_within(&page_at(1), clock)
            .await
            .map_err(GhError::in_list)?;
        let first = first.as_array().cloned().unwrap_or_default();
        let Some(last_page) = link.as_deref().and_then(last_page) else {
            if link.is_none() || first.len() < per_page as usize {
                // The only page: GitHub sends no `Link` header for it
                let more = first.len() > want;
                let skip = first.len().saturating_sub(want);
                return Ok((first.into_iter().skip(skip).collect(), more));
            }
            // A full page with no `rel="last"` to say where the end is. Not labelled newest on
            // a guess: the listing is read forward to its end, within the budget, and refused
            // past it.
            return self
                .comment_pages_forward_tail(path, first, want, clock)
                .await;
        };
        // Newest page first; each page itself oldest first
        let mut pages: Vec<Vec<Value>> = Vec::new();
        let mut got = 0;
        let mut page = last_page;
        // Bounded in requests too, not only by `got`: a run of empty pages (comments deleted
        // between the reads) must not walk a long listing back one request at a time
        let mut budget = COMMENTS_PAGES + 1;
        while page > 1 && got < want && budget > 0 {
            budget -= 1;
            let (answer, _) = self
                .get_within(&page_at(page), clock)
                .await
                .map_err(GhError::in_list)?;
            let batch = answer.as_array().cloned().unwrap_or_default();
            got += batch.len();
            pages.push(batch);
            page -= 1;
        }
        // Page 1 is already in hand, so reaching it costs nothing more
        if page == 1 {
            pages.push(first);
        }
        let mut out: Vec<Value> = pages.into_iter().rev().flatten().collect();
        // Pages left unread before the window are a full page 1 at least
        let more = out.len() > want || page > 1;
        out.drain(..out.len().saturating_sub(want));
        Ok((out, more))
    }

    /// #778: the newest `want` of a listing whose first page gave no `rel="last"`, read from the
    /// front: every page up to a short one, within [`COMMENTS_PAGES`] more. A listing still
    /// going at the end of that is refused rather than shown as its newest.
    async fn comment_pages_forward_tail(
        &self,
        path: &str,
        first: Vec<Value>,
        want: usize,
        clock: &Budget,
    ) -> Result<(Vec<Value>, bool), GhError> {
        let per_page = COMMENTS_PER_PAGE as usize;
        let mut out = first;
        for page in 2..=COMMENTS_PAGES + 1 {
            let (answer, _) = self
                .get_within(&format!("{path}?per_page={per_page}&page={page}"), clock)
                .await
                .map_err(GhError::in_list)?;
            let batch = answer.as_array().cloned().unwrap_or_default();
            let short = batch.len() < per_page;
            out.extend(batch);
            if short {
                let more = out.len() > want;
                out.drain(..out.len().saturating_sub(want));
                return Ok((out, more));
            }
        }
        Err(GhError::Parse(format!(
            "GitHub did not say which page of this listing is the last, and it runs past the \
             {} comments the relay reads, so its newest cannot be told; use --limit",
            COMMENTS_MAX + COMMENTS_PER_PAGE
        )))
    }

    /// Endpoints that return plain text (Actions job logs and the like).
    ///
    /// #485: GitHub answers a job's log with a redirect to a storage host. The client follows a
    /// redirect only on the API's own origin (`http::build_client`), so that one arrives here as
    /// the 3xx: the token stays behind, and the `Location` goes to the fetcher — or, with none
    /// (a sidecar), back to the caller as [`GhError::Elsewhere`].
    async fn rest_text(&self, method: &str, path: &str) -> Result<String, GhError> {
        let token = self.tokens.token().await?;
        let m = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| GhError::Parse(e.to_string()))?;
        let req = self
            .http
            .request(m, self.api_url(path))
            .bearer_auth(&token)
            .header(reqwest::header::USER_AGENT, http::USER_AGENT)
            .header("X-GitHub-Api-Version", API_VERSION);
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let audit_path = path.split('?').next().unwrap_or(path);
        if resp.status().is_redirection() {
            self.calls.api_call(self.route, method, audit_path, status);
            let Some(location) = redirect::location(&resp) else {
                return Err(GhError::Status {
                    method: method.to_string(),
                    path: audit_path.to_string(),
                    status,
                    body: "a redirect without a usable Location".into(),
                });
            };
            let body = match &self.fetcher {
                Some(f) => f.fetch(&location, CI_LOG_CAP, &[]).await?,
                None => return Err(GhError::Elsewhere(location)),
            };
            return Ok(String::from_utf8_lossy(&body).into_owned());
        }
        let body = read_limited(resp, CI_LOG_CAP).await?;
        self.calls.api_call(self.route, method, audit_path, status);
        if status >= 400 {
            return Err(GhError::Status {
                method: method.to_string(),
                path: audit_path.to_string(),
                status,
                body: truncate(&body),
            });
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    async fn graphql(&self, query: &str, variables: Value) -> Result<Value, GhError> {
        self.graphql_timed(query, variables, None).await
    }

    /// #827: [`Self::graphql`] for one page of a walk: cut off when `budget`'s time is up.
    async fn graphql_within(
        &self,
        query: &str,
        variables: Value,
        budget: &Budget,
    ) -> Result<Value, GhError> {
        self.graphql_timed(query, variables, Some(budget.time_left()))
            .await
    }

    /// #827: the whole answer, `errors` and all, for a caller that tells GitHub's errors apart.
    async fn graphql_answer(&self, query: &str, variables: Value) -> Result<Value, GhError> {
        let token = self.tokens.token().await?;
        let req = self
            .http
            .post(self.graphql_base.clone())
            .bearer_auth(&token)
            .header(reqwest::header::USER_AGENT, http::USER_AGENT)
            .header("X-GitHub-Api-Version", API_VERSION)
            .json(&json!({"query": query, "variables": variables}));
        self.send(req, "POST", "/graphql").await
    }

    async fn graphql_timed(
        &self,
        query: &str,
        variables: Value,
        timeout: Option<std::time::Duration>,
    ) -> Result<Value, GhError> {
        let token = self.tokens.token().await?;
        let mut req = self
            .http
            .post(self.graphql_base.clone())
            .bearer_auth(&token)
            .header(reqwest::header::USER_AGENT, http::USER_AGENT)
            .header("X-GitHub-Api-Version", API_VERSION)
            .json(&json!({"query": query, "variables": variables}));
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        let out: Value = self.send(req, "POST", "/graphql").await?;
        if let Some(errs) = out.get("errors").and_then(Value::as_array) {
            if let Some(first) = errs.first() {
                let msg = first
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error");
                return Err(GhError::Graphql(msg.to_string()));
            }
        }
        Ok(out)
    }

    async fn send<T: DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
        method: &str,
        path: &str,
    ) -> Result<T, GhError> {
        let body = self.send_raw(req, method, path).await?;
        if body.is_empty() {
            // 204 and similar: yield null if the caller expects a Value.
            return serde_json::from_value(Value::Null).map_err(|e| GhError::Parse(e.to_string()));
        }
        serde_json::from_slice(&body)
            .map_err(|e| GhError::Parse(format!("{e}: {}", truncate(&body))))
    }

    /// The body of a successful answer, whole: a redirect, an error status or an answer past the
    /// response cap is an error here.
    async fn send_raw(
        &self,
        req: reqwest::RequestBuilder,
        method: &str,
        path: &str,
    ) -> Result<Vec<u8>, GhError> {
        Ok(self.send_raw_link(req, method, path).await?.0)
    }

    /// `send_raw`, and the answer's `Link` header: where a listing's other pages are.
    async fn send_raw_link(
        &self,
        req: reqwest::RequestBuilder,
        method: &str,
        path: &str,
    ) -> Result<(Vec<u8>, Option<String>), GhError> {
        let resp = req.send().await?;
        let link = resp
            .headers()
            .get(reqwest::header::LINK)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let status = resp.status().as_u16();
        // #485: a redirect off the API's origin is not followed (`http::build_client`). No JSON
        // endpoint the relay calls answers with one; say so rather than parse an empty body
        let off_origin = redirect::location(&resp).map(|to| {
            format!(
                "a redirect to {}, which the relay does not follow",
                to.host_str().unwrap_or("another host")
            )
        });
        let (body, cut) = read_capped(resp, self.response_cap).await?;
        // The query string is not worth auditing (the values are long).
        let audit_path = path.split('?').next().unwrap_or(path);
        self.calls.api_call(self.route, method, audit_path, status);
        // #730: an answer cut at the cap is not JSON. An error body is only shown, so it may be
        if cut && status < 400 && off_origin.is_none() {
            return Err(GhError::TooLarge {
                method: method.to_string(),
                path: audit_path.to_string(),
                cap: self.response_cap,
                list: false,
            });
        }
        if let Some(why) = off_origin {
            return Err(GhError::Status {
                method: method.to_string(),
                path: audit_path.to_string(),
                status,
                body: why,
            });
        }
        if status >= 400 {
            return Err(GhError::Status {
                method: method.to_string(),
                path: audit_path.to_string(),
                status,
                body: truncate(&body),
            });
        }
        Ok((body, link))
    }
}

/// #778: the page number of a `Link` header's `rel="last"` target, as GitHub writes it:
/// `<https://api.github.com/…/comments?per_page=100&page=3>; rel="last"`.
fn last_page(link: &str) -> Option<u32> {
    link.split(',').find_map(|part| {
        let (target, rel) = part.split_once(';')?;
        if !rel.split(';').any(|r| r.trim() == "rel=\"last\"") {
            return None;
        }
        let url = target.trim().strip_prefix('<')?.strip_suffix('>')?;
        url.split_once('?')?
            .1
            .split('&')
            .find_map(|kv| kv.strip_prefix("page="))?
            .parse()
            .ok()
    })
}

/// 0.2.8: read and list operations.
///
/// Everything here reads, so each method proves `Read` on its resource and nothing more. The only
/// agent-supplied text reaching upstream is a query VALUE (`state`, `base`, `labels`, `assignee`),
/// which goes through `url_escape`; the numbers are `u64` and cannot leave their path segment.
impl GitHub {
    /// The whole pull request, including the counts GitHub attaches to it.
    pub async fn pull_request_view(&self, auth: &Grant, number: u64) -> Result<PrView, GhError> {
        auth.ensure(Resource::Pr, Action::Read)?;
        let pr: Value = self
            .rest(
                "GET",
                &format!("/repos/{}/pulls/{number}", auth.repo()),
                None,
            )
            .await?;
        Ok(PrView {
            number: pr.get("number").and_then(Value::as_u64).unwrap_or(number),
            node_id: str_at(&pr, "node_id"),
            title: str_at(&pr, "title"),
            body: pr
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            state: str_at(&pr, "state"),
            draft: pr.get("draft").and_then(Value::as_bool).unwrap_or(false),
            merged: pr.get("merged").and_then(Value::as_bool).unwrap_or(false),
            head: pointer_str(&pr, "/head/ref"),
            base: pointer_str(&pr, "/base/ref"),
            author: pointer_str(&pr, "/user/login"),
            html_url: str_at(&pr, "html_url"),
            comments: u64_at(&pr, "comments"),
            review_comments: u64_at(&pr, "review_comments"),
            changed_files: u64_at(&pr, "changed_files"),
            additions: u64_at(&pr, "additions"),
            deletions: u64_at(&pr, "deletions"),
        })
    }

    /// Everything said on a pull request, from the three places GitHub keeps it, as one list
    /// ordered by creation time: the conversation, the review submissions, and the comments on the
    /// diff. Reading only one of them misses most of a review.
    ///
    /// #778: the oldest or the newest `n` of each source, read page by page, and whether any of
    /// the three held more than that — so a reader can be told there is more and how to read it,
    /// instead of seeing the window as the whole review.
    pub async fn pull_request_comments(
        &self,
        auth: &Grant,
        number: u64,
        window: CommentWindow,
    ) -> Result<CommentsRead, GhError> {
        auth.ensure(Resource::Pr, Action::Read)?;
        let repo = auth.repo();
        // #827: one clock for the three sources and the review conversations
        let clock = Budget::standard();
        // Oldest first: GitHub orders these ascending and the relay asks for no other order.
        let mut out: Vec<CommentItem> = Vec::new();

        let (conv, conv_more) = self
            .comment_window(
                &format!("/repos/{repo}/issues/{number}/comments"),
                window,
                &clock,
            )
            .await?;
        for c in &conv {
            out.push(CommentItem {
                kind: "comment".into(),
                author: pointer_str(c, "/user/login"),
                created_at: str_at(c, "created_at"),
                body: str_at(c, "body"),
                state: None,
                path: None,
                line: None,
                in_reply_to_id: None,
                id: None,
                review_id: None,
                thread_id: None,
                resolved: None,
            });
        }

        let (reviews, reviews_more) = self
            .comment_window(
                &format!("/repos/{repo}/pulls/{number}/reviews"),
                window,
                &clock,
            )
            .await?;
        for r in &reviews {
            let body = str_at(r, "body");
            let state = str_at(r, "state");
            // A COMMENTED review with no body is just the envelope around the inline comments
            // below. It carries nothing to read on its own, but it is what they hang from, so it
            // is kept and the renderer drops it when it turns out to have none (#165).
            let empty_envelope = body.is_empty() && state == "COMMENTED";
            out.push(CommentItem {
                kind: if empty_envelope {
                    "review_envelope".into()
                } else {
                    "review".into()
                },
                author: pointer_str(r, "/user/login"),
                // A review is stamped when it is submitted; a pending one has no timestamp.
                created_at: str_at(r, "submitted_at"),
                body,
                state: Some(state),
                path: None,
                line: None,
                in_reply_to_id: None,
                id: None,
                review_id: r.get("id").and_then(Value::as_u64),
                thread_id: None,
                resolved: None,
            });
        }

        let (inline, inline_more) = self
            .comment_window(
                &format!("/repos/{repo}/pulls/{number}/comments"),
                window,
                &clock,
            )
            .await?;
        for c in &inline {
            out.push(CommentItem {
                kind: "inline".into(),
                author: pointer_str(c, "/user/login"),
                created_at: str_at(c, "created_at"),
                body: str_at(c, "body"),
                state: None,
                path: c.get("path").and_then(Value::as_str).map(str::to_string),
                // `line` is null on a comment left against an outdated diff; original_line still has it.
                line: c
                    .get("line")
                    .and_then(Value::as_u64)
                    .or_else(|| c.get("original_line").and_then(Value::as_u64)),
                in_reply_to_id: c.get("in_reply_to_id").and_then(Value::as_u64),
                id: c.get("id").and_then(Value::as_u64),
                review_id: c.get("pull_request_review_id").and_then(Value::as_u64),
                thread_id: None,
                resolved: None,
            });
        }

        // 0.2.59: a line comment's review conversation. REST knows nothing about one — it has no
        // thread id in any of its payloads — so it comes from GraphQL and is joined on the
        // comment's own numeric id, which GraphQL repeats as `databaseId`. Only asked for when
        // there are line comments to attach it to: a pull request with none needs no second call.
        //
        // Asked for by the page, not by `limit`: `limit` counts comments and this counts threads,
        // and a comment that came back with no thread beside it reads as one that cannot be
        // resolved. So the walk follows the cursor to its budget rather than being cut to the
        // caller's number, and costs the one request when one page holds them all.
        //
        // #778: walked from the end the window was read from, so a `--last` read reaches the
        // newest conversations however many came before them.
        let mut threads_cut = false;
        if out.iter().any(|c| c.kind == "inline") {
            let from_end = matches!(window, CommentWindow::Newest(_));
            let (threads, cut) = self
                .review_threads(
                    auth,
                    number,
                    &clock.sharing_clock(THREADS_PAGES),
                    THREADS_PER_PAGE,
                    from_end,
                )
                .await?;
            // #778: the thread read holds both ends of each conversation, and a paged read can
            // show a comment from its middle. Its reply chain still leads to the conversation's
            // opening comment, which is always in the thread read: the chain is followed through
            // the line comments read here. In an oldest-first window every comment on the chain
            // is older than the one shown, so inside the window too.
            let parent: HashMap<u64, u64> = out
                .iter()
                .filter(|c| c.kind == "inline")
                .filter_map(|c| Some((c.id?, c.in_reply_to_id?)))
                .collect();
            let thread_of = |id: u64| -> Option<(String, bool)> {
                let mut cur = id;
                // Bounded by the chain's length, so a loop in what GitHub sent cannot spin
                for _ in 0..=parent.len() {
                    if let Some(t) = threads.get(&cur) {
                        return Some(t.clone());
                    }
                    cur = *parent.get(&cur)?;
                }
                None
            };
            for c in out.iter_mut().filter(|c| c.kind == "inline") {
                if let Some((tid, done)) = c.id.and_then(thread_of) {
                    c.thread_id = Some(tid);
                    c.resolved = Some(done);
                }
            }
            // A comment shown without a thread id, on a pull request whose conversations ran
            // past the walk: said, so it is not read as one that cannot be resolved
            threads_cut = cut
                && out
                    .iter()
                    .any(|c| c.kind == "inline" && c.thread_id.is_none());
        }

        // One timeline across the three sources. The timestamps are RFC 3339 in UTC, so they sort
        // as strings; an entry without one (a pending review) sorts first rather than being dropped.
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(CommentsRead {
            items: out,
            more: conv_more || reviews_more || inline_more,
            threads_cut,
        })
    }

    /// 0.2.59: the review conversations of a pull request, as `comment id -> (thread id, settled)`.
    ///
    /// GraphQL-only, because REST has no notion of a thread: it serves the comments flat and the
    /// `in_reply_to_id` chain between them, and never the id that `resolveReviewThread` takes.
    /// `databaseId` is the same number REST calls `id`, which is what lets the two be joined.
    ///
    /// `pr:read`, not `pr:resolve` — this only reads, and `pr comments` is what calls it.
    ///
    /// Walked to `pages`, within the clock of one request (#827). A pull request with more review
    /// conversations than that has the rest left out, and the flag says so. #778: a reader uses
    /// it to say that a comment it shows without a thread id may be in a conversation past the
    /// walk. `from_end` walks the newest conversations first, for a `--last` read.
    pub async fn review_threads(
        &self,
        auth: &Grant,
        number: u64,
        budget: &Budget,
        per_page: u32,
        from_end: bool,
    ) -> Result<(HashMap<u64, (String, bool)>, bool), GhError> {
        auth.ensure(Resource::Pr, Action::Read)?;
        self.fetch_review_threads(auth, number, budget, per_page, from_end)
            .await
    }

    /// The query behind `review_threads`, without a permission check of its own.
    ///
    /// `budget` bounds the walk. The connection is followed by its cursor, and the flag means
    /// "GitHub still had more when the budget ran out" — not "there was a second page", which is
    /// the usual case and is read.
    async fn fetch_review_threads(
        &self,
        auth: &Grant,
        number: u64,
        budget: &Budget,
        per_page: u32,
        from_end: bool,
    ) -> Result<(HashMap<u64, (String, bool)>, bool), GhError> {
        let (owner, name) = auth
            .repo()
            .split_once('/')
            .ok_or_else(|| GhError::Parse(format!("{:?} is not owner/name", auth.repo())))?;
        /// Comments read per thread, from each end of the conversation. Its first comment is
        /// the one that opened it, so every thread is in the map whatever this number is — which
        /// is all `pr resolve` needs.
        ///
        /// #778: `pull_request_comments` pages its line comments and can read from the end, so
        /// it can show any comment of a conversation of any length. The newest hundred are read
        /// here as well as the oldest (`latest`), which is where `--last` reads; a comment in
        /// between is found by following `in_reply_to_id` to one that is here. So this stays one
        /// page of the connection, and a pull request of short conversations one request.
        /// `a_comment_past_the_hundredth_of_its_conversation_keeps_its_thread_id` and
        /// `the_newest_of_a_long_conversation_keep_its_thread_id` are the guards.
        const COMMENTS_PER_THREAD: u32 = COMMENTS_PER_PAGE;
        // `$after` is the cursor of the page before. Null on the first request, which GraphQL
        // reads as "from the start" — the same query serves the whole walk.
        const Q: &str = "query($owner:String!,$name:String!,$number:Int!,$first:Int!,$after:String,$comments:Int!){ repository(owner:$owner,name:$name){ pullRequest(number:$number){ reviewThreads(first:$first,after:$after){ pageInfo{ hasNextPage endCursor } nodes{ id isResolved comments(first:$comments){ nodes{ databaseId } } latest: comments(last:$comments){ nodes{ databaseId } } } } } } }";
        // #778: the same walk from the end: `last`/`before`, and the page before is the next one
        const Q_FROM_END: &str = "query($owner:String!,$name:String!,$number:Int!,$last:Int!,$before:String,$comments:Int!){ repository(owner:$owner,name:$name){ pullRequest(number:$number){ reviewThreads(last:$last,before:$before){ pageInfo{ hasPreviousPage startCursor } nodes{ id isResolved comments(first:$comments){ nodes{ databaseId } } latest: comments(last:$comments){ nodes{ databaseId } } } } } } }";
        let (has_more, cursor) = if from_end {
            ("hasPreviousPage", "startCursor")
        } else {
            ("hasNextPage", "endCursor")
        };
        let mut map = HashMap::new();
        let mut after = Value::Null;
        // #827: the pages and the clock of one request
        while budget.take() {
            let size = per_page.clamp(1, 100);
            let (q, vars) = if from_end {
                (
                    Q_FROM_END,
                    json!({"owner": owner, "name": name, "number": number, "last": size, "before": after, "comments": COMMENTS_PER_THREAD}),
                )
            } else {
                (
                    Q,
                    json!({"owner": owner, "name": name, "number": number, "first": size, "after": after, "comments": COMMENTS_PER_THREAD}),
                )
            };
            let out = self.graphql_within(q, vars, budget).await?;
            let nodes = out
                .pointer("/data/repository/pullRequest/reviewThreads/nodes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for t in nodes {
                let Some(id) = t.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let done = t
                    .get("isResolved")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let oldest = t.pointer("/comments/nodes").and_then(Value::as_array);
                let newest = t.pointer("/latest/nodes").and_then(Value::as_array);
                for c in oldest.into_iter().chain(newest).flatten() {
                    if let Some(db) = c.get("databaseId").and_then(Value::as_u64) {
                        map.insert(db, (id.to_string(), done));
                    }
                }
            }
            let page = out.pointer("/data/repository/pullRequest/reviewThreads/pageInfo");
            let next = page
                .and_then(|p| p.get(has_more))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !next {
                // The common case, and the cheap one: the first page said it was the only one.
                return Ok((map, false));
            }
            match page.and_then(|p| p.get(cursor)).and_then(Value::as_str) {
                Some(c) => after = Value::from(c),
                // More to come and nothing to ask with. Not expected — GitHub gives a cursor on
                // any page that has a next one — but guessing would re-read the same page for
                // the rest of the budget, so it stops and says there is more, which is true.
                None => return Ok((map, true)),
            }
        }
        // A budget spent with GitHub still holding more
        Ok((map, true))
    }

    /// 0.2.59: settle a review conversation, or open it again.
    ///
    /// GraphQL-only: REST cannot resolve a thread at all.
    ///
    /// The mutation takes a global node id, and a node id names its object without naming a
    /// repository: an agent holding `pr:resolve` on one repository could otherwise hand in a
    /// thread from any repository the upstream token can reach, and the relay would pass it on.
    /// So the thread is asked which pull request it is on first, and refused unless that is the
    /// one the caller named in the repository the grant is for — the same shape as `own_comment`
    /// (#172), and for the same reason.
    ///
    /// #827: asked of the thread itself rather than found among the pull request's
    /// conversations, which took a walk that had to stop somewhere: a conversation past it could
    /// not be settled. One request, however many conversations the pull request has.
    pub async fn resolve_review_thread(
        &self,
        auth: &Grant,
        number: u64,
        thread_id: &str,
        resolved: bool,
    ) -> Result<bool, GhError> {
        auth.ensure(Resource::Pr, Action::Resolve)?;
        const Q_WHERE: &str = "query($thread:ID!){ node(id:$thread){ __typename ... on PullRequestReviewThread { pullRequest{ number repository{ nameWithOwner } } } } }";
        let foreign = || {
            GhError::Refused(format!(
                "thread {thread_id} is not a review conversation on #{number}"
            ))
        };
        let at = self
            .graphql_answer(Q_WHERE, json!({"thread": thread_id}))
            .await?;
        if let Some(errs) = at.get("errors").and_then(Value::as_array) {
            // An id GitHub cannot resolve is no conversation on this pull request either. Any
            // other error (rate limited, …) is GitHub's, and passed on as it came
            let not_found = |e: &Value| e.get("type").and_then(Value::as_str) == Some("NOT_FOUND");
            if !errs.is_empty() && errs.iter().all(not_found) {
                return Err(foreign());
            }
            if let Some(first) = errs.first() {
                return Err(GhError::Graphql(
                    first
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown error")
                        .to_string(),
                ));
            }
        }
        let node = at.pointer("/data/node");
        let is_thread = node
            .and_then(|n| n.get("__typename"))
            .and_then(Value::as_str)
            == Some("PullRequestReviewThread");
        let on_number = node
            .and_then(|n| n.pointer("/pullRequest/number"))
            .and_then(Value::as_u64)
            == Some(number);
        let in_repo = node
            .and_then(|n| n.pointer("/pullRequest/repository/nameWithOwner"))
            .and_then(Value::as_str)
            .is_some_and(|r| r.eq_ignore_ascii_case(auth.repo()));
        if !(is_thread && on_number && in_repo) {
            return Err(foreign());
        }
        const Q_RESOLVE: &str = "mutation($thread:ID!){ resolveReviewThread(input:{threadId:$thread}){ thread{ id isResolved } } }";
        const Q_UNRESOLVE: &str = "mutation($thread:ID!){ unresolveReviewThread(input:{threadId:$thread}){ thread{ id isResolved } } }";
        let (q, field) = if resolved {
            (Q_RESOLVE, "resolveReviewThread")
        } else {
            (Q_UNRESOLVE, "unresolveReviewThread")
        };
        let out = self.graphql(q, json!({"thread": thread_id})).await?;
        // What the thread now is, as the upstream reports it, rather than what was asked for.
        out.pointer(&format!("/data/{field}/thread/isResolved"))
            .and_then(Value::as_bool)
            .ok_or_else(|| GhError::Graphql("no thread in the response".into()))
    }

    /// One issue. GitHub also serves pull requests here, so the caller is told which it got.
    pub async fn issue_view(&self, auth: &Grant, number: u64) -> Result<IssueView, GhError> {
        auth.ensure(Resource::Issue, Action::Read)?;
        let iss: Value = self
            .rest(
                "GET",
                &format!("/repos/{}/issues/{number}", auth.repo()),
                None,
            )
            .await?;
        Ok(IssueView {
            number: iss.get("number").and_then(Value::as_u64).unwrap_or(number),
            node_id: str_at(&iss, "node_id"),
            title: str_at(&iss, "title"),
            body: iss
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            state: str_at(&iss, "state"),
            author: pointer_str(&iss, "/user/login"),
            labels: label_names(&iss),
            assignees: logins(iss.get("assignees")),
            html_url: str_at(&iss, "html_url"),
            comments: u64_at(&iss, "comments"),
            is_pull_request: iss.get("pull_request").is_some(),
            parent: iss
                .get("parent_issue_url")
                .and_then(Value::as_str)
                .and_then(issue_ref_of_url),
            parent_outside_project: false,
            sub_issues: iss
                .get("sub_issues_summary")
                .and_then(|v| serde_json::from_value::<SubIssuesSummary>(v.clone()).ok())
                .filter(|s| s.total > 0),
        })
    }

    /// Correct an issue's title or body.
    ///
    /// 0.2.15: an issue body is the change instruction the agent works from, so rewriting one is
    /// changing what it was asked to do. `issue:update` is separate from `issue:create` for that
    /// reason — a project can want issues opened without wanting what a person wrote rewritable.
    pub async fn update_issue(
        &self,
        auth: &Grant,
        number: u64,
        title: Option<&str>,
        body: Option<&str>,
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Issue, Action::Update)?;
        let mut payload = serde_json::Map::new();
        if let Some(t) = title {
            payload.insert("title".into(), json!(t));
        }
        if let Some(b) = body {
            payload.insert("body".into(), json!(b));
        }
        self.rest::<Value>(
            "PATCH",
            &format!("/repos/{}/issues/{number}", auth.repo()),
            Some(Value::Object(payload)),
        )
        .await?;
        Ok(())
    }

    /// Whether `number` names a pull request rather than an issue.
    ///
    /// GitHub serves pull requests from the issues endpoints, so the number alone does not say
    /// which it is, and the permission that should apply depends on the answer.
    ///
    /// Deliberately not `ensure(Issue, Read)`. This is not a read of the issue's content — only of
    /// which of the two kinds the number is — and requiring the read permission would mean a
    /// project granting a write and not the read could not be told apart correctly. That is where
    /// the 0.2.13 attempt stalled. A proof is still required, so nothing reaches upstream without
    /// passing the policy; what it does not require is a *particular* proof, because deciding which
    /// one applies is the question being asked.
    pub async fn names_a_pull_request(&self, auth: &Grant, number: u64) -> Result<bool, GhError> {
        let iss: Value = self
            .rest(
                "GET",
                &format!("/repos/{}/issues/{number}", auth.repo()),
                None,
            )
            .await?;
        Ok(iss.get("pull_request").is_some())
    }

    /// #826: what linking needs of an issue that is to become a sub-issue: its REST id (the
    /// link takes the id, not the number) and whether the number is really a pull request.
    /// Read under the `issue:update` the link needs on that issue's repository.
    pub async fn sub_issue_target(
        &self,
        auth: &Grant,
        number: u64,
    ) -> Result<SubIssueTarget, GhError> {
        auth.ensure(Resource::Issue, Action::Update)?;
        let iss: Value = self
            .rest(
                "GET",
                &format!("/repos/{}/issues/{number}", auth.repo()),
                None,
            )
            .await?;
        let id = iss.get("id").and_then(Value::as_u64).ok_or_else(|| {
            GhError::Parse(format!("{}#{number} came back without an id", auth.repo()))
        })?;
        Ok(SubIssueTarget {
            id,
            is_pull_request: iss.get("pull_request").is_some(),
            parent: iss
                .get("parent_issue_url")
                .and_then(Value::as_str)
                .and_then(issue_ref_of_url),
        })
    }

    /// #826: whether this server has sub-issues, asked of an issue that exists: GitHub answers
    /// its (possibly empty) list, a GitHub Enterprise Server from before sub-issues 404. Not a
    /// read of the list's content, so the link's own proof is enough (as `names_a_pull_request`).
    pub async fn sub_issues_supported(&self, auth: &Grant, number: u64) -> Result<bool, GhError> {
        match self
            .rest::<Value>(
                "GET",
                &format!(
                    "/repos/{}/issues/{number}/{SUB_ISSUES}?per_page=1",
                    auth.repo()
                ),
                None,
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(GhError::Status { status: 404, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// #826: make the issue whose id is `child_id` a sub-issue of `number`.
    pub async fn add_sub_issue(
        &self,
        auth: &Grant,
        number: u64,
        child_id: u64,
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Issue, Action::Update)?;
        let path = format!("/repos/{}/issues/{number}/{SUB_ISSUES}", auth.repo());
        match self
            .rest::<Value>("POST", &path, Some(json!({ "sub_issue_id": child_id })))
            .await
        {
            Ok(_) => Ok(()),
            Err(e) => Err(self.sub_issues_404(auth, number, e).await),
        }
    }

    /// #826: take the issue whose id is `child_id` out of `number`'s sub-issues.
    pub async fn remove_sub_issue(
        &self,
        auth: &Grant,
        number: u64,
        child_id: u64,
    ) -> Result<(), GhError> {
        auth.ensure(Resource::Issue, Action::Update)?;
        let path = format!("/repos/{}/issues/{number}/{SUB_ISSUE_REMOVE}", auth.repo());
        match self
            .rest::<Value>("DELETE", &path, Some(json!({ "sub_issue_id": child_id })))
            .await
        {
            Ok(_) => Ok(()),
            Err(e) => Err(self.sub_issues_404(auth, number, e).await),
        }
    }

    /// #826: every sub-issue of `number`, in GitHub's order. Read a page at a time until
    /// GitHub names no next page; the relay sets no count of its own.
    pub async fn sub_issues(&self, auth: &Grant, number: u64) -> Result<Vec<SubIssue>, GhError> {
        auth.ensure(Resource::Issue, Action::Read)?;
        let base = format!("/repos/{}/issues/{number}/{SUB_ISSUES}", auth.repo());
        let mut out = Vec::new();
        // #827: to the last page, within one request's pages and clock; past them, no answer
        let budget = Budget::standard();
        for page in 1.. {
            if !budget.take() {
                return Err(GhError::Unfinished(format!(
                    "the sub-issues of #{number}: GitHub holds more than the relay reads for one \
                     request ({}); the {} read so far are not all of them",
                    budget.describe(),
                    out.len()
                )));
            }
            let (answer, link) = match self
                .get_within(&format!("{base}?per_page={LIST_PAGE}&page={page}"), &budget)
                .await
            {
                Ok(x) => x,
                Err(e) => return Err(self.sub_issues_404(auth, number, e).await),
            };
            let items = answer.as_array().cloned().unwrap_or_default();
            if items.is_empty() {
                break;
            }
            out.extend(items.iter().map(|it| {
                SubIssue {
                    repository: it
                        .get("repository_url")
                        .and_then(Value::as_str)
                        .map(repo_of_url)
                        // without one it is in no repository of the project: not shown
                        .unwrap_or_default(),
                    number: u64_at(it, "number"),
                    title: str_at(it, "title"),
                    state: str_at(it, "state"),
                    html_url: str_at(it, "html_url"),
                }
            }));
            if !link.as_deref().is_some_and(has_next) {
                break;
            }
        }
        Ok(out)
    }

    /// #826: a 404 from a sub-issue endpoint is either an issue that does not exist or a
    /// server that has no sub-issues (an older GitHub Enterprise Server). The issue is read to
    /// tell which: when it is there, its sub-issues are what the server does not know. Any
    /// other answer is GitHub's own, passed on as it came.
    async fn sub_issues_404(&self, auth: &Grant, number: u64, e: GhError) -> GhError {
        let (method, path) = match &e {
            GhError::Status {
                status: 404,
                method,
                path,
                ..
            } => (method.clone(), path.clone()),
            _ => return e,
        };
        let Ok(iss) = self
            .rest::<Value>(
                "GET",
                &format!("/repos/{}/issues/{number}", auth.repo()),
                None,
            )
            .await
        else {
            return e;
        };
        if iss.get("pull_request").is_some() {
            return GhError::Refused(format!(
                "{}#{number} is a pull request; only an issue has sub-issues",
                auth.repo()
            ));
        }
        // The issue is there; only the list says whether the server knows sub-issues. When it
        // answers, the 404 was about something else (a child that is not linked) and is GitHub's
        match self.sub_issues_supported(auth, number).await {
            Ok(false) => GhError::Refused(format!(
                "{method} {path}: HTTP 404 while #{number} exists: {SUB_ISSUES_UNSUPPORTED}"
            )),
            _ => e,
        }
    }

    /// The conversation on an issue. Issues have only the one kind of comment.
    /// #778: either end, paged as `pull_request_comments` pages, and whether there are more.
    pub async fn issue_comments(
        &self,
        auth: &Grant,
        number: u64,
        window: CommentWindow,
    ) -> Result<(Vec<CommentItem>, bool), GhError> {
        auth.ensure(Resource::Issue, Action::Read)?;
        let (out, more) = self
            .comment_window(
                &format!("/repos/{}/issues/{number}/comments", auth.repo()),
                window,
                &Budget::standard(),
            )
            .await?;
        let items = out
            .iter()
            .map(|c| CommentItem {
                kind: "comment".into(),
                author: pointer_str(c, "/user/login"),
                created_at: str_at(c, "created_at"),
                body: str_at(c, "body"),
                state: None,
                path: None,
                line: None,
                in_reply_to_id: None,
                id: None,
                review_id: None,
                thread_id: None,
                resolved: None,
            })
            .collect();
        Ok((items, more))
    }

    /// The repository's issues. The endpoint mixes pull requests in; they are dropped here, since
    /// `pr list` is where a PR belongs and `issue:read` is not `pr:read`.
    ///
    /// #652: every filter is GitHub's own, and each is sent only when it is set, so a listing
    /// without one asks exactly what it asked before.
    pub async fn list_issues(
        &self,
        auth: &Grant,
        state: &str,
        f: &ListFilter,
        limit: u32,
        from: Option<PageCursor>,
        budget: &Budget,
    ) -> Result<Page<IssueBrief>, GhError> {
        auth.ensure(Resource::Issue, Action::Read)?;
        let mut path = format!(
            "/repos/{}/issues?state={}&per_page={{per_page}}",
            auth.repo(),
            url_escape(state),
        );
        if !f.labels.is_empty() {
            path.push_str(&format!("&labels={}", url_escape(&f.labels.join(","))));
        }
        if !f.assignee.is_empty() {
            path.push_str(&format!("&assignee={}", url_escape(&f.assignee)));
        }
        if !f.author.is_empty() {
            path.push_str(&format!("&creator={}", url_escape(&f.author)));
        }
        match &f.milestone {
            MilestoneFilter::Any => {}
            MilestoneFilter::None => path.push_str("&milestone=none"),
            MilestoneFilter::Is { number, .. } => path.push_str(&format!("&milestone={number}")),
        }
        if !f.since.is_empty() {
            path.push_str(&format!("&since={}", url_escape(&f.since)));
        }
        if f.sort_updated {
            path.push_str("&sort=updated&direction=desc");
        }
        // #827: `limit` issues a page. The pull requests GitHub mixes in are skipped as the page
        // is read, not after it is filled, so a page is `limit` issues while there are that many
        let window = self
            .rest_window(
                &path,
                None,
                limit.clamp(1, 100) as usize,
                from,
                |i| i.get("pull_request").is_none(),
                budget,
                None,
            )
            .await?;
        let items = window
            .items
            .iter()
            .map(|i| IssueBrief {
                number: i.get("number").and_then(Value::as_u64).unwrap_or(0),
                title: str_at(i, "title"),
                state: str_at(i, "state"),
                author: pointer_str(i, "/user/login"),
                labels: label_names(i),
                assignees: logins(i.get("assignees")),
                comments: u64_at(i, "comments"),
                html_url: str_at(i, "html_url"),
                milestone: milestone_title(i),
                updated_at: str_at(i, "updated_at"),
            })
            .collect();
        Ok(Page {
            items,
            next: window.next.map(|c| c.to_string()),
            total: None,
        })
    }

    /// The repository's pull requests: a page of `limit`, from `after` (a cursor a previous page
    /// handed out; None for the first), and where the next page starts.
    ///
    /// #730: read over GraphQL, asking for the fields a line shows and nothing else. The REST
    /// listing carries every body and both repositories in full, and a page of a hundred went
    /// past the response cap. Pages are [`PR_PAGE`] long and the cursor is followed, so a long
    /// listing is never one large answer.
    ///
    /// #652: `pullRequests` filters on the state and the base only. Without any other filter this
    /// reads up to `limit`; with one, it reads pages and keeps what passes.
    ///
    /// #827: a filtered page reads at most [`PR_SCAN_PAGES`] upstream pages and then hands back
    /// the cursor of where it stopped, with what it found so far, so no pull request is out of
    /// reach and no request reads without end. Each pull request's own cursor (`edges`) is what
    /// lets a page end in the middle of an upstream page.
    #[allow(clippy::too_many_arguments)]
    pub async fn list_pull_requests(
        &self,
        auth: &Grant,
        state: &str,
        base: Option<&str>,
        f: &ListFilter,
        limit: u32,
        after: Option<&str>,
        clock: &Budget,
    ) -> Result<PrPage, GhError> {
        auth.ensure(Resource::Pr, Action::Read)?;
        let Some((owner, name)) = auth.repo().split_once('/') else {
            return Ok(PrPage::default());
        };
        const Q: &str = r#"
query($owner:String!,$name:String!,$first:Int!,$after:String,$states:[PullRequestState!],$base:String,$order:IssueOrderField!){
  repository(owner:$owner,name:$name){
    pullRequests(first:$first,after:$after,states:$states,baseRefName:$base,orderBy:{field:$order,direction:DESC}){
      pageInfo{ hasNextPage endCursor }
      edges{ cursor }
      nodes{
        number title state isDraft url updatedAt headRefName baseRefName reviewDecision
        author{ __typename login }
        assignees(first:100){ nodes{ login } }
        labels(first:100){ nodes{ name } }
        milestone{ title }
        reviewRequests(first:100){ nodes{ requestedReviewer{ __typename ... on User{ login } ... on Bot{ login } ... on Mannequin{ login } } } }
      }
    }
  }
}"#;
        let limit = limit.clamp(1, 100) as usize;
        let scan = f.narrows_prs();
        let states = pr_states(state);
        // #730: with `since`, read newest-updated first and stop at the first one older, then
        // put them back in the order asked for. Read by creation, `since` passes over every pull
        // request ever opened that has not moved since
        let by_updated = f.sort_updated || !f.since.is_empty();
        let order = if by_updated {
            "UPDATED_AT"
        } else {
            "CREATED_AT"
        };
        // Back in creation order, all of them must be in hand before the newest `limit` are kept
        let gather = by_updated && !f.sort_updated;
        let budget = clock.sharing_clock(PR_SCAN_PAGES);
        let mut out = PrPage::default();
        let mut read = 0usize;
        let mut after: Option<String> = after.map(str::to_string);
        // Set when the budget ended the page, with where the next one starts
        let mut stopped: Option<Option<String>> = None;
        'pages: loop {
            if !budget.take() {
                // Every pull request up to `after` was looked at
                stopped = Some(after.clone());
                break;
            }
            let first = if scan {
                PR_PAGE
            } else {
                (limit - out.items.len()).min(PR_PAGE)
            };
            let answer = self
                .graphql_within(
                    Q,
                    json!({"owner": owner, "name": name, "first": first, "after": after,
                           "states": states, "base": base, "order": order}),
                    &budget,
                )
                .await
                .map_err(GhError::in_list)?;
            let Some(conn) = answer.pointer("/data/repository/pullRequests") else {
                break;
            };
            let nodes = conn
                .get("nodes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let cursors: Vec<Option<String>> = conn
                .get("edges")
                .and_then(Value::as_array)
                .map(|e| {
                    e.iter()
                        .map(|c| c.get("cursor").and_then(Value::as_str).map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let more = conn
                .pointer("/pageInfo/hasNextPage")
                .and_then(Value::as_bool)
                == Some(true);
            let end = conn
                .pointer("/pageInfo/endCursor")
                .and_then(Value::as_str)
                .map(str::to_string);
            // Where a page that stops before node i goes on from: after node i - 1
            let before = |i: usize| -> Option<String> {
                if i == 0 {
                    after.clone()
                } else {
                    cursors.get(i - 1).cloned().flatten()
                }
            };
            for (i, node) in nodes.iter().enumerate() {
                let mut p = pr_brief(node);
                // Newest-updated first: past `since`, nothing further can pass
                if scan && by_updated && !f.since.is_empty() && p.updated_at < f.since {
                    break 'pages;
                }
                // A team is read over REST, one request each, so only for a pull request that
                // is shown or whose reviewers the filter asks about. Each is a request of the
                // budget: past it the page ends before this pull request
                let team = asks_a_team(node);
                let now = team && (!scan || !f.review_requested.is_empty());
                if now {
                    if !budget.take() {
                        stopped = Some(before(i));
                        break 'pages;
                    }
                    p.requested_reviewers =
                        self.requested_reviewers(auth, p.number, &budget).await?;
                }
                if scan && !f.admits_pr(&p) {
                    read += 1;
                    continue;
                }
                if team && !now {
                    if !budget.take() {
                        stopped = Some(before(i));
                        break 'pages;
                    }
                    p.requested_reviewers =
                        self.requested_reviewers(auth, p.number, &budget).await?;
                }
                read += 1;
                out.items.push(p);
                if out.items.len() == limit && !gather {
                    // The next page starts after this one, wherever in the upstream page it is
                    if i + 1 < nodes.len() || more {
                        let here = cursors
                            .get(i)
                            .cloned()
                            .flatten()
                            .or_else(|| (i + 1 == nodes.len()).then(|| end.clone()).flatten());
                        out.next = Some(here.ok_or_else(|| {
                            GhError::Unfinished(
                                "GitHub gave no cursor to go on from this pull request".into(),
                            )
                        })?);
                    }
                    break 'pages;
                }
            }
            if !more || end.is_none() || nodes.is_empty() {
                break;
            }
            after = end;
        }
        if let Some(next) = stopped {
            // Nothing read in the time this request had is no answer, and no "no pull
            // requests" either
            if read == 0 {
                return Err(GhError::Unfinished(format!(
                    "the pull requests: the time one request may take ({}) ran out before any \
                     was read",
                    budget.describe()
                )));
            }
            if gather {
                out.gather_cut = Some(read);
            } else {
                out.next = next;
            }
        }
        if gather {
            // A pull request's number is the order it was opened in
            out.items.sort_by(|a, b| b.number.cmp(&a.number));
            if out.items.len() > limit {
                out.gather_more = out.items.len() - limit;
                out.items.truncate(limit);
            }
        }
        Ok(out)
    }

    /// #730: whom a pull request waits on, as REST lists them: people, then teams as `@slug`.
    /// Asked only for a pull request that waits on a team. A team's fields over GraphQL need
    /// `read:org`, which the relay's token does not carry; this endpoint does not.
    async fn requested_reviewers(
        &self,
        auth: &Grant,
        number: u64,
        budget: &Budget,
    ) -> Result<Vec<String>, GhError> {
        auth.ensure(Resource::Pr, Action::Read)?;
        let (out, _) = self
            .get_within(
                &format!("/repos/{}/pulls/{number}/requested_reviewers", auth.repo()),
                budget,
            )
            .await
            .map_err(GhError::in_list)?;
        Ok(reviewers_of(&out))
    }

    /// #652: one page of the repository's milestones. Reading them is reading issues; the
    /// grants that set one, or filter a pull request listing by one, read them too.
    /// #827: `per_page` of them from `from`, and the cursor of the next page.
    pub async fn list_milestones(
        &self,
        auth: &Grant,
        state: &str,
        per_page: u32,
        from: Option<PageCursor>,
    ) -> Result<Page<Milestone>, GhError> {
        Self::may_read_milestones(auth)?;
        let window = self
            .rest_window(
                &format!(
                    "/repos/{}/milestones?state={}&per_page={{per_page}}",
                    auth.repo(),
                    url_escape(state),
                ),
                None,
                per_page.clamp(1, 100) as usize,
                from,
                |_| true,
                &Budget::standard(),
                None,
            )
            .await?;
        Ok(Page {
            items: window.items.iter().map(milestone).collect(),
            next: window.next.map(|c| c.to_string()),
            total: None,
        })
    }

    fn may_read_milestones(auth: &Grant) -> Result<(), GhError> {
        auth.ensure_any(&[
            (Resource::Issue, Action::Read),
            (Resource::Pr, Action::Read),
            (Resource::Issue, Action::Milestone),
            (Resource::Pr, Action::Milestone),
        ])?;
        Ok(())
    }

    /// #652: the milestone titled exactly `title`, open or closed. Never creates one.
    ///
    /// #827: every page until it is found. A repository with more milestones than one request
    /// reads is an error, never "no such milestone".
    pub async fn find_milestone(
        &self,
        auth: &Grant,
        title: &str,
        budget: &Budget,
    ) -> Result<Option<Milestone>, GhError> {
        Self::may_read_milestones(auth)?;
        let mut found = None;
        self.rest_each(
            &format!("/repos/{}/milestones?state=all&per_page=100", auth.repo()),
            None,
            "the milestones searched for this title",
            budget,
            |batch| {
                found = batch.iter().map(milestone).find(|m| m.title == title);
                found.is_some()
            },
        )
        .await?;
        Ok(found)
    }

    /// #652: put an issue or a pull request in milestone `number`, or in none.
    pub async fn set_milestone(
        &self,
        auth: &Grant,
        number: u64,
        milestone: Option<u64>,
    ) -> Result<(), GhError> {
        // A number reaches either kind (see numbered_write_scope), as `assign_issue`
        auth.ensure_any(&[
            (Resource::Issue, Action::Milestone),
            (Resource::Pr, Action::Milestone),
        ])?;
        self.rest::<Value>(
            "PATCH",
            &format!("/repos/{}/issues/{number}", auth.repo()),
            Some(json!({ "milestone": milestone })),
        )
        .await?;
        Ok(())
    }
}

/// #652: one item of `/milestones`.
fn milestone(m: &Value) -> Milestone {
    Milestone {
        number: u64_at(m, "number"),
        title: str_at(m, "title"),
        state: str_at(m, "state"),
        due_on: m.get("due_on").and_then(Value::as_str).map(str::to_string),
        open_issues: u64_at(m, "open_issues"),
        closed_issues: u64_at(m, "closed_issues"),
        html_url: str_at(m, "html_url"),
    }
}

/// One item of `/pulls`.
fn pr_brief(p: &Value) -> PrBrief {
    let nodes = |k: &str| {
        p.pointer(&format!("/{k}/nodes"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let at = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    // As REST names it: an app as `name[bot]`. A team is not asked for here (`asks_a_team`)
    let login = |v: &Value| match v.get("__typename").and_then(Value::as_str) {
        Some("Bot") => at(v, "login").map(|l| format!("{l}[bot]")),
        _ => at(v, "login"),
    };
    let state = match p.get("state").and_then(Value::as_str) {
        Some("OPEN") => "open",
        Some(_) => "closed",
        None => "",
    };
    PrBrief {
        number: u64_at(p, "number"),
        title: str_at(p, "title"),
        state: state.to_string(),
        draft: p.get("isDraft").and_then(Value::as_bool).unwrap_or(false),
        // A deleted account: REST names it `ghost`, GraphQL gives null
        author: p
            .get("author")
            .filter(|a| !a.is_null())
            .and_then(login)
            .unwrap_or_else(|| "ghost".to_string()),
        head: str_at(p, "headRefName"),
        base: str_at(p, "baseRefName"),
        assignees: nodes("assignees")
            .iter()
            .filter_map(|u| at(u, "login"))
            .collect(),
        html_url: str_at(p, "url"),
        labels: nodes("labels")
            .iter()
            .filter_map(|l| at(l, "name"))
            .collect(),
        milestone: milestone_title(p),
        requested_reviewers: nodes("reviewRequests")
            .iter()
            .filter_map(|r| r.get("requestedReviewer").and_then(login))
            .collect(),
        review_decision: Some(
            match p.get("reviewDecision").and_then(Value::as_str) {
                Some("APPROVED") => "approved",
                Some("CHANGES_REQUESTED") => "changes_requested",
                _ => "none",
            }
            .to_string(),
        ),
        updated_at: str_at(p, "updatedAt"),
    }
}

/// #730: `pr list --state` as `pullRequests(states:)`. REST's `closed` is closed or merged; `all`
/// (and anything else, which the API refuses before here) is no filter.
fn pr_states(state: &str) -> Value {
    match state {
        "open" => json!(["OPEN"]),
        "closed" => json!(["CLOSED", "MERGED"]),
        _ => Value::Null,
    }
}

/// #730: whether a `pullRequests` node waits on a team, whose name GraphQL gives only with
/// `read:org`. Its node names the type and nothing else, or is null where the reviewer cannot
/// be seen at all.
fn asks_a_team(node: &Value) -> bool {
    node.pointer("/reviewRequests/nodes")
        .and_then(Value::as_array)
        .is_some_and(|a| {
            a.iter().any(|r| match r.get("requestedReviewer") {
                None | Some(Value::Null) => true,
                Some(v) => v.get("__typename").and_then(Value::as_str) == Some("Team"),
            })
        })
}

/// #730: `GET /pulls/{n}/requested_reviewers` as REST's listing gave it: people, then teams.
fn reviewers_of(v: &Value) -> Vec<String> {
    let mut out = logins(v.get("users"));
    if let Some(teams) = v.get("teams").and_then(Value::as_array) {
        out.extend(
            teams
                .iter()
                .filter_map(|t| t.get("slug").and_then(Value::as_str))
                .map(|s| format!("@{s}")),
        );
    }
    out
}

/// #652: an item's milestone title, or None when it has none.
fn milestone_title(v: &Value) -> Option<String> {
    v.pointer("/milestone/title")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// A string field, or "" when it is absent or null.
fn str_at(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn u64_at(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// A string at a JSON pointer, or "" (`/user/login` is null on a comment left by a deleted account).
/// #173: one file of `/pulls/{n}/files`. GitHub omits `patch` for a binary file and for one whose
/// diff it considers too large; either way there is nothing to render, and saying which is the
/// only useful answer.
fn pr_file(v: &Value) -> PrFile {
    let patch = v.get("patch").and_then(Value::as_str).map(str::to_string);
    let status = pointer_str(v, "/status");
    let no_patch = if patch.is_some() {
        None
    } else if status == "renamed" {
        Some("renamed with no change to its contents".to_string())
    } else {
        Some("no patch: binary, or too large for GitHub to diff".to_string())
    };
    PrFile {
        path: pointer_str(v, "/filename"),
        status,
        additions: v.get("additions").and_then(Value::as_u64).unwrap_or(0),
        deletions: v.get("deletions").and_then(Value::as_u64).unwrap_or(0),
        no_patch,
        patch,
    }
}

/// #173: a unified diff hunk, numbered as GitHub numbers it.
///
/// `@@ -a,b +c,d @@` says the hunk's first line is line `c` of the new file; every added or
/// context line after it advances that counter, and a deleted line does not — it does not exist in
/// the new file, so it has no number to be commented on. This is exactly the number that
/// `pr review --comment path:line:body` wants, which is the reason for rendering rather than
/// handing over the raw diff.
fn parse_patch(patch: &str) -> Vec<DiffLine> {
    let mut out = Vec::new();
    let mut new_line = 0u64;
    for raw in patch.lines() {
        if let Some(rest) = raw.strip_prefix("@@") {
            // The `+c` of `@@ -a,b +c,d @@`; anything unparseable leaves the counter where it was
            if let Some(plus) = rest.split('+').nth(1) {
                let num: String = plus.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(n) = num.parse::<u64>() {
                    new_line = n;
                }
            }
            out.push(DiffLine {
                line: None,
                kind: "hunk".into(),
                text: raw.to_string(),
            });
            continue;
        }
        // "\ No newline at end of file" is a note about the line above it, not a line of the
        // file, so it takes no number: counting it would shift every number after it by one
        let (kind, text, counts) = match raw.as_bytes().first() {
            Some(b'+') => ("add", &raw[1..], true),
            Some(b'-') => ("del", &raw[1..], false),
            Some(b'\\') => ("ctx", raw, false),
            _ => ("ctx", raw.get(1..).unwrap_or(""), true),
        };
        let line = if !counts {
            None
        } else {
            let n = new_line;
            new_line += 1;
            Some(n)
        };
        out.push(DiffLine {
            line,
            kind: kind.into(),
            text: text.to_string(),
        });
    }
    out
}

fn pointer_str(v: &Value, ptr: &str) -> String {
    v.pointer(ptr)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// The `name` of each label. GitHub gives objects here, and strings on some older payloads.
fn label_names(v: &Value) -> Vec<String> {
    v.get("labels")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|l| {
                    l.as_str()
                        .map(str::to_string)
                        .or_else(|| l.get("name").and_then(Value::as_str).map(str::to_string))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn logins(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|u| u.get("login").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Roll up a set of checks: failure if any check failed, otherwise pending if any is pending,
/// success if all are success/neutral/skipped, and none if there are no checks at all.
fn rollup_state(checks: &[CheckItem]) -> String {
    if checks.is_empty() {
        return "none".to_string();
    }
    let mut pending = false;
    for c in checks {
        match c.state.as_str() {
            "success" | "neutral" | "skipped" => {}
            "pending" | "queued" | "in_progress" | "expected" => pending = true,
            // failure / error / cancelled / timed_out / action_required / stale / startup_failure …
            _ => return "failure".to_string(),
        }
    }
    if pending {
        "pending".to_string()
    } else {
        "success".to_string()
    }
}

/// #652: an updated-since value as GitHub writes a time, `YYYY-MM-DDTHH:MM:SSZ`, from that or a
/// bare `YYYY-MM-DD` (midnight UTC). None for anything else, so the same form compares as text
/// against `updated_at`.
pub fn since_timestamp(s: &str) -> Option<String> {
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    let date_ok = |d: &str| {
        let p: Vec<&str> = d.split('-').collect();
        p.len() == 3
            && p[0].len() == 4
            && p[1].len() == 2
            && p[2].len() == 2
            && p.iter().all(|x| digits(x))
    };
    match s.split_once('T') {
        None if date_ok(s) => Some(format!("{s}T00:00:00Z")),
        Some((d, t)) if date_ok(d) => {
            let t = t.strip_suffix('Z')?;
            let p: Vec<&str> = t.split(':').collect();
            (p.len() == 3 && p.iter().all(|x| x.len() == 2 && digits(x))).then(|| s.to_string())
        }
        _ => None,
    }
}

/// Escape a value that goes into a query string. `/` and `.` are safe there, and `head=owner:branch`
/// relies on `/` surviving.
fn url_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Escape one **path segment**. Unlike a query value, `/` and `.` must not survive here: the URL
/// parser resolves `..` when it builds the request, so a tag or ref of `../../../Other/Repo/…`
/// would otherwise walk out of `/repos/<owner>/<repo>/` and reach a repository the project never
/// granted, using the operator's token. Percent-encoding both characters keeps the segment inert.
fn path_segment(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Where a client's bearer token comes from (#328).
#[async_trait::async_trait]
pub trait TokenSource: Send + Sync {
    async fn token(&self) -> Result<String, TokenError>;
}

#[async_trait::async_trait]
impl TokenSource for UpstreamTokenStore {
    async fn token(&self) -> Result<String, TokenError> {
        UpstreamTokenStore::token(self).await
    }
}

/// Where a client writes down each upstream call it made (#328). The audit's `api_call` edge,
/// built in.
pub trait CallLog: Send + Sync {
    fn api_call(&self, route: &'static str, method: &str, path: &str, status: u16);
}

impl CallLog for Audit {
    fn api_call(&self, route: &'static str, method: &str, path: &str, status: u16) {
        self.log_edge(
            route,
            "api_call",
            Actor::System,
            &[
                ("method", method),
                ("path", path),
                ("status", &status.to_string()),
            ],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #890: the archived listing asks for the archived state in all three places GitHub needs,
    /// and the live one in none of them.
    #[test]
    fn the_archived_item_query_has_its_argument_declaration_and_field() {
        let q = archived_items_query(PROJECT_ITEMS_QUERY);
        assert!(
            q.contains("items(first:$first,after:$after,archivedStates:$archived)"),
            "{q}"
        );
        assert!(
            q.contains("$fields:Int!,$archived:[ProjectV2ItemArchivedState!])"),
            "{q}"
        );
        assert!(q.contains("id type updatedAt isArchived\n"), "{q}");
        for piece in ["archivedStates", "$archived", "isArchived"] {
            assert!(!PROJECT_ITEMS_QUERY.contains(piece), "{piece}");
        }
    }
    use crate::policy::{Mode, Project};

    fn gh() -> GitHub {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(UpstreamTokenStore::in_memory(
            "upstream.invalid",
            &dir.path().join("t"),
        ));
        std::mem::forget(dir);
        GitHub::new(
            Url::parse("https://upstream.invalid/api/v3").unwrap(),
            Url::parse("https://upstream.invalid/api/graphql").unwrap(),
            reqwest::Client::new(),
            store,
            Arc::new(Audit::disabled()),
        )
    }

    fn status(code: u16, body: &str) -> GhError {
        GhError::Status {
            method: "GET".into(),
            path: "/repos/o/r/pulls".into(),
            status: code,
            body: body.into(),
        }
    }

    /// #479: a 401 keeps GitHub's words, on one line, and says who can fix it. GitHub's error
    /// bodies are JSON, sometimes pretty-printed; the message is what a reader needs from them.
    #[test]
    fn an_upstream_401_names_sgw_login_and_keeps_githubs_message() {
        let e = status(
            401,
            "{\n  \"message\": \"Bad credentials\",\n  \"documentation_url\": \"https://docs.github.com/rest\",\n  \"status\": \"401\"\n}",
        );
        assert!(e.rejects_token());
        let m = e.to_string();
        assert!(
            m.starts_with("GET /repos/o/r/pulls: HTTP 401 (Bad credentials). "),
            "{m}"
        );
        assert!(m.ends_with("Ask a human to run: sgw login"), "{m}");
        assert!(!m.contains('\n'), "{m}");
        // Not JSON (a proxy's page, a truncated body): folded, not dropped
        let m = status(401, "<html>\n nope\n</html>").to_string();
        assert!(m.contains("HTTP 401 (<html> nope </html>)"), "{m}");
    }

    /// Any other status is not about the token and reads as before.
    #[test]
    fn other_statuses_do_not_claim_the_token_was_rejected() {
        for code in [403, 404, 422, 500] {
            let e = status(code, "{\"message\": \"x\"}");
            assert!(!e.rejects_token());
            let m = e.to_string();
            assert!(!m.contains("sgw login"), "{m}");
            assert_eq!(
                m,
                format!("GET /repos/o/r/pulls: HTTP {code} ({{\"message\": \"x\"}})")
            );
        }
        assert!(!GhError::Graphql("Bad credentials".into()).rejects_token());
    }

    /// #173: the line numbers are the whole point of rendering a patch rather than passing it
    /// through, so they are pinned here against a hunk that has every kind of line in it.
    #[test]
    fn a_patch_is_numbered_the_way_github_numbers_it() {
        let lines = parse_patch(
            "@@ -38,4 +38,5 @@ fn check()\n ctx one\n-gone\n+added\n ctx two\n\\ No newline at end of file",
        );
        let got: Vec<_> = lines
            .iter()
            .map(|l| (l.line, l.kind.as_str(), l.text.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (None, "hunk", "@@ -38,4 +38,5 @@ fn check()"),
                (Some(38), "ctx", "ctx one"),
                // A deleted line is not in the new file, so it has no number to be quoted by
                (None, "del", "gone"),
                (Some(39), "add", "added"),
                (Some(40), "ctx", "ctx two"),
                (None, "ctx", "\\ No newline at end of file"),
            ]
        );
    }

    /// A second hunk restarts the counter at its own header rather than carrying on.
    #[test]
    fn each_hunk_restarts_the_count_at_its_header() {
        let lines = parse_patch("@@ -1,1 +1,1 @@\n a\n@@ -80,2 +90,2 @@\n b\n+c");
        let nums: Vec<_> = lines.iter().map(|l| l.line).collect();
        assert_eq!(nums, vec![None, Some(1), None, Some(90), Some(91)]);
    }

    /// A hunk header the parser cannot read must not silently renumber what follows: better to
    /// carry the previous count than to claim a line is line 0.
    #[test]
    fn an_unreadable_hunk_header_does_not_reset_to_zero() {
        let lines = parse_patch("@@ -1,1 +5,1 @@\n a\n@@ garbage @@\n b");
        assert_eq!(lines[1].line, Some(5));
        assert_eq!(lines[3].line, Some(6));
    }

    /// A file GitHub sends no patch for (binary, or too large) says so instead of rendering empty.
    #[test]
    fn a_file_with_no_patch_says_why() {
        let f = pr_file(&json!({
            "filename": "logo.png", "status": "modified", "additions": 0, "deletions": 0
        }));
        assert_eq!(
            f.no_patch.as_deref().unwrap_or(""),
            "no patch: binary, or too large for GitHub to diff"
        );
        assert!(f.patch.is_none());
        // And a file that does have one carries no warning
        let g = pr_file(&json!({
            "filename": "a.rs", "status": "modified", "additions": 1, "deletions": 0,
            "patch": "@@ -1,1 +1,2 @@\n a\n+b"
        }));
        assert!(g.no_patch.is_none());
    }

    #[tokio::test]
    async fn wrong_proof_is_rejected_before_http() {
        let p = Project::new("case-a")
            .with_repo("Org/Repo", Mode::ReadWrite, &[])
            .grant("pr:create");
        let auth = p
            .authorize("Org/Repo", Resource::Pr, Action::Create)
            .unwrap();
        let auth = crate::forge::Grant::for_test(&auth);
        let g = gh();
        // Proof of pr:create cannot drive a merge (it reaches neither upstream nor the token store).
        assert!(matches!(
            g.merge_pull_request(&auth, &MergeTarget::default(), None, None, None, false)
                .await,
            Err(GhError::Denied(_))
        ));
        assert!(matches!(
            g.merge_target(&auth, 1).await,
            Err(GhError::Denied(_))
        ));
        assert!(matches!(
            g.comment_issue(&auth, 1, "x").await,
            Err(GhError::Denied(_))
        ));
        // Even with the right proof, a missing upstream token is a Token error (nothing hits the network).
        assert!(matches!(
            g.create_pull_request(&auth, "h", "main", "t", "", false)
                .await,
            Err(GhError::Token(_))
        ));
    }

    #[tokio::test]
    async fn pr_status_requires_pr_read() {
        // pr:create alone cannot query pr status (that needs proof of Read), and never reaches upstream.
        let p = Project::new("case-a")
            .with_repo("Org/Repo", Mode::ReadWrite, &[])
            .grant("pr:create");
        let auth = p
            .authorize("Org/Repo", Resource::Pr, Action::Create)
            .unwrap();
        let auth = crate::forge::Grant::for_test(&auth);
        assert!(matches!(
            gh().pull_request_status(&auth, 1).await,
            Err(GhError::Denied(_))
        ));
        // With pr:read the proof passes and we get as far as the missing upstream token.
        let p = Project::new("case-a")
            .with_repo("Org/Repo", Mode::ReadOnly, &[])
            .grant("pr:read");
        let auth = p.authorize("Org/Repo", Resource::Pr, Action::Read).unwrap();
        let auth = crate::forge::Grant::for_test(&auth);
        assert!(matches!(
            gh().pull_request_status(&auth, 1).await,
            Err(GhError::Token(_))
        ));
    }

    #[test]
    fn rollup_prioritises_failure_then_pending() {
        let mk = |state: &str| CheckItem {
            name: "c".into(),
            state: state.into(),
            source: "check-run".into(),
            url: None,
        };
        assert_eq!(rollup_state(&[]), "none");
        assert_eq!(rollup_state(&[mk("success"), mk("skipped")]), "success");
        assert_eq!(rollup_state(&[mk("success"), mk("in_progress")]), "pending");
        // failure wins over pending: one broken check makes the rollup failure.
        assert_eq!(rollup_state(&[mk("in_progress"), mk("failure")]), "failure");
        assert_eq!(rollup_state(&[mk("success"), mk("timed_out")]), "failure");
        assert_eq!(rollup_state(&[mk("neutral"), mk("cancelled")]), "failure");
    }

    #[tokio::test]
    async fn ci_requires_ci_read() {
        // pr:read alone cannot query ci.
        let p = Project::new("case-a")
            .with_repo("Org/Repo", Mode::ReadOnly, &[])
            .grant("pr:read");
        let auth = p.authorize("Org/Repo", Resource::Pr, Action::Read).unwrap();
        let auth = crate::forge::Grant::for_test(&auth);
        assert!(matches!(
            gh().ci_jobs(&auth, 1).await,
            Err(GhError::Denied(_))
        ));
        // With ci:read the proof passes and we get as far as the upstream token.
        let p = Project::new("case-a")
            .with_repo("Org/Repo", Mode::ReadOnly, &[])
            .grant("ci:read");
        let auth = p.authorize("Org/Repo", Resource::Ci, Action::Read).unwrap();
        let auth = crate::forge::Grant::for_test(&auth);
        assert!(matches!(
            gh().ci_jobs(&auth, 1).await,
            Err(GhError::Token(_))
        ));
        assert!(matches!(
            gh().ci_job_log(&auth, 99, "test", "failure", 100, None)
                .await,
            Err(GhError::Token(_))
        ));
        // The ref / run_id paths take the same proof and likewise reach the upstream token stage.
        assert!(matches!(
            gh().ci_runs(&auth, "v0.1.6").await,
            Err(GhError::Token(_))
        ));
        assert!(matches!(
            gh().ci_jobs_for_run(&auth, 1).await,
            Err(GhError::Token(_))
        ));
        // Proof of pr:read alone is denied.
        let p = Project::new("case-a")
            .with_repo("Org/Repo", Mode::ReadOnly, &[])
            .grant("pr:read");
        let auth = p.authorize("Org/Repo", Resource::Pr, Action::Read).unwrap();
        let auth = crate::forge::Grant::for_test(&auth);
        assert!(matches!(
            gh().ci_runs(&auth, "main").await,
            Err(GhError::Denied(_))
        ));
    }

    #[test]
    fn ci_read_is_a_valid_permission() {
        use crate::policy::parse_permission;
        assert!(parse_permission("ci:read").is_ok());
        assert!(crate::policy::all_permission_keys().contains(&"ci:read".to_string()));
    }

    #[test]
    fn pr_read_is_a_valid_permission() {
        use crate::policy::parse_permission;
        assert!(parse_permission("pr:read").is_ok());
        assert!(crate::policy::all_permission_keys().contains(&"pr:read".to_string()));
    }

    /// #778: the shapes GitHub writes: every relation on page 1 of several, none on the only one,
    /// and `rel="last"` absent on the last page itself.
    #[test]
    fn last_page_reads_the_link_header() {
        let h = "<https://api.github.com/repositories/1/issues/7/comments?per_page=100&page=2>; \
                 rel=\"next\", \
                 <https://api.github.com/repositories/1/issues/7/comments?per_page=100&page=11>; \
                 rel=\"last\"";
        assert_eq!(last_page(h), Some(11));
        let on_last = "<https://api.github.com/x?per_page=100&page=10>; rel=\"prev\", \
                       <https://api.github.com/x?per_page=100&page=1>; rel=\"first\"";
        assert_eq!(last_page(on_last), None);
        assert_eq!(last_page(""), None);
        // `per_page` is not `page`
        assert_eq!(
            last_page("<https://h/x?page=3&per_page=100>; rel=\"last\""),
            Some(3)
        );
    }

    #[test]
    fn api_url_joins_without_double_slash() {
        let g = gh();
        assert_eq!(
            g.api_url("/repos/a/b/pulls"),
            "https://upstream.invalid/api/v3/repos/a/b/pulls"
        );
        assert_eq!(
            url_escape("Org:sekimore/main-abc"),
            "Org%3Asekimore/main-abc"
        );
    }

    /// #206: "error sending request for url (…)" alone told the reporter nothing. reqwest keeps
    /// the alert in its source chain, so the chain is what decides.
    #[test]
    fn a_handshake_failure_in_the_chain_earns_the_hint() {
        let chain = "error sending request for url (https://api.github.com/user): \
                     client error: received fatal alert: HandshakeFailure";
        assert!(hint_for_chain(chain).contains("cipher suites"));
        assert!(hint_for_chain(chain).contains("tls-dh="));
        assert_eq!(
            hint_for_chain("error sending request for url (…): operation timed out"),
            ""
        );
    }

    #[test]
    fn the_chain_is_flattened_layer_by_layer() {
        #[derive(Debug)]
        struct Inner;
        impl std::fmt::Display for Inner {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("received fatal alert: HandshakeFailure")
            }
        }
        impl std::error::Error for Inner {}
        #[derive(Debug)]
        struct Outer(Inner);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("error sending request")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let chain = error_chain(&Outer(Inner));
        assert_eq!(
            chain,
            "error sending request: received fatal alert: HandshakeFailure"
        );
        assert!(!hint_for_chain(&chain).is_empty());
    }

    /// #485: a JSON call whose answer leaves the API's origin says so, naming the host, instead
    /// of parsing the empty body of a 302 as `null`.
    #[tokio::test]
    async fn a_json_answer_that_leaves_the_origin_is_an_error_naming_the_host() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example.net/user?sig=S\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(UpstreamTokenStore::in_memory(
            "upstream.test",
            &dir.path().join("t"),
        ));
        store.save("upstream.test", "gho_x", "repo").await.unwrap();
        let gh = GitHub::new(
            Url::parse(&format!("http://127.0.0.1:{port}/api/v3")).unwrap(),
            Url::parse(&format!("http://127.0.0.1:{port}/api/graphql")).unwrap(),
            http::build_client(&http::HttpOptions {
                no_env_proxy: true,
                ..Default::default()
            })
            .unwrap(),
            store,
            Arc::new(Audit::disabled()),
        );
        let e = gh.whoami().await.unwrap_err().to_string();
        assert!(e.contains("HTTP 302"), "{e}");
        assert!(e.contains("elsewhere.example.net"), "{e}");
        assert!(e.contains("does not follow"), "{e}");
        assert!(!e.contains("sig=S"), "the query is not repeated: {e}");
    }

    /// #730: an answer of exactly the cap is read; one byte more is an error naming the cap,
    /// never a parse of the cut JSON.
    #[tokio::test]
    async fn an_answer_past_the_response_cap_is_an_error_naming_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let body = format!("{{\"login\":\"a\"}}{}", " ".repeat(100));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let answer = body.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                            answer.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(UpstreamTokenStore::in_memory(
            "upstream.test",
            &dir.path().join("t"),
        ));
        store.save("upstream.test", "gho_x", "repo").await.unwrap();
        let gh = |cap: usize| {
            GitHub::new(
                Url::parse(&format!("http://127.0.0.1:{port}/api/v3")).unwrap(),
                Url::parse(&format!("http://127.0.0.1:{port}/api/graphql")).unwrap(),
                http::build_client(&http::HttpOptions {
                    no_env_proxy: true,
                    ..Default::default()
                })
                .unwrap(),
                store.clone(),
                Arc::new(Audit::disabled()),
            )
            .with_response_cap(cap)
        };
        assert_eq!(gh(body.len()).whoami().await.unwrap(), "a");
        let e = gh(body.len() - 1).whoami().await.unwrap_err();
        assert!(matches!(e, GhError::TooLarge { .. }), "{e:?}");
        let e = e.to_string();
        assert_eq!(
            e,
            format!(
                "the answer from GitHub to GET /user is larger than \
                 relay.limits.upstream_body_max_bytes ({} bytes), which the operator sets in \
                 the gateway's config.yml",
                body.len() - 1
            )
        );
    }

    /// #730: a `pullRequests` node read as REST's listing read it.
    #[test]
    fn a_pull_request_node_reads_as_rest_did() {
        let p = pr_brief(&json!({
            "number": 9, "title": "t", "state": "MERGED", "isDraft": false,
            "url": "https://github.example/pr/9", "updatedAt": "2026-12-01T00:00:00Z",
            "headRefName": "h", "baseRefName": "b", "reviewDecision": null,
            "author": {"__typename": "Bot", "login": "dependabot"},
            "assignees": {"nodes": [{"login": "bob"}]},
            "labels": {"nodes": [{"name": "bug"}]}, "milestone": {"title": "0.3.2"},
            "reviewRequests": {"nodes": [
                {"requestedReviewer": {"__typename": "User", "login": "carol"}},
                {"requestedReviewer": {"__typename": "Bot", "login": "copilot"}}
            ]}
        }));
        assert_eq!(p.state, "closed", "merged is closed, as REST says");
        assert_eq!(p.author, "dependabot[bot]");
        assert_eq!(p.requested_reviewers, ["carol", "copilot[bot]"]);
        assert_eq!(p.review_decision.as_deref(), Some("none"));
        assert_eq!(p.html_url, "https://github.example/pr/9");
        let open = pr_brief(&json!({"number": 1, "state": "OPEN", "author": null}));
        assert_eq!(open.state, "open");
        assert_eq!(open.author, "ghost", "a deleted account, as REST names it");
        assert_eq!(pr_brief(&json!({"state": "CLOSED"})).state, "closed");
    }

    #[test]
    fn pr_list_states_are_rests() {
        assert_eq!(pr_states("open"), json!(["OPEN"]));
        assert_eq!(pr_states("closed"), json!(["CLOSED", "MERGED"]));
        assert_eq!(pr_states("all"), Value::Null);
    }

    /// #730: a team's name needs `read:org` over GraphQL, so a node that waits on one — or on
    /// someone the token cannot see — is read again over REST, people first as REST lists them.
    #[test]
    fn a_team_reviewer_is_read_over_rest_people_first() {
        let node = |r: Value| json!({"reviewRequests": {"nodes": [{"requestedReviewer": r}]}});
        assert!(asks_a_team(&node(json!({"__typename": "Team"}))));
        assert!(asks_a_team(&node(Value::Null)));
        assert!(!asks_a_team(&node(
            json!({"__typename": "User", "login": "a"})
        )));
        assert!(!asks_a_team(&json!({"reviewRequests": {"nodes": []}})));
        assert_eq!(
            reviewers_of(
                &json!({"teams": [{"slug": "core"}], "users": [{"login": "carol"}, {"login": "dave"}]})
            ),
            ["carol", "dave", "@core"]
        );
    }
}
