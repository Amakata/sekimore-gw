//! Subcommand → endpoint. Fills an `ApiRequest` from the parsed flags, posts it and prints.
//!
//! Split from the clap tree so that the two sides of an endpoint — what the agent types and where
//! it goes — are each readable on their own.

use anyhow::{anyhow, Context};
use serde_json::Value;

use super::board;
use super::client::AgentClient;
use super::cmd::{
    AgentCmd, BoardFlags, CiCmd, IssueCmd, ListFilters, MilestoneCmd, MilestoneSet, Pages, PrCmd,
    ProjectCmd, ReleaseCmd, RepoCmd, SecurityCmd, SubCmd,
};
use super::print::{
    more_items, print_ci_log, print_pr_diff, print_pr_status, print_project_items, print_response,
    project_lines,
};
use super::NAME;
use crate::api::types::{ApiRequest, ApiResponse};
use crate::github::paging;

/// #652: the list filters shared by `issue list` and `pr list`, onto the request.
fn apply_filters(req: &mut ApiRequest, f: ListFilters) {
    req.labels = f.labels.map(|l| split_csv(&l)).unwrap_or_default();
    req.assignee = f.assignee.unwrap_or_default();
    req.milestone = f.milestone.unwrap_or_default();
    req.author = f.author.unwrap_or_default();
    req.since = f.since.unwrap_or_default();
    req.sort = f.sort.unwrap_or_default();
}

/// #652: what a gateway before #652 cannot answer: its board query asks for none of what the
/// filters, the order, the JSON and the summary read.
const OLDER_BOARD: &str =
    "the gateway predates the board filters, --sort, --json and summary; it needs sekimore-gw 0.3.2 or later";

/// #890: a gateway or a forge relay sidecar before #890 drops `archived` and lists the board's live
/// items, which would read as the archived ones.
const OLDER_ARCHIVED: &str =
    "the gateway or its forge relay predates --archived and --include-archived; it needs sekimore-gw 0.3.4 or later";

/// #890: `archived` of the request, from `--archived` / `--include-archived`. Not a filter: GitHub
/// lists the archived items only when asked, so it is asked, a page at a time like the live ones.
fn archived_mode(b: &BoardFlags) -> &'static str {
    if b.archived {
        "only"
    } else if b.include_archived {
        "include"
    } else {
        ""
    }
}

/// #890: refuse an answer to `--archived` / `--include-archived` that does not say which items
/// are archived: it came from a gateway that listed the live board instead.
fn check_archived(req: &ApiRequest, resp: &ApiResponse) -> anyhow::Result<()> {
    let raw = resp.raw.as_ref().unwrap_or(&Value::Null);
    if !req.archived.is_empty() && board::predates_890(raw) {
        return Err(anyhow!(OLDER_ARCHIVED));
    }
    Ok(())
}

/// #652: the board flags as a filter, refusing what cannot be one before anything is read.
fn board_filter(b: BoardFlags) -> anyhow::Result<board::BoardFilter> {
    let since = match b.since {
        None => None,
        Some(s) => Some(
            crate::github::since_timestamp(&s)
                .ok_or_else(|| anyhow!(crate::forge::github::SINCE_FORM))?,
        ),
    };
    let f = board::BoardFilter {
        status: b.status,
        fields: b
            .field
            .iter()
            .map(|s| board::parse_field(s))
            .collect::<Result<_, _>>()
            .map_err(|e| anyhow!(e))?,
        iteration: b
            .iteration
            .as_deref()
            .map(board::Which::parse)
            .transpose()
            .map_err(|e| anyhow!(e))?,
        assignee: b.assignee,
        milestone: b.milestone,
        labels: b.labels.map(|l| split_csv(&l)).unwrap_or_default(),
        repository: b.repository,
        state: b.state,
        kind: b.kind,
        since,
    };
    f.check().map_err(|e| anyhow!(e))?;
    Ok(f)
}

/// #827: a whole board, a page of 100 (GitHub's most) per request of the gateway, so each
/// request reads one page and the board is read however large it is. Each page goes on from the
/// cursor the one before ended at, and the pages are folded into one answer of the same shape.
/// `req.after` is where to start (`--all --after`). A gateway's refusal, and a board that does
/// not add up — a page that names a cursor already read, an empty page that claims more, fewer
/// items than the board counts — come back as `Err`, never as the board.
async fn read_board(
    client: &AgentClient,
    path: &str,
    req: &mut ApiRequest,
) -> anyhow::Result<Result<ApiResponse, String>> {
    const PAGE: u32 = 100;
    req.all = false;
    req.first = PAGE;
    let from_start = req.after.is_empty();
    let mut seen = std::collections::HashSet::new();
    let mut whole = client.call(path, req).await?;
    let mut total: Option<u64> = None;
    let mut last = whole.clone();
    loop {
        if !last.ok {
            return Ok(Err(last.error.unwrap_or_default()));
        }
        let items = last
            .raw
            .as_ref()
            .and_then(|r| r.pointer("/data/node/items"));
        total = total.or(items
            .and_then(|i| i.get("totalCount"))
            .and_then(Value::as_u64));
        let shown = items
            .and_then(|i| i.get("nodes"))
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let next = items
            .and_then(|i| i.get("pageInfo"))
            .filter(|p| p.get("hasNextPage").and_then(Value::as_bool) == Some(true))
            .and_then(|p| p.get("endCursor").and_then(Value::as_str))
            .map(str::to_string);
        let Some(next) = next else { break };
        if shown == 0 {
            return Ok(Err(
                "GitHub sent an empty page of the board and said there is more; stopped".into(),
            ));
        }
        if !seen.insert(next.clone()) || next == req.after {
            return Ok(Err(
                "the gateway handed back a cursor already read; stopped".into(),
            ));
        }
        req.after = next;
        last = client.call(path, req).await?;
        if !last.ok {
            continue;
        }
        let page = last
            .raw
            .as_ref()
            .and_then(|r| r.pointer("/data/node/items"))
            .cloned()
            .unwrap_or_default();
        if let Some(items) = whole
            .raw
            .as_mut()
            .and_then(|r| r.pointer_mut("/data/node/items"))
        {
            if let (Some(nodes), Some(more)) = (
                items.get_mut("nodes").and_then(Value::as_array_mut),
                page.get("nodes").and_then(Value::as_array),
            ) {
                nodes.extend(more.iter().cloned());
            }
            items["pageInfo"] = page.get("pageInfo").cloned().unwrap_or_default();
        }
    }
    // Read from the start to the end, the board has as many items as it counts
    let read = whole
        .raw
        .as_ref()
        .and_then(|r| r.pointer("/data/node/items/nodes"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len) as u64;
    if let Some(t) = total.filter(|t| from_start && *t != read) {
        return Ok(Err(format!(
            "the board counts {t} items but its pages held {read}; stopped"
        )));
    }
    Ok(Ok(whole))
}

/// #652: `project list` narrowed, ordered or as JSON. A line is what 0.3.1 printed for the item,
/// with its tail appended; `--json` is the items by name.
fn print_board(
    resp: &crate::api::types::ApiResponse,
    f: &board::BoardFilter,
    sorted: bool,
    json: bool,
    one_page: bool,
) -> anyhow::Result<()> {
    let raw = resp.raw.clone().unwrap_or_default();
    if board::predates_652(&raw) && (!f.is_empty() || sorted || json) {
        return Err(anyhow!(OLDER_BOARD));
    }
    let nodes: Vec<Value> = raw
        .pointer("/data/node/items/nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut items = board::filter(board::items(&raw), f, &board::today());
    if sorted {
        board::sort_updated(&mut items);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&items)?);
    } else {
        let show_updated = sorted || f.since.is_some();
        let rows: Vec<(&Value, String)> = items
            .iter()
            .filter_map(|i| {
                let node = nodes
                    .iter()
                    .find(|n| n.get("id").and_then(Value::as_str) == Some(i.id.as_str()))?;
                Some((node, board::line_tail(i, show_updated)))
            })
            .collect();
        for line in project_lines(&rows) {
            println!("{line}");
        }
    }
    if one_page {
        if let Some(more) = more_items(resp) {
            eprintln!("{more}");
        }
    } else if let Some(note) = board::cut_short(&raw) {
        eprintln!("{note}");
    }
    Ok(())
}

fn apply_milestone(req: &mut ApiRequest, m: MilestoneSet) {
    req.number = m.number;
    req.milestone = m.milestone.unwrap_or_default();
    req.clear_milestone = m.clear;
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// The body of `sekimore guide`. Embedded in the binary so it cannot drift from the CLI version (relay/share/agent-guide.*.md is the source of truth).
pub const AGENT_GUIDE_EN: &str = include_str!("../../../share/agent-guide.en.md");
pub const AGENT_GUIDE_JA: &str = include_str!("../../../share/agent-guide.ja.md");

/// Uses the requested language, or the environment's language when none is given. An unsupported request falls back to English.
pub fn guide_for(lang: Option<&str>) -> &'static str {
    let chosen = lang
        .and_then(crate::i18n::normalize)
        .unwrap_or_else(crate::i18n::lang);
    match chosen {
        "ja" => AGENT_GUIDE_JA,
        _ => AGENT_GUIDE_EN,
    }
}

pub async fn run(repo: Option<&str>, cmd: AgentCmd) -> anyhow::Result<i32> {
    if let AgentCmd::Guide { lang } = &cmd {
        // Needs neither connection details nor a token (it never touches the network)
        print!("{}", guide_for(lang.as_deref()));
        // #330: and each connected command sidecar's own, from what setup saved
        print!("{}", super::sidecars::guides(&super::sidecars::load()));
        return Ok(0);
    }
    let client = AgentClient::from_env()?;
    let repo = repo.unwrap_or("").to_string();
    let mut req = ApiRequest {
        repo,
        ..Default::default()
    };
    // Endpoints come from the command tree in `cmd.rs`, beside the flags they belong to, so this
    // match only has to fill the request. `group` is the path of a top-level command that has one
    // of its own (whoami, search); the grouping variants answer None and read `leaf` instead.
    let group = cmd.path().unwrap_or_default();
    let path = match cmd {
        AgentCmd::Whoami {} => group,
        AgentCmd::Guide { .. } => unreachable!("guide is handled before connecting"),
        AgentCmd::Pr { cmd } => {
            let leaf = cmd.path();
            match cmd {
                PrCmd::Create {
                    head,
                    base,
                    title,
                    body,
                    draft,
                } => {
                    req.head = head;
                    req.base = base;
                    req.title = title;
                    req.body = body;
                    req.pr_draft = draft;
                    leaf
                }
                PrCmd::Draft { number } => {
                    req.number = number;
                    req.pr_draft = true;
                    leaf
                }
                PrCmd::Ready { number } => {
                    req.number = number;
                    req.pr_draft = false;
                    leaf
                }
                PrCmd::Comment { number, body } => {
                    req.number = number;
                    req.body = body;
                    leaf
                }
                PrCmd::CommentEdit {
                    number,
                    comment_id,
                    body,
                    inline,
                } => {
                    req.number = number;
                    req.comment_id = comment_id;
                    req.body = body;
                    req.inline = inline;
                    leaf
                }
                PrCmd::CommentDelete {
                    number,
                    comment_id,
                    inline,
                } => {
                    req.number = number;
                    req.comment_id = comment_id;
                    req.inline = inline;
                    leaf
                }
                PrCmd::Reply {
                    number,
                    comment_id,
                    body,
                } => {
                    req.number = number;
                    req.comment_id = comment_id;
                    req.body = body;
                    leaf
                }
                PrCmd::Review {
                    number,
                    event,
                    body,
                    comment,
                    comments_file,
                } => {
                    req.number = number;
                    req.event = event;
                    req.body = body;
                    // #167: read here rather than in the relay — the file is the agent's, and a
                    // bad line should say which one before anything is sent upstream.
                    for c in &comment {
                        req.comments.push(
                            crate::api::types::ReviewComment::parse(c).map_err(|e| anyhow!(e))?,
                        );
                    }
                    if !comments_file.is_empty() {
                        let text = std::fs::read_to_string(&comments_file)
                            .with_context(|| format!("reading {comments_file}"))?;
                        let from_file: Vec<crate::api::types::ReviewComment> =
                            serde_json::from_str(&text).with_context(|| {
                                format!(
                                    "{comments_file} is not [{{path, line, body, start_line?}}, …]"
                                )
                            })?;
                        req.comments.extend(from_file);
                    }
                    leaf
                }
                PrCmd::Tasks {
                    number,
                    comment_id,
                    inline,
                } => {
                    req.number = number;
                    req.comment_id = comment_id.unwrap_or(0);
                    req.inline = inline;
                    leaf
                }
                PrCmd::Check {
                    number,
                    comment_id,
                    inline,
                    task_match,
                    under,
                    parent,
                    id,
                    uncheck,
                } => {
                    req.number = number;
                    req.comment_id = comment_id.unwrap_or(0);
                    req.inline = inline;
                    req.task_match = task_match.unwrap_or_default();
                    req.under = under.unwrap_or_default();
                    req.parent = parent.unwrap_or_default();
                    req.task_id = id.unwrap_or_default();
                    req.uncheck = uncheck;
                    leaf
                }
                PrCmd::Resolve { number, thread_id } => {
                    req.number = number;
                    req.thread_id = thread_id;
                    leaf
                }
                PrCmd::Unresolve { number, thread_id } => {
                    req.number = number;
                    req.thread_id = thread_id;
                    req.unresolve = true;
                    leaf
                }
                PrCmd::Merge {
                    number,
                    method,
                    title,
                    message,
                    delete_branch,
                } => {
                    req.number = number;
                    req.method = method.unwrap_or_default();
                    req.title = title.unwrap_or_default();
                    // The merge commit's message rides in `body`, the field every other command uses
                    // for free text.
                    req.body = message.unwrap_or_default();
                    req.delete_branch = delete_branch;
                    leaf
                }
                PrCmd::Close { number } => {
                    req.number = number;
                    leaf
                }
                PrCmd::Reopen { number } => {
                    req.number = number;
                    leaf
                }
                PrCmd::Update {
                    number,
                    title,
                    body,
                    base,
                } => {
                    if title.is_none() && body.is_none() && base.is_none() {
                        eprintln!("{NAME}: pr update needs --title, --body or --base");
                        return Ok(2);
                    }
                    req.number = number;
                    req.title = title.unwrap_or_default();
                    req.body = body.unwrap_or_default();
                    req.base = base.unwrap_or_default();
                    leaf
                }
                PrCmd::RequestReview {
                    number,
                    reviewers,
                    teams,
                } => {
                    req.number = number;
                    req.reviewers = reviewers.map(|r| split_csv(&r)).unwrap_or_default();
                    req.team_reviewers = teams.map(|t| split_csv(&t)).unwrap_or_default();
                    leaf
                }
                PrCmd::Status { number, json } => {
                    req.number = number;
                    let resp = client.call(leaf, &req).await?;
                    // #827: why there is no status, which a refusal used to leave unsaid
                    if let Some(e) = resp.error.as_deref().filter(|_| !resp.ok) {
                        eprintln!("{NAME}: {e}");
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp.raw)?);
                    } else {
                        print_pr_status(&resp);
                    }
                    return Ok(if resp.ok { 0 } else { 1 });
                }
                PrCmd::View { number, json } => {
                    req.number = number;
                    return call_and_print(&client, leaf, &req, json).await;
                }
                PrCmd::Files {
                    number,
                    json,
                    after,
                } => {
                    req.number = number;
                    let pages = Pages { after, all: false };
                    return call_pages(&client, leaf, &mut req, json, pages, "", no_check).await;
                }
                PrCmd::Diff {
                    number,
                    path,
                    window,
                    before,
                    json,
                } => {
                    req.number = number;
                    req.file_path = path.unwrap_or_default();
                    req.window = window;
                    req.before = before;
                    let resp = client.call(leaf, &req).await?;
                    if !resp.ok {
                        eprintln!("{NAME}: {}", resp.error.unwrap_or_default());
                        return Ok(1);
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp.raw)?);
                    } else {
                        print_pr_diff(&resp);
                    }
                    return Ok(0);
                }
                PrCmd::Comments {
                    number,
                    limit,
                    last,
                    offset,
                    json,
                } => {
                    req.number = number;
                    req.first = limit;
                    req.last = last.unwrap_or(0);
                    req.offset = offset.unwrap_or(0);
                    return call_comments(&client, leaf, &req, json).await;
                }
                PrCmd::List {
                    state,
                    base,
                    limit,
                    json,
                    filters,
                    review_requested,
                    draft,
                    no_draft,
                    pages,
                } => {
                    req.state = state;
                    req.base = base.unwrap_or_default();
                    req.first = limit;
                    apply_filters(&mut req, *filters);
                    req.review_requested = review_requested.unwrap_or_default();
                    req.draft_filter = match (draft, no_draft) {
                        (true, _) => Some(true),
                        (_, true) => Some(false),
                        _ => None,
                    };
                    return call_list(&client, leaf, &mut req, json, true, *pages).await;
                }
                PrCmd::Milestone { set } => {
                    apply_milestone(&mut req, set);
                    leaf
                }
            }
        }
        AgentCmd::Ci { cmd } => {
            let leaf = cmd.path();
            match cmd {
                CiCmd::Runs { git_ref } => {
                    req.git_ref = git_ref;
                    leaf
                }
                CiCmd::Jobs { number, run_id } => {
                    if number.is_none() && run_id.is_none() {
                        eprintln!("{NAME}: ci jobs needs --number <pr> or --run-id <run>");
                        return Ok(2);
                    }
                    req.number = number.unwrap_or(0);
                    req.run_id = run_id.unwrap_or(0);
                    leaf
                }
                CiCmd::Rerun { run_id, all } => {
                    req.run_id = run_id;
                    req.all = all;
                    leaf
                }
                CiCmd::Dispatch {
                    workflow,
                    git_ref,
                    input,
                } => {
                    req.workflow = workflow;
                    req.git_ref = git_ref;
                    for kv in &input {
                        let (k, v) = kv
                            .split_once('=')
                            .ok_or_else(|| anyhow!("expected key=value, got {kv:?}"))?;
                        req.inputs.insert(k.to_string(), v.to_string());
                    }
                    leaf
                }
                CiCmd::Cancel { run_id } => {
                    req.run_id = run_id;
                    leaf
                }
                CiCmd::Log {
                    number,
                    run_id,
                    job_id,
                    window,
                    before,
                    json,
                } => {
                    if let Some(n) = number {
                        req.number = n;
                    }
                    if let Some(r) = run_id {
                        req.run_id = r;
                    }
                    if let Some(j) = job_id {
                        req.job_id = j;
                    }
                    req.window = window;
                    req.before = before;
                    let resp = client.call(leaf, &req).await?;
                    if !resp.ok {
                        eprintln!("{NAME}: {}", resp.error.unwrap_or_default());
                        return Ok(1);
                    }
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp.raw)?);
                    } else {
                        print_ci_log(&resp);
                    }
                    return Ok(0);
                }
            }
        }
        AgentCmd::Issue { cmd } => {
            // Every leaf but the `sub` group has an endpoint; that group answers below
            let leaf = cmd.path().unwrap_or_default();
            match cmd {
                IssueCmd::Create {
                    title,
                    body,
                    labels,
                    parent,
                } => {
                    req.title = title;
                    req.body = body;
                    req.labels = labels.map(|l| split_csv(&l)).unwrap_or_default();
                    match parent {
                        None => leaf,
                        Some(p) => {
                            // #826: its own endpoint, so a gateway that predates it opens
                            // nothing rather than an issue it leaves unlinked
                            req.parent_issue = p;
                            return call_sub(&client, "/issue/sub/create", &req, false).await;
                        }
                    }
                }
                IssueCmd::Sub { cmd } => {
                    let path = cmd.path();
                    let json = match cmd {
                        SubCmd::Add { number, sub } | SubCmd::Remove { number, sub } => {
                            req.number = number;
                            req.sub_issues = sub
                                .into_iter()
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            false
                        }
                        SubCmd::List { number, json } => {
                            req.number = number;
                            json
                        }
                    };
                    return call_sub(&client, path, &req, json).await;
                }
                IssueCmd::Comment { number, body } => {
                    req.number = number;
                    req.body = body;
                    leaf
                }
                IssueCmd::Tasks { number, comment_id } => {
                    req.number = number;
                    req.comment_id = comment_id.unwrap_or(0);
                    leaf
                }
                IssueCmd::Check {
                    number,
                    comment_id,
                    task_match,
                    under,
                    parent,
                    id,
                    uncheck,
                } => {
                    req.number = number;
                    req.comment_id = comment_id.unwrap_or(0);
                    req.task_match = task_match.unwrap_or_default();
                    req.under = under.unwrap_or_default();
                    req.parent = parent.unwrap_or_default();
                    req.task_id = id.unwrap_or_default();
                    req.uncheck = uncheck;
                    leaf
                }
                IssueCmd::CommentEdit {
                    number,
                    comment_id,
                    body,
                } => {
                    req.number = number;
                    req.comment_id = comment_id;
                    req.body = body;
                    leaf
                }
                IssueCmd::CommentDelete { number, comment_id } => {
                    req.number = number;
                    req.comment_id = comment_id;
                    leaf
                }
                IssueCmd::Update {
                    number,
                    title,
                    body,
                } => {
                    req.number = number;
                    req.title = title.unwrap_or_default();
                    req.body = body.unwrap_or_default();
                    leaf
                }
                IssueCmd::Close { number } => {
                    req.number = number;
                    leaf
                }
                IssueCmd::Reopen { number } => {
                    req.number = number;
                    leaf
                }
                IssueCmd::Label { number, labels } => {
                    req.number = number;
                    req.labels = split_csv(&labels);
                    leaf
                }
                IssueCmd::Unlabel { number, labels } => {
                    req.number = number;
                    req.labels = split_csv(&labels);
                    leaf
                }
                IssueCmd::Assign { number, assignees } => {
                    req.number = number;
                    req.assignees = split_csv(&assignees);
                    leaf
                }
                IssueCmd::Unassign { number, assignees } => {
                    req.number = number;
                    req.assignees = split_csv(&assignees);
                    leaf
                }
                IssueCmd::View { number, json } => {
                    req.number = number;
                    return call_and_print(&client, leaf, &req, json).await;
                }
                IssueCmd::Comments {
                    number,
                    limit,
                    last,
                    offset,
                    json,
                } => {
                    req.number = number;
                    req.first = limit;
                    req.last = last.unwrap_or(0);
                    req.offset = offset.unwrap_or(0);
                    return call_comments(&client, leaf, &req, json).await;
                }
                IssueCmd::List {
                    state,
                    labels,
                    assignee,
                    limit,
                    json,
                    milestone,
                    author,
                    since,
                    sort,
                    pages,
                } => {
                    req.state = state;
                    req.first = limit;
                    apply_filters(
                        &mut req,
                        ListFilters {
                            labels,
                            assignee,
                            milestone,
                            author,
                            since,
                            sort,
                        },
                    );
                    return call_list(&client, leaf, &mut req, json, false, *pages).await;
                }
                IssueCmd::Milestone { set } => {
                    apply_milestone(&mut req, set);
                    leaf
                }
            }
        }
        AgentCmd::Project { cmd } => {
            let leaf = cmd.path();
            match cmd {
                ProjectCmd::AddItem {
                    board,
                    project_id,
                    content_id,
                } => {
                    req.board = board;
                    req.project_id = project_id.unwrap_or_default();
                    req.content_id = content_id;
                    leaf
                }
                ProjectCmd::UpdateItem {
                    board,
                    project_id,
                    item_id,
                    field_id,
                    value,
                } => {
                    req.board = board;
                    req.project_id = project_id.unwrap_or_default();
                    req.item_id = item_id;
                    req.field_id = field_id;
                    req.value = Some(
                        serde_json::from_str::<Value>(&value)
                            .unwrap_or_else(|_| serde_json::json!({"text": value})),
                    );
                    leaf
                }
                ProjectCmd::Archive {
                    board,
                    project_id,
                    item_id,
                }
                | ProjectCmd::Unarchive {
                    board,
                    project_id,
                    item_id,
                } => {
                    req.board = board;
                    req.project_id = project_id.unwrap_or_default();
                    req.item_id = item_id;
                    leaf
                }
                ProjectCmd::List {
                    board,
                    project_id,
                    first,
                    after,
                    all,
                    filters,
                    sort,
                    json,
                } => {
                    req.board = board;
                    req.project_id = project_id.unwrap_or_default();
                    req.first = first;
                    req.after = after.unwrap_or_default();
                    req.all = all;
                    req.archived = archived_mode(&filters).to_string();
                    let f = board_filter(*filters)?;
                    let sorted = sort.is_some();
                    // Narrowing or ordering a page would say something false about the board,
                    // so either reads all of it
                    let whole = !f.is_empty() || sorted;
                    if all || whole {
                        let resp = match read_board(&client, leaf, &mut req).await? {
                            Ok(r) => r,
                            Err(e) => {
                                eprintln!("{NAME}: denied: {e}");
                                return Ok(1);
                            }
                        };
                        check_archived(&req, &resp)?;
                        if f.is_empty() && !sorted && !json {
                            print_project_items(&resp);
                        } else {
                            print_board(&resp, &f, sorted, json, false)?;
                        }
                        return Ok(0);
                    }
                    if f.is_empty() && !sorted && !json && req.archived.is_empty() {
                        // What 0.3.1 did, with the tail #652 appends to a line
                        leaf
                    } else {
                        let resp = client.call(leaf, &req).await?;
                        if !resp.ok {
                            eprintln!("{NAME}: denied: {}", resp.error.unwrap_or_default());
                            return Ok(1);
                        }
                        check_archived(&req, &resp)?;
                        if f.is_empty() && !sorted && !json {
                            print_project_items(&resp);
                        } else {
                            print_board(&resp, &f, sorted, json, true)?;
                        }
                        return Ok(0);
                    }
                }
                ProjectCmd::Summary {
                    board,
                    project_id,
                    by,
                    filters,
                } => {
                    req.board = board;
                    req.project_id = project_id.unwrap_or_default();
                    req.archived = archived_mode(&filters).to_string();
                    let f = board_filter(*filters)?;
                    let resp = match read_board(&client, leaf, &mut req).await? {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!("{NAME}: denied: {e}");
                            return Ok(1);
                        }
                    };
                    check_archived(&req, &resp)?;
                    let raw = resp.raw.unwrap_or_default();
                    if board::predates_652(&raw) {
                        eprintln!("{NAME}: {OLDER_BOARD}");
                        return Ok(1);
                    }
                    let items = board::filter(board::items(&raw), &f, &board::today());
                    println!("{}", board::summary(&items, &by));
                    if let Some(note) = board::cut_short(&raw) {
                        eprintln!("{note}");
                    }
                    return Ok(0);
                }
                ProjectCmd::Fields {
                    board,
                    project_id,
                    first,
                } => {
                    req.board = board;
                    req.project_id = project_id.unwrap_or_default();
                    req.first = first;
                    leaf
                }
            }
        }
        AgentCmd::Milestone { cmd } => {
            let leaf = cmd.path();
            match cmd {
                MilestoneCmd::List {
                    state,
                    limit,
                    json,
                    pages,
                } => {
                    req.state = state;
                    req.first = limit;
                    return call_pages(&client, leaf, &mut req, json, pages, "", no_check).await;
                }
            }
        }
        AgentCmd::Repo { cmd } => {
            let leaf = cmd.path();
            match cmd {
                RepoCmd::Vocabulary {} => leaf,
            }
        }
        AgentCmd::Security { cmd } => {
            let leaf = cmd.path();
            let json = match cmd {
                SecurityCmd::Alerts { state, json, pages } => {
                    req.state = state;
                    return call_pages(&client, leaf, &mut req, json, pages, "", no_check).await;
                }
                SecurityCmd::View { number, json } => {
                    req.number = number;
                    json
                }
                SecurityCmd::Dismiss {
                    number,
                    reason,
                    comment,
                } => {
                    req.number = number;
                    req.reason = reason;
                    req.body = comment.unwrap_or_default();
                    false
                }
                SecurityCmd::Reopen { number } => {
                    req.number = number;
                    false
                }
            };
            return call_and_print(&client, leaf, &req, json).await;
        }
        AgentCmd::Search {
            query,
            limit,
            json,
            pages,
        } => {
            req.query = query;
            req.first = limit;
            return call_pages(&client, group, &mut req, json, *pages, "denied: ", no_check).await;
        }
        AgentCmd::Release { cmd } => {
            let leaf = cmd.path();
            match cmd {
                ReleaseCmd::Create {
                    tag,
                    title,
                    notes,
                    notes_file,
                    generate_notes,
                    draft,
                    prerelease,
                } => {
                    req.tag = tag;
                    req.title = title.unwrap_or_default();
                    // --notes-file is the way to pass a long body without fighting the shell.
                    req.body = match (notes, notes_file) {
                        (Some(_), Some(_)) => {
                            return Err(anyhow!("pass either --notes or --notes-file, not both"))
                        }
                        (Some(n), None) => n,
                        (None, Some(f)) => std::fs::read_to_string(&f)
                            .with_context(|| format!("read {}", f.display()))?,
                        (None, None) => String::new(),
                    };
                    req.generate_notes = generate_notes;
                    req.draft = draft;
                    req.prerelease = prerelease;
                    leaf
                }
                ReleaseCmd::Edit {
                    tag,
                    title,
                    notes,
                    notes_file,
                    draft,
                    prerelease,
                } => {
                    if title.is_none()
                        && notes.is_none()
                        && notes_file.is_none()
                        && draft.is_none()
                        && prerelease.is_none()
                    {
                        eprintln!(
                        "{NAME}: release edit needs --title, --notes, --notes-file, --draft or --prerelease"
                    );
                        return Ok(2);
                    }
                    req.tag = tag;
                    req.title = title.unwrap_or_default();
                    req.body = match (notes, notes_file) {
                        (Some(_), Some(_)) => {
                            return Err(anyhow!("pass either --notes or --notes-file, not both"))
                        }
                        (Some(n), None) => n,
                        (None, Some(f)) => std::fs::read_to_string(&f)
                            .with_context(|| format!("read {}", f.display()))?,
                        (None, None) => String::new(),
                    };
                    req.set_draft = draft;
                    req.set_prerelease = prerelease;
                    leaf
                }
                ReleaseCmd::View { tag } => {
                    req.tag = tag;
                    leaf
                }
                ReleaseCmd::List { limit, pages } => {
                    req.first = limit;
                    return call_pages(&client, leaf, &mut req, false, pages, "denied: ", no_check)
                        .await;
                }
            }
        }
    };
    let resp = client.call(path, &req).await?;
    if !resp.ok {
        eprintln!("{NAME}: denied: {}", resp.error.unwrap_or_default());
        return Ok(1);
    }
    // project list carries the board's field values, which pretty-printed JSON buries
    if path == "/project/list" {
        print_project_items(&resp);
    } else {
        print_response(&resp);
    }
    Ok(0)
}

/// #652: `issue list` / `pr list`. A gateway before #652 drops the filters it does not know and
/// lists everything, which would read as the filtered answer; its items carry no `updated_at`,
/// so a filtered listing without one is refused rather than printed.
async fn call_list(
    client: &AgentClient,
    path: &str,
    req: &mut ApiRequest,
    json: bool,
    is_pr: bool,
    pages: Pages,
) -> anyhow::Result<i32> {
    let new_filter = !req.milestone.is_empty()
        || !req.author.is_empty()
        || !req.since.is_empty()
        || !req.sort.is_empty()
        || !req.review_requested.is_empty()
        || req.draft_filter.is_some()
        || (is_pr && (!req.labels.is_empty() || !req.assignee.is_empty()));
    let check = move |resp: &ApiResponse| {
        (new_filter && predates_652(resp.raw.as_ref())).then_some(
            "the gateway predates these filters and listed without them; \
             it needs sekimore-gw 0.3.2 or later",
        )
    };
    call_pages(client, path, req, json, pages, "", check).await
}

/// #827: a listing that comes back a page at a time.
///
/// One page, and under `--json` its more line on stderr, where it cannot break what reads
/// stdout. `--all` asks again with each page's cursor until there is none and joins the pages:
/// one array under `--json`, otherwise each page's lines without its more line. Each page is one
/// request of the gateway, so the gateway never spends more on one than a page costs.
///
/// A gateway that predates paging ignores the cursor and answers with the first page again; its
/// answer carries no `page`, and is refused rather than printed as the page asked for.
async fn call_pages(
    client: &AgentClient,
    path: &str,
    req: &mut ApiRequest,
    json: bool,
    pages: Pages,
    err_prefix: &str,
    check: impl Fn(&ApiResponse) -> Option<&'static str>,
) -> anyhow::Result<i32> {
    req.after = pages.after.unwrap_or_default();
    let mut joined: Vec<Value> = Vec::new();
    let mut printed = false;
    loop {
        let resp = client.call(path, req).await?;
        if !resp.ok {
            eprintln!("{NAME}: {err_prefix}{}", resp.error.unwrap_or_default());
            return Ok(1);
        }
        if let Some(e) = check(&resp) {
            eprintln!("{NAME}: {e}");
            return Ok(1);
        }
        if (pages.all || !req.after.is_empty()) && resp.page.is_none() {
            eprintln!("{NAME}: {OLDER_PAGES}");
            return Ok(1);
        }
        let next = resp.page.as_ref().and_then(|p| p.next.clone());
        let raw = resp.raw.as_ref().and_then(Value::as_array);
        if json && pages.all {
            joined.extend(raw.cloned().unwrap_or_default());
        } else if json {
            println!("{}", serde_json::to_string_pretty(&resp.raw)?);
            if let Some(n) = &next {
                eprintln!("{NAME}: {}", paging::more_line_paged(n));
            }
        } else if !pages.all || raw.is_some_and(|a| !a.is_empty()) || (next.is_none() && !printed) {
            // Under --all an empty page adds nothing, unless nothing came before it and it is
            // the last: then its "no … issues" is the answer
            if let Some(m) = &resp.message {
                let m = match (&next, pages.all) {
                    (Some(n), true) => without_more_line(m, n),
                    _ => m.as_str(),
                };
                if !m.is_empty() {
                    println!("{m}");
                    printed = true;
                }
            }
        }
        match next {
            Some(n) if pages.all => {
                if n == req.after {
                    eprintln!("{NAME}: the gateway handed back the cursor it was given; stopped");
                    return Ok(1);
                }
                req.after = n;
            }
            _ => break,
        }
    }
    if json && pages.all {
        println!("{}", serde_json::to_string_pretty(&Value::Array(joined))?);
    }
    Ok(0)
}

/// A page's message without the more line the relay ended it with.
fn without_more_line<'a>(msg: &'a str, next: &str) -> &'a str {
    let line = paging::more_line(next);
    msg.strip_suffix(line.as_str())
        .map(|m| m.strip_suffix('\n').unwrap_or(m))
        .unwrap_or(msg)
}

/// No check of the answer beyond the paging one.
fn no_check(_: &ApiResponse) -> Option<&'static str> {
    None
}

/// #827: what an agent is told when the gateway would answer `--after` with the first page.
const OLDER_PAGES: &str =
    "the gateway doesn't support --after / --all here; it needs sekimore-gw 0.3.2-beta.13 or \
     later (where the github forge runs as a sidecar of its own, the sidecar may be the older part)";

/// Whether a listing's items come from a gateway before #652: they have no `updated_at`.
fn predates_652(raw: Option<&Value>) -> bool {
    raw.and_then(Value::as_array)
        .and_then(|a| a.first())
        .is_some_and(|i| i.get("updated_at").is_none())
}

/// 0.2.8: the read commands all share one shape — call, then print either the raw JSON or the
/// human-readable message the relay already rendered.
/// #778: `pr comments` / `issue comments`. A gateway that predates `--last` ignores it and reads
/// the oldest: its answer carries no `window`, and printing it would show the oldest comments as
/// the newest. With `--json` the array is printed as it always was, and a window that left
/// comments out is said on stderr, where it cannot break what reads stdout.
async fn call_comments(
    client: &AgentClient,
    path: &str,
    req: &ApiRequest,
    json: bool,
) -> anyhow::Result<i32> {
    let resp = client.call(path, req).await?;
    if !resp.ok {
        eprintln!("{NAME}: {}", resp.error.unwrap_or_default());
        return Ok(1);
    }
    if req.last != 0 && resp.window.is_none() {
        eprintln!("{NAME}: {OLDER_COMMENTS}");
        return Ok(1);
    }
    // #827: a gateway before `--offset` reads from the oldest and says no offset
    if req.offset != 0 && resp.window.as_ref().and_then(|w| w.offset).is_none() {
        eprintln!("{NAME}: {OLDER_OFFSET}");
        return Ok(1);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&resp.raw)?);
        if let Some(w) = resp.window.as_ref().filter(|w| w.more) {
            eprintln!(
                "{NAME}: more on GitHub: this is the {} {} of each kind",
                w.end, w.count
            );
        }
    } else if let Some(m) = &resp.message {
        println!("{m}");
    }
    Ok(0)
}

/// #826: the sub-issue commands. A gateway that predates them answers `unknown endpoint`, which
/// is said as the version it needs rather than passed on.
async fn call_sub(
    client: &AgentClient,
    path: &str,
    req: &ApiRequest,
    json: bool,
) -> anyhow::Result<i32> {
    let resp = client.call(path, req).await?;
    if !resp.ok {
        let e = resp.error.unwrap_or_default();
        eprintln!("{NAME}: {}", older_sub_issues(path, &e).unwrap_or(&e));
        return Ok(1);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&resp.raw)?);
    } else {
        print_response(&resp);
    }
    Ok(0)
}

/// #826: the message for a gateway that does not know `path`, or None for any other error.
fn older_sub_issues(path: &str, error: &str) -> Option<&'static str> {
    (error == format!("unknown endpoint {path}")).then_some(OLDER_SUB_ISSUES)
}

/// #826: what an agent is told when the gateway predates sub-issues.
const OLDER_SUB_ISSUES: &str =
    "the gateway doesn't support sub-issues; it needs sekimore-gw 0.3.2-beta.13 or later \
     (where the github forge runs as a sidecar of its own, the sidecar may be the older part)";

/// #827: the same for `--offset`.
const OLDER_OFFSET: &str =
    "the gateway doesn't support --offset; it needs sekimore-gw 0.3.2-beta.13 or later";

/// #778: what an agent is told when the gateway would read the oldest comments for `--last`.
const OLDER_COMMENTS: &str =
    "the gateway doesn't support --last; it needs sekimore-gw 0.3.2-beta.8 or later";

async fn call_and_print(
    client: &AgentClient,
    path: &str,
    req: &ApiRequest,
    json: bool,
) -> anyhow::Result<i32> {
    let resp = client.call(path, req).await?;
    if !resp.ok {
        eprintln!("{NAME}: {}", resp.error.unwrap_or_default());
        return Ok(1);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&resp.raw)?);
    } else if let Some(m) = &resp.message {
        println!("{m}");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    /// #652: what a gateway before #652 lists has no `updated_at` on an item; an empty listing
    /// cannot tell, and is printed.
    #[test]
    fn a_listing_from_an_older_gateway_is_told_apart() {
        let old = json!([{"number": 1, "title": "t", "assignees": []}]);
        let new = json!([{"number": 1, "title": "t", "updated_at": "2026-12-01T00:00:00Z"}]);
        assert!(super::predates_652(Some(&old)));
        assert!(!super::predates_652(Some(&new)));
        assert!(!super::predates_652(Some(&json!([]))));
        assert!(!super::predates_652(None));
    }

    /// #826: a gateway that predates sub-issues answers each of their endpoints `unknown
    /// endpoint …`; that, and only that, is told as the version it needs.
    #[test]
    fn a_gateway_without_sub_issues_is_told_apart() {
        for path in [
            "/issue/sub/add",
            "/issue/sub/remove",
            "/issue/sub/list",
            "/issue/sub/create",
        ] {
            let said = super::older_sub_issues(path, &format!("unknown endpoint {path}"));
            assert!(said.unwrap().contains("0.3.2-beta.13"), "{path}");
        }
        assert!(super::older_sub_issues("/issue/sub/add", "operation not allowed").is_none());
    }
}
