//! The individual endpoints. Each checks the request's required fields, obtains proof via
//! `Project::authorize`, and hands the operation to the forge relay for that repository's upstream
//! (#328). Everything up to the proof is here, in the gateway; the upstream calls and the shaping of
//! their answer are the relay's (`crate::forge::github`).

use std::time::SystemTime;

use hyper::body::Incoming;
use hyper::{Request, StatusCode};
use serde_json::Value;

use super::types::{
    ApiRequest, ApiResponse, BootstrapRequest, BootstrapResponse, SigningBlock, SigningReport,
};
use super::{read_body, ApiContext, ApiError};
use crate::audit::Actor;
use crate::config::{BootstrapMode, OnExists};
use crate::forge::command::plain;
use crate::forge::{unexpected, Answer, Handle, Query, Resolved};
use crate::git::agent_proxy::KeyState;
use crate::paths;
use crate::policy::SigningMode;
use crate::policy::{parse_permission, Action, Authorized, Mode, Resource};
use crate::ssh::authorized_keys::Added;
use crate::tokens::TokenRecord;

/// The forge relay for the upstream of the repo the proof refers to (each upstream has its own
/// token and API base. 0.2.0).
fn relay<'a>(ctx: &'a ApiContext, auth: &Authorized<'_>) -> Result<Handle<'a>, ApiError> {
    let host = ctx.project.host_of(auth.policy());
    let key = if host.is_empty() {
        ctx.git_domain.as_str()
    } else {
        host
    };
    ctx.relays.get(key).ok_or_else(|| ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        message: format!("upstream API for {key} is not configured on the gateway"),
    })
}

/// Hand an authorized operation to the relay, with nothing resolved beforehand.
async fn forward(
    relay: Handle<'_>,
    op: &str,
    auth: &Authorized<'_>,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    relay.call(op, &[auth], req, &Resolved::default()).await
}

fn need(cond: bool, msg: &str) -> Result<(), ApiError> {
    if cond {
        Ok(())
    } else {
        Err(ApiError::bad_request(msg))
    }
}

/// The guard 33 handlers opened with. Named so a handler that cannot use `repo_scope` still
/// states the requirement the same way.
fn need_repo(req: &ApiRequest) -> Result<(), ApiError> {
    need(!req.repo.is_empty(), "repo is required")
}

/// The preamble every repo-scoped handler shares: check the repo, ask the policy, pick the relay
/// for that repo's upstream.
///
/// Resource and action stay arguments rather than being inferred from anything, because this is
/// the security boundary: the permission a handler demands has to be readable at the handler, not
/// looked up somewhere else. What is hidden here is only the mechanical part — the empty-string
/// check and which relay the proof belongs to.
fn repo_scope<'a>(
    ctx: &'a ApiContext,
    req: &'a ApiRequest,
    resource: Resource,
    action: Action,
) -> Result<(Authorized<'a>, Handle<'a>), ApiError> {
    need_repo(req)?;
    let auth = ctx.project.authorize(&req.repo, resource, action)?;
    let r = relay(ctx, &auth)?;
    Ok((auth, r))
}

/// As `repo_scope`, plus the `number is required` guard.
fn numbered_scope<'a>(
    ctx: &'a ApiContext,
    req: &'a ApiRequest,
    resource: Resource,
    action: Action,
) -> Result<(Authorized<'a>, Handle<'a>), ApiError> {
    // Repo first, then the number: a request missing both is answered the way it always was.
    need_repo(req)?;
    need(req.number != 0, "number is required")?;
    repo_scope(ctx, req, resource, action)
}

/// What a number turned out to name.
///
/// GitHub serves pull requests from the issues endpoints, so `issue close --number <a PR>` reached
/// a pull request under `issue:close`. A project that withheld `pr:close` deliberately — leaving
/// review and closing to people — found `issue:close` doing the same job.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Numbered {
    Issue,
    PullRequest,
}

impl Numbered {
    fn resource(self) -> Resource {
        match self {
            Numbered::Issue => Resource::Issue,
            Numbered::PullRequest => Resource::Pr,
        }
    }
}

/// Whether a number names a pull request: the relay looks, the gateway decides what follows.
async fn names_a_pull_request(
    r: Handle<'_>,
    auth: &Authorized<'_>,
    number: u64,
) -> Result<bool, ApiError> {
    let q = Query::NamesAPullRequest { number };
    match r.ask(&q, auth).await? {
        Answer::Bool(b) => Ok(b),
        other => Err(unexpected(&q, &other)),
    }
}

/// As `numbered_scope`, for a write where the number may name either kind.
///
/// Looks the number up and authorizes against what it is, so the same command reaches an issue
/// under `issue:<action>` and a pull request under `pr:<action>`.
///
/// The order matters. A caller holding neither permission is refused before anything is asked
/// upstream, so this cannot be used to probe whether a number is a pull request. Only once one of
/// the two is held does the lookup happen, and the proof that comes back is for whichever the
/// number turned out to be — so a project with `issue:close` alone is refused on a pull request,
/// naming `pr:close`.
async fn numbered_write_scope<'a>(
    ctx: &'a ApiContext,
    req: &'a ApiRequest,
    action: Action,
) -> Result<(Authorized<'a>, Handle<'a>, Numbered), ApiError> {
    need_repo(req)?;
    need(req.number != 0, "number is required")?;

    let holds_issue = ctx
        .project
        .authorize(&req.repo, Resource::Issue, action)
        .is_ok();
    let holds_pr = ctx
        .project
        .authorize(&req.repo, Resource::Pr, action)
        .is_ok();
    if !holds_issue && !holds_pr {
        // Neither: answer in the terms the caller asked in, and reach nothing upstream
        ctx.project.authorize(&req.repo, Resource::Issue, action)?;
    }
    let probe_resource = if holds_issue {
        Resource::Issue
    } else {
        Resource::Pr
    };
    let probe = ctx.project.authorize(&req.repo, probe_resource, action)?;
    let r = relay(ctx, &probe)?;
    let target = if names_a_pull_request(r, &probe, req.number).await? {
        Numbered::PullRequest
    } else {
        Numbered::Issue
    };
    let auth = ctx
        .project
        .authorize(&req.repo, target.resource(), action)?;
    Ok((auth, r, target))
}

/// As `repo_scope`, but anchored on the project rather than a named repo (Projects v2 and search
/// carry no repository of their own).
fn project_scope<'a>(
    ctx: &'a ApiContext,
    req: &'a ApiRequest,
    resource: Resource,
    action: Action,
) -> Result<(Authorized<'a>, Handle<'a>), ApiError> {
    let anchor = project_anchor(ctx, req)?;
    let auth = ctx.project.authorize(anchor, resource, action)?;
    let r = relay(ctx, &auth)?;
    Ok((auth, r))
}

/// Projects v2 is org-scoped, so the repo may be omitted. The policy anchor is then the project's first repository.
fn project_anchor<'a>(ctx: &'a ApiContext, req: &'a ApiRequest) -> Result<&'a str, ApiError> {
    ctx.project
        .anchor_name(&req.repo)
        .ok_or_else(|| ApiError::forbidden("project has no repositories"))
}

/// The boards this project declared, as `--board 2 (orgs/Acme/projects/2)`, for a message that
/// tells the caller what it may name instead of only what it may not.
fn board_choices(boards: &[crate::api::ResolvedBoard]) -> String {
    boards
        .iter()
        .map(|b| format!("--board {} ({})", b.number, b.label))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Which board this request means, checked against the ones the project declared.
///
/// 0.2.7: the board has to be one the project declared. A Projects v2 node id is opaque and
/// carries no owner, so nothing about the id itself says which board it is — without this check
/// any board the upstream token can see would be reachable from `project:add_item`.
///
/// 0.2.15: `--board <number>` names it the way `relay.project.boards` and the URL do, and a single
/// configured board is the default. Requiring `--project-id PVT_…` made the agent carry an id it
/// has no way to obtain — the command that prints it is the operator's — while the relay had the
/// mapping from start-up all along.
/// #277: the board actually named decides last. `authorize` counted a key any board adds; here
/// the board is known, and its own allow / deny settle it. Every Projects handler goes
/// through this, so a board is never reached on the anchor repository's permissions alone.
/// #291: the relay it hands back is the board's upstream's, not the anchor repository's: a
/// board on the GHE is asked on the GHE whatever `--repo` / `SEKIMORE_REPO` name.
async fn board_scope<'a>(
    ctx: &'a ApiContext,
    req: &ApiRequest,
    auth: &crate::policy::Authorized<'_>,
) -> Result<(Resolved, Handle<'a>), ApiError> {
    let board = resolve_board(ctx, req).await?;
    ctx.project.authorize_board(auth, &board.label)?;
    let r = ctx.relays.get(&board.upstream).ok_or_else(|| ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        message: format!(
            "upstream API for {} (the upstream of project board {}) is not configured on the gateway",
            board.upstream, board.label
        ),
    })?;
    Ok((
        Resolved {
            board_id: board.id,
            ..Resolved::default()
        },
        r,
    ))
}

async fn resolve_board(
    ctx: &ApiContext,
    req: &ApiRequest,
) -> Result<crate::api::ResolvedBoard, ApiError> {
    if ctx.project_boards.is_declared_empty() {
        return Err(ApiError::forbidden(
            "no project board is allowed; add relay.project.boards (the org / user and the number from the board's URL)",
        ));
    }
    let lookup = ctx.project_boards.get(&ctx.relays, &ctx.git_domain).await;
    let boards = lookup.resolved;
    if boards.is_empty() {
        // Declared but not resolvable. Saying "add relay.project.boards" here would send the
        // operator to a file that already has it. #479: what the lookup answered is the reason —
        // a locked store says `sgw unlock`, a token the upstream refused says `sgw login` — so
        // it is passed on rather than guessed at.
        return Err(ApiError::forbidden(format!(
            "the project's boards are declared but could not be resolved: {}",
            unresolved(&lookup.failed)
        )));
    }
    let id = req.project_id.trim();
    match (id.is_empty(), req.board) {
        (false, Some(_)) => Err(ApiError::bad_request(
            "pass --board or --project-id, not both",
        )),
        (true, Some(n)) => {
            boards
                .iter()
                .find(|b| b.number == n)
                .cloned()
                .ok_or_else(|| match lookup.failed.iter().find(|f| f.number == n) {
                    Some(f) => ApiError::forbidden(format!(
                        "project board {n} ({}) could not be resolved: {}",
                        f.label, f.why
                    )),
                    None => ApiError::forbidden(format!(
                        "project board {n} is not in this project; this project has {}",
                        board_choices(&boards)
                    )),
                })
        }
        (false, None) => boards.iter().find(|b| b.id == id).cloned().ok_or_else(|| {
            let mut m = format!("project board {id} is not in this project");
            if !lookup.failed.is_empty() {
                m.push_str(&format!(
                    "; some of its declared boards could not be resolved: {}",
                    unresolved(&lookup.failed)
                ));
            }
            ApiError::forbidden(m)
        }),
        (true, None) => match boards.as_slice() {
            [only] => Ok(only.clone()),
            _ => Err(ApiError::bad_request(format!(
                "--board is required when the project has more than one board: {}",
                board_choices(&boards)
            ))),
        },
    }
}

/// #479: the boards that did not resolve and why, one reason once: boards on one upstream fail
/// for the same reason, and a reason repeated per board buries the command at its end.
fn unresolved(failed: &[crate::api::FailedBoard]) -> String {
    let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
    for f in failed {
        match groups.iter_mut().find(|(why, _)| *why == f.why) {
            Some((_, labels)) => labels.push(&f.label),
            None => groups.push((&f.why, vec![&f.label])),
        }
    }
    if groups.is_empty() {
        return "sgw logs says why".to_string();
    }
    groups
        .iter()
        .map(|(why, labels)| format!("{}: {why}", labels.join(", ")))
        .collect::<Vec<_>>()
        .join("; ")
}

pub async fn dispatch(
    ctx: &ApiContext,
    path: &str,
    req: &ApiRequest,
    rec: &TokenRecord,
) -> Result<ApiResponse, ApiError> {
    match path {
        "/whoami" => whoami(ctx, req, rec).await,
        "/relays" => relays(ctx).await,
        "/signing/owner" => signing_owner(ctx, req).await,
        "/pr/create" => pr_create(ctx, req).await,
        "/pr/comment" => pr_comment(ctx, req).await,
        "/pr/reply" => pr_reply(ctx, req).await,
        "/pr/comment-edit" => comment_edit(ctx, path, req).await,
        "/pr/comment-delete" => comment_delete(ctx, path, req).await,
        "/issue/comment-edit" => comment_edit(ctx, path, req).await,
        "/issue/comment-delete" => comment_delete(ctx, path, req).await,
        "/pr/draft" => pr_draft(ctx, req).await,
        "/ci/dispatch" => ci_dispatch(ctx, req).await,
        "/pr/review" => pr_review(ctx, req).await,
        "/pr/resolve" => pr_resolve(ctx, req).await,
        "/pr/merge" => pr_merge(ctx, req).await,
        "/pr/close" => pr_close(ctx, req).await,
        "/pr/reopen" => pr_reopen(ctx, req).await,
        "/pr/update" => pr_update(ctx, req).await,
        "/pr/status" => pr_status(ctx, req).await,
        "/pr/view" => pr_view(ctx, req).await,
        "/pr/comments" => pr_comments(ctx, req).await,
        "/pr/files" => pr_files(ctx, req).await,
        "/pr/diff" => pr_diff(ctx, req).await,
        "/pr/list" => pr_list(ctx, req).await,
        "/issue/view" => issue_view(ctx, req).await,
        "/issue/comments" => issue_comments(ctx, req).await,
        "/issue/list" => issue_list(ctx, req).await,
        "/ci/runs" => ci_runs(ctx, req).await,
        "/ci/jobs" => ci_jobs(ctx, req).await,
        "/ci/log" => ci_log(ctx, req).await,
        "/issue/create" => issue_create(ctx, req).await,
        "/issue/comment" => issue_comment(ctx, req).await,
        "/issue/update" => issue_update(ctx, req).await,
        "/issue/close" => issue_close(ctx, req).await,
        "/issue/reopen" => issue_reopen(ctx, req).await,
        "/issue/label" => issue_label(ctx, req).await,
        "/issue/unlabel" => issue_unlabel(ctx, req).await,
        "/issue/assign" => issue_assign(ctx, req).await,
        "/issue/unassign" => issue_unassign(ctx, req).await,
        "/issue/milestone" => issue_milestone(ctx, req).await,
        "/issue/sub/add" | "/issue/sub/remove" => issue_sub_link(ctx, path, req).await,
        "/issue/sub/list" => issue_sub_list(ctx, req).await,
        "/issue/sub/create" => issue_sub_create(ctx, req).await,
        "/milestone/list" => milestone_list(ctx, req).await,
        "/project/add-item" => project_add_item(ctx, req).await,
        "/project/update-item" => project_update_item(ctx, req).await,
        "/project/archive" => project_archive(ctx, req, "/project/archive").await,
        "/project/unarchive" => project_archive(ctx, req, "/project/unarchive").await,
        "/project/list" => project_list(ctx, req).await,
        "/project/fields" => project_fields(ctx, req).await,
        "/pr/request-review" => pr_request_review(ctx, req).await,
        "/search/issues" => search_issues(ctx, req).await,
        "/repo/vocabulary" => repo_vocabulary(ctx, req).await,
        "/release/create" => release_create(ctx, req).await,
        "/release/view" => release_view(ctx, req).await,
        "/release/list" => release_list(ctx, req).await,
        "/release/edit" => release_edit(ctx, req).await,
        "/ci/rerun" => ci_rerun(ctx, req).await,
        "/ci/cancel" => ci_cancel(ctx, req).await,
        "/security/alerts" => security_alerts(ctx, req).await,
        "/security/alert" => security_alert(ctx, req).await,
        "/security/dismiss" => security_dismiss(ctx, req).await,
        "/security/reopen" => security_reopen(ctx, req).await,
        "/issue/tasks" => task_list(ctx, req, Resource::Issue).await,
        "/pr/tasks" => task_list(ctx, req, Resource::Pr).await,
        "/issue/check" | "/pr/check" => task_check(ctx, req).await,
        p if p.starts_with("/x/") => sidecar_command(ctx, p, req).await,
        _ => Err(ApiError {
            status: StatusCode::NOT_FOUND,
            message: format!("unknown endpoint {path}"),
        }),
    }
}

/// #330: the relays this project can use, each with what it is for and, for a command sidecar,
/// its commands and whether the project may run each. Agent setup saves this; the CLI builds its
/// commands and the guide from the saved copy, so it never asks the gateway just to show --help.
async fn relays(ctx: &ApiContext) -> Result<ApiResponse, ApiError> {
    use crate::forge::command::{GrantedCommand, RelayInfo, RelayList};
    let mut relays = vec![RelayInfo {
        name: "github".into(),
        kind: "forge".into(),
        available: !ctx.relays.is_empty(),
        reason: None,
        version: String::new(),
        about: String::new(),
        resources: Vec::new(),
        guide: String::new(),
        commands: Vec::new(),
    }];
    for (name, s) in &ctx.commands {
        relays.push(match s.describe().await {
            Ok(d) => RelayInfo {
                name: name.clone(),
                kind: "command".into(),
                available: true,
                reason: None,
                version: d.version.clone(),
                about: d.about.clone(),
                resources: d.resources.clone(),
                guide: d.guide.clone(),
                commands: d
                    .commands
                    .iter()
                    .map(|c| {
                        // #595: a command with a target is granted by targets, and lists them
                        let targets = if c.target {
                            ctx.project.targets_allowing(name, &c.permission)
                        } else {
                            Vec::new()
                        };
                        GrantedCommand {
                            spec: c.clone(),
                            granted: if c.target {
                                !targets.is_empty()
                            } else {
                                ctx.project.authorize_command(&c.permission).is_ok()
                            },
                            targets,
                        }
                    })
                    .collect(),
            },
            Err(e) => RelayInfo {
                name: name.clone(),
                kind: "command".into(),
                available: false,
                reason: Some(e.message),
                version: String::new(),
                about: String::new(),
                resources: Vec::new(),
                guide: String::new(),
                commands: Vec::new(),
            },
        });
    }
    let raw = serde_json::to_value(RelayList { relays }).map_err(|e| ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        message: format!("encode the relays: {e}"),
    })?;
    Ok(ApiResponse {
        raw: Some(raw),
        ..Default::default()
    })
}

/// #366: `/x/<sidecar>/<word>/<word>…` — a command sidecar's command. The permission is checked
/// before anything is sent, and the sidecar is asked only for what the project allows.
async fn sidecar_command(
    ctx: &ApiContext,
    path: &str,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    let mut words = path.trim_start_matches("/x/").split('/');
    let name = words.next().unwrap_or_default();
    let command = words.collect::<Vec<_>>().join(" ");
    let sidecar = ctx.commands.get(name).ok_or_else(|| ApiError {
        status: StatusCode::NOT_FOUND,
        message: format!(
            "no sidecar named {name:?} is configured{}",
            if ctx.commands.is_empty() {
                String::new()
            } else {
                format!(
                    "; the configured ones are {}",
                    ctx.commands.keys().cloned().collect::<Vec<_>>().join(", ")
                )
            }
        ),
    })?;
    // #894: an optional sidecar this person has no credential for, refused as not set up
    if let Some(e) = sidecar.refuse_unset() {
        return Err(e);
    }
    let spec = sidecar.command(&command).await?;
    // #595: a command with a target is decided on the one target the agent names, never on the
    // project-wide keys; one without is decided as before, and takes no target
    let auth = match (spec.target, req.target.as_str()) {
        (true, "") => {
            let known = ctx.project.targets_allowing(name, &spec.permission);
            return Err(ApiError::bad_request(format!(
                "{name} {command} acts on a target; name one with --target ({}). `sgw-agent {name} targets` lists them",
                if known.is_empty() {
                    "none of this project's targets allows it".to_string()
                } else {
                    format!("allowed: {}", known.join(", "))
                }
            )));
        }
        (true, target) => ctx
            .project
            .authorize_target_command(name, target, &spec.permission)?,
        (false, "") => ctx.project.authorize_command(&spec.permission)?,
        (false, target) => {
            return Err(ApiError::bad_request(format!(
                "{name} {command} does not act on a target, and the call names {target:?}"
            )))
        }
    };
    sidecar.call(&auth, &spec, &req.args).await
}

// ---- Permission checks ----

async fn whoami(
    ctx: &ApiContext,
    req: &ApiRequest,
    rec: &TokenRecord,
) -> Result<ApiResponse, ApiError> {
    let perms = ctx.project.granted();
    let header_signing = strictest_signing(&ctx.project);
    // #143: a repository's own allow / deny change what the relay decides for it, so its line
    // says how its permissions differ from the project-wide ones: `+` what it adds, `-` what it
    // takes away. Printing only the project line had an agent conclude it could not merge where
    // the repository granted pr:merge.
    let repos: Vec<String> = ctx
        .project
        .repos
        .iter()
        .map(|r| {
            // #497: what `authorize` allows here. A read-only repository starts from the
            // project's reads (the header says it has none of the writes), so its line is not a
            // `-` for every write the project grants
            let effective = ctx.project.allowed_keys(r);
            let base: Vec<&String> = perms
                .iter()
                .filter(|k| parse_permission(k).is_ok_and(|(_, a)| r.mode.allows(a)))
                .collect();
            let mut delta: Vec<String> = effective
                .iter()
                .filter(|k| !base.contains(k))
                .map(|k| format!("+{k}"))
                .collect();
            delta.extend(
                base.iter()
                    .filter(|k| !effective.contains(k))
                    .map(|k| format!("-{k}")),
            );
            let mut line = format!("{} ({})", r.full_name, r.mode.as_str());
            if !delta.is_empty() {
                line = format!("{line} {}", delta.join(" "));
            }
            // #158: which branch names this repository accepts, and how each ref spelling names
            // the branch it creates. Without them an agent has to guess, and the guess that fails
            // is a push that has already been made. Read-only repositories say nothing: a rule
            // that cannot apply is a line that gets ignored when it can (the reasoning of #59).
            if r.mode == Mode::ReadWrite {
                let bases = if r.bases.is_empty() {
                    "any".to_string()
                } else {
                    r.bases.join(" ")
                };
                // `refs/pr/` opens against the default branch, so it is refused where `bases`
                // restricts which base a pull request may have (#158).
                let pr_line = if r.bases.is_empty() {
                    "refs/pr/<branch>   the branch as named, PR against the default branch"
                } else {
                    "refs/pr/<branch>   not available here: this repository restricts its bases"
                };
                line.push_str(&format!(
                    "\n  push   {}\n  bases  {bases}",
                    r.push.join(" ")
                ));
                // #352: the rules that differ from the default, one line each. Unshown, an agent
                // learnt them from a refusal, or never tried what it was allowed to do
                if !r.tags.is_empty() {
                    let signed = if r.signed_tags {
                        " (annotated and signed)"
                    } else {
                        ""
                    };
                    line.push_str(&format!("\n  tags   {}{signed}", r.tags.join(" ")));
                }
                if r.delete_merged_branch {
                    line.push_str("\n  merge  --delete-branch allowed");
                }
                // #553: by default a merge takes only a head `push` allows, in this repository
                if r.merge_any_head {
                    line.push_str(
                        "\n  merge  pull requests from any head, forks included (merge_any_head)",
                    );
                }
                if r.delete {
                    line.push_str(
                        "\n  delete branches and tags may be deleted, and an existing tag moved",
                    );
                }
                if r.force_push {
                    line.push_str("\n  force  a push may rewrite a branch's history");
                }
                // The header says "signing: required" for the project; a repository that asks less says so
                if header_signing == SigningMode::Required && r.signing != SigningMode::Required {
                    line.push_str(&format!("\n  signing {}", r.signing.as_str()));
                }
                let on_exists = match ctx.project.branch.on_exists {
                    OnExists::Update => " (an existing branch is updated)",
                    OnExists::Reject => "",
                };
                line.push_str(&format!(
                    "\n  refs   {pr_line}\n         refs/for/<base>    {}, PR against <base>{on_exists}",
                    ctx.project
                        .branch
                        .template
                        .replace("{branch}", "<base>")
                        .replace("{base}", "<base>")
                        .replace("{sha}", "<sha7>"),
                ));
            }
            line
        })
        .collect();
    let signing = signing_line(ctx, header_signing).await;
    // #277: a board with a delta of its own says how its project:* keys differ from the
    // project-wide ones, the way a repo line does. Without it an agent reads the permissions
    // line, tries the board that is allowed less, and learns the answer from a refusal.
    // #588: against the repository a Projects call from here is decided on — this request's
    // `--repo` / `SEKIMORE_REPO`, else the project's first — found as `authorize` finds it, and
    // put to both gates, so a read-only one shows none of the writes. Named, since `--repo`
    // changes the answer. A named repo outside the project is refused before this; the first
    // repo's bare name fails to resolve only when it is on several upstreams, none the default.
    let labels = ctx.project_boards.declared_labels();
    let anchor = ctx
        .project
        .anchor_name(&req.repo)
        .map(|name| (name, ctx.project.find_repo(name).ok()));
    let boards = match (labels, anchor) {
        (labels, Some((name, None))) if !labels.is_empty() => format!(
            "\nboards (--board <number>): a call without --repo is decided on {name}, which names more than one repo of the project, so it is refused; name one with --repo\n  {}",
            labels.join("\n  ")
        ),
        (labels, Some((_, Some(anchor)))) if !labels.is_empty() => {
            let upstreams = ctx.project_boards.declared_upstreams();
            let comments = ctx.project_boards.declared_comments();
            let lines: Vec<String> = labels
                .iter()
                .zip(upstreams.iter())
                .zip(comments.iter())
                .map(|((label, upstream), comment)| {
                    let effective = ctx.project.allowed_board_keys(anchor, label);
                    let mut delta: Vec<String> = effective
                        .iter()
                        .filter(|k| !perms.contains(k))
                        .map(|k| format!("+{k}"))
                        .collect();
                    delta.extend(
                        perms
                            .iter()
                            .filter(|k| k.starts_with("project:") && !effective.contains(k))
                            .map(|k| format!("-{k}")),
                    );
                    // #291: a board on another upstream says so; the call goes there by itself
                    let at = match upstream {
                        Some(u) => format!(" (on {u})"),
                        None => String::new(),
                    };
                    let mut line = if delta.is_empty() {
                        format!("{label}{at}")
                    } else {
                        format!("{label}{at} {}", delta.join(" "))
                    };
                    // #350: last, so the label and the delta read the same with or without it
                    if let Some(c) = comment.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
                        line.push_str(&format!(" — {c}"));
                    }
                    line
                })
                .collect();
            format!(
                "\nboards (--board <number>; a call is decided on {} ({}), {}; a line's +/- adds or removes):\n  {}",
                anchor.full_name,
                anchor.mode.as_str(),
                if req.repo.is_empty() {
                    "the first repo, as a call without --repo is"
                } else {
                    "the repo --repo / SEKIMORE_REPO names; another --repo can change these lines"
                },
                lines.join("\n  ")
            )
        }
        _ => String::new(),
    };
    // #366: a command sidecar's keys are the project's alone, so they are not on the repo lines
    let commands = ctx.project.granted_commands();
    let commands = if commands.is_empty() {
        String::new()
    } else {
        format!(
            "\nsidecar permissions (sgw-agent <sidecar> …): {}",
            commands.join(" ")
        )
    };
    // #844: a sidecar with targets is granted per target: a line per sidecar, each target with
    // what it allows (`sgw-agent <sidecar> targets` has the commands)
    let mut by_sidecar: Vec<(&str, Vec<String>)> = Vec::new();
    for t in &ctx.project.targets {
        let allowed: Vec<&str> = t
            .allow
            .iter()
            .filter(|p| ctx.project.target_grants(t, p))
            .map(String::as_str)
            .collect();
        let entry = format!(
            "{}: {}",
            plain(&t.name),
            if allowed.is_empty() {
                "(none)".to_string()
            } else {
                allowed.join(" ")
            }
        );
        match by_sidecar.iter_mut().find(|(s, _)| *s == t.service) {
            Some((_, list)) => list.push(entry),
            None => by_sidecar.push((&t.service, vec![entry])),
        }
    }
    let commands = if by_sidecar.is_empty() {
        commands
    } else {
        format!(
            "{commands}\nsidecar targets (sgw-agent <sidecar> <command> --target <t>; `sgw-agent <sidecar> targets` lists the commands):\n  {}",
            by_sidecar
                .iter()
                .map(|(s, ts)| format!("{s}  {}", ts.join("; ")))
                .collect::<Vec<_>>()
                .join("\n  ")
        )
    };
    let msg = format!(
        "project={} token={} expires={}\npermissions (every repo; a repo line's +/- adds or removes; a read-only repo has none of the writes): {}{commands}{signing}\nrepos:\n  {}{boards}",
        rec.project,
        rec.label,
        humantime::format_rfc3339_seconds(rec.expires_at),
        if perms.is_empty() {
            "(none)".to_string()
        } else {
            perms.join(" ")
        },
        repos.join("\n  ")
    );
    Ok(ApiResponse {
        message: Some(msg),
        ..Default::default()
    })
}

/// whoami's signing line. #858: said whenever a key is configured, so dev can tell whether its
/// commits sign without reading the env file, and `signing: off` when none is (unless the project
/// requires signing, which then says every push will be refused for want of one).
async fn signing_line(ctx: &ApiContext, mode: SigningMode) -> String {
    // "ok" has to mean the key is actually in the host agent. #59 was a signing key that had
    // silently gone, and a line that says ok without looking would be the same mistake in a new
    // place.
    let key = match &ctx.signing {
        Some(a) => match a.state().await {
            KeyState::Ready(id) => format!("{} ok", id.fingerprint),
            KeyState::NotInAgent(fp) => format!(
                "{fp} is NOT in the gateway's agent — ask the operator to ssh-add it on the host; commits will not sign"
            ),
            // #859: the per-person value; the message names the command, never the value
            KeyState::Unresolved(e) => format!("{e}; commits will not sign"),
        },
        None if ctx.signing_configured || mode == SigningMode::Required => {
            "no signing key is offered by the gateway — ask the operator; commits will not sign"
                .to_string()
        }
        None => return "\nsigning: off".to_string(),
    };
    // `off` is kept for "no key": with one configured, a project that does not require signing
    // reads `optional`, whatever its repositories say
    let word = match mode {
        SigningMode::Required => "required",
        _ => "optional",
    };
    format!("\nsigning: {word} — {key}")
}

/// #339: the dev container's user, so the signing socket can belong to it.
///
/// Any project token will do and no permission is asked: the only thing this changes is which uid
/// on the shared volume may open the socket, and root in the dev container can open it whatever the
/// owner is. What it fixes is a dev user Dev Containers gave the host's uid on Linux (501, say),
/// shut out of a socket made for 1000. Root is not followed: that would shut the dev user out
/// instead.
///
/// #881: the answer also carries the signing key's state (`signing`), since dev's setup asks
/// this on every start and `/bootstrap` only when its token has gone; and the line says whose
/// the socket is against dev's uid, since a `socket_uid` in config.yml keeps it from following.
async fn signing_owner(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let uid = req
        .uid
        .ok_or_else(|| ApiError::bad_request("uid is required"))?;
    let Some(sig) = &ctx.signing else {
        return Ok(ApiResponse {
            message: Some("no signing key is offered by the gateway".into()),
            signing: Some(signing_report(ctx).await),
            ..ApiResponse::ok()
        });
    };
    // #881: the socket is left as it is when dev's user is root, or the owner cannot be changed,
    // but the state still comes back: setup would otherwise go on with what an earlier start saved
    let message = if uid == 0 {
        format!(
            "the signing socket stays with uid {}: dev's user is root, which opens it whatever its owner",
            sig.socket_uid()
        )
    } else {
        match sig.follow_dev_uid(uid) {
            Ok(changed) => owner_line(uid, sig.socket_uid(), changed),
            Err(e) => {
                log::warn!("cannot hand the signing socket to uid {uid}: {e}");
                format!(
                    "WARNING: the gateway cannot hand the signing socket to dev's user (uid {uid}): {e}. It stays with uid {}, and git commit fails to sign",
                    sig.socket_uid()
                )
            }
        }
    };
    Ok(ApiResponse {
        message: Some(message),
        signing: Some(signing_report(ctx).await),
        ..ApiResponse::ok()
    })
}

/// #881: whose the signing socket is, said against dev's uid. Only a `socket_uid` set in
/// config.yml can leave the two apart, and then git in dev cannot open the socket (0600): setup
/// runs as root, which can, so nothing else would show it.
fn owner_line(dev: u32, now: u32, changed: bool) -> String {
    if now == dev {
        let verb = if changed { "now belongs" } else { "belongs" };
        format!("the signing socket {verb} to dev's user (uid {dev})")
    } else {
        format!(
            "WARNING: the signing socket belongs to uid {now}, as relay.signing_key.socket_uid in config.yml sets it, and dev's user is uid {dev}: git in dev cannot open it, and git commit fails to sign. On the host, take socket_uid out of config.yml (the socket then follows dev's user) and sgw restart"
        )
    }
}

/// #881: the signing key as it is now, in the words dev's setup chooses its message by.
async fn signing_report(ctx: &ApiContext) -> SigningReport {
    let mode = strictest_signing(&ctx.project).as_str().to_string();
    let Some(agent) = ctx.signing.as_ref() else {
        return SigningReport {
            state: "off".into(),
            mode,
            ..Default::default()
        };
    };
    match agent.state().await {
        KeyState::Ready(id) => SigningReport {
            state: "ready".into(),
            signing: Some(SigningBlock {
                socket: id.socket.display().to_string(),
                fingerprint: id.fingerprint,
                namespace: id.namespace,
                public_key: id.public_key,
                mode: mode.clone(),
            }),
            mode,
            ..Default::default()
        },
        KeyState::NotInAgent(fp) => SigningReport {
            state: "not_in_agent".into(),
            socket: Some(agent.socket().display().to_string()),
            problem: Some(format!(
                "{fp} is not in the ssh-agent on the host running docker; the operator adds it there with ssh-add"
            )),
            fingerprint: Some(fp),
            mode,
        ..Default::default()
        },
        KeyState::Unresolved(e) => SigningReport {
            state: e.word().into(),
            problem: Some(e.to_string()),
            mode,
            ..Default::default()
        },
    }
}

// ---- PR ----

async fn pr_create(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        !req.head.is_empty() && !req.base.is_empty() && !req.title.is_empty(),
        "head, base and title are required",
    )?;
    let auth = ctx
        .project
        .authorize_pr_from(&req.repo, &req.head, &req.base)?;
    forward(relay(ctx, &auth)?, "/pr/create", &auth, req).await
}

async fn pr_comment(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && !req.body.is_empty(),
        "number and body are required",
    )?;
    let (auth, r) = repo_scope(ctx, req, Resource::Pr, Action::Comment)?;
    forward(r, "/pr/comment", &auth, req).await
}

/// #165: answer a line comment where it was left. `pr:comment` rather than a permission of its
/// own — it is the same act as commenting, in a different place, so a project that allowed one
/// does not have to declare the other.
async fn pr_reply(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && req.comment_id != 0 && !req.body.is_empty(),
        "number, comment-id and body are required",
    )?;
    let (auth, r) = repo_scope(ctx, req, Resource::Pr, Action::Comment)?;
    forward(r, "/pr/reply", &auth, req).await
}

/// #169: offer a draft for review, or put one back. `pr:create` rather than a key of its own —
/// an agent that may open a ready pull request can already reach this state directly.
async fn pr_draft(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(req.number != 0, "number is required")?;
    let (auth, r) = repo_scope(ctx, req, Resource::Pr, Action::Create)?;
    forward(r, "/pr/draft", &auth, req).await
}

/// #168: start a workflow that has not run. `ci:dispatch`, not `ci:rerun`: a re-run repeats what
/// already happened here, while this can start a deploy on a ref of the agent's choosing.
async fn ci_dispatch(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        !req.workflow.is_empty() && !req.git_ref.is_empty(),
        "workflow and ref are required",
    )?;
    let (auth, r) = repo_scope(ctx, req, Resource::Ci, Action::Dispatch)?;
    forward(r, "/ci/dispatch", &auth, req).await
}

/// #172: the permission follows what the number names, not which command was typed. GitHub keeps
/// the conversation on a pull request and on an issue in one namespace, so `pr comment-edit`
/// taken at its word would let `pr:comment_update` rewrite an issue comment a project meant to
/// keep behind `issue:comment_update`. The comment is then checked to sit on that number.
async fn comment_scope<'a>(
    ctx: &'a ApiContext,
    req: &'a ApiRequest,
    action: Action,
) -> Result<(Authorized<'a>, Handle<'a>), ApiError> {
    need(req.comment_id != 0, "comment-id is required")?;
    let (auth, r, target) = numbered_write_scope(ctx, req, action).await?;
    // A line comment exists only on a pull request; the pulls endpoint is outside issue:*
    need(
        !req.inline || target == Numbered::PullRequest,
        "--inline names a line comment, and only a pull request has those",
    )?;
    Ok((auth, r))
}

async fn comment_edit(
    ctx: &ApiContext,
    path: &str,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    need(!req.body.is_empty(), "body is required")?;
    let (auth, r) = comment_scope(ctx, req, Action::CommentUpdate).await?;
    forward(r, path, &auth, req).await
}

async fn comment_delete(
    ctx: &ApiContext,
    path: &str,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    let (auth, r) = comment_scope(ctx, req, Action::CommentDelete).await?;
    forward(r, path, &auth, req).await
}

async fn pr_review(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && !req.event.is_empty(),
        "number and event are required",
    )?;
    need(
        matches!(
            req.event.as_str(),
            "APPROVE" | "REQUEST_CHANGES" | "COMMENT"
        ),
        "event must be APPROVE, REQUEST_CHANGES or COMMENT",
    )?;
    // #167: GitHub refuses a review with neither a body nor comments, and its message does not
    // say which is missing.
    need(
        !req.body.is_empty() || !req.comments.is_empty(),
        "a review needs a body, line comments, or both",
    )?;
    for c in &req.comments {
        need(
            !c.path.is_empty() && c.line != 0 && !c.body.trim().is_empty(),
            "each comment needs a path, a line and a body",
        )?;
    }
    let (auth, r) = repo_scope(ctx, req, Resource::Pr, Action::Review)?;
    forward(r, "/pr/review", &auth, req).await
}

/// 0.2.59: settle a review conversation, or open it again.
///
/// `pr:resolve` rather than `pr:comment`: resolving closes out someone else's review note, which
/// is a different authority from answering one. The thread id comes from `pr comments`, which is
/// the only place that has it, and the client checks it really is on `number` before it writes.
async fn pr_resolve(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(req.number != 0, "number is required")?;
    need(
        !req.thread_id.trim().is_empty(),
        "thread-id is required; `pr comments` prints it beside each line comment",
    )?;
    let (auth, r) = repo_scope(ctx, req, Resource::Pr, Action::Resolve)?;
    forward(r, "/pr/resolve", &auth, req).await
}

async fn pr_merge(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(req.number != 0, "number is required")?;
    // A typo here would otherwise become an upstream 422; catch it before spending a call.
    need(
        req.method.is_empty() || matches!(req.method.as_str(), "merge" | "squash" | "rebase"),
        "method must be merge, squash or rebase",
    )?;
    let (auth, r) = repo_scope(ctx, req, Resource::Pr, Action::Merge)?;
    // `delete_merged_branch` was declared as a repo policy and never enforced. It is the operator's
    // switch for exactly this, so the agent asking is necessary but not sufficient.
    if req.delete_branch && !auth.policy().delete_merged_branch {
        return Err(ApiError::forbidden(format!(
            "deleting the merged branch is not allowed for {} (set delete_merged_branch)",
            auth.repo()
        )));
    }
    // #553: decide on the pull request as the upstream describes it, before anything changes
    // there. A lookup that fails refuses the merge: the decision needs the answer. The relay
    // only looks it up; the check is here, so a sidecar relay is held to it as the built-in one is.
    let q = Query::MergeTarget { number: req.number };
    let target = match r.ask(&q, &auth).await? {
        Answer::MergeTarget(t) if t.number == req.number => t,
        other => return Err(unexpected(&q, &other)),
    };
    auth.policy()
        .allows_merge(req.number, &target.base, &target.head, &target.head_repo)?;
    if target.head_sha.is_empty() {
        return Err(ApiError {
            status: StatusCode::BAD_GATEWAY,
            message: format!(
                "the upstream did not say which commit #{} would merge; not merging",
                req.number
            ),
        });
    }
    // what was checked is what is merged: the relay takes the number and the head commit from here
    let resolved = Resolved {
        merge_target: Some(target),
        ..Resolved::default()
    };
    r.call("/pr/merge", &[&auth], req, &resolved).await
}

async fn pr_close(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Pr, Action::Close)?;
    forward(r, "/pr/close", &auth, req).await
}

/// The inverse of closing, under the same permission: `pr:close` already lets the agent change the
/// state, and reopening is the less destructive direction.
async fn pr_reopen(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Pr, Action::Close)?;
    forward(r, "/pr/reopen", &auth, req).await
}

/// Edit a pull request's own metadata.
///
/// Title and body are `pr:create`: changing what you wrote is the authority you used to write it.
/// A new base is not — retargeting a PR from an allowed base to a forbidden one would walk straight
/// around `bases`, so that case goes through `authorize_pr`, the same check `pr create` runs.
async fn pr_update(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(req.number != 0, "number is required")?;
    need(
        !req.title.is_empty() || !req.body.is_empty() || !req.base.is_empty(),
        "one of title, body or base is required",
    )?;
    let auth = if req.base.is_empty() {
        ctx.project
            .authorize(&req.repo, Resource::Pr, Action::Create)?
    } else {
        ctx.project.authorize_pr(&req.repo, &req.base)?
    };
    forward(relay(ctx, &auth)?, "/pr/update", &auth, req).await
}

async fn pr_status(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Pr, Action::Read)?;
    forward(r, "/pr/status", &auth, req).await
}

// ---- reading pull requests and issues (0.2.8) ----

/// The three values GitHub accepts. Anything else is the agent's mistake, not an upstream error.
fn list_state(state: &str) -> Result<&str, ApiError> {
    match state {
        "" => Ok("open"),
        "open" | "closed" | "all" => Ok(state),
        _ => Err(ApiError::bad_request("state must be open, closed or all")),
    }
}

async fn pr_view(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Pr, Action::Read)?;
    forward(r, "/pr/view", &auth, req).await
}

/// The conversation, the reviews and the comments on the diff, as one ordered list. Each of the
/// three is a separate GitHub endpoint, and reading one of them misses most of a review.
async fn pr_comments(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Pr, Action::Read)?;
    forward(r, "/pr/comments", &auth, req).await
}

/// #173: which files a pull request touches, and how much moved in each.
async fn pr_files(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Pr, Action::Read)?;
    forward(r, "/pr/files", &auth, req).await
}

/// #173: one file's patch, numbered the way `pr review --comment` wants.
async fn pr_diff(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Pr, Action::Read)?;
    forward(r, "/pr/diff", &auth, req).await
}

/// #652: the list filters that are the agent's mistake rather than an upstream error. A filter
/// a listing does not have is refused, not ignored: ignoring it would list everything.
fn list_filters(req: &ApiRequest, is_pr: bool) -> Result<(), ApiError> {
    need(
        req.sort.is_empty() || req.sort == "updated",
        "sort must be updated",
    )?;
    need(
        req.since.is_empty() || crate::github::since_timestamp(&req.since).is_some(),
        crate::forge::github::SINCE_FORM,
    )?;
    if !is_pr {
        need(
            req.review_requested.is_empty() && req.draft_filter.is_none(),
            "review-requested and draft are filters of pr list",
        )?;
    }
    Ok(())
}

async fn pr_list(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    list_state(&req.state)?;
    list_filters(req, true)?;
    let (auth, r) = repo_scope(ctx, req, Resource::Pr, Action::Read)?;
    forward(r, "/pr/list", &auth, req).await
}

/// One issue. GitHub serves pull requests from this endpoint too, so the answer says which it got
/// rather than presenting a PR as an issue; the payload is still returned.
async fn issue_view(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Issue, Action::Read)?;
    // #826: its parent is named only when it is in one of these
    let resolved = Resolved {
        repos: repos_beside(ctx, &auth),
        ..Resolved::default()
    };
    r.call("/issue/view", &[&auth], req, &resolved).await
}

async fn issue_comments(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Issue, Action::Read)?;
    forward(r, "/issue/comments", &auth, req).await
}

async fn issue_list(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    list_state(&req.state)?;
    list_filters(req, false)?;
    let (auth, r) = repo_scope(ctx, req, Resource::Issue, Action::Read)?;
    forward(r, "/issue/list", &auth, req).await
}

/// #652: a repository's milestones. Reading them is reading issues.
async fn milestone_list(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    list_state(&req.state)?;
    let (auth, r) = repo_scope(ctx, req, Resource::Issue, Action::Read)?;
    forward(r, "/milestone/list", &auth, req).await
}

// ---- releases (0.2.6) ----

/// Create a release for a tag that the relay already let through. The tag has to exist upstream,
/// so this runs after `git push origin <tag>`; GitHub answers 422 when it does not.
async fn release_create(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(!req.tag.is_empty(), "tag is required")?;
    let (auth, r) = repo_scope(ctx, req, Resource::Release, Action::Create)?;
    forward(r, "/release/create", &auth, req).await
}

async fn release_view(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(!req.tag.is_empty(), "tag is required")?;
    let (auth, r) = repo_scope(ctx, req, Resource::Release, Action::Read)?;
    forward(r, "/release/view", &auth, req).await
}

async fn release_list(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = repo_scope(ctx, req, Resource::Release, Action::Read)?;
    forward(r, "/release/list", &auth, req).await
}

/// Publish a draft, or edit a release in place.
///
/// `release create --draft` used to be a door the agent could walk through and not come back from:
/// nothing could publish the draft afterwards. Editing while it stays a draft is `release:create`.
/// Taking it out of draft is `release:publish` — that is the boundary `--draft` exists to draw, and
/// folding it into `create` would erase it. Which of the two is demanded depends on the release's
/// current state, so the relay looks it up first and only asks for `release:publish` when the call
/// really does flip draft to false.
async fn release_edit(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(!req.tag.is_empty(), "tag is required")?;
    need(
        !req.title.is_empty()
            || !req.body.is_empty()
            || req.set_draft.is_some()
            || req.set_prerelease.is_some(),
        "one of title, notes, draft or prerelease is required",
    )?;
    // The floor for any edit. The lookup rides on it so that editing never needs release:read too.
    let base = ctx
        .project
        .authorize(&req.repo, Resource::Release, Action::Create)?;
    let r = relay(ctx, &base)?;
    let q = Query::ReleaseForEdit {
        tag: req.tag.clone(),
    };
    let current = match r.ask(&q, &base).await? {
        Answer::Release(found) => found,
        other => return Err(unexpected(&q, &other)),
    }
    .ok_or_else(|| ApiError::bad_request(format!("no release for tag {}", req.tag)))?;
    // Publishing is draft true → false. Anything else (staying a draft, or turning one back into a
    // draft) stays inside release:create.
    let publishing = current.draft && req.set_draft == Some(false);
    let auth = if publishing {
        ctx.project
            .authorize(&req.repo, Resource::Release, Action::Publish)?
    } else {
        base
    };
    let resolved = Resolved {
        release_id: current.id,
        publishing,
        ..Resolved::default()
    };
    relay(ctx, &auth)?
        .call("/release/edit", &[&auth], req, &resolved)
        .await
}

/// Re-run a workflow run, or only the jobs that failed.
///
/// `ci:rerun`, not a wider `ci:read`: a re-run spends the account's Actions minutes and executes
/// workflow code with the repository's secrets. Reading a log does neither.
async fn ci_rerun(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(req.run_id != 0, "run_id is required")?;
    let (auth, r) = repo_scope(ctx, req, Resource::Ci, Action::Rerun)?;
    forward(r, "/ci/rerun", &auth, req).await
}

async fn ci_cancel(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(req.run_id != 0, "run_id is required")?;
    let (auth, r) = repo_scope(ctx, req, Resource::Ci, Action::Rerun)?;
    forward(r, "/ci/cancel", &auth, req).await
}

// ---- Dependabot alerts (0.2.28, #132) ----

const ALERT_STATES: &[&str] = &["open", "dismissed", "fixed", "auto_dismissed", "all"];

async fn security_alerts(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    let state = if req.state.is_empty() {
        "open"
    } else {
        req.state.as_str()
    };
    need(
        ALERT_STATES.contains(&state),
        "state is one of open / dismissed / fixed / auto_dismissed / all",
    )?;
    let (auth, r) = repo_scope(ctx, req, Resource::Security, Action::Read)?;
    forward(r, "/security/alerts", &auth, req).await
}

async fn security_alert(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Security, Action::Read)?;
    forward(r, "/security/alert", &auth, req).await
}

async fn security_dismiss(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Security, Action::Dismiss)?;
    let resp = forward(r, "/security/dismiss", &auth, req).await?;
    // The generic api_ok line has the path; the reason is what a reader of the audit wants
    ctx.audit.log_edge(
        paths::DEV_RELAY_API,
        "security_alert_dismissed",
        Actor::Agent,
        &[
            ("repo", auth.repo()),
            ("number", &req.number.to_string()),
            ("reason", &req.reason),
            ("comment", &req.body),
        ],
    );
    Ok(resp)
}

/// The inverse of dismissing, under the same permission: `security:dismiss` already lets the
/// agent change an alert's state, and reopening is the less destructive direction.
async fn security_reopen(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Security, Action::Dismiss)?;
    let resp = forward(r, "/security/reopen", &auth, req).await?;
    ctx.audit.log_edge(
        paths::DEV_RELAY_API,
        "security_alert_reopened",
        Actor::Agent,
        &[("repo", auth.repo()), ("number", &req.number.to_string())],
    );
    Ok(resp)
}

async fn ci_runs(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        !req.git_ref.is_empty(),
        "ref (tag / branch / sha) is required",
    )?;
    let (auth, r) = repo_scope(ctx, req, Resource::Ci, Action::Read)?;
    forward(r, "/ci/runs", &auth, req).await
}

async fn ci_jobs(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 || req.run_id != 0,
        "number or run_id is required",
    )?;
    let (auth, r) = repo_scope(ctx, req, Resource::Ci, Action::Read)?;
    forward(r, "/ci/jobs", &auth, req).await
}

async fn ci_log(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = repo_scope(ctx, req, Resource::Ci, Action::Read)?;
    forward(r, "/ci/log", &auth, req).await
}

// ---- Issue ----

async fn issue_create(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(!req.title.is_empty(), "title is required")?;
    let (auth, r) = repo_scope(ctx, req, Resource::Issue, Action::Create)?;
    // Applying labels is a separate permission: issue:label is required to set them
    if req.labels.is_empty() {
        return forward(r, "/issue/create", &auth, req).await;
    }
    let label_auth = ctx
        .project
        .authorize(&req.repo, Resource::Issue, Action::Label)?;
    r.call(
        "/issue/create",
        &[&auth, &label_auth],
        req,
        &Resolved::default(),
    )
    .await
}

async fn issue_comment(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && !req.body.is_empty(),
        "number and body are required",
    )?;
    let (auth, r, _) = numbered_write_scope(ctx, req, Action::Comment).await?;
    forward(r, "/issue/comment", &auth, req).await
}

/// #826: the project's repositories on the same upstream as `auth`'s whose issues it may read:
/// the ones a sub-issue or a parent is named from. One anywhere else is not shown, so reading
/// a parent never reads into a repository whose `issue:read` is withheld.
fn repos_beside(ctx: &ApiContext, auth: &Authorized<'_>) -> Vec<String> {
    let host = ctx.project.host_of(auth.policy());
    ctx.project
        .repos
        .iter()
        .filter(|r| ctx.project.host_of(r).eq_ignore_ascii_case(host))
        .filter(|r| {
            ctx.project
                .authorize(&r.full_name, Resource::Issue, Action::Read)
                .is_ok()
        })
        .map(|r| r.full_name.clone())
        .collect()
}

/// #826: an issue as the agent names it beside a parent or a child: `N`, `Org/Repo#N` or
/// `host/Org/Repo#N` (and `#N`, which a shell takes for a comment unless quoted). A bare number
/// is in `default_repo`.
fn issue_ref<'a>(s: &'a str, default_repo: &'a str) -> Result<(&'a str, u64), ApiError> {
    let s = s.trim();
    let (repo, n) = match s.rsplit_once('#') {
        Some(("", n)) => (default_repo, n),
        Some((repo, n)) => (repo, n),
        None => (default_repo, s),
    };
    let n = n.parse::<u64>().ok().filter(|n| *n != 0).ok_or_else(|| {
        ApiError::bad_request(format!(
            "{s:?} does not name an issue; write N or Org/Repo#N"
        ))
    })?;
    Ok((repo, n))
}

/// #826: a sub-issue and its parent are one upstream's: GitHub links issues by id, and an id
/// means nothing on another server.
fn same_upstream(
    ctx: &ApiContext,
    parent: &Authorized<'_>,
    child: &Authorized<'_>,
) -> Result<(), ApiError> {
    let (p, c) = (
        ctx.project.host_of(parent.policy()),
        ctx.project.host_of(child.policy()),
    );
    if p.eq_ignore_ascii_case(c) {
        return Ok(());
    }
    Err(ApiError::bad_request(format!(
        "{} is on {c} and {} on {p}; a sub-issue has to be on its parent's server",
        child.repo(),
        parent.repo()
    )))
}

/// #826: refuse a parent that is a pull request. GitHub serves both from the issues endpoints,
/// and only an issue has sub-issues.
async fn parent_is_an_issue(
    r: Handle<'_>,
    auth: &Authorized<'_>,
    number: u64,
) -> Result<(), ApiError> {
    if names_a_pull_request(r, auth, number).await? {
        return Err(ApiError::bad_request(format!(
            "{}#{number} is a pull request; only an issue has sub-issues",
            auth.repo()
        )));
    }
    Ok(())
}

/// #826: link issues to a parent as its sub-issues, or unlink them. A link changes both
/// issues, so it takes `issue:update` on the parent's repository and on each child's, and each
/// has to be one of the project's: all of it is checked before anything is asked upstream.
/// The relay is handed one proof per repository and the children as `Org/Repo#N`.
async fn issue_sub_link(
    ctx: &ApiContext,
    op: &str,
    req: &ApiRequest,
) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && !req.sub_issues.is_empty(),
        "number and at least one sub-issue are required",
    )?;
    let parent = ctx
        .project
        .authorize(&req.repo, Resource::Issue, Action::Update)?;
    let mut children = Vec::new();
    for s in &req.sub_issues {
        let (repo, n) = issue_ref(s, &req.repo)?;
        let child = ctx
            .project
            .authorize(repo, Resource::Issue, Action::Update)?;
        same_upstream(ctx, &parent, &child)?;
        children.push((child, n));
    }
    let r = relay(ctx, &parent)?;
    parent_is_an_issue(r, &parent, req.number).await?;
    let mut fwd = req.clone();
    fwd.sub_issues = children
        .iter()
        .map(|(a, n)| format!("{}#{n}", a.repo()))
        .collect();
    let mut auths: Vec<&Authorized<'_>> = vec![&parent];
    for (a, _) in &children {
        if !auths.iter().any(|x| x.repo() == a.repo()) {
            auths.push(a);
        }
    }
    r.call(op, &auths, &fwd, &Resolved::default()).await
}

/// #826: an issue's sub-issues. Reading them is reading the parent; one in a repository outside
/// the project is counted, not shown.
async fn issue_sub_list(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, Resource::Issue, Action::Read)?;
    let resolved = Resolved {
        repos: repos_beside(ctx, &auth),
        ..Resolved::default()
    };
    r.call("/issue/sub/list", &[&auth], req, &resolved).await
}

/// #826: `issue create --parent`: open an issue and link it to its parent in one step. It takes
/// what each step does alone: `issue:create` (and `issue:label` for labels) where it is opened,
/// and `issue:update` on both. The parent is looked at before anything is created, so a parent
/// that is missing or a pull request leaves nothing behind.
async fn issue_sub_create(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(!req.title.is_empty(), "title is required")?;
    need(!req.parent_issue.is_empty(), "parent is required")?;
    let create = ctx
        .project
        .authorize(&req.repo, Resource::Issue, Action::Create)?;
    let label = if req.labels.is_empty() {
        None
    } else {
        Some(
            ctx.project
                .authorize(&req.repo, Resource::Issue, Action::Label)?,
        )
    };
    let child = ctx
        .project
        .authorize(&req.repo, Resource::Issue, Action::Update)?;
    let (parent_repo, parent_number) = issue_ref(&req.parent_issue, &req.repo)?;
    let parent = ctx
        .project
        .authorize(parent_repo, Resource::Issue, Action::Update)?;
    same_upstream(ctx, &parent, &child)?;
    let r = relay(ctx, &create)?;
    parent_is_an_issue(r, &parent, parent_number).await?;
    let mut fwd = req.clone();
    fwd.parent_issue = format!("{}#{parent_number}", parent.repo());
    let mut auths: Vec<&Authorized<'_>> = vec![&create, &child, &parent];
    if let Some(l) = &label {
        auths.push(l);
    }
    r.call("/issue/sub/create", &auths, &fwd, &Resolved::default())
        .await
}

/// 0.2.15: correct an issue's title or body.
///
/// A pull request is refused rather than reaching `pr:*`: `pr update` already edits one, and a
/// second way in under a different permission is the shape #52 was about.
async fn issue_update(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need(
        !req.title.is_empty() || !req.body.is_empty(),
        "title or body is required",
    )?;
    let (auth, r) = numbered_scope(ctx, req, Resource::Issue, Action::Update)?;
    if names_a_pull_request(r, &auth, req.number).await? {
        return Err(ApiError::bad_request(format!(
            "#{} is a pull request; use sgw-agent github pr update",
            req.number
        )));
    }
    forward(r, "/issue/update", &auth, req).await
}

async fn issue_close(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r, _) = numbered_write_scope(ctx, req, Action::Close).await?;
    forward(r, "/issue/close", &auth, req).await
}

async fn issue_reopen(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r, _) = numbered_write_scope(ctx, req, Action::Close).await?;
    forward(r, "/issue/reopen", &auth, req).await
}

async fn issue_label(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && !req.labels.is_empty(),
        "number and labels are required",
    )?;
    let (auth, r, _) = numbered_write_scope(ctx, req, Action::Label).await?;
    forward(r, "/issue/label", &auth, req).await
}

/// Take labels off again. Adding and removing are one authority, `issue:label`.
async fn issue_unlabel(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && !req.labels.is_empty(),
        "number and labels are required",
    )?;
    let (auth, r, _) = numbered_write_scope(ctx, req, Action::Label).await?;
    forward(r, "/issue/unlabel", &auth, req).await
}

async fn issue_assign(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && !req.assignees.is_empty(),
        "number and assignees are required",
    )?;
    let (auth, r, _) = numbered_write_scope(ctx, req, Action::Assign).await?;
    forward(r, "/issue/assign", &auth, req).await
}

async fn issue_unassign(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && !req.assignees.is_empty(),
        "number and assignees are required",
    )?;
    let (auth, r, _) = numbered_write_scope(ctx, req, Action::Assign).await?;
    forward(r, "/issue/unassign", &auth, req).await
}

/// #652: set or clear the milestone of an issue (`issue:milestone`) or a pull request
/// (`pr:milestone`). Neither `issue:update` nor `pr:assign` reaches it.
async fn issue_milestone(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(
        req.number != 0 && (req.milestone.is_empty() == req.clear_milestone),
        "number and either a milestone or clear are required",
    )?;
    let (auth, r, _) = numbered_write_scope(ctx, req, Action::Milestone).await?;
    forward(r, "/issue/milestone", &auth, req).await
}

// ---- task-list boxes (#345) ----

/// `issue tasks` / `pr tasks`: every box in the body or a comment, with the id `check --id` takes.
async fn task_list(
    ctx: &ApiContext,
    req: &ApiRequest,
    resource: Resource,
) -> Result<ApiResponse, ApiError> {
    let (auth, r) = numbered_scope(ctx, req, resource, Action::Read)?;
    need(
        !req.inline || resource == Resource::Pr,
        "--inline names a line comment, and only a pull request has those",
    )?;
    let op = if resource == Resource::Pr {
        "/pr/tasks"
    } else {
        "/issue/tasks"
    };
    forward(r, op, &auth, req).await
}

/// `issue check` / `pr check`: tick or untick one box, and nothing else.
///
/// The number decides the key, as for closing: a box on a pull request is `pr:check` whichever
/// command was typed. The relay picks the item by its text (narrowed by heading and parent, never
/// by position), flips the one mark, and writes it back only when that is the whole difference and
/// nobody changed the text meanwhile. The audit is written here, from what the relay reports.
async fn task_check(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(req.number != 0, "number is required")?;
    need(
        !req.task_match.trim().is_empty() || !req.task_id.trim().is_empty(),
        "--match <text> is required (or --id from `tasks`): the item, as `issue tasks` / `pr tasks` list it",
    )?;
    let (auth, r, target) = numbered_write_scope(ctx, req, Action::Check).await?;
    need(
        !req.inline || target == Numbered::PullRequest,
        "--inline names a line comment, and only a pull request has those",
    )?;
    let op = match target {
        Numbered::PullRequest => "/pr/check",
        Numbered::Issue => "/issue/check",
    };
    let resp = forward(r, op, &auth, req).await?;
    let done = resp.raw.as_ref();
    if done.and_then(|v| v.get("changed")).and_then(Value::as_bool) == Some(true) {
        let field = |k: &str| {
            done.and_then(|v| v.get(k))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        // The generic api_ok line has the path; the item and its new state are what a reader wants
        let comment_id = if req.comment_id != 0 {
            req.comment_id.to_string()
        } else {
            String::new()
        };
        ctx.audit.log_edge(
            paths::DEV_RELAY_API,
            "task_checked",
            Actor::Agent,
            &[
                ("repo", auth.repo()),
                ("number", &req.number.to_string()),
                ("comment", &comment_id),
                ("item", &field("item")),
                ("heading", &field("heading")),
                ("checked", if req.uncheck { "false" } else { "true" }),
            ],
        );
    }
    Ok(resp)
}

// ---- Projects ----

/// The four Projects operations share their shape: the project-anchored scope, then the board the
/// request names, checked and resolved, then the relay of the board's upstream.
async fn board_op(
    ctx: &ApiContext,
    op: &str,
    req: &ApiRequest,
    action: Action,
) -> Result<ApiResponse, ApiError> {
    let (auth, _) = project_scope(ctx, req, Resource::Project, action)?;
    let (resolved, r) = board_scope(ctx, req, &auth).await?;
    r.call(op, &[&auth], req, &resolved).await
}

async fn project_add_item(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need(!req.content_id.is_empty(), "content_id is required")?;
    board_op(ctx, "/project/add-item", req, Action::AddItem).await
}

async fn project_update_item(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need(
        !req.item_id.is_empty() && !req.field_id.is_empty(),
        "item_id and field_id are required",
    )?;
    board_op(ctx, "/project/update-item", req, Action::UpdateItem).await
}

/// #890: archiving an item, and bringing it back, is a change to the item on the board, so it
/// takes the key that sets its fields.
async fn project_archive(
    ctx: &ApiContext,
    req: &ApiRequest,
    op: &str,
) -> Result<ApiResponse, ApiError> {
    need(!req.item_id.is_empty(), "item_id is required")?;
    board_op(ctx, op, req, Action::UpdateItem).await
}

async fn project_list(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, _) = project_scope(ctx, req, Resource::Project, Action::Read)?;
    // #890: an `archived` this gateway cannot read would list the live board as if it were the
    // archived one
    crate::github::ItemStates::parse(&req.archived).map_err(ApiError::bad_request)?;
    let (resolved, r) = board_scope(ctx, req, &auth).await?;
    // #344: above GitHub's page size used to fall back to 20 without a word, which read as "the
    // board has 20 items". Said instead, with the ways to get more.
    need(
        req.first <= PROJECT_PAGE,
        "--first is at most 100 (one page); --all reads every page, --after <cursor> the next one",
    )?;
    if !req.all {
        return r.call("/project/list", &[&auth], req, &resolved).await;
    }
    // `--all`: every page, oldest first, folded into one answer of the same shape. Bounded, like
    // the review threads (#315): a board past this is answered as far as it goes, with the cursor
    // to carry on from. The relay answers one page at a time; the folding is here
    // #827: the clock of this request, from before its first page. The agent CLI asks again from
    // the cursor this hands back, so a board of any size is read, a chunk per request
    let budget = crate::github::paging::Budget::new(u32::MAX, crate::github::paging::walk_time());
    let mut page_req = req.clone();
    page_req.all = false;
    page_req.first = PROJECT_PAGE;
    let mut raw = r
        .call("/project/list", &[&auth], &page_req, &resolved)
        .await?
        .raw
        .unwrap_or(Value::Null);
    let mut nodes: Vec<Value> = raw
        .pointer("/data/node/items/nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut page = raw.pointer("/data/node/items/pageInfo").cloned();
    while nodes.len() < PROJECT_ALL_MAX && budget.take() {
        let next = page
            .as_ref()
            .filter(|p| p.get("hasNextPage").and_then(Value::as_bool) == Some(true))
            .and_then(|p| p.get("endCursor").and_then(Value::as_str))
            .map(str::to_string);
        let Some(cursor) = next else { break };
        page_req.after = cursor;
        let more = r
            .call("/project/list", &[&auth], &page_req, &resolved)
            .await?
            .raw
            .unwrap_or(Value::Null);
        nodes.extend(
            more.pointer("/data/node/items/nodes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        );
        page = more.pointer("/data/node/items/pageInfo").cloned();
    }
    if let Some(items) = raw.pointer_mut("/data/node/items") {
        items["nodes"] = Value::Array(nodes);
        if let Some(p) = page {
            items["pageInfo"] = p;
        }
    }
    Ok(ApiResponse {
        raw: Some(raw),
        ..Default::default()
    })
}

/// GitHub's page size for a board's items.
const PROJECT_PAGE: u32 = 100;
/// How many items one `project list --all` request reads before it hands back the cursor. #827:
/// a chunk, not a count of the board: the agent CLI asks again from that cursor until the board
/// is read.
const PROJECT_ALL_MAX: usize = 1000;

/// 0.2.7: the board's fields and their option ids, which `project update-item` needs.
async fn project_fields(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    board_op(ctx, "/project/fields", req, Action::Read).await
}

/// 0.2.7: ask people to review a pull request.
async fn pr_request_review(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need_repo(req)?;
    need(req.number != 0, "number is required")?;
    need(
        !req.reviewers.is_empty() || !req.team_reviewers.is_empty(),
        "at least one reviewer or team is required",
    )?;
    let (auth, r) = repo_scope(ctx, req, Resource::Pr, Action::RequestReview)?;
    forward(r, "/pr/request-review", &auth, req).await
}

/// 0.2.7: search issues and pull requests across the project.
///
/// A search names no repository, so the policy anchor is the project's first one, the same way
/// Projects does it. What keeps the answer inside the project is the `repo:` scoping and the filter
/// applied to the results, both over the repositories handed to the relay here.
async fn search_issues(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    need(!req.query.is_empty(), "query is required")?;
    let (auth, r) = project_scope(ctx, req, Resource::Search, Action::Read)?;
    let resolved = Resolved {
        repos: ctx
            .project
            .repos
            .iter()
            .map(|r| r.full_name.clone())
            .collect(),
        ..Resolved::default()
    };
    r.call("/search/issues", &[&auth], req, &resolved).await
}

/// 0.2.9: the labels, assignees and milestones a repository defines, so `issue label` and
/// `issue assign` can use a value that exists instead of guessing at one.
async fn repo_vocabulary(ctx: &ApiContext, req: &ApiRequest) -> Result<ApiResponse, ApiError> {
    let (auth, r) = repo_scope(ctx, req, Resource::Repo, Action::Read)?;
    forward(r, "/repo/vocabulary", &auth, req).await
}

// ---- Bootstrap (unauthenticated) ----

pub async fn bootstrap(
    ctx: &ApiContext,
    req: Request<Incoming>,
    peer_ip: &str,
) -> Result<BootstrapResponse, ApiError> {
    if ctx.bootstrap == BootstrapMode::Manual {
        ctx.audit.deny_edge(
            paths::DEV_RELAY_API,
            "bootstrap_denied",
            Actor::Agent,
            "bootstrap is manual",
            &[("peer", peer_ip)],
        );
        return Err(ApiError { status: StatusCode::NOT_FOUND, message: "bootstrap is disabled (relay.bootstrap: manual); ask the operator to run `docker compose exec sekimore-gw sekimore-relay add-key` and `... token` on the host running docker".into() });
    }
    if ctx.bootstrap_disabled_path.exists() {
        ctx.audit.deny_edge(
            paths::DEV_RELAY_API,
            "bootstrap_denied",
            Actor::Agent,
            "kill-switch",
            &[("peer", peer_ip)],
        );
        return Err(ApiError::forbidden(
            "bootstrap is disabled by the operator (sekimore-relay bootstrap enable to re-allow)",
        ));
    }
    if !ctx.bootstrap_rate_ok() {
        ctx.audit.deny_edge(
            paths::DEV_RELAY_API,
            "bootstrap_denied",
            Actor::Agent,
            "rate limited",
            &[("peer", peer_ip)],
        );
        return Err(ApiError {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: "too many bootstrap requests; retry later".into(),
        });
    }
    let body = read_body(req, ctx.body_cap).await?;
    let breq: BootstrapRequest = serde_json::from_slice(&body).map_err(|e| {
        ctx.audit.deny_edge(
            paths::DEV_RELAY_API,
            "bootstrap_denied",
            Actor::Agent,
            &format!("invalid JSON: {e}"),
            &[("peer", peer_ip)],
        );
        ApiError::bad_request(format!("invalid JSON: {e}"))
    })?;
    let added = ctx.keys.add(&breq.public_key).map_err(|e| {
        ctx.audit.deny_edge(
            paths::DEV_RELAY_API,
            "bootstrap_denied",
            Actor::Agent,
            &e.to_string(),
            &[("peer", peer_ip)],
        );
        ApiError::bad_request(e.to_string())
    })?;
    let (fingerprint, is_new) = match added {
        Added::New { fingerprint } => (fingerprint, true),
        Added::AlreadyPresent { fingerprint } => (fingerprint, false),
    };
    // A re-bootstrap from the same key (e.g. after the container is recreated) revokes the previous token: one valid token per key
    let revoked_previous = ctx.tokens.revoke_by_fingerprint(&fingerprint).unwrap_or(0);
    let (token, rec) = ctx
        .tokens
        .issue_for(&ctx.project.name, ctx.token_ttl, Some(&fingerprint))
        .map_err(|e| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("cannot issue token: {e}"),
        })?;
    let label = breq.label.unwrap_or_default();
    ctx.audit.log_edge(
        paths::DEV_RELAY_API,
        "bootstrap_ok",
        Actor::Agent,
        &[
            ("fingerprint", &fingerprint),
            ("key_added", if is_new { "true" } else { "false" }),
            ("token_label", &rec.label),
            ("revoked_previous", &revoked_previous.to_string()),
            ("client_label", &label),
            ("peer", peer_ip),
        ],
    );
    let (signing, signing_problem) = signing_block(ctx).await;
    Ok(BootstrapResponse {
        ok: true,
        error: None,
        fingerprint: Some(fingerprint),
        added: is_new,
        token: Some(token),
        token_expires: Some(humantime::format_rfc3339_seconds(rec.expires_at).to_string()),
        project: Some(ctx.project.name.clone()),
        repos: ctx
            .project
            .repos
            .iter()
            .map(|r| r.full_name.clone())
            .collect(),
        git_domain: Some(ctx.git_domain.clone()),
        upstream: Some(ctx.upstream.clone()),
        git_domains: ctx.git_domains.clone(),
        signing,
        signing_mode: Some(strictest_signing(&ctx.project).as_str().to_string()),
        signing_problem,
    })
}

/// The signing block for `/bootstrap`, or nothing when the gateway has no key to offer — then,
/// for a per-person value with no usable value (#859), why.
///
/// Asked of the agent on every request rather than cached: the operator may load the key into the
/// host agent after the gateway is already up, and `agent-setup.sh` runs on every container start.
async fn signing_block(ctx: &ApiContext) -> (Option<SigningBlock>, Option<String>) {
    let Some(agent) = ctx.signing.as_ref() else {
        return (None, None);
    };
    match agent.state().await {
        KeyState::Ready(id) => (
            Some(SigningBlock {
                socket: id.socket.display().to_string(),
                fingerprint: id.fingerprint,
                namespace: id.namespace,
                public_key: id.public_key,
                mode: strictest_signing(&ctx.project).as_str().to_string(),
            }),
            None,
        ),
        KeyState::NotInAgent(_) => (None, None),
        KeyState::Unresolved(e) => (None, Some(e.to_string())),
    }
}

/// The strictest `signing` any repository in the project asks for.
///
/// One answer for the whole container, because `agent-setup.sh` writes one git configuration and
/// one guide. Taking the strictest means an agent is never told less than some repository it can
/// push to demands.
fn strictest_signing(project: &crate::policy::Project) -> SigningMode {
    if project
        .repos
        .iter()
        .any(|r| r.signing == SigningMode::Required)
    {
        SigningMode::Required
    } else if project
        .repos
        .iter()
        .any(|r| r.signing == SigningMode::Optional)
    {
        SigningMode::Optional
    } else {
        SigningMode::Off
    }
}

#[allow(dead_code)]
fn now() -> SystemTime {
    SystemTime::now()
}
