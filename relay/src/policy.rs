//! Project policy.
//!
//! This module is the main reason the relay is written in Rust.
//!
//! In the Go version nothing stopped you from ignoring the return value of `FindRepo` and calling
//! upstream anyway. A missing check could not be caught by the type system, so it had to be caught by
//! review and tests instead - too weak when **the relay carries the whole responsibility for access
//! control**.
//!
//! In Rust "already checked" can be a type:
//!   - Functions that call upstream only accept `Authorized<'_>` (API) or `GitAuthorized<'_>` (git)
//!   - Those are only constructed by passing the policy check
//!   - So **forgetting the check does not compile**

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

// ---- resources x actions ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Resource {
    Pr,
    Issue,
    Project,
    Repo,
    Ci,
    /// 0.2.6: GitHub releases
    Release,
    /// 0.2.7: searching across repositories. Its own resource because a search is not scoped to one
    /// repository the way every other operation is; results are filtered back to the project
    Search,
    /// 0.2.28 (#132): Dependabot alerts. Reading is one authority, dismissing — making a
    /// vulnerability stop being shown — is another, so the two are separate actions
    Security,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Create,
    Comment,
    Review,
    Merge,
    Close,
    Label,
    Assign,
    Read,
    AddItem,
    UpdateItem,
    /// 0.2.7: ask someone to review a pull request. Separate from `Review`, which submits one
    RequestReview,
    /// 0.2.9: take a release out of draft. Separate from `Create`, because `--draft` exists exactly
    /// to leave publishing to a human; folding it into `create` would erase that boundary
    Publish,
    /// 0.2.9: re-run or cancel a workflow run. Separate from `Read`, because re-running spends
    /// Actions minutes and runs workflow code with the repository's secrets
    Rerun,
    /// 0.2.33 (#168): start a `workflow_dispatch` run. Separate from `Rerun`: re-running repeats
    /// something that already happened on this repository, while a dispatch starts a workflow
    /// that may never have run — a deploy, a release — on a ref of the agent's choosing
    Dispatch,
    /// 0.2.28: dismiss a Dependabot alert (or reopen one). Not `Close`: an alert is not closed,
    /// it is set aside with a reason, and the reason is what the audit wants
    Dismiss,
    /// 0.2.15: correct an issue's title or body. Separate from `Create`, because an issue body is
    /// the change instruction the agent is working from: a project can want issues opened without
    /// wanting what a person wrote to be rewritable
    Update,
    /// 0.2.34 (#172): correct a comment the agent posted. Separate from `Comment`: saying
    /// something and changing what was said are different authorities, the same distinction
    /// `Update` draws above for an issue's body
    CommentUpdate,
    /// 0.2.34 (#172): withdraw a comment the agent posted. Its own key because it destroys a
    /// record, which nothing else here does — a project can well allow correction and refuse this
    CommentDelete,
    /// 0.2.59: mark a review conversation as settled, or open it again. Separate from `Comment`:
    /// resolving closes out someone else's review note, which is a different authority from
    /// posting one — a project can want the agent to answer review notes without letting it
    /// declare them settled
    Resolve,
    /// #345: tick or untick a task-list box in a body or a comment, and change nothing else.
    /// Separate from `Update` / `CommentUpdate`: flipping one box is far less than rewriting what
    /// a person wrote, and the relay writes only the one character
    Check,
    /// #652: set or clear an issue's or a pull request's milestone. Separate from `Update` and
    /// `Assign`: which release a change goes into is a planning decision a project may keep
    /// with people
    Milestone,
}

impl Resource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Resource::Pr => "pr",
            Resource::Issue => "issue",
            Resource::Project => "project",
            Resource::Repo => "repo",
            Resource::Ci => "ci",
            Resource::Release => "release",
            Resource::Search => "search",
            Resource::Security => "security",
        }
    }
    /// The actions that exist for this resource. Used to reject typos in the config.
    pub fn valid_actions(&self) -> &'static [Action] {
        use Action::*;
        match self {
            // 0.2.15: Label and Assign are here because GitHub serves pull requests from the
            // issues endpoints. Labelling one used to need issue:label; a project that draws
            // the line between the two needs a way to say pr:label instead of losing it.
            Resource::Pr => &[
                Create,
                Comment,
                Review,
                Merge,
                Close,
                Label,
                Assign,
                Read,
                RequestReview,
                CommentUpdate,
                CommentDelete,
                Resolve,
                Check,
                Milestone,
            ],
            Resource::Issue => &[
                Create,
                Comment,
                Close,
                Label,
                Assign,
                Read,
                Update,
                CommentUpdate,
                CommentDelete,
                Check,
                Milestone,
            ],
            Resource::Project => &[Read, AddItem, UpdateItem],
            Resource::Repo => &[Read],
            Resource::Ci => &[Read, Rerun, Dispatch],
            Resource::Release => &[Create, Read, Publish],
            Resource::Search => &[Read],
            Resource::Security => &[Read, Dismiss],
        }
    }
    pub const ALL: [Resource; 8] = [
        Resource::Pr,
        Resource::Issue,
        Resource::Project,
        Resource::Repo,
        Resource::Ci,
        Resource::Release,
        Resource::Search,
        Resource::Security,
    ];
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Create => "create",
            Action::Comment => "comment",
            Action::Review => "review",
            Action::Merge => "merge",
            Action::Close => "close",
            Action::Label => "label",
            Action::Assign => "assign",
            Action::Read => "read",
            Action::AddItem => "add_item",
            Action::UpdateItem => "update_item",
            Action::RequestReview => "request_review",
            Action::Publish => "publish",
            Action::Rerun => "rerun",
            Action::Dispatch => "dispatch",
            Action::Update => "update",
            Action::CommentUpdate => "comment_update",
            Action::CommentDelete => "comment_delete",
            Action::Resolve => "resolve",
            Action::Check => "check",
            Action::Milestone => "milestone",
            Action::Dismiss => "dismiss",
        }
    }
}

/// A resource name (`pr`, `issue`, …), as a permission key or a sidecar's `resources` writes it.
pub fn parse_resource(r: &str) -> Result<Resource, String> {
    Ok(match r.trim() {
        "pr" => Resource::Pr,
        "issue" => Resource::Issue,
        "project" => Resource::Project,
        "repo" => Resource::Repo,
        "ci" => Resource::Ci,
        "release" => Resource::Release,
        "search" => Resource::Search,
        "security" => Resource::Security,
        other => {
            return Err(format!(
                "unknown resource {other:?} (known: ci, issue, pr, project, release, repo, search, security)"
            ))
        }
    })
}

/// Parses the "pr:create" form. The Go version used bare string keys, so a combination that does not
/// exist, such as "pr:delete", was silently accepted.
pub fn parse_permission(s: &str) -> Result<(Resource, Action), String> {
    let (r, a) = s
        .split_once(':')
        .ok_or_else(|| format!("{s:?}: must be resource:action"))?;
    let resource = parse_resource(r)?;
    let action = match a.trim() {
        "create" => Action::Create,
        "comment" => Action::Comment,
        "review" => Action::Review,
        "merge" => Action::Merge,
        "close" => Action::Close,
        "label" => Action::Label,
        "assign" => Action::Assign,
        "read" => Action::Read,
        "add_item" => Action::AddItem,
        "update_item" => Action::UpdateItem,
        "request_review" => Action::RequestReview,
        "publish" => Action::Publish,
        "rerun" => Action::Rerun,
        "dispatch" => Action::Dispatch,
        "update" => Action::Update,
        "comment_update" => Action::CommentUpdate,
        "comment_delete" => Action::CommentDelete,
        "resolve" => Action::Resolve,
        "check" => Action::Check,
        "milestone" => Action::Milestone,
        "dismiss" => Action::Dismiss,
        other => return Err(format!("unknown action {other:?}")),
    };
    if !resource.valid_actions().contains(&action) {
        return Err(format!(
            "{}:{} is not a valid combination",
            resource.as_str(),
            action.as_str()
        ));
    }
    Ok((resource, action))
}

/// Every valid "resource:action", for listings.
pub fn all_permission_keys() -> Vec<String> {
    let mut v = Vec::new();
    for r in Resource::ALL {
        for a in r.valid_actions() {
            v.push(format!("{}:{}", r.as_str(), a.as_str()));
        }
    }
    v.sort();
    v
}

// ---- git verbs ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GitVerb {
    UploadPack,
    ReceivePack,
}

impl GitVerb {
    pub fn as_str(&self) -> &'static str {
        match self {
            GitVerb::UploadPack => "git-upload-pack",
            GitVerb::ReceivePack => "git-receive-pack",
        }
    }
    /// The `git <subcommand>` form, used by the local upstream in tests.
    pub fn as_subcommand(&self) -> &'static str {
        match self {
            GitVerb::UploadPack => "upload-pack",
            GitVerb::ReceivePack => "receive-pack",
        }
    }
    pub fn is_write(&self) -> bool {
        matches!(self, GitVerb::ReceivePack)
    }
}

// ---- repositories and projects ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    ReadOnly,
    ReadWrite,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::ReadOnly => "read-only",
            Mode::ReadWrite => "read-write",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim() {
            "read-only" => Ok(Mode::ReadOnly),
            "read-write" => Ok(Mode::ReadWrite),
            other => Err(format!("unknown mode {other:?} (read-only | read-write)")),
        }
    }

    /// Whether a repository in this mode lets an action through: a read-only one only reads.
    /// Step 4 of [`Project::authorize`]; the Web UI's listing asks it too (#497).
    pub fn allows(&self, action: Action) -> bool {
        *self == Mode::ReadWrite || !is_write(action)
    }
}

/// Branch globs that direct pushes are allowed to by default: the agent's own namespace.
pub const DEFAULT_PUSH_GLOBS: &[&str] = &["sekimore/*"];

/// 0.2.29 (#59): what this project asks of commit signatures.
///
/// `optional` is the default because turning the check on changes what an existing project may
/// push, and nothing about an existing project said it wanted that. `required` is for a project
/// whose history is meant to be verifiable throughout — and the enforcement has to live in the
/// relay rather than in the guide, because an agent handed a commit that will not sign runs
/// `git config commit.gpgsign false` and carries on, helpfully. The relay's copy of the policy is
/// the only part of this the dev container cannot edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SigningMode {
    /// Every new commit in a push to a branch has to carry a signature
    Required,
    /// Signing is set up and expected, and nothing is refused for its absence
    #[default]
    Optional,
    /// The relay says nothing about signing
    Off,
}

impl SigningMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            SigningMode::Required => "required",
            SigningMode::Optional => "optional",
            SigningMode::Off => "off",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct RepoPolicy {
    pub full_name: String,
    /// 0.2.0: which upstream (git-relay domain) this repository lives on. Empty = the project's default upstream
    pub host: String,
    pub mode: Mode,
    /// Branch globs allowed as the base of a PR, matched like `push` and `tags`. Empty = any.
    /// An entry without `*` or `?` names one branch exactly, since git allows neither in a ref name
    pub bases: Vec<String>,
    /// Branch globs that direct pushes are allowed to, matched against the name with `refs/heads/` stripped
    pub push: Vec<String>,
    /// Tag globs that pushes are allowed to, matched against the name with `refs/tags/` stripped. Empty = denied
    pub tags: Vec<String>,
    /// Whether deleting branches and tags is allowed, and with it moving a tag that already
    /// exists upstream: delete-and-recreate and a forced update leave the same result
    pub delete: bool,
    /// #289: whether a push may move a branch to a commit that does not descend from its current
    /// tip — a rewrite of history people may already have pulled. False by default, like `delete`
    pub force_push: bool,
    /// 0.2.9: delete the head branch once `pr merge` succeeds. Only the branch just merged, which
    /// is why it is not the same authority as `delete`
    pub delete_merged_branch: bool,
    /// #553: whether `pr merge` may merge a pull request whose head did not come through the
    /// relay — a branch outside `push`, or one in another repository (a fork). False by default:
    /// the agent merges its own work. `bases` applies either way
    pub merge_any_head: bool,
    /// 0.2.27 (#89): a pushed tag has to be an annotated tag object carrying a signature block.
    /// Presence, not validity — whose keys count is not something the configuration knows yet.
    /// A lightweight tag (a bare commit sha) and an annotated tag made with `tag.gpgsign=false`
    /// are both refused. On by default: every tag this project has ever published is signed,
    /// and the one that was not is how #89 was found
    pub signed_tags: bool,
    /// 0.2.29 (#59): whether a push to a branch may carry an unsigned commit. Presence of a
    /// signature, not validity — the same standard as `signed_tags`, and for the same reason:
    /// whose keys count is not something this configuration knows yet
    pub signing: SigningMode,
    /// Delta on top of the project defaults: permissions to add, and permissions to remove (a deny wins at any layer)
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    /// #412: the logical name of a target written under `relay.project.permissions.github`.
    /// `None` for a repository written in `repos[]`
    pub target: Option<String>,
    /// #412: whether the project's (and the upstream layer's) allow is added to `allow`. True for
    /// `repos[]`, whose permissions are a delta; false for a target, whose `allow` is the whole
    /// set. A deny above still subtracts either way
    pub inherit: bool,
}

impl RepoPolicy {
    pub fn new(full_name: &str, mode: Mode) -> Self {
        RepoPolicy {
            full_name: full_name.to_string(),
            host: String::new(),
            mode,
            bases: Vec::new(),
            push: DEFAULT_PUSH_GLOBS.iter().map(|s| s.to_string()).collect(),
            tags: Vec::new(),
            delete: false,
            force_push: false,
            delete_merged_branch: false,
            merge_any_head: false,
            signed_tags: true,
            signing: SigningMode::default(),
            allow: Vec::new(),
            deny: Vec::new(),
            target: None,
            inherit: true,
        }
    }
    /// Whether pushing `refs/tags/<tag>` is allowed.
    pub fn allows_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|g| glob_match(g, tag))
    }
    /// Whether a pull request may be opened against `branch` (#549: an entry may be a glob).
    ///
    /// This is the base only. It gives no right to push to the branch or to create it: the head
    /// still has to satisfy `push`, and the base still has to exist upstream.
    pub fn allows_base(&self, branch: &str) -> bool {
        self.bases.is_empty() || self.bases.iter().any(|g| glob_match(g, branch))
    }
    /// Whether a direct push to `refs/heads/<branch>` is allowed.
    pub fn allows_push(&self, branch: &str) -> bool {
        self.push.iter().any(|g| glob_match(g, branch))
    }
    /// Whether a pull request may be opened from `head`.
    ///
    /// The model is that a PR's head arrived through the relay: pushed to `refs/for/<base>`,
    /// or to a branch `push` allows. GitHub's `head` also accepts `owner:branch`, which names
    /// a fork — code the relay never saw, on a pull request against a repository in the
    /// project. So a cross-owner head is refused outright, and the branch has to satisfy the
    /// same globs a direct push would.
    pub fn allows_head(&self, head: &str) -> bool {
        match head.split_once(':') {
            Some((owner, branch)) => {
                let same_owner = self
                    .full_name
                    .split_once('/')
                    .is_some_and(|(o, _)| o.eq_ignore_ascii_case(owner));
                same_owner && self.allows_push(branch)
            }
            None => self.allows_push(head),
        }
    }
    /// Whether `pr merge` may merge pull request `number`, as the upstream described it.
    ///
    /// The base has to match `bases`, as it does for `pr create`: otherwise a pull request someone
    /// else opened against a branch the agent may not target could be merged into it. The head
    /// has to be one the agent could have opened from — `allows_head`'s model, where a pull
    /// request's head arrived through the relay — so a branch `push` allows, in this repository
    /// and not a fork. `merge_any_head` lifts the head rule, never the base rule.
    ///
    /// `head_repo` is the head's `Org/Repo`, empty when the upstream no longer knows it (a
    /// deleted fork); empty never matches.
    pub fn allows_merge(
        &self,
        number: u64,
        base: &str,
        head: &str,
        head_repo: &str,
    ) -> Result<(), Denied> {
        if !self.allows_base(base) {
            return Err(Denied::MergeBaseNotAllowed {
                number,
                base: base.to_string(),
            });
        }
        if self.merge_any_head {
            return Ok(());
        }
        if !head_repo.eq_ignore_ascii_case(&self.full_name) {
            let owner = head_repo.split_once('/').map_or(head_repo, |(o, _)| o);
            return Err(Denied::MergeHeadNotAllowed {
                number,
                head: format!("{}:{head}", if owner.is_empty() { "?" } else { owner }),
                fork: true,
            });
        }
        if !self.allows_push(head) {
            return Err(Denied::MergeHeadNotAllowed {
                number,
                head: head.to_string(),
                fork: false,
            });
        }
        Ok(())
    }
    pub fn can_write(&self) -> bool {
        self.mode == Mode::ReadWrite
    }
}

/// Minimal glob: `*` matches any sequence, `/` included, and `?` matches one character. Everything else is literal.
///
/// Iterative, remembering one backtrack point. The recursive form took exponential time on a
/// pattern with several `*`, and while the patterns come from config, the text is a ref name
/// the agent chooses — so an operator writing `*a*b*c*` would be handing out a way to stall
/// receive-pack.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    // Where to resume if the current `*` turns out to have matched too little.
    let (mut star, mut resume) = (None, 0usize);
    while ti < t.len() {
        match p.get(pi) {
            Some(b'*') => {
                star = Some(pi);
                pi += 1;
                resume = ti;
            }
            Some(b'?') => {
                pi += 1;
                ti += 1;
            }
            Some(c) if *c == t[ti] => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                // Let the last `*` swallow one more character and try again.
                Some(s) => {
                    pi = s + 1;
                    resume += 1;
                    ti = resume;
                }
                None => return false,
            },
        }
    }
    while p.get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == p.len()
}

/// #277: a Projects v2 board's own delta on the permissions. Only `project:*` keys are meaningful
/// here; `Project::set_boards` refuses the others, so a typo is found at start-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardPolicy {
    /// `orgs/<org>/projects/<n>` or `users/<user>/projects/<n>`, the way `BoardRef::label` and
    /// `ResolvedBoard::label` write it
    pub label: String,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

/// #412: a command sidecar's target, written under `relay.project.permissions.<sidecar>.<name>`:
/// a Redmine project, a Confluence space. Its `allow` is the whole set and a deny wins.
///
/// Never folded into the project-wide keys `authorize_command` decides on: a grant on one Redmine
/// project would then reach every project the credential can see. A command that declares a
/// target (the `targets` feature of the sidecar protocol) is decided by
/// [`Project::authorize_target_command`] on the one target it names, and on nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceTarget {
    pub service: String,
    pub name: String,
    pub allow: BTreeSet<String>,
    pub deny: BTreeSet<String>,
    /// #595: the target's other keys (`project`, `subprojects`, `exclude`, …) as written: the
    /// sidecar's own, sent with each call on this target
    pub settings: serde_json::Map<String, serde_json::Value>,
}

/// The unit of isolation: a project.
#[derive(Debug, Clone)]
pub struct Project {
    pub name: String,
    pub repos: Vec<RepoPolicy>,
    /// #277: the Projects v2 boards with a permissions delta of their own, keyed by the label
    /// `relay.project.boards` resolves to (`orgs/acme/projects/3`). A board without a delta
    /// has no entry: it takes the anchor repository's effective permissions as before
    pub boards: Vec<BoardPolicy>,
    /// Permissions the project allows by default
    perms: HashSet<(Resource, Action)>,
    /// Permissions the project denies by default; these beat a repo's allow
    denies: HashSet<(Resource, Action)>,
    /// 0.2.0: the upstream domain a repo without a `host`, or a bare `Org/Repo`, refers to. Empty means there is only one upstream
    default_host: String,
    /// 0.3.0 (#158): how `refs/for/<base>` names the branch it creates
    pub branch: crate::config::BranchConfig,
    /// #366: the command sidecars' permissions (`notes:read`) the project grants, and denies.
    /// Strings, not `(Resource, Action)`: the resources are whatever the sidecars declare
    ext_allow: BTreeSet<String>,
    ext_deny: BTreeSet<String>,
    /// #849: each command sidecar's resources, keyed by the resource, valued by the sidecar: what
    /// a project-wide deny (`jira:read`) names, so it reaches that sidecar's targets
    ext_owner: BTreeMap<String, String>,
    /// #412: the command sidecars' targets. See [`ServiceTarget`]: nothing grants through them yet
    pub targets: Vec<ServiceTarget>,
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Denied {
    /// Repository is not part of the project
    RepoNotInProject {
        repo: String,
        project: String,
    },
    /// Write to a read-only repository
    RepoReadOnly {
        repo: String,
        project: String,
    },
    /// Base branch is not allowed
    BaseNotAllowed {
        branch: String,
    },
    HeadNotAllowed {
        branch: String,
    },
    /// #553: `pr merge` on a pull request whose base `bases` does not match
    MergeBaseNotAllowed {
        number: u64,
        base: String,
    },
    /// #553: `pr merge` on a pull request whose head did not come through the relay: outside
    /// `push`, or in another repository (`fork`)
    MergeHeadNotAllowed {
        number: u64,
        head: String,
        fork: bool,
    },
    /// Operation is not allowed by policy (denied by default)
    NotPermitted {
        resource: &'static str,
        action: &'static str,
    },
    /// #366: a command sidecar's permission the project does not grant
    CommandNotPermitted {
        permission: String,
    },
    /// #595: a command on a sidecar's target that the target does not grant, or a target the
    /// project does not have. `allowed` are the logical names that would grant it
    TargetNotPermitted {
        service: String,
        target: String,
        permission: String,
        allowed: Vec<String>,
        /// #849: the project-wide deny that took it off every target of the sidecar, when that
        /// is why
        project_deny: Option<String>,
    },
    /// Anything other than git-upload-pack / git-receive-pack
    UnsupportedCommand {
        cmdline: String,
    },
    /// Ref rejected by the namespace or branch restrictions
    RefNotAllowed {
        name: String,
        reason: &'static str,
    },
    /// 0.3.0 (#158): the branch this push would create is already upstream, and the project
    /// asked to be told rather than to have it updated
    BranchExists {
        name: String,
        branch: String,
    },
    /// #277: the operation is allowed in the project but not on this board
    BoardNotPermitted {
        board: String,
        resource: &'static str,
        action: &'static str,
    },
    /// Deletion is denied by default
    DeleteNotAllowed {
        name: String,
    },
    /// Moving a tag that the upstream already advertises. Denied by default, under the same
    /// authority as deleting one: delete-and-recreate and a forced update leave the same result
    TagUpdateNotAllowed {
        name: String,
    },
    /// 0.2.27 (#89): the pushed tag is not an annotated, signed tag object. Decided from the pack
    /// itself, so it is the one denial that arrives after the bytes have started flowing
    TagNotSigned {
        name: String,
        reason: String,
    },
    /// 0.2.29 (#59): a push to a branch carries a commit with no signature, under
    /// `signing: required`. Like `TagNotSigned`, decided from the pack after the bytes started
    /// flowing
    CommitNotSigned {
        name: String,
        sha: String,
        reason: String,
    },
    /// #289: the push would move a branch to a commit that does not descend from its current
    /// tip, and the repository does not allow that (`force_push: false`)
    ForcePushNotAllowed {
        name: String,
        reason: String,
    },
    /// Not a valid ref name
    InvalidRef {
        name: String,
        reason: &'static str,
    },
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Denied::RepoNotInProject { repo, project } => {
                write!(f, "repository {repo:?} is not in project {project:?}")
            }
            Denied::RepoReadOnly { repo, project } => {
                write!(f, "{repo} is read-only in project {project}")
            }
            Denied::BaseNotAllowed { branch } => {
                write!(f, "base branch {branch} is not allowed (repos[].bases)")
            }
            Denied::HeadNotAllowed { branch } => write!(
                f,
                "head {branch} is not allowed: a pull request has to come from a branch this project may push to (repos[].push, default sekimore/*), in this repository"
            ),
            Denied::MergeBaseNotAllowed { number, base } => write!(
                f,
                "merging #{number} is not allowed: its base branch {base} is not one this repository allows (repos[].bases)"
            ),
            Denied::MergeHeadNotAllowed { number, head, fork } => {
                let why = if *fork {
                    "is in another repository (a fork)"
                } else {
                    "is not a branch this project may push to (repos[].push, default sekimore/*)"
                };
                write!(
                    f,
                    "merging #{number} is not allowed: its head {head} {why}. The agent merges only pull requests it could have opened itself; to merge others, set merge_any_head: true for the repository"
                )
            }
            Denied::NotPermitted { resource, action } => {
                write!(f, "{resource}:{action} is not allowed by policy")
            }
            Denied::CommandNotPermitted { permission } => {
                write!(f, "{permission} is not allowed by policy")
            }
            Denied::TargetNotPermitted {
                service,
                target,
                permission,
                allowed: _,
                project_deny: Some(key),
            } => write!(
                f,
                "{permission} is denied on every {service} target by the project-wide deny {key} (relay.project.permissions.deny), so not on {target:?} either"
            ),
            Denied::TargetNotPermitted {
                service,
                target,
                permission,
                allowed,
                project_deny: None,
            } => {
                let known = if allowed.is_empty() {
                    "no target of this project grants it".to_string()
                } else {
                    format!("the targets that grant it: {}", allowed.join(", "))
                };
                write!(
                    f,
                    "{permission} is not allowed on the {service} target {target:?} (relay.project.permissions.{service}); {known}. `sgw-agent {service} targets` lists them"
                )
            }
            Denied::BoardNotPermitted {
                board,
                resource,
                action,
            } => write!(
                f,
                "{resource}:{action} is not allowed on project board {board} (relay.project.boards[].permissions)"
            ),
            Denied::UnsupportedCommand { cmdline } => write!(f, "unsupported command: {cmdline}"),
            Denied::RefNotAllowed { name, reason } => {
                write!(f, "push to {name} is not allowed: {reason}")
            }
            Denied::BranchExists { name, branch } => write!(
                f,
                "push to {name} is not allowed: branch {branch} already exists upstream (project.branch.on_exists is reject); push a different name, or update it directly"
            ),
            Denied::DeleteNotAllowed { name } => {
                write!(
                    f,
                    "deleting {name} is not allowed (relay.allow_delete is false)"
                )
            }
            Denied::TagUpdateNotAllowed { name } => {
                write!(
                    f,
                    "updating {name} is not allowed: the tag already exists upstream, and moving it makes a name people already have point at different code; cut a new version instead of moving a published one (deleting and recreating it is the same act, so both need repos[].delete / relay.project.delete)"
                )
            }
            Denied::TagNotSigned { name, reason } => {
                write!(
                    f,
                    "pushing {name} is not allowed: {reason}. A tag goes up as a signed tag object (`git tag -s`); to accept others, set signed_tags: false under relay.project (or per repo)"
                )
            }
            Denied::CommitNotSigned { name, sha, reason } => {
                write!(
                    f,
                    "pushing {name} is not allowed: commit {} {reason}. This project is signing: required, so every commit it receives has to carry one — where dev signs (commit.gpgsign true), sign it with `git commit -S --amend` (or rebase with `-S`) and push again — as a new branch (refs/for/<base>) if this one was pushed before, since that rewrites it; where it does not, the gateway offers no signing key and only the operator can fix that (relay.signing_key); to accept unsigned commits, set signing: optional under relay.project (or per repo)",
                    crate::git::receive_pack::short_sha(sha)
                )
            }
            Denied::ForcePushNotAllowed { name, reason } => write!(
                f,
                "pushing {name} is not allowed: {reason}. This repository refuses a push that does not fast-forward (force_push: false under relay.project, per upstream or per repo). Merge the branch's tip instead of rebasing, or push a new branch through refs/for/<base>"
            ),
            Denied::InvalidRef { name, reason } => write!(f, "invalid ref {name:?}: {reason}"),
        }
    }
}

impl std::error::Error for Denied {}

impl Denied {
    /// Short kind for the audit log.
    pub fn kind(&self) -> &'static str {
        match self {
            Denied::RepoNotInProject { .. } => "repo_not_in_project",
            Denied::RepoReadOnly { .. } => "repo_read_only",
            Denied::BaseNotAllowed { .. } => "base_not_allowed",
            Denied::HeadNotAllowed { .. } => "head_not_allowed",
            Denied::MergeBaseNotAllowed { .. } => "merge_base_not_allowed",
            Denied::MergeHeadNotAllowed { .. } => "merge_head_not_allowed",
            Denied::NotPermitted { .. } | Denied::CommandNotPermitted { .. } => "not_permitted",
            Denied::TargetNotPermitted { .. } => "target_not_permitted",
            Denied::BoardNotPermitted { .. } => "board_not_permitted",
            Denied::UnsupportedCommand { .. } => "unsupported_command",
            Denied::RefNotAllowed { .. } => "ref_not_allowed",
            Denied::BranchExists { .. } => "branch_exists",
            Denied::DeleteNotAllowed { .. } => "delete_not_allowed",
            Denied::TagUpdateNotAllowed { .. } => "tag_update_not_allowed",
            Denied::TagNotSigned { .. } => "tag_not_signed",
            Denied::CommitNotSigned { .. } => "commit_not_signed",
            Denied::ForcePushNotAllowed { .. } => "force_push_not_allowed",
            Denied::InvalidRef { .. } => "invalid_ref",
        }
    }
}

/// #366: **proof that a command sidecar's command passed the policy check.** Only
/// `Project::authorize_command` makes one; the call to the sidecar demands it.
#[derive(Debug, PartialEq)]
pub struct CommandAuthorized<'p> {
    permission: &'p str,
    project: &'p str,
    /// #595: the target the command was decided on; `None` for a command without one, decided
    /// on the project-wide keys
    target: Option<&'p ServiceTarget>,
    /// #903: what the target grants in effect ([`Project::target_grants`]: its allow, less its
    /// own deny and the project-wide one), sorted; empty without a target
    grants: Vec<String>,
}

impl<'p> CommandAuthorized<'p> {
    pub fn permission(&self) -> &'p str {
        self.permission
    }
    pub fn project(&self) -> &'p str {
        self.project
    }
    pub fn target(&self) -> Option<&'p ServiceTarget> {
        self.target
    }
    /// #903: the target's permissions in effect, for the sidecar to narrow what a command shows
    pub fn grants(&self) -> &[String] {
        &self.grants
    }
}

/// **Proof that an API operation passed the policy check.**
///
/// This lifetime-bound type can only be constructed by `Project::authorize`. Functions that call the
/// upstream API demand one, so a missing check is a compile error.
#[derive(Debug, PartialEq)]
pub struct Authorized<'p> {
    repo: &'p RepoPolicy,
    resource: Resource,
    action: Action,
    project: &'p str,
}

impl<'p> Authorized<'p> {
    pub fn repo(&self) -> &'p str {
        &self.repo.full_name
    }
    pub fn project(&self) -> &'p str {
        self.project
    }
    pub fn policy(&self) -> &'p RepoPolicy {
        self.repo
    }
    /// #328: what the grant handed to a forge relay carries
    pub(crate) fn resource(&self) -> Resource {
        self.resource
    }
    pub(crate) fn action(&self) -> Action {
        self.action
    }
    /// For the audit log: what exactly was allowed.
    pub fn permission(&self) -> (&'static str, &'static str) {
        (self.resource.as_str(), self.action.as_str())
    }
    /// Lets the upstream caller confirm it got the right kind of proof, stopping a programming mistake
    /// such as calling `pr:merge` with a `pr:create` proof at runtime.
    /// As `ensure`, for a write where the resource depends on what the number turned out to name.
    ///
    /// GitHub serves pull requests from the issues endpoints, so one number reaches either kind and
    /// the caller cannot know which before looking. `numbered_write_scope` does the looking and
    /// authorizes against the answer, so by the time this runs the proof already matches; what is
    /// relaxed here is only that the upstream method cannot tell which of the two it was handed.
    pub fn ensure_any(&self, allowed: &[(Resource, Action)]) -> Result<(), Denied> {
        if allowed
            .iter()
            .any(|(r, a)| self.resource == *r && self.action == *a)
        {
            return Ok(());
        }
        let (resource, action) = allowed[0];
        Err(Denied::NotPermitted {
            resource: resource.as_str(),
            action: action.as_str(),
        })
    }

    pub fn ensure(&self, resource: Resource, action: Action) -> Result<(), Denied> {
        if self.resource == resource && self.action == action {
            Ok(())
        } else {
            Err(Denied::NotPermitted {
                resource: resource.as_str(),
                action: action.as_str(),
            })
        }
    }
}

/// **Proof that a git operation passed the policy check.** Only `Project::authorize_git` can construct one.
#[derive(Debug, PartialEq)]
pub struct GitAuthorized<'p> {
    repo: &'p RepoPolicy,
    verb: GitVerb,
    project: &'p str,
}

impl<'p> GitAuthorized<'p> {
    pub fn repo(&self) -> &'p str {
        &self.repo.full_name
    }
    pub fn project(&self) -> &'p str {
        self.project
    }
    pub fn verb(&self) -> GitVerb {
        self.verb
    }
    pub fn policy(&self) -> &'p RepoPolicy {
        self.repo
    }
}

impl Project {
    pub fn new(name: impl Into<String>) -> Self {
        Project {
            name: name.into(),
            repos: Vec::new(),
            boards: Vec::new(),
            perms: HashSet::new(),
            denies: HashSet::new(),
            default_host: String::new(),
            branch: crate::config::BranchConfig::default(),
            ext_allow: BTreeSet::new(),
            ext_deny: BTreeSet::new(),
            ext_owner: BTreeMap::new(),
            targets: Vec::new(),
        }
    }

    /// 0.2.0: the domain of the default upstream. A repo with an empty `host` is treated as living there.
    pub fn set_default_host(&mut self, host: &str) {
        self.default_host = host.trim().to_ascii_lowercase();
    }
    /// A repo's effective host, falling back to the default upstream when empty.
    pub fn host_of<'a>(&'a self, repo: &'a RepoPolicy) -> &'a str {
        if repo.host.is_empty() {
            &self.default_host
        } else {
            &repo.host
        }
    }

    /// Builds a project from the config. A typo in a permission name is rejected here.
    pub fn try_new(
        name: impl Into<String>,
        repos: Vec<RepoPolicy>,
        permissions: &[String],
    ) -> Result<Self, String> {
        Self::try_new_rules(name, repos, permissions, &[])
    }

    /// Builds a project, validating the project-wide allow / deny and each repo's allow / deny delta.
    pub fn try_new_rules(
        name: impl Into<String>,
        repos: Vec<RepoPolicy>,
        allow: &[String],
        deny: &[String],
    ) -> Result<Self, String> {
        for r in &repos {
            for spec in r.allow.iter().chain(r.deny.iter()) {
                parse_permission(spec).map_err(|e| match &r.target {
                    Some(t) => format!("relay.project.permissions.github.{t}: {e}"),
                    None => format!("repo {}: {e}", r.full_name),
                })?;
            }
        }
        let mut p = Self::try_new_allow(name, repos, allow)?;
        for spec in deny {
            let (r, a) = parse_permission(spec)?;
            p.denies.insert((r, a));
        }
        Ok(p)
    }

    fn try_new_allow(
        name: impl Into<String>,
        repos: Vec<RepoPolicy>,
        permissions: &[String],
    ) -> Result<Self, String> {
        let mut p = Project::new(name);
        for r in &repos {
            if r.full_name.split('/').filter(|s| !s.is_empty()).count() != 2 {
                return Err(format!("repo {:?} must be Org/Repo", r.full_name));
            }
            let same: Vec<&RepoPolicy> = repos
                .iter()
                .filter(|o| {
                    o.full_name.eq_ignore_ascii_case(&r.full_name)
                        && o.host.eq_ignore_ascii_case(&r.host)
                })
                .collect();
            if same.len() > 1 {
                // #412: say where, when one of them is a target rather than a repos[] entry
                let targets: Vec<String> = same
                    .iter()
                    .filter_map(|o| o.target.as_deref())
                    .map(|t| format!("relay.project.permissions.github.{t}"))
                    .collect();
                return Err(format!(
                    "repo {:?} is listed more than once{}{}",
                    r.full_name,
                    if r.host.is_empty() {
                        String::new()
                    } else {
                        format!(" on {}", r.host)
                    },
                    if targets.is_empty() {
                        String::new()
                    } else {
                        format!(" (also as {})", targets.join(", "))
                    }
                ));
            }
        }
        p.repos = repos;
        for spec in permissions {
            let (r, a) = parse_permission(spec)?;
            p.perms.insert((r, a));
        }
        Ok(p)
    }

    pub fn with_repo(mut self, full_name: &str, mode: Mode, bases: &[&str]) -> Self {
        let mut rp = RepoPolicy::new(full_name, mode);
        rp.bases = bases.iter().map(|s| s.to_string()).collect();
        self.repos.push(rp);
        self
    }

    pub fn grant(mut self, spec: &str) -> Self {
        let (r, a) = parse_permission(spec).expect("invalid permission spec");
        self.perms.insert((r, a));
        self
    }

    /// Whether the project defaults allow this, ignoring any per-repo delta.
    pub fn is_granted(&self, resource: Resource, action: Action) -> bool {
        self.perms.contains(&(resource, action)) && !self.denies.contains(&(resource, action))
    }

    /// Effective permissions for a repo: (project allow ∪ repo allow) − (project deny ∪ repo deny). A deny wins.
    /// #412: a target (`inherit: false`) starts from its own allow alone.
    pub fn effective(&self, repo: &RepoPolicy) -> HashSet<(Resource, Action)> {
        let mut set = if repo.inherit {
            self.perms.clone()
        } else {
            HashSet::new()
        };
        for s in &repo.allow {
            if let Ok(k) = parse_permission(s) {
                set.insert(k);
            }
        }
        for k in &self.denies {
            set.remove(k);
        }
        for s in &repo.deny {
            if let Ok(k) = parse_permission(s) {
                set.remove(&k);
            }
        }
        set
    }

    /// The layers' set as "resource:action", before the repository's mode: what the tests of the
    /// layering compare. What a repository allows is [`Project::allowed_keys`].
    #[cfg(test)]
    pub(crate) fn effective_keys(&self, repo: &RepoPolicy) -> Vec<String> {
        keys(self.effective(repo).into_iter())
    }

    /// #497: what [`Project::authorize`] allows on this repository, as sorted "resource:action":
    /// the layers' set, each key put to the same decision a request is put to
    /// (`decide_on_repo`), so a read-only repository's writes are not in it.
    /// `sekimore-relay config` and `whoami` show this; the display and the decision cannot
    /// disagree. The `project:*` keys a board adds are shown per board.
    pub fn allowed_keys(&self, repo: &RepoPolicy) -> Vec<String> {
        keys(
            self.effective(repo)
                .into_iter()
                .filter(|&(r, a)| self.decide_on_repo(repo, r, a).is_ok()),
        )
    }

    /// Whether the permission is allowed anywhere, in the project defaults or on any repo. A coarse check that
    /// keeps the response uniform for repositories outside the project.
    fn granted_anywhere(&self, resource: Resource, action: Action) -> bool {
        // #412: the defaults reach only repos[] entries; with targets alone they reach nothing,
        // and a repository outside the project must still be refused as "not allowed"
        if self.is_granted(resource, action)
            && (self.repos.is_empty() || self.repos.iter().any(|r| r.inherit))
        {
            return true;
        }
        self.repos
            .iter()
            .any(|r| self.effective(r).contains(&(resource, action)))
            || self.some_board_adds(resource, action)
    }

    // ---- #277: the board layer ----

    /// #277: boards with a delta, validated: every key parses and is a `project:*` one.
    pub fn set_boards(&mut self, boards: Vec<BoardPolicy>) -> Result<(), String> {
        for b in &boards {
            for spec in b.allow.iter().chain(b.deny.iter()) {
                let (r, _) = parse_permission(spec)
                    .map_err(|e| format!("project board {}: {e}", b.label))?;
                if r != Resource::Project {
                    return Err(format!(
                        "project board {}: {spec:?} is not a project:* permission; a board's permissions can only add or take away project:read, project:add_item and project:update_item",
                        b.label
                    ));
                }
            }
        }
        self.boards = boards;
        Ok(())
    }

    /// For the tests: a board with a delta, the way `relay.project.boards[].permissions` gives one.
    pub fn with_board(mut self, label: &str, allow: &[&str], deny: &[&str]) -> Self {
        let mut boards = self.boards.clone();
        boards.push(BoardPolicy {
            label: label.to_string(),
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
        });
        self.set_boards(boards)
            .expect("invalid board permission spec");
        self
    }

    pub fn board_policy(&self, label: &str) -> Option<&BoardPolicy> {
        self.boards.iter().find(|b| b.label == label)
    }

    /// Whether any board's own `allow` adds this, short of a deny above it: the project's
    /// defaults saying no wins over a board saying yes.
    fn some_board_adds(&self, resource: Resource, action: Action) -> bool {
        resource == Resource::Project
            && !self.denies.contains(&(resource, action))
            && self.boards.iter().any(|b| {
                b.allow
                    .iter()
                    .any(|s| parse_permission(s) == Ok((resource, action)))
            })
    }

    /// Effective permissions on one board: the anchor repository's effective set, plus what the
    /// board allows, minus what any layer denies. A key the project or the repository denies is
    /// not added back by a board.
    pub fn effective_board(
        &self,
        repo: &RepoPolicy,
        board: Option<&BoardPolicy>,
    ) -> HashSet<(Resource, Action)> {
        let mut set = self.effective(repo);
        let Some(board) = board else {
            return set;
        };
        for s in &board.allow {
            if let Ok(k) = parse_permission(s) {
                if !self.denies.contains(&k)
                    && !repo.deny.iter().any(|d| parse_permission(d) == Ok(k))
                {
                    set.insert(k);
                }
            }
        }
        for s in &board.deny {
            if let Ok(k) = parse_permission(s) {
                set.remove(&k);
            }
        }
        set
    }

    /// #588: what a Projects call anchored on `repo` may do on the board `label`, as sorted
    /// "resource:action": each `project:*` key the layers give, put to both gates a request is
    /// put to — `decide_on_repo` (the anchor's mode with it, so a read-only anchor has none of
    /// the writes) and `decide_on_board`. `sekimore-relay config` and `whoami` show this against
    /// [`Project::anchor_name`]'s repository; the display and the decision cannot disagree.
    pub fn allowed_board_keys(&self, repo: &RepoPolicy, label: &str) -> Vec<String> {
        keys(
            self.effective_board(repo, self.board_policy(label))
                .into_iter()
                .filter(|&(r, a)| {
                    r == Resource::Project
                        && self.decide_on_repo(repo, r, a).is_ok()
                        && self.decide_on_board(repo, label, r, a)
                }),
        )
    }

    /// The second gate's decision alone: the board's own delta on the anchor's set.
    fn decide_on_board(
        &self,
        repo: &RepoPolicy,
        label: &str,
        resource: Resource,
        action: Action,
    ) -> bool {
        self.effective_board(repo, self.board_policy(label))
            .contains(&(resource, action))
    }

    /// The second gate of a Projects call: the proof came from `authorize` against the anchor
    /// repository, which counts a key any board adds; now the board is known, and its own delta
    /// decides. Only a `project:*` proof reaches this.
    pub fn authorize_board(&self, auth: &Authorized<'_>, label: &str) -> Result<(), Denied> {
        if self.decide_on_board(auth.repo, label, auth.resource, auth.action) {
            Ok(())
        } else {
            Err(Denied::BoardNotPermitted {
                board: label.to_string(),
                resource: auth.resource.as_str(),
                action: auth.action.as_str(),
            })
        }
    }

    /// The repository a Projects call is decided on: the one it names, else the project's first
    /// (Projects v2 is org-scoped, so a call may name none). The API's `project_scope` decides on
    /// it, and `config` / `whoami` show the board lines against it (#588).
    pub fn anchor_name<'a>(&'a self, named: &'a str) -> Option<&'a str> {
        if !named.is_empty() {
            return Some(named);
        }
        self.repos.first().map(|r| r.full_name.as_str())
    }

    /// Looks up a repository in the project. Anything else is denied - this is the only barrier that keeps
    /// requests from reaching outside the project.
    ///
    /// For the API path. `host/Org/Repo` narrows by host; a bare `Org/Repo` resolves to the single match, or,
    /// if the name exists on several upstreams, to the one on the default upstream (denied if there is none).
    /// 0.2.7: `repo:` qualifiers naming every repository in the project, for a search.
    ///
    /// A search is not scoped to one repository the way every other operation is, so the query is
    /// rewritten to name the project's repositories explicitly. That is what keeps a result from
    /// outside the project out of the answer; `filter_search_items` then drops anything that comes
    /// back anyway, because a caller can write their own `repo:` and GitHub would honour it.
    pub fn search_scope(&self) -> Vec<String> {
        self.repos
            .iter()
            .map(|r| format!("repo:{}", r.full_name))
            .collect()
    }

    /// Whether a search result belongs to this project. `full_name` is `Org/Repo` as the search
    /// API reports it.
    pub fn owns_repo(&self, full_name: &str) -> bool {
        self.repos
            .iter()
            .any(|r| r.full_name.eq_ignore_ascii_case(full_name))
    }

    pub fn find_repo(&self, path: &str) -> Result<&RepoPolicy, Denied> {
        let want = path.trim_start_matches('/').trim_end_matches(".git");
        let (host, name) = crate::config::split_repo_host(want);
        let denied = || Denied::RepoNotInProject {
            repo: want.to_string(),
            project: self.name.clone(),
        };
        if let Some(h) = host {
            return self
                .repos
                .iter()
                .find(|r| {
                    r.full_name.eq_ignore_ascii_case(name)
                        && self.host_of(r).eq_ignore_ascii_case(h)
                })
                .ok_or_else(denied);
        }
        let mut hits = self
            .repos
            .iter()
            .filter(|r| r.full_name.eq_ignore_ascii_case(name));
        let first = hits.next().ok_or_else(denied)?;
        if hits.next().is_none() {
            return Ok(first);
        }
        // the name exists on several upstreams: only the one on the default upstream can be named as a bare `Org/Repo`
        self.repos
            .iter()
            .find(|r| {
                r.full_name.eq_ignore_ascii_case(name)
                    && self.host_of(r).eq_ignore_ascii_case(&self.default_host)
            })
            .ok_or_else(denied)
    }

    /// For the SSH path (0.2.0). The listening port already fixes the upstream `host`, so only that upstream's
    /// repositories are searched. The `host/Org/Repo` form is not accepted, since the exec request carries only a path.
    pub fn find_repo_on(&self, host: &str, path: &str) -> Result<&RepoPolicy, Denied> {
        let want = path.trim_start_matches('/').trim_end_matches(".git");
        self.repos
            .iter()
            .find(|r| {
                r.full_name.eq_ignore_ascii_case(want) && self.host_of(r).eq_ignore_ascii_case(host)
            })
            .ok_or_else(|| Denied::RepoNotInProject {
                repo: want.to_string(),
                project: self.name.clone(),
            })
    }

    /// The only entry point for API operations: without going through here an `Authorized` cannot exist.
    ///
    /// Write actions are checked against read-only mode automatically.
    pub fn authorize(
        &self,
        repo: &str,
        resource: Resource,
        action: Action,
    ) -> Result<Authorized<'_>, Denied> {
        // 1. coarse default deny: even a repository outside the project fails first as "operation not allowed", leaking nothing
        if !self.granted_anywhere(resource, action) {
            return Err(Denied::NotPermitted {
                resource: resource.as_str(),
                action: action.as_str(),
            });
        }
        // 2. is the repository part of the project?
        let found = self.find_repo(repo)?;
        self.authorize_found(found, resource, action)
    }

    /// Steps 3 and 4 against a repo that has already been found; shared by `authorize` and `authorize_pr_for`.
    fn authorize_found<'p>(
        &'p self,
        found: &'p RepoPolicy,
        resource: Resource,
        action: Action,
    ) -> Result<Authorized<'p>, Denied> {
        self.decide_on_repo(found, resource, action)?;
        Ok(Authorized {
            repo: found,
            resource,
            action,
            project: &self.name,
        })
    }

    /// Steps 3 and 4, the decision alone: what [`Project::authorize_found`] grants on, and what
    /// [`Project::allowed_keys`] shows (#497).
    fn decide_on_repo(
        &self,
        found: &RepoPolicy,
        resource: Resource,
        action: Action,
    ) -> Result<(), Denied> {
        // 3. the repo's effective permissions (project defaults + repo allow − deny; a deny wins).
        //    #277: a Projects key that some board adds passes here, short of a deny by the
        //    project or this repository; `authorize_board` decides for the board actually named
        let added_by_a_board = self.some_board_adds(resource, action)
            && !found
                .deny
                .iter()
                .any(|d| parse_permission(d) == Ok((resource, action)));
        if !self.effective(found).contains(&(resource, action)) && !added_by_a_board {
            return Err(Denied::NotPermitted {
                resource: resource.as_str(),
                action: action.as_str(),
            });
        }
        // 4. a write action needs read-write
        if !found.mode.allows(action) {
            return Err(Denied::RepoReadOnly {
                repo: found.full_name.clone(),
                project: self.name.clone(),
            });
        }
        Ok(())
    }

    /// For operations such as creating a PR, where the base branch must be checked too.
    pub fn authorize_pr(&self, repo: &str, base: &str) -> Result<Authorized<'_>, Denied> {
        let auth = self.authorize(repo, Resource::Pr, Action::Create)?;
        if !auth.repo.allows_base(base) {
            return Err(Denied::BaseNotAllowed {
                branch: base.to_string(),
            });
        }
        Ok(auth)
    }

    /// `authorize_pr`, also checking where the pull request's head comes from.
    ///
    /// The git path does not need this: it rewrites `refs/for/<base>` into a `sekimore/*`
    /// branch itself, so the head is known. The API path takes `head` from the agent, and
    /// without a check it accepts `owner:branch` — a fork, holding code that never passed
    /// through the relay.
    pub fn authorize_pr_from(
        &self,
        repo: &str,
        head: &str,
        base: &str,
    ) -> Result<Authorized<'_>, Denied> {
        let auth = self.authorize_pr(repo, base)?;
        if !auth.repo.allows_head(head) {
            return Err(Denied::HeadNotAllowed {
                branch: head.to_string(),
            });
        }
        Ok(auth)
    }

    /// A PR-creation proof for a repo already resolved on the git path (`GitAuthorized`), so a same-named
    /// repo on another upstream cannot be mistaken for it (0.2.0).
    pub fn authorize_pr_for<'p>(
        &'p self,
        git: &GitAuthorized<'p>,
        base: &str,
    ) -> Result<Authorized<'p>, Denied> {
        if !self.granted_anywhere(Resource::Pr, Action::Create) {
            return Err(Denied::NotPermitted {
                resource: Resource::Pr.as_str(),
                action: Action::Create.as_str(),
            });
        }
        let auth = self.authorize_found(git.repo, Resource::Pr, Action::Create)?;
        if !auth.repo.allows_base(base) {
            return Err(Denied::BaseNotAllowed {
                branch: base.to_string(),
            });
        }
        Ok(auth)
    }

    /// The only entry point for the git path; receive-pack requires read-write.
    /// For a single upstream, as in tests. With several upstreams use `authorize_git_on`.
    pub fn authorize_git(
        &self,
        verb: GitVerb,
        repo_path: &str,
    ) -> Result<GitAuthorized<'_>, Denied> {
        let found = self.find_repo(repo_path)?;
        self.authorize_git_found(found, verb)
    }

    /// The git path (0.2.0): considers only repositories on the upstream `host` fixed by the listening port.
    /// An empty `host` does not distinguish upstreams, matching `authorize_git`.
    pub fn authorize_git_on(
        &self,
        host: &str,
        verb: GitVerb,
        repo_path: &str,
    ) -> Result<GitAuthorized<'_>, Denied> {
        let found = if host.is_empty() {
            self.find_repo(repo_path)?
        } else {
            self.find_repo_on(host, repo_path)?
        };
        self.authorize_git_found(found, verb)
    }

    fn authorize_git_found<'p>(
        &'p self,
        found: &'p RepoPolicy,
        verb: GitVerb,
    ) -> Result<GitAuthorized<'p>, Denied> {
        if verb.is_write() && !found.can_write() {
            return Err(Denied::RepoReadOnly {
                repo: found.full_name.clone(),
                project: self.name.clone(),
            });
        }
        Ok(GitAuthorized {
            repo: found,
            verb,
            project: &self.name,
        })
    }

    /// The project's default permissions (allow − deny). The gateway's own keys: a command
    /// sidecar's are `granted_commands`, since no repository has a say over them
    pub fn granted(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .perms
            .difference(&self.denies)
            .map(|(r, a)| format!("{}:{}", r.as_str(), a.as_str()))
            .collect();
        v.sort();
        v
    }
    /// The project's default denies.
    pub fn denied(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .denies
            .iter()
            .map(|(r, a)| format!("{}:{}", r.as_str(), a.as_str()))
            .collect();
        v.sort();
        v
    }

    /// #366: the command sidecars' permissions the project grants (allow − deny), and denies.
    pub fn granted_commands(&self) -> Vec<String> {
        self.ext_allow.difference(&self.ext_deny).cloned().collect()
    }
    pub fn denied_commands(&self) -> Vec<String> {
        self.ext_deny.iter().cloned().collect()
    }

    /// #366: the command sidecars' permissions from `relay.project.permissions`, already checked
    /// for shape by the config. With them, each command sidecar's resources and the sidecar that
    /// serves it (`config::command_resources`, #849): a deny names a resource, and without the
    /// owners it would reach no target, so the two are set in one call (#851).
    pub fn set_extensions(
        &mut self,
        allow: &[String],
        deny: &[String],
        owners: BTreeMap<String, String>,
    ) {
        self.ext_allow = allow.iter().cloned().collect();
        self.ext_deny = deny.iter().cloned().collect();
        self.ext_owner = owners;
    }

    /// #366: the only way to an [`CommandAuthorized`]. A command sidecar's permission is the
    /// project's alone — granted, and not denied.
    pub fn authorize_command(&self, permission: &str) -> Result<CommandAuthorized<'_>, Denied> {
        match self.ext_allow.get(permission) {
            Some(p) if !self.ext_deny.contains(permission) => Ok(CommandAuthorized {
                permission: p,
                project: &self.name,
                target: None,
                grants: Vec::new(),
            }),
            _ => Err(Denied::CommandNotPermitted {
                permission: permission.to_string(),
            }),
        }
    }

    /// #412: whether a command sidecar's target allows `permission` — named, listed in its allow,
    /// and not in its deny. The target's own say only: what a call is decided on is
    /// [`Self::target_grants`], which also takes the project-wide deny (#849).
    pub fn target_allows(&self, service: &str, name: &str, permission: &str) -> bool {
        self.targets.iter().any(|t| {
            t.service == service
                && t.name == name
                && t.allow.contains(permission)
                && !t.deny.contains(permission)
        })
    }

    /// #844: whether `target` grants `permission`: its allow has it, and neither its own deny nor
    /// the project-wide deny does. What [`Self::authorize_target_command`] decides on, and what
    /// `whoami` shows.
    pub fn target_grants(&self, target: &ServiceTarget, permission: &str) -> bool {
        target.allow.contains(permission)
            && !target.deny.contains(permission)
            && self.project_deny(&target.service, permission).is_none()
    }

    /// #849: the project-wide deny (`relay.project.permissions.deny`) that takes `permission` off
    /// every target of `service`, if one does. A target's `resource:action` is denied by that key
    /// itself; a word (`read`) by `<resource>:read` for any resource the sidecar serves — its
    /// name for a plugin instance (`jira-legacy:read`), the kind's for a built-in (`jira:read`).
    pub fn project_deny(&self, service: &str, permission: &str) -> Option<&str> {
        if permission.contains(':') {
            return self.ext_deny.get(permission).map(String::as_str);
        }
        self.ext_deny
            .iter()
            .find(|k| {
                k.split_once(':').is_some_and(|(r, a)| {
                    a == permission && self.ext_owner.get(r).is_some_and(|s| s == service)
                })
            })
            .map(String::as_str)
    }

    /// #595: the logical names of `service`'s targets on which a command needing `permission`
    /// is allowed ([`Self::authorize_target_command`]), in the order written.
    pub fn targets_allowing(&self, service: &str, permission: &str) -> Vec<String> {
        self.targets
            .iter()
            .filter(|t| t.service == service && self.target_grants(t, permission))
            .map(|t| t.name.clone())
            .collect()
    }

    /// #595: the only way to a [`CommandAuthorized`] for a command that declares a target.
    /// Decided on that one target: it allows the permission, does not deny it, and the
    /// project-wide keys do not deny it either. The project-wide allow is never consulted, so a
    /// grant there reaches no target, and a grant on one target reaches no other.
    pub fn authorize_target_command(
        &self,
        service: &str,
        target: &str,
        permission: &str,
    ) -> Result<CommandAuthorized<'_>, Denied> {
        let found = self
            .targets
            .iter()
            .find(|t| t.service == service && t.name == target);
        if let Some(t) = found {
            if let Some(p) = t.allow.get(permission) {
                if self.target_grants(t, permission) {
                    return Ok(CommandAuthorized {
                        permission: p,
                        project: &self.name,
                        target: Some(t),
                        grants: t
                            .allow
                            .iter()
                            .filter(|g| self.target_grants(t, g))
                            .cloned()
                            .collect(),
                    });
                }
            }
        }
        Err(Denied::TargetNotPermitted {
            service: service.to_string(),
            target: target.to_string(),
            permission: permission.to_string(),
            allowed: self.targets_allowing(service, permission),
            // said only where it is the reason: the target itself allows the permission
            project_deny: found
                .filter(|t| t.allow.contains(permission) && !t.deny.contains(permission))
                .and_then(|_| self.project_deny(service, permission))
                .map(str::to_string),
        })
    }
}

fn is_write(action: Action) -> bool {
    !matches!(action, Action::Read)
}

/// Sorted "resource:action" strings.
fn keys(set: impl Iterator<Item = (Resource, Action)>) -> Vec<String> {
    let mut v: Vec<String> = set
        .map(|(r, a)| format!("{}:{}", r.as_str(), a.as_str()))
        .collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case_a() -> Project {
        Project::new("case-a")
            .with_repo("LibOrg/awesome-lib", Mode::ReadWrite, &["main"])
            .with_repo("VendorOrg/reference-impl", Mode::ReadOnly, &[])
            .grant("pr:create")
            .grant("issue:create")
            .grant("project:read")
    }

    /// #844: what `whoami` shows of a target and what authorisation grants are one rule: the
    /// target's allow, less its own deny and the project-wide deny.
    #[test]
    fn a_target_grants_what_its_allow_has_less_every_deny() {
        let set = |keys: &[&str]| keys.iter().map(|k| k.to_string()).collect::<BTreeSet<_>>();
        let mut p = case_a();
        p.targets = vec![ServiceTarget {
            service: "notes".into(),
            name: "ops".into(),
            allow: set(&["read", "comment", "update"]),
            deny: set(&["update"]),
            settings: serde_json::Map::new(),
        }];
        p.set_extensions(
            &[],
            &["notes:comment".to_string()],
            BTreeMap::from([("notes".to_string(), "notes".to_string())]),
        );
        let t = p.targets[0].clone();
        for (permission, granted) in [
            ("read", true),
            ("comment", false),
            ("update", false),
            ("create", false),
        ] {
            assert_eq!(p.target_grants(&t, permission), granted, "{permission}");
            assert_eq!(
                p.authorize_target_command("notes", "ops", permission)
                    .is_ok(),
                granted,
                "{permission}"
            );
        }
    }

    #[test]
    fn authorized_path_carries_repo_and_project() {
        let p = case_a();
        let auth = p.authorize_pr("LibOrg/awesome-lib", "main").unwrap();
        assert_eq!(auth.repo(), "LibOrg/awesome-lib");
        assert_eq!(auth.project(), "case-a");
        assert_eq!(auth.permission(), ("pr", "create"));
        assert!(auth.ensure(Resource::Pr, Action::Create).is_ok());
        assert!(auth.ensure(Resource::Pr, Action::Merge).is_err());
    }

    /// 0.2.59: settling a review conversation is its own key. A project that grants `pr:comment`
    /// so the agent can answer a review note has not thereby let it declare the note settled.
    #[test]
    fn pr_resolve_is_its_own_key_and_not_implied_by_pr_comment() {
        assert_eq!(
            parse_permission("pr:resolve"),
            Ok((Resource::Pr, Action::Resolve))
        );
        assert_eq!(Action::Resolve.as_str(), "resolve");
        // round trip: the string the parser takes is the string as_str writes
        let (r, a) = parse_permission("pr:resolve").unwrap();
        assert_eq!(format!("{}:{}", r.as_str(), a.as_str()), "pr:resolve");
        // it belongs to pull requests only
        assert!(parse_permission("issue:resolve").is_err());

        let commenter = Project::new("commenter")
            .with_repo("LibOrg/awesome-lib", Mode::ReadWrite, &["main"])
            .grant("pr:comment");
        let auth = commenter
            .authorize("LibOrg/awesome-lib", Resource::Pr, Action::Comment)
            .unwrap();
        assert!(auth.ensure(Resource::Pr, Action::Comment).is_ok());
        assert!(
            auth.ensure(Resource::Pr, Action::Resolve).is_err(),
            "pr:comment must not carry pr:resolve"
        );
        assert!(commenter
            .authorize("LibOrg/awesome-lib", Resource::Pr, Action::Resolve)
            .is_err());

        let resolver = Project::new("resolver")
            .with_repo("LibOrg/awesome-lib", Mode::ReadWrite, &["main"])
            .grant("pr:resolve");
        assert!(resolver
            .authorize("LibOrg/awesome-lib", Resource::Pr, Action::Resolve)
            .is_ok());
    }

    #[test]
    fn out_of_project_repo_is_denied() {
        let p = case_a();
        assert_eq!(
            p.authorize("Attacker/evil", Resource::Issue, Action::Create),
            Err(Denied::RepoNotInProject {
                repo: "Attacker/evil".into(),
                project: "case-a".into()
            })
        );
        // another repository in the same org is denied too
        assert!(p
            .authorize("LibOrg/other", Resource::Issue, Action::Create)
            .is_err());
    }

    #[test]
    fn find_repo_same_org_other_repo_denied() {
        let p = case_a();
        assert!(p.find_repo("LibOrg/other-lib").is_err());
        assert!(p.find_repo("Attacker/evil-repo").is_err());
        assert!(p.find_repo("liborg/AWESOME-LIB.git").is_ok());
    }

    #[test]
    fn repos_with_the_same_name_on_two_upstreams_are_told_apart_by_host() {
        let mut lib = RepoPolicy::new("LibOrg/awesome-lib", Mode::ReadWrite);
        lib.host = "github.com".into();
        let mut ghe = RepoPolicy::new("LibOrg/awesome-lib", Mode::ReadOnly);
        ghe.host = "ghe.example.com".into();
        let mut only_ghe = RepoPolicy::new("Corp/internal", Mode::ReadWrite);
        only_ghe.host = "ghe.example.com".into();
        let mut p = Project::try_new(
            "case-m",
            vec![lib, ghe, only_ghe],
            &["pr:create".to_string()],
        )
        .unwrap();
        p.set_default_host("github.com");
        // a duplicate (host, name) pair is rejected
        let mut dup = RepoPolicy::new("LibOrg/awesome-lib", Mode::ReadOnly);
        dup.host = "github.com".into();
        let mut dup2 = RepoPolicy::new("LibOrg/awesome-lib", Mode::ReadOnly);
        dup2.host = "github.com".into();
        assert!(Project::try_new("d", vec![dup, dup2], &[]).is_err());

        // API: without a host it is the default upstream, with one it is that upstream
        assert_eq!(
            p.find_repo("LibOrg/awesome-lib").unwrap().host,
            "github.com"
        );
        assert_eq!(
            p.find_repo("ghe.example.com/LibOrg/awesome-lib")
                .unwrap()
                .host,
            "ghe.example.com"
        );
        assert_eq!(
            p.find_repo("Corp/internal").unwrap().host,
            "ghe.example.com"
        );
        assert!(p.find_repo("github.com/Corp/internal").is_err());
        assert!(p.find_repo("other.example.com/LibOrg/awesome-lib").is_err());
        // SSH: narrowed to the upstream the connection came in on; only the GHES side is read-only
        assert!(p
            .authorize_git_on(
                "ghe.example.com",
                GitVerb::ReceivePack,
                "LibOrg/awesome-lib.git"
            )
            .is_err());
        assert!(p
            .authorize_git_on("github.com", GitVerb::ReceivePack, "LibOrg/awesome-lib.git")
            .is_ok());
        assert!(matches!(
            p.authorize_git_on("github.com", GitVerb::UploadPack, "Corp/internal"),
            Err(Denied::RepoNotInProject { .. })
        ));
        // an empty host does not distinguish upstreams, for compatibility with single-upstream tests
        assert!(p
            .authorize_git_on("", GitVerb::UploadPack, "Corp/internal")
            .is_ok());
        // a PR proof derived from a GitAuthorized points at the same repo
        let g = p
            .authorize_git_on("ghe.example.com", GitVerb::UploadPack, "LibOrg/awesome-lib")
            .unwrap();
        // read-only, so creating a PR is denied; the read-write repo on github.com is not picked up by mistake
        assert!(matches!(
            p.authorize_pr_for(&g, "main"),
            Err(Denied::RepoReadOnly { .. })
        ));
        let g = p
            .authorize_git_on("github.com", GitVerb::UploadPack, "LibOrg/awesome-lib")
            .unwrap();
        assert_eq!(
            p.authorize_pr_for(&g, "main").unwrap().policy().host,
            "github.com"
        );
    }

    #[test]
    fn repo_suffix_and_slash_are_normalized() {
        let p = case_a();
        for input in [
            "LibOrg/awesome-lib",
            "LibOrg/awesome-lib.git",
            "/LibOrg/awesome-lib.git",
        ] {
            assert!(
                p.authorize(input, Resource::Pr, Action::Create).is_ok(),
                "{input}"
            );
        }
    }

    /// #497: what `config`, `whoami` and the Web UI show for a repository is what `authorize`
    /// allows there, key for key: on read-only and read-write repositories, with the project's
    /// and the repository's allow and deny lists.
    #[test]
    fn the_shown_keys_are_what_authorize_allows() {
        let v = |s: &[&str]| s.iter().map(|k| k.to_string()).collect::<Vec<_>>();
        let repo = |name: &str, mode: Mode, allow: &[&str], deny: &[&str]| {
            let mut r = RepoPolicy::new(name, mode);
            r.allow = v(allow);
            r.deny = v(deny);
            r
        };
        let p = Project::try_new_rules(
            "shown",
            vec![
                repo("Org/App", Mode::ReadWrite, &[], &[]),
                repo(
                    "Org/Tool",
                    Mode::ReadWrite,
                    &["pr:merge", "ci:read"],
                    &["issue:comment"],
                ),
                repo("Vendor/Lib", Mode::ReadOnly, &[], &[]),
                // a write the repository itself allows is refused by its mode all the same
                repo(
                    "Vendor/Ref",
                    Mode::ReadOnly,
                    &["pr:merge", "release:read"],
                    &["pr:read"],
                ),
                repo(
                    "Vendor/Bare",
                    Mode::ReadOnly,
                    &[],
                    &["issue:read", "issue:create"],
                ),
            ],
            &v(&[
                "pr:create",
                "pr:read",
                "issue:create",
                "issue:comment",
                "issue:read",
            ]),
            &v(&["ci:dispatch"]),
        )
        .unwrap();
        for r in &p.repos {
            let allowed: Vec<String> = all_permission_keys()
                .into_iter()
                .filter(|k| {
                    let (res, act) = parse_permission(k).unwrap();
                    p.authorize(&r.full_name, res, act).is_ok()
                })
                .collect();
            assert_eq!(p.allowed_keys(r), allowed, "{}", r.full_name);
        }
        let shown = |name: &str| p.allowed_keys(p.find_repo(name).unwrap());
        assert_eq!(shown("Vendor/Lib"), ["issue:read", "pr:read"]);
        assert_eq!(shown("Vendor/Ref"), ["issue:read", "release:read"]);
        assert_eq!(shown("Vendor/Bare"), ["pr:read"]);
        assert_eq!(
            shown("Org/Tool"),
            [
                "ci:read",
                "issue:create",
                "issue:read",
                "pr:create",
                "pr:merge",
                "pr:read"
            ]
        );
    }

    #[test]
    fn read_only_repo_blocks_writes_but_allows_reads() {
        let p = case_a();
        assert_eq!(
            p.authorize("VendorOrg/reference-impl", Resource::Pr, Action::Create),
            Err(Denied::RepoReadOnly {
                repo: "VendorOrg/reference-impl".into(),
                project: "case-a".into()
            })
        );
        // read goes through, since project:read is granted
        assert!(p
            .authorize("VendorOrg/reference-impl", Resource::Project, Action::Read)
            .is_ok());
    }

    #[test]
    fn default_deny() {
        let p = case_a();
        // pr:comment is not granted
        assert_eq!(
            p.authorize("LibOrg/awesome-lib", Resource::Pr, Action::Comment),
            Err(Denied::NotPermitted {
                resource: "pr",
                action: "comment"
            })
        );
        // the order matters too: the permission check runs first, so even a repository outside the
        // project fails as "operation not allowed", leaking nothing
        assert_eq!(
            p.authorize("Attacker/evil", Resource::Pr, Action::Merge),
            Err(Denied::NotPermitted {
                resource: "pr",
                action: "merge"
            })
        );
    }

    #[test]
    fn disallowed_base_is_denied() {
        let p = case_a();
        assert_eq!(
            p.authorize_pr("LibOrg/awesome-lib", "production"),
            Err(Denied::BaseNotAllowed {
                branch: "production".into()
            })
        );
    }

    #[test]
    fn allows_base_empty_means_all() {
        let mut r = RepoPolicy::new("Org/Repo", Mode::ReadWrite);
        assert!(r.allows_base("anything"));
        r.bases = vec!["main".into(), "develop".into()];
        assert!(r.allows_base("main"));
        assert!(!r.allows_base("production"));
    }

    /// #549: an entry of `bases` is a glob, matched as `push` and `tags` are. The neighbours just
    /// outside the pattern are the cases that matter.
    #[test]
    fn allows_base_takes_a_glob() {
        let mut r = RepoPolicy::new("Org/Repo", Mode::ReadWrite);
        r.bases = vec!["main".into(), "feat/*".into()];
        assert!(r.allows_base("main"));
        assert!(r.allows_base("feat/login"));
        // `*` crosses `/`, as it does for `push`: `feat/*` takes the whole tree under feat/
        assert!(r.allows_base("feat/x/y"));
        // `feat/` with an empty tail matches the glob, but it is not a branch name git accepts,
        // so `refs/for/feat/` never reaches this check (see receive_pack's tests)
        assert!(r.allows_base("feat/"));
        // the pattern text itself matches too; a branch cannot carry `*`, so nothing can name it
        assert!(r.allows_base("feat/*"));
        for outside in [
            "feat",
            "feature/x",
            "xfeat/x",
            "Feat/x",
            "FEAT/x",
            "Main",
            "mainline",
            "develop",
            "",
        ] {
            assert!(!r.allows_base(outside), "{outside:?} must not match");
        }
        r.bases = vec!["release-?".into()];
        assert!(r.allows_base("release-1"));
        assert!(!r.allows_base("release-10"));
        assert!(!r.allows_base("release-"));
    }

    /// #549: `*` alone allows every base, as an empty list does. The two still differ in
    /// whether `refs/pr/<branch>` is available — that rule reads "is the list empty", not
    /// "does it match everything" (receive_pack).
    #[test]
    fn a_lone_star_in_bases_allows_every_base() {
        let mut r = RepoPolicy::new("Org/Repo", Mode::ReadWrite);
        r.bases = vec!["*".into()];
        for b in ["main", "feat/x/y", "-x", "a"] {
            assert!(r.allows_base(b), "{b:?}");
        }
    }

    /// #549: git forbids `*` and `?` in a ref name, so an entry written before globs existed
    /// cannot contain either, and `glob_match` on such an entry is plain equality. Every
    /// configuration written before #549 therefore keeps its meaning.
    #[test]
    fn a_bases_entry_without_wildcards_means_exactly_that_branch() {
        let names = [
            "main",
            "develop",
            "release/1.2",
            "feat/x/y",
            "v1.0",
            "a-b_c",
            "-x",
            "x+y",
            "ブランチ",
        ];
        for entry in names {
            assert!(
                crate::pktline::validate_ref_name(&format!("refs/heads/{entry}")).is_ok(),
                "{entry:?} is a branch name"
            );
            let mut r = RepoPolicy::new("Org/Repo", Mode::ReadWrite);
            r.bases = vec![entry.to_string()];
            for branch in
                names
                    .iter()
                    .copied()
                    .chain(["Main", "main/x", "xmain", "mai", "release/1x2"])
            {
                assert_eq!(
                    r.allows_base(branch),
                    entry == branch,
                    "entry {entry:?} vs branch {branch:?}"
                );
            }
        }
        for wild in ["*", "?"] {
            assert!(
                crate::pktline::validate_ref_name(&format!("refs/heads/a{wild}")).is_err(),
                "git refuses {wild} in a branch name"
            );
        }
    }

    /// #549: a glob in `bases` reaches `authorize_pr`, and with it `pr create`, `pr update --base`
    /// and `refs/for/<base>`. It does not loosen the head: that is still `push`.
    #[test]
    fn authorize_pr_from_takes_a_base_glob_but_not_a_head_outside_push() {
        let mut p = Project::new("case-a")
            .with_repo("Org/App", Mode::ReadWrite, &["main", "feat/*"])
            .grant("pr:create");
        assert!(p.authorize_pr("Org/App", "feat/login").is_ok());
        assert_eq!(
            p.authorize_pr("Org/App", "feature/login").unwrap_err(),
            Denied::BaseNotAllowed {
                branch: "feature/login".into()
            }
        );
        assert!(p
            .authorize_pr_from("Org/App", "sekimore/x", "feat/login")
            .is_ok());
        // a head in the base's own namespace is not thereby allowed
        assert_eq!(
            p.authorize_pr_from("Org/App", "feat/other", "feat/login")
                .unwrap_err(),
            Denied::HeadNotAllowed {
                branch: "feat/other".into()
            }
        );
        // and a glob in bases is no push permission
        assert!(!p.repos[0].allows_push("feat/login"));
        p.repos[0].bases = vec![];
        assert!(p.authorize_pr("Org/App", "anything").is_ok());
    }

    /// #553: a merge takes the base rule of `pr create`, and the head rule unless the repository
    /// opts out. The cases sit just outside each boundary.
    #[test]
    fn allows_merge_checks_the_base_and_the_head_the_agent_could_have_opened() {
        let mut r = RepoPolicy::new("Org/App", Mode::ReadWrite);
        r.bases = vec!["main".into(), "feat/*".into()];
        assert_eq!(r.allows_merge(1, "main", "sekimore/x", "Org/App"), Ok(()));
        assert_eq!(
            r.allows_merge(1, "feat/a/b", "sekimore/x", "Org/App"),
            Ok(())
        );
        // the repository's own name in another case is still the repository
        assert_eq!(r.allows_merge(1, "main", "sekimore/x", "org/app"), Ok(()));
        for base in ["mainline", "feat", "release/main"] {
            assert_eq!(
                r.allows_merge(7, base, "sekimore/x", "Org/App"),
                Err(Denied::MergeBaseNotAllowed {
                    number: 7,
                    base: base.into()
                }),
                "{base}"
            );
        }
        // a head outside push, and the base's own namespace is no push permission
        for head in ["feature/x", "feat/x", "sekimorex"] {
            assert_eq!(
                r.allows_merge(7, "main", head, "Org/App"),
                Err(Denied::MergeHeadNotAllowed {
                    number: 7,
                    head: head.into(),
                    fork: false
                }),
                "{head}"
            );
        }
        // a fork, even with a branch name push allows; a name sharing a prefix; a deleted fork
        for (repo, shown) in [
            ("attacker/App", "attacker:sekimore/x"),
            ("Org/App-fork", "Org:sekimore/x"),
            ("Org/Ap", "Org:sekimore/x"),
            ("", "?:sekimore/x"),
        ] {
            assert_eq!(
                r.allows_merge(7, "main", "sekimore/x", repo),
                Err(Denied::MergeHeadNotAllowed {
                    number: 7,
                    head: shown.into(),
                    fork: true
                }),
                "{repo:?}"
            );
        }
        // the opt-out lifts the head rule and nothing else
        r.merge_any_head = true;
        assert_eq!(r.allows_merge(1, "main", "feature/x", "Org/App"), Ok(()));
        assert_eq!(
            r.allows_merge(1, "main", "dependabot/x", "attacker/App"),
            Ok(())
        );
        assert!(r
            .allows_merge(1, "production", "sekimore/x", "Org/App")
            .is_err());
        // empty bases allow every base
        r.bases.clear();
        r.merge_any_head = false;
        assert_eq!(
            r.allows_merge(1, "anything", "sekimore/x", "Org/App"),
            Ok(())
        );
    }

    #[test]
    fn push_glob_default_sekimore_namespace() {
        let r = RepoPolicy::new("Org/Repo", Mode::ReadWrite);
        assert!(r.allows_push("sekimore/main-abc1234"));
        assert!(r.allows_push("sekimore/release/v1-abc1234"));
        assert!(!r.allows_push("main"));
        assert!(!r.allows_push("sekimore"));
        assert!(!r.allows_push("feature/sekimore/x"));
        assert!(glob_match("release/*", "release/v1"));
        assert!(glob_match("v?", "v1"));
        assert!(!glob_match("v?", "v10"));
        assert!(glob_match("main", "main"));
    }

    #[test]
    fn authorize_git_receive_pack_requires_read_write() {
        let p = case_a();
        let a = p
            .authorize_git(GitVerb::UploadPack, "VendorOrg/reference-impl.git")
            .unwrap();
        assert_eq!(a.repo(), "VendorOrg/reference-impl");
        assert_eq!(a.verb(), GitVerb::UploadPack);
        assert!(matches!(
            p.authorize_git(GitVerb::ReceivePack, "VendorOrg/reference-impl.git"),
            Err(Denied::RepoReadOnly { .. })
        ));
        assert!(matches!(
            p.authorize_git(GitVerb::UploadPack, "Attacker/evil.git"),
            Err(Denied::RepoNotInProject { .. })
        ));
        assert!(p
            .authorize_git(GitVerb::ReceivePack, "/LibOrg/awesome-lib.git")
            .is_ok());
    }

    #[test]
    fn per_repo_allow_and_deny_with_deny_winning() {
        let mut lib = RepoPolicy::new("Org/Lib", Mode::ReadWrite);
        lib.allow = vec!["pr:merge".into(), "issue:label".into()];
        lib.deny = vec!["ci:read".into()];
        let app = RepoPolicy::new("Org/App", Mode::ReadWrite);
        let p = Project::try_new_rules(
            "case-a",
            vec![app, lib],
            &["pr:create".into(), "pr:read".into(), "ci:read".into()],
            &["issue:label".into()],
        )
        .unwrap();
        // project defaults
        assert_eq!(p.granted(), vec!["ci:read", "pr:create", "pr:read"]);
        assert_eq!(p.denied(), vec!["issue:label"]);
        // App: the defaults apply
        assert!(p.authorize("Org/App", Resource::Pr, Action::Create).is_ok());
        assert!(p.authorize("Org/App", Resource::Ci, Action::Read).is_ok());
        assert!(p.authorize("Org/App", Resource::Pr, Action::Merge).is_err());
        // Lib: allow adds pr:merge, the repo deny removes ci:read, and the project deny on issue:label cannot be overridden by an allow
        assert!(p.authorize("Org/Lib", Resource::Pr, Action::Merge).is_ok());
        assert!(matches!(
            p.authorize("Org/Lib", Resource::Ci, Action::Read),
            Err(Denied::NotPermitted { .. })
        ));
        assert!(matches!(
            p.authorize("Org/Lib", Resource::Issue, Action::Label),
            Err(Denied::NotPermitted { .. })
        ));
        assert_eq!(
            p.effective_keys(&p.repos[1]),
            vec!["pr:create", "pr:merge", "pr:read"]
        );
        // repo outside the project: RepoNotInProject if the operation is allowed somewhere, NotPermitted if it is allowed nowhere (leaking nothing)
        assert!(matches!(
            p.authorize("Other/Repo", Resource::Pr, Action::Merge),
            Err(Denied::RepoNotInProject { .. })
        ));
        assert!(matches!(
            p.authorize("Other/Repo", Resource::Pr, Action::Close),
            Err(Denied::NotPermitted { .. })
        ));
        // typos in a repo's allow / deny are rejected at startup too
        let mut bad = RepoPolicy::new("Org/Bad", Mode::ReadOnly);
        bad.allow = vec!["pr:delete".into()];
        assert!(Project::try_new_rules("x", vec![bad], &[], &[]).is_err());
    }

    #[test]
    fn tags_glob_per_repo() {
        let mut r = RepoPolicy::new("Org/App", Mode::ReadWrite);
        assert!(!r.allows_tag("v1.0.0")); // denied by default
        r.tags = vec!["v*".into(), "release-?".into()];
        assert!(r.allows_tag("v1.0.0") && r.allows_tag("release-1"));
        assert!(!r.allows_tag("release-10") && !r.allows_tag("nightly"));
        r.tags = vec!["*".into()];
        assert!(r.allows_tag("anything"));
    }

    /// 0.2.7: a search is the one operation not addressed to a repository, so the scoping has to
    /// come from the query and from filtering what comes back.
    #[test]
    fn search_is_scoped_to_the_projects_repositories() {
        let p = Project::try_new(
            "case-a",
            vec![
                RepoPolicy::new("Org/App", Mode::ReadWrite),
                RepoPolicy::new("Org/Lib", Mode::ReadOnly),
            ],
            &["search:read".to_string()],
        )
        .unwrap();
        assert_eq!(p.search_scope(), vec!["repo:Org/App", "repo:Org/Lib"]);
        assert!(p.owns_repo("Org/App"));
        // GitHub is case-insensitive about owner and name, so the filter has to be too
        assert!(p.owns_repo("org/app"));
        assert!(!p.owns_repo("Other/Secret"));
        assert!(!p.owns_repo("Org/AppExtra"));
        assert!(!p.owns_repo(""));

        // A project with no repositories can search nothing, rather than searching everything
        let empty = Project::try_new("empty", vec![], &["search:read".to_string()]).unwrap();
        assert!(empty.search_scope().is_empty());
        assert!(!empty.owns_repo("Org/App"));
    }

    #[test]
    fn invalid_permission_specs_are_rejected() {
        assert!(parse_permission("pr:create").is_ok());
        // combinations the Go version accepted because its keys were plain strings
        assert!(parse_permission("pr:delete").is_err());
        assert!(parse_permission("workflow:run").is_err());
        assert!(parse_permission("repo:merge").is_err()); // combination does not exist
        assert!(parse_permission("prcreate").is_err());
        assert!(Project::try_new("x", vec![], &["pr:delete".to_string()]).is_err());
        assert!(Project::try_new("x", vec![RepoPolicy::new("nope", Mode::ReadOnly)], &[]).is_err());
        // pr:read (0.1.3) + ci:read (0.1.5) + release:create / release:read (0.2.6)
        // + pr:request_review, issue:read, search:read (0.2.7)
        // + release:publish, ci:rerun (0.2.9)
        // + pr:label, pr:assign (0.2.15: a number reaches either kind, so labelling a pull
        //   request needs a permission of its own rather than borrowing issue:label)
        // + issue:update (0.2.15: an issue body is the change instruction, so correcting one is
        //   separate from opening one)
        // + security:read, security:dismiss (0.2.28: Dependabot alerts; hiding one is not
        //   reading one)
        // + ci:dispatch (0.2.33 #168: starting a workflow that has never run can deploy, which
        //   re-running something that already happened here cannot)
        // + pr:comment_update, pr:comment_delete, issue:comment_update, issue:comment_delete
        //   (#172: posting is not the authority to rewrite or remove)
        // + pr:resolve (0.2.59: settling someone else's review note is not answering it)
        // + pr:check, issue:check (#345: ticking a box is far less than rewriting a body)
        // + pr:milestone, issue:milestone (#652: planning a release is not editing a body)
        assert_eq!(all_permission_keys().len(), 38);
        assert!(parse_permission("issue:check").is_ok() && parse_permission("pr:check").is_ok());
        assert!(parse_permission("project:check").is_err());
        // dismissing is not a kind of reading, and reading is not a kind of dismissing
        assert!(parse_permission("security:close").is_err());
        assert!(parse_permission("pr:dismiss").is_err());
        for k in [
            "security:read",
            "security:dismiss",
            "pr:request_review",
            "issue:read",
            "search:read",
            "release:publish",
            "ci:rerun",
            "pr:label",
            "pr:assign",
            "issue:update",
            "pr:resolve",
        ] {
            assert!(all_permission_keys().contains(&k.to_string()), "{k}");
        }
        assert!(all_permission_keys().contains(&"release:create".to_string()));
    }

    // ---- #277: the board layer ----

    fn boards() -> Project {
        Project::new("boards")
            .with_repo("LibOrg/awesome-lib", Mode::ReadWrite, &["main"])
            .grant("project:read")
            .with_board("users/tester/projects/2", &[], &["project:read"])
            .with_board("users/tester/projects/3", &["project:update_item"], &[])
    }

    /// #588: a Projects call naming no repository is decided on the first one; on a read-only
    /// one the board keys shown have none of the writes, as the decision has none.
    #[test]
    fn the_board_keys_shown_are_decided_on_the_anchor_with_its_mode() {
        let p = Project::new("ro-first")
            .with_repo("VendorOrg/docs", Mode::ReadOnly, &[])
            .with_repo("LibOrg/awesome-lib", Mode::ReadWrite, &["main"])
            .grant("project:read")
            .grant("project:add_item")
            .with_board("users/tester/projects/3", &["project:update_item"], &[]);
        assert_eq!(p.anchor_name(""), Some("VendorOrg/docs"));
        assert_eq!(
            p.anchor_name("LibOrg/awesome-lib"),
            Some("LibOrg/awesome-lib")
        );
        assert_eq!(Project::new("empty").anchor_name(""), None);
        let docs = p.find_repo("VendorOrg/docs").unwrap();
        let lib = p.find_repo("LibOrg/awesome-lib").unwrap();
        assert_eq!(
            p.allowed_board_keys(docs, "users/tester/projects/3"),
            vec!["project:read"]
        );
        assert_eq!(
            p.allowed_board_keys(lib, "users/tester/projects/3"),
            vec!["project:add_item", "project:read", "project:update_item"]
        );
        for (repo, label) in [
            (docs, "users/tester/projects/3"),
            (lib, "users/tester/projects/9"),
        ] {
            for k in all_permission_keys()
                .iter()
                .filter(|k| k.starts_with("project:"))
            {
                let (r, a) = parse_permission(k).unwrap();
                let decided = p
                    .authorize(&repo.full_name, r, a)
                    .is_ok_and(|auth| p.authorize_board(&auth, label).is_ok());
                assert_eq!(
                    p.allowed_board_keys(repo, label).contains(k),
                    decided,
                    "{} {label} {k}",
                    repo.full_name
                );
            }
        }
    }

    #[test]
    fn a_board_allow_passes_the_repo_gate_and_only_that_board_takes_it() {
        let p = boards();
        // phase 1: the repo does not grant update_item, a board does, so the proof is issued
        let auth = p
            .authorize("LibOrg/awesome-lib", Resource::Project, Action::UpdateItem)
            .expect("a key some board adds passes the anchor");
        // phase 2: the board named decides. The *other* declared board, not a foreign one
        assert_eq!(p.authorize_board(&auth, "users/tester/projects/3"), Ok(()));
        let denied = p
            .authorize_board(&auth, "users/tester/projects/2")
            .unwrap_err();
        assert_eq!(
            denied,
            Denied::BoardNotPermitted {
                board: "users/tester/projects/2".into(),
                resource: "project",
                action: "update_item",
            }
        );
        assert!(
            denied.to_string().contains("users/tester/projects/2"),
            "{denied}"
        );
        // a board with no delta at all takes the repo's effective set, which lacks it
        assert!(p.authorize_board(&auth, "users/tester/projects/9").is_err());
    }

    #[test]
    fn a_board_deny_beats_the_project_wide_allow() {
        let p = boards();
        let auth = p
            .authorize("LibOrg/awesome-lib", Resource::Project, Action::Read)
            .unwrap();
        assert!(p.authorize_board(&auth, "users/tester/projects/3").is_ok());
        assert!(matches!(
            p.authorize_board(&auth, "users/tester/projects/2"),
            Err(Denied::BoardNotPermitted { .. })
        ));
        assert_eq!(
            p.allowed_board_keys(&p.repos[0], "users/tester/projects/2"),
            Vec::<String>::new()
        );
        assert_eq!(
            p.allowed_board_keys(&p.repos[0], "users/tester/projects/3"),
            vec!["project:read", "project:update_item"]
        );
    }

    #[test]
    fn a_deny_above_the_board_is_not_added_back_by_the_board() {
        // the project denies it: the board's allow changes nothing, at either gate
        let p = Project::try_new_rules(
            "x",
            vec![RepoPolicy::new("LibOrg/awesome-lib", Mode::ReadWrite)],
            &["project:read".into()],
            &["project:add_item".into()],
        )
        .unwrap()
        .with_board("users/tester/projects/3", &["project:add_item"], &[]);
        assert!(matches!(
            p.authorize("LibOrg/awesome-lib", Resource::Project, Action::AddItem),
            Err(Denied::NotPermitted { .. })
        ));
        // the anchor repository denies it: same
        let mut repo = RepoPolicy::new("LibOrg/awesome-lib", Mode::ReadWrite);
        repo.deny = vec!["project:add_item".into()];
        let p = Project::try_new_rules("x", vec![repo], &["project:read".into()], &[])
            .unwrap()
            .with_board("users/tester/projects/3", &["project:add_item"], &[]);
        assert!(matches!(
            p.authorize("LibOrg/awesome-lib", Resource::Project, Action::AddItem),
            Err(Denied::NotPermitted { .. })
        ));
    }

    #[test]
    fn a_board_cannot_widen_anything_but_project_keys() {
        let mut p = Project::new("x").with_repo("LibOrg/awesome-lib", Mode::ReadWrite, &[]);
        let err = p
            .set_boards(vec![BoardPolicy {
                label: "users/tester/projects/3".into(),
                allow: vec!["pr:merge".into()],
                deny: vec![],
            }])
            .unwrap_err();
        assert!(
            err.contains("users/tester/projects/3") && err.contains("pr:merge"),
            "{err}"
        );
        assert!(p.boards.is_empty(), "nothing is kept from a refused set");
        let err = p
            .set_boards(vec![BoardPolicy {
                label: "users/tester/projects/3".into(),
                allow: vec![],
                deny: vec!["project:delete".into()],
            }])
            .unwrap_err();
        assert!(
            err.contains("users/tester/projects/3") && err.contains("delete"),
            "{err}"
        );
        // and a permission the project never granted anywhere stays refused at the first gate,
        // before any board is looked at
        assert!(matches!(
            p.authorize("LibOrg/awesome-lib", Resource::Pr, Action::Merge),
            Err(Denied::NotPermitted { .. })
        ));
    }
}

#[cfg(test)]
mod glob_tests {
    use super::glob_match;

    #[test]
    fn it_matches_the_patterns_the_config_actually_uses() {
        assert!(glob_match("sekimore/*", "sekimore/topic"));
        assert!(glob_match("sekimore/*", "sekimore/main-abcdef1"));
        // `*` crosses `/` on purpose: sekimore/<base>-<sha> can contain one.
        assert!(glob_match("sekimore/*", "sekimore/release/v1-abcdef1"));
        assert!(!glob_match("sekimore/*", "main"));
        assert!(!glob_match("sekimore/*", "other/topic"));
        assert!(glob_match("v*", "v0.2.13"));
        assert!(glob_match("v*.*.*", "v0.2.13"));
        assert!(!glob_match("v*", "0.2.13"));
    }

    #[test]
    fn the_edges_behave() {
        assert!(glob_match("", ""));
        assert!(!glob_match("", "x"));
        assert!(glob_match("*", ""));
        assert!(glob_match("***", "anything"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*x", "x"));
        assert!(glob_match("x*", "x"));
        assert!(!glob_match("a*b", "ab_"));
        assert!(glob_match("a*b", "a_b"));
    }

    /// The recursive form took exponential time here. The text is a ref name, which the agent
    /// chooses, so this has to stay linear whatever the operator wrote as a pattern.
    #[test]
    fn a_pattern_with_many_stars_does_not_blow_up() {
        let pattern = "*a".repeat(12) + "Z";
        let text = "a".repeat(200);
        let t = std::time::Instant::now();
        assert!(!glob_match(&pattern, &text));
        assert!(t.elapsed().as_millis() < 100, "{:?}", t.elapsed());
    }
}
