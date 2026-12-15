//! The clap command tree: every subcommand, its flags and their help keys.
//!
//! Split from the dispatch so that the shape of the CLI can be read in one place. Help text is
//! looked up at runtime from `relay/locales/*.json` via `crate::i18n::t`, so clap doc comments are
//! not used — they would be baked in at compile time.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::i18n::t;

/// Declares a subcommand group together with the endpoint each variant posts to.
///
/// The drift this exists to stop: a variant's name, its flags and its endpoint path used to live
/// in two files, so adding an endpoint meant editing both and nothing caught you when you edited
/// one. Here the path is written on the same line as the variant, and `path()` is generated from
/// that single place — the dispatch asks for it rather than repeating the literal.
///
/// `macro_rules!` rather than a proc-macro or a table of trait objects: clap's derive needs the
/// variants as real syntax, so every attribute (`long`, `default_value`, the runtime `help = t(..)`
/// lookup) stays written exactly as clap documents it, and `--help` is unchanged.
///
/// Two forms, because the root of the tree is not like its leaves:
///   `endpoints!`      every variant has an endpoint; `path()` returns `&'static str`.
///   `endpoints_root!` some variants only group others; `path()` returns `Option<&'static str>`
///                     and a grouping variant is written `Name(_)`.
macro_rules! endpoints {
    (
        $vis:vis enum $name:ident {
            $(
                $variant:ident ( $path:literal ) = $about:expr => {
                    $( $( #[$fmeta:meta] )* $field:ident : $ty:ty ),* $(,)?
                }
            ),* $(,)?
        }
    ) => {
        #[derive(Subcommand, Debug)]
        $vis enum $name {
            $(
                #[command(about = $about)]
                $variant { $( $( #[$fmeta] )* $field : $ty ),* },
            )*
        }

        impl $name {
            /// The relay endpoint this subcommand posts to.
            pub fn path(&self) -> &'static str {
                match self {
                    $( $name::$variant { .. } => $path, )*
                }
            }
        }
    };
}

macro_rules! endpoints_root {
    (
        $vis:vis enum $name:ident {
            $(
                $variant:ident ( $path:tt ) = $about:expr => {
                    $( $( #[$fmeta:meta] )* $field:ident : $ty:ty ),* $(,)?
                }
            ),* $(,)?
        }
    ) => {
        #[derive(Subcommand, Debug)]
        $vis enum $name {
            $(
                #[command(about = $about)]
                $variant { $( $( #[$fmeta] )* $field : $ty ),* },
            )*
        }

        impl $name {
            /// The endpoint this subcommand posts to, or `None` when it only groups others.
            pub fn path(&self) -> Option<&'static str> {
                match self {
                    $( $name::$variant { .. } => endpoints_root!(@path $path), )*
                }
            }
        }
    };
    (@path _) => { None };
    (@path $p:literal) => { Some($p) };
}

endpoints_root! {
    pub enum AgentCmd {
        Whoami("/whoami") = t("agent.whoami") => {},
        Guide(_) = t("agent.guide") => {
            #[arg(long, help = t("agent.guide.lang"))]
            lang: Option<String>,
        },
        Pr(_) = t("agent.pr") => {
            #[command(subcommand)]
            cmd: PrCmd,
        },
        Issue(_) = t("agent.issue") => {
            #[command(subcommand)]
            cmd: IssueCmd,
        },
        Ci(_) = t("agent.ci") => {
            #[command(subcommand)]
            cmd: CiCmd,
        },
        Project(_) = t("agent.project") => {
            #[command(subcommand)]
            cmd: ProjectCmd,
        },
        Release(_) = t("agent.release") => {
            #[command(subcommand)]
            cmd: ReleaseCmd,
        },
        Repo(_) = t("agent.repo") => {
            #[command(subcommand)]
            cmd: RepoCmd,
        },
        Security(_) = t("agent.security") => {
            #[command(subcommand)]
            cmd: SecurityCmd,
        },
        Milestone(_) = t("agent.milestone") => {
            #[command(subcommand)]
            cmd: MilestoneCmd,
        },
        Search("/search/issues") = t("agent.search") => {
            #[arg(help = t("agent.search.query"))]
            query: String,
            #[arg(long, default_value_t = 20, help = t("agent.search.limit"))]
            limit: u32,
            #[arg(long, help = t("agent.search.json"))]
            json: bool,
            #[command(flatten)]
            pages: Box<Pages>,
        },
    }
}

/// #827: `--after` / `--all`, on every listing that comes back a page at a time.
#[derive(Args, Debug, Default)]
pub struct Pages {
    #[arg(long, help = t("agent.page.after"), conflicts_with = "all")]
    pub after: Option<String>,
    #[arg(long, help = t("agent.page.all"))]
    pub all: bool,
}

/// #652: the filters `pr list` shares with `issue list` (which keeps its own `--labels` and
/// `--assignee`, declared before these were).
#[derive(Args, Debug, Default)]
pub struct ListFilters {
    #[arg(long, help = t("agent.pr.list.labels"))]
    pub labels: Option<String>,
    #[arg(long, help = t("agent.pr.list.assignee"))]
    pub assignee: Option<String>,
    #[arg(long, help = t("agent.list.milestone"))]
    pub milestone: Option<String>,
    #[arg(long, help = t("agent.list.author"))]
    pub author: Option<String>,
    #[arg(long, help = t("agent.list.since"))]
    pub since: Option<String>,
    #[arg(long, value_parser = ["updated"], help = t("agent.list.sort"))]
    pub sort: Option<String>,
}

/// #652: what `project list` and `project summary` narrow a board by. Any of them reads the
/// whole board (`--all`) and narrows it here.
#[derive(Args, Debug, Default)]
pub struct BoardFlags {
    #[arg(long, help = t("agent.board.status"))]
    pub status: Option<String>,
    #[arg(long, help = t("agent.board.field"))]
    pub field: Vec<String>,
    #[arg(long, help = t("agent.board.iteration"))]
    pub iteration: Option<String>,
    #[arg(long, help = t("agent.board.assignee"))]
    pub assignee: Option<String>,
    #[arg(long, help = t("agent.list.milestone"))]
    pub milestone: Option<String>,
    #[arg(long, help = t("agent.board.labels"))]
    pub labels: Option<String>,
    #[arg(long, help = t("agent.board.repository"))]
    pub repository: Option<String>,
    #[arg(long, help = t("agent.board.state"))]
    pub state: Option<String>,
    #[arg(long = "type", help = t("agent.board.type"))]
    pub kind: Option<String>,
    #[arg(long, help = t("agent.board.since"))]
    pub since: Option<String>,
    /// #890: archived items only
    #[arg(long, help = t("agent.board.archived"), conflicts_with = "include_archived")]
    pub archived: bool,
    /// #890: archived items and the items on the board
    #[arg(long, help = t("agent.board.include_archived"))]
    pub include_archived: bool,
}

/// #652: `issue milestone` / `pr milestone`: a milestone by title, or `--clear`.
#[derive(Args, Debug, Default)]
pub struct MilestoneSet {
    #[arg(long, help = t("agent.number"))]
    pub number: u64,
    #[arg(long, help = t("agent.milestone.title"), required_unless_present = "clear", conflicts_with = "clear")]
    pub milestone: Option<String>,
    #[arg(long, help = t("agent.milestone.clear"))]
    pub clear: bool,
}

#[derive(Args, Debug, Default)]
pub struct Number {
    #[arg(long, help = t("agent.number"))]
    pub number: u64,
}

endpoints! {
    pub enum PrCmd {
        Create("/pr/create") = t("agent.pr.create") => {
            #[arg(long, help = t("agent.pr.create.head"))]
            head: String,
            #[arg(long, help = t("agent.pr.create.base"))]
            base: String,
            #[arg(long, help = t("agent.pr.create.title"))]
            title: String,
            #[arg(long, default_value = "", help = t("agent.pr.create.body"))]
            body: String,
            #[arg(long, help = t("agent.pr.create.draft"))]
            draft: bool,
        },
        Comment("/pr/comment") = t("agent.pr.comment") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.body"))]
            body: String,
        },
        Draft("/pr/draft") = t("agent.pr.draft") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
        },
        Ready("/pr/draft") = t("agent.pr.ready") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
        },
        CommentEdit("/pr/comment-edit") = t("agent.pr.comment_edit") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "comment-id", help = t("agent.comment_id"))]
            comment_id: u64,
            #[arg(long, help = t("agent.body"))]
            body: String,
            #[arg(long, help = t("agent.comment_inline"))]
            inline: bool,
        },
        CommentDelete("/pr/comment-delete") = t("agent.pr.comment_delete") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "comment-id", help = t("agent.comment_id"))]
            comment_id: u64,
            #[arg(long, help = t("agent.comment_inline"))]
            inline: bool,
        },
        Reply("/pr/reply") = t("agent.pr.reply") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "comment-id", help = t("agent.pr.reply.comment_id"))]
            comment_id: u64,
            #[arg(long, help = t("agent.body"))]
            body: String,
        },
        Review("/pr/review") = t("agent.pr.review") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, default_value = "COMMENT", help = t("agent.pr.review.event"))]
            event: String,
            #[arg(long, default_value = "", help = t("agent.body"))]
            body: String,
            #[arg(long = "comment", value_name = "PATH:LINE:BODY", help = t("agent.pr.review.comment"))]
            comment: Vec<String>,
            #[arg(long = "comments-file", default_value = "", help = t("agent.pr.review.comments_file"))]
            comments_file: String,
        },
        Tasks("/pr/tasks") = t("agent.pr.tasks") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "comment-id", help = t("agent.task.comment_id"))]
            comment_id: Option<u64>,
            #[arg(long, help = t("agent.comment_inline"))]
            inline: bool,
        },
        Check("/pr/check") = t("agent.pr.check") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "comment-id", help = t("agent.task.comment_id"))]
            comment_id: Option<u64>,
            #[arg(long, help = t("agent.comment_inline"))]
            inline: bool,
            #[arg(long = "match", help = t("agent.task.match"))]
            task_match: Option<String>,
            #[arg(long, help = t("agent.task.under"))]
            under: Option<String>,
            #[arg(long, help = t("agent.task.parent"))]
            parent: Option<String>,
            #[arg(long, help = t("agent.task.id"))]
            id: Option<String>,
            #[arg(long, help = t("agent.task.uncheck"))]
            uncheck: bool,
        },
        Resolve("/pr/resolve") = t("agent.pr.resolve") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "thread-id", help = t("agent.pr.thread_id"))]
            thread_id: String,
        },
        Unresolve("/pr/resolve") = t("agent.pr.unresolve") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "thread-id", help = t("agent.pr.thread_id"))]
            thread_id: String,
        },
        Merge("/pr/merge") = t("agent.pr.merge") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.pr.merge.method"))]
            method: Option<String>,
            #[arg(long, help = t("agent.pr.merge.title"))]
            title: Option<String>,
            #[arg(long, help = t("agent.pr.merge.message"))]
            message: Option<String>,
            #[arg(long, help = t("agent.pr.merge.delete_branch"))]
            delete_branch: bool,
        },
        Close("/pr/close") = t("agent.pr.close") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
        },
        Reopen("/pr/reopen") = t("agent.pr.reopen") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
        },
        Update("/pr/update") = t("agent.pr.update") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.pr.update.title"))]
            title: Option<String>,
            #[arg(long, help = t("agent.pr.update.body"))]
            body: Option<String>,
            #[arg(long, help = t("agent.pr.update.base"))]
            base: Option<String>,
        },
        RequestReview("/pr/request-review") = t("agent.pr.request_review") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.pr.reviewers"))]
            reviewers: Option<String>,
            #[arg(long, help = t("agent.pr.team_reviewers"))]
            teams: Option<String>,
        },
        Status("/pr/status") = t("agent.pr.status") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.pr.status.json"))]
            json: bool,
        },
        View("/pr/view") = t("agent.pr.view") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.json"))]
            json: bool,
        },
        Comments("/pr/comments") = t("agent.pr.comments") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, default_value_t = 30, help = t("agent.comments.limit"))]
            limit: u32,
            #[arg(long, conflicts_with = "limit", value_parser = clap::value_parser!(u32).range(1..), help = t("agent.comments.last"))]
            last: Option<u32>,
            #[arg(long, conflicts_with = "last", help = t("agent.comments.offset"))]
            offset: Option<u32>,
            #[arg(long, help = t("agent.json"))]
            json: bool,
        },
        Files("/pr/files") = t("agent.pr.files") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.json"))]
            json: bool,
            #[arg(long, help = t("agent.page.after"))]
            after: Option<String>,
        },
        Diff("/pr/diff") = t("agent.pr.diff") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.diff.path"))]
            path: Option<String>,
            #[arg(long, default_value_t = 400, help = t("agent.diff.window"))]
            window: u64,
            #[arg(long, help = t("agent.diff.before"))]
            before: Option<u64>,
            #[arg(long, help = t("agent.json"))]
            json: bool,
        },
        List("/pr/list") = t("agent.pr.list") => {
            #[arg(long, default_value = "open", help = t("agent.list.state"))]
            state: String,
            #[arg(long, help = t("agent.pr.list.base"))]
            base: Option<String>,
            #[arg(long, default_value_t = 20, help = t("agent.list.limit"))]
            limit: u32,
            #[arg(long, help = t("agent.json"))]
            json: bool,
            #[command(flatten)]
            filters: Box<ListFilters>,
            #[arg(long, help = t("agent.pr.list.review_requested"))]
            review_requested: Option<String>,
            #[arg(long, help = t("agent.pr.list.draft"), conflicts_with = "no_draft")]
            draft: bool,
            #[arg(long, help = t("agent.pr.list.no_draft"))]
            no_draft: bool,
            #[command(flatten)]
            pages: Box<Pages>,
        },
        Milestone("/issue/milestone") = t("agent.pr.milestone") => {
            #[command(flatten)]
            set: MilestoneSet,
        },
    }
}

endpoints! {
    pub enum SecurityCmd {
        Alerts("/security/alerts") = t("agent.security.alerts") => {
            #[arg(long, default_value = "open", help = t("agent.security.alerts.state"))]
            state: String,
            #[arg(long, help = t("agent.json"))]
            json: bool,
            #[command(flatten)]
            pages: Pages,
        },
        View("/security/alert") = t("agent.security.view") => {
            #[arg(long, help = t("agent.security.number"))]
            number: u64,
            #[arg(long, help = t("agent.json"))]
            json: bool,
        },
        Dismiss("/security/dismiss") = t("agent.security.dismiss") => {
            #[arg(long, help = t("agent.security.number"))]
            number: u64,
            #[arg(long, help = t("agent.security.dismiss.reason"))]
            reason: String,
            #[arg(long, help = t("agent.security.dismiss.comment"))]
            comment: Option<String>,
        },
        Reopen("/security/reopen") = t("agent.security.reopen") => {
            #[arg(long, help = t("agent.security.number"))]
            number: u64,
        },
    }
}

endpoints! {
    pub enum CiCmd {
        Runs("/ci/runs") = t("agent.ci.runs") => {
            #[arg(long = "ref", help = t("agent.ci.runs.ref"))]
            git_ref: String,
        },
        Jobs("/ci/jobs") = t("agent.ci.jobs") => {
            #[arg(long, help = t("agent.number"))]
            number: Option<u64>,
            #[arg(long, help = t("agent.ci.run_id"))]
            run_id: Option<u64>,
        },
        Rerun("/ci/rerun") = t("agent.ci.rerun") => {
            #[arg(long, help = t("agent.ci.run_id"))]
            run_id: u64,
            #[arg(long, help = t("agent.ci.rerun.all"))]
            all: bool,
        },
        Dispatch("/ci/dispatch") = t("agent.ci.dispatch") => {
            #[arg(long, help = t("agent.ci.dispatch.workflow"))]
            workflow: String,
            #[arg(long = "ref", help = t("agent.ci.dispatch.ref"))]
            git_ref: String,
            #[arg(long = "input", value_name = "KEY=VALUE", help = t("agent.ci.dispatch.input"))]
            input: Vec<String>,
        },
        Cancel("/ci/cancel") = t("agent.ci.cancel") => {
            #[arg(long, help = t("agent.ci.run_id"))]
            run_id: u64,
        },
        Log("/ci/log") = t("agent.ci.log") => {
            #[arg(long, help = t("agent.ci.log.number"))]
            number: Option<u64>,
            #[arg(long, help = t("agent.ci.log.run_id"))]
            run_id: Option<u64>,
            #[arg(long, help = t("agent.ci.log.job_id"))]
            job_id: Option<u64>,
            #[arg(long, default_value = "200", help = t("agent.ci.log.window"))]
            window: u64,
            #[arg(long, help = t("agent.ci.log.before"))]
            before: Option<u64>,
            #[arg(long, help = t("agent.ci.log.json"))]
            json: bool,
        },
    }
}

endpoints_root! {
    pub enum IssueCmd {
        Create("/issue/create") = t("agent.issue.create") => {
            #[arg(long, help = t("agent.issue.title"))]
            title: String,
            #[arg(long, default_value = "", help = t("agent.body"))]
            body: String,
            #[arg(long, help = t("agent.issue.labels"))]
            labels: Option<String>,
            #[arg(long, help = t("agent.issue.create.parent"))]
            parent: Option<String>,
        },
        Sub(_) = t("agent.issue.sub") => {
            #[command(subcommand)]
            cmd: SubCmd,
        },
        Comment("/issue/comment") = t("agent.issue.comment") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.body"))]
            body: String,
        },
        Tasks("/issue/tasks") = t("agent.issue.tasks") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "comment-id", help = t("agent.task.comment_id"))]
            comment_id: Option<u64>,
        },
        Check("/issue/check") = t("agent.issue.check") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "comment-id", help = t("agent.task.comment_id"))]
            comment_id: Option<u64>,
            #[arg(long = "match", help = t("agent.task.match"))]
            task_match: Option<String>,
            #[arg(long, help = t("agent.task.under"))]
            under: Option<String>,
            #[arg(long, help = t("agent.task.parent"))]
            parent: Option<String>,
            #[arg(long, help = t("agent.task.id"))]
            id: Option<String>,
            #[arg(long, help = t("agent.task.uncheck"))]
            uncheck: bool,
        },
        CommentEdit("/issue/comment-edit") = t("agent.issue.comment_edit") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "comment-id", help = t("agent.comment_id"))]
            comment_id: u64,
            #[arg(long, help = t("agent.body"))]
            body: String,
        },
        CommentDelete("/issue/comment-delete") = t("agent.issue.comment_delete") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long = "comment-id", help = t("agent.comment_id"))]
            comment_id: u64,
        },
        Update("/issue/update") = t("agent.issue.update") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.issue.update.title"))]
            title: Option<String>,
            #[arg(long, help = t("agent.body"))]
            body: Option<String>,
        },
        Close("/issue/close") = t("agent.issue.close") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
        },
        Reopen("/issue/reopen") = t("agent.issue.reopen") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
        },
        Label("/issue/label") = t("agent.issue.label") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.issue.labels"))]
            labels: String,
        },
        Unlabel("/issue/unlabel") = t("agent.issue.unlabel") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.issue.unlabel.labels"))]
            labels: String,
        },
        Assign("/issue/assign") = t("agent.issue.assign") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.issue.assignees"))]
            assignees: String,
        },
        Unassign("/issue/unassign") = t("agent.issue.unassign") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.issue.unassign.assignees"))]
            assignees: String,
        },
        View("/issue/view") = t("agent.issue.view") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, help = t("agent.json"))]
            json: bool,
        },
        Comments("/issue/comments") = t("agent.issue.comments") => {
            #[arg(long, help = t("agent.number"))]
            number: u64,
            #[arg(long, default_value_t = 30, help = t("agent.comments.limit"))]
            limit: u32,
            #[arg(long, conflicts_with = "limit", value_parser = clap::value_parser!(u32).range(1..), help = t("agent.comments.last"))]
            last: Option<u32>,
            #[arg(long, conflicts_with = "last", help = t("agent.comments.offset"))]
            offset: Option<u32>,
            #[arg(long, help = t("agent.json"))]
            json: bool,
        },
        List("/issue/list") = t("agent.issue.list") => {
            #[arg(long, default_value = "open", help = t("agent.list.state"))]
            state: String,
            #[arg(long, help = t("agent.issue.list.labels"))]
            labels: Option<String>,
            #[arg(long, help = t("agent.issue.list.assignee"))]
            assignee: Option<String>,
            #[arg(long, default_value_t = 20, help = t("agent.list.limit"))]
            limit: u32,
            #[arg(long, help = t("agent.json"))]
            json: bool,
            #[arg(long, help = t("agent.list.milestone"))]
            milestone: Option<String>,
            #[arg(long, help = t("agent.list.author"))]
            author: Option<String>,
            #[arg(long, help = t("agent.list.since"))]
            since: Option<String>,
            #[arg(long, value_parser = ["updated"], help = t("agent.list.sort"))]
            sort: Option<String>,
            #[command(flatten)]
            pages: Box<Pages>,
        },
        Milestone("/issue/milestone") = t("agent.issue.milestone") => {
            #[command(flatten)]
            set: MilestoneSet,
        },
    }
}

endpoints! {
    pub enum SubCmd {
        Add("/issue/sub/add") = t("agent.issue.sub.add") => {
            #[arg(long, help = t("agent.issue.sub.parent"))]
            number: u64,
            #[arg(long = "sub", required = true, value_delimiter = ',', help = t("agent.issue.sub.sub"))]
            sub: Vec<String>,
        },
        Remove("/issue/sub/remove") = t("agent.issue.sub.remove") => {
            #[arg(long, help = t("agent.issue.sub.parent"))]
            number: u64,
            #[arg(long = "sub", required = true, value_delimiter = ',', help = t("agent.issue.sub.sub"))]
            sub: Vec<String>,
        },
        List("/issue/sub/list") = t("agent.issue.sub.list") => {
            #[arg(long, help = t("agent.issue.sub.parent"))]
            number: u64,
            #[arg(long, help = t("agent.json"))]
            json: bool,
        },
    }
}

endpoints! {
    pub enum ReleaseCmd {
        Create("/release/create") = t("agent.release.create") => {
            #[arg(long, help = t("agent.release.tag"))]
            tag: String,
            #[arg(long, help = t("agent.release.title"))]
            title: Option<String>,
            #[arg(long, help = t("agent.release.notes"))]
            notes: Option<String>,
            #[arg(long, help = t("agent.release.notes_file"))]
            notes_file: Option<PathBuf>,
            #[arg(long, help = t("agent.release.generate_notes"))]
            generate_notes: bool,
            #[arg(long, help = t("agent.release.draft"))]
            draft: bool,
            #[arg(long, help = t("agent.release.prerelease"))]
            prerelease: bool,
        },
        Edit("/release/edit") = t("agent.release.edit") => {
            #[arg(long, help = t("agent.release.tag"))]
            tag: String,
            #[arg(long, help = t("agent.release.title"))]
            title: Option<String>,
            #[arg(long, help = t("agent.release.notes"))]
            notes: Option<String>,
            #[arg(long, help = t("agent.release.notes_file"))]
            notes_file: Option<PathBuf>,
            #[arg(long, help = t("agent.release.edit.draft"))]
            draft: Option<bool>,
            #[arg(long, help = t("agent.release.edit.prerelease"))]
            prerelease: Option<bool>,
        },
        View("/release/view") = t("agent.release.view") => {
            #[arg(long, help = t("agent.release.tag"))]
            tag: String,
        },
        List("/release/list") = t("agent.release.list") => {
            #[arg(long, default_value_t = 20, help = t("agent.release.limit"))]
            limit: u32,
            #[command(flatten)]
            pages: Pages,
        },
    }
}

endpoints! {
    pub enum MilestoneCmd {
        List("/milestone/list") = t("agent.milestone.list") => {
            #[arg(long, default_value = "open", help = t("agent.list.state"))]
            state: String,
            #[arg(long, default_value_t = 30, help = t("agent.list.limit"))]
            limit: u32,
            #[arg(long, help = t("agent.json"))]
            json: bool,
            #[command(flatten)]
            pages: Pages,
        },
    }
}

endpoints! {
    pub enum RepoCmd {
        Vocabulary("/repo/vocabulary") = t("agent.repo.vocabulary") => {},
    }
}

endpoints! {
    pub enum ProjectCmd {
        AddItem("/project/add-item") = t("agent.project.add_item") => {
            #[arg(long, help = t("agent.project.board"))]
            board: Option<u32>,
            #[arg(long, help = t("agent.project.project_id"))]
            project_id: Option<String>,
            #[arg(long, help = t("agent.project.content_id"))]
            content_id: String,
        },
        UpdateItem("/project/update-item") = t("agent.project.update_item") => {
            #[arg(long, help = t("agent.project.board"))]
            board: Option<u32>,
            #[arg(long, help = t("agent.project.project_id"))]
            project_id: Option<String>,
            #[arg(long, help = t("agent.project.item_id"))]
            item_id: String,
            #[arg(long, help = t("agent.project.field_id"))]
            field_id: String,
            #[arg(long, help = t("agent.project.update_item.value"))]
            value: String,
        },
        Archive("/project/archive") = t("agent.project.archive") => {
            #[arg(long, help = t("agent.project.board"))]
            board: Option<u32>,
            #[arg(long, help = t("agent.project.project_id"))]
            project_id: Option<String>,
            #[arg(long, help = t("agent.project.item_id"))]
            item_id: String,
        },
        Unarchive("/project/unarchive") = t("agent.project.unarchive") => {
            #[arg(long, help = t("agent.project.board"))]
            board: Option<u32>,
            #[arg(long, help = t("agent.project.project_id"))]
            project_id: Option<String>,
            #[arg(long, help = t("agent.project.item_id"))]
            item_id: String,
        },
        List("/project/list") = t("agent.project.list") => {
            #[arg(long, help = t("agent.project.board"))]
            board: Option<u32>,
            #[arg(long, help = t("agent.project.project_id"))]
            project_id: Option<String>,
            #[arg(long, default_value_t = 20, help = t("agent.project.list.first"))]
            first: u32,
            #[arg(long, help = t("agent.project.list.after"))]
            after: Option<String>,
            #[arg(long, help = t("agent.project.list.all"), conflicts_with = "first")]
            all: bool,
            #[command(flatten)]
            filters: Box<BoardFlags>,
            #[arg(long, value_parser = ["updated"], help = t("agent.board.sort"))]
            sort: Option<String>,
            #[arg(long, help = t("agent.project.list.json"))]
            json: bool,
        },
        Summary("/project/list") = t("agent.project.summary") => {
            #[arg(long, help = t("agent.project.board"))]
            board: Option<u32>,
            #[arg(long, help = t("agent.project.project_id"))]
            project_id: Option<String>,
            #[arg(long, default_value = "Status", help = t("agent.project.summary.by"))]
            by: String,
            #[command(flatten)]
            filters: Box<BoardFlags>,
        },
        Fields("/project/fields") = t("agent.project.fields") => {
            #[arg(long, help = t("agent.project.board"))]
            board: Option<u32>,
            #[arg(long, help = t("agent.project.project_id"))]
            project_id: Option<String>,
            #[arg(long, default_value_t = 50)]
            first: u32,
        },
    }
}
