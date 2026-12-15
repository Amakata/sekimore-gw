//! #652: a board's items as a team reads them — flattened from the GraphQL answer, narrowed by
//! filters, and counted for `project summary`.
//!
//! All of it runs in the CLI over the items the gateway returns (`project list --all`), so the
//! gateway and the forge relay decide nothing new. The one thing GitHub narrows itself is the
//! archived state (#890): `ProjectV2.items` lists the live items unless `archivedStates` asks
//! for others, so `--archived` is a request of the gateway, not a filter here. A gateway before
//! #652 does not ask for what the filters read ([`predates_652`]), and a filtered listing from
//! one is refused rather than narrowed wrongly.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value};

/// One item of a board, by name rather than by GraphQL shape: what `project list --json` prints.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BoardItem {
    pub id: String,
    /// `issue`, `pr` or `draft`
    #[serde(rename = "type")]
    pub kind: String,
    pub repository: Option<String>,
    pub number: Option<u64>,
    pub title: String,
    /// `open`, `closed` or `merged`; null for a draft
    pub state: Option<String>,
    pub labels: Vec<String>,
    pub assignees: Vec<String>,
    pub milestone: Option<String>,
    pub updated_at: String,
    /// #890: archived on the board: listed by `--archived` / `--include-archived` only
    pub archived: bool,
    /// Every field value the board has for it, by the field's name
    pub fields: Map<String, Value>,
    #[serde(skip)]
    iterations: Vec<Iteration>,
}

/// An iteration value: which iteration of which field, and when it runs.
#[derive(Debug, Clone, PartialEq)]
struct Iteration {
    field: String,
    title: String,
    start: String,
    /// The day after its last, `YYYY-MM-DD`
    end: String,
}

fn strs(v: Option<&Value>, key: &str) -> Vec<String> {
    v.and_then(|x| x.get("nodes"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|n| n.get(key).and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// `start` plus `days`, as `YYYY-MM-DD`; None when `start` is not a date.
fn plus_days(start: &str, days: u64) -> Option<String> {
    let t = humantime::parse_rfc3339(&format!("{start}T00:00:00Z")).ok()?;
    let end = t + std::time::Duration::from_secs(days * 86_400);
    Some(humantime::format_rfc3339(end).to_string()[..10].to_string())
}

/// Today in UTC, `YYYY-MM-DD`.
pub fn today() -> String {
    humantime::format_rfc3339(std::time::SystemTime::now()).to_string()[..10].to_string()
}

/// The items of a `project list` answer, in board order.
pub fn items(raw: &Value) -> Vec<BoardItem> {
    raw.pointer("/data/node/items/nodes")
        .and_then(Value::as_array)
        .map(|nodes| nodes.iter().map(item).collect())
        .unwrap_or_default()
}

fn item(n: &Value) -> BoardItem {
    let content = n.get("content").filter(|c| !c.is_null());
    let c = |k: &str| content.and_then(|x| x.get(k));
    let kind = match n.get("type").and_then(Value::as_str) {
        Some("ISSUE") => "issue",
        Some("PULL_REQUEST") => "pr",
        Some("DRAFT_ISSUE") => "draft",
        _ => "other",
    };
    let mut fields = Map::new();
    let mut iterations = Vec::new();
    for fv in n
        .pointer("/fieldValues/nodes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(field) = fv.pointer("/field/name").and_then(Value::as_str) else {
            continue;
        };
        if field == "Title" {
            continue;
        }
        let value = if let Some(title) = fv.get("title").and_then(Value::as_str) {
            let start = fv.get("startDate").and_then(Value::as_str).unwrap_or("");
            let days = fv.get("duration").and_then(Value::as_u64).unwrap_or(0);
            if let Some(end) = plus_days(start, days) {
                iterations.push(Iteration {
                    field: field.to_string(),
                    title: title.to_string(),
                    start: start.to_string(),
                    end,
                });
            }
            Value::String(title.to_string())
        } else if let Some(v) = ["name", "text", "date", "number"]
            .iter()
            .find_map(|k| fv.get(*k).filter(|v| !v.is_null()))
        {
            v.clone()
        } else {
            continue;
        };
        fields.insert(field.to_string(), value);
    }
    let updated = c("updatedAt")
        .or_else(|| n.get("updatedAt"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    BoardItem {
        id: n
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        kind: kind.to_string(),
        repository: content
            .and_then(|x| x.pointer("/repository/nameWithOwner"))
            .and_then(Value::as_str)
            .map(str::to_string),
        number: c("number").and_then(Value::as_u64),
        title: c("title")
            .or_else(|| c("draftTitle"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        // Aliased in the query: Issue and PullRequest name different enum types `state`, which
        // GraphQL does not let one selection merge
        state: c("issueState")
            .or_else(|| c("prState"))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase),
        labels: strs(c("labels"), "name"),
        assignees: strs(c("assignees"), "login"),
        milestone: content
            .and_then(|x| x.pointer("/milestone/title"))
            .and_then(Value::as_str)
            .map(str::to_string),
        updated_at: updated,
        archived: n.get("isArchived").and_then(Value::as_bool) == Some(true),
        fields,
        iterations,
    }
}

/// Whether a `project list` answer comes from a gateway before #652: none of its items carries
/// the item's `updatedAt`, which #652's query asks for. An empty board cannot tell.
pub fn predates_652(raw: &Value) -> bool {
    raw.pointer("/data/node/items/nodes")
        .and_then(Value::as_array)
        .is_some_and(|n| !n.is_empty() && n.iter().all(|i| i.get("updatedAt").is_none()))
}

/// #890: whether a `project list` answer comes from a gateway before #890: none of its items says
/// whether it is archived (`isArchived`), which #890's query asks of every item. An empty board
/// cannot tell.
pub fn predates_890(raw: &Value) -> bool {
    raw.pointer("/data/node/items/nodes")
        .and_then(Value::as_array)
        .is_some_and(|n| !n.is_empty() && n.iter().all(|i| i.get("isArchived").is_none()))
}

/// The note for a board read whole that still had items past the read: what the filters or the
/// summary saw is not the whole board.
pub fn cut_short(raw: &Value) -> Option<String> {
    let items = raw.pointer("/data/node/items")?;
    let more = items
        .pointer("/pageInfo/hasNextPage")
        .and_then(Value::as_bool)
        == Some(true);
    if !more {
        return None;
    }
    let read = items
        .get("nodes")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let total = items
        .get("totalCount")
        .and_then(Value::as_u64)
        .map(|n| format!(" of {n}"))
        .unwrap_or_default();
    Some(format!(
        "read the first {read}{total} items and stopped; what is shown covers only those"
    ))
}

/// Which iteration `--iteration` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    Current,
    Next,
    Previous,
}

impl Which {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "current" => Ok(Which::Current),
            "next" => Ok(Which::Next),
            "previous" => Ok(Which::Previous),
            _ => Err("--iteration takes current, next or previous".into()),
        }
    }
}

/// What `project list` / `project summary` narrow by. Empty is no filter; `none` where it is
/// taken means items without one.
#[derive(Debug, Clone, Default)]
pub struct BoardFilter {
    pub status: Option<String>,
    /// `--field Name=value`, each
    pub fields: Vec<(String, String)>,
    pub iteration: Option<Which>,
    pub assignee: Option<String>,
    pub milestone: Option<String>,
    pub labels: Vec<String>,
    pub repository: Option<String>,
    /// `open`, `closed` or `all`
    pub state: Option<String>,
    /// `issue`, `pr` or `draft`
    pub kind: Option<String>,
    /// `YYYY-MM-DDTHH:MM:SSZ`
    pub since: Option<String>,
}

impl BoardFilter {
    pub fn is_empty(&self) -> bool {
        self.status.is_none()
            && self.fields.is_empty()
            && self.iteration.is_none()
            && self.assignee.is_none()
            && self.milestone.is_none()
            && self.labels.is_empty()
            && self.repository.is_none()
            && self.state.is_none()
            && self.kind.is_none()
            && self.since.is_none()
    }

    /// Check what can be checked before anything is read.
    pub fn check(&self) -> Result<(), String> {
        if let Some(s) = &self.state {
            if !["open", "closed", "all"].contains(&s.as_str()) {
                return Err("--state takes open, closed or all".into());
            }
        }
        if let Some(k) = &self.kind {
            if !["issue", "pr", "draft"].contains(&k.as_str()) {
                return Err("--type takes issue, pr or draft".into());
            }
        }
        Ok(())
    }
}

/// `Name=value` of `--field`.
pub fn parse_field(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .ok_or_else(|| format!("--field {s:?}: write Name=value"))
}

/// The iteration `which` names, by field, as seen across `items`: the one running `today`, the
/// first to start after it, or the last to end by it.
fn iteration_titles(items: &[BoardItem], which: Which, today: &str) -> BTreeMap<String, String> {
    let mut all: BTreeMap<String, Vec<&Iteration>> = BTreeMap::new();
    for i in items.iter().flat_map(|i| &i.iterations) {
        let v = all.entry(i.field.clone()).or_default();
        if !v.iter().any(|x| x.title == i.title && x.start == i.start) {
            v.push(i);
        }
    }
    all.into_iter()
        .filter_map(|(field, its)| {
            let pick = match which {
                Which::Current => its
                    .iter()
                    .find(|i| i.start.as_str() <= today && today < i.end.as_str()),
                Which::Next => its
                    .iter()
                    .filter(|i| i.start.as_str() > today)
                    .min_by(|a, b| a.start.cmp(&b.start)),
                Which::Previous => its
                    .iter()
                    .filter(|i| i.end.as_str() <= today)
                    .max_by(|a, b| a.start.cmp(&b.start)),
            }?;
            Some((field, pick.title.clone()))
        })
        .collect()
}

fn eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `want` against a field's value: `none` is an item without it.
fn field_is(item: &BoardItem, field: &str, want: &str) -> bool {
    match item.fields.iter().find(|(k, _)| eq(k, field)) {
        None => eq(want, "none"),
        Some((_, v)) => eq(&value_text(v), want),
    }
}

/// The items that pass `f`, in the order given. `today` decides `--iteration`.
pub fn filter(items: Vec<BoardItem>, f: &BoardFilter, today: &str) -> Vec<BoardItem> {
    let iteration = f
        .iteration
        .map(|w| iteration_titles(&items, w, today))
        .unwrap_or_default();
    items
        .into_iter()
        .filter(|i| {
            f.status.as_deref().is_none_or(|s| field_is(i, "Status", s))
                && f.fields.iter().all(|(k, v)| field_is(i, k, v))
                && (f.iteration.is_none()
                    || (!iteration.is_empty()
                        && iteration.iter().all(|(field, t)| field_is(i, field, t))))
                && f.assignee.as_deref().is_none_or(|a| {
                    if eq(a, "none") {
                        i.assignees.is_empty()
                    } else {
                        i.assignees.iter().any(|x| eq(x, a))
                    }
                })
                && f.milestone.as_deref().is_none_or(|m| {
                    if m == "none" {
                        i.milestone.is_none()
                    } else {
                        i.milestone.as_deref() == Some(m)
                    }
                })
                && f.labels.iter().all(|l| i.labels.iter().any(|x| eq(x, l)))
                && f.repository
                    .as_deref()
                    .is_none_or(|r| i.repository.as_deref().is_some_and(|x| eq(x, r)))
                && f.state.as_deref().is_none_or(|s| match s {
                    "open" => i.state.as_deref() == Some("open"),
                    "closed" => matches!(i.state.as_deref(), Some("closed" | "merged")),
                    _ => true,
                })
                && f.kind.as_deref().is_none_or(|k| i.kind == k)
                && f.since
                    .as_deref()
                    .is_none_or(|s| i.updated_at.as_str() >= s)
        })
        .collect()
}

/// `--sort updated`: the most recently updated first. Stable, so equal times keep board order.
pub fn sort_updated(items: &mut [BoardItem]) {
    items.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
}

/// What `project list` appends to an item's 0.3.1 line: whether it is archived (#890), who has it
/// and its milestone, and when it was updated if that is what was asked about. Nothing for an
/// item with none of these, so a line of the live board reads as it did.
pub fn line_tail(i: &BoardItem, show_updated: bool) -> String {
    let mut parts = Vec::new();
    if i.archived {
        parts.push("archived".to_string());
    }
    if !i.assignees.is_empty() {
        parts.push(format!("assignees: {}", i.assignees.join(", ")));
    }
    if let Some(m) = &i.milestone {
        parts.push(format!("milestone: {m}"));
    }
    if show_updated && !i.updated_at.is_empty() {
        parts.push(format!(
            "updated {}",
            i.updated_at.get(..10).unwrap_or(&i.updated_at)
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// `project summary`: item counts by `by` (a field, Status unless named) and by assignee, each
/// in the order first seen on the board.
pub fn summary(items: &[BoardItem], by: &str) -> String {
    fn count(keys: impl Iterator<Item = String>, out: &mut Vec<(String, usize)>) {
        for k in keys {
            match out.iter_mut().find(|(x, _)| *x == k) {
                Some((_, n)) => *n += 1,
                None => out.push((k, 1)),
            }
        }
    }
    let mut by_field = Vec::new();
    count(
        items.iter().map(|i| {
            i.fields
                .iter()
                .find(|(k, _)| eq(k, by))
                .map(|(_, v)| value_text(v))
                .unwrap_or_else(|| "(none)".into())
        }),
        &mut by_field,
    );
    let mut by_who = Vec::new();
    count(
        items.iter().flat_map(|i| {
            if i.assignees.is_empty() {
                vec!["(nobody)".to_string()]
            } else {
                i.assignees.clone()
            }
        }),
        &mut by_who,
    );
    let join = |v: &[(String, usize)]| {
        v.iter()
            .map(|(k, n)| format!("{k} {n}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "{} items\nby {by}: {}\nby assignee: {}",
        items.len(),
        join(&by_field),
        join(&by_who)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[allow(clippy::too_many_arguments)] // a test fixture, read as a table
    fn node(
        n: u64,
        kind: &str,
        status: &str,
        sprint: Option<(&str, &str)>,
        assignees: &[&str],
        milestone: Option<&str>,
        state: &str,
        updated: &str,
    ) -> Value {
        let mut values = vec![
            json!({"__typename": "ProjectV2ItemFieldTextValue", "text": "t", "field": {"name": "Title"}}),
            json!({"__typename": "ProjectV2ItemFieldSingleSelectValue", "name": status, "field": {"name": "Status"}}),
            json!({"__typename": "ProjectV2ItemFieldNumberValue", "number": n, "field": {"name": "Size"}}),
            json!({"__typename": "ProjectV2ItemFieldLabelValue"}),
        ];
        if let Some((title, start)) = sprint {
            values.push(
                json!({"__typename": "ProjectV2ItemFieldIterationValue", "title": title,
                "startDate": start, "duration": 14, "field": {"name": "Sprint"}}),
            );
        }
        let content = if kind == "DRAFT_ISSUE" {
            json!({"draftTitle": format!("idea {n}"), "updatedAt": updated,
                   "assignees": {"nodes": assignees.iter().map(|a| json!({"login": a})).collect::<Vec<_>>()}})
        } else {
            let key = if kind == "ISSUE" {
                "issueState"
            } else {
                "prState"
            };
            json!({"number": n, "title": format!("item {n}"), (key): state,
                   "repository": {"nameWithOwner": if n % 2 == 0 { "Org/App" } else { "Org/Lib" }},
                   "labels": {"nodes": if n == 1 { vec![json!({"name": "bug"})] } else { vec![] }},
                   "assignees": {"nodes": assignees.iter().map(|a| json!({"login": a})).collect::<Vec<_>>()},
                   "milestone": milestone.map(|m| json!({"title": m})),
                   "updatedAt": updated})
        };
        json!({"id": format!("PVTI_{n}"), "type": kind, "content": content, "updatedAt": updated,
               "fieldValues": {"nodes": values}})
    }

    fn board() -> Vec<BoardItem> {
        items(&json!({"data": {"node": {"items": {"nodes": [
            node(1, "ISSUE", "Todo", Some(("Sprint 1", "2026-11-17")), &["alice"], Some("0.3.2"), "OPEN", "2026-11-20T00:00:00Z"),
            node(2, "PULL_REQUEST", "In progress", Some(("Sprint 2", "2026-12-01")), &["bob"], Some("0.3.2"), "MERGED", "2026-12-01T10:00:00Z"),
            node(3, "ISSUE", "Done", Some(("Sprint 2", "2026-12-01")), &[], None, "CLOSED", "2026-11-25T00:00:00Z"),
            node(4, "ISSUE", "Todo", Some(("Sprint 3", "2026-12-15")), &["alice", "bob"], None, "OPEN", "2026-11-01T00:00:00Z"),
            node(5, "DRAFT_ISSUE", "Todo", None, &[], None, "", "2026-11-30T00:00:00Z"),
        ]}}}}))
    }

    fn ids(v: &[BoardItem]) -> Vec<u64> {
        v.iter()
            .map(|i| i.id.trim_start_matches("PVTI_").parse().unwrap())
            .collect()
    }

    fn run(f: BoardFilter) -> Vec<u64> {
        ids(&filter(board(), &f, "2026-12-02"))
    }

    #[test]
    fn an_item_is_read_by_name() {
        let b = board();
        let i = &b[1];
        assert_eq!(i.kind, "pr");
        assert_eq!(i.repository.as_deref(), Some("Org/App"));
        assert_eq!(i.state.as_deref(), Some("merged"));
        assert_eq!(i.fields["Status"], "In progress");
        assert_eq!(i.fields["Size"], 2);
        assert_eq!(i.fields["Sprint"], "Sprint 2");
        // the title field repeats the title; a value type not asked for is no field
        assert!(!i.fields.contains_key("Title"), "{:?}", i.fields);
        assert_eq!(i.fields.len(), 3);
        let d = &b[4];
        assert_eq!(
            (d.kind.as_str(), d.title.as_str(), d.state.clone()),
            ("draft", "idea 5", None)
        );
        let j = serde_json::to_value(i).unwrap();
        for k in [
            "id",
            "type",
            "repository",
            "number",
            "title",
            "state",
            "labels",
            "assignees",
            "milestone",
            "updated_at",
            "archived",
            "fields",
        ] {
            assert!(j.get(k).is_some(), "{k}: {j}");
        }
    }

    #[test]
    fn each_filter_narrows() {
        let f = BoardFilter::default;
        assert_eq!(run(f()), [1, 2, 3, 4, 5]);
        assert_eq!(
            run(BoardFilter {
                status: Some("todo".into()),
                ..f()
            }),
            [1, 4, 5]
        );
        assert_eq!(
            run(BoardFilter {
                status: Some("none".into()),
                ..f()
            }),
            Vec::<u64>::new()
        );
        assert_eq!(
            run(BoardFilter {
                fields: vec![("Size".into(), "3".into())],
                ..f()
            }),
            [3]
        );
        assert_eq!(
            run(BoardFilter {
                fields: vec![("Sprint".into(), "none".into())],
                ..f()
            }),
            [5]
        );
        assert_eq!(
            run(BoardFilter {
                assignee: Some("bob".into()),
                ..f()
            }),
            [2, 4]
        );
        assert_eq!(
            run(BoardFilter {
                assignee: Some("none".into()),
                ..f()
            }),
            [3, 5]
        );
        assert_eq!(
            run(BoardFilter {
                milestone: Some("0.3.2".into()),
                ..f()
            }),
            [1, 2]
        );
        assert_eq!(
            run(BoardFilter {
                milestone: Some("none".into()),
                ..f()
            }),
            [3, 4, 5]
        );
        // a title that only shares a prefix is another milestone
        assert_eq!(
            run(BoardFilter {
                milestone: Some("0.3".into()),
                ..f()
            }),
            Vec::<u64>::new()
        );
        assert_eq!(
            run(BoardFilter {
                labels: vec!["bug".into()],
                ..f()
            }),
            [1]
        );
        assert_eq!(
            run(BoardFilter {
                repository: Some("org/app".into()),
                ..f()
            }),
            [2, 4]
        );
        // a repository whose name only starts the same is not it
        assert_eq!(
            run(BoardFilter {
                repository: Some("Org/Ap".into()),
                ..f()
            }),
            Vec::<u64>::new()
        );
        assert_eq!(
            run(BoardFilter {
                state: Some("open".into()),
                ..f()
            }),
            [1, 4]
        );
        assert_eq!(
            run(BoardFilter {
                state: Some("closed".into()),
                ..f()
            }),
            [2, 3]
        );
        assert_eq!(
            run(BoardFilter {
                state: Some("all".into()),
                ..f()
            }),
            [1, 2, 3, 4, 5]
        );
        assert_eq!(
            run(BoardFilter {
                kind: Some("draft".into()),
                ..f()
            }),
            [5]
        );
        assert_eq!(
            run(BoardFilter {
                kind: Some("pr".into()),
                ..f()
            }),
            [2]
        );
        assert_eq!(
            run(BoardFilter {
                since: Some("2026-11-25T00:00:00Z".into()),
                ..f()
            }),
            [2, 3, 5]
        );
        // combined: each one has to pass
        assert_eq!(
            run(BoardFilter {
                status: Some("Todo".into()),
                assignee: Some("alice".into()),
                milestone: Some("0.3.2".into()),
                ..f()
            }),
            [1]
        );
    }

    #[test]
    fn an_iteration_is_named_by_today() {
        let at = |which, today: &str| {
            ids(&filter(
                board(),
                &BoardFilter {
                    iteration: Some(which),
                    ..Default::default()
                },
                today,
            ))
        };
        // Sprint 2 runs 2026-12-01 to 12-14
        assert_eq!(at(Which::Current, "2026-12-02"), [2, 3]);
        assert_eq!(at(Which::Next, "2026-12-02"), [4]);
        assert_eq!(at(Which::Previous, "2026-12-02"), [1]);
        // its first and last days, and the day after
        assert_eq!(at(Which::Current, "2026-12-01"), [2, 3]);
        assert_eq!(at(Which::Current, "2026-12-14"), [2, 3]);
        assert_eq!(at(Which::Current, "2026-12-15"), [4]);
        // across a month: Sprint 1 runs 2026-11-17 to 11-30
        assert_eq!(at(Which::Current, "2026-11-30"), [1]);
        // no iteration running: nothing, rather than everything
        assert_eq!(at(Which::Current, "2027-02-01"), Vec::<u64>::new());
        assert_eq!(at(Which::Next, "2027-02-01"), Vec::<u64>::new());
    }

    #[test]
    fn sorted_by_update_newest_first() {
        let mut b = board();
        sort_updated(&mut b);
        assert_eq!(ids(&b), [2, 5, 3, 1, 4]);
    }

    #[test]
    fn a_line_gains_only_what_an_item_has() {
        let b = board();
        assert_eq!(line_tail(&b[2], false), "");
        assert_eq!(
            line_tail(&b[0], false),
            " (assignees: alice, milestone: 0.3.2)"
        );
        assert_eq!(
            line_tail(&b[3], true),
            " (assignees: alice, bob, updated 2026-11-01)"
        );
    }

    #[test]
    fn an_archived_item_is_marked_and_a_live_line_is_unchanged() {
        let mut n = node(
            3,
            "ISSUE",
            "Done",
            None,
            &[],
            None,
            "CLOSED",
            "2026-11-25T00:00:00Z",
        );
        n["isArchived"] = json!(false);
        let live = items(&json!({"data": {"node": {"items": {"nodes": [n.clone()]}}}}));
        assert!(!live[0].archived);
        assert_eq!(line_tail(&live[0], false), "");
        n["isArchived"] = json!(true);
        let gone = items(&json!({"data": {"node": {"items": {"nodes": [n]}}}}));
        assert!(gone[0].archived);
        assert_eq!(line_tail(&gone[0], false), " (archived)");
        let mut b = board();
        b[0].archived = true;
        assert_eq!(
            line_tail(&b[0], false),
            " (archived, assignees: alice, milestone: 0.3.2)"
        );
    }

    #[test]
    fn a_board_from_a_gateway_before_890_is_told_apart() {
        let raw = |nodes: Value| json!({"data": {"node": {"items": {"nodes": nodes}}}});
        let old = json!([{"id": "PVTI_1", "type": "ISSUE", "updatedAt": "2026-12-01T00:00:00Z"}]);
        let new = json!([{"id": "PVTI_1", "type": "ISSUE", "isArchived": false}]);
        assert!(predates_890(&raw(old)));
        assert!(!predates_890(&raw(new)));
        assert!(!predates_890(&raw(json!([]))));
    }

    #[test]
    fn a_summary_counts_by_status_and_by_who() {
        assert_eq!(
            summary(&board(), "Status"),
            "5 items\nby Status: Todo 3, In progress 1, Done 1\nby assignee: alice 2, bob 2, (nobody) 2"
        );
        assert_eq!(
            summary(&board(), "Sprint"),
            "5 items\nby Sprint: Sprint 1 1, Sprint 2 2, Sprint 3 1, (none) 1\nby assignee: alice 2, bob 2, (nobody) 2"
        );
    }

    #[test]
    fn what_cannot_be_a_filter_is_refused() {
        assert!(parse_field("Priority=P1").is_ok());
        assert!(parse_field("Priority").is_err());
        assert!(parse_field("=P1").is_err());
        assert!(Which::parse("last").is_err());
        let bad = |f: BoardFilter| f.check().is_err();
        assert!(bad(BoardFilter {
            state: Some("merged".into()),
            ..Default::default()
        }));
        assert!(bad(BoardFilter {
            kind: Some("issues".into()),
            ..Default::default()
        }));
        assert!(!bad(BoardFilter {
            kind: Some("draft".into()),
            ..Default::default()
        }));
    }

    #[test]
    fn plus_days_crosses_months_and_years() {
        assert_eq!(plus_days("2026-11-17", 14).as_deref(), Some("2026-12-01"));
        assert_eq!(plus_days("2026-12-25", 14).as_deref(), Some("2027-01-08"));
        assert_eq!(plus_days("not a date", 14), None);
    }

    #[test]
    fn a_board_from_an_older_gateway_or_one_cut_short_is_told_apart() {
        let raw = |nodes: Value, more: bool| {
            json!({"data": {"node": {"items": {"totalCount": 1500,
                "pageInfo": {"hasNextPage": more, "endCursor": "C"}, "nodes": nodes}}}})
        };
        let old = json!([{"id": "PVTI_1", "type": "ISSUE", "content": {"number": 1}}]);
        let new = json!([{"id": "PVTI_1", "type": "ISSUE", "updatedAt": "2026-12-01T00:00:00Z"}]);
        assert!(predates_652(&raw(old, false)));
        assert!(!predates_652(&raw(new.clone(), false)));
        assert!(!predates_652(&raw(json!([]), false)));
        assert_eq!(cut_short(&raw(new.clone(), false)), None);
        let note = cut_short(&raw(new, true)).unwrap();
        assert!(note.contains("first 1 of 1500"), "{note}");
    }
}
