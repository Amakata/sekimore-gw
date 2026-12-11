//! Human-readable rendering of the relay's answers.
//!
//! Split from the dispatch because it is the one part that does not know about endpoints: it is
//! handed an `ApiResponse` and turns it into lines. The relay already renders most answers into
//! `message`, so only the two paginated shapes (`pr status`, `ci log`) need code here.

use serde_json::Value;

use crate::api::types::ApiResponse;

/// Human-readable rendering of `pr status`. raw holds the PrStatus JSON.
pub fn print_pr_status(resp: &ApiResponse) {
    if let Some(m) = &resp.message {
        println!("{m}");
    }
    let Some(raw) = &resp.raw else { return };
    if let Some(checks) = raw.get("checks").and_then(|v| v.as_array()) {
        for c in checks {
            let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let state = c.get("state").and_then(|v| v.as_str()).unwrap_or("?");
            let mark = match state {
                "success" | "neutral" | "skipped" => "✓",
                "pending" | "queued" | "in_progress" | "expected" => "…",
                _ => "✗",
            };
            println!("  {mark} {state:<12} {name}");
        }
    }
}

/// #173: one file's diff, with the line numbers `pr review --comment path:line:body` takes.
///
/// The number in the left column is the point of the whole command: it is GitHub's line in the
/// new file, which is what a line comment is addressed by. A deleted line has none — it is not in
/// the new file — so its column is blank and it cannot be quoted by line.
pub fn print_pr_diff(resp: &ApiResponse) {
    let Some(raw) = &resp.raw else { return };
    let s = |k: &str| raw.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let u = |k: &str| raw.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
    let path = s("path");
    let number = resp.number.unwrap_or(0);
    eprintln!(
        "== {path}  {}  +{} -{}  (file {}/{})",
        s("status"),
        u("additions"),
        u("deletions"),
        u("file_index"),
        u("file_count"),
    );
    if let Some(w) = raw.get("no_patch").and_then(|v| v.as_str()) {
        eprintln!("-- {w}");
    }
    if let Some(lines) = raw.get("lines").and_then(|v| v.as_array()) {
        for l in lines {
            let kind = l.get("kind").and_then(|v| v.as_str()).unwrap_or("ctx");
            let text = l.get("text").and_then(|v| v.as_str()).unwrap_or("");
            if kind == "hunk" {
                println!("{text}");
                continue;
            }
            let num = l
                .get("line")
                .and_then(|v| v.as_u64())
                .map(|n| n.to_string())
                .unwrap_or_default();
            let mark = match kind {
                "add" => "+",
                "del" => "-",
                _ => " ",
            };
            println!("{num:>5} {mark} {kind}  {text}");
        }
    }
    // What to run next, so that reading a wide pull request does not need the JSON
    if raw
        .get("has_more_after")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        eprintln!(
            "-- more of {path}. next: sgw-agent github pr diff --number {number} --path {path} --before {}",
            u("end")
        );
    } else if let Some(next) = raw.get("next_path").and_then(|v| v.as_str()) {
        eprintln!("-- next file: sgw-agent github pr diff --number {number} --path {next}");
    }
}

/// Human-readable rendering of `ci log`. raw holds the CiLogPage JSON.
pub fn print_ci_log(resp: &ApiResponse) {
    let Some(raw) = &resp.raw else { return };
    let g = |k: &str| raw.get(k);
    let name = g("job_name").and_then(|v| v.as_str()).unwrap_or("");
    let concl = g("conclusion").and_then(|v| v.as_str()).unwrap_or("");
    let total = g("total_lines").and_then(|v| v.as_u64()).unwrap_or(0);
    let start = g("start").and_then(|v| v.as_u64()).unwrap_or(0);
    let end = g("end").and_then(|v| v.as_u64()).unwrap_or(0);
    let job_id = g("job_id").and_then(|v| v.as_u64()).unwrap_or(0);
    let hdr = if name.is_empty() {
        format!("== job {job_id} lines {start}..{end} / {total}")
    } else {
        format!("== {name} [{concl}] lines {start}..{end} / {total}")
    };
    eprintln!("{hdr}");
    if let Some(lines) = g("lines").and_then(|v| v.as_array()) {
        for l in lines {
            if let Some(s) = l.as_str() {
                println!("{s}");
            }
        }
    }
    if g("has_more_before")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        eprintln!(
            "-- more above. next: sgw-agent github ci log --job-id {job_id} --before {start} --window <n>"
        );
    }
}

/// `Status: Ready  Priority: P1` from one item's `fieldValues`.
///
/// The built-in `Title` field is left out: the title is printed already, and repeating it pushes
/// the values that differ between items off the line.
fn field_values(item: &Value) -> String {
    let Some(nodes) = item.pointer("/fieldValues/nodes").and_then(Value::as_array) else {
        return String::new();
    };
    nodes
        .iter()
        .filter_map(|fv| {
            let field = fv.pointer("/field/name")?.as_str()?;
            if field == "Title" {
                return None;
            }
            // Whichever of the four value shapes this one is. A type we did not ask for arrives as
            // __typename alone, with no field, and is dropped above.
            let value = fv
                .get("name")
                .or_else(|| fv.get("text"))
                .or_else(|| fv.get("date"))
                .or_else(|| fv.get("number"))?;
            let value = match value {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            Some(format!("{field}: {value}"))
        })
        .collect::<Vec<_>>()
        .join("  ")
}

/// Human-readable rendering of `project list`.
///
/// 0.2.15: the field values are shown with each item. Writing a field and having no way to read it
/// back meant `update-item` answering `ok` was the only evidence anything had happened.
pub fn print_project_items(resp: &ApiResponse) {
    let Some(nodes) = resp
        .raw
        .as_ref()
        .and_then(|r| r.pointer("/data/node/items/nodes"))
        .and_then(Value::as_array)
    else {
        print_response(resp);
        return;
    };
    let items = super::board::items(resp.raw.as_ref().unwrap_or(&Value::Null));
    let rows: Vec<(&Value, String)> = nodes
        .iter()
        .zip(&items)
        .map(|(n, i)| (n, super::board::line_tail(i, false)))
        .collect();
    for line in project_lines(&rows) {
        println!("{line}");
    }
    // #344: say when there is more, and how to read it. On stderr, so the listing itself stays
    // one item per line for whatever reads it
    if let Some(more) = more_items(resp) {
        eprintln!("{more}");
    }
}

/// One line per item: what 0.3.1 printed, then its tail (#652: who has it, its milestone).
pub fn project_lines(rows: &[(&Value, String)]) -> Vec<String> {
    let heads: Vec<String> = rows.iter().map(|(n, _)| item_head(n)).collect();
    // Repository names differ in length, so the column is as wide as this listing's widest
    let width = heads.iter().map(String::len).max().unwrap_or(0);
    rows.iter()
        .zip(&heads)
        .map(|((item, tail), head)| {
            let title = item
                .pointer("/content/title")
                .and_then(Value::as_str)
                .unwrap_or("");
            let id = item.get("id").and_then(Value::as_str).unwrap_or("?");
            let fields = field_values(item);
            let fields = if fields.is_empty() {
                String::new()
            } else {
                format!("  {fields}")
            };
            format!("{head:<width$} {id}{fields}  {title}{tail}")
        })
        .collect()
}

/// What an item is: `owner/repo#12` for an issue or pull request. #427: a board spans
/// repositories, and `#12` alone did not say which one.
fn item_head(item: &Value) -> String {
    let content = item.get("content");
    let number = content
        .and_then(|c| c.get("number"))
        .and_then(Value::as_u64);
    let repo = content
        .and_then(|c| c.pointer("/repository/nameWithOwner"))
        .and_then(Value::as_str)
        .unwrap_or("");
    match number {
        Some(n) => format!("{repo}#{n}"),
        // A draft item has no issue or pull request behind it, so there is no number to show
        None => item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("ITEM")
            .to_string(),
    }
}

/// The line that says a board has items past this listing, with the cursor to carry on from.
pub fn more_items(resp: &ApiResponse) -> Option<String> {
    let items = resp.raw.as_ref()?.pointer("/data/node/items")?;
    let page = items.get("pageInfo")?;
    if page.get("hasNextPage").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let cursor = page.get("endCursor").and_then(Value::as_str)?;
    let shown = items
        .get("nodes")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let total = items
        .get("totalCount")
        .and_then(Value::as_u64)
        .map(|n| format!(" of {n}"))
        .unwrap_or_default();
    Some(format!(
        "{shown}{total} items shown; the next page: --after {cursor} (or --all for every page)"
    ))
}

pub fn print_response(resp: &ApiResponse) {
    if let Some(m) = &resp.message {
        println!("{m}");
    } else if let Some(url) = &resp.url {
        println!("#{} {url}", resp.number.unwrap_or(0));
    } else if let Some(item) = &resp.item_id {
        println!("item: {item}");
    } else if let Some(raw) = &resp.raw {
        println!("{}", serde_json::to_string_pretty(raw).unwrap_or_default());
    } else {
        println!("ok");
    }
}

#[cfg(test)]
mod tests {
    use super::field_values;
    use serde_json::json;

    /// #344: a listing with more behind it says how many it showed and the cursor to go on from;
    /// the last page says nothing.
    #[test]
    fn a_listing_with_more_behind_it_gives_the_cursor() {
        let resp = |next: bool| crate::api::types::ApiResponse {
            raw: Some(json!({"data": {"node": {"items": {
                "totalCount": 250,
                "pageInfo": {"hasNextPage": next, "endCursor": "Y3Vy"},
                "nodes": [{"id": "PVTI_1"}, {"id": "PVTI_2"}]}}}})),
            ..Default::default()
        };
        let line = super::more_items(&resp(true)).expect("more");
        assert!(line.contains("2 of 250"), "{line}");
        assert!(
            line.contains("--after Y3Vy") && line.contains("--all"),
            "{line}"
        );
        assert_eq!(super::more_items(&resp(false)), None);
    }

    /// #427: an issue or pull request says which repository it is in; a draft says what it is.
    #[test]
    fn an_item_is_named_with_its_repository() {
        let issue = json!({"type": "ISSUE", "content": {"number": 12, "title": "t",
            "repository": {"nameWithOwner": "LibOrg/awesome-lib"}}});
        assert_eq!(super::item_head(&issue), "LibOrg/awesome-lib#12");
        let pr = json!({"type": "PULL_REQUEST", "content": {"number": 8,
            "repository": {"nameWithOwner": "LibOrg/other"}}});
        assert_eq!(super::item_head(&pr), "LibOrg/other#8");
        let draft = json!({"type": "DRAFT_ISSUE", "content": {"title": "an idea"}});
        assert_eq!(super::item_head(&draft), "DRAFT_ISSUE");
        // An item the token cannot see the content of still has a line
        assert_eq!(super::item_head(&json!({"content": null})), "ITEM");
    }

    fn item(values: serde_json::Value) -> serde_json::Value {
        json!({"fieldValues": {"nodes": values}})
    }

    #[test]
    fn renders_each_value_shape() {
        let s = field_values(&item(json!([
            {"name": "Ready", "field": {"name": "Status"}},
            {"text": "a note", "field": {"name": "Notes"}},
            {"number": 3, "field": {"name": "Size"}},
            {"date": "2026-09-20", "field": {"name": "Due"}},
        ])));
        assert_eq!(s, "Status: Ready  Notes: a note  Size: 3  Due: 2026-09-20");
    }

    #[test]
    fn drops_the_title_field() {
        // The title is printed beside the values already; repeating it pushes the rest off the line
        let s = field_values(&item(json!([
            {"text": "the issue's title", "field": {"name": "Title"}},
            {"name": "Ready", "field": {"name": "Status"}},
        ])));
        assert_eq!(s, "Status: Ready");
    }

    #[test]
    fn drops_a_value_type_the_query_did_not_ask_for() {
        // GitHub answers those with __typename alone. Rendering "…: null" for them would be noise
        let s = field_values(&item(json!([
            {"__typename": "ProjectV2ItemFieldLabelValue"},
            {"name": "Ready", "field": {"name": "Status"}},
        ])));
        assert_eq!(s, "Status: Ready");
    }

    #[test]
    fn an_item_with_no_field_values_renders_nothing() {
        assert_eq!(field_values(&item(json!([]))), "");
        assert_eq!(field_values(&json!({})), "");
    }

    /// The lines of `project list` the way `print_project_items` builds them.
    fn lines(raw: serde_json::Value) -> Vec<String> {
        let nodes = raw
            .pointer("/data/node/items/nodes")
            .and_then(serde_json::Value::as_array)
            .unwrap()
            .clone();
        let items = crate::cli::agent::board::items(&raw);
        let rows: Vec<(&serde_json::Value, String)> = nodes
            .iter()
            .zip(&items)
            .map(|(n, i)| (n, crate::cli::agent::board::line_tail(i, false)))
            .collect();
        super::project_lines(&rows)
    }

    fn board(nodes: serde_json::Value) -> serde_json::Value {
        json!({"data": {"node": {"items": {"nodes": nodes}}}})
    }

    /// #652: a 0.3.1 `project list` line is printed as it was. What is new — the issue's
    /// assignees and milestone — is appended after the title, and only when it has them; the new
    /// iteration value and a draft's title, which would land mid-line, are not on the line.
    #[test]
    fn a_031_project_line_is_kept_and_only_appended_to() {
        let status = json!({"__typename": "ProjectV2ItemFieldSingleSelectValue", "name": "Todo",
                            "field": {"name": "Status"}});
        let sprint = json!({"__typename": "ProjectV2ItemFieldIterationValue", "title": "Sprint 2",
                            "startDate": "2026-12-01", "duration": 14, "field": {"name": "Sprint"}});
        // What 0.3.1 printed, from what 0.3.1 asked for
        let old = lines(board(json!([
            {"id": "PVTI_1", "type": "ISSUE", "fieldValues": {"nodes": [status]},
             "content": {"number": 7, "title": "an issue",
                         "repository": {"nameWithOwner": "LibOrg/awesome-lib"}}},
            {"id": "PVTI_2", "type": "DRAFT_ISSUE", "fieldValues": {"nodes": [status]},
             "content": {}}
        ])));
        assert_eq!(
            old,
            [
                "LibOrg/awesome-lib#7 PVTI_1  Status: Todo  an issue",
                "DRAFT_ISSUE          PVTI_2  Status: Todo  ",
            ]
        );
        // The same items as the #652 query answers them
        let new = lines(board(json!([
            {"id": "PVTI_1", "type": "ISSUE", "updatedAt": "2026-12-01T00:00:00Z",
             "fieldValues": {"nodes": [status, sprint]},
             "content": {"number": 7, "title": "an issue", "issueState": "OPEN",
                         "repository": {"nameWithOwner": "LibOrg/awesome-lib"},
                         "assignees": {"nodes": [{"login": "bob"}]}, "milestone": {"title": "0.3.2"},
                         "labels": {"nodes": [{"name": "bug"}]}, "updatedAt": "2026-12-01T00:00:00Z"}},
            {"id": "PVTI_2", "type": "DRAFT_ISSUE", "fieldValues": {"nodes": [status, sprint]},
             "content": {"draftTitle": "an idea", "assignees": {"nodes": []},
                         "updatedAt": "2026-12-01T00:00:00Z"}}
        ])));
        assert_eq!(
            new[0],
            format!("{} (assignees: bob, milestone: 0.3.2)", old[0])
        );
        assert_eq!(new[1], old[1]);
    }
}
