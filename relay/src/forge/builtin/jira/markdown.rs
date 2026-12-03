//! #714: Jira bodies (a description, a comment) as GitHub-flavoured Markdown: Cloud's ADF, Data
//! Center's wiki markup. What `issue show --format markdown` prints.
//!
//! A body's headings start at level 4: the issue's own layout uses levels 1 to 3 (`## Comments`),
//! and a line of the body that reads as one of those is escaped (`\## Comments`), so that a body
//! cannot forge a section. Markup this does not know is kept as its text. Control characters
//! (but tab and newline) are dropped; nothing here panics on malformed input.

use serde_json::Value;

/// The level a body's `h1` becomes.
const HEADING_BASE: usize = 4;
/// How deep a document is walked
const DEPTH_MAX: usize = 64;

/// Marks the fence lines the converter writes, so that [`finish`] tells them from a body's own
/// text that reads as one (a private-use character, taken out of every input first).
const FENCE_MARK: char = '\u{E000}';

/// An ADF document (or a plain string) as Markdown.
pub fn from_adf(v: &Value) -> String {
    let mut out = String::new();
    block(&unmarked(v, 0), &mut out, 0);
    finish(&out)
}

/// Data Center's wiki markup as Markdown.
pub fn from_wiki(text: &str) -> String {
    finish(&wiki(&text.replace(FENCE_MARK, "")))
}

/// `v` without [`FENCE_MARK`] in any of its strings.
fn unmarked(v: &Value, depth: usize) -> Value {
    match v {
        Value::String(s) => Value::String(s.replace(FENCE_MARK, "")),
        Value::Array(xs) if depth <= DEPTH_MAX => {
            Value::Array(xs.iter().map(|x| unmarked(x, depth + 1)).collect())
        }
        Value::Object(o) if depth <= DEPTH_MAX => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), unmarked(x, depth + 1)))
                .collect(),
        ),
        Value::Array(_) | Value::Object(_) => Value::Null,
        other => other.clone(),
    }
}

/// The body as printed: control characters out, no run of blank lines, and a line that reads as
/// a heading of the layout's (`#` to `###`) escaped, outside the code fences the converter wrote.
/// A line of the body's own text that reads as a fence is escaped too: it would open one that
/// hides what follows.
fn finish(md: &str) -> String {
    let md: String = md
        .replace("\r\n", "\n")
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();
    let mut out: Vec<String> = Vec::new();
    let mut fenced = false;
    let mut blank = 0;
    for line in md.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix(FENCE_MARK) {
            fenced = !fenced;
            let indent = &line[..line.len() - t.len()];
            out.push(format!("{indent}{rest}"));
            blank = 0;
            continue;
        }
        if fenced {
            out.push(line.to_string());
            continue;
        }
        if t.starts_with("```") || t.starts_with("~~~") {
            let indent = &line[..line.len() - t.len()];
            out.push(format!("{indent}\\{t}"));
            blank = 0;
            continue;
        }
        if line.trim().is_empty() {
            blank += 1;
            if blank > 1 || out.is_empty() {
                continue;
            }
            out.push(String::new());
            continue;
        }
        blank = 0;
        let hashes = t.chars().take_while(|c| *c == '#').count();
        if (1..HEADING_BASE).contains(&hashes)
            && t[hashes..].chars().next().is_none_or(|c| c == ' ')
        {
            let indent = &line[..line.len() - t.len()];
            out.push(format!("{indent}\\{t}"));
        } else {
            out.push(line.to_string());
        }
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    // a fence inside a quote (`> ```…`): its mark is not at the line's start
    out.join("\n").replace(FENCE_MARK, "")
}

/// A fence longer than any run of backticks in `code`, at least three.
fn fence_for(code: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in code.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

/// A fenced code block; the language only when it is one word.
fn code_block(lang: &str, code: &str) -> String {
    let lang: String = lang
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '#' | '_' | '.'))
        .take(32)
        .collect();
    let f = fence_for(code);
    format!(
        "{FENCE_MARK}{f}{lang}\n{}\n{FENCE_MARK}{f}\n\n",
        code.trim_end_matches('\n')
    )
}

/// Text as a quote: `> ` before each line.
fn quoted(text: &str) -> String {
    let mut out = String::new();
    for l in text.trim_end().lines() {
        if l.is_empty() {
            out.push_str(">\n");
        } else {
            out.push_str("> ");
            out.push_str(l);
            out.push('\n');
        }
    }
    out.push('\n');
    out
}

/// A table's cell as one line of a GFM table.
fn cell(text: &str) -> String {
    text.trim()
        .replace('|', "\\|")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("<br>")
}

/// Rows of cells as a GFM table, the first row its header; short rows padded.
fn table(rows: &[Vec<String>], merged: bool) -> String {
    let width = rows.iter().map(Vec::len).max().unwrap_or(0);
    if width == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (i, r) in rows.iter().enumerate() {
        let mut cells: Vec<String> = r.iter().map(|c| cell(c)).collect();
        cells.resize(width, String::new());
        out.push_str(&format!("| {} |\n", cells.join(" | ")));
        if i == 0 {
            out.push_str(&format!("|{}\n", " --- |".repeat(width)));
        }
    }
    if merged {
        out.push_str("\n(merged cells are shown as separate ones)\n");
    }
    out.push('\n');
    out
}

// ---- ADF ---------------------------------------------------------------------------------

fn attr<'v>(o: &'v Value, k: &str) -> &'v str {
    o["attrs"][k].as_str().unwrap_or_default()
}

fn kids(v: &Value) -> &[Value] {
    v["content"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// The inline content of a node, as one Markdown string.
fn inline(v: &Value, depth: usize) -> String {
    let mut out = String::new();
    for x in kids(v) {
        inline_node(x, &mut out, depth + 1);
    }
    out
}

fn inline_node(v: &Value, out: &mut String, depth: usize) {
    if depth > DEPTH_MAX {
        return;
    }
    match v["type"].as_str().unwrap_or_default() {
        "text" => {
            let mut t = v["text"].as_str().unwrap_or_default().to_string();
            let mut link: Option<String> = None;
            for m in v["marks"].as_array().into_iter().flatten() {
                match m["type"].as_str().unwrap_or_default() {
                    "strong" => t = format!("**{t}**"),
                    "em" => t = format!("*{t}*"),
                    "strike" => t = format!("~~{t}~~"),
                    "code" => {
                        let f = if t.contains('`') { "``" } else { "`" };
                        t = format!("{f}{t}{f}");
                    }
                    "link" => link = m["attrs"]["href"].as_str().map(String::from),
                    _ => {}
                }
            }
            match link {
                Some(h) => out.push_str(&format!("[{t}]({h})")),
                None => out.push_str(&t),
            }
        }
        "hardBreak" => out.push('\n'),
        "mention" => out.push_str(attr(v, "text")),
        "emoji" => {
            let t = attr(v, "text");
            out.push_str(if t.is_empty() {
                attr(v, "shortName")
            } else {
                t
            })
        }
        "inlineCard" | "blockCard" | "embedCard" => out.push_str(&format!("<{}>", attr(v, "url"))),
        "date" => out.push_str(attr(v, "timestamp")),
        "status" => out.push_str(&format!("[{}]", attr(v, "text"))),
        // an image: its alternative text (the file name, where Jira gives one); never an id
        "media" | "mediaInline" => {
            let alt = attr(v, "alt");
            out.push_str(&if alt.is_empty() {
                "![image](attachment)".to_string()
            } else {
                format!("![{alt}](attachment: {alt})")
            })
        }
        _ => {
            for x in kids(v) {
                inline_node(x, out, depth + 1);
            }
        }
    }
}

/// A list's items, each indented under its marker; nested lists further.
fn list(v: &Value, out: &mut String, depth: usize, ordered: bool) {
    let mut n = attr_num(v, "order").unwrap_or(1);
    for item in kids(v) {
        let marker = match item["type"].as_str().unwrap_or_default() {
            "taskItem" if attr(item, "state") == "DONE" => "- [x] ".to_string(),
            "taskItem" => "- [ ] ".to_string(),
            _ if ordered => format!("{n}. "),
            _ => "- ".to_string(),
        };
        n += 1;
        let mut inner = String::new();
        if item["type"] == "taskItem" {
            inner = inline(item, depth);
        } else {
            for x in kids(item) {
                block(x, &mut inner, depth + 1);
            }
        }
        let pad = " ".repeat(marker.len());
        let mut first = true;
        for l in inner.trim_end().lines() {
            if first {
                out.push_str(&marker);
                out.push_str(l);
                first = false;
            } else if l.is_empty() {
                // a blank line inside an item would end the list
                continue;
            } else {
                out.push_str(&pad);
                out.push_str(l);
            }
            out.push('\n');
        }
        if first {
            out.push_str(marker.trim_end());
            out.push('\n');
        }
    }
    out.push('\n');
}

fn attr_num(v: &Value, k: &str) -> Option<u64> {
    v["attrs"][k].as_u64()
}

fn block(v: &Value, out: &mut String, depth: usize) {
    if depth > DEPTH_MAX {
        return;
    }
    match v {
        Value::String(s) => {
            out.push_str(s);
            out.push_str("\n\n");
            return;
        }
        Value::Array(xs) => {
            xs.iter().for_each(|x| block(x, out, depth + 1));
            return;
        }
        Value::Object(_) => {}
        _ => return,
    }
    match v["type"].as_str().unwrap_or_default() {
        "paragraph" => {
            out.push_str(&inline(v, depth));
            out.push_str("\n\n");
        }
        "heading" => {
            let level = attr_num(v, "level").unwrap_or(1).clamp(1, 6) as usize;
            let level = (level + HEADING_BASE - 1).min(6);
            out.push_str(&format!("{} {}\n\n", "#".repeat(level), inline(v, depth)));
        }
        "bulletList" | "taskList" | "decisionList" => list(v, out, depth, false),
        "orderedList" => list(v, out, depth, true),
        "codeBlock" => out.push_str(&code_block(attr(v, "language"), &inline(v, depth))),
        "blockquote" => {
            let mut inner = String::new();
            kids(v).iter().for_each(|x| block(x, &mut inner, depth + 1));
            out.push_str(&quoted(&inner));
        }
        "panel" | "expand" | "nestedExpand" => {
            let mut inner = String::new();
            let kind = match v["type"].as_str() {
                Some("panel") => {
                    let p = attr(v, "panelType");
                    let mut k: Vec<char> = if p.is_empty() { "info" } else { p }.chars().collect();
                    if let Some(c) = k.first_mut() {
                        *c = c.to_ascii_uppercase();
                    }
                    k.into_iter().collect::<String>()
                }
                _ => "Expand".to_string(),
            };
            let title = attr(v, "title");
            inner.push_str(&if title.is_empty() {
                format!("**{kind}:**\n")
            } else {
                format!("**{kind}: {title}**\n")
            });
            kids(v).iter().for_each(|x| block(x, &mut inner, depth + 1));
            out.push_str(&quoted(&inner));
        }
        "rule" => out.push_str("---\n\n"),
        "mediaSingle" | "mediaGroup" => {
            let mut t = String::new();
            kids(v)
                .iter()
                .for_each(|x| inline_node(x, &mut t, depth + 1));
            out.push_str(&t);
            out.push_str("\n\n");
        }
        "table" => {
            let mut merged = false;
            let rows: Vec<Vec<String>> = kids(v)
                .iter()
                .map(|row| {
                    kids(row)
                        .iter()
                        .map(|c| {
                            merged |= attr_num(c, "colspan").unwrap_or(1) > 1
                                || attr_num(c, "rowspan").unwrap_or(1) > 1;
                            let mut inner = String::new();
                            kids(c).iter().for_each(|x| block(x, &mut inner, depth + 1));
                            inner
                        })
                        .collect()
                })
                .collect();
            out.push_str(&table(&rows, merged));
        }
        "doc" => kids(v).iter().for_each(|x| block(x, out, depth + 1)),
        "extension" | "bodiedExtension" | "inlineExtension" => {
            out.push_str(&format!("[{}]\n\n", attr(v, "extensionKey")));
        }
        _ => {
            // inline nodes at block level, and what this does not know: its text
            let mut t = String::new();
            inline_node(v, &mut t, depth + 1);
            if !t.is_empty() {
                out.push_str(&t);
                out.push_str("\n\n");
            }
        }
    }
}

// ---- Data Center's wiki markup -------------------------------------------------------------

/// A block macro's opening line: `{code:java}`, `{panel:title=X|bgColor=…}`; its name and
/// parameters. Only the line itself, as Jira's editor writes it.
fn macro_open(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    let inner = t.strip_prefix('{')?.strip_suffix('}')?;
    let (name, params) = inner.split_once(':').unwrap_or((inner, ""));
    let name = name.trim().to_ascii_lowercase();
    [
        "code", "noformat", "quote", "panel", "info", "note", "tip", "warning",
    ]
    .contains(&name.as_str())
    .then(|| (name, params.to_string()))
}

/// A macro's parameter: `title=X` in `a=b|title=X`; for `{code:java}`, the bare first one.
fn param(params: &str, key: &str) -> String {
    params
        .split('|')
        .find_map(|p| match p.split_once('=') {
            Some((k, v)) if k.trim().eq_ignore_ascii_case(key) => Some(v.trim().to_string()),
            None if key == "language" => Some(p.trim().to_string()),
            _ => None,
        })
        .unwrap_or_default()
}

fn wiki(text: &str) -> String {
    let text = text.replace("\r\n", "\n");
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = String::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let t = line.trim();
        // a block macro, up to its closing tag (or the end)
        if let Some((name, params)) = macro_open(t) {
            let close = format!("{{{name}}}");
            let mut body: Vec<&str> = Vec::new();
            i += 1;
            while i < lines.len() && !lines[i].trim().eq_ignore_ascii_case(&close) {
                body.push(lines[i]);
                i += 1;
            }
            i += 1;
            let body = body.join("\n");
            match name.as_str() {
                "code" => out.push_str(&code_block(&param(&params, "language"), &body)),
                "noformat" => out.push_str(&code_block("", &body)),
                "quote" => out.push_str(&quoted(&wiki(&body))),
                _ => {
                    let mut kind: Vec<char> = name.chars().collect();
                    kind[0] = kind[0].to_ascii_uppercase();
                    let kind: String = kind.into_iter().collect();
                    let title = param(&params, "title");
                    let mut inner = if title.is_empty() {
                        format!("**{kind}:**\n")
                    } else {
                        format!("**{kind}: {}**\n", inline_wiki(&title))
                    };
                    inner.push_str(&wiki(&body));
                    out.push_str(&quoted(&inner));
                }
            }
            continue;
        }
        // a table: its rows, `||` header cells and `|` cells
        if t.starts_with('|') {
            let mut rows: Vec<Vec<String>> = Vec::new();
            while i < lines.len() && lines[i].trim().starts_with('|') {
                let r = lines[i].trim();
                let cells: Vec<String> = r
                    .trim_end_matches('|')
                    .split('|')
                    .skip(1)
                    .filter(|c| !c.is_empty() || !r.starts_with("||"))
                    .map(inline_wiki)
                    .collect();
                rows.push(cells);
                i += 1;
            }
            out.push_str(&table(&rows, false));
            continue;
        }
        i += 1;
        if let Some(rest) = heading(t) {
            out.push_str(&rest);
            continue;
        }
        if let Some(q) = t.strip_prefix("bq. ") {
            out.push_str(&quoted(&inline_wiki(q)));
            continue;
        }
        if t == "----" {
            out.push_str("---\n\n");
            continue;
        }
        if let Some(item) = list_item(t) {
            out.push_str(&item);
            // a list's lines are not paragraphs: no blank line between them
            if lines.get(i).is_none_or(|n| list_item(n.trim()).is_none()) {
                out.push('\n');
            }
            continue;
        }
        if t.is_empty() {
            out.push('\n');
            continue;
        }
        out.push_str(&inline_wiki(t));
        out.push('\n');
        if lines.get(i).is_none_or(|n| n.trim().is_empty()) {
            out.push('\n');
        }
    }
    out
}

/// `h2. Title` as a heading, levels from [`HEADING_BASE`].
fn heading(t: &str) -> Option<String> {
    let rest = t.strip_prefix('h')?;
    let level = rest.chars().next()?.to_digit(10)? as usize;
    let text = rest.get(1..)?.strip_prefix(". ")?;
    if !(1..=6).contains(&level) {
        return None;
    }
    let level = (level + HEADING_BASE - 1).min(6);
    Some(format!("{} {}\n\n", "#".repeat(level), inline_wiki(text)))
}

/// `** item` / `# item` / `*# item` as a Markdown list item, indented by its depth.
fn list_item(t: &str) -> Option<String> {
    let marks: String = t
        .chars()
        .take_while(|c| matches!(c, '*' | '#' | '-'))
        .collect();
    let rest = t.get(marks.len()..)?.strip_prefix(' ')?;
    // `-` is a list only alone (`--` is not), and `*bold* text` is not a list
    if marks.is_empty() || marks.len() > 10 || (marks.contains('-') && marks != "-") {
        return None;
    }
    let depth = marks.chars().count() - 1;
    let marker = if marks.ends_with('#') { "1." } else { "-" };
    Some(format!(
        "{}{marker} {}\n",
        "   ".repeat(depth),
        inline_wiki(rest)
    ))
}

/// The inline markup of one line: `*bold*`, `_em_`, `-strike-`, `{{mono}}`, `[text|url]`,
/// `[~user]`, `!image.png!`, `\\` (a line break), `{color:red}…{color}`.
fn inline_wiki(t: &str) -> String {
    let chars: Vec<char> = t.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let boundary = |c: Option<&char>| c.is_none_or(|c| !c.is_alphanumeric());
    while i < chars.len() {
        let c = chars[i];
        let rest: String = chars[i..].iter().collect();
        if c == '\\' && chars.get(i + 1) == Some(&'\\') {
            out.push('\n');
            i += 2;
            continue;
        }
        // an escaped mark of the markup's; any other backslash is text (`C:\temp`)
        if c == '\\'
            && chars
                .get(i + 1)
                .is_some_and(|n| "*_-+{}[]!|^~?#\\".contains(*n))
        {
            // still not markup in Markdown
            out.push('\\');
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if let Some(code) = rest
            .strip_prefix("{{")
            .and_then(|r| r.find("}}").map(|end| &r[..end]))
        {
            let f = if code.contains('`') { "``" } else { "`" };
            out.push_str(&format!("{f}{code}{f}"));
            i += 2 + code.chars().count() + 2;
            continue;
        }
        if rest.starts_with("{color") {
            if let Some(end) = rest.find('}') {
                i += rest[..=end].chars().count();
                continue;
            }
        }
        if c == '[' {
            if let Some(end) = rest.find(']') {
                let inner = &rest[1..end];
                if !inner.contains('[') {
                    if let Some(l) = link(inner) {
                        out.push_str(&l);
                        i += rest[..=end].chars().count();
                        continue;
                    }
                }
            }
        }
        if c == '!' {
            if let Some(end) = rest[1..].find('!') {
                let inner = &rest[1..1 + end];
                let name = inner.split('|').next().unwrap_or_default();
                if !name.is_empty() && !name.contains(char::is_whitespace) {
                    out.push_str(&if name.contains("://") {
                        format!("![image]({name})")
                    } else {
                        format!("![{name}](attachment: {name})")
                    });
                    i += inner.chars().count() + 2;
                    continue;
                }
            }
        }
        if let Some(md) = match c {
            '*' => Some("**"),
            '_' => Some("*"),
            '-' => Some("~~"),
            '+' => Some(""),
            _ => None,
        } {
            // an opening mark: at a word's start, followed by a non-space; its closing one: after
            // a non-space, at a word's end
            if boundary(if i == 0 { None } else { chars.get(i - 1) })
                && chars
                    .get(i + 1)
                    .is_some_and(|n| !n.is_whitespace() && *n != c)
            {
                if let Some(end) = (i + 2..chars.len()).find(|&j| {
                    chars[j] == c && !chars[j - 1].is_whitespace() && boundary(chars.get(j + 1))
                }) {
                    let inner: String = chars[i + 1..end].iter().collect();
                    out.push_str(&format!("{md}{}{md}", inline_wiki(&inner)));
                    i = end + 1;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// `[text|url]`, `[url]`, `[~user]`, `[KEY-1]` as Markdown; `None` for brackets that are not
/// a link (`[1]`, `arr[i]`): they stay as written. An issue key stays its key: Jira's summary of
/// it is not read (it may be outside the target).
fn link(inner: &str) -> Option<String> {
    if let Some(user) = inner.strip_prefix('~').filter(|u| !u.trim().is_empty()) {
        return Some(format!("@{user}"));
    }
    let (text, target) = match inner.split_once('|') {
        Some((t, u)) => (t.trim(), u.trim()),
        None => ("", inner.trim()),
    };
    let web = target.contains("://") || target.starts_with("mailto:");
    let key = super::valid_issue_key(target) && target.contains('-');
    Some(match (text.is_empty(), web) {
        (true, true) => format!("<{target}>"),
        (false, true) => format!("[{}]({target})", inline_wiki(text)),
        (true, false) if key => target.to_string(),
        (true, false) => return None,
        (false, false) if target.is_empty() => return None,
        (false, false) => format!("{} ({target})", inline_wiki(text)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn adf_reads_as_markdown() {
        let doc = json!({"type": "doc", "version": 1, "content": [
            {"type": "heading", "attrs": {"level": 1}, "content": [{"type": "text", "text": "Title"}]},
            {"type": "paragraph", "content": [
                {"type": "text", "text": "bold", "marks": [{"type": "strong"}]},
                {"type": "text", "text": " and "},
                {"type": "text", "text": "a link", "marks": [{"type": "link", "attrs": {"href": "https://x.example/a"}}]},
                {"type": "text", "text": " "},
                {"type": "text", "text": "gone", "marks": [{"type": "strike"}]}
            ]},
            {"type": "orderedList", "content": [
                {"type": "listItem", "content": [
                    {"type": "paragraph", "content": [{"type": "text", "text": "one"}]},
                    {"type": "bulletList", "content": [
                        {"type": "listItem", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "nested"}]}]}
                    ]}
                ]},
                {"type": "listItem", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "two"}]}]}
            ]},
            {"type": "taskList", "content": [
                {"type": "taskItem", "attrs": {"state": "DONE"}, "content": [{"type": "text", "text": "done"}]},
                {"type": "taskItem", "attrs": {"state": "TODO"}, "content": [{"type": "text", "text": "todo"}]}
            ]},
            {"type": "codeBlock", "attrs": {"language": "rust"}, "content": [{"type": "text", "text": "let a = \"```\";"}]},
            {"type": "panel", "attrs": {"panelType": "warning"}, "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": "careful"}]}
            ]},
            {"type": "table", "content": [
                {"type": "tableRow", "content": [
                    {"type": "tableHeader", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "a|b"}]}]},
                    {"type": "tableHeader", "attrs": {"colspan": 2}, "content": [{"type": "paragraph", "content": [{"type": "text", "text": "c"}]}]}
                ]},
                {"type": "tableRow", "content": [
                    {"type": "tableCell", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "1"}]}]}
                ]}
            ]},
            {"type": "mediaSingle", "content": [{"type": "media", "attrs": {"id": "uuid-1", "type": "file", "alt": "shot.png"}}]},
            {"type": "mediaSingle", "content": [{"type": "media", "attrs": {"id": "uuid-2", "type": "file"}}]}
        ]});
        let md = from_adf(&doc);
        assert!(md.starts_with("#### Title\n\n**bold** and [a link](https://x.example/a) ~~gone~~\n\n1. one\n   - nested\n2. two\n\n- [x] done\n- [ ] todo\n\n````rust\nlet a = \"```\";\n````\n\n> **Warning:**\n> careful\n"), "{md}");
        assert!(
            md.contains("| a\\|b | c |\n| --- | --- |\n| 1 |  |\n\n(merged cells"),
            "{md}"
        );
        assert!(md.contains("![shot.png](attachment: shot.png)"), "{md}");
        assert!(
            md.contains("![image](attachment)") && !md.contains("uuid"),
            "{md}"
        );
    }

    #[test]
    fn a_body_cannot_forge_a_section() {
        let doc = json!({"type": "doc", "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": "## Comments"}]},
            {"type": "paragraph", "content": [{"type": "text", "text": "# x"}]},
            {"type": "codeBlock", "content": [{"type": "text", "text": "## in code"}]},
            {"type": "heading", "attrs": {"level": 1}, "content": [{"type": "text", "text": "h"}]}
        ]});
        let md = from_adf(&doc);
        assert!(
            md.starts_with("\\## Comments\n\n\\# x\n\n```\n## in code\n```\n\n#### h"),
            "{md}"
        );
        // a body's own text that reads as a fence does not hide what follows
        let doc = json!({"type": "doc", "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": "```"}]},
            {"type": "paragraph", "content": [{"type": "text", "text": "## Links"}]},
            {"type": "paragraph", "content": [{"type": "text", "text": "\u{E000}```"}]},
            {"type": "paragraph", "content": [{"type": "text", "text": "## Attachments"}]}
        ]});
        let md = from_adf(&doc);
        assert_eq!(
            md, "\\```\n\n\\## Links\n\n\\```\n\n\\## Attachments",
            "{md}"
        );
        let md = from_wiki("```\n## Links\n\u{E000}```\nh1. x");
        assert!(
            !md.lines()
                .any(|l| l.starts_with("```") || l.starts_with("## ")),
            "{md}"
        );
        let md = from_wiki("## Comments\nh1. top\n{code}\n## kept\n{code}");
        assert!(
            !md.lines().any(|l| l.starts_with("## ") && l != "## kept"),
            "{md}"
        );
        assert!(
            md.contains("#### top") && md.contains("```\n## kept\n```"),
            "{md}"
        );
    }

    #[test]
    fn wiki_reads_as_markdown() {
        let w = "h1. Title\n\n*bold* _em_ -gone- {{x = 1}} and [a link|https://x.example] [~ann] [OPS-7] !shot.png|thumbnail!\n\n* one\n** nested\n# first\n# second\n\n||a||b||\n|1|2|\n\n{code:java}\nint a;\n{code}\n{noformat}\nraw *text*\n{noformat}\n{panel:title=Heads up}\ncareful\n{panel}\nbq. said\nline one\\\\line two\n{color:red}red{color} 2-3 a*b";
        let md = from_wiki(w);
        assert!(md.starts_with("#### Title\n\n**bold** *em* ~~gone~~ `x = 1` and [a link](https://x.example) @ann OPS-7 ![shot.png](attachment: shot.png)\n\n- one\n   - nested\n1. first\n1. second\n\n| a | b |\n| --- | --- |\n| 1 | 2 |\n\n```java\nint a;\n```\n\n```\nraw *text*\n```\n\n> **Panel: Heads up**\n> careful\n"), "{md}");
        assert!(md.contains("> said\n"), "{md}");
        assert!(md.contains("line one\nline two"), "{md}");
        assert!(md.contains("red 2-3 a*b"), "{md}");
    }

    #[test]
    fn text_that_is_not_markup_stays_as_written() {
        let md =
            from_wiki("C:\\temp\\x and \\*not bold\\*, [1], arr[i], [ ], Wow! Great! [text|] [~]");
        assert_eq!(
            md, "C:\\temp\\x and \\*not bold\\*, [1], arr[i], [ ], Wow! Great! [text|] [~]",
            "{md}"
        );
    }

    #[test]
    fn malformed_input_does_not_panic_and_control_characters_go() {
        for w in [
            "{code",
            "{code}\nunclosed",
            "[",
            "!",
            "*",
            "h9. x",
            "|",
            "||",
            "{{",
            "[a|",
            "\u{1b}[2Jx",
            "ä*ö*ü",
            "-",
            "* ",
            "{panel:title=}",
        ] {
            let md = from_wiki(w);
            assert!(!md.contains('\u{1b}'), "{w}: {md}");
        }
        for v in [
            json!(null),
            json!(7),
            json!({"type": "paragraph"}),
            json!({"type": "table", "content": [{}]}),
            json!({"type": "text", "text": "a\u{7}b"}),
        ] {
            let md = from_adf(&v);
            assert!(!md.contains('\u{7}'), "{v}: {md}");
        }
        let mut deep = json!({"type": "text", "text": "x"});
        for _ in 0..200 {
            deep = json!({"type": "blockquote", "content": [deep]});
        }
        from_adf(&deep);
    }
}
