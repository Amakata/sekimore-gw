//! #714: Jira bodies (a description, a comment) as GitHub-flavoured Markdown: Cloud's ADF, Data
//! Center's wiki markup. What `issue show --format markdown` prints.
//!
//! #745: the HTML entities of Data Center's wiki markup (`&lt;`, `&#39;`) are decoded first,
//! outside code (ADF's text is plain text: an entity in it is what was typed). The text is then
//! escaped as Markdown needs: a `<` that could open a tag or an autolink as `&lt;`, an `&` that
//! would read as an entity as `\&`. Other text is as written (`a <- b`).
//!
//! A body's headings start at level 4: the issue's own layout uses levels 1 to 3 (`## Comments`),
//! and a line of the body that reads as one of those is escaped (`\## Comments`), so that a body
//! cannot forge a section. Markup this does not know is kept as its text. Control characters
//! (but tab and newline) are dropped; nothing here panics on malformed input.

use serde_json::Value;

use crate::forge::command::is_unsafe_char;

/// The level a body's `h1` becomes.
const HEADING_BASE: usize = 4;
/// How deep a document is walked
const DEPTH_MAX: usize = 64;
/// The most columns a table is shown with: a wide row would pad every other row to its width
const COLUMNS_MAX: usize = 64;
/// The most characters one body is converted to; past it, a note says it was cut
pub const BODY_MAX: usize = 200_000;
/// How far ahead inline markup looks for its closing mark: a line of unclosed marks stays linear
const WINDOW: usize = 1000;

/// A character not printed: control characters (but tab and newline), bidirectional overrides
/// and marks, zero-width ones, and the Unicode line and paragraph separators, as a line is held
/// to elsewhere.
pub fn hidden(c: char) -> bool {
    (is_unsafe_char(c) && c != '\n' && c != '\t')
        || matches!(
            c,
            '\u{200b}'..='\u{200d}' | '\u{2028}' | '\u{2029}' | '\u{feff}'
        )
}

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
    finish(&wiki(&decoded_wiki(text).replace(FENCE_MARK, "")))
}

/// #745: wiki markup with its entities decoded, read as [`wiki`] reads it: not in the body of
/// `{code}` or `{noformat}`, nor in `{{…}}`, which show their text as written. A decoded line is
/// then read as if it had been typed so; an entity never makes a line break ([`entity`]), so
/// the lines are the same lines.
fn decoded_wiki(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = decode_line(lines[i]);
        i += 1;
        let Some((name, _)) = macro_open(&line) else {
            out.push(line);
            continue;
        };
        out.push(line);
        let close = format!("{{{name}}}");
        if name == "code" || name == "noformat" {
            while i < lines.len() && !lines[i].trim().eq_ignore_ascii_case(&close) {
                out.push(lines[i].to_string());
                i += 1;
            }
        } else {
            // a quote or a panel: its body is wiki markup of its own, up to the closing line
            let start = i;
            while i < lines.len() && !decode_line(lines[i]).trim().eq_ignore_ascii_case(&close) {
                i += 1;
            }
            if i > start {
                out.push(decoded_wiki(&lines[start..i].join("\n")));
            }
        }
        if i < lines.len() {
            out.push(decode_line(lines[i]));
            i += 1;
        }
    }
    out.join("\n")
}

/// #745: one line of wiki markup with its entities decoded, but inside `{{…}}`.
fn decode_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open) = rest.find("{{") {
        let Some(close) = rest[open + 2..].find("}}").map(|n| open + 2 + n + 2) else {
            break;
        };
        out.push_str(&decode_entities(&rest[..open]));
        out.push_str(&rest[open..close]);
        rest = &rest[close..];
    }
    out.push_str(&decode_entities(rest));
    out
}

/// #745: a text's HTML entities, named (HTML 4, `&apos;`) and numeric, decoded in one pass;
/// one this does not know, or that would be a character not printed, stays as written.
fn decode_entities(t: &str) -> String {
    if !t.contains('&') {
        return t.to_string();
    }
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        // the longest name is 8 characters: only the next few bytes are looked at
        let semi = rest.as_bytes()[1..]
            .iter()
            .take(11)
            .position(|b| *b == b';')
            .map(|n| n + 1);
        match semi.and_then(|n| entity(&rest[1..n]).map(|c| (c, n))) {
            Some((c, n)) => {
                out.push(c);
                rest = &rest[n + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// An entity's character: `#60`, `#x3C` (digits only), `apos`, or an HTML 4 name. Not a control
/// character (a line break among them) or one [`hidden`] drops: those would change the lines,
/// or vanish after a `<` was judged by what follows it.
fn entity(e: &str) -> Option<char> {
    let c = if let Some(n) = e.strip_prefix("#x").or_else(|| e.strip_prefix("#X")) {
        n.chars()
            .all(|c| c.is_ascii_hexdigit())
            .then(|| u32::from_str_radix(n, 16).ok())
            .flatten()
            .and_then(char::from_u32)
    } else if let Some(n) = e.strip_prefix('#') {
        n.chars()
            .all(|c| c.is_ascii_digit())
            .then(|| n.parse().ok())
            .flatten()
            .and_then(char::from_u32)
    } else if e == "apos" {
        Some('\'')
    } else {
        crate::forge::builtin::confluence::entities::named(e)
    }?;
    (!c.is_control() && !hidden(c) && c != FENCE_MARK).then_some(c)
}

/// #745: text as Markdown prints it, not as HTML: a `<` that could open a tag or an autolink as
/// `&lt;` (`a <- b` stays), an `&` that would read as an entity as `\&`.
pub fn escape_text(t: &str) -> String {
    let chars: Vec<char> = t.chars().collect();
    let mut out = String::with_capacity(t.len());
    for (i, c) in chars.iter().enumerate() {
        push_escaped(&mut out, *c, &chars[i + 1..]);
    }
    out
}

/// A character of text, with what follows it, as [`escape_text`] writes it.
fn push_escaped(out: &mut String, c: char, rest: &[char]) {
    let escape = match c {
        // a `<` is plain only before what cannot start a tag or an autolink: at the end of a
        // text it may meet a letter in the next one
        // what follows is held to a few plain characters: a wider space (U+2028) is dropped
        // later, and the `<` would then meet what comes after it
        '<' => !rest
            .first()
            .is_some_and(|n| n.is_ascii_digit() || " \t\n-=<>(".contains(*n)),
        // `&name;` / `&#39;`: an entity to a Markdown reader
        '&' => {
            let name = rest
                .iter()
                .take_while(|n| n.is_ascii_alphanumeric() || **n == '#')
                .count();
            name > 0 && rest.get(name) == Some(&';')
        }
        _ => false,
    };
    match (escape, c) {
        // not `\<`: a backslash of the text's own before it would escape that backslash instead
        (true, '<') => out.push_str("&lt;"),
        (true, _) => {
            out.push('\\');
            out.push(c);
        }
        (false, _) => out.push(c),
    }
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
        .filter(|c| !hidden(*c))
        .collect();
    let mut out: Vec<String> = Vec::new();
    // the backticks of the fence open, if one is
    let mut fenced: Option<String> = None;
    let mut blank = 0;
    let mut size = 0;
    for line in md.lines() {
        size += line.len() + 1;
        if size > BODY_MAX {
            out.push(String::new());
            out.push(format!(
                "(cut: the body is longer than {BODY_MAX} characters as Markdown; --format raw has it whole)"
            ));
            break;
        }
        let t = line.trim_start();
        // a fence the converter wrote, wherever its mark is: after a list item's marker, in a
        // quote
        if let Some((_, f)) = line.split_once(FENCE_MARK) {
            fenced = match fenced {
                Some(_) => None,
                None => Some(f.chars().take_while(|c| *c == '`').collect()),
            };
            out.push(line.replace(FENCE_MARK, ""));
            blank = 0;
            continue;
        }
        if fenced.is_some() {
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
        // a line of `=` or `-` under a paragraph's line makes it a (setext) heading of level 1
        // or 2: a blank line before it keeps it a rule, or text
        let under = t.trim_end();
        if !under.is_empty()
            && (under.chars().all(|c| c == '=') || under.chars().all(|c| c == '-'))
            && out.last().is_some_and(|l| !l.is_empty())
        {
            out.push(String::new());
        }
        let hashes = t.chars().take_while(|c| *c == '#').count();
        if (1..HEADING_BASE).contains(&hashes)
            && t[hashes..]
                .chars()
                .next()
                .is_none_or(|c| c == ' ' || c == '\t')
        {
            let indent = &line[..line.len() - t.len()];
            out.push(format!("{indent}\\{t}"));
        } else {
            out.push(line.to_string());
        }
    }
    if let Some(f) = fenced {
        // a cut inside a fence: closed, so that the layout after it is not code
        out.push(f);
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    out.join("\n")
}

/// Inline code: delimited by a run of backticks longer than any inside it, padded with a space
/// where it starts or ends with one.
fn code_span(t: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in t.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let f = "`".repeat(longest + 1);
    let pad = if t.starts_with('`') || t.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{f}{pad}{t}{pad}{f}")
}

/// A link's destination as Markdown takes it whole: what would end it or open another
/// (`()[]<>`, whitespace) percent-encoded.
fn href(u: &str) -> String {
    let mut out = String::new();
    for c in u.trim().chars() {
        if matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\\') || c.is_whitespace() {
            let mut b = [0; 4];
            for x in c.encode_utf8(&mut b).bytes() {
                out.push_str(&format!("%{x:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A name shown inside `[…]` / `(…)`: without the brackets that would end them.
fn bare(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '(' | ')' | '[' | ']' | '<' | '>'))
        .collect()
}

/// Text as Markdown prints it, not as HTML ([`escape_text`]). ADF's text is plain text: an
/// entity in it is what was typed, not decoded (#745).
fn text_md(t: &str) -> String {
    escape_text(t)
}

/// #745: a link's text: its brackets and backslashes as entities. A backslash escaped by
/// another one (`\\]`) would let a bracket end the link, and one at its end would escape the
/// `]` that does.
fn link_text(t: &str) -> String {
    t.replace('\\', "&#92;")
        .replace('[', "&#91;")
        .replace(']', "&#93;")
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

/// Rows of cells as a GFM table, the first row its header; short rows padded, at most
/// [`COLUMNS_MAX`] columns, and no more than [`BODY_MAX`] characters (said where cut).
fn table(rows: &[Vec<String>], merged: bool) -> String {
    let all = rows.iter().map(Vec::len).max().unwrap_or(0);
    let width = all.min(COLUMNS_MAX);
    if width == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (i, r) in rows.iter().enumerate() {
        let mut cells: Vec<String> = r.iter().take(width).map(|c| cell(c)).collect();
        cells.resize(width, String::new());
        out.push_str(&format!("| {} |\n", cells.join(" | ")));
        if i == 0 {
            out.push_str(&format!("|{}\n", " --- |".repeat(width)));
        }
        if out.len() > BODY_MAX {
            out.push_str(&format!("\n(cut: {} more rows)\n", rows.len() - i - 1));
            break;
        }
    }
    if all > width {
        out.push_str(&format!(
            "\n(only the first {width} of {all} columns shown)\n"
        ));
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

/// #745: a code block's text as written: its text nodes, not escaped or decoded.
fn code_text(v: &Value) -> String {
    kids(v)
        .iter()
        .map(|x| match x["type"].as_str() {
            Some("hardBreak") => "\n",
            _ => x["text"].as_str().unwrap_or_default(),
        })
        .collect()
}

fn inline_node(v: &Value, out: &mut String, depth: usize) {
    if depth > DEPTH_MAX {
        return;
    }
    match v["type"].as_str().unwrap_or_default() {
        "text" => {
            let raw = v["text"].as_str().unwrap_or_default();
            let marks: Vec<&str> = v["marks"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| m["type"].as_str())
                .collect();
            // code is as written; other text is not HTML
            let mut t = if marks.contains(&"code") {
                code_span(raw)
            } else {
                text_md(raw)
            };
            let mut link: Option<String> = None;
            for m in v["marks"].as_array().into_iter().flatten() {
                match m["type"].as_str().unwrap_or_default() {
                    "strong" => t = format!("**{t}**"),
                    "em" => t = format!("*{t}*"),
                    "strike" => t = format!("~~{t}~~"),
                    "link" => link = m["attrs"]["href"].as_str().map(href),
                    _ => {}
                }
            }
            match link {
                Some(h) => out.push_str(&format!("[{}]({h})", link_text(&t))),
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
        "inlineCard" | "blockCard" | "embedCard" => {
            out.push_str(&format!("<{}>", href(attr(v, "url"))))
        }
        "date" => out.push_str(attr(v, "timestamp")),
        "status" => out.push_str(&format!("[{}]", attr(v, "text"))),
        // an image: its alternative text (the file name, where Jira gives one); never an id
        "media" | "mediaInline" => {
            let alt = bare(attr(v, "alt"));
            let alt = alt.trim();
            out.push_str(&if alt.is_empty() {
                "![image](attachment)".to_string()
            } else {
                format!("![{alt}](attachment: {})", href(alt))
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
        "codeBlock" => out.push_str(&code_block(attr(v, "language"), &code_text(v))),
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
/// `[~user]`, `!image.png!`, `\\\\` (a line break), `{color:red}…{color}`. A closing mark is looked
/// for within [`WINDOW`] characters, so that a line of unclosed ones is not read again and again.
fn inline_wiki(t: &str) -> String {
    let chars: Vec<char> = t.chars().collect();
    // the byte offset of each character, and of the end
    let mut at: Vec<usize> = t.char_indices().map(|(b, _)| b).collect();
    at.push(t.len());
    let mut out = String::new();
    let mut i = 0;
    let boundary = |c: Option<&char>| c.is_none_or(|c| !c.is_alphanumeric());
    // what follows character `i`, at most WINDOW characters of it
    let ahead = |i: usize| &t[at[i]..at[(i + WINDOW).min(chars.len())]];
    // the character index `bytes` past character `i`
    let past = |i: usize, bytes: usize| at.partition_point(|&b| b < at[i] + bytes);
    while i < chars.len() {
        let c = chars[i];
        let rest = ahead(i);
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
            out.push_str(&code_span(code));
            i = past(i, code.len() + 4);
            continue;
        }
        if rest.starts_with("{color") {
            if let Some(end) = rest.find('}') {
                i = past(i, end + 1);
                continue;
            }
        }
        if c == '[' {
            if let Some(end) = rest.find(']') {
                let inner = &rest[1..end];
                if !inner.contains('[') {
                    if let Some(l) = link(inner) {
                        out.push_str(&l);
                        i = past(i, end + 1);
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
                        format!("![image]({})", href(name))
                    } else {
                        format!("![{}](attachment: {})", bare(name), href(name))
                    });
                    i = past(i, end + 2);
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
                if let Some(end) = (i + 2..chars.len().min(i + WINDOW)).find(|&j| {
                    chars[j] == c && !chars[j - 1].is_whitespace() && boundary(chars.get(j + 1))
                }) {
                    let inner = &t[at[i + 1]..at[end]];
                    out.push_str(&format!("{md}{}{md}", inline_wiki(inner)));
                    i = end + 1;
                    continue;
                }
            }
        }
        push_escaped(&mut out, c, &chars[i + 1..]);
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
        (true, true) => format!("<{}>", href(target)),
        (false, true) => format!("[{}]({})", link_text(&inline_wiki(text)), href(target)),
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

    /// The lines outside fenced code, as a Markdown reader sees them.
    fn outside_fences(md: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut fence: Option<String> = None;
        for l in md.lines() {
            let t = l.trim_start_matches([' ', '-', '>', '1', '.']).trim_start();
            let run: String = t.chars().take_while(|c| *c == '`').collect();
            match &fence {
                Some(f) if run.len() >= f.len() && t[run.len()..].trim().is_empty() => fence = None,
                Some(_) => {}
                None if run.len() >= 3 => fence = Some(run),
                None => out.push(l.to_string()),
            }
        }
        out
    }

    /// No line a reader would take for a heading of the layout's: `#` to `###` (ATX, a space or
    /// a tab after it), or a line under text that a `=` / `-` line makes a heading (setext).
    fn forged(md: &str) -> Vec<String> {
        let lines = outside_fences(md);
        let mut bad = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim_start();
            let h = t.chars().take_while(|c| *c == '#').count();
            if (1..4).contains(&h) && t[h..].chars().next().is_none_or(|c| c == ' ' || c == '\t') {
                bad.push(l.clone());
            }
            let u = t.trim_end();
            let under =
                !u.is_empty() && (u.chars().all(|c| c == '=') || u.chars().all(|c| c == '-'));
            if under && i > 0 && !lines[i - 1].trim().is_empty() {
                bad.push(format!("{} / {l}", lines[i - 1]));
            }
        }
        bad
    }

    #[test]
    fn code_in_a_list_item_does_not_stop_the_escaping() {
        for list in ["bulletList", "orderedList"] {
            let doc = json!({"type": "doc", "content": [
                {"type": list, "content": [{"type": "listItem", "content": [
                    {"type": "codeBlock", "content": [{"type": "text", "text": "x\n```"}]}
                ]}]},
                {"type": "paragraph", "content": [{"type": "text", "text": "## Links"}]},
                {"type": "paragraph", "content": [{"type": "text", "text": "##\tAttachments"}]}
            ]});
            let md = from_adf(&doc);
            assert!(forged(&md).is_empty(), "{list}: {:?}\n{md}", forged(&md));
            assert!(
                md.contains("\\## Links") && md.contains("\\##\tAttachments"),
                "{md}"
            );
        }
        for w in [
            "* {code}\nx\n{code}\n## Links\n{code}\n## Links",
            "* a\n{code}\ny\n{code}\nh. x\n## Links",
            "# item\n{noformat}\n```\n{noformat}\n## Links",
        ] {
            let md = from_wiki(w);
            assert!(forged(&md).is_empty(), "{w}: {:?}\n{md}", forged(&md));
        }
    }

    #[test]
    fn a_rule_under_text_does_not_make_it_a_heading() {
        let md = from_wiki("Links\n----\nAttachments\n=====");
        assert!(forged(&md).is_empty(), "{:?}\n{md}", forged(&md));
        let doc = json!({"type": "doc", "content": [
            {"type": "paragraph", "content": [
                {"type": "text", "text": "Links"}, {"type": "hardBreak"}, {"type": "text", "text": "---"},
                {"type": "hardBreak"}, {"type": "text", "text": "Comments"}, {"type": "hardBreak"},
                {"type": "text", "text": "==="}
            ]}
        ]});
        let md = from_adf(&doc);
        assert!(forged(&md).is_empty(), "{:?}\n{md}", forged(&md));
    }

    #[test]
    fn a_wide_table_stays_within_the_cap() {
        // one row of many columns pads every other row to its width
        let mut w = String::from("||");
        w.push_str(&"a||".repeat(10_000));
        w.push('\n');
        w.push_str(&"|\n".repeat(20_000));
        assert!(w.len() < 80_000);
        let md = from_wiki(&w);
        assert!(md.len() <= BODY_MAX + 1_000, "{}", md.len());
        assert!(
            md.contains("(only the first 64 of 10000 columns shown)") || md.contains("(cut:"),
            "{}",
            &md[md.len() - 300..]
        );
        let row = |n: usize| json!({"type": "tableRow", "content": vec![json!({"type": "tableCell", "content": []}); n]});
        let mut rows = vec![row(5_000)];
        rows.extend(std::iter::repeat_n(row(1), 20_000));
        let md = from_adf(&json!({"type": "doc", "content": [{"type": "table", "content": rows}]}));
        assert!(md.len() <= BODY_MAX + 1_000, "{}", md.len());
        assert!(md.contains("(cut:"), "{}", &md[md.len() - 300..]);
        // a long body is cut with a note, a fence open at the cut closed
        let long = format!("{{code}}\n{}\n{{code}}\n## Links", "x\n".repeat(BODY_MAX));
        let md = from_wiki(&long);
        assert!(
            md.len() <= BODY_MAX + 1_000 && md.ends_with("```"),
            "{}",
            &md[md.len() - 200..]
        );
        assert!(md.contains("(cut: the body is longer than"));
    }

    #[test]
    fn links_images_and_text_cannot_inject_markup() {
        let doc = json!({"type": "doc", "content": [{"type": "paragraph", "content": [
            {"type": "text", "text": "a]b", "marks": [{"type": "link", "attrs": {"href": "https://x.example/a) [evil](https://y.example <z>"}}]},
            {"type": "text", "text": " <script>x</script> "},
            {"type": "text", "text": "a`b", "marks": [{"type": "code"}]},
            {"type": "text", "text": " "},
            {"type": "text", "text": "`x", "marks": [{"type": "code"}]},
            {"type": "mediaInline", "attrs": {"alt": "a](https://evil.example) x"}},
            {"type": "inlineCard", "attrs": {"url": "https://x.example/> <b"}}
        ]}]});
        let md = from_adf(&doc);
        assert_eq!(
            md,
            "[a&#93;b](https://x.example/a%29%20%5Bevil%5D%28https://y.example%20%3Cz%3E) &lt;script>x&lt;/script> ``a`b`` `` `x ``![ahttps://evil.example x](attachment: ahttps://evil.example%20x)<https://x.example/%3E%20%3Cb>"
        );
        let md = from_wiki("[a|https://x.example/a) b] !a(b).png! <i> {{a`b}}");
        assert_eq!(
            md,
            "[a](https://x.example/a%29%20b) ![ab.png](attachment: a%28b%29.png) &lt;i> ``a`b``"
        );
    }

    /// #745: wiki markup's entities are decoded, outside code, and the text then escaped: `<-`
    /// reads as written, a tag, an autolink, a heading, a fence or a link made of entities does
    /// not become one. ADF's text is plain text: an entity in it is printed as typed.
    #[test]
    fn entities_are_decoded_and_the_text_still_escaped() {
        let adf = |t: &str| {
            from_adf(&json!({"type": "doc", "content": [
                {"type": "paragraph", "content": [{"type": "text", "text": t}]}
            ]}))
        };
        for (body, md) in [
            ("a &lt;- b", "a <- b"),
            ("x &gt; y", "x > y"),
            ("R&amp;D", "R&D"),
            ("&quot;q&quot; &#39;s&#39; &apos;t&apos;", "\"q\" 's' 't'"),
            ("&#x3C;- &#60;= 1&lt;2", "<- <= 1<2"),
            ("&eacute;t&eacute;&nbsp;x", "\u{e9}t\u{e9}\u{a0}x"),
            ("&lt;script&gt;x&lt;/script&gt;", "&lt;script>x&lt;/script>"),
            ("&lt;https://evil.example&gt;", "&lt;https://evil.example>"),
            ("&amp;lt;b&amp;gt; &amp;#39;", "\\&lt;b\\&gt; \\&#39;"),
            // one it does not know, or not of digits only, stays, escaped as one would be
            ("&bogus; & &#xZZ; &#+60; &", "\\&bogus; & \\&#xZZ; &#+60; &"),
            ("a <- b <b>", "a <- b &lt;b>"),
            // a backslash before it does not undo the escape
            (
                "\\&lt;script&gt; \\<https://evil.example>",
                "\\&lt;script> \\&lt;https://evil.example>",
            ),
            // a character dropped later does not part `<` from what follows it; an entity of
            // one, or of a line break, stays as written
            ("a <\u{2028}script>", "a &lt;script>"),
            ("&lt;&#x2028;img src=x&gt;", "&lt;\\&#x2028;img src=x>"),
            (
                "&lt;&#13;https://evil.example&gt;",
                "&lt;\\&#13;https://evil.example>",
            ),
            ("x&#10;## Attachments", "x\\&#10;## Attachments"),
        ] {
            assert_eq!(from_wiki(body), md, "wiki {body}");
        }
        // ADF: as typed, escaped
        for (body, md) in [
            ("a &lt;- b", "a \\&lt;- b"),
            ("a <- b <b> 1<2", "a <- b &lt;b> 1<2"),
            (
                "a <\u{2028}script> <\u{85}b> <\r\ni>",
                "a &lt;script> &lt;b> &lt;\ni>",
            ),
            ("\\<script> \\\\<b>", "\\&lt;script> \\\\&lt;b>"),
        ] {
            assert_eq!(adf(body), md, "adf {body:?}");
        }
        // a heading, a fence or the fence mark made of entities is escaped as typed text is
        for body in [
            "&#35;# Comments",
            "&#35;&#35; Links",
            "x&#10;## Attachments",
            "&#96;&#96;&#96;\n## Links",
            "&#xE000;```\n## Links",
            "Links&#10;---",
        ] {
            for md in [adf(body), from_wiki(body)] {
                assert!(forged(&md).is_empty(), "{body}: {:?}\n{md}", forged(&md));
                assert!(!md.contains('\u{E000}'), "{body}: {md}");
            }
        }
        // a link's text cannot end it early, a backslash of its own (or `&#92;`) before a bracket
        // included
        let doc = json!({"type": "doc", "content": [{"type": "paragraph", "content": [
            {"type": "text", "text": "a\\](https://evil.example) [b", "marks": [{"type": "link", "attrs": {"href": "https://x.example"}}]}
        ]}]});
        assert_eq!(
            from_adf(&doc),
            "[a&#92;&#93;(https://evil.example) &#91;b](https://x.example)"
        );
        assert_eq!(
            from_wiki("[x&#92;|https://x.example] [y\\*|https://x.example]"),
            "[x&#92;](https://x.example) [y&#92;*](https://x.example)"
        );
        assert_eq!(
            from_wiki("[a&#93;b|https://x.example]"),
            "[a]b|https://x.example]"
        );
        // code is as written: entities in it are not decoded
        let doc = json!({"type": "doc", "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": "&lt;x", "marks": [{"type": "code"}]}]},
            {"type": "codeBlock", "content": [{"type": "text", "text": "a &lt;- b"}]}
        ]});
        assert_eq!(from_adf(&doc), "`&lt;x`\n\n```\na &lt;- b\n```");
        assert_eq!(
            from_wiki(
                "{code}\na &lt;- b\n{code}\n{noformat}\n&amp;\n{noformat}\nc &lt;- d {{&lt;x}}"
            ),
            "```\na &lt;- b\n```\n\n```\n&amp;\n```\n\nc <- d `&lt;x`"
        );
        // a code block in a panel ends with the panel, as the panel is read
        let md = from_wiki("{panel}\n{code}\n&lt;a\n{panel}\n&lt;- b");
        assert!(md.contains("&lt;a") && md.ends_with("<- b"), "{md}");
    }

    #[test]
    fn hidden_characters_are_dropped() {
        let md = from_wiki("a\u{202e}b\u{200b}c\u{2028}d\u{2029}e\u{feff}f\u{1b}g\th");
        assert_eq!(md, "abcdefg\th");
        let md = from_adf(
            &json!({"type": "paragraph", "content": [{"type": "text", "text": "x\u{2066}y\u{200d}z"}]}),
        );
        assert_eq!(md, "xyz");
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
