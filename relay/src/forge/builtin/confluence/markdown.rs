//! #714: a page's storage format as GitHub-flavoured Markdown, for `page show --format markdown`.
//!
//! From storage format only, as the plain text is: the rendered forms would expand an include,
//! an excluded page's text with it. An include stays the other page's title.
//!
//! | storage | Markdown |
//! |---|---|
//! | `h1`–`h6` | `#` … `######` |
//! | `ul`, `ol`, nested; a task list | `- `, `1. `, two spaces a level; `- [ ]` / `- [x]` |
//! | `strong` / `b`, `em` / `i`, `s` / `del` / `strike`, `code` | `**`, `*`, `~~`, `` ` `` |
//! | `a href`, `ac:link` | `[text](address)`, `[text](page: <title>)`, `[text](attachment: <file>)` |
//! | `ac:image` | `![name](attachment: <file>)`, `![image](address)` |
//! | `table` | a GFM table, its first row the header; merged cells noted under it |
//! | `code` / `noformat` macro | a fenced block, with its language |
//! | a Mermaid macro with its source | a `mermaid` fenced block |
//! | `drawio` | `[drawio: <name>]` |
//! | `info`, `note`, `tip`, `warning`, `panel`, `expand` | a quote, its kind (and title) first |
//! | any other macro | `[name]`, then what it holds |
//!
//! A macro's parameters are shown only for an allowlist ([`super::storage::diagram_params`], a
//! code block's language, a panel's title); nothing of `inc-drawio`, which names another page's
//! diagram. What is not well-formed is shown as the text it is, never refused.

use super::storage::{address, diagram_params, heading, one_line, tokens, Token};

/// Marks a heading's line while it is built; never in what is returned (control characters of
/// the page are left out before)
const HEAD: char = '\u{1}';

/// An attribute's value as text: one line, no control character (an entity can decode to one)
fn clean(s: &str) -> String {
    one_line(s)
}

/// What a panel macro is called in its quote
fn panel(name: &str) -> Option<&'static str> {
    Some(match name {
        "info" => "Info",
        "note" => "Note",
        "tip" => "Tip",
        "warning" => "Warning",
        "panel" => "Panel",
        "expand" => "Expand",
        _ => return None,
    })
}

fn is_mermaid(name: &str) -> bool {
    matches!(
        name,
        "mermaid" | "mermaid-cloud" | "mermaid-macro" | "mermaid-diagram"
    )
}

/// The parameters of `name` that are shown
fn shown_params(name: &str) -> &'static [&'static str] {
    if let Some(p) = diagram_params(name) {
        return p;
    }
    match name {
        "code" | "noformat" => &["language"],
        n if panel(n).is_some() => &["title"],
        _ => &[],
    }
}

/// What is open, each with the buffer its content goes to.
enum Open {
    /// A macro: its name, the shown parameters read, its plain-text body
    Macro {
        name: String,
        params: Vec<(String, String)>,
        body: Option<String>,
    },
    /// `<a href>`
    Anchor(String),
    /// `ac:link`: whether it has a body, what it shows without one, where it points
    Link {
        body: bool,
        shown: String,
        to: String,
    },
    /// A table cell: how many columns it spans, whether it spans rows
    Cell { span: usize, rows: bool },
    /// `blockquote`
    Quote,
}

#[derive(Default)]
struct Table {
    rows: Vec<Vec<String>>,
    merged: bool,
}

struct List {
    ordered: bool,
    n: usize,
}

#[derive(Default)]
struct Md {
    /// The buffers: the page, then one per [`Open`]
    bufs: Vec<String>,
    open: Vec<Open>,
    lists: Vec<List>,
    tables: Vec<Table>,
    /// An `ac:parameter` being read, when its macro shows it
    param: Option<String>,
    in_param: usize,
    /// The `ac:image` open: what it shows, where it points
    image: Option<(String, String)>,
    /// Just after a list item's marker: a block there starts nothing new
    item_start: bool,
    /// Inside `ac:task-status`: its text is the box
    in_status: bool,
    /// Inside `pre`: line breaks are kept
    in_pre: usize,
}

impl Md {
    fn buf(&mut self) -> &mut String {
        self.bufs.last_mut().expect("the page's buffer")
    }

    fn push(&mut self, s: &str) {
        if !s.is_empty() {
            self.item_start = false;
        }
        self.buf().push_str(s);
    }

    /// A new block: a blank line, or inside a list a line indented under its item.
    fn block(&mut self) {
        if self.item_start {
            return;
        }
        let depth = self.lists.len();
        let b = self.buf();
        if b.is_empty() {
            return;
        }
        if depth > 0 {
            self.line();
            self.buf().push_str(&"  ".repeat(depth));
        } else if !b.ends_with("\n\n") {
            b.push_str(if b.ends_with('\n') { "\n" } else { "\n\n" });
        }
    }

    fn line(&mut self) {
        let b = self.buf();
        // a continuation indent with nothing after it is not a line
        let tail = b.len() - b.trim_end_matches(' ').len();
        if tail > 0 && b[..b.len() - tail].ends_with('\n') {
            b.truncate(b.len() - tail);
        }
        if !b.is_empty() && !b.ends_with('\n') {
            b.push('\n');
        }
    }

    fn open(&mut self, o: Open) {
        self.open.push(o);
        self.bufs.push(String::new());
    }

    /// The innermost open of this kind, closed: it and its buffer. What was opened inside it and
    /// not closed is closed with it, its text kept.
    fn close(&mut self, is: impl Fn(&Open) -> bool) -> Option<(Open, String)> {
        let at = self.open.iter().rposition(is)?;
        while self.open.len() > at + 1 {
            self.open.pop();
            let inner = self.bufs.pop().unwrap_or_default();
            self.buf().push_str(&inner);
        }
        let o = self.open.pop()?;
        let b = self.bufs.pop().unwrap_or_default();
        Some((o, b))
    }
}

/// `src` as Markdown, and the character offset of each line that is one of the page's own
/// headings.
pub fn to_markdown(src: &str) -> (String, Vec<usize>) {
    let Ok(toks) = tokens(src) else {
        let shown: String = src
            .chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
            .collect();
        return (shown, Vec::new());
    };
    let mut m = Md {
        bufs: vec![String::new()],
        ..Md::default()
    };
    for t in &toks {
        match t {
            Token::Start { name, closed, .. } => start(&mut m, t, name, *closed),
            Token::End(name) => end(&mut m, name),
            Token::Text(s) => text(&mut m, s),
            Token::CData(s) => cdata(&mut m, s),
            _ => {}
        }
    }
    // what is still open is closed, its text kept
    while m.bufs.len() > 1 {
        let inner = m.bufs.pop().unwrap_or_default();
        m.buf().push_str(&inner);
    }
    tidy(&m.bufs[0])
}

fn start(m: &mut Md, t: &Token, name: &str, closed: bool) {
    match name {
        "ac:parameter" if !closed => {
            m.in_param += 1;
            m.param = match m.open.last() {
                Some(Open::Macro { name, .. }) => {
                    let k = t.attr("ac:name").unwrap_or_default();
                    shown_params(name).contains(&k).then(|| k.to_string())
                }
                _ => None,
            };
        }
        "br" => {
            m.line();
            if !m.lists.is_empty() {
                let d = m.lists.len();
                m.buf().push_str(&"  ".repeat(d));
            }
        }
        "p" | "div" | "ac:layout-section" | "ac:layout-cell" | "ac:rich-text-body" => m.block(),
        "ul" | "ol" | "ac:task-list" => {
            m.line();
            m.lists.push(List {
                ordered: name == "ol",
                n: 0,
            });
        }
        "li" | "ac:task" => {
            m.line();
            let d = m.lists.len().max(1);
            let marker = match m.lists.last_mut() {
                Some(l) if l.ordered => {
                    l.n += 1;
                    format!("{}. ", l.n)
                }
                _ => "- ".to_string(),
            };
            m.buf().push_str(&format!("{}{marker}", "  ".repeat(d - 1)));
            m.item_start = true;
        }
        "ac:task-status" => m.in_status = !closed,
        "strong" | "b" => m.push("**"),
        "em" | "i" => m.push("*"),
        "s" | "del" | "strike" => m.push("~~"),
        "code" => m.push("`"),
        "blockquote" => {
            m.block();
            m.open(Open::Quote);
        }
        "pre" => {
            m.block();
            m.push("```\n");
            m.in_pre += 1;
        }
        "table" => {
            m.block();
            m.tables.push(Table::default());
        }
        "tr" => {
            if let Some(tb) = m.tables.last_mut() {
                tb.rows.push(Vec::new());
            }
        }
        "td" | "th" if !closed => {
            let n = |k| t.attr(k).and_then(|v| v.parse::<usize>().ok()).unwrap_or(1);
            m.open(Open::Cell {
                span: n("colspan").clamp(1, 50),
                rows: n("rowspan") > 1,
            });
        }
        "a" if !closed => {
            let href = address(t.attr("href").unwrap_or_default());
            m.open(Open::Anchor(href));
        }
        "ac:structured-macro" if !closed => {
            m.block();
            m.open(Open::Macro {
                name: clean(t.attr("ac:name").unwrap_or("macro")),
                params: Vec::new(),
                body: None,
            });
        }
        "ac:structured-macro" => {
            m.block();
            let n = clean(t.attr("ac:name").unwrap_or("macro"));
            m.push(&format!("[{n}]"));
        }
        "ac:link" if !closed => m.open(Open::Link {
            body: false,
            shown: String::new(),
            to: String::new(),
        }),
        "ac:link-body" | "ac:plain-text-link-body" => {
            if let Some(Open::Link { body, .. }) = m.open.last_mut() {
                *body = true;
            }
        }
        "ac:image" if !closed => {
            m.image = Some((clean(t.attr("ac:alt").unwrap_or("image")), String::new()))
        }
        "ac:image" => m.push("![image]()"),
        "ri:page" | "ri:blog-post" | "ri:attachment" | "ri:user" | "ri:url" => {
            reference(m, t, name)
        }
        _ => {
            if let Some(h) = heading(name) {
                m.block();
                m.line();
                m.push(&format!("{}{HEAD} ", "#".repeat(h)));
            }
        }
    }
}

/// A reference inside a link or an image: where it points.
fn reference(m: &mut Md, t: &Token, name: &str) {
    let title = &clean(t.attr("ri:content-title").unwrap_or_default());
    let (shown, to) = match name {
        "ri:attachment" => {
            let f = &clean(t.attr("ri:filename").unwrap_or_default());
            (f.to_string(), format!("attachment: {f}"))
        }
        "ri:user" => ("@user".to_string(), String::new()),
        "ri:url" => {
            let u = address(t.attr("ri:value").unwrap_or_default());
            (u.clone(), u)
        }
        _ => (title.to_string(), format!("page: {title}")),
    };
    let other = matches!(name, "ri:page" | "ri:blog-post");
    if let Some((alt, to_img)) = m.image.as_mut() {
        if to_img.is_empty() {
            if name == "ri:attachment" {
                *alt = shown;
            }
            *to_img = to;
        } else if other {
            // an attachment of another page: said as that page's
            to_img.push_str(&format!(" on page: {title}"));
        }
        return;
    }
    if let Some(Open::Link {
        shown: s, to: tt, ..
    }) = m
        .open
        .iter_mut()
        .rev()
        .find(|o| matches!(o, Open::Link { .. }))
    {
        if tt.is_empty() {
            *s = shown;
            *tt = to;
        } else if other {
            tt.push_str(&format!(" on page: {title}"));
        }
    }
}

fn end(m: &mut Md, name: &str) {
    match name {
        "ac:parameter" => {
            m.in_param = m.in_param.saturating_sub(1);
            m.param = None;
        }
        "p" | "div" | "ac:layout-section" | "ac:layout-cell" => m.block(),
        "ul" | "ol" | "ac:task-list" => {
            m.lists.pop();
            m.line();
            if m.lists.is_empty() {
                m.block();
            }
        }
        "ac:task-status" => m.in_status = false,
        "strong" | "b" => m.push("**"),
        "em" | "i" => m.push("*"),
        "s" | "del" | "strike" => m.push("~~"),
        "code" => m.push("`"),
        "pre" => {
            m.in_pre = m.in_pre.saturating_sub(1);
            m.line();
            m.push("```");
            m.block();
        }
        "blockquote" => {
            if let Some((_, b)) = m.close(|o| matches!(o, Open::Quote)) {
                m.push(&quoted(None, &b));
                m.block();
            }
        }
        "td" | "th" => {
            if let Some((Open::Cell { span, rows }, b)) =
                m.close(|o| matches!(o, Open::Cell { .. }))
            {
                let cell = one_line(&b.replace(HEAD, "")).replace('|', "\\|");
                if let Some(tb) = m.tables.last_mut() {
                    tb.merged |= span > 1 || rows;
                    if let Some(r) = tb.rows.last_mut() {
                        r.push(cell);
                        r.extend(std::iter::repeat_n(String::new(), span - 1));
                    }
                }
            }
        }
        "table" => {
            if let Some(tb) = m.tables.pop() {
                let t = table(&tb);
                m.push(&t);
                m.block();
            }
        }
        "a" => {
            if let Some((Open::Anchor(href), b)) = m.close(|o| matches!(o, Open::Anchor(_))) {
                let text = one_line(&b);
                let text = if text.is_empty() { href.clone() } else { text };
                m.push(&format!("[{text}]({href})"));
            }
        }
        "ac:link" => {
            if let Some((Open::Link { body, shown, to }, b)) =
                m.close(|o| matches!(o, Open::Link { .. }))
            {
                let text = if body { one_line(&b) } else { shown };
                if to.is_empty() {
                    m.push(&text);
                } else {
                    m.push(&format!("[{text}]({to})"));
                }
            }
        }
        "ac:image" => {
            if let Some((alt, to)) = m.image.take() {
                m.push(&format!("![{}]({to})", one_line(&alt)));
            }
        }
        "ac:structured-macro" => {
            if let Some((Open::Macro { name, params, body }, b)) =
                m.close(|o| matches!(o, Open::Macro { .. }))
            {
                let shown = render_macro(&name, &params, body.as_deref(), &b);
                m.push(&shown);
                m.block();
            }
        }
        _ => {
            if heading(name).is_some() {
                m.block();
            }
        }
    }
}

fn text(m: &mut Md, s: &str) {
    // a line break in the source is a space, but in `pre`
    let keep = m.in_pre > 0;
    let s: String = s
        .chars()
        .filter_map(|c| match c {
            '\n' if keep => Some('\n'),
            '\r' => None,
            '\n' | '\u{a0}' => Some(' '),
            '\t' => Some('\t'),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect();
    if m.in_status {
        let done = s.trim() == "complete";
        m.push(if done { "[x] " } else { "[ ] " });
        m.item_start = true;
        return;
    }
    if m.in_param > 0 {
        let Some(k) = m.param.clone() else {
            return;
        };
        if let Some(Open::Macro { params, .. }) = m.open.last_mut() {
            let v: String = one_line(&s)
                .chars()
                .filter(|c| !"[]".contains(*c))
                .take(200)
                .collect();
            if !v.is_empty() {
                params.push((k, v));
            }
        }
        return;
    }
    if let Some(Open::Link { body: false, .. }) = m.open.last() {
        return;
    }
    // text between blocks of a list or a table is not a line of its own
    if s.trim().is_empty() && (m.buf().is_empty() || m.buf().ends_with('\n')) {
        return;
    }
    m.push(&s);
}

fn cdata(m: &mut Md, s: &str) {
    let s: String = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    if let Some(Open::Link { body, .. }) = m.open.last_mut() {
        *body = true;
        m.push(&s);
        return;
    }
    if m.in_param > 0 {
        return;
    }
    if let Some(Open::Macro { body, .. }) = m.open.last_mut() {
        *body = Some(s);
        return;
    }
    m.push(&s);
}

/// A fenced block of `body`, its fence longer than any run of backticks in it.
fn fenced(lang: &str, body: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in body.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat((longest + 1).max(3));
    let nl = if body.ends_with('\n') { "" } else { "\n" };
    format!("{fence}{lang}\n{body}{nl}{fence}")
}

fn render_macro(name: &str, params: &[(String, String)], body: Option<&str>, rich: &str) -> String {
    let param = |k: &str| params.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str());
    let lang: String = param("language")
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "+-#._".contains(*c))
        .collect();
    match (name, body) {
        ("code" | "noformat", Some(b)) => fenced(&lang, b),
        (n, Some(b)) if is_mermaid(n) => fenced("mermaid", b),
        (n, _) if panel(n).is_some() => {
            let title = param("title").map(|t| format!(": {t}")).unwrap_or_default();
            quoted(
                Some(&format!("**{}{title}**", panel(n).unwrap_or_default())),
                rich,
            )
        }
        ("drawio" | "drawio-sketch", _) => match param("diagramName") {
            Some(d) => format!("[drawio: {d}]"),
            None => "[drawio]".to_string(),
        },
        (n, b) => {
            let ps: Vec<String> = params.iter().map(|(k, v)| format!("{k}={v}")).collect();
            let mut out = if ps.is_empty() {
                format!("[{n}]")
            } else {
                format!("[{n}: {}]", ps.join(", "))
            };
            let inner = rich.trim();
            if let Some(b) = b {
                out.push('\n');
                out.push_str(&fenced("", b));
            } else if !inner.is_empty() {
                out.push('\n');
                out.push_str(inner);
            }
            out
        }
    }
}

/// `body` as a quote, `head` its first line.
fn quoted(head: Option<&str>, body: &str) -> String {
    let mut lines: Vec<String> = head.map(|h| vec![format!("> {h}")]).unwrap_or_default();
    for l in body.trim().lines() {
        lines.push(if l.trim().is_empty() {
            ">".to_string()
        } else {
            format!("> {l}")
        });
    }
    lines.join("\n")
}

/// A GFM table: the first row as its header, each row as wide as the widest.
fn table(t: &Table) -> String {
    let width = t.rows.iter().map(Vec::len).max().unwrap_or(0);
    if width == 0 {
        return String::new();
    }
    let row = |r: &Vec<String>| {
        let mut cells = r.clone();
        cells.resize(width, String::new());
        format!("| {} |", cells.join(" | "))
    };
    let rows: Vec<&Vec<String>> = t.rows.iter().filter(|r| !r.is_empty()).collect();
    let mut out = vec![row(rows[0]), format!("|{}", " --- |".repeat(width))];
    out.extend(rows[1..].iter().map(|r| row(r)));
    if t.merged {
        out.push(String::new());
        out.push(
            "(this table has merged cells: a cell that spans several is followed by empty ones)"
                .into(),
        );
    }
    out.join("\n")
}

/// Trailing spaces off each line and at most one blank line in a row, but inside a fenced block;
/// no blank line at either end; the heading marks taken out, each heading's offset kept.
fn tidy(s: &str) -> (String, Vec<usize>) {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut heads = Vec::new();
    let mut blank = 0;
    let mut fence: Option<String> = None;
    for raw in s.lines() {
        let head = raw.contains(HEAD);
        // the page's own control characters were left out where it was read; this is a second
        // net, as the plain text's
        let l: String = raw
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .collect();
        let l = if fence.is_some() {
            l.as_str()
        } else {
            l.trim_end()
        };
        let t = l.trim_start();
        let ticks: String = t.chars().take_while(|c| *c == '`').collect();
        if fence.is_none() && l.trim().is_empty() {
            blank += 1;
            continue;
        }
        if !out.is_empty() {
            let sep = if blank > 0 { "\n\n" } else { "\n" };
            out.push_str(sep);
            chars += sep.len();
        }
        blank = 0;
        if head && fence.is_none() {
            heads.push(chars);
        }
        out.push_str(l);
        chars += l.chars().count();
        if ticks.len() >= 3 {
            match &fence {
                None => fence = Some(ticks),
                Some(f) if t.trim_end() == f.as_str() => fence = None,
                _ => {}
            }
        }
    }
    (out.trim_end().to_string(), heads)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md(s: &str) -> String {
        to_markdown(s).0
    }

    #[test]
    fn headings_lists_and_emphasis() {
        let (text, heads) = to_markdown(concat!(
            "<h1>Title</h1><p>Hello <strong>bold</strong>, <em>it</em>, <s>gone</s>, <code>x()</code>.</p>",
            "<ul><li>one<ul><li>inner</li></ul></li><li><p>two</p></li></ul>",
            "<ol><li>first</li><li>second<ol><li>a</li><li>b</li></ol></li></ol>",
            "<h2>Next</h2><p>a<br/>b</p>",
            "<ac:task-list><ac:task><ac:task-status>complete</ac:task-status><ac:task-body>done</ac:task-body></ac:task><ac:task><ac:task-status>incomplete</ac:task-status><ac:task-body>todo</ac:task-body></ac:task></ac:task-list>",
        ));
        assert_eq!(
            text,
            "# Title\n\nHello **bold**, *it*, ~~gone~~, `x()`.\n\n- one\n  - inner\n- two\n\n1. first\n2. second\n  1. a\n  2. b\n\n## Next\n\na\nb\n\n- [x] done\n- [ ] todo",
            "{text}"
        );
        let shown: Vec<String> = heads
            .iter()
            .map(|o| text.chars().skip(*o).take_while(|c| *c != '\n').collect())
            .collect();
        assert_eq!(shown, ["# Title", "## Next"]);
    }

    #[test]
    fn tables_code_panels_and_diagrams() {
        let text = md(concat!(
            "<table><tbody><tr><th>a</th><th>b|c</th></tr><tr><td colspan=\"2\">wide</td></tr><tr><td>1</td></tr></tbody></table>",
            r#"<ac:structured-macro ac:name="code"><ac:parameter ac:name="language">rust</ac:parameter><ac:parameter ac:name="title">secret-ish</ac:parameter><ac:plain-text-body><![CDATA[fn main() {}
// ``` inside]]></ac:plain-text-body></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="info"><ac:parameter ac:name="title">Heads up</ac:parameter><ac:rich-text-body><p>Read <strong>this</strong>.</p><p>And this.</p></ac:rich-text-body></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="mermaid-cloud"><ac:plain-text-body><![CDATA[graph TD; A-->B]]></ac:plain-text-body></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="drawio"><ac:parameter ac:name="diagramName">Login flow</ac:parameter><ac:parameter ac:name="revision">3</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="inc-drawio"><ac:parameter ac:name="diagramName">Secret flow</ac:parameter><ac:parameter ac:name="pageId">21</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="jira"><ac:parameter ac:name="key">OPS-1</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Secret child"/></ac:link></ac:parameter></ac:structured-macro>"#,
        ));
        for want in [
            "| a | b\\|c |\n| --- | --- |\n| wide |  |\n| 1 |  |\n\n(this table has merged cells",
            "````rust\nfn main() {}\n// ``` inside\n````",
            "> **Info: Heads up**\n> Read **this**.\n>\n> And this.",
            "```mermaid\ngraph TD; A-->B\n```",
            "[drawio: Login flow]",
            "[inc-drawio]",
            "[jira]",
            "[include]",
        ] {
            assert!(text.contains(want), "{want}\n---\n{text}");
        }
        for not in ["secret-ish", "revision", "Secret flow", "pageId", "OPS-1"] {
            assert!(!text.contains(not), "{not}\n---\n{text}");
        }
        // an include names the other page by its title only, never its text
        assert!(
            text.contains("[include]\n[Secret child](page: Secret child)"),
            "{text}"
        );
    }

    /// #685: links as `[text](where)`, images as `![name](where)`.
    #[test]
    fn links_and_images_say_where_they_point() {
        let text = md(concat!(
            r#"<p>Go <a href="https://x.example/a b(c)">there</a>, <a href="https://y.example/"></a>.</p>"#,
            r#"<p><ac:image ac:alt="Flow chart"><ri:attachment ri:filename="flow.png"/></ac:image></p>"#,
            r#"<p><ac:image><ri:attachment ri:filename="theirs.png"><ri:page ri:content-title="Secret"/></ri:attachment></ac:image></p>"#,
            r#"<p><ac:image><ri:url ri:value="https://img.example/i.png"/></ac:image></p>"#,
            r#"<p>see <ac:link><ri:page ri:content-title="Other page"/></ac:link> and <ac:link><ri:page ri:content-title="X"/><ac:plain-text-link-body><![CDATA[this]]></ac:plain-text-link-body></ac:link></p>"#,
            r#"<p><ac:link><ri:attachment ri:filename="spec.pdf"/></ac:link> and <ac:link><ri:attachment ri:filename="o.txt"><ri:page ri:content-title="Other"/></ri:attachment><ac:link-body><strong>that</strong></ac:link-body></ac:link></p>"#,
        ));
        for want in [
            "Go [there](https://x.example/a%20b%28c%29), [https://y.example/](https://y.example/).",
            "![flow.png](attachment: flow.png)",
            "![theirs.png](attachment: theirs.png on page: Secret)",
            "![image](https://img.example/i.png)",
            "see [Other page](page: Other page) and [this](page: X)",
            "[spec.pdf](attachment: spec.pdf) and [**that**](attachment: o.txt on page: Other)",
        ] {
            assert!(text.contains(want), "{want}\n---\n{text}");
        }
    }

    /// A line break in the source is a space, but in a `pre`; items with paragraphs in them are
    /// still one list; an entity that decodes to a control character in an attribute reaches
    /// neither the text nor the outline.
    #[test]
    fn line_breaks_paragraph_items_and_control_characters() {
        let (text, heads) = to_markdown(concat!(
            "<p>one\ntwo\r\nthree</p><pre>a\n  b\nc</pre>",
            "<ul><li><p>a</p></li><li><p>b</p><p>more</p></li></ul>",
            "<p><ac:link><ri:page ri:content-title=\"x&#7;&#1;&#27;[2Jy\"/></ac:link></p>",
            "<p><ac:image ac:alt=\"&#1;z\"><ri:attachment ri:filename=\"f&#1;.png\"/></ac:image></p>",
            "<ac:structured-macro ac:name=\"x&#1;y\"/>",
        ));
        assert!(
            text.starts_with("one two three\n\n```\na\n  b\nc\n```"),
            "{text:?}"
        );
        assert!(text.contains("\n- a\n- b\n  more\n"), "{text:?}");
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert!(heads.is_empty(), "{heads:?}");
    }

    #[test]
    fn what_is_not_well_formed_is_shown_never_a_panic() {
        assert_eq!(md("<p>a < b"), "<p>a < b");
        for odd in [
            "<ac:link><p>a</ac:link>é</p>",
            "<a href=\"x\"><h1>é</a></h1>",
            "<td>x</td></tr>",
            "<table><tr><td>a",
            "</ul></li><li>x",
            "<ac:structured-macro ac:name=\"info\"><p>open",
        ] {
            let _ = to_markdown(odd);
        }
        assert_eq!(md("<p>a\u{7}b</p>"), "ab");
    }
}
