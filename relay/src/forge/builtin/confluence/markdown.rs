//! #714: a page's storage format as GitHub-flavoured Markdown, for `page show --format markdown`.
//!
//! From storage format only, as the plain text is: the rendered forms would expand an include,
//! an excluded page's text with it. A page another names is said as [`super::links`] says it:
//! its title and id only when it is inside the target.
//!
//! | storage | Markdown |
//! |---|---|
//! | `h1`–`h6` | `#` … `######` |
//! | `ul`, `ol`, nested; a task list | `- `, `1. `, a nested item under its parent's text; `- [ ]` / `- [x]` |
//! | `strong` / `b`, `em` / `i`, `s` / `del` / `strike`, `code` | `**`, `*`, `~~`, `` ` `` |
//! | `a href`, `ac:link` | `[text](address)`, `[text](page: <title>, id <id>)`, `[text](attachment: <file>)`; a page outside the target as `text (page outside the target)` |
//! | `ac:image` | `![name](attachment: <file>)`, `![image](address)` |
//! | `table` | a GFM table, its first row the header; merged cells noted under it; at most 64 columns |
//! | `pre`, `code` / `noformat` macro | a fenced block, with its language; the fence longer than any run of backticks in it |
//! | a Mermaid macro with its source | a `mermaid` fenced block |
//! | `drawio`, `jira`, `status`, `children`, `pagetree`, `view-file`, … | [`super::links::macro_label`] |
//! | `info`, `note`, `tip`, `warning`, `panel`, `expand` | a quote, its kind (and title) first |
//! | any other macro | `[name]`, then what it holds |
//!
//! The page's text is escaped where Markdown would read it as markup: `<` as `&lt;`, a line's
//! leading `#` or `>`, and `[ ] ( )` in a link's text and target; not inside code. Control
//! characters, bidirectional overrides and invisible marks are left out. What is not well-formed
//! is shown as the text it is, never refused; what would grow past [`out_max`] is cut, and said.

use crate::forge::command::is_unsafe_char;

use super::links::{macro_label, reads_param, Ctx, Named, Param, Ref, OUTSIDE};
use super::storage::{address, heading, one_line, tokens, Token};

/// Marks a heading's line while it is built; never in what is returned (the page's own control
/// characters are left out where it is read)
const HEAD: char = '\u{1}';
/// Marks a fence of this converter's own: only those open and close a block when tidying
const FENCE: char = '\u{2}';
/// The most columns a table shows
const TABLE_COLS: usize = 64;
/// The deepest a list is indented, and quotes nest
const LIST_DEPTH: usize = 10;
const QUOTE_DEPTH: usize = 5;

/// The most characters the Markdown of `src` may have: four times its own, and some.
pub fn out_max(src: &str) -> usize {
    src.len().saturating_mul(4) + 64 * 1024
}

/// An attribute's value as text: one line, nothing unsafe (an entity can decode to anything).
fn clean(s: &str) -> String {
    one_line(
        &s.chars()
            .filter(|c| !is_unsafe_char(*c))
            .collect::<String>(),
    )
}

/// Text of a link or an image: one line, `[ ] ( )` escaped.
fn esc_link(s: &str) -> String {
    let mut out = String::new();
    for c in clean(s).chars() {
        if "[]()".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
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

/// Where a link or an image points.
#[derive(Debug, Clone, Default)]
enum To {
    #[default]
    Nothing,
    User,
    /// `ri:page`; `None`: one that makes no reference (a blog post), outside
    Page(Option<Ref>),
    /// `ri:attachment`, and the page it is of when not this one
    File(String, Option<Option<Ref>>),
    Url(String),
}

/// What is open, each with the buffer its content goes to.
enum Open {
    Macro {
        name: String,
        params: Vec<Param>,
        /// Its plain-text body, every CDATA section of it
        body: Option<String>,
        /// The pages its parameters name (an include's page)
        pages: Vec<Option<Ref>>,
    },
    /// `<a href>`
    Anchor(String),
    /// `ac:link`: whether it has a body, what it shows without one, where it points
    Link {
        body: bool,
        shown: String,
        to: To,
    },
    /// A table cell: how many columns it spans, how many rows
    Cell {
        span: usize,
        rows: usize,
    },
    Quote,
    Pre,
}

#[derive(Default)]
struct Table {
    rows: Vec<Vec<String>>,
    merged: bool,
    cut: bool,
    /// Per column, how many rows below a cell above still covers
    covered: Vec<usize>,
}

impl Table {
    /// The covered columns from the current row's end onward, as empty cells
    fn fill_covered(&mut self, upto: Option<usize>) {
        let Some(row) = self.rows.last_mut() else {
            return;
        };
        loop {
            let col = row.len();
            if upto.is_some_and(|u| col >= u) {
                return;
            }
            match self.covered.get_mut(col) {
                Some(n) if *n > 0 => {
                    *n -= 1;
                    row.push(String::new());
                }
                _ => return,
            }
        }
    }
}

struct List {
    ordered: bool,
    n: usize,
    /// The column the current item's text starts at
    col: usize,
}

#[derive(Default)]
struct Md<'c> {
    ctx: Option<&'c Ctx>,
    /// The buffers: the page, then one per [`Open`]
    bufs: Vec<String>,
    open: Vec<Open>,
    lists: Vec<List>,
    tables: Vec<Table>,
    /// The parameter being read, when its macro reads it
    param: Option<Param>,
    in_param: usize,
    /// The `ac:image` open: what it shows, where it points
    image: Option<(String, To)>,
    /// Just after a list item's marker: a block there starts nothing new
    item_start: bool,
    in_status: bool,
    /// `ac:task-id`, `ac:task-uuid`: no text of the page
    in_skip: usize,
    in_code: usize,
}

impl Md<'_> {
    fn buf(&mut self) -> &mut String {
        self.bufs.last_mut().expect("the page's buffer")
    }

    fn push(&mut self, s: &str) {
        if !s.is_empty() {
            self.item_start = false;
        }
        // a block that spans lines, inside a list item, is indented under the item's text
        if s.contains('\n') && !self.lists.is_empty() && self.bufs.len() == 1 {
            let pad = format!("\n{}", " ".repeat(self.col()));
            let s = s.replace('\n', &pad);
            self.buf().push_str(&s);
        } else {
            self.buf().push_str(s);
        }
    }

    /// The column the current list item's text starts at
    fn col(&self) -> usize {
        self.lists.last().map_or(0, |l| l.col)
    }

    /// A new block: a blank line, or inside a list a line indented under its item.
    fn block(&mut self) {
        if self.item_start || self.buf().is_empty() {
            return;
        }
        if !self.lists.is_empty() {
            self.line();
            let pad = " ".repeat(self.col());
            self.buf().push_str(&pad);
        } else {
            let b = self.buf();
            if !b.ends_with("\n\n") {
                b.push_str(if b.ends_with('\n') { "\n" } else { "\n\n" });
            }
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

    fn quote_depth(&self) -> usize {
        self.open
            .iter()
            .filter(|o| match o {
                Open::Quote => true,
                Open::Macro { name, .. } => panel(name).is_some(),
                _ => false,
            })
            .count()
    }

    fn ctx(&self) -> &Ctx {
        static EMPTY: std::sync::OnceLock<Ctx> = std::sync::OnceLock::new();
        self.ctx.unwrap_or_else(|| EMPTY.get_or_init(Ctx::default))
    }

    /// How a link to `to` reads, with `text` (its own, or what it shows without one).
    fn link(&self, text: &str, own: bool, to: &To) -> String {
        let ctx = self.ctx();
        let page = |r: &Option<Ref>, what: &str| match ctx.named(r.as_ref()) {
            Named::Inside(id, title) => Ok(format!("{what}page: {}, id {id}", esc_link(title))),
            Named::Outside => Err(()),
        };
        let text_or = |fallback: &str| {
            if own {
                esc_link(text)
            } else {
                fallback.to_string()
            }
        };
        let outside = |what: &str| {
            if own && !text.trim().is_empty() {
                format!("{} ({what})", esc_link(text))
            } else {
                format!("({what})")
            }
        };
        match to {
            To::Nothing => esc_link(text),
            To::User => "@user".into(),
            To::Page(r) => match page(r, "") {
                Ok(t) => {
                    let title = match ctx.named(r.as_ref()) {
                        Named::Inside(_, title) => esc_link(title),
                        Named::Outside => String::new(),
                    };
                    format!("[{}]({t})", text_or(&title))
                }
                Err(()) => outside(OUTSIDE),
            },
            To::File(f, None) => {
                format!("[{}](attachment: {})", text_or(&esc_link(f)), esc_link(f))
            }
            To::File(f, Some(r)) => match page(r, " on ") {
                Ok(t) => format!(
                    "[{}](attachment: {}{t})",
                    text_or(&esc_link(f)),
                    esc_link(f)
                ),
                Err(()) => outside(&format!("a file of a {OUTSIDE}")),
            },
            To::Url(u) => match ctx.same_site(u) {
                Some(r) => self.link(text, own, &To::Page(r)),
                None => {
                    let shown = if text.trim().is_empty() {
                        u.as_str()
                    } else {
                        text
                    };
                    format!("[{}]({})", esc_link(shown), esc_link(u))
                }
            },
        }
    }
}

/// `src` as Markdown, and the character offset of each line that is one of the page's own
/// headings. `ctx`: what is known of the pages it names; without one, every other page is said
/// to be outside the target.
pub fn to_markdown(src: &str, ctx: Option<&Ctx>) -> (String, Vec<usize>) {
    let Ok(toks) = tokens(src) else {
        let shown: String = src
            .chars()
            .filter(|c| !is_unsafe_char(*c) || matches!(c, '\n' | '\t'))
            .collect();
        return (shown, Vec::new());
    };
    let mut m = Md {
        ctx,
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
    let (mut out, heads) = tidy(&m.bufs[0]);
    let max = out_max(src);
    if out.len() > max {
        let mut at = max;
        while !out.is_char_boundary(at) {
            at -= 1;
        }
        out.truncate(at);
        out.push_str(&format!(
            "\n\n(the rest is left out: as Markdown the page would be larger than {max} bytes; show it with --format text or raw)"
        ));
    }
    (out, heads)
}

fn start(m: &mut Md, t: &Token, name: &str, closed: bool) {
    if m.in_param > 0 {
        param_ref(m, t, name);
        if name == "ac:parameter" && !closed {
            m.in_param += 1;
        }
        return;
    }
    match name {
        "ac:parameter" if !closed => {
            m.in_param += 1;
            m.param = match m.open.last() {
                Some(Open::Macro { .. }) => Some(Param {
                    name: clean(t.attr("ac:name").unwrap_or_default()),
                    ..Param::default()
                }),
                _ => None,
            };
        }
        "ac:task-id" | "ac:task-uuid" if !closed => m.in_skip += 1,
        "br" => {
            if m.open.iter().any(|o| matches!(o, Open::Pre)) {
                m.buf().push('\n');
            } else {
                m.line();
                if !m.lists.is_empty() {
                    let pad = " ".repeat(m.col());
                    m.buf().push_str(&pad);
                }
            }
        }
        "p" | "div" | "ac:layout-section" | "ac:layout-cell" | "ac:rich-text-body" => m.block(),
        "ul" | "ol" | "ac:task-list" if !closed => {
            m.line();
            let col = m.col();
            m.lists.push(List {
                ordered: name == "ol",
                n: 0,
                col,
            });
        }
        "li" | "ac:task" if !closed => {
            m.line();
            let depth = m.lists.len();
            let parent = if (2..=LIST_DEPTH).contains(&depth) {
                m.lists[depth - 2].col
            } else if depth > LIST_DEPTH {
                m.lists[LIST_DEPTH - 2].col
            } else {
                0
            };
            let marker = match m.lists.last_mut() {
                Some(l) if l.ordered => {
                    l.n += 1;
                    format!("{}. ", l.n)
                }
                _ => "- ".to_string(),
            };
            if let Some(l) = m.lists.last_mut() {
                l.col = parent + marker.len();
            }
            m.buf().push_str(&format!("{}{marker}", " ".repeat(parent)));
            m.item_start = true;
        }
        "ac:task-status" => m.in_status = !closed,
        "strong" | "b" => m.push("**"),
        "em" | "i" => m.push("*"),
        "s" | "del" | "strike" => m.push("~~"),
        "code" if !closed => {
            m.push("`");
            m.in_code += 1;
        }
        "blockquote" if !closed => {
            m.block();
            m.open(Open::Quote);
        }
        "pre" if !closed => {
            m.block();
            m.open(Open::Pre);
        }
        "table" if !closed => {
            m.block();
            m.tables.push(Table::default());
        }
        "tr" if !closed => {
            if let Some(tb) = m.tables.last_mut() {
                tb.rows.push(Vec::new());
                tb.fill_covered(None);
            }
        }
        "td" | "th" if !closed => {
            let n = |k| t.attr(k).and_then(|v| v.parse::<usize>().ok()).unwrap_or(1);
            if let Some(tb) = m.tables.last_mut() {
                tb.fill_covered(None);
            }
            m.open(Open::Cell {
                span: n("colspan").clamp(1, TABLE_COLS),
                rows: n("rowspan").clamp(1, 1000),
            });
        }
        "a" if !closed => {
            let href = address(&clean(t.attr("href").unwrap_or_default()));
            m.open(Open::Anchor(href));
        }
        "ac:structured-macro" if !closed => {
            m.block();
            m.open(Open::Macro {
                name: clean(t.attr("ac:name").unwrap_or("macro")),
                params: Vec::new(),
                body: None,
                pages: Vec::new(),
            });
        }
        "ac:structured-macro" => {
            m.block();
            let n = clean(t.attr("ac:name").unwrap_or("macro"));
            let shown = macro_label(&n, &[], m.ctx()).unwrap_or_else(|| format!("[{n}]"));
            m.push(&shown);
        }
        "ac:link" if !closed => m.open(Open::Link {
            body: false,
            shown: String::new(),
            to: To::Nothing,
        }),
        "ac:link-body" | "ac:plain-text-link-body" => {
            if let Some(Open::Link { body, .. }) = m.open.last_mut() {
                *body = true;
            }
        }
        "ac:image" if !closed => {
            m.image = Some((clean(t.attr("ac:alt").unwrap_or("image")), To::Nothing))
        }
        "ac:image" => m.push("![image]()"),
        "ri:page" | "ri:blog-post" | "ri:content-entity" | "ri:attachment" | "ri:user"
        | "ri:url" => reference(m, t, name),
        _ => {
            if let Some(h) = heading(name) {
                m.block();
                m.line();
                m.push(&format!("{}{HEAD} ", "#".repeat(h)));
            }
        }
    }
}

/// A page or a file inside a macro's parameter: kept for the macro, never shown as a link.
fn param_ref(m: &mut Md, t: &Token, name: &str) {
    let r = match name {
        "ri:page" => Some(m.ctx().page_ref(t)),
        "ri:blog-post" | "ri:content-entity" => Some(None),
        _ => None,
    };
    if let Some(p) = m.param.as_mut() {
        match (name, &r) {
            (_, Some(r)) => p.page = Some(r.clone()),
            ("ri:attachment", _) => p.file = Some(clean(t.attr("ri:filename").unwrap_or_default())),
            _ => {}
        }
    }
    if let (Some(r), Some(Open::Macro { pages, .. })) = (r, m.open.last_mut()) {
        pages.push(r);
    }
}

/// A reference inside a link or an image: where it points.
fn reference(m: &mut Md, t: &Token, name: &str) {
    let other = match name {
        "ri:page" => Some(m.ctx().page_ref(t)),
        "ri:blog-post" | "ri:content-entity" => Some(None),
        _ => None,
    };
    let (shown, to) = match name {
        "ri:attachment" => {
            let f = clean(t.attr("ri:filename").unwrap_or_default());
            (f.clone(), To::File(f, None))
        }
        "ri:user" => ("@user".to_string(), To::User),
        "ri:url" => {
            let u = address(&clean(t.attr("ri:value").unwrap_or_default()));
            (u.clone(), To::Url(u))
        }
        _ => (String::new(), To::Page(other.clone().flatten())),
    };
    // inside a reference already made: the page the file is of
    let nest = |old: &mut To| match (old, other.clone()) {
        (To::File(_, of @ None), Some(r)) => {
            *of = Some(r);
            true
        }
        _ => false,
    };
    if let Some((alt, to_img)) = m.image.as_mut() {
        if matches!(to_img, To::Nothing) {
            if name == "ri:attachment" {
                *alt = shown;
            }
            *to_img = to;
        } else {
            nest(to_img);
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
        if matches!(tt, To::Nothing) {
            *s = shown;
            *tt = to;
        } else {
            nest(tt);
        }
    }
}

fn end(m: &mut Md, name: &str) {
    if m.in_param > 0 {
        if name == "ac:parameter" {
            m.in_param -= 1;
            if m.in_param == 0 {
                if let Some(p) = m.param.take() {
                    if let Some(Open::Macro {
                        name: mname,
                        params,
                        ..
                    }) = m.open.last_mut()
                    {
                        if reads_param(mname, &p.name)
                            || matches!(mname.as_str(), "code" | "noformat")
                            || panel(mname).is_some()
                        {
                            params.push(p);
                        }
                    }
                }
            }
        }
        return;
    }
    match name {
        "ac:task-id" | "ac:task-uuid" => m.in_skip = m.in_skip.saturating_sub(1),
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
        "code" => {
            m.in_code = m.in_code.saturating_sub(1);
            m.push("`");
        }
        "pre" => {
            if let Some((_, b)) = m.close(|o| matches!(o, Open::Pre)) {
                let f = fenced("", &b);
                m.push(&f);
                m.block();
            }
        }
        "blockquote" => {
            if let Some((_, b)) = m.close(|o| matches!(o, Open::Quote)) {
                let deep = m.quote_depth() >= QUOTE_DEPTH;
                let q = if deep {
                    b.trim().to_string()
                } else {
                    quoted(None, &b)
                };
                m.push(&q);
                m.block();
            }
        }
        "td" | "th" => {
            if let Some((Open::Cell { span, rows }, b)) =
                m.close(|o| matches!(o, Open::Cell { .. }))
            {
                let cell = one_line(&b.replace([HEAD, FENCE], "")).replace('|', "\\|");
                if let Some(tb) = m.tables.last_mut() {
                    tb.merged |= span > 1 || rows > 1;
                    if let Some(r) = tb.rows.last_mut() {
                        let col = r.len();
                        r.push(cell);
                        r.extend(std::iter::repeat_n(String::new(), span - 1));
                        if tb.covered.len() < col + span {
                            tb.covered.resize(col + span, 0);
                        }
                        for c in &mut tb.covered[col..col + span] {
                            *c = rows - 1;
                        }
                    }
                }
            }
        }
        "tr" => {
            if let Some(tb) = m.tables.last_mut() {
                tb.fill_covered(None);
            }
        }
        "table" => {
            if let Some(tb) = m.tables.pop() {
                let t = table(tb);
                m.push(&t);
                m.block();
            }
        }
        "a" => {
            if let Some((Open::Anchor(href), b)) = m.close(|o| matches!(o, Open::Anchor(_))) {
                let text = one_line(&b);
                let l = m.link(&text, true, &To::Url(href));
                m.push(&l);
            }
        }
        "ac:link" => {
            if let Some((Open::Link { body, shown, to }, b)) =
                m.close(|o| matches!(o, Open::Link { .. }))
            {
                let text = if body { one_line(&b) } else { shown };
                let l = m.link(&text, body, &to);
                m.push(&l);
            }
        }
        "ac:image" => {
            if let Some((alt, to)) = m.image.take() {
                let l = match &to {
                    To::Url(u) if m.ctx().same_site(u).is_none() => {
                        format!("![{}]({})", esc_link(&alt), esc_link(u))
                    }
                    To::File(f, None) => {
                        format!("![{}](attachment: {})", esc_link(&alt), esc_link(f))
                    }
                    To::Nothing => format!("![{}]()", esc_link(&alt)),
                    _ => format!("!{}", m.link(&alt, false, &to)),
                };
                m.push(&l);
            }
        }
        "ac:structured-macro" => {
            if let Some((
                Open::Macro {
                    name,
                    params,
                    body,
                    pages,
                },
                b,
            )) = m.close(|o| matches!(o, Open::Macro { .. }))
            {
                let deep = m.quote_depth() >= QUOTE_DEPTH;
                let shown = render_macro(m, &name, &params, &pages, body.as_deref(), &b, deep);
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
    if m.in_skip > 0 {
        return;
    }
    // a line break in the source is a space, but in `pre`
    let keep = m.open.iter().any(|o| matches!(o, Open::Pre));
    let s: String = s
        .chars()
        .filter_map(|c| match c {
            '\r' => None,
            '\n' if keep => Some('\n'),
            '\n' | '\u{a0}' => Some(' '),
            '\t' => Some('\t'),
            c if is_unsafe_char(c) => None,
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
        if let Some(p) = m.param.as_mut() {
            p.text.push_str(&s);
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
    if keep || m.in_code > 0 {
        m.push(&s);
        return;
    }
    // Markdown's own: raw HTML, and a leading `#` or `>` that would make a heading or a quote
    let mut s = s.replace('<', "&lt;");
    let line_start = {
        let b = m.buf();
        b.is_empty() || b.ends_with('\n') || b.trim_end_matches(' ').ends_with('\n')
    };
    if (line_start || m.item_start) && s.trim_start().starts_with(['#', '>']) {
        s = format!("\\{}", s.trim_start());
    }
    m.push(&s);
}

fn cdata(m: &mut Md, s: &str) {
    let s: String = s
        .chars()
        .filter(|c| !is_unsafe_char(*c) || matches!(c, '\n' | '\t'))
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
        // every CDATA section of the body, joined
        body.get_or_insert_with(String::new).push_str(&s);
        return;
    }
    m.push(&s);
}

/// A fenced block of `body`, its fence longer than any run of backticks in it, each fence line
/// marked as this converter's own.
fn fenced(lang: &str, body: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in body.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat((longest + 1).max(3));
    let body = body.trim_matches('\n');
    format!("{FENCE}{fence}{lang}\n{body}\n{FENCE}{fence}")
}

fn render_macro(
    m: &Md,
    name: &str,
    params: &[Param],
    pages: &[Option<Ref>],
    body: Option<&str>,
    rich: &str,
    deep: bool,
) -> String {
    let param = |k: &str| params.iter().find(|x| x.name == k).map(|x| clean(&x.text));
    let lang: String = param("language")
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "+-#._".contains(*c))
        .take(30)
        .collect();
    if let (Some(b), true) = (body, name == "code" || name == "noformat") {
        return fenced(&lang, b);
    }
    if let (Some(b), true) = (body, is_mermaid(name)) {
        return fenced("mermaid", b);
    }
    if let Some(kind) = panel(name) {
        let title = param("title")
            .filter(|t| !t.is_empty())
            .map(|t| format!(": {}", esc_link(&t)))
            .unwrap_or_default();
        let head = format!("**{kind}{title}**");
        if deep {
            return format!("{head}\n{}", rich.trim());
        }
        return quoted(Some(&head), rich);
    }
    let ctx = m.ctx();
    let label = macro_label(name, params, ctx).unwrap_or_else(|| {
        // any other: its name, and the pages its parameters name as the target allows
        let named: Vec<String> = pages
            .iter()
            .map(|r| match ctx.named(r.as_ref()) {
                Named::Inside(id, title) => format!("page: {}, id {id}", esc_link(title)),
                Named::Outside => OUTSIDE.to_string(),
            })
            .collect();
        if named.is_empty() {
            format!("[{name}]")
        } else {
            format!("[{name}: {}]", named.join(", "))
        }
    });
    let mut out = label;
    let inner = rich.trim();
    if let Some(b) = body {
        out.push('\n');
        out.push_str(&fenced("", b));
    } else if !inner.is_empty() {
        out.push('\n');
        out.push_str(inner);
    }
    out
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

/// A GFM table: the first row as its header, each row as wide as the widest, at most
/// [`TABLE_COLS`] columns.
fn table(mut t: Table) -> String {
    for r in &mut t.rows {
        if r.len() > TABLE_COLS {
            r.truncate(TABLE_COLS);
            t.cut = true;
        }
    }
    let rows: Vec<&Vec<String>> = t.rows.iter().filter(|r| !r.is_empty()).collect();
    let width = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    if width == 0 {
        return String::new();
    }
    let row = |r: &Vec<String>| {
        let mut cells = r.clone();
        cells.resize(width, String::new());
        format!("| {} |", cells.join(" | "))
    };
    let mut out = vec![row(rows[0]), format!("|{}", " --- |".repeat(width))];
    out.extend(rows[1..].iter().map(|r| row(r)));
    let mut notes = Vec::new();
    if t.merged {
        notes.push("this table has merged cells: a merged cell's text is in its first row and column, and the cells it covers are empty");
    }
    if t.cut {
        notes.push("its columns after the 64th are left out");
    }
    if !notes.is_empty() {
        out.push(String::new());
        out.push(format!("({})", notes.join("; ")));
    }
    out.join("\n")
}

/// Trailing spaces off each line and at most one blank line in a row, but inside a fenced block
/// of this converter's own; no blank line at either end; the marks taken out, each heading's
/// offset kept.
fn tidy(s: &str) -> (String, Vec<usize>) {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut heads = Vec::new();
    let mut blank = 0;
    let mut in_fence = false;
    for raw in s.lines() {
        let head = raw.contains(HEAD);
        let ours = raw.trim_start().starts_with(FENCE);
        let l: String = raw
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .collect();
        let l = if in_fence && !ours {
            l.as_str()
        } else {
            l.trim_end()
        };
        if !in_fence && l.trim().is_empty() {
            blank += 1;
            continue;
        }
        if !out.is_empty() {
            let sep = if blank > 0 { "\n\n" } else { "\n" };
            out.push_str(sep);
            chars += sep.len();
        }
        blank = 0;
        if head && !in_fence {
            heads.push(chars);
        }
        out.push_str(l);
        chars += l.chars().count();
        if ours {
            in_fence = !in_fence;
        }
    }
    (out.trim_end().to_string(), heads)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md(s: &str) -> String {
        to_markdown(s, None).0
    }

    #[test]
    fn headings_lists_and_emphasis() {
        let (text, heads) = to_markdown(
            concat!(
                "<h1>Title</h1><p>Hello <strong>bold</strong>, <em>it</em>, <s>gone</s>, <code>x()</code>.</p>",
                "<ul><li>one<ul><li>inner</li></ul></li><li><p>two</p></li></ul>",
                "<ol><li>first</li><li>second<ol><li>a</li><li>b</li></ol></li></ol>",
                "<h2>Next</h2><p>a<br/>b</p>",
                "<ac:task-list><ac:task><ac:task-id>17</ac:task-id><ac:task-uuid>9f1c</ac:task-uuid><ac:task-status>complete</ac:task-status><ac:task-body>done</ac:task-body></ac:task><ac:task><ac:task-id>18</ac:task-id><ac:task-status>incomplete</ac:task-status><ac:task-body>todo</ac:task-body></ac:task></ac:task-list>",
            ),
            None,
        );
        // a nested item starts under its parent's text: 2 columns under `- `, 3 under `2. `
        assert_eq!(
            text,
            "# Title\n\nHello **bold**, *it*, ~~gone~~, `x()`.\n\n- one\n  - inner\n- two\n\n1. first\n2. second\n   1. a\n   2. b\n\n## Next\n\na\nb\n\n- [x] done\n- [ ] todo",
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
            r#"<ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Secret child"/></ac:link></ac:parameter></ac:structured-macro>"#,
        ));
        for want in [
            "| a | b\\|c |\n| --- | --- |\n| wide |  |\n| 1 |  |\n\n(this table has merged cells",
            "````rust\nfn main() {}\n// ``` inside\n````",
            "> **Info: Heads up**\n> Read **this**.\n>\n> And this.",
            "```mermaid\ngraph TD; A-->B\n```",
            "[drawio: Login flow]",
            "[inc-drawio]",
            "[include: page outside the target]",
        ] {
            assert!(text.contains(want), "{want}\n---\n{text}");
        }
        for not in [
            "secret-ish",
            "revision",
            "Secret flow",
            "pageId",
            "Secret child",
        ] {
            assert!(!text.contains(not), "{not}\n---\n{text}");
        }
    }

    /// Rows spanned from above get their cells, so a row's columns stay in place.
    #[test]
    fn a_rowspan_keeps_the_columns_below_in_place() {
        let text = md(concat!(
            "<table><tbody>",
            "<tr><th>k</th><th>v</th><th>w</th></tr>",
            "<tr><td rowspan=\"2\">A</td><td>1</td><td>2</td></tr>",
            "<tr><td>3</td><td>4</td></tr>",
            "<tr><td>B</td><td colspan=\"2\" rowspan=\"2\">wide</td></tr>",
            "<tr><td>C</td></tr>",
            "</tbody></table>",
        ));
        assert_eq!(
            text,
            "| k | v | w |\n| --- | --- | --- |\n| A | 1 | 2 |\n|  | 3 | 4 |\n| B | wide |  |\n| C |  |  |\n\n(this table has merged cells: a merged cell's text is in its first row and column, and the cells it covers are empty)"
        );
    }

    /// Fences: a `pre` with backticks in it gets a longer fence; a page's own ``` in a paragraph
    /// is text, and does not make what follows a code block.
    #[test]
    fn fences_are_the_converter_s_own() {
        let text = md("<pre>a\n```\nb</pre><p>```</p><p>x  </p><p>y</p>");
        assert_eq!(text, "````\na\n```\nb\n````\n\n```\n\nx\n\ny", "{text:?}");
        let text = md("<p>```</p><p>a</p><p></p><p>b</p>");
        assert_eq!(text, "```\n\na\n\nb", "{text:?}");
        // several CDATA sections of one body are one block
        let text = md(
            r#"<ac:structured-macro ac:name="code"><ac:plain-text-body><![CDATA[one]]><![CDATA[ two]]></ac:plain-text-body></ac:structured-macro>"#,
        );
        assert_eq!(text, "```\none two\n```");
    }

    /// A block inside a list item stays in the item.
    #[test]
    fn code_and_tables_in_a_list_item_are_indented_under_it() {
        let text = md(concat!(
            "<ol><li>run<ac:structured-macro ac:name=\"code\"><ac:plain-text-body><![CDATA[make\nmake test]]></ac:plain-text-body></ac:structured-macro></li>",
            "<li>see<table><tr><th>a</th></tr><tr><td>1</td></tr></table></li></ol>",
        ));
        assert_eq!(
            text,
            "1. run\n   ```\n   make\n   make test\n   ```\n2. see\n   | a |\n   | --- |\n   | 1 |",
            "{text}"
        );
    }

    /// Links and images say where they point; a page is named only inside the target.
    #[test]
    fn links_and_images_name_only_pages_inside_the_target() {
        let mut ctx = Ctx {
            page: "12".into(),
            target: "hb".into(),
            space: "HB".into(),
            host: Some("wiki.example.com".into()),
            ..Ctx::default()
        };
        ctx.inside.insert(
            Ref::Title {
                space: "HB".into(),
                title: "Other page".into(),
            },
            ("40".into(), "Other page".into()),
        );
        ctx.inside
            .insert(Ref::Id("41".into()), ("41".into(), "By id".into()));
        let (text, _) = to_markdown(
            concat!(
                r#"<p>Go <a href="https://x.example/a b(c)">th]ere</a>, <a href="https://y.example/"></a>.</p>"#,
                r#"<p><a href="https://wiki.example.com/wiki/spaces/HB/pages/41/By+id">by id</a> <a href="https://wiki.example.com/wiki/spaces/HB/pages/21/Secret+child">secret</a> <a href="/pages/viewpage.action?pageId=22"></a></p>"#,
                r#"<p><ac:image ac:alt="Flow chart"><ri:attachment ri:filename="flow.png"/></ac:image></p>"#,
                r#"<p><ac:image><ri:attachment ri:filename="theirs.png"><ri:page ri:content-title="Secret"/></ri:attachment></ac:image></p>"#,
                r#"<p><ac:image><ri:url ri:value="https://img.example/i.png"/></ac:image></p>"#,
                r#"<p>see <ac:link><ri:page ri:content-title="Other page"/></ac:link> and <ac:link><ri:page ri:content-title="Secret child"/><ac:plain-text-link-body><![CDATA[this]]></ac:plain-text-link-body></ac:link> and <ac:link><ri:page ri:content-title="Secret child"/></ac:link></p>"#,
                r#"<p><ac:link><ri:page ri:space-key="XX" ri:content-title="Other page"/></ac:link> <ac:link><ri:blog-post ri:content-title="News"/></ac:link></p>"#,
                r#"<p><ac:link><ri:attachment ri:filename="spec.pdf"/></ac:link> and <ac:link><ri:attachment ri:filename="o.txt"><ri:page ri:content-title="Other"/></ri:attachment><ac:link-body><strong>that</strong></ac:link-body></ac:link></p>"#,
            ),
            Some(&ctx),
        );
        for want in [
            r"Go [th\]ere](https://x.example/a%20b%28c%29), [https://y.example/](https://y.example/).",
            "[by id](page: By id, id 41) secret (page outside the target) (page outside the target)",
            "![flow.png](attachment: flow.png)",
            "!(a file of a page outside the target)",
            "![image](https://img.example/i.png)",
            "see [Other page](page: Other page, id 40) and this (page outside the target) and (page outside the target)",
            "(page outside the target) (page outside the target)",
            "[spec.pdf](attachment: spec.pdf) and **that** (a file of a page outside the target)",
        ] {
            assert!(text.contains(want), "{want}\n---\n{text}");
        }
        for not in [
            "Secret",
            "pages/21",
            "pageId=22",
            "theirs.png",
            "o.txt",
            "News",
            "XX",
        ] {
            assert!(!text.contains(not), "{not}\n---\n{text}");
        }
    }

    /// The page's text cannot make markup: raw HTML, a heading or a quote of its own.
    #[test]
    fn the_page_s_text_is_escaped_where_markdown_would_read_it() {
        let text = md("<p># not a heading</p><p>&gt; not a quote</p><p>a <script>x</script> &lt;b&gt;</p><p><code><b></code></p>");
        assert!(
            text.starts_with("\\# not a heading\n\n\\> not a quote\n\n"),
            "{text}"
        );
        assert!(text.contains("a x &lt;b>"), "{text}");
        assert!(!text.contains("<b>") || text.contains("`"), "{text}");
    }

    /// Nothing unsafe reaches the text, nor forges a heading or a fence.
    #[test]
    fn line_breaks_paragraph_items_and_unsafe_characters() {
        let (text, heads) = to_markdown(
            concat!(
                "<p>one\ntwo\r\nthree</p><pre>a\n  b\nc</pre>",
                "<ul><li><p>a</p></li><li><p>b</p><p>more</p></li></ul>",
                "<p><ac:image ac:alt=\"&#1;z&#x202e;\"><ri:attachment ri:filename=\"f&#2;.png\"/></ac:image></p>",
                "<ac:structured-macro ac:name=\"x&#1;y\"/>",
                "<p>a\u{202e}b\u{2066}c\u{7}d</p>",
            ),
            None,
        );
        assert!(
            text.starts_with("one two three\n\n```\na\n  b\nc\n```"),
            "{text:?}"
        );
        assert!(text.contains("\n- a\n- b\n  more\n"), "{text:?}");
        assert!(text.contains("abcd"), "{text:?}");
        assert!(
            !text.chars().any(|c| is_unsafe_char(c) && c != '\n'),
            "{text:?}"
        );
        assert!(heads.is_empty(), "{heads:?}");
    }

    /// What it may grow to is bounded: columns, nesting, the whole.
    #[test]
    fn growth_is_bounded() {
        let row: String = (0..100).map(|i| format!("<td>{i}</td>")).collect();
        let text = md(&format!("<table><tr>{row}</tr></table>"));
        assert!(
            text.contains("| 63 |") && !text.contains("| 64 |"),
            "{text}"
        );
        assert!(text.contains("columns after the 64th are left out"));
        let deep = "<ul><li>x".repeat(40) + &"</li></ul>".repeat(40);
        let text = md(&deep);
        assert!(text.lines().all(|l| l.len() < 40), "{text}");
        let quotes = "<blockquote>".repeat(30) + "q" + &"</blockquote>".repeat(30);
        let text = md(&quotes);
        assert!(
            text.lines().all(|l| l.matches('>').count() <= QUOTE_DEPTH),
            "{text}"
        );
        // many empty cells of colspan 50 would grow past the bound
        let wide = "<table><tr><td colspan=\"50\"></td></tr></table>".repeat(2000);
        let (text, _) = to_markdown(&wide, None);
        assert!(text.len() <= out_max(&wide) + 200, "{}", text.len());
        assert!(
            text.ends_with("show it with --format text or raw)"),
            "{}",
            text.len()
        );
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
            "<tr><td rowspan=\"999999\">x</td></tr>",
        ] {
            let _ = to_markdown(odd, None);
        }
    }
}
