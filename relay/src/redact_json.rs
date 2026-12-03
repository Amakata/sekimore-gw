//! #715: JSON inside a text (Jira Cloud's `--format raw`: the description and comments as ADF)
//! masked by its structure. The text rules run on each string's content alone, never across a
//! quote, so what is masked stays valid JSON; a field named like a secret, a `{name, value}`
//! pair and an ADF table's header and cells are paired as the text rules pair them in text.

use super::{Redactor, Span, Strength};

/// A JSON string: its content's byte range in the text (inside the quotes).
#[derive(Debug, Clone, Copy)]
pub(super) struct Str {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug)]
pub(super) enum Node {
    Obj(Vec<(Str, Node)>),
    Arr(Vec<Node>),
    Str(Str),
    Other,
}

/// How deep a document may nest before it is taken as text.
const DEPTH_MAX: usize = 128;

/// A part of a text: plain (its byte range), or a JSON document (an object or an array).
pub(super) enum Segment {
    Plain(usize, usize),
    Json(Node),
}

/// The text cut into plain parts and JSON documents. A document starts a line (after blanks) with
/// `{` or `[`. Every byte a parse looks at is charged to `budget`; `Err` when it runs out.
pub(super) fn segments(text: &str, budget: &mut usize) -> Result<Vec<Segment>, ()> {
    let mut out = Vec::new();
    let mut plain_from = 0;
    let mut line = 0;
    let b = text.as_bytes();
    while line < b.len() {
        let mut p = line;
        while p < b.len() && matches!(b[p], b' ' | b'\t') {
            p += 1;
        }
        if p < b.len() && matches!(b[p], b'{' | b'[') {
            let mut looked = 0usize;
            let parsed = Parser {
                b,
                looked: &mut looked,
            }
            .value(p, 0);
            *budget = budget.checked_sub(looked + 1).ok_or(())?;
            if let Ok((node, end)) = parsed {
                if p > plain_from {
                    out.push(Segment::Plain(plain_from, p));
                }
                out.push(Segment::Json(node));
                plain_from = end;
                line = end;
                continue;
            }
        }
        line = match text[line..].find('\n') {
            Some(n) => line + n + 1,
            None => b.len(),
        };
    }
    if plain_from < b.len() {
        out.push(Segment::Plain(plain_from, b.len()));
    }
    Ok(out)
}

struct Parser<'a> {
    b: &'a [u8],
    looked: &'a mut usize,
}

impl Parser<'_> {
    fn ws(&mut self, mut p: usize) -> usize {
        while p < self.b.len() && matches!(self.b[p], b' ' | b'\t' | b'\n' | b'\r') {
            p += 1;
        }
        *self.looked = (*self.looked).max(p);
        p
    }

    fn value(&mut self, p: usize, depth: usize) -> Result<(Node, usize), ()> {
        if depth > DEPTH_MAX {
            return Err(());
        }
        let p = self.ws(p);
        match self.b.get(p) {
            Some(b'{') => {
                let mut members = Vec::new();
                let mut q = self.ws(p + 1);
                if self.b.get(q) == Some(&b'}') {
                    return Ok((Node::Obj(members), q + 1));
                }
                loop {
                    let (k, after) = self.string(q)?;
                    let colon = self.ws(after);
                    if self.b.get(colon) != Some(&b':') {
                        return Err(());
                    }
                    let (v, after) = self.value(colon + 1, depth + 1)?;
                    members.push((k, v));
                    q = self.ws(after);
                    match self.b.get(q) {
                        Some(b',') => q = self.ws(q + 1),
                        Some(b'}') => return Ok((Node::Obj(members), q + 1)),
                        _ => return Err(()),
                    }
                }
            }
            Some(b'[') => {
                let mut items = Vec::new();
                let mut q = self.ws(p + 1);
                if self.b.get(q) == Some(&b']') {
                    return Ok((Node::Arr(items), q + 1));
                }
                loop {
                    let (v, after) = self.value(q, depth + 1)?;
                    items.push(v);
                    q = self.ws(after);
                    match self.b.get(q) {
                        Some(b',') => q += 1,
                        Some(b']') => return Ok((Node::Arr(items), q + 1)),
                        _ => return Err(()),
                    }
                }
            }
            Some(b'"') => self.string(p).map(|(s, e)| (Node::Str(s), e)),
            Some(_) => {
                // a number, true, false, null: up to the next delimiter, checked by serde_json
                let mut q = p;
                while q < self.b.len()
                    && !matches!(self.b[q], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                {
                    q += 1;
                }
                *self.looked = (*self.looked).max(q);
                let lit = std::str::from_utf8(&self.b[p..q]).map_err(|_| ())?;
                serde_json::from_str::<serde_json::Value>(lit).map_err(|_| ())?;
                if q == p {
                    return Err(());
                }
                Ok((Node::Other, q))
            }
            None => Err(()),
        }
    }

    /// A string at `p` (its opening quote): its content, and where it ends past the closing quote.
    fn string(&mut self, p: usize) -> Result<(Str, usize), ()> {
        if self.b.get(p) != Some(&b'"') {
            return Err(());
        }
        let mut q = p + 1;
        while q < self.b.len() {
            match self.b[q] {
                b'"' => {
                    *self.looked = (*self.looked).max(q);
                    return Ok((
                        Str {
                            start: p + 1,
                            end: q,
                        },
                        q + 1,
                    ));
                }
                b'\\' => q += 2,
                c if c < 0x20 => return Err(()),
                _ => q += 1,
            }
        }
        *self.looked = (*self.looked).max(self.b.len());
        Err(())
    }
}

/// A string's content, decoded.
pub(super) fn decoded(text: &str, s: Str) -> String {
    serde_json::from_str::<String>(&text[s.start - 1..s.end + 1]).unwrap_or_default()
}

/// Every string value of `node` (not the keys), in order.
pub(super) fn values(node: &Node, out: &mut Vec<Str>) {
    match node {
        Node::Obj(m) => m.iter().for_each(|(_, v)| values(v, out)),
        Node::Arr(xs) => xs.iter().for_each(|x| values(x, out)),
        Node::Str(s) => out.push(*s),
        Node::Other => {}
    }
}

/// A span inside a string's content moved off the middle of an escape (`\n`, `é`), so a
/// placeholder never leaves half of one behind.
pub(super) fn off_escapes(text: &str, s: Str, span: &mut Span) {
    let b = text.as_bytes();
    let mut q = s.start;
    while q < s.end {
        if b[q] == b'\\' {
            let len = if b.get(q + 1) == Some(&b'u') { 6 } else { 2 };
            let e = (q + len).min(s.end);
            if q < span.start && span.start < e {
                span.start = q;
            }
            if q < span.end && span.end < e {
                span.end = e;
            }
            q = e;
        } else {
            q += 1;
        }
    }
}

fn member<'a>(text: &str, m: &'a [(Str, Node)], key: &str) -> Option<&'a Node> {
    m.iter()
        .find(|(k, _)| &text[k.start..k.end] == key)
        .map(|(_, v)| v)
}

fn string_of(text: &str, n: Option<&Node>) -> Option<String> {
    match n {
        Some(Node::Str(s)) => Some(decoded(text, *s)),
        _ => None,
    }
}

impl Redactor {
    /// The structural rules on a JSON document: a string under a key named like a secret, the
    /// `value` of a `{name, value}` whose name is one, an ADF table's cells by their header.
    pub(super) fn json_spans(&self, text: &str, node: &Node, out: &mut Vec<Span>) {
        match node {
            Node::Obj(m) => {
                let whole = |s: Str, st: Strength, rule: &str, out: &mut Vec<Span>| {
                    if super::value_ok(&decoded(text, s), st) {
                        out.push(Span {
                            start: s.start,
                            end: s.end,
                            rule: rule.into(),
                        });
                    }
                };
                if let (Some(n), Some(Node::Str(v))) = (
                    string_of(text, member(text, m, "name")),
                    member(text, m, "value"),
                ) {
                    if let Some(st) = self.secret_name(&n) {
                        whole(*v, st, "field", out);
                    }
                }
                if string_of(text, member(text, m, "type")).as_deref() == Some("table") {
                    self.adf_table(text, member(text, m, "content"), out);
                }
                for (k, v) in m {
                    if let Node::Str(s) = v {
                        if let Some(st) = self.secret_name(&decoded(text, *k)) {
                            whole(*s, st, "field", out);
                        }
                    }
                    self.json_spans(text, v, out);
                }
            }
            Node::Arr(xs) => xs.iter().for_each(|x| self.json_spans(text, x, out)),
            _ => {}
        }
    }

    /// An ADF table: rows of `tableHeader` / `tableCell`, each cell's words in its `text`
    /// strings. Read as the text table rule reads one: a row whose first cell names a secret,
    /// and a first row's cell that names one for the column below (not the first column).
    fn adf_table(&self, text: &str, content: Option<&Node>, out: &mut Vec<Span>) {
        let Some(Node::Arr(rows)) = content else {
            return;
        };
        let cells_of = |row: &Node| -> Vec<(String, Vec<Str>)> {
            let Node::Obj(m) = row else { return Vec::new() };
            if string_of(text, member(text, m, "type")).as_deref() != Some("tableRow") {
                return Vec::new();
            }
            let Some(Node::Arr(cells)) = member(text, m, "content") else {
                return Vec::new();
            };
            cells
                .iter()
                .map(|c| {
                    let mut texts = Vec::new();
                    texts_in(text, c, &mut texts);
                    let words = texts
                        .iter()
                        .map(|s| decoded(text, *s))
                        .collect::<Vec<_>>()
                        .join(" ");
                    (words, texts)
                })
                .collect()
        };
        let rows: Vec<Vec<(String, Vec<Str>)>> =
            rows.iter().map(cells_of).filter(|r| r.len() >= 2).collect();
        let mask = |cell: &(String, Vec<Str>), st: Strength, out: &mut Vec<Span>| {
            if super::value_ok(cell.0.trim(), st) {
                for s in &cell.1 {
                    out.push(Span {
                        start: s.start,
                        end: s.end,
                        rule: "table".into(),
                    });
                }
            }
        };
        for row in &rows {
            if let Some(st) = self.secret_name(&row[0].0) {
                row[1..].iter().for_each(|c| mask(c, st, out));
            }
        }
        let Some(head) = rows.first() else { return };
        let columns: Vec<(usize, Strength)> = head
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(i, c)| self.secret_name(&c.0).map(|st| (i, st)))
            .collect();
        for row in &rows[1..] {
            for &(i, st) in &columns {
                if let Some(c) = row.get(i) {
                    mask(c, st, out);
                }
            }
        }
    }
}

/// The `text` strings under an ADF node, in order.
fn texts_in(text: &str, node: &Node, out: &mut Vec<Str>) {
    match node {
        Node::Obj(m) => {
            for (k, v) in m {
                match v {
                    Node::Str(s) if &text[k.start..k.end] == "text" => out.push(*s),
                    _ => texts_in(text, v, out),
                }
            }
        }
        Node::Arr(xs) => xs.iter().for_each(|x| texts_in(text, x, out)),
        _ => {}
    }
}
