//! #715: JSON inside a text (Jira Cloud's `--format raw`: the description and comments as ADF)
//! masked by its structure, so what is masked stays valid JSON.
//!
//! - The text rules run over the whole text as ever; a span they find inside a JSON document is
//!   dropped, except a name before the document (`password:` and a JSON array below it), which
//!   masks every value in it.
//! - Inside a document, the text rules run on each string decoded (`\n` is a line break there,
//!   not the letter n), and each span is mapped back to the source over whole escapes; the
//!   pattern rules (tokens) run on keys too.
//! - A value under a key named like a secret is masked whole, whatever it is (a string, a number
//!   — quoted then, to stay a value — or every value of an array or object); so is the `value`
//!   of a `{name, value}` whose name is one; an ADF table's cells are paired with their header as
//!   the text table rule pairs them.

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
    /// A number, `true`, `false` or `null`: its byte range
    Other(usize, usize),
}

/// How deep a document may nest before it is taken as text.
const DEPTH_MAX: usize = 128;
/// What one node of a document costs of the work budget.
const NODE_COST: usize = 8;

/// A JSON document in a text: where it is and what it holds.
pub(super) struct Doc {
    pub start: usize,
    pub end: usize,
    pub node: Node,
}

enum Fail {
    /// Not JSON, from where it stopped being it
    Not(usize),
    /// More nodes than the work budget allows
    Over,
}

/// The JSON documents (an object or an array starting a line, after blanks). Each parse is
/// charged from where it starts to where it stopped, and nodes by [`NODE_COST`]; after a failed
/// one the next is looked for past where it failed, so the text is read about once. `Err` when
/// the budget runs out.
pub(super) fn documents(text: &str, budget: &mut usize) -> Result<Vec<Doc>, ()> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut line = 0;
    while line < b.len() {
        let mut p = line;
        while p < b.len() && matches!(b[p], b' ' | b'\t') {
            p += 1;
        }
        let mut next = line;
        if p < b.len() && matches!(b[p], b'{' | b'[') {
            let mut parser = Parser {
                b,
                looked: p,
                nodes: 0,
                nodes_max: *budget / NODE_COST,
            };
            let parsed = parser.value(p, 0);
            let cost = (parser.looked - p + 1) + parser.nodes * NODE_COST;
            *budget = budget.checked_sub(cost).ok_or(())?;
            match parsed {
                Ok((node, end)) => {
                    out.push(Doc {
                        start: p,
                        end,
                        node,
                    });
                    line = end;
                    continue;
                }
                Err(Fail::Over) => return Err(()),
                Err(Fail::Not(at)) => next = at,
            }
        }
        line = match text[next.max(line)..].find('\n') {
            Some(n) => next.max(line) + n + 1,
            None => b.len(),
        };
    }
    Ok(out)
}

struct Parser<'a> {
    b: &'a [u8],
    looked: usize,
    nodes: usize,
    nodes_max: usize,
}

impl Parser<'_> {
    fn saw(&mut self, p: usize) {
        self.looked = self.looked.max(p.min(self.b.len().saturating_sub(1)));
    }

    fn ws(&mut self, mut p: usize) -> usize {
        while p < self.b.len() && matches!(self.b[p], b' ' | b'\t' | b'\n' | b'\r') {
            p += 1;
        }
        self.saw(p);
        p
    }

    fn value(&mut self, p: usize, depth: usize) -> Result<(Node, usize), Fail> {
        self.nodes += 1;
        if self.nodes > self.nodes_max {
            return Err(Fail::Over);
        }
        let p = self.ws(p);
        if depth > DEPTH_MAX {
            return Err(Fail::Not(p));
        }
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
                        return Err(Fail::Not(colon));
                    }
                    let (v, after) = self.value(colon + 1, depth + 1)?;
                    members.push((k, v));
                    q = self.ws(after);
                    match self.b.get(q) {
                        Some(b',') => q = self.ws(q + 1),
                        Some(b'}') => return Ok((Node::Obj(members), q + 1)),
                        _ => return Err(Fail::Not(q)),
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
                        _ => return Err(Fail::Not(q)),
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
                self.saw(q);
                let lit = std::str::from_utf8(&self.b[p..q]).map_err(|_| Fail::Not(q))?;
                if q == p || serde_json::from_str::<serde_json::Value>(lit).is_err() {
                    return Err(Fail::Not(q));
                }
                Ok((Node::Other(p, q), q))
            }
            None => Err(Fail::Not(p)),
        }
    }

    /// A string at `p` (its opening quote): its content, and where it ends past the closing
    /// quote. An escape JSON does not have makes it not JSON.
    fn string(&mut self, p: usize) -> Result<(Str, usize), Fail> {
        if self.b.get(p) != Some(&b'"') {
            return Err(Fail::Not(p));
        }
        let mut q = p + 1;
        while q < self.b.len() {
            match self.b[q] {
                b'"' => {
                    self.saw(q);
                    return Ok((
                        Str {
                            start: p + 1,
                            end: q,
                        },
                        q + 1,
                    ));
                }
                b'\\' => match self.b.get(q + 1) {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => q += 2,
                    Some(b'u')
                        if self
                            .b
                            .get(q + 2..q + 6)
                            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) =>
                    {
                        q += 6
                    }
                    _ => {
                        self.saw(q);
                        return Err(Fail::Not(q));
                    }
                },
                c if c < 0x20 => {
                    self.saw(q);
                    return Err(Fail::Not(q));
                }
                _ => q += 1,
            }
        }
        self.saw(q);
        Err(Fail::Not(q))
    }
}

/// A string decoded, with where each byte of it came from: `map[i]` is the source byte the
/// character holding decoded byte `i` starts at (an escape's backslash), `map[len]` the end.
pub(super) fn decode(text: &str, s: Str) -> (String, Vec<usize>) {
    let b = text.as_bytes();
    let mut out = String::new();
    let mut map = Vec::new();
    let mut q = s.start;
    let push = |out: &mut String, map: &mut Vec<usize>, c: char, from: usize| {
        for _ in 0..c.len_utf8() {
            map.push(from);
        }
        out.push(c);
    };
    let hex = |at: usize| u32::from_str_radix(&text[at..at + 4], 16).unwrap_or(0xfffd);
    while q < s.end {
        if b[q] != b'\\' {
            let c = text[q..].chars().next().unwrap_or('\u{fffd}');
            push(&mut out, &mut map, c, q);
            q += c.len_utf8();
            continue;
        }
        let from = q;
        let c = match b.get(q + 1) {
            Some(b'n') => '\n',
            Some(b't') => '\t',
            Some(b'r') => '\r',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'u') => {
                let hi = hex(q + 2);
                q += 4;
                // a surrogate pair is one character, from two escapes
                if (0xd800..0xdc00).contains(&hi)
                    && b.get(q + 2..q + 4) == Some(b"\\u")
                    && q + 8 <= s.end
                {
                    let lo = hex(q + 4);
                    if (0xdc00..0xe000).contains(&lo) {
                        q += 6;
                        char::from_u32(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00))
                            .unwrap_or('\u{fffd}')
                    } else {
                        '\u{fffd}'
                    }
                } else {
                    char::from_u32(hi).unwrap_or('\u{fffd}')
                }
            }
            Some(&c) => c as char,
            None => '\\',
        };
        q += 2;
        push(&mut out, &mut map, c, from);
    }
    map.push(s.end);
    (out, map)
}

/// A string's content, decoded.
fn decoded(text: &str, s: Str) -> String {
    decode(text, s).0
}

fn member<'a>(text: &str, m: &'a [(Str, Node)], key: &str) -> Option<&'a Node> {
    m.iter()
        .find(|(k, _)| decoded(text, *k) == key)
        .map(|(_, v)| v)
}

fn string_of(text: &str, n: Option<&Node>) -> Option<String> {
    match n {
        Some(Node::Str(s)) => Some(decoded(text, *s)),
        _ => None,
    }
}

/// Every span to mask in a text with JSON in it.
pub(super) fn spans(r: &Redactor, text: &str, budget: &mut usize) -> Result<Vec<Span>, ()> {
    let mut whole = Vec::new();
    r.text_spans(text, 0, text.len(), &mut whole, budget)?;
    let docs = documents(text, budget)?;
    if docs.is_empty() {
        return Ok(whole);
    }
    let mut out = Vec::new();
    let mut named = vec![false; docs.len()];
    for sp in whole {
        // the document a span reaches into, if any
        let k = docs.partition_point(|d| d.end <= sp.start);
        match docs.get(k).filter(|d| d.start < sp.end) {
            None => out.push(sp),
            // a name before the document — `password:` above it, a table cell under `Password`
            // or a macro parameter that holds it — names its values a secret
            Some(d) if sp.start <= d.start => named[k] = true,
            // inside a document: its own rules decide there
            Some(_) => {}
        }
    }
    for (d, named) in docs.iter().zip(named) {
        r.doc_spans(text, &d.node, &mut out, budget)?;
        if named {
            mask_all(text, &d.node, Strength::Strong, &mut out);
        }
        r.json_spans(text, &d.node, &mut out);
    }
    Ok(out)
}

impl Redactor {
    /// The text rules on a document's strings, decoded and read as one text: the strings of an
    /// inline run (ADF's text nodes of one paragraph: `password: ` then a `code`-marked value)
    /// joined as they read, every other string on a line of its own; and the pattern rules on its
    /// keys, joined the same way. Each span is mapped back to the strings it covers, over whole
    /// escapes. One pass over each joined text, whatever the number of strings.
    fn doc_spans(
        &self,
        text: &str,
        node: &Node,
        out: &mut Vec<Span>,
        budget: &mut usize,
    ) -> Result<(), ()> {
        let mut values = Joined::default();
        let mut keys = Joined::default();
        collect(text, node, &mut values, &mut keys);
        let mut found = Vec::new();
        self.text_spans(&values.text, 0, values.text.len(), &mut found, budget)?;
        values.map_back(text, found, out);
        let mut found = Vec::new();
        self.pattern_spans(&keys.text, &mut found);
        keys.map_back(text, found, out);
        Ok(())
    }

    /// The structural rules on a JSON document: a value under a key named like a secret, the
    /// `value` of a `{name, value}` whose name is one, an ADF table's cells by their header.
    pub(super) fn json_spans(&self, text: &str, node: &Node, out: &mut Vec<Span>) {
        match node {
            Node::Obj(m) => {
                // `{name, value}`, `{key, value}`, `{label, text}`: a field described by its name
                for (n, v) in [
                    ("name", "value"),
                    ("key", "value"),
                    ("label", "value"),
                    ("label", "text"),
                    ("key", "text"),
                ] {
                    if let (Some(n), Some(v)) =
                        (string_of(text, member(text, m, n)), member(text, m, v))
                    {
                        if let Some(st) = self.secret_name(&n) {
                            mask_all(text, v, st, out);
                        }
                    }
                }
                if string_of(text, member(text, m, "type")).as_deref() == Some("table") {
                    self.adf_table(text, member(text, m, "content"), out);
                }
                for (k, v) in m {
                    match self.secret_name(&decoded(text, *k)) {
                        Some(st) => mask_all(text, v, st, out),
                        None => self.json_spans(text, v, out),
                    }
                }
            }
            Node::Arr(xs) => {
                // `["password", "Hunter22x"]`: a pair, its name first
                if let [Node::Str(n), v] = xs.as_slice() {
                    if let Some(st) = self.secret_name(&decoded(text, *n)) {
                        mask_all(text, v, st, out);
                    }
                }
                xs.iter().for_each(|x| self.json_spans(text, x, out))
            }
            _ => {}
        }
    }

    /// An ADF table: rows of `tableHeader` / `tableCell`. A cell's words are its paragraphs,
    /// each its inline content joined as it reads (`text`, a mention's name, a card's URL),
    /// joined by ` / `. Read as the text table rule reads one: a row whose first cell names a
    /// secret, and a first row's cell that names one for the column below (not the first).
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
            cells.iter().map(|c| cell_words(text, c)).collect()
        };
        let rows: Vec<Vec<(String, Vec<Str>)>> =
            rows.iter().map(cells_of).filter(|r| r.len() >= 2).collect();
        let mask = |cell: &(String, Vec<Str>), st: Strength, out: &mut Vec<Span>| {
            if super::cell_value_ok(&cell.0, st) {
                for s in &cell.1 {
                    out.push(Span {
                        start: s.start,
                        end: s.end,
                        rule: "table".into(),
                        quote: false,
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

/// A cell's words and the strings they come from.
fn cell_words(text: &str, cell: &Node) -> (String, Vec<Str>) {
    let mut strs = Vec::new();
    let mut parts = Vec::new();
    if let Node::Obj(m) = cell {
        if let Some(Node::Arr(blocks)) = member(text, m, "content") {
            for b in blocks {
                let mut inline = Vec::new();
                inline_strings(text, b, &mut inline);
                let words: String = inline.iter().map(|s| decoded(text, *s)).collect();
                if !words.trim().is_empty() {
                    parts.push(words);
                }
                strs.extend(inline);
            }
        }
    }
    (parts.join(" / "), strs)
}

/// The strings an ADF node shows, in order: a `text` node's text, a mention's `attrs.text`, a
/// card's `attrs.url`.
fn inline_strings(text: &str, node: &Node, out: &mut Vec<Str>) {
    match node {
        Node::Obj(m) => {
            let kind = string_of(text, member(text, m, "type")).unwrap_or_default();
            let attr = |k: &str| match member(text, m, "attrs") {
                Some(Node::Obj(a)) => match member(text, a, k) {
                    Some(Node::Str(s)) => Some(*s),
                    _ => None,
                },
                _ => None,
            };
            match kind.as_str() {
                "text" => {
                    if let Some(Node::Str(s)) = member(text, m, "text") {
                        out.push(*s);
                    }
                }
                "mention" => out.extend(attr("text")),
                "inlineCard" | "blockCard" | "embedCard" => out.extend(attr("url")),
                _ => {
                    if let Some(c) = member(text, m, "content") {
                        inline_strings(text, c, out);
                    }
                }
            }
        }
        Node::Arr(xs) => xs.iter().for_each(|x| inline_strings(text, x, out)),
        _ => {}
    }
}

/// Every value in `node` that is one to mask: strings by their content, numbers whole and
/// quoted.
fn mask_all(text: &str, node: &Node, st: Strength, out: &mut Vec<Span>) {
    match node {
        Node::Str(s) => {
            if super::value_ok(&decoded(text, *s), st) {
                out.push(Span {
                    start: s.start,
                    end: s.end,
                    rule: "field".into(),
                    quote: false,
                });
            }
        }
        Node::Other(a, b) => {
            let lit = &text[*a..*b];
            // a number under a sure name is masked whatever its length (`1e5`); under a weak
            // one (`max tokens`) only as a value is
            let number = lit.starts_with(|c: char| c == '-' || c.is_ascii_digit());
            if number && (st == Strength::Strong || super::value_ok(lit, st)) {
                out.push(Span {
                    start: *a,
                    end: *b,
                    rule: "field".into(),
                    quote: true,
                });
            }
        }
        Node::Arr(xs) => xs.iter().for_each(|x| mask_all(text, x, st, out)),
        Node::Obj(m) => m.iter().for_each(|(_, v)| mask_all(text, v, st, out)),
    }
}

/// Strings of a document read as one text: each string's place in it.
#[derive(Default)]
struct Joined {
    text: String,
    /// (the string, where its decoded text starts in `text`, where it ends)
    parts: Vec<(Str, usize, usize)>,
}

impl Joined {
    fn push(&mut self, src: &str, s: Str, glued: bool) {
        if !glued && !self.text.is_empty() {
            self.text.push('\n');
        }
        let d = decoded(src, s);
        let at = self.text.len();
        self.text.push_str(&d);
        self.parts.push((s, at, self.text.len()));
    }

    fn line_break(&mut self) {
        self.text.push('\n');
    }

    /// Spans of the joined text as spans of the source: a piece in each string they cover.
    fn map_back(&self, src: &str, found: Vec<Span>, out: &mut Vec<Span>) {
        for sp in found {
            let first = self.parts.partition_point(|p| p.2 <= sp.start);
            for &(s, a, b) in self.parts[first..].iter().take_while(|p| p.1 < sp.end) {
                let (from, to) = (sp.start.max(a) - a, sp.end.min(b) - a);
                if from >= to {
                    continue;
                }
                let (_, map) = decode(src, s);
                out.push(Span {
                    start: map[from],
                    end: map[to],
                    rule: sp.rule.clone(),
                    quote: false,
                });
            }
        }
    }
}

/// ADF's inline nodes: what a paragraph's content holds.
const INLINE: &[&str] = &[
    "text",
    "hardBreak",
    "mention",
    "emoji",
    "inlineCard",
    "date",
    "status",
];

/// A document's value strings and keys, in order, into `values` and `keys`.
fn collect(src: &str, node: &Node, values: &mut Joined, keys: &mut Joined) {
    match node {
        Node::Obj(m) => {
            for (k, v) in m {
                keys.push(src, *k, false);
                collect(src, v, values, keys);
            }
        }
        Node::Arr(xs) => {
            let inline = !xs.is_empty()
                && xs.iter().all(|x| match x {
                    Node::Obj(m) => string_of(src, member(src, m, "type"))
                        .is_some_and(|t| INLINE.contains(&t.as_str())),
                    _ => false,
                });
            if !inline {
                xs.iter().for_each(|x| collect(src, x, values, keys));
                return;
            }
            // one run of inline content: its words joined as they read
            let mut main = Vec::new();
            let mut glued = false;
            for x in xs {
                let Node::Obj(m) = x else { continue };
                if string_of(src, member(src, m, "type")).as_deref() == Some("hardBreak") {
                    values.line_break();
                    glued = true;
                    continue;
                }
                let mut shown = Vec::new();
                inline_strings(src, x, &mut shown);
                for s in shown {
                    values.push(src, s, glued);
                    glued = true;
                    main.push(s.start);
                }
            }
            // what else they hold (a link's href, attributes), each on a line of its own
            for x in xs {
                collect_except(src, x, &main, values, keys);
            }
        }
        Node::Str(s) => values.push(src, *s, false),
        Node::Other(..) => {}
    }
}

/// [`collect`], leaving out the strings starting at `skip` (already read).
fn collect_except(src: &str, node: &Node, skip: &[usize], values: &mut Joined, keys: &mut Joined) {
    match node {
        Node::Obj(m) => {
            for (k, v) in m {
                keys.push(src, *k, false);
                collect_except(src, v, skip, values, keys);
            }
        }
        Node::Arr(xs) => xs
            .iter()
            .for_each(|x| collect_except(src, x, skip, values, keys)),
        Node::Str(s) if !skip.contains(&s.start) => values.push(src, *s, false),
        _ => {}
    }
}
