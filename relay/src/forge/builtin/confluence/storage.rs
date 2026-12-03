//! #596: Confluence storage format (XHTML with `ac:` and `ri:` elements), read without an XML
//! library: a tokenizer, and the text a page shows the agent.
//!
//! Only the storage form of a page is ever read. Its rendered forms (`view`, `export_view`) expand
//! include and excerpt macros, which would put another page's text — an excluded one's too —
//! inside this one. In storage form an include is a reference: the other page's title, never its
//! text.

/// One piece of a storage-format document.
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    /// `<name a="v">`, or `<name/>` when `closed`
    Start {
        name: String,
        attrs: Vec<(String, String)>,
        closed: bool,
    },
    End(String),
    /// Text, entities decoded
    Text(String),
    /// `<![CDATA[…]]>`, as written
    CData(String),
    /// `<!-- … -->`
    Comment(String),
    /// `<!DOCTYPE …>`, `<?…?>`: what a page body has no use for
    Other(String),
}

impl Token {
    pub fn attr(&self, key: &str) -> Option<&str> {
        match self {
            Token::Start { attrs, .. } => attrs
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str()),
            _ => None,
        }
    }
}

/// The tokens of `src`. `Err` names the first place that is not well-formed markup: a `<` that
/// opens nothing, an unterminated tag, comment or CDATA section, an attribute without a quoted
/// value.
pub fn tokens(src: &str) -> Result<Vec<Token>, String> {
    let mut out = Vec::new();
    let mut rest = src;
    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            out.push(Token::Text(decode(rest)));
            break;
        };
        if lt > 0 {
            out.push(Token::Text(decode(&rest[..lt])));
        }
        rest = &rest[lt..];
        let at = src.len() - rest.len();
        if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let end = r
                .find("]]>")
                .ok_or_else(|| format!("a CDATA section at byte {at} is not closed"))?;
            out.push(Token::CData(r[..end].to_string()));
            rest = &r[end + 3..];
        } else if let Some(r) = rest.strip_prefix("<!--") {
            let end = r
                .find("-->")
                .ok_or_else(|| format!("a comment at byte {at} is not closed"))?;
            out.push(Token::Comment(r[..end].to_string()));
            rest = &r[end + 3..];
        } else if rest.starts_with("<!") || rest.starts_with("<?") {
            let end = rest
                .find('>')
                .ok_or_else(|| format!("markup at byte {at} is not closed"))?;
            out.push(Token::Other(rest[..=end].to_string()));
            rest = &rest[end + 1..];
        } else if let Some(r) = rest.strip_prefix("</") {
            let end = r
                .find('>')
                .ok_or_else(|| format!("an end tag at byte {at} is not closed"))?;
            let name = r[..end].trim();
            if !valid_name(name) {
                return Err(format!("an end tag at byte {at} has no name"));
            }
            out.push(Token::End(name.to_string()));
            rest = &r[end + 1..];
        } else {
            let (tok, used) = start_tag(rest).map_err(|e| format!("{e} at byte {at}"))?;
            out.push(tok);
            rest = &rest[used..];
        }
    }
    Ok(out)
}

fn valid_name(n: &str) -> bool {
    let mut cs = n.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_alphabetic())
        && cs.all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.'))
}

/// `<name a="v" b='w' …>` at the start of `s`: the token and the bytes it took.
fn start_tag(s: &str) -> Result<(Token, usize), String> {
    let b = s.as_bytes();
    let mut i = 1;
    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' && b[i] != b'/' {
        i += 1;
    }
    let name = &s[1..i];
    if !valid_name(name) {
        return Err("a < that opens no tag (write &lt; for the character)".into());
    }
    let mut attrs = Vec::new();
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        match b.get(i) {
            None => return Err(format!("the tag <{name}> is not closed")),
            Some(b'>') => {
                return Ok((
                    Token::Start {
                        name: name.into(),
                        attrs,
                        closed: false,
                    },
                    i + 1,
                ))
            }
            Some(b'/') if b.get(i + 1) == Some(&b'>') => {
                return Ok((
                    Token::Start {
                        name: name.into(),
                        attrs,
                        closed: true,
                    },
                    i + 2,
                ))
            }
            _ => {}
        }
        let k0 = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'=' | b'>' | b'/') {
            i += 1;
        }
        let key = &s[k0..i];
        if !valid_name(key) {
            return Err(format!("the tag <{name}> has an attribute without a name"));
        }
        // #679: a check reads one value and Confluence may read the other
        if attrs.iter().any(|(k, _): &(String, String)| k == key) {
            return Err(format!("the tag <{name}> has the attribute {key} twice"));
        }
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            return Err(format!("the attribute {key} of <{name}> has no value"));
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let q = match b.get(i) {
            Some(q @ (b'"' | b'\'')) => *q,
            _ => {
                return Err(format!(
                    "the attribute {key} of <{name}> has a value without quotes"
                ))
            }
        };
        let v0 = i + 1;
        let len = s[v0..]
            .bytes()
            .position(|c| c == q)
            .ok_or_else(|| format!("the attribute {key} of <{name}> is not closed"))?;
        attrs.push((key.to_string(), decode(&s[v0..v0 + len])));
        i = v0 + len + 1;
    }
}

/// Text with its entities decoded. An entity this does not know stays as written.
pub fn decode(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let semi = rest[1..].find(';').filter(|n| *n <= 10).map(|n| n + 1);
        let decoded = semi.and_then(|n| entity(&rest[1..n]).map(|c| (c, n)));
        match decoded {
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

fn entity(e: &str) -> Option<char> {
    if let Some(n) = e.strip_prefix("#x").or_else(|| e.strip_prefix("#X")) {
        return u32::from_str_radix(n, 16).ok().and_then(char::from_u32);
    }
    if let Some(n) = e.strip_prefix('#') {
        return n.parse().ok().and_then(char::from_u32);
    }
    // #679: every HTML 4 name, as real pages carry them (`&eacute;`), and XML's `apos`
    match e {
        "apos" => Some('\''),
        _ => super::entities::named(e),
    }
}

/// Text for a storage-format body: `<`, `>`, `&` and quotes escaped.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Plain text as a storage-format body: a paragraph per line, every character escaped. What the
/// agent writes this way can carry no markup at all.
pub fn paragraphs(text: &str) -> String {
    text.lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .map(|l| format!("<p>{}</p>", escape(l)))
        .collect()
}

/// The text a storage-format body shows a reader: headings as `#`, list items as `- `, table
/// cells between `|`, a macro as `[name]` before what it holds, a code body fenced. Lenient:
/// what is not well-formed is shown as the text it is, never refused. Control characters other
/// than line breaks and tabs are left out, as `sgw-agent` prints none (#699: so what is counted
/// here is what the agent sees).
pub fn to_text(src: &str) -> String {
    text_and_headings(src).0
}

/// #699: [`to_text`], and the character offset of each line that is one of the body's own
/// headings (`h1`–`h6`): not a `#` in a paragraph or a code block.
pub fn text_and_headings(src: &str) -> (String, Vec<usize>) {
    let toks = match tokens(src) {
        Ok(t) => t,
        Err(_) => {
            let shown = src
                .chars()
                .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
                .collect();
            return (shown, Vec::new());
        }
    };
    // the lines (by index, before tidying) a heading starts, and the newlines counted so far
    let mut heads: Vec<usize> = Vec::new();
    let (mut counted, mut newlines) = (0usize, 0usize);
    let mut out = String::new();
    // whether the text of an `ac:parameter` (a macro's settings) is being skipped
    let mut in_param = 0usize;
    // `ac:link`s open: where each starts in `out`, whether it has a body of its own, what it
    // shows without one, and where it points (#685)
    let mut links: Vec<Link> = Vec::new();
    // `<a href>`s open: where each starts in `out`, and its address
    let mut anchors: Vec<(usize, String)> = Vec::new();
    // the `ac:image` open: what it shows, and where it points
    let mut image: Option<(String, String)> = None;
    // #685: the diagram macro open, the allowlisted parameter being read, and where in `out`
    // its parameters go (before the `]` of `[name]`)
    let mut diagram: Option<(&'static [&'static str], usize, bool)> = None;
    let mut param: Option<String> = None;
    for t in &toks {
        match t {
            Token::Start { name, closed, .. } => {
                let n = name.as_str();
                match n {
                    "ac:parameter" if !closed => {
                        in_param += 1;
                        param = diagram.and_then(|(keys, _, _)| {
                            let k = t.attr("ac:name").unwrap_or_default();
                            keys.contains(&k).then(|| k.to_string())
                        });
                    }
                    "a" if !closed => {
                        let href = t.attr("href").unwrap_or_default();
                        anchors.push((out.len(), address(href)));
                    }
                    "br" => out.push('\n'),
                    "p" | "div" | "blockquote" | "pre" | "table" | "ul" | "ol" | "tr"
                    | "ac:layout-section" | "ac:layout-cell" | "ac:task" => block(&mut out),
                    "li" => {
                        block(&mut out);
                        out.push_str("- ");
                    }
                    "td" | "th" => out.push_str(" | "),
                    "ac:task-status" => {}
                    "ac:structured-macro" => {
                        block(&mut out);
                        let m = t.attr("ac:name").unwrap_or("macro");
                        out.push_str(&format!("[{m}"));
                        // #685: a diagram macro's own parameters, by an allowlist
                        diagram = (!closed)
                            .then(|| diagram_params(m))
                            .flatten()
                            .map(|keys| (keys, out.len(), false));
                        out.push_str("]\n");
                    }
                    "ac:plain-text-body" => {
                        block(&mut out);
                    }
                    "ac:link" if !closed => links.push(Link {
                        at: out.len(),
                        ..Link::default()
                    }),
                    "ac:link-body" | "ac:plain-text-link-body" => {
                        if let Some(l) = links.last_mut() {
                            l.body = true;
                        }
                    }
                    // #685: an image: its file, or its address
                    "ac:image" if !closed => {
                        image = Some((
                            t.attr("ac:alt").unwrap_or("image").to_string(),
                            String::new(),
                        ))
                    }
                    "ac:image" => out.push_str("![image]()"),
                    "ri:page" | "ri:blog-post" | "ri:attachment" | "ri:user" | "ri:url" => {
                        let title = t.attr("ri:content-title").unwrap_or_default();
                        let (shown, to) = match n {
                            "ri:attachment" => {
                                let f = t.attr("ri:filename").unwrap_or_default();
                                (f.to_string(), format!("attachment: {f}"))
                            }
                            "ri:user" => ("@user".to_string(), String::new()),
                            "ri:url" => {
                                let u = address(t.attr("ri:value").unwrap_or_default());
                                (u.clone(), u)
                            }
                            _ => (title.to_string(), format!("page: {title}")),
                        };
                        if let Some((alt, to_img)) = image.as_mut() {
                            // an attachment of another page: said as that page's
                            if to_img.is_empty() {
                                if n == "ri:attachment" {
                                    *alt = shown.clone();
                                }
                                *to_img = to;
                            } else if matches!(n, "ri:page" | "ri:blog-post") {
                                to_img.push_str(&format!(" on page: {title}"));
                            }
                        } else if let Some(l) = links.last_mut() {
                            if l.to.is_empty() {
                                l.shown = shown;
                                l.to = to;
                            } else if matches!(n, "ri:page" | "ri:blog-post") {
                                l.to.push_str(&format!(" on page: {title}"));
                            }
                        }
                    }
                    _ => {
                        if let Some(h) = heading(n) {
                            block(&mut out);
                            // a link closed out of order may have cut what was counted
                            newlines +=
                                out.get(counted..).unwrap_or_default().matches('\n').count();
                            counted = out.len();
                            heads.push(newlines);
                            out.push_str(&"#".repeat(h));
                            out.push(' ');
                        }
                    }
                }
            }
            Token::End(name) => match name.as_str() {
                "ac:parameter" => {
                    in_param = in_param.saturating_sub(1);
                    param = None;
                }
                "ac:structured-macro" => {
                    diagram = None;
                    block(&mut out);
                }
                "a" => {
                    if let Some((at, href)) = anchors.pop() {
                        let at = floor(&out, at);
                        let text = one_line(&out[at..]);
                        out.truncate(at);
                        let text = if text.is_empty() { href.clone() } else { text };
                        out.push_str(&format!("[{text}]({href})"));
                    }
                }
                "ac:image" => {
                    if let Some((alt, to)) = image.take() {
                        out.push_str(&format!("![{}]({to})", one_line(&alt)));
                    }
                }
                "ac:link" => {
                    if let Some(l) = links.pop() {
                        let at = floor(&out, l.at);
                        let text = if l.body {
                            one_line(&out[at..])
                        } else {
                            l.shown.clone()
                        };
                        out.truncate(at);
                        if l.to.is_empty() {
                            out.push_str(&text);
                        } else {
                            out.push_str(&format!("[{text}]({})", l.to));
                        }
                    }
                }
                "td" | "th" => {}
                "ac:plain-text-body" => block(&mut out),
                n if is_block(n) || heading(n).is_some() => block(&mut out),
                _ => {}
            },
            // #685: an allowlisted parameter of a diagram macro, put in its `[name]`
            Token::Text(v) if in_param > 0 => {
                if let (Some(k), Some((_, at, any))) = (&param, diagram.as_mut()) {
                    let v = one_line(v);
                    let v: String = v.chars().filter(|c| !"[]".contains(*c)).take(200).collect();
                    if !v.is_empty() && out.is_char_boundary(*at) {
                        let shown = if k == "diagramName" {
                            format!("{}{v}", if *any { ", " } else { ": " })
                        } else {
                            format!("{}{k}={v}", if *any { ", " } else { ": " })
                        };
                        out.insert_str(*at, &shown);
                        *at += shown.len();
                        *any = true;
                    }
                }
            }
            Token::Text(s) => {
                if links.last().is_some_and(|l| !l.body) {
                    continue;
                }
                out.push_str(&s.replace('\u{a0}', " "));
            }
            // a link's own text
            Token::CData(s) if !links.is_empty() => {
                if let Some(l) = links.last_mut() {
                    l.body = true;
                }
                out.push_str(s);
            }
            Token::CData(s) if in_param == 0 => {
                out.push_str("```\n");
                out.push_str(s);
                if !s.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str("```\n");
            }
            _ => {}
        }
    }
    tidy(&out, &heads)
}

/// `at`, or less, where `s` can be cut: markup closed out of order may have cut `s` since.
fn floor(s: &str, at: usize) -> usize {
    let mut at = at.min(s.len());
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// An `ac:link` being read.
#[derive(Default)]
struct Link {
    /// Where its text starts in what is written
    at: usize,
    /// It has a body of its own
    body: bool,
    /// What it shows without one: a title, a file name
    shown: String,
    /// Where it points, as the text says it: `page: <title>`, `attachment: <file>`, an address
    to: String,
}

/// #685: the parameters of a diagram macro the text shows, by its name: the diagram's name of
/// draw.io's own macros; of Mermaid apps', what names a file. Nothing of `inc-drawio` (a diagram
/// of another page, which may be outside the target) nor of any other macro.
fn diagram_params(macro_name: &str) -> Option<&'static [&'static str]> {
    match macro_name {
        "drawio" | "drawio-sketch" => Some(&["diagramName"]),
        "mermaid" | "mermaid-cloud" | "mermaid-macro" | "mermaid-diagram" => {
            Some(&["filename", "attachment", "name"])
        }
        _ => None,
    }
}

/// Text on one line: control characters as spaces, runs of white space as one.
fn one_line(s: &str) -> String {
    s.split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// An address as a link shows it: one line, no space or parenthesis that would end it.
fn address(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            ' ' => "%20".to_string(),
            '(' => "%28".to_string(),
            ')' => "%29".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// #685: the attachments of this page that its body uses: an image or a link to one of its
/// own files (not another page's), and a draw.io macro's diagram.
pub fn referenced_attachments(src: &str) -> Vec<String> {
    let Ok(toks) = tokens(src) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    let mut open: Option<String> = None;
    let mut drawio = false;
    let mut name_param = false;
    for t in &toks {
        match t {
            Token::Start { name, closed, .. } => match name.as_str() {
                "ri:attachment" => {
                    let f = t.attr("ri:filename").unwrap_or_default().to_string();
                    if *closed {
                        out.push(f);
                    } else {
                        open = Some(f);
                    }
                }
                // inside `ri:attachment`: the file is that page's (or that content's)
                "ri:page" | "ri:blog-post" | "ri:content-entity" => open = None,
                "ac:structured-macro" if !closed => {
                    drawio = matches!(t.attr("ac:name"), Some("drawio" | "drawio-sketch"));
                }
                "ac:parameter" if !closed => {
                    name_param = drawio && t.attr("ac:name") == Some("diagramName");
                }
                _ => {}
            },
            Token::End(name) => match name.as_str() {
                "ri:attachment" => out.extend(open.take()),
                "ac:parameter" => name_param = false,
                "ac:structured-macro" => drawio = false,
                _ => {}
            },
            Token::Text(v) if name_param => out.push(v.trim().to_string()),
            _ => {}
        }
    }
    out.retain(|n| !n.is_empty());
    out.sort();
    out.dedup();
    out
}

fn heading(n: &str) -> Option<usize> {
    match n {
        "h1" => Some(1),
        "h2" => Some(2),
        "h3" => Some(3),
        "h4" => Some(4),
        "h5" => Some(5),
        "h6" => Some(6),
        _ => None,
    }
}

fn is_block(n: &str) -> bool {
    matches!(
        n,
        "p" | "div"
            | "blockquote"
            | "pre"
            | "table"
            | "ul"
            | "ol"
            | "li"
            | "tr"
            | "ac:structured-macro"
            | "ac:layout-section"
            | "ac:layout-cell"
            | "ac:task"
    )
}

/// A line break, unless the text already ends a line.
fn block(out: &mut String) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

/// Trailing spaces off each line, at most one blank line in a row, no blank line at either end,
/// no control character but a tab. With the character offset each of `heads` (line indexes in
/// `s`, ascending) starts at in what is returned.
fn tidy(s: &str, heads: &[usize]) -> (String, Vec<usize>) {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut at = Vec::new();
    let mut next = heads.iter().peekable();
    let mut blank = 0;
    for (i, l) in s.lines().enumerate() {
        let l: String = l
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .collect();
        let l = l.trim_end();
        let mut head = false;
        while let Some(h) = next.next_if(|h| **h <= i) {
            head |= *h == i;
        }
        if l.is_empty() {
            blank += 1;
            continue;
        }
        if !out.is_empty() {
            let sep = if blank > 0 { "\n\n" } else { "\n" };
            out.push_str(sep);
            chars += sep.len();
        }
        blank = 0;
        if head {
            at.push(chars);
        }
        out.push_str(l);
        chars += l.chars().count();
    }
    (out, at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_tokenizes_and_refuses_what_is_not_markup() {
        let t = tokens(r#"<p class="x">a &amp; b</p><br/><![CDATA[<x>]]><!-- c -->"#).unwrap();
        assert_eq!(
            t[0],
            Token::Start {
                name: "p".into(),
                attrs: vec![("class".into(), "x".into())],
                closed: false
            }
        );
        assert_eq!(t[1], Token::Text("a & b".into()));
        assert_eq!(t[2], Token::End("p".into()));
        assert!(matches!(&t[3], Token::Start { closed: true, .. }));
        assert_eq!(t[4], Token::CData("<x>".into()));
        assert_eq!(t[5], Token::Comment(" c ".into()));
        for bad in [
            "a < b",
            "<p",
            "<p a=b>",
            "<p a>",
            "<![CDATA[x",
            "<!-- x",
            "</>",
            "<p a='x>",
        ] {
            assert!(tokens(bad).is_err(), "{bad}");
        }
        assert_eq!(decode("&lt;&#65;&#x42;&unknown;&"), "<AB&unknown;&");
    }

    #[test]
    fn a_page_reads_as_text() {
        let body = r#"<h1>Title</h1><p>Hello <strong>world</strong></p><ul><li>one</li><li>two</li></ul><table><tbody><tr><th>a</th><th>b</th></tr><tr><td>1</td><td>2</td></tr></tbody></table><ac:structured-macro ac:name="code"><ac:parameter ac:name="language">rust</ac:parameter><ac:plain-text-body><![CDATA[fn main() {}]]></ac:plain-text-body></ac:structured-macro><p>see <ac:link><ri:page ri:content-title="Other page"/></ac:link> and <ac:link><ri:page ri:content-title="X"/><ac:plain-text-link-body><![CDATA[this]]></ac:plain-text-link-body></ac:link></p><ac:structured-macro ac:name="include"><ac:parameter ac:name=""><ac:link><ri:page ri:content-title="Secret"/></ac:link></ac:parameter></ac:structured-macro>"#;
        let text = to_text(body);
        assert!(text.starts_with("# Title\nHello world\n"), "{text}");
        assert!(text.contains("- one\n- two"), "{text}");
        assert!(text.contains(" | a | b"), "{text}");
        assert!(text.contains("[code]\n```\nfn main() {}\n```"), "{text}");
        assert!(
            !text.contains("rust"),
            "a macro's parameters are not text: {text}"
        );
        // #685: a link says where it points
        assert!(
            text.contains("see [Other page](page: Other page) and [this](page: X)"),
            "{text}"
        );
        // an include shows what the page says, a reference, and nothing of the other page
        assert!(
            text.ends_with("[include]\n[Secret](page: Secret)"),
            "{text}"
        );
    }

    /// #685: links as `[text](where)`, images as `![name](where)`, diagram macros with the
    /// parameters of an allowlist; nothing of another macro's, nor of an included diagram's.
    #[test]
    fn links_images_and_diagrams_say_where_they_point() {
        let body = concat!(
            r#"<p>Go <a href="https://x.example/a b(c)">there</a>, <a href="https://y.example/"></a>.</p>"#,
            r#"<p><ac:image ac:alt="Flow chart"><ri:attachment ri:filename="flow.png"/></ac:image></p>"#,
            r#"<p><ac:image><ri:attachment ri:filename="theirs.png"><ri:page ri:content-title="Secret"/></ri:attachment></ac:image></p>"#,
            r#"<p><ac:image><ri:url ri:value="https://img.example/i.png"/></ac:image></p>"#,
            r#"<p><ac:link><ri:attachment ri:filename="spec.pdf"/></ac:link> and <ac:link><ri:attachment ri:filename="o.txt"><ri:page ri:content-title="Other"/></ri:attachment><ac:plain-text-link-body><![CDATA[that]]></ac:plain-text-link-body></ac:link></p>"#,
            r#"<p><ac:link><ri:attachment ri:filename="else.pdf"><ri:content-entity ri:content-id="77"/></ri:attachment></ac:link></p>"#,
            r#"<ac:structured-macro ac:name="drawio"><ac:parameter ac:name="diagramName">Login flow</ac:parameter><ac:parameter ac:name="width">600</ac:parameter><ac:parameter ac:name="revision">3</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="inc-drawio"><ac:parameter ac:name="diagramName">Secret flow</ac:parameter><ac:parameter ac:name="pageId">21</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="mermaid-cloud"><ac:parameter ac:name="filename">seq.mmd</ac:parameter><ac:parameter ac:name="theme">dark</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="jira"><ac:parameter ac:name="key">OPS-1</ac:parameter></ac:structured-macro>"#,
            r#"<ac:structured-macro ac:name="drawio"><ac:parameter ac:name="diagramName">a]b
c</ac:parameter></ac:structured-macro>"#,
        );
        let text = to_text(body);
        for want in [
            "Go [there](https://x.example/a%20b%28c%29), [https://y.example/](https://y.example/).",
            "![flow.png](attachment: flow.png)",
            "![theirs.png](attachment: theirs.png on page: Secret)",
            "![image](https://img.example/i.png)",
            "[spec.pdf](attachment: spec.pdf) and [that](attachment: o.txt on page: Other)",
            "[drawio: Login flow]",
            "[inc-drawio]\n",
            "[mermaid-cloud: filename=seq.mmd]",
            "[jira]",
            "[drawio: ab c]",
        ] {
            assert!(text.contains(want), "{want}\n---\n{text}");
        }
        for not in [
            "600",
            "revision",
            "Secret flow",
            "pageId",
            "21",
            "dark",
            "OPS-1",
        ] {
            assert!(!text.contains(not), "{not}\n---\n{text}");
        }
        assert_eq!(
            referenced_attachments(body),
            ["Login flow", "a]b\nc", "flow.png", "spec.pdf"]
        );
        // an unclosed or misnested body is still read, never a panic
        for odd in [
            "<ac:link><p>a</ac:link>é</p>",
            "<a href=\"x\"><h1>é</a></h1>",
            "<p>a < b",
        ] {
            let _ = to_text(odd);
        }
    }

    /// #699: the body's own headings, where they start in the text: not a `#` in a paragraph or
    /// a code block, nor where blank lines and control characters were taken out
    #[test]
    fn the_headings_are_the_body_s_own() {
        let body = "<p># no</p><p></p><p>\u{7}x</p><h1>One</h1><ac:structured-macro ac:name=\"code\"><ac:plain-text-body><![CDATA[# x\n#!/bin/sh]]></ac:plain-text-body></ac:structured-macro><h2>あ😀</h2><h3></h3>";
        let (text, at) = text_and_headings(body);
        assert_eq!(text, to_text(body));
        assert!(!text.contains('\u{7}'), "{text:?}");
        let heads: Vec<String> = at
            .iter()
            .map(|o| text.chars().skip(*o).take_while(|c| *c != '\n').collect())
            .collect();
        assert_eq!(heads, ["# One", "## あ😀", "###"], "{text:?}");
        assert_eq!(text_and_headings("<p>a < b").0, "<p>a < b");
    }

    #[test]
    fn plain_text_becomes_escaped_paragraphs() {
        assert_eq!(
            paragraphs("a <b> & \"c\"\r\n\n<ac:structured-macro/>"),
            "<p>a &lt;b&gt; &amp; &quot;c&quot;</p><p>&lt;ac:structured-macro/&gt;</p>"
        );
    }
}
