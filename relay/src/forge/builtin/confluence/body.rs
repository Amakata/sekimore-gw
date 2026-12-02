//! #596: what a page the agent writes may contain. The body is Confluence storage format, which
//! can carry macros: an include pulls another page's text in, an HTML macro runs script. The
//! target's `body` settings list what may be in it; anything else is refused, never stripped.
//!
//! The check is made on the body the sidecar is about to send, parsed here — and what is sent is
//! this parse written out again, so Confluence reads exactly what was checked. What the parser
//! does not understand (an unknown entity, a comment, a DOCTYPE, an unbalanced tag) is refused.
//!
//! ```yaml
//! body:
//!   allow: [info, note, code, mermaid, include, image, attachment, link-out]   # or "*"
//!   mermaid: { macro: mermaid-cloud }    # the macro the instance has; `code` for a code block
//! ```

use serde_json::{Map, Value};

use super::storage::{tokens, Token};
use crate::forge::target::{known_keys, string_list};

/// The names in `body.allow` that are not macros.
pub const IMAGE: &str = "image";
pub const ATTACHMENT: &str = "attachment";
pub const LINK_OUT: &str = "link-out";
pub const INCLUDE: &str = "include";
pub const MERMAID: &str = "mermaid";
pub const ANY: &str = "*";
/// #679: `ri:user`, a mention: Confluence mails whoever it names
pub const MENTION: &str = "mention";

/// #679: what `*` allows — the instance's own macros that show only what the body holds. Any
/// other macro, an app's included, has to be named: a list of what to refuse would miss the
/// next one (`unmigrated-wiki-markup` holds wiki markup, an include or HTML among it).
pub const SAFE: &[&str] = &[
    "anchor", "code", "column", "details", "excerpt", "expand", "info", "noformat", "note",
    "panel", "section", "status", "tip", "toc", "toc-zone", "warning",
];

/// Macros that run HTML or script, or show other pages — their text, excerpts, titles or
/// attachments — which the target cannot follow, or reach out of the instance. `*` allows none
/// of them (nor anything else outside [`SAFE`]); named, each is allowed, as written.
pub const NAMED_ONLY: &[&str] = &[
    // wiki markup, which can hold any of the rest
    "unmigrated-wiki-markup",
    // fetched by the server
    "rss",
    "jira",
    // other pages' properties, tasks, people and labels
    "detailssummary",
    "tasks-report-macro",
    "contributors",
    "listlabels",
    "index",
    // HTML and script
    "html",
    "html-include",
    "htmlmacro",
    "html-bobswift",
    "iframe",
    "widget",
    "script",
    "javascript",
    "js",
    "css",
    "style",
    // other pages' text or titles
    "include",
    "excerpt-include",
    "children",
    "pagetree",
    "pagetreesearch",
    "content-by-label",
    "contentbylabel",
    "contentbyuser",
    "content-report-table",
    "recently-updated",
    "recently-updated-dashboard",
    "blog-posts",
    "page-index",
    "incoming-links",
    "livesearch",
    "search",
    // attachments, possibly another page's
    "attachments",
    "viewfile",
    "view-file",
    "viewpdf",
    "viewdoc",
    "viewppt",
    "viewxls",
    "multimedia",
    "gallery",
    "mermaid",
];

/// Macros that pull another page's text in: each target is checked against the read rule.
pub const INCLUDES: &[&str] = &["include", "excerpt-include"];

/// Plain XHTML that is always allowed, with the attributes each may carry.
const ELEMENTS: &[&str] = &[
    "p",
    "br",
    "hr",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "strong",
    "b",
    "em",
    "i",
    "u",
    "s",
    "del",
    "sub",
    "sup",
    "small",
    "code",
    "pre",
    "blockquote",
    "ul",
    "ol",
    "li",
    "table",
    "thead",
    "tbody",
    "tfoot",
    "tr",
    "th",
    "td",
    "colgroup",
    "col",
    "span",
    "div",
    "a",
    "time",
];
const ELEMENT_ATTRS: &[&str] = &[
    "class",
    "title",
    "colspan",
    "rowspan",
    "align",
    "start",
    "datetime",
    "href",
    // #679: what Confluence's own editor writes, each value checked in `attr_value`
    "style",
    "data-table-width",
    "data-layout",
    "data-highlight-colour",
    "local-id",
    "ac:local-id",
];

/// #679: the CSS properties a `style` may set: alignment, size, colour, emphasis. Nothing that
/// loads (`url()`), positions over the page or hides.
const CSS: &[&str] = &[
    "text-align",
    "vertical-align",
    "width",
    "min-width",
    "max-width",
    "height",
    "color",
    "background-color",
    "font-weight",
    "font-style",
    "text-decoration",
    "margin-left",
    "padding-left",
    "list-style-type",
    "white-space",
    "border",
    "border-color",
    "border-style",
    "border-width",
];

/// `ac:` and `ri:` elements, with their attributes.
const MARKUP: &[(&str, &[&str])] = &[
    (
        "ac:structured-macro",
        &["ac:name", "ac:schema-version", "ac:macro-id"],
    ),
    ("ac:parameter", &["ac:name"]),
    ("ac:rich-text-body", &[]),
    ("ac:plain-text-body", &[]),
    ("ac:link", &["ac:anchor", "ac:card-appearance"]),
    ("ac:link-body", &[]),
    ("ac:plain-text-link-body", &[]),
    (
        "ac:image",
        &[
            "ac:height",
            "ac:width",
            "ac:alt",
            "ac:title",
            "ac:align",
            "ac:border",
            "ac:thumbnail",
            "ac:original-height",
            "ac:original-width",
        ],
    ),
    (
        "ac:emoticon",
        &[
            "ac:name",
            "ac:emoji-shortname",
            "ac:emoji-id",
            "ac:emoji-fallback",
        ],
    ),
    ("ac:task-list", &[]),
    ("ac:task", &[]),
    ("ac:task-id", &[]),
    ("ac:task-uuid", &[]),
    ("ac:task-status", &[]),
    ("ac:task-body", &[]),
    ("ac:layout", &[]),
    (
        "ac:layout-section",
        &["ac:type", "ac:breakout-mode", "ac:breakout-width"],
    ),
    ("ac:layout-cell", &[]),
    ("ac:placeholder", &[]),
    ("ac:inline-comment-marker", &["ac:ref"]),
    (
        "ri:page",
        &["ri:content-title", "ri:space-key", "ri:version-at-save"],
    ),
    (
        "ri:blog-post",
        &["ri:content-title", "ri:space-key", "ri:posting-day"],
    ),
    ("ri:space", &["ri:space-key"]),
    ("ri:user", &["ri:account-id", "ri:userkey", "ri:username"]),
    ("ri:attachment", &["ri:filename", "ri:version-at-save"]),
    ("ri:url", &["ri:value"]),
];

/// A target's `body` settings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policy {
    pub allow: Vec<String>,
    /// The macro a Mermaid diagram is written as: an app's, or `code`
    pub mermaid_macro: Option<String>,
}

fn valid_macro(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_:.".contains(&b))
}

impl Policy {
    pub fn parse(m: &Map<String, Value>) -> Result<Self, String> {
        let body = match m.get("body") {
            None | Some(Value::Null) => return Ok(Policy::default()),
            Some(Value::Object(b)) => b,
            Some(_) => return Err("body: a map of allow, mermaid".into()),
        };
        known_keys(body, &["allow", "mermaid"]).map_err(|e| format!("body: {e}"))?;
        let allow = string_list(body, "allow").map_err(|e| format!("body.{e}"))?;
        if let Some(x) = allow.iter().find(|x| *x != ANY && !valid_macro(x)) {
            return Err(format!(
                "body.allow: {x:?} is not a macro name, *, image, attachment, link-out, include, mention or mermaid"
            ));
        }
        let mermaid_macro = match body.get("mermaid") {
            None | Some(Value::Null) => None,
            Some(Value::Object(mm)) => {
                known_keys(mm, &["macro"]).map_err(|e| format!("body.mermaid: {e}"))?;
                match mm.get("macro") {
                    // #679: not one that has to be named: Mermaid would bring it in unnamed
                    Some(Value::String(s))
                        if NAMED_ONLY.contains(&s.as_str()) && s != MERMAID =>
                    {
                        return Err(format!(
                            "body.mermaid.macro: {s} is not a Mermaid macro (it shows other pages, runs HTML, or reaches out)"
                        ))
                    }
                    Some(Value::String(s)) if valid_macro(s) => Some(s.clone()),
                    _ => {
                        return Err(
                            "body.mermaid.macro: the macro's name (code for a code block)".into(),
                        )
                    }
                }
            }
            Some(_) => return Err("body.mermaid: a map with macro".into()),
        };
        if allow.iter().any(|x| x == MERMAID) && mermaid_macro.is_none() {
            return Err(
                "body.allow names mermaid, and body.mermaid.macro does not say which macro the instance draws it with"
                    .into(),
            );
        }
        Ok(Policy {
            allow,
            mermaid_macro,
        })
    }

    fn named(&self, n: &str) -> bool {
        self.allow.iter().any(|x| x == n)
    }

    /// Whether the macro `name` may be in a body.
    fn macro_allowed(&self, name: &str) -> bool {
        self.named(name) || (self.named(ANY) && SAFE.contains(&name))
    }
}

/// An include in a body: the page it pulls in, by title, in the target's space.
#[derive(Debug, Clone, PartialEq)]
pub struct Include {
    pub title: String,
}

/// A body that passed: what to send, and the includes still to check against the target.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    pub body: String,
    pub includes: Vec<Include>,
}

/// Every `&` starts a reference the tokenizer knows: a refused body is better than an unknown
/// entity sent on as text it did not mean.
fn entities_known(src: &str) -> Result<(), String> {
    // a CDATA section's `&` is a character (`a && b` in code, `A & B` in a diagram)
    let mut outside = String::with_capacity(src.len());
    let mut at = src;
    while let Some(i) = at.find("<![CDATA[") {
        outside.push_str(&at[..i]);
        match at[i..].find("]]>") {
            Some(end) => at = &at[i + end + 3..],
            // unterminated: the tokenizer refuses it
            None => {
                at = "";
            }
        }
    }
    outside.push_str(at);
    let mut rest = outside.as_str();
    while let Some(i) = rest.find('&') {
        rest = &rest[i + 1..];
        let end = rest.find(';').filter(|n| *n <= 10);
        let ok = end.is_some_and(|n| {
            let probe = format!("&{};", &rest[..n]);
            super::storage::decode(&probe) != probe
        });
        if !ok {
            let shown: String = rest.chars().take(12).collect();
            return Err(format!(
                "&{shown}… is not a character reference this check knows; write the character itself, or &amp; for &"
            ));
        }
    }
    Ok(())
}

fn esc_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn esc_attr(s: &str) -> String {
    esc_text(s).replace('"', "&quot;")
}

/// Check `src` against `policy` for a page in `space`, and write it out again.
pub fn check(src: &str, policy: &Policy, space: &str) -> Result<Checked, String> {
    entities_known(src)?;
    let toks = tokens(src)?;
    let mut out = String::with_capacity(src.len());
    let mut includes = Vec::new();
    // open elements, and for each structured macro its (written) name
    let mut stack: Vec<String> = Vec::new();
    // open macros: the agent's name for each, and the pages an include has named so far
    let mut macros: Vec<(String, usize)> = Vec::new();
    for t in &toks {
        match t {
            Token::Comment(_) => return Err("a comment (<!-- -->) is not allowed in a body".into()),
            Token::Other(s) => {
                let shown: String = s.chars().take(20).collect();
                return Err(format!("{shown} is not allowed in a body"));
            }
            Token::Text(s) => {
                // an include names its page by ri:page only: a title written as text would be
                // resolved by Confluence, unchecked
                if macros
                    .last()
                    .is_some_and(|m| INCLUDES.contains(&m.0.as_str()))
                    && !s.trim().is_empty()
                {
                    return Err("an include holds one ac:link to one ri:page, and no text".into());
                }
                out.push_str(&esc_text(s))
            }
            Token::CData(s) => {
                let parent = stack.last().map(String::as_str);
                if !matches!(
                    parent,
                    Some("ac:plain-text-body" | "ac:plain-text-link-body")
                ) {
                    return Err(
                        "a CDATA section belongs in ac:plain-text-body or ac:plain-text-link-body only"
                            .into(),
                    );
                }
                out.push_str("<![CDATA[");
                out.push_str(s);
                out.push_str("]]>");
            }
            Token::End(name) => {
                if stack.pop().as_deref() != Some(name.as_str()) {
                    return Err(format!("</{name}> closes nothing that is open"));
                }
                if name == "ac:structured-macro" {
                    if let Some((m, pages)) = macros.pop() {
                        if INCLUDES.contains(&m.as_str()) && pages != 1 {
                            return Err(format!(
                                "each {m} names exactly one page, by one ri:page in its parameter"
                            ));
                        }
                    }
                }
                out.push_str(&format!("</{name}>"));
            }
            Token::Start {
                name,
                attrs,
                closed,
            } => {
                let mut attrs = attrs.clone();
                let mut extra = String::new();
                element(name, &attrs, &stack, policy, space)?;
                if name == "ac:structured-macro" {
                    let m = t.attr("ac:name").unwrap_or_default().to_string();
                    if m == MERMAID {
                        if *closed {
                            return Err(
                                "a Mermaid diagram needs its source in ac:plain-text-body".into()
                            );
                        }
                        // the agent writes the logical macro; the instance's goes out
                        let to = policy.mermaid_macro.clone().unwrap_or_default();
                        if to == "code" {
                            extra =
                                r#"<ac:parameter ac:name="language">mermaid</ac:parameter>"#.into();
                        }
                        for a in attrs.iter_mut() {
                            if a.0 == "ac:name" {
                                a.1 = to.clone();
                            }
                        }
                    }
                    if *closed {
                        if INCLUDES.contains(&m.as_str()) {
                            return Err(format!("the {m} macro names no page"));
                        }
                    } else {
                        macros.push((m, 0));
                    }
                }
                if INCLUDES.contains(&macros.last().map(|m| m.0.as_str()).unwrap_or_default())
                    && name == "ri:page"
                    && stack.iter().any(|s| s == "ac:parameter")
                {
                    let title = t.attr("ri:content-title").unwrap_or_default();
                    if title.is_empty() {
                        return Err("an include names its page by ri:content-title".into());
                    }
                    if t.attr("ri:space-key").is_some_and(|k| k != space) {
                        return Err(format!(
                            "an include of a page in another space than {space} is refused"
                        ));
                    }
                    includes.push(Include {
                        title: title.to_string(),
                    });
                    if let Some(m) = macros.last_mut() {
                        m.1 += 1;
                    }
                }
                out.push('<');
                out.push_str(name);
                for (k, v) in &attrs {
                    out.push_str(&format!(" {k}=\"{}\"", esc_attr(v)));
                }
                if *closed {
                    out.push_str("/>");
                } else {
                    out.push('>');
                    stack.push(name.clone());
                }
                out.push_str(&extra);
            }
        }
    }
    if let Some(open) = stack.last() {
        return Err(format!("<{open}> is not closed"));
    }
    Ok(Checked {
        body: out,
        includes,
    })
}

/// #679: the value of an attribute the editor writes: an id, a width, a layout, a colour, a
/// style of [`CSS`] properties.
fn attr_value(name: &str, k: &str, v: &str) -> Result<(), String> {
    let bad = || Err(format!("<{name}>: the value of {k} is not allowed"));
    let ok = match k {
        "local-id" | "ac:local-id" => {
            !v.is_empty()
                && v.len() <= 64
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
        }
        "data-table-width" => {
            !v.is_empty() && v.len() <= 5 && v.bytes().all(|b| b.is_ascii_digit())
        }
        "data-layout" => matches!(
            v,
            "default" | "wide" | "full-width" | "center" | "align-start" | "align-end"
        ),
        "data-highlight-colour" => css_value(v),
        "style" => return css(name, v),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        bad()
    }
}

/// A `style`: `property: value` pairs, each property one of [`CSS`].
fn css(name: &str, style: &str) -> Result<(), String> {
    for decl in style.split(';').map(str::trim).filter(|d| !d.is_empty()) {
        let Some((p, v)) = decl.split_once(':') else {
            return Err(format!(
                "<{name}>: the style {decl:?} is not property: value"
            ));
        };
        let p = p.trim().to_ascii_lowercase();
        if !CSS.contains(&p.as_str()) {
            return Err(format!(
                "<{name}>: the style property {p} is not allowed; only {}",
                CSS.join(", ")
            ));
        }
        if !css_value(v.trim()) {
            return Err(format!(
                "<{name}>: the value of the style property {p} is not allowed"
            ));
        }
    }
    Ok(())
}

/// A CSS value of words (`center`, `10px`, `#ff0000`, `50%`) and `rgb()` / `rgba()` of numbers:
/// no other function (`url()`, `expression()`), quote, escape or comment.
fn css_value(v: &str) -> bool {
    let v = v.to_ascii_lowercase();
    if v.is_empty() || v.len() > 100 {
        return false;
    }
    let mut rest = v.as_str();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return true;
        }
        if let Some(r) = rest
            .strip_prefix("rgba(")
            .or_else(|| rest.strip_prefix("rgb("))
        {
            let Some(end) = r.find(')') else {
                return false;
            };
            if !r[..end]
                .bytes()
                .all(|b| b.is_ascii_digit() || b" .,%".contains(&b))
            {
                return false;
            }
            rest = &r[end + 1..];
            continue;
        }
        let n = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || b"#.%-".contains(b))
            .count();
        if n == 0 {
            return false;
        }
        rest = &rest[n..];
    }
}

/// One element, in its place.
fn element(
    name: &str,
    attrs: &[(String, String)],
    stack: &[String],
    policy: &Policy,
    space: &str,
) -> Result<(), String> {
    let attr = |k: &str| attrs.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str());
    let inside = |p: &str| stack.iter().any(|s| s == p);
    let parent = stack.last().map(String::as_str).unwrap_or_default();
    let allowed: &[&str] = if ELEMENTS.contains(&name) {
        ELEMENT_ATTRS
    } else if let Some((_, a)) = MARKUP.iter().find(|(n, _)| *n == name) {
        a
    } else {
        return Err(format!("<{name}> is not allowed in a body"));
    };
    for (k, v) in attrs {
        // #679: an `ac:` element's own id, as the editor writes it on each
        let own_id = k == "ac:local-id" && name.starts_with("ac:");
        if !allowed.contains(&k.as_str()) && !own_id {
            return Err(format!("<{name}> may not carry the attribute {k}"));
        }
        attr_value(name, k, v)?;
    }
    let need = |what: &str, why: &str| -> Result<(), String> {
        if policy.named(what) {
            Ok(())
        } else {
            Err(format!(
                "{why} needs {what} in the target's body.allow; it is not there"
            ))
        }
    };
    match name {
        "a" => {
            let href = attr("href").unwrap_or_default().trim();
            if !href.starts_with('#') {
                let lower = href.to_ascii_lowercase();
                if !(lower.starts_with("https://")
                    || lower.starts_with("http://")
                    || lower.starts_with("mailto:"))
                {
                    return Err(format!(
                        "a link to {href:?}: only #anchor, https://, http:// and mailto: links are allowed"
                    ));
                }
                need(LINK_OUT, "a link out of the page")?;
            }
        }
        "ac:structured-macro" => {
            let m = attr("ac:name").unwrap_or_default();
            // lower case only: `HTML` would otherwise pass `*` as a name NAMED_ONLY does not hold
            if !valid_macro(m) {
                return Err(format!(
                    "the macro name {m:?}: lower-case letters, digits, - _ : ."
                ));
            }
            if m == MERMAID {
                need(MERMAID, "a Mermaid diagram")?;
            } else if !policy.macro_allowed(m) {
                return Err(format!(
                    "the macro {m} is not allowed on this target (body.allow){}",
                    if policy.named(ANY) {
                        format!(
                            "; * allows only {}, any other has to be named",
                            SAFE.join(", ")
                        )
                    } else {
                        String::new()
                    }
                ));
            }
        }
        "ac:parameter" | "ac:rich-text-body" | "ac:plain-text-body"
            if parent != "ac:structured-macro" =>
        {
            return Err(format!("<{name}> belongs directly in ac:structured-macro"));
        }
        "ac:image" => need(IMAGE, "an image")?,
        "ri:user" => need(MENTION, "a mention, which mails the person it names")?,
        "ri:attachment" => {
            need(ATTACHMENT, "an attachment")?;
        }
        "ri:url" => {
            let v = attr("ri:value").unwrap_or_default().to_ascii_lowercase();
            if !(v.starts_with("https://") || v.starts_with("http://")) {
                return Err("ri:url takes an https:// or http:// address only".into());
            }
            need(LINK_OUT, "an address out of the page (ri:url)")?;
        }
        "ri:page" | "ri:blog-post" | "ri:space" => {
            // an attachment of another page is that page's: refused, whatever the settings
            if parent == "ri:attachment" {
                return Err(
                    "an attachment of another page is refused; only the page's own attachments"
                        .into(),
                );
            }
            if attr("ri:space-key").is_some_and(|k| k != space) {
                need(LINK_OUT, "a link to another space")?;
            }
        }
        _ => {}
    }
    // a resource is a link's or an image's; one standing alone is resolved by Confluence however
    // it likes
    if name.starts_with("ri:") && !inside("ac:link") && !inside("ac:image") {
        return Err(format!("<{name}> belongs in ac:link or ac:image"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(v: Value) -> Policy {
        Policy::parse(json!({ "body": v }).as_object().unwrap()).unwrap()
    }

    fn mac(name: &str, inner: &str) -> String {
        format!(r#"<ac:structured-macro ac:name="{name}">{inner}</ac:structured-macro>"#)
    }

    fn include(title: &str, space: Option<&str>) -> String {
        let sk = space
            .map(|s| format!(r#" ri:space-key="{s}""#))
            .unwrap_or_default();
        mac(
            "include",
            &format!(
                r#"<ac:parameter ac:name=""><ac:link><ri:page ri:content-title="{title}"{sk}/></ac:link></ac:parameter>"#
            ),
        )
    }

    #[test]
    fn plain_markup_passes_and_is_written_out_as_checked() {
        let p = Policy::default();
        let src = "<h1>T</h1><p>a &amp; b &lt;c&gt; &rarr; <strong>x</strong><br/></p><table><tbody><tr><td colspan=\"2\">1</td></tr></tbody></table>";
        let c = check(src, &p, "HB").unwrap();
        assert_eq!(
            c.body,
            "<h1>T</h1><p>a &amp; b &lt;c&gt; → <strong>x</strong><br/></p><table><tbody><tr><td colspan=\"2\">1</td></tr></tbody></table>"
        );
        assert!(c.includes.is_empty());
    }

    #[test]
    fn what_is_not_understood_is_refused() {
        let p = policy(json!({"allow": ["*"]}));
        for (src, says) in [
            ("<script>x</script>", "<script> is not allowed"),
            (
                "<p onclick=\"x\">a</p>",
                "may not carry the attribute onclick",
            ),
            (
                "<p style=\"background:url(x)\">a</p>",
                "property background",
            ),
            ("<iframe src=\"x\"/>", "<iframe> is not allowed"),
            ("<p>a", "<p> is not closed"),
            ("<p>a</div>", "closes nothing"),
            ("<!-- c --><p/>", "comment"),
            ("<!DOCTYPE html><p/>", "not allowed in a body"),
            ("<p>&bogus;</p>", "not a character reference"),
            ("<p>a & b</p>", "not a character reference"),
            ("<p><![CDATA[x]]></p>", "CDATA"),
            ("<a href=\"javascript:alert(1)\">x</a>", "only #anchor"),
            ("<a href=\"/wiki/x\">x</a>", "only #anchor"),
            (
                "<ac:parameter ac:name=\"x\">y</ac:parameter>",
                "directly in ac:structured-macro",
            ),
            ("<ri:page ri:content-title=\"x\"/>", "belongs in ac:link"),
            (
                "<ac:link><ri:content-entity ri:content-id=\"1\"/></ac:link>",
                "not allowed",
            ),
        ] {
            let e = check(src, &p, "HB").unwrap_err();
            assert!(e.contains(says), "{src}: {e}");
        }
    }

    /// #679: a check reads one value of an attribute, and Confluence may read the other.
    #[test]
    fn an_attribute_written_twice_is_refused() {
        let p = policy(json!({"allow": ["*", "link-out"]}));
        for src in [
            r##"<a href="#x" href="javascript:alert(1)">x</a>"##,
            r#"<a href="https://example.com/" HREF="javascript:x">x</a>"#,
            r#"<ac:structured-macro ac:name="info" ac:name="html"/>"#,
            r#"<ac:structured-macro ac:name="info" ac:name="include"/>"#,
            r#"<p class="a" class='b'>x</p>"#,
        ] {
            match check(src, &p, "HB") {
                Err(e) => assert!(
                    e.contains("twice") || e.contains("may not carry"),
                    "{src}: {e}"
                ),
                Ok(c) => panic!("{src} passed as {}", c.body),
            }
        }
    }

    /// #679: a page as Confluence's editor writes it goes back as it came.
    #[test]
    fn a_page_from_the_editor_round_trips() {
        let p = policy(json!({"allow": ["*", "mention"]}));
        let src = concat!(
            r#"<p local-id="a1b2" style="text-align: center;">Caf&eacute; &mdash; na&iuml;ve &euro;5</p>"#,
            r#"<table data-table-width="760" data-layout="default" ac:local-id="5f0c-11"><colgroup><col style="width: 380.0px;"/></colgroup>"#,
            r#"<tbody><tr><th><p><strong>Name</strong></p></th></tr>"#,
            r##"<tr><td data-highlight-colour="#e3fcef"><p><span style="color: rgb(255,86,48);">red</span></p></td></tr></tbody></table>"##,
            r#"<ac:structured-macro ac:name="info" ac:schema-version="1" ac:local-id="9e1" ac:macro-id="m1"><ac:rich-text-body><p>x</p></ac:rich-text-body></ac:structured-macro>"#,
            r#"<p><ac:link><ri:user ri:account-id="557058:abc"/></ac:link></p>"#,
        );
        let c = check(src, &p, "HB").unwrap();
        assert!(c.body.contains("Café — naïve €5"), "{}", c.body);
        assert!(c.body.contains(r#"data-table-width="760""#), "{}", c.body);
        assert_eq!(check(&c.body, &p, "HB").unwrap().body, c.body);
        // a mention only where named: Confluence mails whoever it names
        let e = check(src, &policy(json!({"allow": ["*"]})), "HB").unwrap_err();
        assert!(e.contains("mention"), "{e}");
        for (bad, says) in [
            (
                r#"<p style="color: red; position: fixed">x</p>"#,
                "position",
            ),
            (r#"<p style="width: expression(alert(1))">x</p>"#, "value"),
            (r#"<p style="color: rgb(1,2,3) url(x)">x</p>"#, "value"),
            (r#"<p style="color: \72 ed">x</p>"#, "value"),
            (r#"<p style="color: red /* x */">x</p>"#, "value"),
            (r#"<p style="color:'red'">x</p>"#, "value"),
            (r#"<p style="color">x</p>"#, "property: value"),
            (r#"<p local-id="a b">x</p>"#, "local-id"),
            (
                r#"<table data-table-width="1e9"><tbody/></table>"#,
                "data-table-width",
            ),
            (
                r#"<table data-layout="x&quot;"><tbody/></table>"#,
                "data-layout",
            ),
            (
                r#"<ac:link ac:local-id="a&lt;b"><ri:page ri:content-title="x"/></ac:link>"#,
                "ac:local-id",
            ),
        ] {
            match check(bad, &p, "HB") {
                Err(e) => assert!(e.contains(says) || e.contains("not allowed"), "{bad}: {e}"),
                Ok(c) => panic!("{bad} passed as {}", c.body),
            }
        }
    }

    #[test]
    fn macros_are_allowed_by_name_and_the_wildcard_never_reaches_html_or_other_pages() {
        let named = policy(json!({"allow": ["info"]}));
        assert!(check(
            &mac("info", "<ac:rich-text-body><p>x</p></ac:rich-text-body>"),
            &named,
            "HB"
        )
        .is_ok());
        let e = check(&mac("note", ""), &named, "HB").unwrap_err();
        assert!(e.contains("the macro note is not allowed"), "{e}");
        let any = policy(json!({"allow": ["*"]}));
        assert!(check(&mac("note", ""), &any, "HB").is_ok());
        let e = check(&mac("HTML", ""), &any, "HB").unwrap_err();
        assert!(e.contains("lower-case"), "{e}");
        let e = check("<ac:structured-macro/>", &any, "HB").unwrap_err();
        assert!(e.contains("macro name"), "{e}");
        for m in [
            "html",
            "html-include",
            "widget",
            "iframe",
            "children",
            "content-by-label",
            "include",
            "excerpt-include",
            "viewfile",
            // #679: what a list of refusals missed, and an app's macro
            "unmigrated-wiki-markup",
            "detailssummary",
            "tasks-report-macro",
            "rss",
            "jira",
            "contributors",
            "listlabels",
            "index",
            "some-app-macro",
        ] {
            let e = check(&mac(m, ""), &any, "HB").unwrap_err();
            assert!(e.contains("* allows only"), "{m}: {e}");
            // named, it is allowed (an include still has to name its page)
            if !INCLUDES.contains(&m) {
                assert!(check(&mac(m, ""), &policy(json!({"allow": [m]})), "HB").is_ok());
            }
        }
        for m in SAFE {
            assert!(!NAMED_ONLY.contains(m), "{m}");
            assert!(check(&mac(m, ""), &any, "HB").is_ok(), "{m}");
        }
        // named, html passes
        let html = policy(json!({"allow": ["html"]}));
        assert!(check(
            &mac(
                "html",
                "<ac:plain-text-body><![CDATA[<b>x</b>]]></ac:plain-text-body>"
            ),
            &html,
            "HB"
        )
        .is_ok());
        // a macro hidden in a macro's body is checked too
        let e = check(
            &mac(
                "info",
                &format!("<ac:rich-text-body>{}</ac:rich-text-body>", mac("html", "")),
            ),
            &policy(json!({"allow": ["info", "*"]})),
            "HB",
        )
        .unwrap_err();
        assert!(e.contains("macro html"), "{e}");
    }

    #[test]
    fn an_include_is_collected_for_the_target_check_and_another_space_s_is_refused() {
        let p = policy(json!({"allow": ["include"]}));
        let c = check(&include("Guide", None), &p, "HB").unwrap();
        assert_eq!(
            c.includes,
            [Include {
                title: "Guide".into()
            }]
        );
        let c = check(&include("Guide", Some("HB")), &p, "HB").unwrap();
        assert_eq!(c.includes.len(), 1);
        let e = check(&include("X", Some("XX")), &p, "HB").unwrap_err();
        assert!(e.contains("another space"), "{e}");
        let e = check(&mac("include", ""), &p, "HB").unwrap_err();
        assert!(e.contains("names exactly one page"), "{e}");
        // counted per macro: two pages in one cannot pay for a title written as text in another
        let two = mac(
            "include",
            r#"<ac:parameter ac:name=""><ac:link><ri:page ri:content-title="A"/></ac:link><ac:link><ri:page ri:content-title="A"/></ac:link></ac:parameter>"#,
        );
        let text = mac(
            "include",
            r#"<ac:parameter ac:name="">Secret</ac:parameter>"#,
        );
        let e = check(&format!("{two}{text}"), &p, "HB").unwrap_err();
        assert!(e.contains("no text") || e.contains("exactly one"), "{e}");
        let e = check(&two, &p, "HB").unwrap_err();
        assert!(e.contains("exactly one"), "{e}");
        let e = check(&text, &p, "HB").unwrap_err();
        assert!(e.contains("no text"), "{e}");
        let e = check(&include("Guide", None), &Policy::default(), "HB").unwrap_err();
        assert!(e.contains("the macro include is not allowed"), "{e}");
    }

    #[test]
    fn links_images_and_attachments_each_need_naming() {
        let none = Policy::default();
        let out = policy(json!({"allow": ["link-out"]}));
        let ext = "<p><a href=\"https://example.com/x\">x</a></p>";
        assert!(check(ext, &none, "HB").unwrap_err().contains("link-out"));
        assert!(check(ext, &out, "HB").is_ok());
        assert!(check("<p><a href=\"#top\">x</a></p>", &none, "HB").is_ok());
        let same = "<ac:link><ri:page ri:content-title=\"A\"/></ac:link>";
        assert!(check(same, &none, "HB").is_ok());
        let other = "<ac:link><ri:page ri:content-title=\"A\" ri:space-key=\"XX\"/></ac:link>";
        assert!(check(other, &none, "HB").unwrap_err().contains("link-out"));
        assert!(check(other, &out, "HB").is_ok());
        let img = "<ac:image><ri:attachment ri:filename=\"a.png\"/></ac:image>";
        assert!(check(img, &none, "HB").unwrap_err().contains("image"));
        let e = check(img, &policy(json!({"allow": ["image"]})), "HB").unwrap_err();
        assert!(e.contains("attachment"), "{e}");
        assert!(check(
            img,
            &policy(json!({"allow": ["image", "attachment"]})),
            "HB"
        )
        .is_ok());
        let theirs = "<ac:image><ri:attachment ri:filename=\"a.png\"><ri:page ri:content-title=\"Secret\"/></ri:attachment></ac:image>";
        let e = check(
            theirs,
            &policy(json!({"allow": ["image", "attachment", "link-out"]})),
            "HB",
        )
        .unwrap_err();
        assert!(e.contains("another page"), "{e}");
        let url = "<ac:image><ri:url ri:value=\"https://x.example/a.png\"/></ac:image>";
        assert!(check(url, &policy(json!({"allow": ["image"]})), "HB")
            .unwrap_err()
            .contains("link-out"));
    }

    #[test]
    fn an_ampersand_in_code_is_a_character() {
        let p = policy(json!({"allow": ["code"]}));
        let src = mac(
            "code",
            "<ac:plain-text-body><![CDATA[a && b; x &y;]]></ac:plain-text-body>",
        );
        assert_eq!(check(&src, &p, "HB").unwrap().body, src);
        // outside CDATA it still has to be a reference
        assert!(check("<p>a && b</p>", &p, "HB").is_err());
    }

    #[test]
    fn mermaid_is_written_as_the_instance_s_macro() {
        let src = mac(
            "mermaid",
            "<ac:plain-text-body><![CDATA[graph TD; A-->B]]></ac:plain-text-body>",
        );
        let e = check(&src, &Policy::default(), "HB").unwrap_err();
        assert!(e.contains("needs mermaid"), "{e}");
        let app = policy(json!({"allow": ["mermaid"], "mermaid": {"macro": "mermaid-cloud"}}));
        assert_eq!(
            check(&src, &app, "HB").unwrap().body,
            r#"<ac:structured-macro ac:name="mermaid-cloud"><ac:plain-text-body><![CDATA[graph TD; A-->B]]></ac:plain-text-body></ac:structured-macro>"#
        );
        let code = policy(json!({"allow": ["mermaid"], "mermaid": {"macro": "code"}}));
        assert_eq!(
            check(&src, &code, "HB").unwrap().body,
            r#"<ac:structured-macro ac:name="code"><ac:parameter ac:name="language">mermaid</ac:parameter><ac:plain-text-body><![CDATA[graph TD; A-->B]]></ac:plain-text-body></ac:structured-macro>"#
        );
        // * does not allow it
        let e = check(
            &src,
            &policy(json!({"allow": ["*"], "mermaid": {"macro": "x"}})),
            "HB",
        )
        .unwrap_err();
        assert!(e.contains("needs mermaid"), "{e}");
    }

    #[test]
    fn the_settings_are_read_strictly() {
        for (v, says) in [
            (json!({"allow": ["Html"]}), "not a macro name"),
            (json!({"allow": ["mermaid"]}), "body.mermaid.macro"),
            (json!({"alow": []}), "\"alow\" is not a setting"),
            (json!({"mermaid": {"macro": "x", "y": 1}}), "\"y\""),
            (json!(["info"]), "body: a map"),
            // #679: Mermaid does not bring in a macro that has to be named
            (
                json!({"allow": ["mermaid"], "mermaid": {"macro": "html"}}),
                "not a Mermaid macro",
            ),
            (
                json!({"allow": ["mermaid"], "mermaid": {"macro": "include"}}),
                "not a Mermaid macro",
            ),
        ] {
            let e = Policy::parse(json!({ "body": v }).as_object().unwrap()).unwrap_err();
            assert!(e.contains(says), "{says}: {e}");
        }
    }
}
