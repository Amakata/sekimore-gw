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

/// Macros that `*` never allows: they run HTML or script, or show other pages — their text,
/// excerpts, titles or attachments — which the target cannot follow. Each has to be named.
pub const NAMED_ONLY: &[&str] = &[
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
    "class", "title", "colspan", "rowspan", "align", "start", "datetime", "href",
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
                "body.allow: {x:?} is not a macro name, *, image, attachment, link-out, include or mermaid"
            ));
        }
        let mermaid_macro = match body.get("mermaid") {
            None | Some(Value::Null) => None,
            Some(Value::Object(mm)) => {
                known_keys(mm, &["macro"]).map_err(|e| format!("body.mermaid: {e}"))?;
                match mm.get("macro") {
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
        self.named(name) || (self.named(ANY) && !NAMED_ONLY.contains(&name))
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
    if let Some((k, _)) = attrs.iter().find(|(k, _)| !allowed.contains(&k.as_str())) {
        return Err(format!("<{name}> may not carry the attribute {k}"));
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
                    if NAMED_ONLY.contains(&m) {
                        "; * does not allow it, it has to be named"
                    } else {
                        ""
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
            ("<p style=\"background:url(x)\">a</p>", "attribute style"),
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
        ] {
            let e = check(&mac(m, ""), &any, "HB").unwrap_err();
            assert!(e.contains("* does not allow it"), "{m}: {e}");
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
        ] {
            let e = Policy::parse(json!({ "body": v }).as_object().unwrap()).unwrap_err();
            assert!(e.contains(says), "{says}: {e}");
        }
    }
}
