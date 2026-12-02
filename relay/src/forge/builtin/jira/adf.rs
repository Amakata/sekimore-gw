//! Jira Cloud's Atlassian Document Format (ADF), minimally: plain text in, plain text out.
//! Description and comment bodies are ADF in the v3 API; the agent reads and writes text.

use serde_json::{json, Value};

/// Plain text as an ADF document: a paragraph per block of lines (blank lines separate them), a
/// hard break per line within one. An empty text is one empty paragraph.
pub fn from_text(text: &str) -> Value {
    let text = text.replace("\r\n", "\n");
    let mut paragraphs: Vec<Value> = Vec::new();
    for block in text.split("\n\n") {
        let block = block.trim_matches('\n');
        if block.is_empty() {
            continue;
        }
        let mut content: Vec<Value> = Vec::new();
        for (i, line) in block.split('\n').enumerate() {
            if i > 0 {
                content.push(json!({"type": "hardBreak"}));
            }
            // ADF refuses a text node with empty text
            if !line.is_empty() {
                content.push(json!({"type": "text", "text": line}));
            }
        }
        paragraphs.push(json!({"type": "paragraph", "content": content}));
    }
    if paragraphs.is_empty() {
        paragraphs.push(json!({"type": "paragraph", "content": []}));
    }
    json!({"type": "doc", "version": 1, "content": paragraphs})
}

/// An ADF document (or a plain string, as the v2 API and some fields give) as text.
pub fn to_text(v: &Value) -> String {
    let mut out = String::new();
    walk(v, &mut out, 0);
    let trimmed = out.trim_end();
    trimmed.to_string()
}

fn walk(v: &Value, out: &mut String, depth: usize) {
    if depth > 64 {
        return;
    }
    match v {
        Value::String(s) => out.push_str(s),
        Value::Array(xs) => xs.iter().for_each(|x| walk(x, out, depth + 1)),
        Value::Object(o) => {
            let kind = o.get("type").and_then(Value::as_str).unwrap_or_default();
            let attr = |k: &str| {
                o.get("attrs")
                    .and_then(|a| a.get(k))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            let children = |out: &mut String| {
                if let Some(c) = o.get("content") {
                    walk(c, out, depth + 1)
                }
            };
            match kind {
                "text" => out.push_str(o.get("text").and_then(Value::as_str).unwrap_or_default()),
                "hardBreak" => out.push('\n'),
                "mention" => out.push_str(&attr("text")),
                "emoji" => {
                    let t = attr("text");
                    out.push_str(if t.is_empty() { attr("shortName") } else { t }.as_str())
                }
                "inlineCard" | "blockCard" | "embedCard" => out.push_str(&attr("url")),
                "date" => out.push_str(&attr("timestamp")),
                "status" => out.push_str(&attr("text")),
                "rule" => out.push_str("----\n\n"),
                "listItem" => {
                    out.push_str("- ");
                    let mut inner = String::new();
                    children(&mut inner);
                    out.push_str(inner.trim_end());
                    out.push('\n');
                }
                "bulletList" | "orderedList" => {
                    children(out);
                    out.push('\n');
                }
                "codeBlock" => {
                    out.push_str("```\n");
                    children(out);
                    out.push_str("\n```\n\n");
                }
                "paragraph" | "heading" | "blockquote" | "panel" => {
                    children(out);
                    out.push_str("\n\n");
                }
                "tableRow" => {
                    children(out);
                    out.push('\n');
                }
                "tableCell" | "tableHeader" => {
                    let mut inner = String::new();
                    children(&mut inner);
                    out.push_str("| ");
                    out.push_str(inner.trim());
                    out.push(' ');
                }
                // doc, table, mediaGroup and what this does not know: their text, if any
                _ => children(out),
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_goes_to_adf_and_back() {
        let doc = from_text("one\ntwo\n\nthree");
        assert_eq!(doc["content"].as_array().unwrap().len(), 2);
        assert_eq!(doc["content"][0]["content"][1]["type"], "hardBreak");
        assert_eq!(to_text(&doc), "one\ntwo\n\nthree");
        // no empty text node, ever
        let empty = from_text("");
        assert_eq!(empty["content"][0]["content"], json!([]));
        assert!(!from_text("a\n\nb").to_string().contains("\"text\":\"\""));
    }

    #[test]
    fn rich_adf_reads_as_text() {
        let doc = json!({"type": "doc", "version": 1, "content": [
            {"type": "heading", "attrs": {"level": 1}, "content": [{"type": "text", "text": "Title"}]},
            {"type": "bulletList", "content": [
                {"type": "listItem", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "a"}]}]},
                {"type": "listItem", "content": [{"type": "paragraph", "content": [
                    {"type": "mention", "attrs": {"text": "@bob"}}, {"type": "text", "text": " b"}]}]}
            ]},
            {"type": "codeBlock", "content": [{"type": "text", "text": "x = 1"}]}
        ]});
        let t = to_text(&doc);
        assert!(t.starts_with("Title\n\n- a\n- @bob b\n"), "{t}");
        assert!(t.contains("```\nx = 1\n```"), "{t}");
        assert_eq!(to_text(&json!("plain wiki *text*")), "plain wiki *text*");
        assert_eq!(to_text(&Value::Null), "");
    }
}
