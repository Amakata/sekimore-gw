//! #685: attachments, for every kind that has them (Confluence pages, Jira issues): the
//! permission, the size cap, how a listing prints, how an attachment is picked, and what a
//! fetched one returns — its text, or its bytes as base64 — with draw.io diagrams expanded.
//!
//! A kind lists an item's attachments under `read`, and fetches one under [`PERMISSION`]. Either
//! way every item it returns is placed where the item that owns the attachment is (a page, an
//! issue), so the gateway holds it to the target as it holds that item: an attachment of an
//! item outside the target is neither listed nor fetched. A kind fetches an attachment only
//! through the owning item's own list, matched here ([`find`]): never by an id alone, nor by a
//! download link the agent or another item gives.
//!
//! What a fetch returns is one item, the command marked [`CommandSpec::file`]:
//!
//! | field | |
//! |---|---|
//! | `id`, `name`, `media_type`, `size` | as the service has them; `size` in bytes, of the file |
//! | `text` | the file as text: a text type, valid UTF-8 |
//! | `content_base64` | otherwise, the bytes |
//! | `drawio` | `expanded`: `text` is a draw.io file with its compressed diagrams expanded |
//!
//! [`CommandSpec::file`]: crate::forge::command::CommandSpec::file

use std::io::Read;

use base64::Engine;
use hyper::StatusCode;
use serde_json::{json, Value};

use super::{Call, ServiceSettings};
use crate::forge::command::{ArgKind, ArgSpec};
use crate::forge::sidecar::{WireError, REPLY_CAP};

/// The permission a target grants fetching an attachment's content by. Listing them is `read`.
pub const PERMISSION: &str = "attachment";

/// The largest attachment a sidecar returns, by default (`relay.sidecars.<name>.attachment_max`).
pub const MAX_DEFAULT: u64 = 20 * 1024 * 1024;
/// The most `attachment_max` may be: its base64 and the reply around it fit in what the gateway
/// reads from a sidecar ([`REPLY_CAP`]).
pub const MAX_MAX: u64 = 23 * 1024 * 1024;
const _: () = assert!(MAX_MAX.div_ceil(3) * 4 + 1024 * 1024 <= REPLY_CAP as u64);

/// The most characters of a name or an id the agent may send.
const NAME_MAX: usize = 255;
const ID_MAX: usize = 64;

/// The cap a call is held to: the sidecar's `attachment_max`, else [`MAX_DEFAULT`].
pub fn max(service: &ServiceSettings) -> usize {
    service
        .attachment_max
        .unwrap_or(MAX_DEFAULT)
        .clamp(1, MAX_MAX) as usize
}

/// `--name` and `--id` of `attachment get`. A kind adds its own (`--page`, `--issue`).
pub fn get_args() -> Vec<ArgSpec> {
    vec![
        ArgSpec {
            name: "name".into(),
            help: "The attachment's file name, as the list shows it".into(),
            kind: ArgKind::String,
            required: false,
            aliases: Vec::new(),
        },
        ArgSpec {
            name: "id".into(),
            help: "The attachment's id, as the list shows it".into(),
            kind: ArgKind::String,
            required: false,
            aliases: Vec::new(),
        },
    ]
}

/// Which attachment the agent asked for.
#[derive(Debug, Clone, PartialEq)]
pub enum Pick {
    Name(String),
    Id(String),
}

fn bad(m: impl Into<String>) -> WireError {
    WireError {
        status: StatusCode::BAD_REQUEST.as_u16(),
        message: m.into(),
    }
}

/// `--name` or `--id`, exactly one, checked: a name is one line of at most 255 characters, an id
/// letters, digits, `-` and `_`.
pub fn pick(call: &Call<'_>) -> Result<Pick, WireError> {
    match (call.arg_str("name"), call.arg_str("id")) {
        (Some(n), None) => {
            if n.is_empty() || n.chars().count() > NAME_MAX || n.chars().any(char::is_control) {
                return Err(bad(format!(
                    "--name: one line of 1 to {NAME_MAX} characters"
                )));
            }
            Ok(Pick::Name(n.to_string()))
        }
        (None, Some(i)) => {
            if i.is_empty()
                || i.len() > ID_MAX
                || !i
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(bad(format!("--id {i:?} is not an attachment id")));
            }
            Ok(Pick::Id(i.to_string()))
        }
        _ => Err(bad("give one of --name or --id")),
    }
}

/// One attachment of an item, as a listing shows it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Listed {
    pub id: String,
    pub name: String,
    pub media_type: Option<String>,
    /// In bytes
    pub size: Option<u64>,
    /// When it last changed, as the service writes it
    pub updated: Option<String>,
    /// Who changed it last: the id a listing's `--author` would take, and the name shown
    pub by: Option<(String, String)>,
    /// A kind's own, for fetching it (a download path); never shown
    pub download: Option<String>,
}

impl Listed {
    /// Its item in a listing: every field, and the `line` `sgw-agent` prints:
    /// `id | media type | size | updated <when> by <name> (<id>) | name`. One line whatever a name
    /// holds; the file name is last, as it may hold a `|`.
    pub fn data(&self) -> Value {
        let mut v = json!({"id": self.id, "name": self.name});
        if let Some(m) = &self.media_type {
            v["media_type"] = json!(m);
        }
        if let Some(n) = self.size {
            v["size"] = json!(n);
        }
        if let Some(u) = &self.updated {
            v["updated"] = json!(u);
        }
        if let Some((id, name)) = &self.by {
            v["updated_by"] = json!({"id": id, "name": name});
        }
        let mut line = format!(
            "{} | {} | {}",
            self.id,
            self.media_type.as_deref().unwrap_or("?"),
            self.size.map_or("?".to_string(), |n| format!("{n} bytes"))
        );
        match (&self.updated, &self.by) {
            (Some(when), Some((id, name))) => line.push_str(&format!(
                " | updated {when} by {} ({id})",
                name.replace('|', "/")
            )),
            (Some(when), None) => line.push_str(&format!(" | updated {when}")),
            _ => {}
        }
        line.push_str(&format!(" | {}", self.name));
        v["line"] = json!(line.replace(|c: char| c.is_control(), " "));
        v
    }
}

/// The attachment `pick` names among an item's own: an id exactly; a name exactly, else the name
/// with `.drawio` after it (a draw.io macro names its diagram without the extension the file may
/// have).
pub fn find<'a>(list: &'a [Listed], pick: &Pick) -> Option<&'a Listed> {
    match pick {
        Pick::Id(id) => list.iter().find(|a| a.id == *id),
        Pick::Name(n) => list
            .iter()
            .find(|a| a.name == *n)
            .or_else(|| list.iter().find(|a| a.name == format!("{n}.drawio"))),
    }
}

/// The most attachments an item's `show` names at its end ([`show_section`]).
pub const SHOWN_MAX: usize = 20;

/// What an item's `show` (a Confluence page, a Jira issue) says of its attachments, at the end
/// of its text and as the item's `attachments` field. Listing them is metadata, under `read`,
/// so a kind adds this to an item it has already held to the target, never to another.
///
/// `listed`: the first page of the item's attachments and whether there are more, or why they
/// could not be read (said in one line; the show does not fail). `referenced`: the names the
/// item's own body uses (an image, a draw.io diagram), marked. `more_hint`: the command that
/// lists them all (`page attachments --target t --page 12`).
pub fn show_section(
    listed: Result<(&[Listed], bool), &str>,
    referenced: &[String],
    more_hint: &str,
) -> (String, Value) {
    let (list, more) = match listed {
        Ok(x) => x,
        Err(why) => {
            return (
                format!("Attachments: could not be read ({why})"),
                json!({"unreadable": why}),
            )
        }
    };
    let is_ref = |a: &Listed| {
        referenced
            .iter()
            .any(|r| *r == a.name || format!("{r}.drawio") == a.name)
    };
    let count = if more {
        format!("more than {}", list.len())
    } else {
        list.len().to_string()
    };
    let mut text = format!("Attachments: {count}");
    let mut shown = Vec::new();
    for a in list.iter().take(SHOWN_MAX) {
        let line = format!(
            "- {} | {} | {}{}",
            a.name,
            a.media_type.as_deref().unwrap_or("?"),
            a.size.map_or("?".to_string(), |n| format!("{n} bytes")),
            if is_ref(a) { " | referenced" } else { "" }
        );
        text.push('\n');
        text.push_str(&line.replace(|c: char| c.is_control(), " "));
        shown.push(json!({
            "id": a.id, "name": a.name, "media_type": a.media_type, "size": a.size,
            "referenced": is_ref(a),
        }));
    }
    let left = list.len().saturating_sub(SHOWN_MAX);
    if left > 0 || more {
        let n = if more {
            "and more".to_string()
        } else {
            format!("{left} more")
        };
        text.push_str(&format!("\n{n}: {more_hint}"));
    }
    let v = json!({"count": list.len(), "more": more, "shown": shown});
    (text, v)
}

/// A refusal of an attachment larger than the cap, before or while it is read.
pub fn too_large(name: &str, size: Option<u64>, max: usize) -> WireError {
    WireError {
        status: StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
        message: format!(
            "attachment {name:?} is {}larger than the {max} bytes this sidecar returns (relay.sidecars.<name>.attachment_max)",
            size.map(|n| format!("{n} bytes, ")).unwrap_or_default()
        ),
    }
}

/// Whether a file of this media type and name is text, when it is valid UTF-8.
pub fn is_text_type(media_type: Option<&str>, name: &str) -> bool {
    let m = media_type
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let by_type = m.starts_with("text/")
        || m.ends_with("+xml")
        || m.ends_with("+json")
        || matches!(
            m.as_str(),
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/x-yaml"
                | "application/yaml"
                | "application/sql"
                | "application/x-sh"
                | "application/vnd.jgraph.mxfile"
        );
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    by_type
        || matches!(
            ext.as_str(),
            "txt"
                | "md"
                | "csv"
                | "tsv"
                | "json"
                | "xml"
                | "yaml"
                | "yml"
                | "log"
                | "drawio"
                | "mmd"
                | "mermaid"
                | "puml"
                | "svg"
        )
}

/// Whether a file is a draw.io diagram: its media type, its extension, or what it starts with.
pub fn is_drawio(media_type: Option<&str>, name: &str, text: &str) -> bool {
    let m = media_type.unwrap_or_default().to_ascii_lowercase();
    m.starts_with("application/vnd.jgraph.mxfile")
        || name.to_ascii_lowercase().ends_with(".drawio")
        || text
            .trim_start_matches('\u{feff}')
            .trim_start()
            .strip_prefix("<?xml")
            .map_or(text.trim_start(), |r| {
                r.split_once("?>").map_or("", |(_, x)| x).trim_start()
            })
            .starts_with("<mxfile")
}

/// What a fetched attachment returns, the item's data. `bytes` is the whole file, no larger than
/// `max` (the caller has held it to that). A draw.io file has its compressed diagrams expanded,
/// up to `max` characters in all; one that cannot be is returned as it is. Text goes as `text`
/// unless escaping it for JSON would make it larger than its base64 (a reply is bounded by the
/// base64 of `max`); else as `content_base64`.
pub fn content(id: &str, name: &str, media_type: Option<&str>, bytes: &[u8], max: usize) -> Value {
    let mut v = json!({
        "id": id,
        "name": name,
        "media_type": media_type,
        "size": bytes.len(),
    });
    let b64 = || base64::engine::general_purpose::STANDARD.encode(bytes);
    let text = is_text_type(media_type, name)
        .then(|| std::str::from_utf8(bytes).ok())
        .flatten();
    let Some(text) = text else {
        v["content_base64"] = json!(b64());
        return v;
    };
    let mut text = text.to_string();
    if is_drawio(media_type, name, &text) {
        match expand_drawio(&text, max) {
            Ok(Some(x)) => {
                text = x;
                v["drawio"] = json!("expanded");
            }
            Ok(None) => v["drawio"] = json!("plain"),
            Err(why) => v["drawio"] = json!(format!("not expanded: {why}")),
        }
    }
    let escaped = serde_json::to_string(&text).map_or(usize::MAX, |s| s.len());
    let limit = (max.div_ceil(3) * 4).max(bytes.len().div_ceil(3) * 4);
    if escaped > limit {
        v["content_base64"] = json!(base64::engine::general_purpose::STANDARD.encode(text));
    } else {
        v["text"] = json!(text);
    }
    v
}

/// A draw.io file with each compressed `<diagram>` (its content base64, raw deflate, then
/// percent-encoded XML, as draw.io writes it) replaced by the XML it holds. `None`: nothing in it
/// was compressed. An error: a diagram that does not decode, or more than `max` bytes expanded
/// in all.
pub fn expand_drawio(xml: &str, max: usize) -> Result<Option<String>, String> {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    let mut budget = max;
    let mut changed = false;
    while let Some(at) = find_tag(rest, "<diagram") {
        let Some(gt) = rest[at..].find('>') else {
            break;
        };
        let open_end = at + gt + 1;
        let empty = rest[..open_end].ends_with("/>");
        out.push_str(&rest[..open_end]);
        rest = &rest[open_end..];
        // `<diagram …/>` has nothing in it
        if empty {
            continue;
        }
        let Some(close) = rest.find("</diagram>") else {
            return Err("a <diagram> is not closed".into());
        };
        let inner = &rest[..close];
        let packed = inner.trim();
        if packed.is_empty() || packed.starts_with('<') {
            out.push_str(inner);
        } else {
            let x = inflate_diagram(packed, budget)?;
            budget -= x.len();
            out.push_str(&x);
            changed = true;
        }
        rest = &rest[close..];
    }
    out.push_str(rest);
    // the file with its diagrams expanded, whole, is held to the cap: it is what is returned
    if out.len() > max {
        return Err(TOO_LARGE.into());
    }
    Ok(changed.then_some(out))
}

/// Why a draw.io file is returned as it is, when expanded it would be larger than the cap
const TOO_LARGE: &str = "too large";

/// `<diagram` as a tag of its own, not the start of `<diagramX`.
fn find_tag(s: &str, tag: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = s[from..].find(tag) {
        let at = from + i;
        match s.as_bytes().get(at + tag.len()) {
            Some(b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') => return Some(at),
            _ => from = at + tag.len(),
        }
    }
    None
}

/// One compressed diagram, its XML, no more than `budget` bytes.
fn inflate_diagram(packed: &str, budget: usize) -> Result<String, String> {
    let clean: String = packed.chars().filter(|c| !c.is_whitespace()).collect();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(clean.as_bytes())
        .map_err(|e| format!("a diagram is not base64: {e}"))?;
    let mut inflated = Vec::new();
    flate2::read::DeflateDecoder::new(raw.as_slice())
        // percent-encoded, a byte of XML takes at most three
        .take(budget as u64 * 3 + 1)
        .read_to_end(&mut inflated)
        .map_err(|e| format!("a diagram does not inflate: {e}"))?;
    if inflated.len() > budget * 3 {
        return Err(TOO_LARGE.to_string());
    }
    let decoded = percent_decode(&inflated)?;
    if decoded.len() > budget {
        return Err(TOO_LARGE.to_string());
    }
    String::from_utf8(decoded).map_err(|_| "a diagram is not UTF-8".to_string())
}

/// `%XX` decoded, as JavaScript's `decodeURIComponent` (a `+` stays a `+`).
fn percent_decode(s: &[u8]) -> Result<Vec<u8>, String> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            let (Some(h), Some(l)) = (
                s.get(i + 1).copied().and_then(hex),
                s.get(i + 2).copied().and_then(hex),
            ) else {
                return Err("a diagram has a % that is not an escape".into());
            };
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A diagram compressed as draw.io does (raw deflate of `encodeURIComponent(xml)`, base64),
    /// made with Python's zlib and urllib, not with this module: `<mxGraphModel><root><mxCell
    /// id="0"/><mxCell id="2" value="Start &amp; end" vertex="1"/></root></mxGraphModel>`
    pub const PACKED: &str = include_str!("testdata/drawio-packed.txt");
    pub const UNPACKED: &str = r#"<mxGraphModel><root><mxCell id="0"/><mxCell id="2" value="Start &amp; end" vertex="1"/></root></mxGraphModel>"#;

    fn mxfile(inner: &str) -> String {
        format!(
            r#"<mxfile host="app.diagrams.net"><diagram id="d1" name="Page-1">{inner}</diagram><diagram id="d2" name="Empty"/></mxfile>"#
        )
    }

    #[test]
    fn a_compressed_diagram_is_expanded_and_a_plain_one_left_as_it_is() {
        let packed = mxfile(PACKED.trim());
        let x = expand_drawio(&packed, 1 << 20).unwrap().unwrap();
        assert_eq!(x, mxfile(UNPACKED), "{x}");
        let plain = mxfile(UNPACKED);
        assert_eq!(expand_drawio(&plain, 1 << 20).unwrap(), None);
        // the cap counts the whole file that comes out: at it, and one byte under it
        let n = mxfile(UNPACKED).len();
        assert!(expand_drawio(&packed, n).unwrap().is_some());
        let e = expand_drawio(&packed, n - 1).unwrap_err();
        assert_eq!(e, "too large");
        // what returns it: the file as it is, said not to be expanded
        let v = content("8", "Flow.drawio", None, packed.as_bytes(), n - 1);
        assert_eq!(v["drawio"], "not expanded: too large");
        assert_eq!(v["text"], packed);
        for bad in ["%%%not-base64", "aGVsbG8="] {
            assert!(expand_drawio(&mxfile(bad), 1 << 20).is_err(), "{bad}");
        }
        assert!(expand_drawio("<mxfile><diagram>abc", 100).is_err());
        assert_eq!(
            expand_drawio("<mxfile><diagrams/></mxfile>", 100).unwrap(),
            None
        );
    }

    #[test]
    fn a_fetched_file_is_text_base64_or_an_expanded_diagram() {
        let v = content("7", "notes.md", Some("text/markdown"), b"# a\r\nb\n", 100);
        assert_eq!(v["text"], "# a\r\nb\n");
        assert!(v.get("content_base64").is_none());
        assert_eq!(v["size"], 7);
        // a text type that is not UTF-8, and a binary type: base64
        let v = content("7", "a.txt", Some("text/plain"), &[0xff, 0xfe], 100);
        assert_eq!(v["content_base64"], "//4=");
        let v = content("7", "a.png", Some("image/png"), b"\x89PNG", 100);
        assert_eq!(v["content_base64"], "iVBORw==");
        assert!(v.get("text").is_none());
        // a draw.io file, by media type and no extension: expanded
        let d = mxfile(PACKED.trim());
        let v = content(
            "8",
            "Flow",
            Some("application/vnd.jgraph.mxfile"),
            d.as_bytes(),
            1 << 20,
        );
        assert_eq!(v["drawio"], "expanded");
        assert_eq!(v["text"], mxfile(UNPACKED));
        assert_eq!(v["size"], d.len());
        // one that is plain already, by its content
        let p = mxfile(UNPACKED);
        let v = content("8", "x.xml", Some("application/xml"), p.as_bytes(), 1 << 20);
        assert_eq!((&v["drawio"], &v["text"]), (&json!("plain"), &json!(p)));
        // one that does not decode: as it is, and why
        let broken = mxfile("!!!");
        let v = content("8", "b.drawio", None, broken.as_bytes(), 1 << 20);
        assert!(v["drawio"].as_str().unwrap().starts_with("not expanded"));
        assert_eq!(v["text"], broken);
        // text that escapes larger than its base64 goes as base64
        let quotes = "\u{1}".repeat(60);
        let v = content("9", "q.txt", Some("text/plain"), quotes.as_bytes(), 60);
        assert!(v.get("text").is_none() && v.get("content_base64").is_some());
    }

    /// The largest file the cap lets through, binary or text that escapes badly, fits in a
    /// sidecar's reply as the gateway reads it.
    #[test]
    fn the_largest_file_fits_in_a_reply() {
        let max = MAX_MAX as usize;
        for (name, media, bytes) in [
            ("a.bin", "application/octet-stream", vec![0xffu8; max]),
            ("q.txt", "text/plain", vec![b'"'; max]),
            ("c.txt", "text/plain", vec![1u8; max]),
        ] {
            let v = content("att1", name, Some(media), &bytes, max);
            let reply = crate::forge::command::CommandReply {
                message: Some("x".repeat(500)),
                items: Some(vec![crate::forge::target::ScopedItem {
                    scope: Some(crate::forge::target::ItemScope {
                        path: vec!["HB".into(); 50],
                        ..Default::default()
                    }),
                    data: v,
                }]),
                ..Default::default()
            };
            let n = serde_json::to_vec(&reply).unwrap().len();
            assert!(n <= REPLY_CAP, "{name}: {n} > {REPLY_CAP}");
        }
    }

    #[test]
    fn a_listing_line_is_one_line_with_the_name_last() {
        let a = Listed {
            id: "att1".into(),
            name: "a | b\nc.png".into(),
            media_type: Some("image/png".into()),
            size: Some(12),
            updated: Some("2026-12-01T00:00:00Z".into()),
            by: Some(("u1".into(), "Pi | per".into())),
            download: Some("/secret/path".into()),
        };
        let v = a.data();
        assert_eq!(
            v["line"],
            "att1 | image/png | 12 bytes | updated 2026-12-01T00:00:00Z by Pi / per (u1) | a | b c.png"
        );
        assert!(!v.to_string().contains("/secret/path"));
        let bare = Listed {
            id: "2".into(),
            name: "x".into(),
            ..Listed::default()
        };
        assert_eq!(bare.data()["line"], "2 | ? | ? | x");
    }

    #[test]
    fn an_attachment_is_found_among_the_item_s_own_only() {
        let l = |id: &str, name: &str| Listed {
            id: id.into(),
            name: name.into(),
            ..Listed::default()
        };
        let list = [l("1", "Flow.drawio"), l("2", "Flow.png"), l("3", "Plan")];
        let name = |n: &str| find(&list, &Pick::Name(n.into())).map(|a| a.id.as_str());
        assert_eq!(name("Flow"), Some("1"));
        assert_eq!(name("Flow.png"), Some("2"));
        assert_eq!(name("Plan"), Some("3"));
        assert_eq!(name("plan"), None);
        assert_eq!(find(&list, &Pick::Id("2".into())).unwrap().name, "Flow.png");
        assert!(find(&list, &Pick::Id("9".into())).is_none());
    }

    #[test]
    fn a_show_names_its_attachments_up_to_the_cap() {
        let l = |i: usize| Listed {
            id: i.to_string(),
            name: format!("f{i}.png"),
            media_type: Some("image/png".into()),
            size: Some(i as u64),
            ..Listed::default()
        };
        let hint = "page attachments --target t --page 12";
        let (t, v) = show_section(Ok((&[], false)), &[], hint);
        assert_eq!(t, "Attachments: 0");
        assert_eq!(v["count"], 0);
        let few: Vec<Listed> = (1..=3).map(l).collect();
        let (t, v) = show_section(Ok((&few, false)), &["f2.png".into()], hint);
        assert_eq!(
            t,
            "Attachments: 3\n- f1.png | image/png | 1 bytes\n- f2.png | image/png | 2 bytes | referenced\n- f3.png | image/png | 3 bytes"
        );
        assert_eq!(v["shown"][1]["referenced"], true);
        let many: Vec<Listed> = (1..=SHOWN_MAX + 2).map(l).collect();
        let (t, v) = show_section(Ok((&many, false)), &[], hint);
        assert!(t.starts_with("Attachments: 22\n"), "{t}");
        assert_eq!(t.lines().count(), 1 + SHOWN_MAX + 1, "{t}");
        assert!(
            t.ends_with("\n2 more: page attachments --target t --page 12"),
            "{t}"
        );
        assert_eq!(v["shown"].as_array().unwrap().len(), SHOWN_MAX);
        // a next page the list did not read
        let (t, _) = show_section(Ok((&few, true)), &[], hint);
        assert!(
            t.starts_with("Attachments: more than 3")
                && t.ends_with("and more: page attachments --target t --page 12"),
            "{t}"
        );
        let (t, v) = show_section(Err("403"), &[], hint);
        assert_eq!(t, "Attachments: could not be read (403)");
        assert_eq!(v["unreadable"], "403");
    }

    #[test]
    fn text_types_are_known_by_media_type_or_extension() {
        for (m, n) in [
            (Some("text/plain; charset=utf-8"), "a"),
            (Some("application/json"), "a"),
            (Some("image/svg+xml"), "a"),
            (None, "Flow.drawio"),
            (Some("application/octet-stream"), "graph.mmd"),
        ] {
            assert!(is_text_type(m, n), "{m:?} {n}");
        }
        for (m, n) in [
            (Some("image/png"), "a.png"),
            (None, "a"),
            (Some("application/pdf"), "a.pdf"),
        ] {
            assert!(!is_text_type(m, n), "{m:?} {n}");
        }
        assert!(is_drawio(
            None,
            "x",
            "\u{feff}<?xml version=\"1.0\"?>\n<mxfile>"
        ));
        assert!(!is_drawio(None, "x", "<svg/>"));
    }
}
