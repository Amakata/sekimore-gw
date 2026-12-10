//! #727: a long text cut into parts in the gateway, after it is masked.
//!
//! A built-in that shows a long text (a page, a text attachment) returns all of it, with
//! `slice` in the item: which field holds it, the part asked for (`offset`, `max`), and the
//! words of the reply. The gateway masks the whole text first (#715), then cuts the part, so a
//! secret across a cut is masked in both parts. Offsets count characters of the masked text,
//! which is the same for one version of the text, so parts join to the masked whole.
//!
//! With masking off it is the same path, and the reply is what the built-in made before.
//!
//! An outline (`outline: true`) is the headings with the offsets they start at. The built-in
//! knows which are headings (a `#` in a paragraph is not one; in storage XHTML a heading is an
//! `<h1>`) and gives each with its offset in the text it sent and its words; the gateway moves
//! each offset by what masking before it added or took away (a heading inside a masked span
//! starts where the mask does) and masks the words. Recomputing headings in the gateway would
//! need each kind's markup rules.

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::redact::{Counts, Redactor, PLACEHOLDER};

/// The most headings an outline lists at a time (#827: `--outline --offset` for the next), and
/// the characters of each it shows.
pub const OUTLINE_MAX: usize = 500;
pub const HEADING_MAX: usize = 200;

/// What a built-in puts in an item as `slice`. Read from built-ins only.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Slice {
    /// The item's field that holds the whole text (`text`, `storage`)
    pub key: String,
    /// The part asked for, in characters of the masked text, as the agent gave it; for an
    /// outline, where its headings start (#827)
    #[serde(default)]
    pub offset: Option<i64>,
    pub max: u64,
    /// What the text is, in the reply's words: `page 12`
    pub label: String,
    /// The same, as a noun for the size: `page`
    pub noun: String,
    /// After `--offset <end>` in the message: ` --storage`
    #[serde(default)]
    pub next: String,
    /// At the end of a part's message
    #[serde(default)]
    pub note: String,
    /// The headings only, not a part
    #[serde(default)]
    pub outline: bool,
    /// After `--offset <offset>` in an outline's message: ` --format text`
    #[serde(default)]
    pub outline_next: String,
    /// Each heading: where it starts and ends, in characters of the text sent (ascending), and
    /// its words. #827: all of them; the gateway lists [`OUTLINE_MAX`] at a time
    #[serde(default)]
    pub headings: Vec<Heading>,
    /// How many headings there are, when the built-in sent only the first
    #[serde(default)]
    pub heading_count: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Heading {
    pub offset: u64,
    /// Where it ends; absent: where its words would end
    #[serde(default)]
    pub end: Option<u64>,
    pub heading: String,
}

/// A text, masked or not, with each mask as (start, end) in characters of the original and the
/// start in characters of the masked text, and its rule.
struct Mapped {
    text: String,
    /// The text as sent, when anything was masked: a heading's words are compared with it
    orig: Option<String>,
    /// (original start, original end, masked start, rule)
    masks: Vec<(usize, usize, usize, usize, String)>,
}

fn mapped(text: String, redactor: Option<&Redactor>) -> Mapped {
    let Some(r) = redactor else {
        return Mapped {
            text,
            orig: None,
            masks: Vec::new(),
        };
    };
    let m = r.mask_mapped(&text);
    let ph = PLACEHOLDER.chars().count();
    let mut masks = Vec::with_capacity(m.spans.len());
    // byte offsets to characters, one pass over the original
    let mut chars = 0usize;
    let mut at = 0usize;
    let mut delta: isize = 0;
    for s in &m.spans {
        chars += text[at..s.start].chars().count();
        let start = chars;
        let len = text[s.start..s.end].chars().count();
        chars += len;
        at = s.end;
        let masked_start = (start as isize + delta) as usize;
        // a JSON value masked is the placeholder in quotes
        let with = ph + if s.quote { 2 } else { 0 };
        masks.push((
            start,
            start + len,
            masked_start,
            masked_start + with,
            s.rule.clone(),
        ));
        delta += with as isize - len as isize;
    }
    Mapped {
        text: m.text,
        orig: (!masks.is_empty()).then_some(text),
        masks,
    }
}

impl Mapped {
    /// Where character `o` of the original is in the masked text.
    fn place(&self, o: usize) -> usize {
        let mut delta: isize = 0;
        for &(s, e, ms, me, _) in &self.masks {
            if o < s {
                break;
            }
            if o < e {
                return ms;
            }
            delta = me as isize - e as isize;
        }
        (o as isize + delta) as usize
    }

    /// Where the end `e` (exclusive) of a range of the original is in the masked text: past the
    /// whole placeholder when it ends inside a mask.
    fn place_end(&self, e: usize) -> usize {
        for &(s, oe, _, me, _) in &self.masks {
            if s < e && e <= oe {
                return me;
            }
        }
        self.place(e)
    }

    /// Whether a mask covers any of characters `a..b` of the original.
    fn masked(&self, a: usize, b: usize) -> bool {
        self.masks
            .iter()
            .any(|&(s, e, _, _, _)| s < b.max(a + 1) && a < e)
    }

    /// `offset` moved off the middle of a placeholder, to its start, so a part never starts
    /// inside one.
    fn snap_start(&self, offset: usize) -> usize {
        for &(_, _, ms, me, _) in &self.masks {
            if ms < offset && offset < me {
                return ms;
            }
        }
        offset
    }

    /// The masks that show, whole or in part, in characters `a..b` of the masked text.
    fn count_in(&self, a: usize, b: usize, counts: &mut Counts) {
        for (_, _, ms, me, rule) in &self.masks {
            if *ms < b && a < *me {
                *counts.0.entry(rule.clone()).or_default() += 1;
            }
        }
    }

    /// `end` moved off the middle of a placeholder: back to its start, or on past its end when
    /// that would leave the part empty.
    fn snap(&self, offset: usize, end: usize) -> usize {
        for &(_, _, ms, me, _) in &self.masks {
            if ms < end && end < me {
                return if ms > offset { ms } else { me };
            }
        }
        end
    }
}

/// Characters `a..b` of `s`.
fn chars(s: &str, a: usize, b: usize) -> String {
    s.chars().skip(a).take(b.saturating_sub(a)).collect()
}

/// Why a slice was not done: the agent's offset, or a slice the built-in got wrong.
#[derive(Debug, PartialEq)]
pub enum Error {
    Agent(String),
    BuiltIn(String),
}

/// What [`apply`] did to an item: the field it cut (masked already, not to be masked again)
/// and the message for it.
#[derive(Debug, PartialEq)]
pub struct Done {
    pub key: String,
    pub message: Option<String>,
}

/// The item's `slice` done: the whole text masked (when `redactor`), then the part cut, or the
/// outline made; the masks the agent is shown are counted. `None`: the item has no slice.
/// `Err`: an offset past the end, for the agent, or a slice the gateway cannot read.
pub fn apply(
    data: &mut Value,
    redactor: Option<&Redactor>,
    counts: &mut Counts,
) -> Result<Option<Done>, Error> {
    let Some(obj) = data.as_object_mut() else {
        return Ok(None);
    };
    let Some(raw) = obj.remove("slice") else {
        return Ok(None);
    };
    let s: Slice = serde_json::from_value(raw)
        .map_err(|e| Error::BuiltIn(format!("the built-in's slice: {e}")))?;
    let message = cut(obj, &s, redactor, counts)?;
    Ok(Some(Done {
        key: s.key,
        message,
    }))
}

fn cut(
    obj: &mut Map<String, Value>,
    s: &Slice,
    redactor: Option<&Redactor>,
    counts: &mut Counts,
) -> Result<Option<String>, Error> {
    let whole = match obj.remove(&s.key) {
        Some(Value::String(t)) => t,
        _ => {
            return Err(Error::BuiltIn(format!(
                "the built-in's slice names {:?}, which is not a text",
                s.key
            )))
        }
    };
    let m = mapped(whole, redactor);
    let size = m.text.chars().count();
    obj.insert("size".into(), json!(size));
    if s.outline {
        return outline(obj, &m, s, size, redactor, counts).map(Some);
    }
    if s.max == 0 {
        return Err(Error::BuiltIn("the built-in's slice has max 0".into()));
    }
    let offset = match s.offset {
        None => 0,
        Some(n) if n >= 0 && n as usize <= size => m.snap_start(n as usize),
        Some(_) => {
            return Err(Error::Agent(format!(
                "--offset: 0 to {size}, the {}'s size in characters",
                s.noun
            )))
        }
    };
    let end = m.snap(
        offset,
        offset
            .saturating_add(usize::try_from(s.max).unwrap_or(usize::MAX))
            .min(size),
    );
    m.count_in(offset, end, counts);
    obj.insert(s.key.clone(), json!(chars(&m.text, offset, end)));
    obj.insert("offset".into(), json!(offset));
    let part = end < size || offset > 0;
    // #709: whether this reaches the end: true for the whole text and for the last part. `part`:
    // not the whole text, whichever part it is: never a body to send back on its own
    obj.insert("complete".into(), json!(end >= size));
    if !part {
        return Ok(None);
    }
    obj.insert("part".into(), json!(true));
    let mut msg = format!(
        "{} is {size} characters; this is {offset} to {end}",
        s.label
    );
    if end < size {
        msg.push_str(&format!("; the next part: --offset {end}{}", s.next));
    }
    msg.push_str(&s.note);
    Ok(Some(msg))
}

/// The outline: the headings from `--offset` (characters of the masked text; 0 when not given),
/// at most [`OUTLINE_MAX`] of them, and (#827) where the next ones start. Headings that a mask
/// puts at one offset are listed together, so the next offset is always further on.
fn outline(
    obj: &mut Map<String, Value>,
    m: &Mapped,
    s: &Slice,
    size: usize,
    redactor: Option<&Redactor>,
    counts: &mut Counts,
) -> Result<String, Error> {
    let from = match s.offset {
        None => 0,
        Some(n) if n >= 0 && n as usize <= size => n as usize,
        Some(_) => {
            return Err(Error::Agent(format!(
                "--offset: 0 to {size}, the {}'s size in characters",
                s.noun
            )))
        }
    };
    // where each heading starts in the masked text
    let placed: Vec<(usize, &Heading)> = s
        .headings
        .iter()
        .map(|h| (m.place(h.offset as usize), h))
        .filter(|(at, _)| *at >= from)
        .collect();
    let mut shown = placed.len().min(OUTLINE_MAX);
    while shown > 0 && shown < placed.len() && placed[shown].0 == placed[shown - 1].0 {
        shown += 1;
    }
    let next = placed.get(shown).map(|(at, _)| *at);
    let listed: Vec<Value> = placed[..shown]
        .iter()
        .map(|(at, h)| {
            let at = *at;
            let words: String = h.heading.chars().take(HEADING_MAX).collect();
            let start = h.offset as usize;
            let end = h
                .end
                .map_or(start + h.heading.chars().count(), |e| e as usize);
            // A heading a mask reaches into is what the masked text shows there: its own words
            // masked alone could show what only the text around it says is secret (a table
            // cell under `Password`, a line in a key block). Words that are the text itself
            // are taken from the masked text; words made from it (`### Title` for an `<h3>`)
            // become the placeholder.
            let words = if m.masked(start, end) {
                let orig = m.orig.as_deref().unwrap_or_default();
                let range: String = orig
                    .chars()
                    .skip(start)
                    .take(end.saturating_sub(start))
                    .take(HEADING_MAX)
                    .collect();
                let to = m.place_end(end);
                m.count_in(at, to, counts);
                if range == words {
                    chars(&m.text, at, to).chars().take(HEADING_MAX).collect()
                } else {
                    PLACEHOLDER.to_string()
                }
            } else {
                match redactor {
                    Some(r) => r.mask(&words, counts),
                    None => words,
                }
            };
            json!({"offset": at, "heading": words})
        })
        .collect();
    let total = s
        .heading_count
        .map_or(s.headings.len(), |n| n as usize)
        .max(s.headings.len());
    let mut message = format!(
        "{} is {size} characters, {total} headings; show a part from one with --offset <offset>{}",
        s.label, s.outline_next
    );
    if from > 0 {
        message.push_str(&format!("; {} from offset {from} are listed", listed.len()));
    }
    match next {
        Some(n) => message.push_str(&format!(
            "; the next headings: --outline --offset {n}{}",
            s.outline_next
        )),
        // a built-in that sent only the first of them
        None if s.headings.len() < total => message.push_str(&format!(
            "; the first {} are listed: show the rest a part at a time",
            s.headings.len()
        )),
        None => {}
    }
    obj.insert("outline".into(), Value::Array(listed));
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slice(text: &str, offset: Option<i64>, max: u64) -> Value {
        json!({"id": "1", "text": text, "slice": {
            "key": "text", "offset": offset, "max": max, "label": "page 1", "noun": "page",
            "next": " (--outline for its headings)"
        }})
    }

    fn on() -> Redactor {
        Redactor::always(None, None).unwrap()
    }

    /// Parts of `text` `max` characters long, each as the agent gets it.
    fn parts(text: &str, max: u64, r: Option<&Redactor>) -> Vec<Value> {
        let mut out = Vec::new();
        let mut offset = 0;
        loop {
            let mut v = slice(text, Some(offset), max);
            apply(&mut v, r, &mut Counts::default()).unwrap();
            let size = v["size"].as_u64().unwrap();
            offset += v["text"].as_str().unwrap().chars().count() as i64;
            out.push(v);
            if offset as u64 >= size {
                return out;
            }
        }
    }

    #[test]
    fn off_is_the_cut_the_built_in_made() {
        let text = "héllo world, and more";
        let mut v = slice(text, Some(3), 5);
        let m = apply(&mut v, None, &mut Counts::default())
            .unwrap()
            .unwrap()
            .message;
        assert_eq!(
            v,
            json!({"id": "1", "text": "lo wo", "size": 21, "offset": 3, "complete": false, "part": true})
        );
        assert_eq!(
            m.unwrap(),
            "page 1 is 21 characters; this is 3 to 8; the next part: --offset 8 (--outline for its headings)"
        );
        // whole: no part, no message
        let mut v = slice(text, None, 100);
        assert_eq!(
            apply(&mut v, None, &mut Counts::default()).unwrap(),
            Some(Done {
                key: "text".into(),
                message: None
            })
        );
        assert_eq!(
            v,
            json!({"id": "1", "text": text, "size": 21, "offset": 0, "complete": true})
        );
        // past the end
        let mut v = slice(text, Some(-1), 5);
        assert!(apply(&mut v, None, &mut Counts::default()).is_err());
        let mut v = slice(text, Some(22), 5);
        assert_eq!(
            apply(&mut v, None, &mut Counts::default()).unwrap_err(),
            Error::Agent("--offset: 0 to 21, the page's size in characters".into())
        );
    }

    #[test]
    fn a_secret_across_a_cut_is_masked_in_both_parts_and_parts_join() {
        let key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----";
        let gh = format!("ghp_{}", "a1B2".repeat(9));
        let text =
            format!("intro text here\npassword: Hunter22x\nthe token {gh} ends\n{key}\nlast line");
        let r = on();
        let whole = r.mask(&text, &mut Counts::default());
        for max in [5u64, 7, 13, 20, 33, 50] {
            let ps = parts(&text, max, Some(&r));
            let joined: String = ps.iter().map(|p| p["text"].as_str().unwrap()).collect();
            assert_eq!(joined, whole, "max {max}");
            for p in &ps {
                let t = p["text"].as_str().unwrap();
                for s in ["Hunter22x", "Hunter", "22x", "MIIEvQ", "a1B2a1B2", &gh[..8]] {
                    assert!(!t.contains(s), "max {max}: {s} in {t:?}");
                }
                assert_eq!(p["size"], whole.chars().count());
            }
            // a placeholder is never cut, unless a part is shorter than it
            if max as usize >= PLACEHOLDER.chars().count() {
                for p in &ps {
                    let t = p["text"].as_str().unwrap();
                    assert_eq!(
                        t.matches('[').count(),
                        t.matches(']').count(),
                        "max {max}: {t:?}"
                    );
                }
            }
        }
    }

    /// #827: an outline lists [`OUTLINE_MAX`] headings at a time from `--offset`, and the
    /// message names the offset the next ones start at, to the last: none, exactly one call's,
    /// more, a last call that is full; past the end is the agent's error.
    #[test]
    fn an_outline_goes_on_from_an_offset_to_the_last_heading() {
        for n in [0usize, OUTLINE_MAX, OUTLINE_MAX + 1, 2 * OUTLINE_MAX, 1234] {
            let text: String = (0..n).map(|i| format!("# H{i:04}\n")).collect();
            let heads: Vec<Value> = (0..n)
                .map(|i| json!({"offset": i * 8, "heading": format!("# H{i:04}")}))
                .collect();
            let mut offset: Option<usize> = None;
            let mut all: Vec<String> = Vec::new();
            let mut calls = 0;
            loop {
                calls += 1;
                let mut v = json!({"text": text, "slice": {"key": "text", "max": 10,
                    "label": "page 1", "noun": "page", "outline": true, "offset": offset,
                    "headings": heads}});
                let msg = apply(&mut v, None, &mut Counts::default())
                    .unwrap()
                    .unwrap()
                    .message
                    .unwrap();
                let listed = v["outline"].as_array().unwrap();
                assert!(listed.len() <= OUTLINE_MAX, "{n}");
                all.extend(listed.iter().map(|h| h["heading"].as_str().unwrap().into()));
                assert!(msg.contains(&format!("{n} headings")), "{msg}");
                match msg.split("the next headings: --outline --offset ").nth(1) {
                    Some(at) => offset = Some(at.parse().unwrap()),
                    None => break,
                }
            }
            let want: Vec<String> = (0..n).map(|i| format!("# H{i:04}")).collect();
            assert_eq!(all, want, "{n}");
            assert_eq!(calls, n.div_ceil(OUTLINE_MAX).max(1), "{n}");
        }
        // past the end
        let mut v = json!({"text": "# A", "slice": {"key": "text", "max": 10, "label": "page 1",
            "noun": "page", "outline": true, "offset": 4, "headings": []}});
        assert!(matches!(
            apply(&mut v, None, &mut Counts::default()),
            Err(Error::Agent(_))
        ));
    }

    #[test]
    fn the_outline_points_at_headings_in_the_masked_text() {
        let text = "# One\npassword: Hunter22x and AKIAIOSFODNN7EXAMPLE\n# Two\ntext\n# Three";
        let two = text.find("# Two").unwrap() as u64;
        let three = text.find("# Three").unwrap() as u64;
        let heads = json!([
            {"offset": 0, "heading": "# One"},
            {"offset": two, "heading": "# Two"},
            {"offset": three, "heading": "# Three"}
        ]);
        let mut v = json!({"text": text, "slice": {
            "key": "text", "max": 10, "label": "page 1", "noun": "page", "outline": true,
            "headings": heads
        }});
        let mut c = Counts::default();
        let r = on();
        let msg = apply(&mut v, Some(&r), &mut c)
            .unwrap()
            .unwrap()
            .message
            .unwrap();
        let masked = r.mask(text, &mut Counts::default());
        let outline = v["outline"].as_array().unwrap();
        assert_eq!(outline.len(), 3);
        for o in outline {
            let at = o["offset"].as_u64().unwrap() as usize;
            let line: String = masked.chars().skip(at).take_while(|c| *c != '\n').collect();
            assert_eq!(o["heading"], line);
            assert!(line.starts_with("# "), "{line}");
        }
        assert_eq!(outline[1]["heading"], "# Two");
        assert!(v.get("text").is_none());
        assert_eq!(v["size"], masked.chars().count());
        assert!(msg.starts_with("page 1 is "), "{msg}");
        assert!(msg.contains("3 headings"));
        // a heading's words are masked too
        let mut v = json!({"text": "# token ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2\nx", "slice": {
            "key": "text", "max": 10, "label": "page 1", "noun": "page", "outline": true,
            "outline_next": " --format text",
            "headings": [{"offset": 0, "heading": "# token ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2"}]
        }});
        let msg = apply(&mut v, Some(&r), &mut Counts::default())
            .unwrap()
            .unwrap()
            .message
            .unwrap();
        assert_eq!(v["outline"][0]["heading"], format!("# token {PLACEHOLDER}"));
        assert!(msg.ends_with("--offset <offset> --format text"), "{msg}");
        // off: the offsets as sent
        let mut v = json!({"text": text, "slice": {
            "key": "text", "max": 10, "label": "page 1", "noun": "page", "outline": true,
            "headings": heads
        }});
        apply(&mut v, None, &mut Counts::default()).unwrap();
        assert_eq!(v["outline"][1], json!({"offset": two, "heading": "# Two"}));
    }

    /// A heading's words in the outline are what the masked text shows at its offset: a heading
    /// whose secret only the text around it reveals is masked as the body is.
    #[test]
    fn an_outline_heading_is_what_the_masked_text_shows_there() {
        let r = on();
        // lines: a heading that is a key/value pair, one inside a key block, a plain one
        let text = "# Password: Hunter22x\n-----BEGIN PRIVATE KEY-----\n# MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n# Plain\nx";
        let heads: Vec<Value> = ["# Password", "# MIIEvQ", "# Plain"]
            .iter()
            .map(|h| {
                let at = text.find(h).unwrap();
                let end = at + text[at..].find('\n').unwrap();
                json!({"offset": at, "end": end, "heading": &text[at..end]})
            })
            .collect();
        let mut v = json!({"text": text, "slice": {"key": "text", "max": 10, "label": "p",
            "noun": "p", "outline": true, "headings": heads}});
        apply(&mut v, Some(&r), &mut Counts::default()).unwrap();
        let masked = r.mask(text, &mut Counts::default());
        for o in v["outline"].as_array().unwrap() {
            let at = o["offset"].as_u64().unwrap() as usize;
            let h = o["heading"].as_str().unwrap();
            let shown: String = masked.chars().skip(at).take(h.chars().count()).collect();
            assert_eq!(h, shown, "{o}");
            assert!(!h.contains("Hunter22x") && !h.contains("MIIEvQ"), "{o}");
        }
        assert_eq!(v["outline"][1]["heading"], PLACEHOLDER);
        assert_eq!(v["outline"][2]["heading"], "# Plain");
        // words made from the text (a storage `<h3>` in a cell under `Password`): the placeholder
        let raw = "<table><tr><th>Password</th><td><h3>Hunter22x</h3></td></tr></table><h2>Ok</h2>";
        let h3 = raw.find("<h3>").unwrap();
        let h2 = raw.find("<h2>").unwrap();
        let mut v = json!({"storage": raw, "slice": {"key": "storage", "max": 10, "label": "p",
            "noun": "p", "outline": true, "heading_count": 600, "headings": [
                {"offset": h3, "end": h3 + "<h3>Hunter22x</h3>".len(), "heading": "### Hunter22x"},
                {"offset": h2, "end": raw.len(), "heading": "## Ok"}]}});
        let msg = apply(&mut v, Some(&r), &mut Counts::default())
            .unwrap()
            .unwrap()
            .message
            .unwrap();
        assert_eq!(v["outline"][0]["heading"], PLACEHOLDER);
        assert_eq!(v["outline"][1]["heading"], "## Ok");
        // the count the built-in gave, and that only the first are listed
        assert!(
            msg.contains("600 headings") && msg.contains("the first 2 are listed"),
            "{msg}"
        );
    }

    /// A part never starts or ends inside a placeholder; a slice of max 0 is the built-in's error.
    #[test]
    fn a_part_starts_and_ends_off_a_placeholder() {
        let r = on();
        let text = "ab password: Hunter22x cd";
        let masked = r.mask(text, &mut Counts::default());
        let ph_at = masked.find(PLACEHOLDER).unwrap();
        let mut v = slice(text, Some(ph_at as i64 + 3), 5);
        apply(&mut v, Some(&r), &mut Counts::default()).unwrap();
        assert_eq!(v["offset"], ph_at);
        assert_eq!(v["text"], PLACEHOLDER);
        let mut v = slice(text, Some(0), 0);
        assert!(matches!(
            apply(&mut v, None, &mut Counts::default()),
            Err(Error::BuiltIn(_))
        ));
        let mut v = slice(text, Some(0), u64::MAX);
        apply(&mut v, None, &mut Counts::default()).unwrap();
        assert_eq!(v["text"], text);
    }

    #[test]
    fn a_bad_slice_is_an_error() {
        let mut v =
            json!({"text": 3, "slice": {"key": "text", "max": 1, "label": "x", "noun": "x"}});
        assert!(apply(&mut v, None, &mut Counts::default()).is_err());
        let mut v = json!({"text": "x", "slice": {"key": "text", "max": 1, "label": "x", "noun": "x", "extra": 1}});
        assert!(apply(&mut v, None, &mut Counts::default()).is_err());
    }
}
