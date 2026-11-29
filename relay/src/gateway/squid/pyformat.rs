//! `str.format(**kwargs)` with string values only, as `ProxyManager.generate_config` fills the
//! Squid template: the same output and the same exceptions, with Python's messages (the caller logs
//! them as `Failed to generate Squid config: {e}`).
//!
//! The parser follows CPython's `Objects/stringlib/unicode_format.h` (`MarkupIterator_next`,
//! `parse_field`, `FieldNameIterator`) and `Python/formatter_unicode.c` for a `str` value's format
//! spec. Not reproduced: an attribute that exists on `str` (`{PROXY_PORT.upper}` formats a bound
//! method's repr, with an address in it); every attribute is an `AttributeError` here.

/// The exception `str.format` raised: its type and `str(e)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatError {
    pub kind: &'static str,
    pub message: String,
}

fn value_error(message: impl Into<String>) -> FormatError {
    FormatError {
        kind: "ValueError",
        message: message.into(),
    }
}

/// Positional fields: Python has none to give, so every index is out of range.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Numbering {
    Unset,
    Auto(usize),
    Manual,
}

struct Formatter<'a> {
    kwargs: &'a [(&'a str, &'a str)],
    numbering: Numbering,
}

/// `template.format(**kwargs)`.
pub fn format(template: &str, kwargs: &[(&str, &str)]) -> Result<String, FormatError> {
    let mut f = Formatter {
        kwargs,
        numbering: Numbering::Unset,
    };
    let chars: Vec<char> = template.chars().collect();
    f.vformat(&chars, 2)
}

impl Formatter<'_> {
    fn vformat(&mut self, s: &[char], depth: u32) -> Result<String, FormatError> {
        if depth == 0 {
            return Err(value_error("Max string recursion exceeded"));
        }
        let mut out = String::new();
        let mut pos = 0;
        let end = s.len();
        while pos < end {
            // the literal text up to the first brace
            let start = pos;
            let mut c = '\0';
            let mut markup_follows = false;
            while pos < end {
                c = s.get(pos).copied().unwrap_or('\0');
                pos += 1;
                if c == '{' || c == '}' {
                    markup_follows = true;
                    break;
                }
            }
            let at_end = pos >= end;
            let mut len = pos - start;
            let next = s.get(pos).copied();
            if c == '}' && (at_end || next != Some(c)) {
                return Err(value_error("Single '}' encountered in format string"));
            }
            if at_end && c == '{' {
                return Err(value_error("Single '{' encountered in format string"));
            }
            if !at_end {
                if next == Some(c) {
                    // a doubled brace: the literal keeps one of them
                    pos += 1;
                    markup_follows = false;
                } else {
                    len -= 1;
                }
            }
            out.extend(s.get(start..start + len).unwrap_or_default());
            if !markup_follows {
                continue;
            }
            let field = parse_field(s, &mut pos)?;
            out.push_str(&self.render(&field, depth)?);
        }
        Ok(out)
    }

    fn render(&mut self, field: &Field, depth: u32) -> Result<String, FormatError> {
        let value = self.field_value(&field.name)?;
        let converted = match field.conversion {
            None | Some('s') => value,
            Some('r') => repr(&value),
            Some('a') => ascii(&repr(&value)),
            Some(c) => {
                return Err(value_error(if (' '..='~').contains(&c) {
                    format!("Unknown conversion specifier {c}")
                } else {
                    format!("Unknown conversion specifier \\x{:x}", c as u32)
                }))
            }
        };
        let spec = if field.spec_needs_expanding {
            self.vformat(&field.spec, depth - 1)?
        } else {
            field.spec.iter().collect()
        };
        format_str(&converted, &spec)
    }

    fn field_value(&mut self, name: &[char]) -> Result<String, FormatError> {
        // the first part: up to '.' or '['
        let first_end = name
            .iter()
            .position(|c| *c == '.' || *c == '[')
            .unwrap_or(name.len());
        let first: String = name.get(..first_end).unwrap_or_default().iter().collect();
        let rest = name.get(first_end..).unwrap_or_default();
        // A positional field always fails (there are no positional arguments), so the first one
        // ends the formatting; the numbering rules are kept for the order of the checks.
        let value = if first.is_empty() {
            let index = match self.numbering {
                Numbering::Manual => return Err(value_error(
                    "cannot switch from manual field specification to automatic field numbering",
                )),
                Numbering::Unset => 0,
                Numbering::Auto(n) => n,
            };
            self.numbering = Numbering::Auto(index + 1);
            return Err(index_error(index));
        } else if let Some(index) = integer(&first)? {
            if let Numbering::Auto(_) = self.numbering {
                return Err(value_error(
                    "cannot switch from automatic field numbering to manual field specification",
                ));
            }
            self.numbering = Numbering::Manual;
            return Err(index_error(index));
        } else {
            match self.kwargs.iter().find(|(k, _)| *k == first) {
                Some((_, v)) => v.to_string(),
                None => {
                    return Err(FormatError {
                        kind: "KeyError",
                        message: repr(&first),
                    })
                }
            }
        };
        walk(value, rest)
    }
}

fn index_error(index: usize) -> FormatError {
    FormatError {
        kind: "IndexError",
        message: format!("Replacement index {index} out of range for positional args tuple"),
    }
}

/// The `.attr` and `[index]` parts after the first name, applied to a `str`.
fn walk(mut value: String, rest: &[char]) -> Result<String, FormatError> {
    let mut i = 0;
    while i < rest.len() {
        match rest.get(i) {
            Some('.') => {
                i += 1;
                let start = i;
                while i < rest.len() && !matches!(rest.get(i), Some('.') | Some('[')) {
                    i += 1;
                }
                let attr: String = rest.get(start..i).unwrap_or_default().iter().collect();
                if attr.is_empty() {
                    return Err(value_error("Empty attribute in format string"));
                }
                return Err(FormatError {
                    kind: "AttributeError",
                    message: format!("'str' object has no attribute {}", repr(&attr)),
                });
            }
            Some('[') => {
                i += 1;
                let start = i;
                while i < rest.len() && rest.get(i) != Some(&']') {
                    i += 1;
                }
                if i >= rest.len() {
                    return Err(value_error("Missing ']' in format string"));
                }
                let key: String = rest.get(start..i).unwrap_or_default().iter().collect();
                i += 1;
                if key.is_empty() {
                    return Err(value_error("Empty attribute in format string"));
                }
                if !matches!(rest.get(i), None | Some('.') | Some('[')) {
                    return Err(value_error(
                        "Only '.' or '[' may follow ']' in format field specifier",
                    ));
                }
                value = match integer(&key)? {
                    Some(n) => match value.chars().nth(n) {
                        Some(c) => c.to_string(),
                        None => {
                            return Err(FormatError {
                                kind: "IndexError",
                                message: "string index out of range".into(),
                            })
                        }
                    },
                    None => {
                        return Err(FormatError {
                            kind: "TypeError",
                            message: "string indices must be integers, not 'str'".into(),
                        })
                    }
                };
            }
            _ => {
                return Err(value_error(
                    "Only '.' or '[' may follow ']' in format field specifier",
                ))
            }
        }
    }
    Ok(value)
}

/// `get_integer`: all ASCII digits is an index; too many of them is an error.
fn integer(s: &str) -> Result<Option<usize>, FormatError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let mut n: usize = 0;
    for b in s.bytes() {
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(usize::from(b - b'0')))
            .filter(|n| *n <= isize::MAX as usize)
            .ok_or_else(|| value_error("Too many decimal digits in format string"))?;
    }
    Ok(Some(n))
}

struct Field {
    name: Vec<char>,
    conversion: Option<char>,
    spec: Vec<char>,
    spec_needs_expanding: bool,
}

/// `parse_field`: `pos` is just past the opening brace.
fn parse_field(s: &[char], pos: &mut usize) -> Result<Field, FormatError> {
    let end = s.len();
    let name_start = *pos;
    let mut c = '\0';
    while *pos < end {
        c = s.get(*pos).copied().unwrap_or('\0');
        *pos += 1;
        match c {
            '{' => return Err(value_error("unexpected '{' in field name")),
            '[' => {
                while *pos < end && s.get(*pos) != Some(&']') {
                    *pos += 1;
                }
                continue;
            }
            '}' | ':' | '!' => break,
            _ => continue,
        }
    }
    let name = s
        .get(name_start..pos.saturating_sub(1).max(name_start))
        .unwrap_or_default()
        .to_vec();
    let mut field = Field {
        name,
        conversion: None,
        spec: Vec::new(),
        spec_needs_expanding: false,
    };
    if c == '!' || c == ':' {
        if c == '!' {
            if *pos >= end {
                return Err(value_error(
                    "end of string while looking for conversion specifier",
                ));
            }
            field.conversion = s.get(*pos).copied();
            *pos += 1;
            if *pos < end {
                let c = s.get(*pos).copied().unwrap_or('\0');
                *pos += 1;
                if c == '}' {
                    return Ok(field);
                }
                if c != ':' {
                    return Err(value_error("expected ':' after conversion specifier"));
                }
            }
        }
        let spec_start = *pos;
        let mut count = 1;
        while *pos < end {
            let c = s.get(*pos).copied().unwrap_or('\0');
            *pos += 1;
            match c {
                '{' => {
                    field.spec_needs_expanding = true;
                    count += 1;
                }
                '}' => {
                    count -= 1;
                    if count == 0 {
                        field.spec = s.get(spec_start..*pos - 1).unwrap_or_default().to_vec();
                        return Ok(field);
                    }
                }
                _ => {}
            }
        }
        return Err(value_error("unmatched '{' in format spec"));
    }
    if c != '}' {
        return Err(value_error("expected '}' before end of string"));
    }
    Ok(field)
}

/// `format(value, spec)` for a `str` value.
fn format_str(value: &str, spec: &str) -> Result<String, FormatError> {
    if spec.is_empty() {
        return Ok(value.to_string());
    }
    let s: Vec<char> = spec.chars().collect();
    let mut pos = 0;
    let is_align = |c: Option<&char>| matches!(c, Some('<' | '>' | '=' | '^'));
    let mut fill = ' ';
    let mut fill_specified = false;
    let mut align = '<';
    if s.len() >= 2 && is_align(s.get(1)) {
        fill = s.first().copied().unwrap_or(' ');
        fill_specified = true;
        align = s.get(1).copied().unwrap_or('<');
        pos = 2;
    } else if is_align(s.first()) {
        align = s.first().copied().unwrap_or('<');
        pos = 1;
    }
    let mut sign = false;
    if matches!(s.get(pos), Some('+' | '-' | ' ')) {
        sign = true;
        pos += 1;
    }
    let mut no_neg_zero = false;
    if s.get(pos) == Some(&'z') {
        no_neg_zero = true;
        pos += 1;
    }
    let mut alternate = false;
    if s.get(pos) == Some(&'#') {
        alternate = true;
        pos += 1;
    }
    if !fill_specified && s.get(pos) == Some(&'0') {
        fill = '0';
        pos += 1;
    }
    let (width, used) = digits(&s, pos)?;
    pos += used;
    let mut grouping = None;
    if let Some(g @ (',' | '_')) = s.get(pos) {
        grouping = Some(*g);
        pos += 1;
    }
    if let Some(g @ (',' | '_')) = s.get(pos) {
        if grouping.is_some() {
            return Err(value_error("Cannot specify both ',' and '_'."));
        }
        grouping = Some(*g);
        pos += 1;
    }
    let mut precision = None;
    if s.get(pos) == Some(&'.') {
        pos += 1;
        let (p, used) = digits(&s, pos)?;
        if used == 0 {
            return Err(value_error("Format specifier missing precision"));
        }
        precision = p;
        pos += used;
    }
    let rest = s.get(pos..).unwrap_or_default();
    if rest.len() > 1 {
        let spec: String = s.iter().collect();
        return Err(value_error(format!(
            "Invalid format specifier '{spec}' for object of type 'str'"
        )));
    }
    if let Some(t) = rest.first() {
        if *t != 's' {
            return Err(value_error(format!(
                "Unknown format code '{t}' for object of type 'str'"
            )));
        }
    }
    if sign {
        return Err(value_error("Sign not allowed in string format specifier"));
    }
    if no_neg_zero {
        return Err(value_error(
            "Negative zero coercion (z) not allowed in string format specifier",
        ));
    }
    if alternate {
        return Err(value_error(
            "Alternate form (#) not allowed in string format specifier",
        ));
    }
    if align == '=' {
        return Err(value_error(
            "'=' alignment not allowed in string format specifier",
        ));
    }
    if let Some(g) = grouping {
        return Err(value_error(format!("Cannot specify '{g}' with 's'.")));
    }
    let mut chars: Vec<char> = value.chars().collect();
    if let Some(p) = precision {
        chars.truncate(p);
    }
    let width = width.unwrap_or(0);
    // Python would try to allocate it and raise MemoryError, whose message is empty
    if width > 1 << 28 {
        return Err(FormatError {
            kind: "MemoryError",
            message: String::new(),
        });
    }
    let pad = width.saturating_sub(chars.len());
    let (left, right) = match align {
        '>' => (pad, 0),
        '^' => (pad / 2, pad - pad / 2),
        _ => (0, pad),
    };
    let mut out = String::new();
    out.extend(std::iter::repeat_n(fill, left));
    out.extend(chars);
    out.extend(std::iter::repeat_n(fill, right));
    Ok(out)
}

/// A run of ASCII digits at `pos`: its value (None when there are none) and its length.
fn digits(s: &[char], pos: usize) -> Result<(Option<usize>, usize), FormatError> {
    let run: String = s
        .get(pos..)
        .unwrap_or_default()
        .iter()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if run.is_empty() {
        return Ok((None, 0));
    }
    Ok((integer(&run)?, run.len()))
}

/// Characters `str.isprintable()` says are not, among the ones a template could plausibly hold:
/// the C0 and C1 controls, and the separators and format characters below. Python's full rule
/// is the Unicode categories Cc, Cf, Cs, Co, Cn, Zl, Zp and Zs (except the space).
fn printable(c: char) -> bool {
    !matches!(c,
        '\0'..='\x1f' | '\x7f'..='\u{a0}' | '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}'
        | '\u{6dd}' | '\u{70f}' | '\u{1680}' | '\u{180e}' | '\u{2000}'..='\u{200f}'
        | '\u{2028}'..='\u{202f}' | '\u{205f}'..='\u{2064}' | '\u{2066}'..='\u{206f}'
        | '\u{3000}' | '\u{e000}'..='\u{f8ff}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        | '\u{e0000}'..='\u{10ffff}')
}

/// `repr(s)` for a `str`.
pub fn repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if printable(c) => out.push(c),
            c => out.push_str(&escape(c)),
        }
    }
    out.push(quote);
    out
}

fn escape(c: char) -> String {
    let n = c as u32;
    if n < 0x100 {
        format!("\\x{n:02x}")
    } else if n < 0x10000 {
        format!("\\u{n:04x}")
    } else {
        format!("\\U{n:08x}")
    }
}

/// `ascii()` of a repr: every non-ASCII character escaped.
fn ascii(r: &str) -> String {
    r.chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_string()
            } else {
                escape(c)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// What Python 3.14 answers, for `t.format(X="ab'c", W="6", Y="1", Z="2")`.
    #[test]
    fn as_python_formats_and_refuses() {
        let kw = [("X", "ab'c"), ("W", "6"), ("Y", "1"), ("Z", "2")];
        type Want = Result<&'static str, (&'static str, &'static str)>;
        let cases: &[(&str, Want)] = &[
            ("{X!r", Err(("ValueError", "unmatched '{' in format spec"))),
            (
                "{X!",
                Err((
                    "ValueError",
                    "end of string while looking for conversion specifier",
                )),
            ),
            (
                "{X!rx}",
                Err(("ValueError", "expected ':' after conversion specifier")),
            ),
            ("{X:", Err(("ValueError", "unmatched '{' in format spec"))),
            (
                "{X",
                Err(("ValueError", "expected '}' before end of string")),
            ),
            (
                "{",
                Err(("ValueError", "Single '{' encountered in format string")),
            ),
            (
                "}",
                Err(("ValueError", "Single '}' encountered in format string")),
            ),
            (
                "a}b",
                Err(("ValueError", "Single '}' encountered in format string")),
            ),
            ("{{}}", Ok("{}")),
            (
                "{X.}",
                Err(("ValueError", "Empty attribute in format string")),
            ),
            (
                "{X[}",
                Err(("ValueError", "expected '}' before end of string")),
            ),
            (
                "{X[0]x}",
                Err((
                    "ValueError",
                    "Only '.' or '[' may follow ']' in format field specifier",
                )),
            ),
            (
                "{}",
                Err((
                    "IndexError",
                    "Replacement index 0 out of range for positional args tuple",
                )),
            ),
            (
                "{0}",
                Err((
                    "IndexError",
                    "Replacement index 0 out of range for positional args tuple",
                )),
            ),
            (
                "{X!z}",
                Err(("ValueError", "Unknown conversion specifier z")),
            ),
            (
                "{X:+}",
                Err(("ValueError", "Sign not allowed in string format specifier")),
            ),
            (
                "{X:z}",
                Err((
                    "ValueError",
                    "Negative zero coercion (z) not allowed in string format specifier",
                )),
            ),
            (
                "{X:#}",
                Err((
                    "ValueError",
                    "Alternate form (#) not allowed in string format specifier",
                )),
            ),
            (
                "{X:=5}",
                Err((
                    "ValueError",
                    "'=' alignment not allowed in string format specifier",
                )),
            ),
            ("{X:,}", Err(("ValueError", "Cannot specify ',' with 's'."))),
            ("{X:_}", Err(("ValueError", "Cannot specify '_' with 's'."))),
            (
                "{X:.}",
                Err(("ValueError", "Format specifier missing precision")),
            ),
            (
                "{X:d}",
                Err((
                    "ValueError",
                    "Unknown format code 'd' for object of type 'str'",
                )),
            ),
            (
                "{X:ss}",
                Err((
                    "ValueError",
                    "Invalid format specifier 'ss' for object of type 'str'",
                )),
            ),
            ("{X:.2}", Ok("ab")),
            ("{X:*^9}", Ok("**ab'c***")),
            ("{X:09}", Ok("ab'c00000")),
            ("{X:>{W}}", Ok("  ab'c")),
            (
                "{X:{{}}}",
                Err((
                    "ValueError",
                    "Invalid format specifier '{}' for object of type 'str'",
                )),
            ),
            ("{X[0]}", Ok("a")),
            ("{X[9]}", Err(("IndexError", "string index out of range"))),
            (
                "{X[a]}",
                Err(("TypeError", "string indices must be integers, not 'str'")),
            ),
            (
                "{X[-1]}",
                Err(("TypeError", "string indices must be integers, not 'str'")),
            ),
            (
                "{X.nope}",
                Err(("AttributeError", "'str' object has no attribute 'nope'")),
            ),
            (
                "{X:{Y:{Z}}}",
                Err(("ValueError", "Max string recursion exceeded")),
            ),
            ("{X!a}", Ok("\"ab'c\"")),
            ("{X!r}", Ok("\"ab'c\"")),
            ("{Q}", Err(("KeyError", "'Q'"))),
            (
                "{X:99999999999999999999}",
                Err(("ValueError", "Too many decimal digits in format string")),
            ),
            (
                "{X:.99999999999999999999}",
                Err(("ValueError", "Too many decimal digits in format string")),
            ),
            ("{X:0}", Ok("ab'c")),
            ("{X:<0}", Ok("ab'c")),
            ("{X!s:>4}", Ok("ab'c")),
            ("{ X}", Err(("KeyError", "' X'"))),
            ("{X }", Err(("KeyError", "'X '"))),
            (
                "{X:%}",
                Err((
                    "ValueError",
                    "Unknown format code '%' for object of type 'str'",
                )),
            ),
            ("{X:0>5}", Ok("0ab'c")),
            ("{X:x<}", Ok("ab'c")),
            ("{X:\u{e9}^7}", Ok("\u{e9}ab'c\u{e9}\u{e9}")),
        ];
        for (t, want) in cases {
            let got = format(t, &kw);
            let want = want.map(String::from).map_err(|(k, m)| FormatError {
                kind: k,
                message: m.to_string(),
            });
            assert_eq!(got, want, "{t:?}");
        }
    }

    #[test]
    fn repr_picks_its_quote_and_escapes() {
        assert_eq!(repr("a"), "'a'");
        assert_eq!(repr("a'b"), "\"a'b\"");
        assert_eq!(repr("a'b\""), "'a\\'b\"'");
        assert_eq!(repr("t\u{a0}\u{1}\n"), "'t\\xa0\\x01\\n'");
        assert_eq!(repr("\u{e9}"), "'\u{e9}'");
    }
}
