//! How Python turned the log files' bytes into text, for the followers to do the same.

use std::io::Read;

/// `sys.int_info.str_digits_check_threshold`'s default: `int()` of a longer string raises.
pub const INT_MAX_STR_DIGITS: usize = 4300;

/// `bytes.decode("utf-8", errors="ignore")`: the invalid bytes are left out.
pub fn decode_ignore(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
    }
    out
}

/// `io.TextIOWrapper.readline()` on a file opened with
/// `open(path, encoding="utf-8", errors="surrogateescape")`: universal newlines (`\r\n`, `\r` and
/// `\n` all end a line and read as `\n`), read in chunks of 8 KiB.
///
/// The file keeps growing, so EOF is not the end: at EOF what has been decoded is returned even
/// without a line end (an empty string when there is nothing), and reading goes on from there on
/// the next call. At EOF it decodes with `final=True`, so a character cut in half by the writer is
/// undecodable there.
///
/// A line holding bytes that are not UTF-8 comes back with each undecodable sequence as U+FFFD and
/// [`Line::undecodable`] set, and only that line: the lines around it read as usual. (Python's
/// follower read strictly, so one such byte raised out of `readline()`, lost the lines before it in
/// the same chunk, and ended the follower; #510, #587.)
///
/// A line is at most [`MAX_LINE`] bytes of text: a longer one comes back cut there, with
/// [`Line::truncated`] set, and the rest of it, up to its line end, is read and dropped. So what is
/// held in memory stays bounded whatever the file holds.
pub struct TextReader<R> {
    inner: R,
    /// Bytes read and not yet decoded (an incomplete character at the end of a chunk)
    raw: Vec<u8>,
    /// Decoded, newline-translated text not yet returned; an undecodable sequence is U+FFFD
    text: String,
    /// Where in `text` an undecodable sequence was put (byte offsets)
    bad: Vec<usize>,
    /// A `\r` not yet translated, held to see whether `\n` follows
    pending_cr: bool,
    /// A line was cut at [`MAX_LINE`]: what follows, up to the next line end, is dropped
    dropping: bool,
}

/// One `readline()`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Line {
    /// The text, its line end translated to `\n`; empty at the end of what is written
    pub text: String,
    /// Bytes that are not UTF-8 were read in it, each sequence of them now U+FFFD
    pub undecodable: bool,
    /// The line was longer than [`MAX_LINE`] and is cut there
    pub truncated: bool,
}

impl Line {
    #[cfg(test)]
    pub fn text(text: &str) -> Line {
        Line {
            text: text.into(),
            ..Line::default()
        }
    }
}

pub const CHUNK: usize = 8192;

/// The longest line [`TextReader`] returns, in bytes of text. Squid refuses a URL longer than 8 KiB
/// and logs the request with it cut, so a line it writes is shorter than this.
pub const MAX_LINE: usize = 16 * 1024;

/// The largest index no greater than `at` that is on a character boundary of `s`.
fn floor_boundary(s: &str, at: usize) -> usize {
    let mut i = at.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

impl<R: Read> TextReader<R> {
    pub fn new(inner: R) -> Self {
        TextReader {
            inner,
            raw: Vec::new(),
            text: String::new(),
            bad: Vec::new(),
            pending_cr: false,
            dropping: false,
        }
    }

    /// The reader underneath.
    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// The reader underneath, dropping what was read from it and not yet returned.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// One `readline()`; an I/O error is returned as Python would have raised it, and nothing that
    /// was read before it is lost: the next call goes on from where this one stopped.
    pub fn readline(&mut self) -> std::io::Result<Line> {
        loop {
            let end = self.text.find('\n');
            if self.dropping {
                // the rest of a line already returned cut
                match end {
                    Some(i) => {
                        self.dropping = false;
                        self.take(i + 1, 0);
                        continue;
                    }
                    None => {
                        let all = self.text.len();
                        self.take(all, 0);
                    }
                }
            } else {
                match end {
                    Some(i) if i <= MAX_LINE => return Ok(self.take(i + 1, i + 1)),
                    Some(i) => {
                        let keep = floor_boundary(&self.text, MAX_LINE);
                        return Ok(self.take(i + 1, keep));
                    }
                    None if self.text.len() > MAX_LINE => {
                        let keep = floor_boundary(&self.text, MAX_LINE);
                        let all = self.text.len();
                        self.dropping = true;
                        return Ok(self.take(all, keep));
                    }
                    None => {}
                }
            }
            let mut chunk = vec![0u8; CHUNK];
            let n = loop {
                match self.inner.read(&mut chunk) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            };
            let eof = n == 0;
            self.decode(chunk.get(..n).unwrap_or_default(), eof);
            if eof {
                if self.dropping {
                    let all = self.text.len();
                    self.take(all, 0);
                    return Ok(Line::default());
                }
                if self.text.len() <= MAX_LINE {
                    let len = self.text.len();
                    return Ok(self.take(len, len));
                }
                // longer than a line may be: cut on the next turn
            }
        }
    }

    /// Takes the first `consumed` bytes of what was decoded, and returns the first `keep` of them.
    fn take(&mut self, consumed: usize, keep: usize) -> Line {
        let undecodable = self.bad.iter().any(|&b| b < keep);
        self.bad.retain(|&b| b >= consumed);
        for b in &mut self.bad {
            *b -= consumed;
        }
        let mut text: String = self.text.drain(..consumed).collect();
        let truncated = keep < consumed && keep > 0;
        text.truncate(keep);
        Line {
            text,
            undecodable,
            truncated,
        }
    }

    /// One character through `IncrementalNewlineDecoder(translate=True)`.
    fn push(&mut self, c: char) {
        if self.pending_cr {
            self.pending_cr = false;
            self.text.push('\n');
            if c == '\n' {
                return;
            }
        }
        if c == '\r' {
            self.pending_cr = true;
        } else {
            self.text.push(c);
        }
    }

    /// The UTF-8 decoder (`surrogateescape`) and the newline decoder on one chunk.
    fn decode(&mut self, chunk: &[u8], final_: bool) {
        self.raw.extend_from_slice(chunk);
        let raw = std::mem::take(&mut self.raw);
        let mut pieces = raw.utf8_chunks().peekable();
        while let Some(piece) = pieces.next() {
            for c in piece.valid().chars() {
                self.push(c);
            }
            let invalid = piece.invalid();
            if invalid.is_empty() {
                continue;
            }
            // An incomplete character at the very end waits for the next chunk, unless final
            let at_end = pieces.peek().is_none();
            let incomplete =
                at_end && std::str::from_utf8(invalid).is_err_and(|e| e.error_len().is_none());
            if incomplete && !final_ {
                self.raw.extend_from_slice(invalid);
                continue;
            }
            self.push('\u{fffd}');
            let at = self.text.len() - '\u{fffd}'.len_utf8();
            self.bad.push(at);
        }
        if final_ && self.pending_cr {
            self.pending_cr = false;
            self.text.push('\n');
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn invalid_bytes_are_left_out() {
        assert_eq!(decode_ignore(b"a\xffb\xe2\x82c\xe2\x82\xac"), "abc\u{20ac}");
        assert_eq!(decode_ignore(b"\xed\xa0\x80x\xc0\xaf"), "x");
    }

    /// A reader that hands out what it is given, a piece per read, then EOF once per piece.
    struct Pieces(Vec<Vec<u8>>);

    impl Read for Pieces {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            let p = &mut self.0[0];
            if p.is_empty() {
                self.0.remove(0);
                return Ok(0);
            }
            let n = p.len().min(buf.len());
            buf[..n].copy_from_slice(&p[..n]);
            p.drain(..n);
            Ok(n)
        }
    }

    /// What `readline()` gives until the pieces run out: `Ok` for a line read clean, `Err` for
    /// one with undecodable bytes (its text, U+FFFD in their place).
    fn lines(pieces: &[&[u8]]) -> Vec<Result<String, String>> {
        let mut r = TextReader::new(Pieces(pieces.iter().map(|p| p.to_vec()).collect()));
        let mut out = Vec::new();
        for _ in 0..20 {
            let line = r.readline().unwrap();
            assert!(!line.truncated);
            match line {
                Line { text, .. } if text.is_empty() => {}
                Line {
                    text,
                    undecodable: false,
                    ..
                } => out.push(Ok(text)),
                Line { text, .. } => out.push(Err(text)),
            }
        }
        out
    }

    #[test]
    fn universal_newlines_and_partial_lines_at_eof() {
        assert_eq!(
            lines(&[b"a\r\nb\rc\nd"]),
            [
                Ok("a\n".into()),
                Ok("b\n".into()),
                Ok("c\n".into()),
                Ok("d".into())
            ]
        );
        // a \r at EOF ends the line there; a \n arriving later is a line of its own
        assert_eq!(
            lines(&[b"x\r", b"\ny\n"]),
            [Ok("x\n".into()), Ok("\n".into()), Ok("y\n".into())]
        );
        // a partial line at EOF is returned, and the rest comes as another line
        assert_eq!(
            lines(&[b"ab", b"cd\n"]),
            [Ok("ab".into()), Ok("cd\n".into())]
        );
    }

    /// #587: the line is kept with U+FFFD for what could not be read, and marked
    #[test]
    fn an_undecodable_byte_is_replaced_and_marked_in_its_own_line() {
        assert_eq!(
            lines(&[b"ok\n", b"kept\n\xffx\xfe\xfd\nafter\n"]),
            [
                Ok("ok\n".into()),
                Ok("kept\n".into()),
                Err("\u{fffd}x\u{fffd}\u{fffd}\n".into()),
                Ok("after\n".into())
            ]
        );
        // a bad byte between \r and \n: the \r still ends its line, the bad one is the next
        assert_eq!(
            lines(&[b"a\r\xff\nb\n"]),
            [Ok("a\n".into()), Err("\u{fffd}\n".into()), Ok("b\n".into())]
        );
        // a character cut at EOF (final=True) is undecodable, and so is the rest of it later
        assert_eq!(
            lines(&[b"ok\n\xe2\x82", b"\xac\nnext\n"]),
            [
                Ok("ok\n".into()),
                Err("\u{fffd}".into()),
                Err("\u{fffd}\n".into()),
                Ok("next\n".into())
            ]
        );
        // a character cut between two chunks of one read is not
        let mut long = vec![b'a'; CHUNK - 1];
        long.extend_from_slice("\u{20ac}\n".as_bytes());
        let got = lines(&[&long]);
        assert_eq!(got.len(), 1);
        assert!(got[0].as_ref().unwrap().ends_with("\u{20ac}\n"));
        // a U+FFFD that is really in the log is text like any other: not marked
        assert_eq!(lines(&["\u{fffd}\n".as_bytes()]), [Ok("\u{fffd}\n".into())]);
    }

    /// #587: a line longer than MAX_LINE comes back cut and marked; the rest of it is dropped, and
    /// the reader holds no more than about a line and a chunk however long the line is
    #[test]
    fn a_long_line_is_cut_and_the_rest_dropped() {
        let all = |pieces: Vec<Vec<u8>>| {
            let mut r = TextReader::new(Pieces(pieces));
            let mut out = Vec::new();
            for _ in 0..400 {
                let line = r.readline().unwrap();
                assert!(r.text.len() <= MAX_LINE + 3 * CHUNK, "{}", r.text.len());
                if !line.text.is_empty() {
                    out.push(line);
                }
            }
            out
        };
        // one write: a 1 MiB line between two short ones; a line of exactly MAX_LINE is whole
        let mut big = b"before\n".to_vec();
        big.extend(std::iter::repeat_n(b'x', 1 << 20));
        big.extend_from_slice(b"\nafter\n");
        big.extend(std::iter::repeat_n(b'y', MAX_LINE));
        big.extend_from_slice(b"\n");
        let got = all(vec![big]);
        assert_eq!(
            got.len(),
            4,
            "{:?}",
            got.iter().map(|l| l.text.len()).collect::<Vec<_>>()
        );
        assert_eq!(got[0], Line::text("before\n"));
        assert_eq!(got[1].text, "x".repeat(MAX_LINE));
        assert!(got[1].truncated && !got[1].undecodable);
        assert_eq!(got[2], Line::text("after\n"));
        assert_eq!(got[3].text.len(), MAX_LINE + 1);
        assert!(!got[3].truncated);
        // the long line written in pieces, EOF between them: cut once, the rest dropped across the
        // EOFs, and the line after it whole; a cut never splits a character
        let mut pieces = vec![format!("a{}", "\u{20ac}".repeat(6000)).into_bytes()];
        pieces.extend(std::iter::repeat_n("\u{20ac}".repeat(5000).into_bytes(), 3));
        pieces.push(b"tail\nnext\xff\n".to_vec());
        let got = all(pieces);
        assert_eq!(got.len(), 2);
        assert!(got[0].truncated);
        assert!(got[0].text.len() <= MAX_LINE && got[0].text.len() > MAX_LINE - 3);
        assert!(got[0].text.starts_with("a\u{20ac}"));
        assert_eq!(got[1].text, "next\u{fffd}\n");
        assert!(got[1].undecodable && !got[1].truncated);
        // undecodable bytes only past the cut do not mark the part kept
        let mut cut = vec![b'z'; MAX_LINE + 10];
        cut.extend_from_slice(b"\xff\n");
        let got = all(vec![cut]);
        assert!(got[0].truncated && !got[0].undecodable);
    }
}
