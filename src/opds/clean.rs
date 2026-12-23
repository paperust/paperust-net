//! A feed as the XML parser gets it: valid UTF-8, with every text, attribute and name cut to a
//! length that is of use. The parser holds the markup of one event, and the names of all the
//! open elements, in memory whole; a feed may have a book's description or a picture there.

use std::io::{self, BufRead, Read};

/// The longest text between two tags, in bytes.
const MAX_TEXT: usize = 2048;
/// The longest value of an attribute.
const MAX_VALUE: usize = super::feed::MAX_LINK + 64;
/// The longest name in a tag.
const MAX_WORD: usize = 128;
/// Bytes taken from the source at a time.
const CHUNK: usize = 512;

/// What the bytes being read belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Text,
    Tag,
    /// The value of an attribute in these quotes.
    Value(u8),
    CData,
    Comment,
}

pub(super) struct Clean<R> {
    source: R,
    /// What the parser reads next, from `at` on.
    out: Vec<u8>,
    at: usize,
    /// The first bytes of a character the source has not given whole.
    rest: Vec<u8>,
    place: Place,
    /// Bytes since the last change of the text, the value or the word, up to the limit.
    run: usize,
    /// Leaving out the end of a run that is too long.
    cutting: bool,
    /// The start of the tag being read, which tells CDATA and a comment.
    start: Vec<u8>,
    /// The last two bytes read: what ends CDATA and a comment.
    last: [u8; 2],
}

impl<R: BufRead> Clean<R> {
    pub(super) fn new(source: R) -> Self {
        Self {
            source,
            out: Vec::with_capacity(CHUNK + 8),
            at: 0,
            rest: Vec::new(),
            place: Place::Text,
            run: 0,
            cutting: false,
            start: Vec::new(),
            last: [0; 2],
        }
    }

    fn enter(&mut self, place: Place) {
        (self.place, self.run, self.cutting) = (place, 0, false);
    }

    /// Takes `text` over, without what is too long.
    fn take(&mut self, text: &str) {
        for &byte in text.as_bytes() {
            self.byte(byte);
        }
    }

    fn byte(&mut self, byte: u8) {
        let limit = match self.place {
            Place::Text | Place::CData | Place::Comment => MAX_TEXT,
            Place::Value(_) => MAX_VALUE,
            Place::Tag => MAX_WORD,
        };
        let last = self.last;
        self.last = [last[1], byte];
        match (self.place, byte) {
            (Place::Text, b'<') => {
                self.start.clear();
                self.enter(Place::Tag);
            }
            (Place::Tag, b'>') => self.enter(Place::Text),
            (Place::Tag, b'"' | b'\'') => self.enter(Place::Value(byte)),
            (Place::Value(quote), byte) if byte == quote => self.enter(Place::Tag),
            (Place::CData, b'>') if last == *b"]]" => {
                if self.cutting {
                    self.out.extend_from_slice(b"]]");
                }
                self.enter(Place::Text);
            }
            (Place::Comment, b'>') if last == *b"--" => {
                if self.cutting {
                    self.out.extend_from_slice(b"--");
                }
                self.enter(Place::Text);
            }
            // White space, `=` and `/` part the words of a tag.
            (Place::Tag, b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'/') => (self.run, self.cutting) = (0, false),
            _ => {
                // A cut starts with a whole character.
                self.cutting |= self.run >= limit && byte & 0xC0 != 0x80;
                self.run += 1;
            }
        }
        if self.cutting {
            return;
        }
        self.out.push(byte);
        if self.place == Place::Tag && self.start.len() < 9 {
            self.start.push(byte);
            match self.start.as_slice() {
                b"<![CDATA[" => self.enter(Place::CData),
                b"<!--" => {
                    // `<!-->` ends nothing.
                    self.last = [0; 2];
                    self.enter(Place::Comment);
                }
                _ => {}
            }
        }
    }

    /// The next bytes of the source into `out`; false at its end.
    fn read_on(&mut self) -> io::Result<bool> {
        (self.at, self.out) = (0, std::mem::take(&mut self.out));
        self.out.clear();
        let got = self.source.fill_buf()?;
        let count = got.len().min(CHUNK);
        let mut raw = std::mem::take(&mut self.rest);
        raw.extend_from_slice(&got[..count]);
        self.source.consume(count);
        if raw.is_empty() {
            return Ok(false);
        }
        let mut left = raw.as_slice();
        while !left.is_empty() {
            let (valid, bad) = match std::str::from_utf8(left) {
                Ok(text) => (text, 0),
                Err(error) => {
                    let valid = std::str::from_utf8(&left[..error.valid_up_to()]).unwrap_or_default();
                    match error.error_len() {
                        // A character that goes on in the next chunk; at the end it never does.
                        None if count > 0 => {
                            self.rest = left[valid.len()..].to_vec();
                            left = &left[..valid.len()];
                            (valid, 0)
                        }
                        None => (valid, left.len() - valid.len()),
                        Some(bad) => (valid, bad),
                    }
                }
            };
            self.take(valid);
            left = &left[valid.len()..];
            if bad > 0 {
                self.byte(b'?');
                left = &left[bad..];
            }
        }
        Ok(true)
    }
}

impl<R: BufRead> Read for Clean<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let got = self.fill_buf()?;
        let count = got.len().min(out.len());
        out[..count].copy_from_slice(&got[..count]);
        self.consume(count);
        Ok(count)
    }
}

impl<R: BufRead> BufRead for Clean<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        // A chunk may be left out whole.
        while self.at >= self.out.len() && self.read_on()? {}
        Ok(self.out.get(self.at..).unwrap_or_default())
    }

    fn consume(&mut self, count: usize) {
        self.at = (self.at + count).min(self.out.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(text: &[u8], chunk: usize) -> String {
        let mut out = String::new();
        Clean::new(io::BufReader::with_capacity(chunk, text)).read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn long_runs_are_cut_and_the_markup_stays() {
        let long = "ы".repeat(5000);
        let same = "<?xml version='1.0'?><a b=\"x>y\" c='\"'><!-- <b> --><![CDATA[<i>]]]]> &amp; ы</a>";
        for chunk in [1, 2, 3, 7, 512, 9000] {
            assert_eq!(clean(same.as_bytes(), chunk), same);
            assert_eq!(clean(b"a\xFFb\xD1", chunk), "a?b?");
            let (text, value, word) = (&long[..MAX_TEXT], &long[..MAX_VALUE], &long[..MAX_WORD]);
            let feed = format!("<{long} a='{long}'>{long}<![CDATA[{long}]]><!--{long}-->{long}</{long}>");
            let cut = format!("<{word} a='{value}'>{text}<![CDATA[{text}]]><!--{text}-->{text}</{word}>");
            // The `<` of a tag, of CDATA and of a comment is no part of what follows.
            assert_eq!(clean(feed.as_bytes(), chunk), cut);
        }
    }
}
