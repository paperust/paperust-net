//! JSON as the services read it from the network, in two ways that share their escapes:
//!
//! - [`Scanner`] validates as it reads: a document that is not JSON fails as a whole, nesting
//!   stops at a depth the caller gives, and only the strings the caller asks for are kept, so a
//!   hostile body costs bounded time and memory. LocalSend's prepare-upload body is read with it.
//! - [`lenient`] is the key search of the Calibre C client: it finds `"key":` anywhere in the
//!   text without parsing the document, and keeps or skips what it cannot read in a value instead
//!   of failing, as the client did.
//!
//! Both decode `\u` escapes the same way: a high surrogate takes the low one that follows it, and
//! a surrogate left alone becomes U+FFFD, so the strings read from UTF-8 text are UTF-8.

pub mod lenient;

/// The code unit of four hex digits; `None` when one is not a hex digit.
fn hex4(digits: &[u8]) -> Option<u32> {
    match digits {
        [a, b, c, d] => {
            [a, b, c, d].iter().try_fold(0, |value, digit| Some(value << 4 | char::from(**digit).to_digit(16)?))
        }
        _ => None,
    }
}

/// Whether `unit` is a high surrogate, which a low one may follow.
fn is_high_surrogate(unit: u32) -> bool {
    (0xD800..0xDC00).contains(&unit)
}

/// The character of the surrogate pair `high`, `low`; `None` when they are no pair.
fn surrogate_pair(high: u32, low: u32) -> Option<char> {
    if is_high_surrogate(high) && (0xDC00..0xE000).contains(&low) {
        char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00))
    } else {
        None
    }
}

/// The character of a code unit read alone: U+FFFD for a surrogate.
fn lone_unit(unit: u32) -> char {
    char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// A validating scanner over a JSON text: a cursor that reads one value at a time. Every method
/// returns `None` when the text there is not what it reads, and the caller gives up the document;
/// where it stood then does not matter.
#[derive(Debug, Clone)]
pub struct Scanner<'a> {
    text: &'a [u8],
    at: usize,
    max_depth: usize,
}

impl<'a> Scanner<'a> {
    /// A scanner at the start of `text` that refuses objects and arrays at `max_depth` or deeper
    /// (the outermost value is at depth 0).
    pub fn new(text: &'a [u8], max_depth: usize) -> Self {
        Self { text, at: 0, max_depth }
    }

    /// Whether the scanner has read the whole text.
    pub fn at_end(&self) -> bool {
        self.at == self.text.len()
    }

    /// The byte at the cursor.
    pub fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    /// Skips white space.
    pub fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Option<()> {
        self.space();
        (self.next()? == byte).then_some(())
    }

    /// An object at `depth`: `member` reads the value of each key, the scanner standing on it.
    pub fn object(&mut self, depth: usize, mut member: impl FnMut(&mut Self, &[u8]) -> Option<()>) -> Option<()> {
        if depth >= self.max_depth {
            return None;
        }
        self.expect(b'{')?;
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Some(());
        }
        loop {
            self.space();
            let key = self.string()?;
            self.expect(b':')?;
            self.space();
            member(self, &key)?;
            self.space();
            match self.next()? {
                b',' => {}
                b'}' => return Some(()),
                _ => return None,
            }
        }
    }

    /// A string, unescaped to UTF-8 (lone surrogates become U+FFFD); its bytes are kept as they
    /// are otherwise.
    pub fn string(&mut self) -> Option<Vec<u8>> {
        if self.next()? != b'"' {
            return None;
        }
        let mut out = Vec::new();
        loop {
            match self.next()? {
                b'"' => return Some(out),
                b'\\' => {
                    let escaped = match self.next()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode()?,
                        _ => return None,
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(escaped.encode_utf8(&mut buf).as_bytes());
                }
                byte if byte < 0x20 => return None,
                byte => out.push(byte),
            }
        }
    }

    fn unit(&mut self) -> Option<u32> {
        let unit = hex4(self.text.get(self.at..self.at + 4)?)?;
        self.at += 4;
        Some(unit)
    }

    /// The character of a `\u` escape, with its low surrogate if it is a high one.
    fn unicode(&mut self) -> Option<char> {
        let high = self.unit()?;
        if is_high_surrogate(high) && self.text.get(self.at..self.at + 2) == Some(b"\\u") {
            let resume = self.at;
            self.at += 2;
            if let Some(pair) = surrogate_pair(high, self.unit()?) {
                return Some(pair);
            }
            self.at = resume;
        }
        Some(lone_unit(high))
    }

    /// A number: its value when it is a non-negative integer that fits, else `None` inside.
    pub fn number(&mut self) -> Option<Option<u64>> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let digits = |scanner: &mut Self| {
            let from = scanner.at;
            while scanner.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                scanner.at += 1;
            }
            scanner.at - from
        };
        let whole = digits(self);
        if whole == 0 || (whole > 1 && self.text.get(self.at - whole) == Some(&b'0')) {
            return None;
        }
        let integer_end = self.at;
        let mut integer = self.text.get(start) != Some(&b'-');
        if self.peek() == Some(b'.') {
            self.at += 1;
            if digits(self) == 0 {
                return None;
            }
            integer = false;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if digits(self) == 0 {
                return None;
            }
            integer = false;
        }
        let text = std::str::from_utf8(self.text.get(start..integer_end)?).ok()?;
        Some(if integer { text.parse().ok() } else { None })
    }

    /// Any value at `depth`, read and forgotten.
    pub fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth >= self.max_depth {
            return None;
        }
        self.space();
        match self.peek()? {
            b'{' => self.object(depth, |scanner, _| scanner.skip_value(depth + 1)),
            b'[' => {
                self.at += 1;
                self.space();
                if self.peek() == Some(b']') {
                    self.at += 1;
                    return Some(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.space();
                    match self.next()? {
                        b',' => {}
                        b']' => return Some(()),
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(|_| ()),
            b'-' | b'0'..=b'9' => self.number().map(|_| ()),
            _ => {
                for word in [b"true".as_slice(), b"false", b"null"] {
                    if self.text.get(self.at..self.at + word.len()) == Some(word) {
                        self.at += word.len();
                        return Some(());
                    }
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_decode_alike_in_both_ways() {
        let cases: [(&[u8], &str); 5] = [
            (br"\u00e9", "é"),
            (br"\ud83d\ude00", "😀"),
            (br"\ud83d", "\u{FFFD}"),
            (br"\ude00", "\u{FFFD}"),
            (br"\ud83d\u0041", "\u{FFFD}A"),
        ];
        for (escaped, text) in cases {
            let quoted = [b"\"", escaped, b"\""].concat();
            assert_eq!(Scanner::new(&quoted, 1).string().as_deref(), Some(text.as_bytes()));
            assert_eq!(lenient::decode_string(escaped, 64), text.as_bytes());
        }
    }

    #[test]
    fn the_scanner_reads_values_and_refuses_depth() {
        let text = br#" {"a":[1,{"b":null}],"c":"d"} "#;
        assert_eq!(Scanner::new(text, 3).object(0, |scanner, _| scanner.skip_value(1)), None, "null at depth 3");
        let mut scanner = Scanner::new(text, 4);
        let mut keys = Vec::new();
        scanner.space();
        let read = scanner.object(0, |scanner, key| {
            keys.push(key.to_vec());
            scanner.skip_value(1)
        });
        assert_eq!(read, Some(()));
        scanner.space();
        assert!(scanner.at_end());
        assert_eq!(keys, [b"a".to_vec(), b"c".to_vec()]);
        assert_eq!(Scanner::new(b"[[[]]]", 2).skip_value(0), None);
        assert_eq!(Scanner::new(b"[[]]", 2).skip_value(0), Some(()));
        assert_eq!(Scanner::new(b"18446744073709551615", 1).number(), Some(Some(u64::MAX)));
        assert_eq!(Scanner::new(b"-1", 1).number(), Some(None));
        assert_eq!(Scanner::new(b"01", 1).number(), None);
    }
}
