//! The prepare-upload body as `handlePrepareUpload` reads it with an ArduinoJson filter: a
//! JSON object whose `files` member is an object of file entries, each with `id`, `fileName`
//! and `size`. A small validating scanner, without recursion past [`MAX_DEPTH`] and without
//! keeping anything but those three fields, so a hostile body costs bounded time and memory.

/// Nesting accepted in a body (ArduinoJson's default limit is ten).
pub const MAX_DEPTH: usize = 10;

/// One entry of `files`, as the C++ app hands it to `prepareUpload`: the `id` member if it is
/// a string, else the entry's key; `fileName` if a string, else empty; `size` if a
/// non-negative integer, else 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub id: Vec<u8>,
    pub file_name: Vec<u8>,
    pub size: u64,
}

/// What a body holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prepare {
    /// Not JSON, not an object, or `files` absent or not an object: HTTP 400.
    Invalid,
    /// The entries of `files` that are objects, in order, at most `max`.
    Files(Vec<Offer>),
}

/// Reads a prepare-upload body, keeping at most `max` entries.
pub fn parse_prepare(body: &[u8], max: usize) -> Prepare {
    let mut scanner = Scanner { text: body, at: 0 };
    let mut files = None;
    let read = scanner.object(0, |scanner, key| {
        if key == b"files" && files.is_none() {
            let mut offers = Vec::new();
            let is_object = scanner.peek() == Some(b'{');
            if is_object {
                scanner.object(1, |scanner, key| {
                    if scanner.peek() == Some(b'{') && offers.len() < max {
                        offers.push(scanner.entry(key)?);
                        Some(())
                    } else {
                        scanner.skip_value(2)
                    }
                })?;
                files = Some(offers);
            } else {
                scanner.skip_value(1)?;
            }
            Some(())
        } else {
            scanner.skip_value(1)
        }
    });
    scanner.space();
    match (read, files) {
        (Some(()), Some(offers)) if scanner.at == body.len() => Prepare::Files(offers),
        _ => Prepare::Invalid,
    }
}

struct Scanner<'a> {
    text: &'a [u8],
    at: usize,
}

impl Scanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Option<()> {
        self.space();
        (self.next()? == byte).then_some(())
    }

    /// An object at `depth`: `member` reads the value of each key (the scanner stands on it).
    fn object(&mut self, depth: usize, mut member: impl FnMut(&mut Self, &[u8]) -> Option<()>) -> Option<()> {
        if depth >= MAX_DEPTH {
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

    /// One entry of `files` under the key `key`.
    fn entry(&mut self, key: &[u8]) -> Option<Offer> {
        let (mut id, mut file_name, mut size) = (None, None, None);
        self.object(2, |scanner, field| {
            match (field, scanner.peek()) {
                (b"id", Some(b'"')) if id.is_none() => id = Some(scanner.string()?),
                (b"fileName", Some(b'"')) if file_name.is_none() => file_name = Some(scanner.string()?),
                (b"size", Some(b'0'..=b'9')) if size.is_none() => size = Some(scanner.number()?),
                _ => return scanner.skip_value(3),
            }
            Some(())
        })?;
        Some(Offer {
            id: id.unwrap_or_else(|| key.to_vec()),
            file_name: file_name.unwrap_or_default(),
            size: size.flatten().unwrap_or(0),
        })
    }

    /// A string, unescaped to UTF-8 (lone surrogates become U+FFFD).
    fn string(&mut self) -> Option<Vec<u8>> {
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

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.text.get(self.at..self.at + 4)?;
        self.at += 4;
        digits.iter().try_fold(0u32, |value, digit| Some(value << 4 | char::from(*digit).to_digit(16)?))
    }

    /// The code point of a `\u` escape, with its low surrogate if it is a high one.
    fn unicode(&mut self) -> Option<char> {
        let high = self.hex4()?;
        if (0xD800..0xDC00).contains(&high) && self.text.get(self.at..self.at + 2) == Some(b"\\u") {
            let resume = self.at;
            self.at += 2;
            let low = self.hex4()?;
            if (0xDC00..0xE000).contains(&low) {
                return char::from_u32(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00));
            }
            self.at = resume;
        }
        Some(char::from_u32(high).unwrap_or(char::REPLACEMENT_CHARACTER))
    }

    /// A number: its value when it is a non-negative integer that fits, else `None` inside.
    fn number(&mut self) -> Option<Option<u64>> {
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

    /// Any value at `depth`.
    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth >= MAX_DEPTH {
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

    fn offer(id: &str, name: &str, size: u64) -> Offer {
        Offer { id: id.into(), file_name: name.into(), size }
    }

    #[test]
    fn files_are_read_as_the_cpp_filter_reads_them() {
        let body = br#"{"info":{"alias":"Phone","x":[1,2.5e3,{"y":null}]},
            "files":{"k1":{"id":"a","fileName":"b\u00e9k.txt","size":5,"preview":"..."},
                     "k2":{"fileName":"\ud83d\ude00.md","size":-3},
                     "k3":"not an object",
                     "k4":{"id":7,"size":1.5}}}"#;
        assert_eq!(
            parse_prepare(body, 16),
            Prepare::Files(vec![offer("a", "bék.txt", 5), offer("k2", "😀.md", 0), offer("k4", "", 0)])
        );
        assert_eq!(parse_prepare(body, 1), Prepare::Files(vec![offer("a", "bék.txt", 5)]));
        assert_eq!(parse_prepare(br#"{"files":{}}"#, 16), Prepare::Files(Vec::new()));
        assert_eq!(
            parse_prepare(br#" {"files":{"k":{"size":18446744073709551615}}} "#, 16),
            Prepare::Files(vec![offer("k", "", u64::MAX)])
        );
        assert_eq!(
            parse_prepare(br#"{"files":{"k":{"size":18446744073709551616}}}"#, 16),
            Prepare::Files(vec![offer("k", "", 0)])
        );
    }

    #[test]
    fn broken_bodies_are_invalid() {
        let deep = format!("{{\"files\":{{}},\"x\":{}{}}}", "[".repeat(100), "]".repeat(100));
        for body in [
            b"".as_slice(),
            b"[]",
            b"{}",
            br#"{"files":[]}"#,
            br#"{"files":{"k":{"size":01}}}"#,
            br#"{"files":{}} x"#,
            br#"{"files":{},}"#,
            br#"{"files":{"k":{"id":"a
"}}}"#,
            br#"{"files":{"k":{"id":"\x"}}}"#,
            br#"{"files":{"k":{"id":"\u12"}}}"#,
            br#"{"files":{"k":{"x":tru}}}"#,
            br#"{"files":{"k":{"x":1.}}}"#,
            br#"{"files":{"#,
            deep.as_bytes(),
        ] {
            assert_eq!(parse_prepare(body, 16), Prepare::Invalid, "{}", String::from_utf8_lossy(body));
        }
    }
}
