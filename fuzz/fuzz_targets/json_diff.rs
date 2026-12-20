#![no_main]

use libfuzzer_sys::fuzz_target;
use paperust_net::json::lenient::{decode_string, extract_int, extract_string};
use paperust_net::localsend::json::parse_prepare;

// The JSON scanners before and after they moved into `paperust_net::json`: arbitrary bytes as a
// prepare-upload body and as a Calibre message; the old code (copied below as it was) and the new
// must read the same.
#[allow(dead_code, clippy::all)]
mod old_localsend {
    // The prepare-upload body as `handlePrepareUpload` reads it with an ArduinoJson filter: a
    // JSON object whose `files` member is an object of file entries, each with `id`, `fileName`
    // and `size`. A small validating scanner, without recursion past [`MAX_DEPTH`] and without
    // keeping anything but those three fields, so a hostile body costs bounded time and memory.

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
}

#[allow(dead_code, clippy::all)]
mod old_calibre {
    /// The value of one hex digit.
    fn hex_digit(byte: u8) -> Option<u32> {
        char::from(byte).to_digit(16)
    }

    /// Four hex digits as a code unit; `None` when one is not a hex digit.
    fn hex4(digits: &[u8]) -> Option<u32> {
        match digits {
            [a, b, c, d] => Some(hex_digit(*a)? << 12 | hex_digit(*b)? << 8 | hex_digit(*c)? << 4 | hex_digit(*d)?),
            _ => None,
        }
    }

    /// Pushes the UTF-8 form of `cp` when all of it fits below `limit`, else nothing.
    fn push_utf8(out: &mut Vec<u8>, cp: u32, limit: usize) {
        let room = limit.saturating_sub(out.len());
        // The casts keep the low bits; the masks and shifts bound every value below 256.
        if cp < 0x80 {
            if room >= 1 {
                out.push(cp as u8);
            }
        } else if cp < 0x800 {
            if room >= 2 {
                out.extend_from_slice(&[(0xC0 | (cp >> 6)) as u8, (0x80 | (cp & 0x3F)) as u8]);
            }
        } else if cp < 0x10000 {
            if room >= 3 {
                out.extend_from_slice(&[
                    (0xE0 | (cp >> 12)) as u8,
                    (0x80 | ((cp >> 6) & 0x3F)) as u8,
                    (0x80 | (cp & 0x3F)) as u8,
                ]);
            }
        } else if cp < 0x11_0000 && room >= 4 {
            out.extend_from_slice(&[
                (0xF0 | (cp >> 18)) as u8,
                (0x80 | ((cp >> 12) & 0x3F)) as u8,
                (0x80 | ((cp >> 6) & 0x3F)) as u8,
                (0x80 | (cp & 0x3F)) as u8,
            ]);
        }
    }

    /// `json_decode_string`: decodes the escapes of a string value (without its quotes) into a
    /// buffer of `cap` bytes. A malformed `\u` escape is kept as it is, like an unknown escape; a
    /// lone surrogate becomes U+FFFD, so the result is UTF-8 when the input is; a character that
    /// does not fit whole is dropped, and `\u0000` yields a NUL byte.
    pub fn decode_string(src: &[u8], cap: usize) -> Vec<u8> {
        let limit = cap.saturating_sub(1);
        let end = src.len();
        let at = |i: usize| src.get(i).copied().unwrap_or(0);
        let mut out = Vec::new();
        let mut s = 0;
        while s < end && out.len() < limit {
            if at(s) != b'\\' || s + 1 >= end {
                out.push(at(s));
                s += 1;
                continue;
            }
            s += 1;
            match at(s) {
                byte @ (b'"' | b'\\' | b'/') => {
                    out.push(byte);
                    s += 1;
                }
                b'b' | b'f' | b'n' | b'r' | b't' => {
                    out.push(match at(s) {
                        b'b' => 0x08,
                        b'f' => 0x0C,
                        b'n' => b'\n',
                        b'r' => b'\r',
                        _ => b'\t',
                    });
                    s += 1;
                }
                b'u' => {
                    let unit = if s + 5 <= end { src.get(s + 1..s + 5).and_then(hex4) } else { None };
                    let Some(mut cp) = unit else {
                        // Kept literally: the backslash, then the `u` and the rest as plain bytes.
                        // The loop bound left room for the backslash.
                        out.push(b'\\');
                        continue;
                    };
                    s += 5;
                    // A high surrogate takes a following low one; a lone one is no character.
                    if (0xD800..=0xDBFF).contains(&cp)
                        && s + 6 <= end
                        && at(s) == b'\\'
                        && at(s + 1) == b'u'
                        && let Some(low) = src.get(s + 2..s + 6).and_then(hex4)
                        && (0xDC00..=0xDFFF).contains(&low)
                    {
                        s += 6;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    }
                    if (0xD800..=0xDFFF).contains(&cp) {
                        cp = 0xFFFD;
                    }
                    push_utf8(&mut out, cp, limit);
                }
                other => {
                    // Unknown escape: the backslash and the byte. The loop bound left room for one.
                    out.push(b'\\');
                    if out.len() < limit {
                        out.push(other);
                        s += 1;
                    }
                }
            }
        }
        out
    }

    /// The scan of `calibre_json_extract_*`: calls `value` with the position after `"key"` and
    /// the blanks and colons that follow, for each match in order, until it returns `Some`.
    fn scan<T>(json: &[u8], key: &[u8], mut value: impl FnMut(usize) -> Scan<T>) -> Option<T> {
        let len = json.len();
        let at = |i: usize| json.get(i).copied().unwrap_or(0);
        let mut p = 0;
        // `ptr < end - key_len - 3`.
        while p + key.len() + 3 < len {
            if at(p) == b'"' && json.get(p + 1..p + 1 + key.len()) == Some(key) && at(p + key.len() + 1) == b'"' {
                p += key.len() + 2;
                while p < len && matches!(at(p), b' ' | b':' | b'\t') {
                    p += 1;
                }
                match value(p) {
                    Scan::Found(found) => return Some(found),
                    Scan::Stop => return None,
                    Scan::Resume(next) => p = next,
                }
            }
            p += 1;
        }
        None
    }

    enum Scan<T> {
        Found(T),
        /// No value: give up the search.
        Stop,
        /// No value: search on from the byte after this position.
        Resume(usize),
    }

    /// `calibre_json_extract_string`: the first `"key":` followed by a complete string value,
    /// decoded into a buffer of `cap` bytes.
    pub fn extract_string(json: &[u8], key: &[u8], cap: usize) -> Option<Vec<u8>> {
        let len = json.len();
        let at = |i: usize| json.get(i).copied().unwrap_or(0);
        scan(json, key, |mut p| {
            if p < len && at(p) == b'"' {
                p += 1;
                let start = p;
                while p < len {
                    if at(p) == b'\\' && p + 1 < len {
                        p += 2;
                    } else if at(p) == b'"' {
                        return Scan::Found(decode_string(json.get(start..p).unwrap_or_default(), cap));
                    } else {
                        p += 1;
                    }
                }
            }
            Scan::Resume(p)
        })
    }

    /// `calibre_json_extract_int`: the first `"key":` followed by a sign or a digit, read as
    /// `strtoll` reads it. A value out of range or a sign without digits ends the search.
    pub fn extract_int(json: &[u8], key: &[u8]) -> Option<i64> {
        scan(json, key, |p| {
            let rest = json.get(p..).unwrap_or_default();
            match rest.first() {
                Some(b'-' | b'0'..=b'9') => strtoll(rest).map_or(Scan::Stop, Scan::Found),
                _ => Scan::Resume(p),
            }
        })
    }

    /// `strtoll(s, &end, 10)` at a sign or digit: `None` without digits or out of range.
    fn strtoll(s: &[u8]) -> Option<i64> {
        let (negative, digits) = match s.split_first() {
            Some((b'-', rest)) => (true, rest),
            _ => (false, s),
        };
        let mut magnitude: u64 = 0;
        let mut any = false;
        let mut overflow = false;
        for digit in digits.iter().map_while(|byte| char::from(*byte).to_digit(10)) {
            any = true;
            match magnitude.checked_mul(10).and_then(|m| m.checked_add(u64::from(digit))) {
                Some(m) => magnitude = m,
                None => overflow = true,
            }
        }
        if !any || overflow {
            return None;
        }
        if negative { 0i64.checked_sub_unsigned(magnitude) } else { i64::try_from(magnitude).ok() }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&cap, json)) = data.split_first() else { return };
    let max = usize::from(cap % 8);
    let (new, old) = (parse_prepare(json, max), old_localsend::parse_prepare(json, max));
    assert_eq!(format!("{new:?}"), format!("{old:?}"));
    let cap = usize::from(cap);
    assert_eq!(decode_string(json, cap), old_calibre::decode_string(json, cap));
    for key in [b"lpath".as_slice(), b"title", b"n", b""] {
        assert_eq!(extract_string(json, key, cap), old_calibre::extract_string(json, key, cap));
        assert_eq!(extract_int(json, key), old_calibre::extract_int(json, key));
    }
});
