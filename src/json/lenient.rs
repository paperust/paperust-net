//! The key search of the Calibre C client (`calibre_common.c`): it finds `"key":` anywhere in
//! the text, without parsing the document, and reads the string or integer after it. It is
//! lenient: what it cannot read in a value is kept or skipped, never an error. Where the C
//! functions fill a buffer, a `cap` is its size, terminator included: a string fits when it is at
//! most `cap - 1` bytes long.

use super::{hex4, lone_unit, surrogate_pair};

/// Pushes the UTF-8 form of `c` when all of it fits below `limit`, else nothing.
fn push_char(out: &mut Vec<u8>, c: char, limit: usize) {
    let mut buf = [0u8; 4];
    let bytes = c.encode_utf8(&mut buf).as_bytes();
    if bytes.len() <= limit.saturating_sub(out.len()) {
        out.extend_from_slice(bytes);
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
                let Some(cp) = unit else {
                    // Kept literally: the backslash, then the `u` and the rest as plain bytes.
                    // The loop bound left room for the backslash.
                    out.push(b'\\');
                    continue;
                };
                s += 5;
                // A high surrogate takes a following low one; a lone one is no character.
                let pair = if s + 6 <= end && at(s) == b'\\' && at(s + 1) == b'u' {
                    src.get(s + 2..s + 6).and_then(hex4).and_then(|low| surrogate_pair(cp, low))
                } else {
                    None
                };
                if pair.is_some() {
                    s += 6;
                }
                push_char(&mut out, pair.unwrap_or_else(|| lone_unit(cp)), limit);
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
