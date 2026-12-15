//! The hand-written JSON scanner of `calibre_common.c`: it finds `"key":` anywhere in the
//! text, without parsing the document, and reads the string or integer after it. It is
//! lenient: what it cannot read in a value is kept or skipped, never an error.

use super::MAX_PATH_LEN;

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

/// The `lpaths` array of a DELETE_BOOK request, as `calibre_handle_delete_book` walks it:
/// from the first `"lpaths"`, between the next `[` and the first `]` after it. Each quoted
/// path of 1 to 255 raw bytes is unescaped (a backslash takes the next byte literally) into
/// a 256-byte buffer.
pub fn delete_lpaths(json: &[u8]) -> Vec<Vec<u8>> {
    let find = |from: usize, needle: &[u8]| {
        json.get(from..)?.windows(needle.len()).position(|window| window == needle).map(|at| at + from)
    };
    let mut paths = Vec::new();
    let Some(key) = find(0, b"\"lpaths\"") else { return paths };
    let Some(open) = find(key, b"[") else { return paths };
    let Some(close) = find(open, b"]") else { return paths };
    let at = |i: usize| json.get(i).copied().unwrap_or(0);

    let mut p = open + 1;
    while p < close {
        let Some(quote) = find(p, b"\"") else { break };
        if quote >= close {
            break;
        }
        let start = quote + 1;
        let mut end = start;
        while end < close {
            if at(end) == b'\\' && end + 1 < close {
                end += 2;
            } else if at(end) == b'"' {
                break;
            } else {
                end += 1;
            }
        }
        if end >= close {
            break;
        }
        let raw = json.get(start..end).unwrap_or_default();
        if !raw.is_empty() && raw.len() < MAX_PATH_LEN {
            let mut path = Vec::new();
            let mut s = 0;
            while s < raw.len() && path.len() < MAX_PATH_LEN - 1 {
                if raw.get(s) == Some(&b'\\') && s + 1 < raw.len() {
                    s += 1;
                }
                path.extend(raw.get(s).copied());
                s += 1;
            }
            paths.push(path);
        }
        p = end + 1;
    }
    paths
}

/// The escape of `calibre_send_error`: `"` and `\` get a backslash, into a 128-byte buffer;
/// an escape that does not fit whole ends the text.
pub fn escape_error(msg: &[u8]) -> Vec<u8> {
    const CAP: usize = 128;
    let limit = CAP - 1;
    let mut out = Vec::new();
    for &byte in super::until_nul(msg) {
        if out.len() >= limit {
            break;
        }
        if byte == b'"' || byte == b'\\' {
            if out.len() + 1 >= limit {
                break;
            }
            out.push(b'\\');
        }
        out.push(byte);
    }
    out
}
