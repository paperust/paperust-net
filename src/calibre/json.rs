//! The JSON of the Calibre messages: the key search of `calibre_common.c` ([`crate::json::lenient`],
//! re-exported here), the `lpaths` of a DELETE_BOOK request, and the escape of an error text.

use super::MAX_PATH_LEN;
pub use crate::json::lenient::{decode_string, extract_int, extract_string};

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
