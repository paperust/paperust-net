//! `LocalsendHttp`: the routes and query helpers of the LocalSend server; the request line, the
//! headers and the chunked bodies are the HTTP core's ([`crate::http_core`]). They work on plain
//! bytes, so the host tests run them.

use super::until_nul;
use crate::http_core::hex_value;

const API_PREFIX: &[u8] = b"/api/localsend/v2/";

/// Longest upload target (`MAX_TARGET_LEN`): the API prefix, `upload?`, and the three query
/// parameters with a worst-case percent-encoded 64-byte file id (3 chars per byte).
pub const MAX_TARGET_LEN: usize = 18 + 7 + (10 + 16) + (1 + 7 + 64 * 3) + (1 + 6 + 16);

/// `LocalsendRoute`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Unknown,
    Register,
    PrepareUpload,
    Upload,
    Cancel,
    Info,
}

/// `matchLocalsendRoute`: exact match against the five v2 endpoints. `upload` and `cancel`
/// carry their query string, so they match on the `name?` prefix.
pub fn match_route(method: &[u8], target: &[u8]) -> Route {
    let (method, target) = (until_nul(method), until_nul(target));
    let Some(route) = target.strip_prefix(API_PREFIX) else { return Route::Unknown };
    let post = method == b"POST";
    if post && route == b"register" {
        Route::Register
    } else if post && route == b"prepare-upload" {
        Route::PrepareUpload
    } else if post && route.starts_with(b"upload?") {
        Route::Upload
    } else if post && route.starts_with(b"cancel?") {
        Route::Cancel
    } else if method == b"GET" && route == b"info" {
        Route::Info
    } else {
        Route::Unknown
    }
}

/// Splits `bytes` at the first `byte`: the part before it and the part after it.
fn split_once(bytes: &[u8], byte: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|b| *b == byte)?;
    Some((bytes.get(..at)?, bytes.get(at + 1..)?))
}

/// `queryParam`: the percent-decoded value of `key` in the query of `target`. Senders
/// form-encode ids, so `+` is a space. `None` when the key is absent, the value does not fit
/// `cap`, or it carries a malformed or NUL escape.
pub fn query_param(target: &[u8], key: &[u8], cap: usize) -> Option<Vec<u8>> {
    let (target, key) = (until_nul(target), until_nul(key));
    if cap == 0 {
        return None;
    }
    let (_, mut query) = split_once(target, b'?')?;
    while !query.is_empty() {
        if query.starts_with(key) && query.get(key.len()) == Some(&b'=') {
            return decode_value(query.get(key.len() + 1..)?, cap);
        }
        (_, query) = split_once(query, b'&')?;
    }
    None
}

/// Decodes one query value up to `&` or the end.
fn decode_value(value: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&byte) = value.get(i)
        && byte != b'&'
    {
        i += 1;
        let c = match byte {
            b'+' => b' ',
            b'%' => {
                // The escape may read across `&`, as the C++ does; `&` is no hex digit anyway.
                let high = hex_value(*value.get(i)?);
                let low = hex_value(*value.get(i + 1)?);
                i += 2;
                match (high, low) {
                    (Some(high), Some(low)) if high * 16 + low >= 1 => high * 16 + low,
                    _ => return None,
                }
            }
            other => other,
        };
        if out.len() + 1 >= cap {
            return None;
        }
        out.push(c);
    }
    Some(out)
}
