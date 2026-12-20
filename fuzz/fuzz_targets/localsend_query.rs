#![no_main]

use libfuzzer_sys::fuzz_target;
use paperust_net::localsend::http::{MAX_TARGET_LEN, Route, match_route, query_param};

// The request target of LocalSend: the route and the query parameters of arbitrary bytes. A
// value read fits its buffer and holds no NUL; a value percent-encoded into a target, by
// itself or between other parameters, reads back the same.
fn encoded(value: &[u8], plus: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &byte in value {
        match byte {
            b' ' if plus => out.push(b'+'),
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' => out.push(byte),
            _ => out.extend_from_slice(format!("%{byte:02X}").as_bytes()),
        }
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&cap, data)) = data.split_first() else { return };
    let cap = usize::from(cap);
    let (method, target) = data.split_at(data.len().min(4));
    let route = match_route(method, target);
    if route != Route::Unknown {
        assert!(target.starts_with(b"/api/localsend/v2/"));
    }
    for key in [b"sessionId".as_slice(), b"fileId", b"token", b""] {
        if let Some(value) = query_param(target, key, cap) {
            assert!(value.len() < cap && !value.contains(&0));
        }
    }

    let value: Vec<u8> = target.iter().copied().filter(|byte| *byte != 0).take(MAX_TARGET_LEN).collect();
    for (plus, before) in [(false, ""), (true, "token=a%20b&")] {
        let mut uri = format!("/api/localsend/v2/upload?{before}fileId=").into_bytes();
        uri.extend_from_slice(&encoded(&value, plus));
        uri.extend_from_slice(b"&sessionId=s");
        assert_eq!(match_route(b"POST", &uri), Route::Upload);
        assert_eq!(query_param(&uri, b"fileId", value.len() + 1).as_deref(), Some(value.as_slice()));
        assert_eq!(query_param(&uri, b"sessionId", 2).as_deref(), Some(b"s".as_slice()));
        if !value.is_empty() {
            assert_eq!(query_param(&uri, b"fileId", value.len()), None, "a value one byte too long");
        }
    }
});
