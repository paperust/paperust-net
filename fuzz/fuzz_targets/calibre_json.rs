#![no_main]

use libfuzzer_sys::fuzz_target;
use paperust_net::calibre::MAX_PATH_LEN;
use paperust_net::calibre::discovery::parse_reply;
use paperust_net::calibre::json::{decode_string, delete_lpaths, escape_error, extract_int, extract_string};
use paperust_net::calibre::session::parse_book_metadata;

// The JSON scanner of the Calibre client and the discovery answer: arbitrary bytes as a message
// and as a datagram. Strings fit their buffers, text without escapes decodes to itself, an
// integer written after its key is found again, delete paths are short and non-empty, and an
// error text escaped and unescaped gives a prefix of itself.
fn unescaped(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut bytes = text.iter();
    while let Some(&byte) = bytes.next() {
        out.push(if byte == b'\\' { *bytes.next().expect("an escape is whole") } else { byte });
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&cap, json)) = data.split_first() else { return };
    let cap = usize::from(cap);
    let limit = cap.saturating_sub(1);
    for key in [b"lpath".as_slice(), b"title", b"message", b""] {
        if let Some(value) = extract_string(json, key, cap) {
            assert!(value.len() <= limit);
        }
        let _ = extract_int(json, key);
    }
    let decoded = decode_string(json, cap);
    assert!(decoded.len() <= limit);
    if !json.contains(&b'\\') {
        assert_eq!(decoded, json[..json.len().min(limit)]);
    }
    for path in delete_lpaths(json) {
        assert!(!path.is_empty() && path.len() < MAX_PATH_LEN);
    }
    let _ = parse_book_metadata(json);

    let escaped = escape_error(json);
    assert!(escaped.len() < 128);
    let text = json.split(|byte| *byte == 0).next().unwrap_or_default();
    assert!(text.starts_with(&unescaped(&escaped)));

    let value = i64::from_le_bytes(json.get(..8).and_then(|bytes| bytes.try_into().ok()).unwrap_or_default());
    let mut message = json.get(8..).unwrap_or_default().to_vec();
    message.extend_from_slice(format!("{{\"zq\": {value}}}").as_bytes());
    // The key is found at its first match; one inside the fuzzed part may come first.
    if !json.windows(4).any(|window| window == b"\"zq\"") {
        assert_eq!(extract_int(&message, b"zq"), Some(value));
    }

    if let Some(port) = parse_reply(json) {
        assert!(port >= 1);
        assert!(json.windows(7).any(|window| window == b"calibre"));
    }
});
