//! The prepare-upload body as `handlePrepareUpload` reads it with an ArduinoJson filter: a
//! JSON object whose `files` member is an object of file entries, each with `id`, `fileName`
//! and `size`. The validating [`Scanner`] of [`crate::json`] reads it, without recursion past
//! [`MAX_DEPTH`] and without keeping anything but those three fields, so a hostile body costs
//! bounded time and memory.

use crate::json::Scanner;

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
    let mut scanner = Scanner::new(body, MAX_DEPTH);
    let mut files = None;
    let read = scanner.object(0, |scanner, key| {
        if key == b"files" && files.is_none() {
            let mut offers = Vec::new();
            let is_object = scanner.peek() == Some(b'{');
            if is_object {
                scanner.object(1, |scanner, key| {
                    if scanner.peek() == Some(b'{') && offers.len() < max {
                        offers.push(entry(scanner, key)?);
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
        (Some(()), Some(offers)) if scanner.at_end() => Prepare::Files(offers),
        _ => Prepare::Invalid,
    }
}

/// One entry of `files` under the key `key`.
fn entry(scanner: &mut Scanner<'_>, key: &[u8]) -> Option<Offer> {
    let (mut id, mut file_name, mut size) = (None, None, None);
    scanner.object(2, |scanner, field| {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(id: &str, name: &str, size: u64) -> Offer {
        Offer { id: id.into(), file_name: name.into(), size }
    }

    #[test]
    fn file_entries_are_read_leniently() {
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
