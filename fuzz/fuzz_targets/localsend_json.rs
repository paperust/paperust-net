#![no_main]

use libfuzzer_sys::fuzz_target;
use paperust_net::localsend::json::{Offer, Prepare, parse_prepare};

// The prepare-upload body of LocalSend: arbitrary bytes as JSON. A cap on the entries keeps a
// prefix of the entries read without it, and an entry from a UTF-8 body is UTF-8. The entries
// read, written back as JSON with every byte escaped one way or another, read back the same.
fn escaped(text: &[u8], style: u8, out: &mut Vec<u8>) {
    out.push(b'"');
    for (index, chunk) in String::from_utf8_lossy(text).chars().enumerate() {
        let code = u32::from(chunk);
        match (chunk, (usize::from(style) + index) % 3) {
            ('"' | '\\', _) => out.extend_from_slice(&[b'\\', chunk as u8]),
            (_, _) if code < 0x20 => out.extend_from_slice(format!("\\u{code:04x}").as_bytes()),
            (_, 0) => {
                let mut units = [0u16; 2];
                for unit in chunk.encode_utf16(&mut units) {
                    out.extend_from_slice(format!("\\u{unit:04X}").as_bytes());
                }
            }
            (_, _) => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(chunk.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn written(offers: &[Offer], style: u8) -> Vec<u8> {
    let mut out = b"{\"info\":{\"alias\":\"x\",\"n\":[1,-2.5e3,true,null]},\"files\":{".to_vec();
    for (index, offer) in offers.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        escaped(format!("k{index}").as_bytes(), style, &mut out);
        out.extend_from_slice(b":{\"id\":");
        escaped(&offer.id, style, &mut out);
        out.extend_from_slice(b",\"fileName\":");
        escaped(&offer.file_name, style, &mut out);
        out.extend_from_slice(format!(",\"size\":{},\"preview\":{{}}}}", offer.size).as_bytes());
    }
    out.extend_from_slice(b"}}");
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&max, body)) = data.split_first() else { return };
    let max = usize::from(max % 8);
    let all = parse_prepare(body, usize::MAX);
    let capped = parse_prepare(body, max);
    match (&all, &capped) {
        (Prepare::Files(all), Prepare::Files(capped)) => assert_eq!(&all[..all.len().min(max)], capped.as_slice()),
        (Prepare::Invalid, Prepare::Invalid) => {}
        _ => panic!("the cap changed the validity: {all:?} {capped:?}"),
    }
    let Prepare::Files(offers) = all else { return };
    if std::str::from_utf8(body).is_ok() {
        for offer in &offers {
            assert!(std::str::from_utf8(&offer.id).is_ok() && std::str::from_utf8(&offer.file_name).is_ok());
        }
        let again = parse_prepare(&written(&offers, data[0]), usize::MAX);
        assert_eq!(again, Prepare::Files(offers), "written back, the entries read the same");
    }
});
