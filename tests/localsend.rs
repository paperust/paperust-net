//! The cases of `LocalsendTest.cpp`: discovery JSON, session lifecycle, token validation,
//! filename sanitization, collision naming and the HTTP helpers. One test per C++ block; the
//! assert messages are the C++ expectation messages.

use paperust_net::localsend::http::{
    ChunkDecoder, ChunkFeed, HeaderFeed, HeaderParser, MAX_TARGET_LEN, Route, body_dest, match_route,
    parse_request_line, query_param, reason_phrase,
};
use paperust_net::localsend::service::{
    IncomingFile, MAX_FILE_BYTES, MAX_FILES, PrepareStatus, Service, make_collision_name, sanitize_file_name,
};

const SENDER_IP: &str = "192.168.1.100";

/// `fakeRng`: a linear congruential generator.
fn fake_rng() -> impl FnMut() -> u32 {
    let mut state: u32 = 0x9E37_79B9;
    move || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        state
    }
}

fn make_service() -> Service<impl FnMut() -> u32> {
    Service::new("PapyriX", "0123456789abcdef", 53317, fake_rng())
}

fn file<'a>(id: &'a str, name: &'a str) -> IncomingFile<'a> {
    IncomingFile { id: id.as_bytes(), file_name: name.as_bytes(), size: 100 }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    find(haystack, needle.as_bytes()).is_some()
}

/// `sscanf(p, "%16[^\"]")` right after `"key":"`: up to 16 bytes before the next quote.
fn field(response: &[u8], key: &str) -> Vec<u8> {
    let marker = format!("\"{key}\":\"");
    let start = find(response, marker.as_bytes()).expect("field locatable") + marker.len();
    response[start..].iter().copied().take_while(|byte| *byte != b'"').take(16).collect()
}

/// The prepare response of `svc`, its session id and the token of each `ids`.
fn session_tokens<R: FnMut() -> u32>(svc: &Service<R>, ids: &[&str]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let response = svc.build_prepare_response(1024).expect("response fits");
    (field(&response, "sessionId"), ids.iter().map(|id| field(&response, id)).collect())
}

struct DecodeResult {
    status: ChunkFeed,
    body: Vec<u8>,
}

/// `decodeChunks`: feeds `wire` in blocks of `split` bytes through a 32-byte output buffer.
fn decode_chunks(wire: &[u8], expected: u64, split: usize) -> DecodeResult {
    let mut decoder = ChunkDecoder::new(expected);
    let mut result = DecodeResult { status: ChunkFeed::NeedInput, body: Vec::new() };
    let mut output = [0u8; 32];
    for block in wire.chunks(split) {
        let mut consumed = 0;
        while consumed < block.len() {
            let step = decoder.feed(&block[consumed..], &mut output);
            result.status = step.status;
            result.body.extend_from_slice(&output[..step.produced]);
            consumed += step.used;
            if step.status != ChunkFeed::NeedInput || (step.used == 0 && step.produced == 0) {
                return result;
            }
        }
    }
    result
}

#[test]
fn announce() {
    // The announce document carries every field a sender needs to find and to talk to the
    // device.
    let svc = make_service();
    let buf = svc.build_announce(true, 512);
    assert!(buf.is_some(), "announce: fits");
    let buf = buf.unwrap_or_default();
    assert!(contains(&buf, "\"alias\":\"PapyriX\""), "announce: alias");
    assert!(contains(&buf, "\"version\":\"2.0\""), "announce: version");
    assert!(contains(&buf, "\"port\":53317"), "announce: port");
    assert!(contains(&buf, "\"protocol\":\"http\""), "announce: http");
    assert!(contains(&buf, "\"announce\":true"), "announce: flag set");
    assert!(contains(&buf, "\"download\":false"), "announce: no download api");

    let reply = svc.build_announce(false, 512);
    assert!(reply.is_some_and(|r| contains(&r, "\"announce\":false")), "announce: reply flag clear");

    assert!(svc.build_announce(true, 16).is_none(), "announce: small buffer reports zero");
}

#[test]
fn info() {
    // The info document is what /info and /register answer with. It must not carry the
    // port-less announce flag.
    let svc = make_service();
    let buf = svc.build_info(512);
    assert!(buf.is_some(), "info: fits");
    let buf = buf.unwrap_or_default();
    assert!(contains(&buf, "\"fingerprint\":\"0123456789abcdef\""), "info: fingerprint");
    assert!(!contains(&buf, "announce"), "info: no announce field");
}

#[test]
fn session() {
    // A normal session: prepare accepts, the response pairs each id with a token, upload
    // validates all three parameters, and cancel frees the slot for the next session.
    let mut svc = make_service();
    let files = [file("id1", "book.epub"), file("id2", "notes.txt")];
    assert_eq!(svc.prepare_upload(&files, 1000, SENDER_IP), PrepareStatus::Ok, "session: accepted");
    assert!(svc.session_active(1000), "session: active");

    let resp = svc.build_prepare_response(1024);
    assert!(resp.is_some(), "session: response fits");
    let resp = resp.unwrap_or_default();
    assert!(contains(&resp, "\"sessionId\":\""), "session: id in response");
    assert!(contains(&resp, "\"id1\":\""), "session: first id");
    assert!(contains(&resp, "\"id2\":\""), "session: second id");

    // Extract the session id and the first token from the response to drive validate_upload
    // the way the app does.
    let sid = field(&resp, "sessionId");
    let tok = field(&resp, "id1");
    assert_eq!(tok.len(), 16, "session: token locatable");

    assert!(svc.validate_upload(&sid, b"id1", &tok, 1001, SENDER_IP).is_some(), "upload: valid triple accepted");
    assert!(
        svc.validate_upload(b"0000000000000000", b"id1", &tok, 1001, SENDER_IP).is_none(),
        "upload: wrong session rejected"
    );
    assert!(
        svc.validate_upload(&sid, b"id1", b"0000000000000000", 1001, SENDER_IP).is_none(),
        "upload: wrong token rejected"
    );
    assert!(svc.validate_upload(&sid, b"idX", &tok, 1001, SENDER_IP).is_none(), "upload: unknown id rejected");

    assert!(svc.cancel(&sid, SENDER_IP), "cancel: own session");
    assert!(!svc.session_active(1002), "cancel: session gone");
    assert_eq!(svc.prepare_upload(&files, 1003, SENDER_IP), PrepareStatus::Ok, "cancel: next session accepted");
}

#[test]
fn lifecycle() {
    // Concurrency and lifecycle: a second prepare while one is active gets Busy; an idle
    // session expires and frees the slot; empty and unusable requests map to their statuses.
    let mut svc = make_service();
    let one = [file("a", "a.txt")];
    assert_eq!(svc.prepare_upload(&one, 0, SENDER_IP), PrepareStatus::Ok, "life: first ok");
    assert_eq!(svc.prepare_upload(&one, 1000, SENDER_IP), PrepareStatus::Busy, "life: busy while active");
    assert!(svc.session_active(60000), "life: exact timeout boundary stays alive");
    assert!(!svc.session_active(60001), "life: boundary plus 1ms expires");
    assert_eq!(svc.prepare_upload(&one, 61001, SENDER_IP), PrepareStatus::Ok, "life: expired session replaced");

    assert_eq!(svc.prepare_upload(&[], 62000, SENDER_IP), PrepareStatus::NoFiles, "life: empty request 204");

    let bad = [file("b", "../../..")];
    assert_eq!(svc.prepare_upload(&bad, 122_002, SENDER_IP), PrepareStatus::Invalid, "life: unusable names 400");

    // A session that expired mid-transfer rejects further uploads.
    let mut svc2 = make_service();
    svc2.prepare_upload(&one, 0, SENDER_IP);
    let (sid, tokens) = session_tokens(&svc2, &["a"]);
    assert!(
        svc2.validate_upload(&sid, b"a", &tokens[0], 61002, SENDER_IP).is_none(),
        "life: expired session rejects upload"
    );
}

#[test]
fn sanitize() {
    // Sanitization is the CVE-2025-27142 boundary: path components, traversal, control
    // characters, and FAT-unsafe characters must never reach the filesystem.
    let sanitize = |name: &[u8]| sanitize_file_name(name, 160);
    assert_eq!(
        sanitize(b"../../etc/passwd").as_deref(),
        Some(&b"passwd"[..]),
        "sanitize: traversal drops to base name"
    );
    assert_eq!(
        sanitize(b"..\\..\\win.ini").as_deref(),
        Some(&b"win.ini"[..]),
        "sanitize: backslash path drops to base name"
    );
    assert_eq!(sanitize(b"../../.."), None, "sanitize: pure traversal rejected");
    assert_eq!(sanitize(b""), None, "sanitize: empty rejected");
    assert_eq!(sanitize(b"   ...  "), None, "sanitize: dots and spaces rejected");
    assert_eq!(sanitize(b"my book?.epub").as_deref(), Some(&b"my book.epub"[..]), "sanitize: FAT-unsafe char removed");
    assert_eq!(sanitize(b"a\tb\n.txt").as_deref(), Some(&b"ab.txt"[..]), "sanitize: control chars removed");

    // The final extension can occur after the 159-byte copy limit.
    let long_name = format!("{}.epub", "x".repeat(160));
    let out = sanitize(long_name.as_bytes()).unwrap_or_default();
    assert!(out.len() == 128 && out.ends_with(b".epub"), "sanitize: long name keeps extension past the copy window");

    // The name is free of trailing dots and spaces before the extension search.
    let trail_space = format!("{}.epub ", "x".repeat(150));
    let out = sanitize(trail_space.as_bytes()).unwrap_or_default();
    assert!(out.len() == 128 && out.ends_with(b".epub"), "sanitize: trailing space not part of extension");
    let trail_dot = format!("{}.epub.", "x".repeat(150));
    let out = sanitize(trail_dot.as_bytes()).unwrap_or_default();
    assert!(out.len() == 128 && out.ends_with(b".epub"), "sanitize: trailing dot does not shadow the extension");

    // A name that contains only continuation bytes becomes empty after truncation.
    assert_eq!(sanitize(&[0x80; 130]), None, "sanitize: truncation to empty rejected");

    assert_eq!(
        sanitize(b"normal-name_1.epub").as_deref(),
        Some(&b"normal-name_1.epub"[..]),
        "sanitize: plain name untouched"
    );

    // Truncation keeps the extension when one fits.
    let long_name = format!("{}.epub", "x".repeat(150));
    let out = sanitize(long_name.as_bytes());
    assert!(out.is_some(), "sanitize: long name accepted");
    let out = out.unwrap_or_default();
    assert_eq!(out.len(), 128, "sanitize: long name capped at 128");
    assert_eq!(&out[123..], b".epub", "sanitize: extension preserved");
}

#[test]
fn collision() {
    // Collision naming walks "name (N).ext" and leaves index 0 untouched.
    assert_eq!(
        make_collision_name(b"book.epub", 160, 0).as_deref(),
        Some(&b"book.epub"[..]),
        "collision: index 0 verbatim"
    );
    assert_eq!(
        make_collision_name(b"book.epub", 160, 1).as_deref(),
        Some(&b"book (1).epub"[..]),
        "collision: index 1 before extension"
    );
    assert_eq!(make_collision_name(b"noext", 160, 2).as_deref(), Some(&b"noext (2)"[..]), "collision: no extension");
    assert_eq!(
        make_collision_name(b".hidden", 160, 1).as_deref(),
        Some(&b".hidden (1)"[..]),
        "collision: leading dot is not an extension"
    );
    assert_eq!(make_collision_name(b"book.epub", 8, 1), None, "collision: overflow rejected");
}

#[test]
fn escape() {
    // The prepare response escapes a hostile id instead of emitting broken JSON.
    let mut svc = make_service();
    let hostile = [file("a\"b\\c", "x.txt")];
    assert_eq!(svc.prepare_upload(&hostile, 0, SENDER_IP), PrepareStatus::Ok, "escape: session ok");
    let resp = svc.build_prepare_response(512);
    assert!(resp.is_some(), "escape: response fits");
    let resp = resp.unwrap_or_default();
    assert!(contains(&resp, "a\\\"b\\\\c"), "escape: quote and backslash escaped");
    assert!(!contains(&resp, "a\"b\\c\""), "escape: no raw id leaks");
}

#[test]
fn id_control_bytes() {
    // Control bytes in an id break the escaped response's buffer worst case, so prepare_upload
    // rejects them.
    let mut svc = make_service();
    let bad_id = [file("a\tb", "x.txt")];
    assert_eq!(svc.prepare_upload(&bad_id, 0, SENDER_IP), PrepareStatus::Invalid, "id: control byte rejected");
    let good_id = [file("a b\"c\\d", "x.txt")];
    assert_eq!(
        svc.prepare_upload(&good_id, 1, SENDER_IP),
        PrepareStatus::Ok,
        "id: spaces, quotes, backslashes accepted"
    );
}

#[test]
fn long_transfer() {
    // A long first upload must not expire the session for the next file: mark_received
    // refreshes the idle timer.
    let mut svc = make_service();
    let two = [file("f1", "a.bin"), file("f2", "b.bin")];
    svc.prepare_upload(&two, 0, SENDER_IP);
    let (sid, tokens) = session_tokens(&svc, &["f1", "f2"]);
    // The first upload starts at t=0 and finishes at t=90s (within the 120s connection budget
    // but past the 60s session timeout).
    assert!(svc.validate_upload(&sid, b"f1", &tokens[0], 0, SENDER_IP).is_some(), "long transfer: first upload starts");
    svc.mark_received(b"f1", 90000);
    assert!(
        svc.validate_upload(&sid, b"f2", &tokens[1], 90001, SENDER_IP).is_some(),
        "long transfer: session refreshed on completion"
    );
}

#[test]
fn routes() {
    // Route matching is exact: shared prefixes do not dispatch.
    let route = |method: &str, target: &str| match_route(method.as_bytes(), target.as_bytes());
    assert_eq!(route("POST", "/api/localsend/v2/register"), Route::Register, "route: register");
    assert_eq!(route("POST", "/api/localsend/v2/registerX"), Route::Unknown, "route: register prefix rejected");
    assert_eq!(route("POST", "/api/localsend/v2/prepare-upload"), Route::PrepareUpload, "route: prepare-upload");
    assert_eq!(
        route("POST", "/api/localsend/v2/prepare-uploadX"),
        Route::Unknown,
        "route: prepare-upload prefix rejected"
    );
    assert_eq!(
        route("POST", "/api/localsend/v2/upload?sessionId=a&fileId=b&token=c"),
        Route::Upload,
        "route: upload with query"
    );
    assert_eq!(route("POST", "/api/localsend/v2/upload"), Route::Unknown, "route: upload without query rejected");
    assert_eq!(route("POST", "/api/localsend/v2/cancel?sessionId=a"), Route::Cancel, "route: cancel with query");
    assert_eq!(route("GET", "/api/localsend/v2/info"), Route::Info, "route: info");
    assert_eq!(route("GET", "/api/localsend/v2/infofoo"), Route::Unknown, "route: info prefix rejected");
    assert_eq!(route("POST", "/api/localsend/v2/info"), Route::Unknown, "route: info requires GET");
    assert_eq!(route("GET", "/other/path"), Route::Unknown, "route: foreign prefix rejected");
}

#[test]
fn request_head() {
    // The app reuses the request-line buffer for header lines before dispatch: the parsed
    // method and target must stay valid. A parser that returned slices of the line buffer
    // would not let the buffer be reused at all.
    let (method_cap, target_cap) = (8, MAX_TARGET_LEN + 1);
    let mut line = Vec::from(&b"POST /api/localsend/v2/prepare-upload HTTP/1.1"[..]);
    let parsed = parse_request_line(&line, method_cap, target_cap).expect("head: request line parses");

    let mut headers = HeaderParser::new();
    line.clear();
    line.extend_from_slice(b"Content-Length: 17");
    assert_eq!(headers.feed(&line), HeaderFeed::More, "head: header line feeds");
    line.clear();
    assert_eq!(headers.feed(&line), HeaderFeed::Done, "head: blank line ends headers");

    assert_eq!(match_route(&parsed.method, &parsed.target), Route::PrepareUpload, "head: route survives header reads");
    assert_eq!(parsed.method, b"POST", "head: method survives header reads");
    assert_eq!(parsed.target, b"/api/localsend/v2/prepare-upload", "head: target survives header reads");
    assert!(headers.content_length == 17 && !headers.chunked, "head: headers parse");

    let rejects = |line: &str, target_cap: usize| parse_request_line(line.as_bytes(), method_cap, target_cap).is_none();
    assert!(rejects("no-spaces-here", target_cap), "head: single token rejected");
    assert!(rejects(" /leading-space HTTP/1.1", target_cap), "head: empty method rejected");
    assert!(rejects("POST /missing-version", target_cap), "head: missing version rejected");
    assert!(rejects("POST /x ", target_cap), "head: empty version token rejected");
    assert!(rejects("POST  /x HTTP/1.1", target_cap), "head: empty target rejected");
    assert!(rejects("OPTIONSLONG /x HTTP/1.1", target_cap), "head: overlong method rejected");
    assert!(rejects("GET /x HTTP/1.1", 2), "head: overlong target rejected");
}

#[test]
fn header_lines() {
    // The header parser reports Done only on the blank terminator line. A full cap without it
    // is Overflow, which the app answers 400.
    let mut hp = HeaderParser::new();
    assert_eq!(hp.feed(b"Content-Length: 123"), HeaderFeed::More, "headers: field");
    assert_eq!(hp.content_length, 123, "headers: content-length parsed");
    assert_eq!(hp.feed(b""), HeaderFeed::Done, "headers: blank line completes");

    let mut hp2 = HeaderParser::new();
    let mut last = HeaderFeed::More;
    for _ in 0..=HeaderParser::MAX_LINES {
        last = hp2.feed(b"X-F: y");
    }
    assert_eq!(last, HeaderFeed::Overflow, "headers: cap without terminator overflows");

    let mut hp3 = HeaderParser::new();
    assert!(hp3.feed(b"Transfer-Encoding: chunked") == HeaderFeed::More && hp3.chunked, "headers: chunked detected");
    let mut hp4 = HeaderParser::new();
    assert!(
        hp4.feed(b"Transfer-Encoding: Chunked") == HeaderFeed::More && hp4.chunked,
        "headers: coding is case-insensitive"
    );
}

#[test]
fn chunked_body() {
    let wire: &[u8] =
        b"4 \t; name = \"a;b\\\"c\" \t; flag; token=value\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: ok\r\n\r\n";
    for split in 1..=wire.len() {
        let result = decode_chunks(wire, 9, split);
        assert!(
            result.status == ChunkFeed::Complete && result.body == b"Wikipedia",
            "chunk: framing survives every input block size (split {split})"
        );
    }
    let empty = decode_chunks(b"0\r\n\r\n", 0, 1);
    assert!(empty.status == ChunkFeed::Complete && empty.body.is_empty(), "chunk: empty file completes");

    let payload = vec![b'x'; 64];
    let mut in_place = b"40\r\n".to_vec();
    in_place.extend_from_slice(&payload);
    in_place.extend_from_slice(b"\r\n3\r\nend\r\n0\r\nX-Note:\tok\r\n\r\n");
    let mut decoder = ChunkDecoder::new(payload.len() as u64 + 3);
    let size = in_place.len();
    let step = decoder.feed_in_place(&mut in_place, size);
    let mut expected = payload.clone();
    expected.extend_from_slice(b"end");
    assert!(
        step.status == ChunkFeed::Complete && step.used == size && in_place[..step.produced] == expected[..],
        "chunk: in-place decoding preserves overlapping payload and accepts trailer whitespace"
    );

    let binary = decode_chunks(b"3\r\na\0b\r\n0\r\n\r\n", 3, 2);
    assert!(
        binary.status == ChunkFeed::Complete && binary.body == b"a\0b",
        "chunk: binary payload preserves NUL bytes"
    );

    let large_payload = vec![b'z'; 5000];
    let mut large_wire = b"1388\r\n".to_vec();
    large_wire.extend_from_slice(&large_payload);
    large_wire.extend_from_slice(b"\r\n0\r\n\r\n");
    let large = decode_chunks(&large_wire, large_payload.len() as u64, 4096);
    assert!(
        large.status == ChunkFeed::Complete && large.body == large_payload,
        "chunk: chunk larger than network buffer decodes incrementally"
    );

    let mut capped = ChunkDecoder::new(4);
    let capped_input: &[u8] = b"4\r\nDATA\r\n0\r\n\r\n";
    let mut capped_output = [0u8; 2];
    let first = capped.feed(capped_input, &mut capped_output);
    let second = capped.feed(&capped_input[first.used..], &mut capped_output);
    assert!(
        first.status == ChunkFeed::NeedInput
            && first.produced == 2
            && second.status == ChunkFeed::Complete
            && second.produced == 2
            && &capped_output == b"TA",
        "chunk: output capacity resumes on next feed"
    );

    for malformed in
        [&b"1;=x\r\n"[..], b"1;name=\r\n", b"1;name=\"unterminated\r\n", b"1;bad@name=x\r\n", b"1;name=\"bad\\\r\n"]
    {
        assert_eq!(
            decode_chunks(malformed, 1, 8).status,
            ChunkFeed::Invalid,
            "chunk: malformed extension rejected ({})",
            String::from_utf8_lossy(malformed)
        );
    }

    assert_eq!(decode_chunks(b"Z\r\n", 1, 8).status, ChunkFeed::Invalid, "chunk: invalid size rejected");
    assert_eq!(
        decode_chunks(b"1\na\r\n0\r\n\r\n", 1, 8).status,
        ChunkFeed::Invalid,
        "chunk: LF-only size line rejected"
    );
    assert_eq!(decode_chunks(b"1\r\naX\n", 1, 8).status, ChunkFeed::Invalid, "chunk: invalid data terminator rejected");
    assert_eq!(
        decode_chunks(b"10000000000000000\r\n", 1, 32).status,
        ChunkFeed::Invalid,
        "chunk: overflowing size rejected"
    );
    let mut too_long_metadata = vec![b'a'; 128];
    too_long_metadata.extend_from_slice(b"\r\n");
    assert_eq!(
        decode_chunks(&too_long_metadata, 1, 32).status,
        ChunkFeed::Invalid,
        "chunk: metadata line length is bounded"
    );
    assert_eq!(
        decode_chunks(b"3\r\nab", 3, 2).status,
        ChunkFeed::NeedInput,
        "chunk: truncated payload never completes"
    );
    assert_eq!(decode_chunks(b"1", 1, 1).status, ChunkFeed::NeedInput, "chunk: truncated size line never completes");
    assert_eq!(
        decode_chunks(b"1\r\na\r\n", 1, 32).status,
        ChunkFeed::NeedInput,
        "chunk: missing terminal chunk never completes"
    );
    assert_eq!(
        decode_chunks(b"0\r\nX: y\r\n", 0, 4).status,
        ChunkFeed::NeedInput,
        "chunk: missing trailer terminator never completes"
    );
    let overrun = decode_chunks(b"3\r\nabc\r\n0\r\n\r\n", 2, 16);
    assert!(
        overrun.status == ChunkFeed::Invalid && overrun.body.is_empty(),
        "chunk: excess chunk rejected before payload emission"
    );
    assert_eq!(
        decode_chunks(b"2\r\nab\r\n0\r\n\r\n", 3, 4).status,
        ChunkFeed::Invalid,
        "chunk: short decoded body rejected at terminator"
    );
    let mut too_many_trailers = b"0\r\n".to_vec();
    for _ in 0..33 {
        too_many_trailers.extend_from_slice(b"X: y\r\n");
    }
    too_many_trailers.extend_from_slice(b"\r\n");
    assert_eq!(
        decode_chunks(&too_many_trailers, 0, 32).status,
        ChunkFeed::Invalid,
        "chunk: trailer line count is bounded"
    );
}

#[test]
fn header_framing() {
    let mut cl = HeaderParser::new();
    assert!(
        cl.feed(b"Content-Length: 17") == HeaderFeed::More && cl.content_length == 17 && !cl.invalid,
        "headers: Content-Length framing remains supported"
    );
    assert_eq!(cl.feed(b""), HeaderFeed::Done, "headers: Content-Length terminates");

    let mut ambiguous = HeaderParser::new();
    ambiguous.feed(b"Content-Length: 17");
    ambiguous.feed(b"Transfer-Encoding: chunked");
    assert!(ambiguous.invalid, "headers: ambiguous Content-Length and Transfer-Encoding rejected");
    let mut malformed = HeaderParser::new();
    malformed.feed(b"Content-Length: 18446744073709551616");
    assert!(malformed.invalid, "headers: overflowing Content-Length rejected");
    let mut reverse_ambiguous = HeaderParser::new();
    reverse_ambiguous.feed(b"Transfer-Encoding: chunked");
    reverse_ambiguous.feed(b"Content-Length: 17");
    assert!(reverse_ambiguous.invalid, "headers: reverse framing ambiguity rejected");
    let mut duplicate_length = HeaderParser::new();
    duplicate_length.feed(b"Content-Length: 17");
    duplicate_length.feed(b"Content-Length: 17");
    assert!(duplicate_length.invalid, "headers: duplicate Content-Length rejected");
    let mut unsupported = HeaderParser::new();
    unsupported.feed(b"Transfer-Encoding: gzip, chunked");
    assert!(unsupported.invalid, "headers: unsupported transfer coding rejected");
}

#[test]
fn body_destination() {
    // body_dest: accumulate mode appends at the written offset; a full buffer fails instead of
    // writing out of bounds.
    let mut buf = [0u8; 16];
    let dst = body_dest(&mut buf, 0).map(|dst| {
        dst[0] = 1;
        dst.len()
    });
    assert!(dst == Some(16) && buf[0] == 1, "bodyDest: empty buffer starts at base");
    let dst = body_dest(&mut buf, 9).map(|dst| {
        dst[0] = 2;
        dst.len()
    });
    assert!(dst == Some(7) && buf[9] == 2, "bodyDest: offset resumes mid-buffer");
    assert!(body_dest(&mut buf, 16).is_none(), "bodyDest: full buffer rejected");
}

#[test]
fn reason_phrases() {
    // Reason phrases: a numeric status must never ship with a wrong phrase.
    assert_eq!(reason_phrase(200), "OK", "reason: 200");
    assert_eq!(reason_phrase(404), "Not Found", "reason: 404");
    assert_eq!(reason_phrase(409), "Conflict", "reason: 409");
    assert_eq!(reason_phrase(599), "OK", "reason: unknown falls back");
}

#[test]
fn query_params() {
    // Senders form-encode ids in the upload query; raw bytes do not match.
    let query = |target: &str, key: &str, cap: usize| query_param(target.as_bytes(), key.as_bytes(), cap);
    assert_eq!(
        query("/api/localsend/v2/upload?sessionId=a&fileId=some%20file%20id&token=b", "fileId", 80).as_deref(),
        Some(&b"some file id"[..]),
        "query: percent-decoded id"
    );
    assert_eq!(query("/x?token=ab%2Fcd", "token", 80).as_deref(), Some(&b"ab/cd"[..]), "query: encoded slash");
    assert_eq!(
        query("/x?token=a%2Bb+c", "token", 80).as_deref(),
        Some(&b"a+b c"[..]),
        "query: form-urlencoding (+ is space, %2B is plus)"
    );
    assert_eq!(query("/x?token=ab%", "token", 80), None, "query: trailing percent rejected");
    assert_eq!(query("/x?token=ab%2", "token", 80), None, "query: short escape rejected");
    assert_eq!(query("/x?token=ab%zz", "token", 80), None, "query: bad hex rejected");
    assert_eq!(query("/x?token=a%00b", "token", 80), None, "query: NUL escape rejected");
    assert_eq!(query("/x?a=1", "missing", 80), None, "query: absent key");
    assert_eq!(query("/x?a=&b=1", "a", 0), None, "query: zero capacity rejected");
    // "query: null target / key / output rejected": a slice cannot be null; the types rule
    // these cases out.
}

#[test]
fn completion() {
    // The session ends when every accepted file arrives: the next prepare does not hit 409. A
    // partial session stays open.
    let mut svc = make_service();
    let two = [file("f1", "a.bin"), file("f2", "b.bin")];
    svc.prepare_upload(&two, 0, SENDER_IP);
    svc.mark_received(b"f1", 1000);
    let one = [file("g1", "c.bin")];
    assert_eq!(
        svc.prepare_upload(&one, 1001, SENDER_IP),
        PrepareStatus::Busy,
        "completion: partial session stays busy"
    );
    svc.mark_received(b"f2", 2000);
    assert_eq!(svc.prepare_upload(&one, 2001, SENDER_IP), PrepareStatus::Ok, "completion: last file frees the session");
}

#[test]
fn duplicate_ids() {
    // Duplicate effective ids (the app prefers the inner id over the unique map key) mark both
    // files received at once. Later ones are skipped.
    let mut svc = make_service();
    let dups = [file("dup", "a.bin"), file("dup", "b.bin"), file("solo", "c.bin")];
    assert_eq!(svc.prepare_upload(&dups, 0, SENDER_IP), PrepareStatus::Ok, "dup: request accepted");
    let resp = svc.build_prepare_response(1024).unwrap_or_default();
    let first = find(&resp, b"\"dup\"");
    assert!(first.is_some_and(|first| find(&resp[first + 5..], b"\"dup\"").is_none()), "dup: id appears once");
    assert!(contains(&resp, "\"solo\""), "dup: unique file kept");
    svc.mark_received(b"dup", 100);
    let sid = field(&resp, "sessionId");
    let tok_solo = field(&resp, "solo");
    assert!(svc.validate_upload(&sid, b"solo", &tok_solo, 101, SENDER_IP).is_some(), "dup: solo file still uploadable");
}

#[test]
fn size_cap() {
    // Oversize declarations are rejected at prepare, not after a token was issued. Boundary:
    // exactly the cap is fine, cap+1 is skipped.
    let mut svc = make_service();
    let at_cap = IncomingFile { id: b"at", file_name: b"at.bin", size: MAX_FILE_BYTES };
    let over_cap = IncomingFile { id: b"over", file_name: b"over.bin", size: MAX_FILE_BYTES + 1 };
    assert_eq!(svc.prepare_upload(&[at_cap, over_cap], 0, SENDER_IP), PrepareStatus::Ok, "cap: request accepted");
    let resp = svc.build_prepare_response(1024).unwrap_or_default();
    assert!(contains(&resp, "\"at\""), "cap: exact cap accepted");
    assert!(!contains(&resp, "\"over\""), "cap: cap+1 skipped");

    let mut svc2 = make_service();
    assert_eq!(
        svc2.prepare_upload(&[over_cap], 0, SENDER_IP),
        PrepareStatus::Invalid,
        "cap: only oversize files is invalid"
    );
}

#[test]
fn files_cap() {
    // The session caps at MAX_FILES: the 17th id gets no token.
    let mut svc = make_service();
    let ids: Vec<String> = (0..=MAX_FILES).map(|i| format!("f{i}")).collect();
    let many: Vec<IncomingFile<'_>> = ids.iter().map(|id| file(id, "n.bin")).collect();
    assert_eq!(svc.prepare_upload(&many, 0, SENDER_IP), PrepareStatus::Ok, "files cap: request accepted");
    let resp = svc.build_prepare_response(3072).unwrap_or_default();
    assert!(contains(&resp, "\"f15\""), "files cap: 16th accepted");
    assert!(!contains(&resp, "\"f16\""), "files cap: 17th skipped");
}

#[test]
fn sender_address() {
    // The session binds to the prepare sender's address: upload and cancel from another
    // address fail (LocalSend v2: 403 for an invalid token or IP; the link is plain HTTP).
    const OTHER_IP: &str = "192.168.1.101";
    let mut svc = make_service();
    let one = [file("f1", "a.bin")];
    svc.prepare_upload(&one, 0, SENDER_IP);
    let (sid, tokens) = session_tokens(&svc, &["f1"]);
    assert!(svc.validate_upload(&sid, b"f1", &tokens[0], 1, OTHER_IP).is_none(), "ip: other host rejected");
    assert!(svc.validate_upload(&sid, b"f1", &tokens[0], 2, SENDER_IP).is_some(), "ip: prepare host accepted");
    assert!(!svc.cancel(&sid, OTHER_IP), "ip: cancel from other host rejected");
    assert!(svc.cancel(&sid, SENDER_IP), "ip: cancel from prepare host accepted");

    // A 32-bit view merges distinct IPv6 peers; full strings keep them distinct. An empty
    // conversion result never binds a session.
    const V6_A: &str = "fe80::1";
    const V6_B: &str = "fe80::2";
    let mut svc6 = make_service();
    svc6.prepare_upload(&one, 0, V6_A);
    let (sid6, tokens6) = session_tokens(&svc6, &["f1"]);
    assert!(svc6.validate_upload(&sid6, b"f1", &tokens6[0], 1, V6_B).is_none(), "ip: IPv6 other host rejected");
    assert!(svc6.validate_upload(&sid6, b"f1", &tokens6[0], 2, V6_A).is_some(), "ip: IPv6 prepare host accepted");
    assert!(svc6.validate_upload(&sid6, b"f1", &tokens6[0], 3, "").is_none(), "ip: empty client rejected");

    let mut svc0 = make_service();
    assert_eq!(svc0.prepare_upload(&one, 0, ""), PrepareStatus::Invalid, "ip: empty sender rejected");
    // "ip: null sender rejected": a &str cannot be null; the empty case above covers it.
}

#[test]
fn received_files() {
    // A received file no longer validates: a retry writes no duplicate, while a pending file in
    // the same session still uploads.
    let mut svc = make_service();
    let two = [file("f1", "a.bin"), file("f2", "b.bin")];
    svc.prepare_upload(&two, 0, SENDER_IP);
    let (sid, tokens) = session_tokens(&svc, &["f1", "f2"]);
    svc.mark_received(b"f1", 100);
    assert!(
        svc.validate_upload(&sid, b"f1", &tokens[0], 101, SENDER_IP).is_none(),
        "received: completed file rejected"
    );
    assert!(
        svc.validate_upload(&sid, b"f2", &tokens[1], 102, SENDER_IP).is_some(),
        "received: pending file still validates"
    );
}

#[test]
fn utf8_truncation() {
    // Truncation never splits a UTF-8 codepoint. 125 ASCII bytes + euro sign (bytes 125..127)
    // + ".x" = 130 bytes: the extension cut lands at 126, inside the euro sign, so the base
    // ends at 125.
    let mut name = vec![b'a'; 125];
    name.extend_from_slice("€.x".as_bytes());
    let out = sanitize_file_name(&name, 160);
    assert!(out.is_some(), "utf8: long multibyte name sanitized");
    let out = out.unwrap_or_default();
    assert_eq!(out.len(), 127, "utf8: base 125 + extension 2");
    assert_eq!(&out[125..], b".x", "utf8: extension kept");
    assert_eq!(out[124], b'a', "utf8: base ends on ASCII");

    // No-extension branch: 127 ASCII bytes + euro sign = 130 bytes. The cut at 128 lands
    // inside the euro sign, so it backs off to 127.
    let mut bare = vec![b'b'; 127];
    bare.extend_from_slice("€".as_bytes());
    let out = sanitize_file_name(&bare, 160);
    assert!(out.is_some(), "utf8: no-extension name sanitized");
    let out = out.unwrap_or_default();
    assert_eq!(out.len(), 127, "utf8: cut backed off the codepoint");
    assert_eq!(out[126], b'b', "utf8: ends on ASCII");
}

#[test]
fn worst_case_target() {
    // The worst-case upload target (percent-encoded 64-byte file id) is parsed and decoded in
    // full.
    let id = " ".repeat(64);
    let mut target = String::from("/api/localsend/v2/upload?sessionId=0123456789abcdef&fileId=");
    for byte in id.bytes() {
        target.push_str(&format!("%{byte:02X}"));
    }
    target.push_str("&token=0123456789abcdef");
    assert_eq!(target.len(), MAX_TARGET_LEN, "target: constant matches worst case");
    assert_eq!(match_route(b"POST", target.as_bytes()), Route::Upload, "target: worst case routes to upload");
    assert_eq!(
        query_param(target.as_bytes(), b"fileId", 65).as_deref(),
        Some(id.as_bytes()),
        "target: worst-case id decodes"
    );
}

#[test]
fn c_string_inputs_end_at_nul() {
    // Not in the C++ suite: the C++ functions see C strings, so input ends at the first NUL.
    assert_eq!(match_route(b"GET", b"/api/localsend/v2/info\0junk"), Route::Info);
    assert_eq!(query_param(b"/x?a=1\0&b=2", b"b", 80), None);
    assert_eq!(sanitize_file_name(b"evil.txt\0.epub", 160).as_deref(), Some(&b"evil.txt"[..]));
    let mut headers = HeaderParser::new();
    headers.feed(b"Content-Length: 5\0junk");
    assert!(headers.content_length == 5 && !headers.invalid);
}

#[test]
fn chunk_lines_take_high_bytes() {
    // Not in the C++ suite: bytes from 128 up pass in chunk extensions and trailers, as on the
    // device where `char` is unsigned (a signed-`char` host build of the C++ rejects them).
    let wire = b"1;n=\"\xC3\xA9\"\r\na\r\n0\r\nX: \xC3\xA9\r\n\r\n";
    let result = decode_chunks(wire, 1, 3);
    assert!(result.status == ChunkFeed::Complete && result.body == b"a");
}
