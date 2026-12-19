//! Conformance of the HTTP core: heads, framing, chunked bodies, pipelined requests, truncated
//! bodies, and the limits every service shares.

use std::io;
use std::time::Duration;

use paperust_net::http_core::{
    Body, BodyError, ChunkDecoder, ChunkFeed, Conn, Framing, HeadError, MAX_HEAD, MAX_HEADERS, MAX_TARGET, Transport,
    Version, parse_head,
};

/// A peer that sent `input`, in reads of at most `piece` bytes, then closed.
struct Peer {
    input: Vec<u8>,
    at: usize,
    piece: usize,
}

impl Peer {
    fn conn(input: &[u8], piece: usize) -> Conn<Self> {
        Conn::new(Self { input: input.to_vec(), at: 0, piece })
    }
}

impl Transport for Peer {
    fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        let count = buf.len().min(self.input.len() - self.at).min(self.piece);
        buf[..count].copy_from_slice(&self.input[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }

    fn write_within(&mut self, _: &[u8], _: Duration) -> io::Result<()> {
        Ok(())
    }
}

fn head(text: &str) -> Result<(Framing, bool), HeadError> {
    parse_head(text.as_bytes()).map(|head| (head.framing, head.keep_alive))
}

#[test]
fn request_lines() {
    let parsed = parse_head(b"POST /api/localsend/v2/upload?a=1&b=2 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert_eq!(parsed.method, b"POST");
    assert_eq!(parsed.target, b"/api/localsend/v2/upload?a=1&b=2");
    assert_eq!(parsed.path(), b"/api/localsend/v2/upload");
    assert_eq!(parsed.query(), Some(&b"a=1&b=2"[..]));
    assert_eq!(parsed.version, Version::Http11);
    assert_eq!(parsed.header("host"), Some(&b"x"[..]));
    for (line, error) in [
        ("no-spaces-here", HeadError::Malformed),
        (" /leading-space HTTP/1.1", HeadError::Malformed),
        ("POST /missing-version", HeadError::Malformed),
        ("POST /x ", HeadError::Malformed),
        ("POST  /x HTTP/1.1", HeadError::Malformed),
        ("GET /x HTTP/2.0", HeadError::Malformed),
        ("GET /x http/1.1", HeadError::Malformed),
        ("G(T /x HTTP/1.1", HeadError::Malformed),
        ("GET /a b HTTP/1.1", HeadError::Malformed),
        ("GET /\x01 HTTP/1.1", HeadError::Malformed),
        ("GET /x\r HTTP/1.1", HeadError::Malformed),
        ("VERYLONGMETHODNAME /x HTTP/1.1", HeadError::Malformed),
    ] {
        assert_eq!(head(&format!("{line}\r\n\r\n")).unwrap_err(), error, "{line:?}");
    }
    let longest = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_TARGET - 1));
    assert!(head(&longest).is_ok(), "a target of the longest length");
    let longer = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_TARGET));
    assert_eq!(head(&longer).unwrap_err(), HeadError::UriTooLong);
    // Bare LF line endings are taken.
    assert!(head("GET / HTTP/1.0\nHost: x\n\n").is_ok());
}

#[test]
fn header_fields() {
    let fields = format!("GET / HTTP/1.1\r\n{}\r\n", "X-F: y\r\n".repeat(MAX_HEADERS));
    assert!(head(&fields).is_ok(), "{MAX_HEADERS} fields");
    let more = format!("GET / HTTP/1.1\r\n{}\r\n", "X-F: y\r\n".repeat(MAX_HEADERS + 1));
    assert_eq!(head(&more).unwrap_err(), HeadError::TooLarge);
    for field in
        ["No colon", "Space before : colon", " Folded: line", "Bad\x01Name: x", "X: a\x00b", "X: a\rb", ": empty name"]
    {
        assert_eq!(head(&format!("GET / HTTP/1.1\r\n{field}\r\n\r\n")).unwrap_err(), HeadError::Malformed, "{field:?}");
    }
    // Values keep inner whitespace and high bytes; tabs pass.
    let parsed = parse_head("GET / HTTP/1.1\r\nX-Name:  \t a \t b\u{e9} \r\n\r\n".as_bytes()).unwrap();
    assert_eq!(parsed.header("x-name"), Some("a \t b\u{e9}".as_bytes()));
    let names: Vec<_> = parse_head(b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\nA: 3\r\n\r\n")
        .unwrap()
        .headers()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(names, [b"A", b"B", b"A"]);
}

#[test]
fn framing() {
    let ok = |text: &str| head(text).unwrap().0;
    assert_eq!(ok("POST / HTTP/1.1\r\nContent-Length: 17\r\n\r\n"), Framing::Length(17));
    assert_eq!(ok("POST / HTTP/1.1\r\ncontent-length: \t17 \r\n\r\n"), Framing::Length(17));
    assert_eq!(ok("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n"), Framing::None);
    assert_eq!(ok("POST / HTTP/1.1\r\n\r\n"), Framing::None);
    assert_eq!(ok("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), Framing::Chunked);
    assert_eq!(ok("POST / HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n"), Framing::Chunked);
    for (fields, case) in [
        ("Content-Length: 17\r\nTransfer-Encoding: chunked", "Content-Length and Transfer-Encoding"),
        ("Transfer-Encoding: chunked\r\nContent-Length: 17", "the reverse"),
        ("Content-Length: 17\r\nContent-Length: 17", "a repeated Content-Length"),
        ("Content-Length: 4\r\nContent-Length: 5", "two lengths"),
        ("Content-Length: 18446744073709551616", "an overflowing length"),
        ("Content-Length: 12junk", "a length with junk"),
        ("Content-Length: +1", "a signed length"),
        ("Content-Length: ", "an empty length"),
        ("Transfer-Encoding: gzip, chunked", "an unsupported coding"),
        ("Transfer-Encoding: chunked, chunked", "chunked twice"),
        ("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked", "a repeated Transfer-Encoding"),
        ("Transfer-Encoding: identity", "identity"),
    ] {
        assert_eq!(head(&format!("POST / HTTP/1.1\r\n{fields}\r\n\r\n")).unwrap_err(), HeadError::Framing, "{case}");
    }
}

#[test]
fn keep_alive_and_expect() {
    assert!(head("GET / HTTP/1.1\r\n\r\n").unwrap().1);
    assert!(!head("GET / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap().1);
    assert!(!head("GET / HTTP/1.1\r\nConnection: Keep-Alive, Close\r\n\r\n").unwrap().1);
    assert!(!head("GET / HTTP/1.0\r\n\r\n").unwrap().1);
    assert!(head("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").unwrap().1);
    assert!(parse_head(b"POST / HTTP/1.1\r\nExpect: 100-Continue\r\n\r\n").unwrap().expect_continue);
    assert!(!parse_head(b"POST / HTTP/1.1\r\nExpect: 200-ok\r\n\r\n").unwrap().expect_continue);
}

/// Reads one request from `conn`: its target and body.
fn request<T: Transport>(conn: &mut Conn<T>) -> Result<(Vec<u8>, Vec<u8>), String> {
    let head = conn.read_head().map_err(|error| format!("{error:?}"))?;
    let (target, framing) = (head.target.to_vec(), head.framing);
    let mut body = Body::new(conn, framing, u64::MAX);
    let mut data = Vec::new();
    loop {
        let available = body.fill_buf().map_err(|error| format!("{error:?}"))?;
        if available.is_empty() {
            break;
        }
        data.extend_from_slice(available);
        let count = available.len();
        body.consume(count);
    }
    Ok((target, data))
}

#[test]
fn pipelined_requests_keep_their_bodies_apart() {
    let wire = b"\r\nPOST /1 HTTP/1.1\r\nContent-Length: 5\r\n\r\nhelloPOST /2 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\nT: v\r\n\r\nGET /3 HTTP/1.1\r\n\r\n\r\nPOST /4 HTTP/1.1\r\nContent-Length: 2\r\n\r\nok";
    for piece in 1..=wire.len() {
        let mut conn = Peer::conn(wire, piece);
        let got: Vec<_> = (0..4).map(|_| request(&mut conn).unwrap()).collect();
        let expected: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b"/1".to_vec(), b"hello".to_vec()),
            (b"/2".to_vec(), b"abcde".to_vec()),
            (b"/3".to_vec(), Vec::new()),
            (b"/4".to_vec(), b"ok".to_vec()),
        ];
        assert_eq!(got, expected, "piece {piece}");
        assert_eq!(conn.read_head().unwrap_err(), HeadError::Closed, "piece {piece}");
    }
}

#[test]
fn heads_that_cannot_be_read() {
    let error = |wire: &[u8]| Peer::conn(wire, 7).read_head().unwrap_err();
    assert_eq!(error(b""), HeadError::Closed);
    assert_eq!(error(b"\r\n\r\n"), HeadError::Closed);
    assert_eq!(error(b"GET / HTTP/1.1\r\nHost: x\r\n"), HeadError::Cut, "cut in the middle");
    let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "x".repeat(MAX_HEAD));
    assert_eq!(error(big.as_bytes()), HeadError::TooLarge);
    let line = format!("GET /{}", "x".repeat(MAX_HEAD));
    assert_eq!(error(line.as_bytes()), HeadError::UriTooLong);
    assert_eq!(HeadError::TooLarge.status(), Some(431));
    assert_eq!(HeadError::Failed.status(), None);
}

/// Reads a whole body of `framing` from `wire`, in reads of `piece`, through a buffer of
/// `max` bytes.
fn read_body(wire: &[u8], framing: Framing, piece: usize, max: usize) -> Result<Vec<u8>, BodyError> {
    let mut conn = Peer::conn(wire, piece).with_max_buffer(max);
    let mut body = Body::new(&mut conn, framing, u64::MAX);
    let mut data = Vec::new();
    let mut buf = [0u8; 5];
    loop {
        match body.read(&mut buf)? {
            0 => return Ok(data),
            n => data.extend_from_slice(&buf[..n]),
        }
    }
}

#[test]
fn chunked_bodies_decode_however_they_are_split() {
    let wire: &[u8] =
        b"4 \t; name = \"a;b\\\"c\" \t; flag; token=value\r\nWiki\r\n5\r\npedia\r\nF\r\n in\r\n\r\n chunks.\r\n0\r\nX-Checksum: ok\r\n\r\n";
    for piece in 1..=wire.len() {
        for max in [16, 64, 4096] {
            assert_eq!(
                read_body(wire, Framing::Chunked, piece, max).as_deref(),
                Ok(&b"Wikipedia in\r\n\r\n chunks."[..]),
                "piece {piece} buffer {max}"
            );
        }
    }
}

#[test]
fn chunked_edge_cases() {
    let body = |wire: &str| read_body(wire.as_bytes(), Framing::Chunked, 3, 4096);
    assert_eq!(body("0\r\n\r\n").as_deref(), Ok(&b""[..]), "empty body");
    assert_eq!(body("3;x=1\r\nabc\r\n0\r\n\r\n").as_deref(), Ok(&b"abc"[..]), "an extension");
    assert_eq!(body("3\r\nabc\r\n0\r\nX-Foo: bar\r\n\r\n").as_deref(), Ok(&b"abc"[..]), "a trailer");
    assert_eq!(body("A\r\n0123456789\r\n0\r\n\r\n").as_deref(), Ok(&b"0123456789"[..]), "upper-case hex");
    let trailers = |n: usize| format!("3\r\nabc\r\n0\r\n{}\r\n", "X-F: y\r\n".repeat(n));
    assert!(body(&trailers(32)).is_ok(), "32 trailer fields");
    for (wire, case) in [
        ("3\r\nabc\r\n0garbage\r\n\r\n", "junk after the last size"),
        ("3\r\nabc0\r\n\r\n", "no line break after the data"),
        ("3\r\nabc\r\nx\r\n0\r\n\r\n", "a size that is no number"),
        ("1;=x\r\na\r\n0\r\n\r\n", "an extension without a name"),
        ("1;name=\"open\r\na\r\n0\r\n\r\n", "an unterminated quoted value"),
        ("-1\r\na\r\n0\r\n\r\n", "a negative size"),
        ("10000000000000000\r\n", "an overflowing size"),
        (" 3\r\nabc\r\n0\r\n\r\n", "space before the size"),
        ("3\nabc\r\n0\r\n\r\n", "a bare LF after the size"),
        ("3\r\nabc\r\n0\r\nBad Trailer\r\n\r\n", "a malformed trailer"),
        (&trailers(33), "33 trailer fields"),
        (&format!("{}\r\n", "1".repeat(128)), "a size line too long"),
    ] {
        assert_eq!(body(wire), Err(BodyError::Framing), "{case}");
    }
    for (wire, case) in [
        ("3\r\nabc\r\n0\r\n", "no blank line after the last chunk"),
        ("5\r\nab", "data cut"),
        ("3\r\nabc", "cut after the data"),
        ("", "nothing"),
    ] {
        assert_eq!(body(wire), Err(BodyError::Cut), "{case}");
    }
}

#[test]
fn a_framing_failure_latches() {
    let mut conn = Peer::conn(b"3\r\nabc\r\nx\r\n0\r\n\r\n", 64);
    let mut body = Body::new(&mut conn, Framing::Chunked, u64::MAX);
    let mut buf = [0u8; 8];
    assert_eq!(body.read(&mut buf), Ok(3));
    assert_eq!(body.read(&mut buf), Err(BodyError::Framing));
    assert_eq!(body.read(&mut buf), Err(BodyError::Framing), "a valid zero chunk later does not resync");
}

#[test]
fn identity_bodies_end_at_their_length_and_fail_when_cut() {
    for piece in 1..12 {
        assert_eq!(read_body(b"hello worldNEXT", Framing::Length(11), piece, 16).as_deref(), Ok(&b"hello world"[..]));
        assert_eq!(read_body(b"hello", Framing::Length(11), piece, 16), Err(BodyError::Cut), "piece {piece}");
    }
    assert_eq!(read_body(b"ignored", Framing::None, 3, 16).as_deref(), Ok(&b""[..]));
}

#[test]
fn a_body_past_its_cap_ends_there() {
    let mut conn = Peer::conn(&[7; 100], 9);
    let mut body = Body::new(&mut conn, Framing::Length(100), 40);
    assert!(body.drain());
    assert!(body.exceeded_cap());
    assert!(body.bytes_consumed() > 40 && body.bytes_consumed() < 100);
    let mut buf = [0u8; 4];
    assert_eq!(body.read(&mut buf), Ok(0));
}

#[test]
fn an_exact_chunked_body_fails_before_the_chunk_past_its_size() {
    let mut conn = Peer::conn(b"2\r\nab\r\n4\r\ncdef\r\n0\r\n\r\n", 64);
    let mut body = Body::exact(&mut conn, Framing::Chunked, 4);
    assert_eq!(body.fill_buf().map(<[u8]>::to_vec), Ok(b"ab".to_vec()));
    body.consume(2);
    assert_eq!(body.fill_buf().map(<[u8]>::to_vec), Err(BodyError::Framing));
    let mut conn = Peer::conn(b"2\r\nab\r\n0\r\n\r\n", 64);
    let mut body = Body::exact(&mut conn, Framing::Chunked, 4);
    assert!(!body.drain(), "a body short of its size");
}

#[test]
fn the_chunk_decoder_decodes_in_place() {
    let mut wire = b"40\r\n".to_vec();
    wire.extend_from_slice(&[b'x'; 64]);
    wire.extend_from_slice(b"\r\n3\r\nend\r\n0\r\nX-Note:\tok\r\n\r\n");
    let size = wire.len();
    let mut decoder = ChunkDecoder::unbounded();
    let step = decoder.feed_in_place(&mut wire, size);
    assert_eq!((step.status, step.used, step.produced), (ChunkFeed::Complete, size, 67));
    assert_eq!(&wire[64..67], b"end");
}

/// A peer that sends `data`, then nothing, without closing.
struct Quiet {
    data: Vec<u8>,
}

impl Transport for Quiet {
    fn read_within(&mut self, buf: &mut [u8], _wait: Duration) -> io::Result<usize> {
        if self.data.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let n = self.data.len().min(buf.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data.drain(..n);
        Ok(n)
    }

    fn write_within(&mut self, _data: &[u8], _wait: Duration) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_peer_that_sends_nothing_is_closed_without_an_answer() {
    let error = |wire: &[u8]| {
        Conn::new(Quiet { data: wire.to_vec() }).with_stall(Duration::from_millis(5)).read_head().unwrap_err()
    };
    assert_eq!(error(b""), HeadError::Closed, "an idle connection");
    assert_eq!(error(b"G"), HeadError::TimedOut, "a head begun");
    assert_eq!(error(b"\r\n"), HeadError::TimedOut, "even blank lines are bytes");
    let mut conn = Conn::new(Quiet { data: b"GET / HTTP/1.1\r\n\r\n".to_vec() }).with_stall(Duration::from_millis(5));
    assert!(conn.read_head().is_ok());
    assert_eq!(conn.read_head().unwrap_err(), HeadError::Closed, "idle after a keep-alive request");
}
