//! The cases of `IppTest.cpp`: parser, body framing, raster decoder, page scaler, print
//! service and full HTTP -> IPP -> raster round trips over an in-memory transport. One test
//! per C++ block; the assert messages are the C++ expectation messages.

use std::io;

use paperust_net::ipp::http::HttpConnection;
use paperust_net::ipp::parser::{self, Request};
use paperust_net::ipp::proto;
use paperust_net::ipp::raster::{DecodeResult, MAX_HEIGHT_PX, PageSink, RasterDecoder};
use paperust_net::ipp::scaler::{PageScaler, ScaledPageSink};
use paperust_net::ipp::service::{Service, ServiceConfig};
use paperust_net::ipp::transport::{BodyReader, ByteReader, Transport};

const CAP: u64 = 1 << 20;

/// `MemTransport`: one side reads what the other side wrote.
struct MemTransport {
    /// Peer -> server.
    inbound: Vec<u8>,
    /// Server -> peer.
    outbound: Vec<u8>,
    in_pos: usize,
    /// Simulates small transport buffers.
    max_read_chunk: usize,
}

impl MemTransport {
    fn new(inbound: Vec<u8>) -> Self {
        Self { inbound, outbound: Vec::new(), in_pos: 0, max_read_chunk: usize::MAX }
    }
}

impl Transport for MemTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.in_pos >= self.inbound.len() {
            return Ok(0);
        }
        let n = (self.inbound.len() - self.in_pos).min(buf.len()).min(self.max_read_chunk);
        buf[..n].copy_from_slice(&self.inbound[self.in_pos..self.in_pos + n]);
        self.in_pos += n;
        Ok(n)
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        self.outbound.extend_from_slice(buf);
        Ok(())
    }
}

fn put_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn put_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn put_string(v: &mut Vec<u8>, s: &str) {
    put_u16(v, s.len() as u16);
    v.extend_from_slice(s.as_bytes());
}

/// The request header: version 1.1, the operation and the request id.
fn head(v: &mut Vec<u8>, op: u16, request_id: u32) {
    v.push(1);
    v.push(1);
    put_u16(v, op);
    put_u32(v, request_id);
}

/// `putPrefix`: the mandatory operation-attribute prefix every valid request opens with.
fn put_prefix(v: &mut Vec<u8>) {
    v.push(proto::TAG_OPERATION_ATTRS);
    v.push(proto::VTAG_CHARSET);
    put_string(v, "attributes-charset");
    put_string(v, "utf-8");
    v.push(proto::VTAG_NATURAL_LANG);
    put_string(v, "attributes-natural-language");
    put_string(v, "en");
}

/// `buildIppRequest`: header, operation group, end tag and the document.
fn build_ipp_request(op: u16, request_id: u32, document_format: Option<&str>, doc: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    head(&mut v, op, request_id);
    put_prefix(&mut v);
    if let Some(format) = document_format {
        v.push(proto::VTAG_MIME_TYPE);
        put_string(&mut v, "document-format");
        put_string(&mut v, format);
    }
    v.push(proto::TAG_END_OF_ATTRS);
    v.extend_from_slice(doc);
    v
}

/// `makeUrfHeader`: a one-page URF stream header, 300 dpi, `w` x `h` pixels.
fn make_urf_header_with(w: u32, h: u32, bpp: u8, cspace: u8) -> Vec<u8> {
    let mut doc = Vec::new();
    put_u32(&mut doc, proto::SYNC_APPLE);
    doc.extend_from_slice(b"AST\0");
    put_u32(&mut doc, 1);
    let mut hdr = vec![0u8; proto::URF_HDR_SIZE];
    hdr[proto::URF_OFF_BPP] = bpp;
    hdr[proto::URF_OFF_COLORSPACE] = cspace;
    hdr[12..16].copy_from_slice(&w.to_be_bytes());
    hdr[16..20].copy_from_slice(&h.to_be_bytes());
    hdr[22] = 0x01;
    hdr[23] = 0x2C;
    doc.extend_from_slice(&hdr);
    doc
}

/// `makeUrfHeader` with the defaults: sGray, 8 bpp.
fn make_urf_header(w: u32, h: u32) -> Vec<u8> {
    make_urf_header_with(w, h, 8, 0)
}

/// `appendBlackRow`: one black row of two pixels through one PackBits repeat run.
fn append_black_row(doc: &mut Vec<u8>) {
    doc.extend_from_slice(&[0, 1, 0]);
}

/// A 2x2 black URF page, the document of most service cases.
fn black_page() -> Vec<u8> {
    let mut doc = make_urf_header(2, 2);
    append_black_row(&mut doc);
    append_black_row(&mut doc);
    doc
}

/// A PWG stream: sync `RaS2`, a 1796-byte page header with `fields` (absolute offsets, BE
/// u32), and one 2-pixel row of gray 40.
fn pwg_doc(fields: &[(usize, u32)]) -> Vec<u8> {
    let mut doc = b"RaS2".to_vec();
    let mut hdr = vec![0u8; 1796];
    for &(off, v) in fields {
        hdr[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }
    doc.extend_from_slice(&hdr);
    doc.extend_from_slice(&[0, 1, 40]);
    doc
}

/// Runs `f` on an identity body of `len` bytes over `input`, capped at 1 MB.
fn with_body<R>(input: Vec<u8>, len: u64, f: impl FnOnce(&mut BodyReader<'_, MemTransport>) -> R) -> R {
    let mut reader = ByteReader::new(MemTransport::new(input));
    let mut body = BodyReader::new(&mut reader, false, len, CAP);
    f(&mut body)
}

/// Parses `v` as a whole identity body.
fn parse_bytes(v: Vec<u8>) -> (bool, Request) {
    let len = v.len() as u64;
    let mut parsed = Request::default();
    let ok = with_body(v, len, |body| parser::parse(body, &mut parsed));
    (ok, parsed)
}

/// Decodes `doc` as a whole identity body into `sink`.
fn decode_into<P: PageSink>(sink: P, doc: Vec<u8>, max_pages: u32) -> DecodeResult {
    let len = doc.len() as u64;
    let mut decoder = RasterDecoder::new(sink);
    with_body(doc, len, |body| decoder.decode(body, max_pages, 0))
}

/// The IPP status of a response of `n` bytes in `out`; 0xFFFF when it has none.
fn status_of(out: &[u8], n: usize) -> u16 {
    if n >= 4 { u16::from_be_bytes([out[2], out[3]]) } else { 0xFFFF }
}

/// Lets `service` handle `req` with an empty body.
fn handle_empty(service: &mut Service<RecordingScaledSink>, req: &Request, out: &mut [u8]) -> usize {
    with_body(Vec::new(), 0, |body| service.handle(req, body, out, 1))
}

/// Parses `v` into a request preset with `op` and `request_id`, then lets `service` handle
/// it with the rest of the body.
fn parse_and_handle(
    service: &mut Service<RecordingScaledSink>,
    v: Vec<u8>,
    op: u16,
    request_id: u32,
    out: &mut [u8],
) -> usize {
    let len = v.len() as u64;
    with_body(v, len, |body| {
        let mut req = Request { operation_id: op, request_id, ..Request::default() };
        // The C++ ignores the parse result here.
        let _ = parser::parse(body, &mut req);
        service.handle(&req, body, out, 1)
    })
}

/// Prints one 2x2 black page as job `request_id`; the status.
fn print_black_page(service: &mut Service<RecordingScaledSink>, request_id: u32, out: &mut [u8]) -> u16 {
    let doc = black_page();
    let len = doc.len() as u64;
    let job = Request { operation_id: proto::OP_PRINT_JOB, request_id, ..Request::default() };
    let n = with_body(doc, len, |body| service.handle(&job, body, out, 1));
    status_of(out, n)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    find(haystack, needle.as_bytes()).is_some()
}

/// The HTTP request with an identity body.
fn http_post(ipp: &[u8]) -> Vec<u8> {
    let mut wire =
        format!("POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n", ipp.len())
            .into_bytes();
    wire.extend_from_slice(ipp);
    wire
}

/// Serves `wire` on one connection, the clock at 1 s; everything the server wrote.
fn serve_wire(service: &mut Service<RecordingScaledSink>, wire: Vec<u8>, max_read_chunk: usize) -> Vec<u8> {
    let max_job_bytes = 8 * 1024 * 1024;
    serve_wire_capped(service, wire, max_read_chunk, max_job_bytes)
}

fn serve_wire_capped(
    service: &mut Service<RecordingScaledSink>,
    wire: Vec<u8>,
    max_read_chunk: usize,
    max_job_bytes: u32,
) -> Vec<u8> {
    let mut io = MemTransport::new(wire);
    io.max_read_chunk = max_read_chunk;
    HttpConnection::new(service, max_job_bytes).serve(&mut io, || 1);
    io.outbound
}

/// The IPP status of an HTTP response: the body opens with a two-byte version.
fn http_ipp_status(resp: &[u8]) -> Option<u16> {
    let body_off = find(resp, b"\r\n\r\n")?;
    (resp.len() >= body_off + 8).then(|| u16::from_be_bytes([resp[body_off + 6], resp[body_off + 7]]))
}

fn count(haystack: &[u8], needle: &str) -> usize {
    haystack.windows(needle.len()).filter(|window| *window == needle.as_bytes()).count()
}

#[derive(Debug, Default)]
struct Page {
    w: u32,
    h: u32,
    dpi: u32,
    rows: Vec<Vec<u8>>,
    repeats: Vec<u32>,
}

/// `RecordingSink`.
#[derive(Debug, Default)]
struct RecordingSink {
    pages: Vec<Page>,
    end_ok: bool,
    ends: i32,
}

impl PageSink for RecordingSink {
    fn on_page_begin(&mut self, w: u32, h: u32, dpi: u32, _index: u32) -> bool {
        self.pages.push(Page { w, h, dpi, ..Page::default() });
        true
    }

    fn on_row(&mut self, gray: &[u8], repeat: u32) -> bool {
        if let Some(page) = self.pages.last_mut() {
            page.rows.push(gray.to_vec());
            page.repeats.push(repeat);
        }
        true
    }

    fn on_page_end(&mut self, ok: bool) {
        self.end_ok = ok;
        self.ends += 1;
    }
}

/// `RecordingScaledSink`.
#[derive(Debug)]
struct RecordingScaledSink {
    begins: i32,
    box_x: i32,
    box_y: i32,
    box_w: i32,
    box_h: i32,
    row_y: Vec<i32>,
    row_x: Vec<i32>,
    row_w: Vec<i32>,
    row_set_bits: Vec<i32>,
    ends: i32,
    accepted: i32,
    end_ok: bool,
}

impl Default for RecordingScaledSink {
    fn default() -> Self {
        Self {
            begins: 0,
            box_x: -1,
            box_y: -1,
            box_w: -1,
            box_h: -1,
            row_y: Vec::new(),
            row_x: Vec::new(),
            row_w: Vec::new(),
            row_set_bits: Vec::new(),
            ends: 0,
            accepted: 0,
            end_ok: false,
        }
    }
}

impl ScaledPageSink for RecordingScaledSink {
    fn on_scaled_page_begin(&mut self, _page_index: u32, x: i32, y: i32, w: i32, h: i32) -> bool {
        self.begins += 1;
        self.box_x = x;
        self.box_y = y;
        self.box_w = w;
        self.box_h = h;
        true
    }

    fn on_scaled_row(&mut self, y: i32, x: i32, row_bits: &[u8], width: i32) -> bool {
        let set = (0..width as usize).filter(|i| row_bits[i >> 3] & (0x80 >> (i & 7)) != 0).count();
        self.row_y.push(y);
        self.row_x.push(x);
        self.row_w.push(width);
        self.row_set_bits.push(set as i32);
        true
    }

    fn on_scaled_page_end(&mut self, ok: bool, _page_index: u32) {
        self.ends += 1;
        self.end_ok = ok;
    }

    fn on_job_accepted(&mut self) {
        self.accepted += 1;
    }
}

fn new_service(cfg: ServiceConfig, page_w: i32, page_h: i32) -> Service<RecordingScaledSink> {
    Service::new(cfg, RecordingScaledSink::default(), page_w, page_h)
}

/// A config whose printer uri is the one the job-uri cases use.
fn config_8_1() -> ServiceConfig {
    ServiceConfig { printer_uri: "ipp://192.168.8.1:631/ipp/print".to_string(), ..ServiceConfig::default() }
}

// --- IppParser ---

#[test]
fn parse_valid_request() {
    let req = build_ipp_request(proto::OP_PRINT_JOB, 42, Some("image/urf"), &[0xAA]);
    let len = req.len() as u64;
    with_body(req, len, |body| {
        let mut parsed = Request::default();
        assert!(parser::parse(body, &mut parsed), "parse: valid request parses");
        assert_eq!(proto::OP_PRINT_JOB, parsed.operation_id, "parse: operation id");
        assert_eq!(42, parsed.request_id, "parse: request id");
        assert_eq!(parsed.document_format, b"image/urf", "parse: document-format extracted");
        let mut doc_byte = [0u8; 1];
        assert!(body.read_exact(&mut doc_byte) && doc_byte[0] == 0xAA, "parse: positioned at document data");
    });
}

#[test]
fn parse_truncated_stream() {
    // An empty stream.
    let mut parsed = Request::default();
    assert!(!with_body(Vec::new(), 0, |body| parser::parse(body, &mut parsed)), "parse: truncated stream rejected");
}

#[test]
fn parse_embedded_nul_in_name() {
    // A NUL inside a declared name must not alias a real attribute through strcmp:
    // "job-id\0evil" has to be rejected, not parsed as job-id.
    let mut v = Vec::new();
    head(&mut v, proto::OP_GET_JOB_ATTRS, 9);
    put_prefix(&mut v);
    v.push(proto::VTAG_INTEGER);
    // The declared name length covers "job-id\0evi".
    put_u16(&mut v, 10);
    v.extend_from_slice(&b"job-id\0evil"[..10]);
    put_u16(&mut v, 4);
    put_u32(&mut v, 1);
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "parse: embedded NUL in name rejected");
}

#[test]
fn parse_name_grammar_and_values() {
    // The RFC name grammar: a leading digit is invalid.
    let name_rejected = |name: &[u8], label: &str| {
        let mut v = Vec::new();
        head(&mut v, proto::OP_PRINT_JOB, 11);
        put_prefix(&mut v);
        v.push(proto::VTAG_INTEGER);
        put_u16(&mut v, name.len() as u16);
        v.extend_from_slice(name);
        put_u16(&mut v, 4);
        put_u32(&mut v, 1);
        v.push(proto::TAG_END_OF_ATTRS);
        assert!(!parse_bytes(v).0, "{label}");
    };
    name_rejected(b"1bad", "parse: leading digit in name rejected");
    name_rejected(b"Bad", "parse: uppercase start of name rejected");
    // A skipped name tail may not carry a NUL either.
    let mut long_name = vec![b'a'; 60];
    long_name[55] = 0;
    name_rejected(&long_name, "parse: NUL in skipped name tail rejected");

    // An additional value cannot cross a group delimiter.
    let mut v = Vec::new();
    head(&mut v, proto::OP_PRINT_JOB, 12);
    put_prefix(&mut v);
    v.push(proto::TAG_JOB_ATTRS);
    v.push(proto::VTAG_INTEGER);
    // An empty name with no prior attribute in this group.
    put_u16(&mut v, 0);
    put_u16(&mut v, 4);
    put_u32(&mut v, 1);
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "parse: orphan value after delimiter rejected");

    // document-format: a NUL in the value must not alias image/urf.
    let mut v = Vec::new();
    head(&mut v, proto::OP_PRINT_JOB, 13);
    put_prefix(&mut v);
    v.push(proto::VTAG_MIME_TYPE);
    put_string(&mut v, "document-format");
    let evil_fmt = b"image/urf\0x";
    put_u16(&mut v, evil_fmt.len() as u16);
    v.extend_from_slice(evil_fmt);
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "parse: NUL in document-format rejected");

    // job-id zero is out of range.
    let mut v = Vec::new();
    head(&mut v, proto::OP_CANCEL_JOB, 14);
    put_prefix(&mut v);
    v.push(proto::VTAG_INTEGER);
    put_string(&mut v, "job-id");
    put_u16(&mut v, 4);
    put_u32(&mut v, 0);
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "parse: zero job-id rejected");
}

/// A body read as the C++ `int`: the byte count, or -1 on an error.
fn read_code(body: &mut BodyReader<'_, MemTransport>, buf: &mut [u8]) -> i64 {
    body.read(buf).map_or(-1, |n| n as i64)
}

#[test]
fn chunked_framing() {
    // Chunked framing: the data chunk reads back, then the framing verdict comes from the
    // second read.
    let chunked_second_read = |wire: &str, name: &str, expected: i64| {
        let mut reader = ByteReader::new(MemTransport::new(wire.as_bytes().to_vec()));
        let mut body = BodyReader::new(&mut reader, true, 0, CAP);
        let mut buf = [0u8; 8];
        let data = read_code(&mut body, &mut buf);
        let after = read_code(&mut body, &mut buf);
        // Precondition: the data chunk arrived.
        assert_eq!(data, 3, "{name}");
        assert_eq!(expected, after, "{name}");
    };
    // "0garbage" is not a valid terminating chunk.
    chunked_second_read("3\r\nabc\r\n0garbage\r\n\r\n", "chunks: 0garbage terminator rejected", -1);
    // The latch must hold on a third read: without it, this body resyncs on the trailing
    // valid zero chunk and returns 0.
    {
        let mut reader = ByteReader::new(MemTransport::new(b"3\r\nabc\r\nx\r\n0\r\n\r\n".to_vec()));
        let mut body = BodyReader::new(&mut reader, true, 0, CAP);
        let mut buf = [0u8; 8];
        read_code(&mut body, &mut buf);
        read_code(&mut body, &mut buf);
        assert_eq!(-1, read_code(&mut body, &mut buf), "chunks: latch holds on third read");
    }
    // A legal semicolon chunk extension terminates cleanly.
    chunked_second_read("3;x=1\r\nabc\r\n0\r\n\r\n", "chunks: chunk extension accepted", 0);
    // Truncated trailer: no final empty line, so the body is incomplete.
    chunked_second_read("3\r\nabc\r\n0\r\n", "chunks: missing trailer terminator rejected", -1);
    // A full trailer section terminates the body cleanly.
    chunked_second_read("3\r\nabc\r\n0\r\nX-Foo: bar\r\n\r\n", "chunks: trailer fields consumed", 0);
    // A payload chunk must end with a line break before the next size line.
    chunked_second_read("3\r\nabc0\r\n\r\n", "chunks: missing payload terminator rejected", -1);
    // A framing failure latches: a later valid zero chunk cannot resync.
    chunked_second_read("3\r\nabc\r\nx\r\n0\r\n\r\n", "chunks: framing failure latched", -1);
    // Endless trailer fields exceed the line budget.
    let trailers = |n: usize| format!("3\r\nabc\r\n0\r\n{}\r\n", "X-F: y\r\n".repeat(n));
    chunked_second_read(&trailers(40), "chunks: trailer budget enforced", -1);
    // The budget allows exactly 32 trailer fields; 33 fails.
    chunked_second_read(&trailers(32), "chunks: 32 trailer fields complete", 0);
    // The C++ block builds the 33-field wire but never checks it; the check follows its
    // comment.
    chunked_second_read(&trailers(33), "chunks: 33 trailer fields rejected", -1);
}

#[test]
fn read_line_edge_cr() {
    // readLine strips the CR when the line break lands at the buffer edge.
    let mut reader = ByteReader::new(MemTransport::new(b"ab\r\ncd\r\n".to_vec()));
    let mut line = Vec::new();
    assert!(reader.read_line(&mut line, 4) && line == b"ab", "readline: edge CR stripped");
    let mut line2 = Vec::new();
    assert!(reader.read_line(&mut line2, 8) && line2 == b"cd", "readline: next line intact");
}

// --- RasterDecoder ---

#[test]
fn urf_literal_and_repeat_rows() {
    // A URF page with literal + repeat rows.
    let mut doc = make_urf_header(4, 3);
    // Row 1: 4 literal pixels (control = 257-4 = 253), a single line.
    doc.extend_from_slice(&[0, 253, 10, 20, 30, 40]);
    // Rows 2+3: 4 repeats of pixel 200, line repeat byte 1 = two lines.
    doc.extend_from_slice(&[1, 3, 200]);
    let mut sink = RecordingSink::default();
    assert_eq!(decode_into(&mut sink, doc, 1), DecodeResult::Ok, "urf: decodes ok");
    assert!(sink.pages.len() == 1 && sink.pages[0].rows.len() == 2, "urf: page and rows decoded");
    let page = &sink.pages[0];
    assert_eq!(4, page.w, "urf: width");
    assert_eq!(3, page.h, "urf: height");
    assert_eq!(300, page.dpi, "urf: dpi");
    assert_eq!(1, page.repeats[0], "urf: single line forwarded");
    assert_eq!(2, page.repeats[1], "urf: line repeat forwarded");
    assert_eq!(page.rows[0], [10, 20, 30, 40], "urf: literal row values");
    assert_eq!(page.rows[1], [200, 200, 200, 200], "urf: repeat row values");
    assert!(sink.end_ok && sink.ends == 1, "urf: page end ok");
}

#[test]
fn urf_colorspace_mismatch() {
    // A bpp/colorspace mismatch must be rejected, not misdecoded: sGray with 24 bpp.
    let doc = make_urf_header_with(4, 2, 24, 0);
    assert_eq!(
        decode_into(RecordingSink::default(), doc, 1),
        DecodeResult::FormatError,
        "urf: cs/bpp mismatch rejected"
    );
}

#[test]
fn urf_height_bounds() {
    // Height-bound fixtures with a valid nonzero width, dpi, and color space, so only the
    // height guard can decide the outcome.
    {
        // One over the bound: rejected before any row is decoded.
        let mut sink = RecordingSink::default();
        let r = decode_into(&mut sink, make_urf_header(4, MAX_HEIGHT_PX + 1), 1);
        assert_eq!(r, DecodeResult::TooWide, "urf: height over bound rejected");
        assert!(sink.pages.is_empty(), "urf: over-height page never begins");
    }
    {
        // Exactly at the bound: accepted. Rows are white-fill opcodes with the maximum line
        // repeat, so the body stays a few dozen bytes.
        let mut doc = make_urf_header(4, MAX_HEIGHT_PX);
        for _ in (0..MAX_HEIGHT_PX).step_by(256) {
            // Line repeat - 1 = 255 -> 256 lines, then fill the rest of the line with white.
            doc.extend_from_slice(&[255, 128]);
        }
        let mut sink = RecordingSink::default();
        assert_eq!(decode_into(&mut sink, doc, 1), DecodeResult::Ok, "urf: height at bound accepted");
        assert!(sink.pages.len() == 1 && sink.end_ok, "urf: boundary page completes");
    }
    {
        // A zero page count means unknown. The pages still decode.
        let mut doc = black_page();
        // The page count is a BE u32 at offset 8; its low byte is at 11.
        doc[11] = 0;
        let mut sink = RecordingSink::default();
        assert_eq!(decode_into(&mut sink, doc, 1), DecodeResult::Ok, "urf: unknown page count decodes");
        assert!(sink.pages.len() == 1 && sink.end_ok, "urf: unknown count page completes");
    }
}

#[test]
fn unknown_sync() {
    let doc = vec![0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0];
    assert_eq!(decode_into(RecordingSink::default(), doc, 1), DecodeResult::FormatError, "urf: unknown sync rejected");
}

// --- PageScaler: letterbox geometry and dithering ---

#[test]
fn scaler_letterbox() {
    let mut scaled = RecordingScaledSink::default();
    let mut scaler = PageScaler::new(4, 4, &mut scaled);
    // A narrow source: the box must be 2x4 centered at x=1 (aspect preserved).
    assert!(scaler.on_page_begin(1, 2, 300, 0), "scaler: page begin");
    scaler.on_row(&[0], 2);
    scaler.on_page_end(true);
    assert_eq!(1, scaled.box_x, "scaler: letterbox x");
    assert_eq!(0, scaled.box_y, "scaler: letterbox y");
    assert_eq!(2, scaled.box_w, "scaler: letterbox w");
    assert_eq!(4, scaled.box_h, "scaler: letterbox h");
    assert!(scaled.end_ok && scaled.ends == 1, "scaler: page end ok");
}

#[test]
fn scaler_downscale() {
    // Downscale (the real print path: raster source larger than the panel): 4x8 source into
    // a 4x4 target -> box 2x4; every target row emitted once, in order, at the letterboxed x
    // offset and width.
    let mut scaled = RecordingScaledSink::default();
    let mut scaler = PageScaler::new(4, 4, &mut scaled);
    scaler.on_page_begin(4, 8, 300, 0);
    for _ in 0..8 {
        scaler.on_row(&[0, 0, 0, 0], 1);
    }
    scaler.on_page_end(true);
    assert_eq!(4, scaled.row_y.len(), "scaler: one row per target line");
    let rows_exact = scaled.row_y.len() == 4
        && scaled.row_x.len() == 4
        && scaled.row_w.len() == 4
        && (0..4).all(|i| {
            scaled.row_y[i] == i as i32 && scaled.row_x[i] == 1 && scaled.row_w[i] == 2 && scaled.row_set_bits[i] == 2
        });
    assert!(rows_exact, "scaler: downscale rows exact (y, x, width, bits)");
}

#[test]
fn scaler_upscale() {
    // Upscale: a 2x2 source into a 4x4 target fills every target row; the flushed row is
    // repeated across skipped lines, leaving no white stripes.
    let mut scaled = RecordingScaledSink::default();
    let mut scaler = PageScaler::new(4, 4, &mut scaled);
    scaler.on_page_begin(2, 2, 300, 0);
    scaler.on_row(&[0, 0], 1);
    scaler.on_row(&[0, 0], 1);
    scaler.on_page_end(true);
    let all_rows = scaled.row_y.len() == 4
        && scaled.row_y.iter().zip(&scaled.row_set_bits).enumerate().all(|(i, (y, bits))| *y == i as i32 && *bits == 4);
    assert!(all_rows, "scaler: upscale emits every target row");
}

#[test]
fn scaler_white() {
    let mut scaled = RecordingScaledSink::default();
    let mut scaler = PageScaler::new(4, 4, &mut scaled);
    scaler.on_page_begin(2, 2, 300, 0);
    scaler.on_row(&[255, 255], 2);
    scaler.on_page_end(true);
    assert!(!scaled.row_set_bits.iter().any(|bits| *bits > 0), "scaler: white in, no bits set");
}

#[test]
fn scaler_uniform_gray() {
    // Uniform 128 gray over an exact 1:1 box dithers deterministically: every pixel
    // alternates, so exactly half the box bits are set on each row.
    let mut scaled = RecordingScaledSink::default();
    let mut scaler = PageScaler::new(4, 4, &mut scaled);
    scaler.on_page_begin(4, 4, 300, 0);
    for _ in 0..4 {
        scaler.on_row(&[128, 128, 128, 128], 1);
    }
    scaler.on_page_end(true);
    let half_everywhere = scaled.row_set_bits.len() == 4 && scaled.row_set_bits.iter().all(|bits| *bits == 2);
    assert!(half_everywhere, "scaler: uniform gray dithers to half bits");
}

// --- IppPrintService: capability advertisement ---

#[test]
fn service_capabilities() {
    let mut service = new_service(ServiceConfig::default(), 4, 4);
    // Defaults: operation 0.
    let req = Request { operation_id: proto::OP_GET_PRINTER_ATTRS, request_id: 7, ..Request::default() };
    let mut out = [0u8; 4096];
    let n = handle_empty(&mut service, &req, &mut out);
    assert!(n > 0, "service: get-printer-attributes encoded");
    assert_eq!(proto::STATUS_OK, status_of(&out, n), "service: status ok");
    let resp = &out[..n];
    assert!(contains(resp, "image/urf"), "service: advertises URF");
    assert!(contains(resp, "image/pwg-raster"), "service: advertises PWG raster");
    assert!(contains(resp, "printer-make-and-model"), "service: advertises model");
    assert!(contains(resp, "monochrome"), "service: advertises monochrome");
    // An unsupported operation must answer server-error-operation-not-supported.
    let bad = Request { operation_id: 0xFFFF, ..Request::default() };
    let n2 = handle_empty(&mut service, &bad, &mut out);
    assert!(n2 > 0 && status_of(&out, n2) == proto::STATUS_SERVER_OP_NOT_SUPPORTED, "service: unknown op rejected");
}

// --- HttpIppConnection ---

#[test]
fn http_print_job_round_trip() {
    // One tiny URF page: 2x2 black.
    let ipp = build_ipp_request(proto::OP_PRINT_JOB, 5, Some("image/urf"), &black_page());
    let mut service = new_service(ServiceConfig::default(), 2, 2);
    let resp = serve_wire(&mut service, http_post(&ipp), usize::MAX);

    assert!(resp.starts_with(b"HTTP/1.1 200 OK"), "http: 200 OK");
    assert!(contains(&resp, "Content-Type: application/ipp"), "http: ipp content type");
    // The IPP body starts with a two-byte version. Check the range before the status bytes.
    let status = http_ipp_status(&resp);
    assert!(status.is_some(), "http: complete IPP response present");
    assert_eq!(Some(proto::STATUS_OK), status, "http: ipp status ok");
    assert!(service.consumer().begins == 1, "http: page reached the sink");
    assert!(service.consumer().end_ok, "http: page completed");
    assert_eq!(1, service.consumer().accepted, "http: valid job commits once");
    assert_eq!(1, service.jobs_completed(), "http: job counter");
}

#[test]
fn http_get_health_probe() {
    // GET answers 200 text, not IPP.
    let mut service = new_service(ServiceConfig::default(), 4, 4);
    let resp = serve_wire(&mut service, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(), usize::MAX);
    assert!(resp.starts_with(b"HTTP/1.1 200 OK"), "http: GET health probe");
    assert!(contains(&resp, "IPP printer"), "http: GET body");
}

#[test]
fn http_pdf_rejected() {
    // A document-format we refuse: status client-error-document-format-not-supported.
    let ipp = build_ipp_request(proto::OP_PRINT_JOB, 6, Some("application/pdf"), &[]);
    let mut service = new_service(ServiceConfig::default(), 4, 4);
    let resp = serve_wire(&mut service, http_post(&ipp), usize::MAX);
    // IPP body: version (2 bytes), then status.
    let status = http_ipp_status(&resp);
    assert!(status.is_some(), "http: complete rejection response present");
    assert_eq!(Some(proto::STATUS_CLIENT_FORMAT_NOT_SUPPORTED), status, "http: pdf rejected");
}

#[test]
fn http_get_closes() {
    // A GET closes the connection as advertised: a pipelined second request on the same
    // transport must never be answered.
    let mut service = new_service(ServiceConfig::default(), 4, 4);
    let wire = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
    let resp = serve_wire(&mut service, wire, usize::MAX);
    assert!(contains(&resp, "200 OK"), "http: GET answered");
    assert_eq!(1, count(&resp, "200 OK"), "http: GET closes after one response");
}

#[test]
fn http_malformed_trailer() {
    // A complete, decodable page followed by malformed chunked framing ("0garbage") must not
    // be answered successful-ok: the IPP status is client-error-bad-request and no job is
    // counted.
    let ipp = build_ipp_request(proto::OP_PRINT_JOB, 7, Some("image/urf"), &black_page());
    let mut wire = format!(
        "POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        ipp.len()
    )
    .into_bytes();
    wire.extend_from_slice(&ipp);
    wire.extend_from_slice(b"\r\n0garbage\r\n\r\n");

    let mut service = new_service(ServiceConfig::default(), 2, 2);
    let resp = serve_wire(&mut service, wire, usize::MAX);
    assert!(contains(&resp, "400 Bad Request"), "http: malformed trailer bad request");
    assert!(service.consumer().begins == 1, "http: page decoded despite bad framing");
    assert_eq!(0, service.jobs_completed(), "http: malformed trailer counts no job");
    assert_eq!(0, service.consumer().accepted, "http: malformed trailer commits nothing");
}

#[test]
fn cancel_job_statuses() {
    // Cancel-Job statuses on the wire: unknown job -> 0x0406 not-found, the retained
    // completed job -> 0x0404 not-possible (literal values, so a mis-defined constant cannot
    // pass unnoticed).
    let mut service = new_service(ServiceConfig::default(), 2, 2);
    let mut out = [0u8; 4096];
    assert_eq!(print_black_page(&mut service, 1, &mut out), proto::STATUS_OK, "cancel: precondition job printed");

    let cancel_unknown =
        Request { operation_id: proto::OP_CANCEL_JOB, request_id: 2, job_id: 99, ..Request::default() };
    let n = handle_empty(&mut service, &cancel_unknown, &mut out);
    assert_eq!(0x0406, status_of(&out, n), "cancel: unknown job literal 0x0406");

    let cancel_done = Request { job_id: 1, ..cancel_unknown };
    let n = handle_empty(&mut service, &cancel_done, &mut out);
    assert_eq!(0x0404, status_of(&out, n), "cancel: completed job literal 0x0404");
}

#[test]
fn http_document_cap() {
    // The document cap applies to the document bytes alone. A document above a small cap
    // returns too-large even though the padded transport cap leaves headroom.
    let ipp = build_ipp_request(proto::OP_PRINT_JOB, 8, Some("image/urf"), &black_page());
    // Smaller than the document, larger than nothing.
    let cfg = ServiceConfig { max_job_bytes: 16, ..ServiceConfig::default() };
    let max_job_bytes = cfg.max_job_bytes;
    let mut service = new_service(cfg, 2, 2);
    let resp = serve_wire_capped(&mut service, http_post(&ipp), usize::MAX, max_job_bytes);
    let status = http_ipp_status(&resp);
    assert!(status.is_some(), "http: document cap response present");
    assert_eq!(Some(proto::STATUS_CLIENT_ENTITY_TOO_LARGE), status, "http: document cap enforced");
    assert_eq!(0, service.jobs_completed(), "http: capped job not counted");
}

#[test]
fn http_malformed_content_length() {
    // A malformed Content-Length answers 400 and closes.
    let wire = b"POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: 12junk\r\n\r\n";
    let mut service = new_service(ServiceConfig::default(), 2, 2);
    let resp = serve_wire(&mut service, wire.to_vec(), usize::MAX);
    assert!(contains(&resp, "400 Bad Request"), "http: malformed Content-Length rejected");
}

#[test]
fn fragmented_transport() {
    // One-byte transport reads: header delimiters, IPP lengths, and raster fields must all
    // survive fragmentation.
    let ipp = build_ipp_request(proto::OP_PRINT_JOB, 21, Some("image/urf"), &black_page());
    let mut service = new_service(ServiceConfig::default(), 2, 2);
    let resp = serve_wire(&mut service, http_post(&ipp), 1);
    assert!(service.consumer().begins == 1 && service.consumer().end_ok, "fragmented: page decodes");
    assert_eq!(1, service.jobs_completed(), "fragmented: job counted");
    assert!(resp.starts_with(b"HTTP/1.1 200 OK"), "fragmented: response sent");
}

#[test]
fn byte_exact_response() {
    // Byte-exact response: the smallest deterministic reply proves tags, lengths,
    // endianness, and the end marker, independent of the writer under test.
    let mut service = new_service(ServiceConfig::default(), 4, 4);
    let req = Request {
        operation_id: proto::OP_VALIDATE_JOB,
        ver_major: 2,
        ver_minor: 0,
        request_id: 0x0102_0304,
        ..Request::default()
    };
    let mut out = [0u8; 512];
    let n = handle_empty(&mut service, &req, &mut out);
    // The expected bytes, assembled from literals independent of the writer.
    let mut expected = vec![0x02, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x01];
    let mut append_name = |tag: u8, name: &str, value: &str| {
        expected.extend_from_slice(&[tag, 0, name.len() as u8]);
        expected.extend_from_slice(name.as_bytes());
        expected.extend_from_slice(&[0, value.len() as u8]);
        expected.extend_from_slice(value.as_bytes());
    };
    append_name(0x47, "attributes-charset", "utf-8");
    append_name(0x48, "attributes-natural-language", "en");
    expected.push(0x03);
    assert_eq!(expected.len(), n, "bytexact: response length");
    assert!(n == expected.len() && out[..n] == expected[..], "bytexact: response bytes");
}

#[test]
fn version_gate() {
    // Version gate: an unsupported major version gets version-not-supported with the closest
    // supported version in the reply header.
    let mut service = new_service(ServiceConfig::default(), 4, 4);
    let req = Request {
        operation_id: proto::OP_GET_PRINTER_ATTRS,
        ver_major: 3,
        ver_minor: 0,
        request_id: 5,
        ..Request::default()
    };
    let mut out = [0u8; 512];
    let n = handle_empty(&mut service, &req, &mut out);
    assert!(n >= 4, "version: reply encoded");
    assert_eq!(2, out[0], "version: closest major");
    assert_eq!(0, out[1], "version: closest minor");
    assert_eq!(proto::STATUS_SERVER_VERSION_NOT_SUPPORTED, status_of(&out, n), "version: status");

    // Majors below 1 get the closest supported 1.1 back.
    let low = Request { ver_major: 0, ver_minor: 9, ..req };
    let n2 = handle_empty(&mut service, &low, &mut out);
    assert!(n2 >= 4, "version: 0.x reply encoded");
    assert_eq!(1, out[0], "version: 0.x answered 1.1");
    assert_eq!(1, out[1], "version: 0.x answered 1.1 minor");
    assert_eq!(proto::STATUS_SERVER_VERSION_NOT_SUPPORTED, status_of(&out, n2), "version: 0.x status");
}

#[test]
fn pwg_gray_page() {
    // A PWG fixture: a real page header with the validated line-layout fields plus one gray
    // row. Absolute wire offsets from cups_page_header2_t (CUPS raster.h), kept independent
    // of the decoder constants under test: cupsColorSpace 400, cupsCompression 404,
    // cupsRowCount 408, cupsRowFeed 412, cupsRowStep 416, cupsNumColors 420.
    let doc = pwg_doc(&[
        (276, 300), // HWResolution[0]
        (372, 2),   // cupsWidth
        (376, 1),   // cupsHeight
        (384, 8),   // cupsBitsPerColor
        (388, 8),   // cupsBitsPerPixel
        (392, 2),   // cupsBytesPerLine
        (396, 0),   // cupsColorOrder = chunked
        (400, 18),  // cupsColorSpace = sGray (CSPACE_SW)
        (420, 1),   // cupsNumColors
    ]);
    let mut sink = RecordingSink::default();
    assert_eq!(decode_into(&mut sink, doc.clone(), 1), DecodeResult::Ok, "pwg: gray page decodes");
    assert!(
        sink.pages.len() == 1 && sink.pages[0].rows.len() == 1 && sink.pages[0].rows[0] == [40, 40],
        "pwg: gray row values"
    );

    // A wrong bytes-per-line must be rejected: the cupsBytesPerLine low byte after the
    // 4-byte sync.
    let mut bad = doc;
    bad[4 + 392 + 3] = 3;
    assert_eq!(decode_into(RecordingSink::default(), bad, 1), DecodeResult::FormatError, "pwg: wrong stride rejected");
}

#[test]
fn rgb_luma() {
    // An RGB row: the decoder converts to Rec.601 luma.
    let mut doc = make_urf_header_with(2, 1, 24, 1);
    // One line, two pixels through one repeat run, red.
    doc.extend_from_slice(&[0, 1, 255, 0, 0]);
    let want = ((255 * 77) >> 8) as u8;
    let mut sink = RecordingSink::default();
    assert_eq!(decode_into(&mut sink, doc, 1), DecodeResult::Ok, "rgb: page decodes");
    assert!(
        sink.pages.len() == 1 && sink.pages[0].rows.len() == 1 && sink.pages[0].rows[0] == [want, want],
        "rgb: luma conversion"
    );
}

#[test]
fn truncated_mid_row() {
    // Truncation mid-row: the transport ends inside a literal packet.
    let mut doc = make_urf_header(4, 1);
    // One line, four literal pixels, one byte short.
    doc.extend_from_slice(&[0, 253, 10, 20, 30]);
    let mut sink = RecordingSink::default();
    assert_eq!(decode_into(&mut sink, doc, 1), DecodeResult::TransportError, "truncate: transport error");
    assert!(sink.pages.len() == 1 && sink.ends == 1 && !sink.end_ok, "truncate: one failed page end");
}

#[test]
fn rle_literal_overrun() {
    // A literal packet crossing the row end is rejected, not clamped.
    let mut doc = make_urf_header(2, 1);
    // One line declaring five literal pixels; only two fit.
    doc.extend_from_slice(&[0, 252, 0, 0, 0, 0, 0]);
    assert_eq!(
        decode_into(RecordingSink::default(), doc, 1),
        DecodeResult::FormatError,
        "rle: literal overrun rejected"
    );
}

#[test]
fn rle_repeat_overrun() {
    // A line repeat beyond the page height is rejected: 256 repeats on a one-row page.
    let mut doc = make_urf_header(2, 1);
    doc.extend_from_slice(&[255, 1, 0]);
    assert_eq!(
        decode_into(RecordingSink::default(), doc, 1),
        DecodeResult::FormatError,
        "rle: repeat overrun rejected"
    );
}

#[test]
fn empty_urf_stream() {
    // An empty URF stream (unknown page count, immediate EOF) is not a document and must not
    // commit anything.
    let mut doc = Vec::new();
    put_u32(&mut doc, proto::SYNC_APPLE);
    doc.extend_from_slice(b"AST\0");
    put_u32(&mut doc, 0);
    let mut sink = RecordingSink::default();
    assert_eq!(decode_into(&mut sink, doc, 1), DecodeResult::FormatError, "empty: zero pages rejected");
    assert!(sink.pages.is_empty() && sink.ends == 0, "empty: no page callbacks");
}

#[test]
fn parser_prefix_counterexamples() {
    // Parser prefix counterexamples: END without groups, wrong first attribute, value
    // outside any group.
    let mut v = Vec::new();
    head(&mut v, proto::OP_PRINT_JOB, 31);
    // No operation group at all.
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "prefix: END without groups rejected");

    let mut v = Vec::new();
    head(&mut v, proto::OP_PRINT_JOB, 32);
    v.push(proto::TAG_OPERATION_ATTRS);
    // job-id before charset.
    v.push(proto::VTAG_INTEGER);
    put_string(&mut v, "job-id");
    put_u16(&mut v, 4);
    put_u32(&mut v, 1);
    v.push(proto::VTAG_CHARSET);
    put_string(&mut v, "attributes-charset");
    put_string(&mut v, "utf-8");
    v.push(proto::VTAG_NATURAL_LANG);
    put_string(&mut v, "attributes-natural-language");
    put_string(&mut v, "en");
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "prefix: charset must come first");

    let mut v = Vec::new();
    head(&mut v, proto::OP_PRINT_JOB, 33);
    // A value tag with no group.
    v.push(proto::VTAG_CHARSET);
    put_string(&mut v, "attributes-charset");
    put_string(&mut v, "utf-8");
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "prefix: value outside a group rejected");
}

/// Appends the optional fidelity flag and copies count of the fidelity cases.
fn put_job_template(v: &mut Vec<u8>, fidelity: bool, copies: i32) {
    if fidelity {
        v.push(proto::VTAG_BOOLEAN);
        put_string(v, "ipp-attribute-fidelity");
        put_u16(v, 1);
        v.push(1);
    }
    if copies > 0 {
        v.push(proto::VTAG_INTEGER);
        put_string(v, "copies");
        put_u16(v, 4);
        put_u32(v, copies as u32);
    }
    v.push(proto::TAG_END_OF_ATTRS);
}

#[test]
fn fidelity() {
    // Fidelity: copies=2 with ipp-attribute-fidelity=true is rejected by both operations;
    // without the flag the printer may ignore it.
    let attr_job_with_format = |fidelity: bool, copies: i32, format: Option<&str>| {
        let mut v = Vec::new();
        head(&mut v, proto::OP_PRINT_JOB, 41);
        put_prefix(&mut v);
        if let Some(format) = format {
            v.push(proto::VTAG_MIME_TYPE);
            put_string(&mut v, "document-format");
            put_string(&mut v, format);
        }
        put_job_template(&mut v, fidelity, copies);
        v
    };
    let attr_job = |fidelity: bool, copies: i32| {
        let mut v = Vec::new();
        head(&mut v, proto::OP_VALIDATE_JOB, 41);
        put_prefix(&mut v);
        put_job_template(&mut v, fidelity, copies);
        v
    };
    let mut service = new_service(ServiceConfig::default(), 4, 4);
    let mut out = [0u8; 4096];
    let mut serve = |v: Vec<u8>| {
        let n = parse_and_handle(&mut service, v, proto::OP_VALIDATE_JOB, 41, &mut out);
        status_of(&out, n)
    };
    assert_eq!(0x040B, serve(attr_job(true, 2)), "fidelity: copies=2 rejected");
    assert_eq!(proto::STATUS_OK, serve(attr_job(true, 1)), "fidelity: copies=1 accepted");
    assert_eq!(proto::STATUS_OK, serve(attr_job(false, 2)), "fidelity: ignored without flag");

    // Print-Job rejects the same attributes with 0x040B and commits nothing.
    let mut sv2 = new_service(ServiceConfig::default(), 2, 2);
    let mut print_job = |v: Vec<u8>| {
        let mut o = [0u8; 4096];
        let n = parse_and_handle(&mut sv2, v, proto::OP_PRINT_JOB, 42, &mut o);
        status_of(&o, n)
    };
    // Format outranks fidelity when both fail (RFC precedence).
    assert_eq!(
        proto::STATUS_CLIENT_FORMAT_NOT_SUPPORTED,
        print_job(attr_job_with_format(true, 2, Some("application/pdf"))),
        "fidelity: format outranks attributes"
    );
    assert_eq!(
        0x040B,
        print_job(attr_job_with_format(true, 2, Some("image/urf"))),
        "fidelity: Print-Job rejects copies=2"
    );
    assert_eq!(0, sv2.consumer().accepted, "fidelity: rejected job commits nothing");
}

#[test]
fn job_uri_resolution() {
    // Job-uri resolution: the advertised job-uri targets the retained job.
    let mut service = new_service(config_8_1(), 2, 2);
    let mut out = [0u8; 4096];
    // Complete one job first.
    print_black_page(&mut service, 50, &mut out);
    let mut op = |op_id: u16, job_uri: &str| {
        let req =
            Request { operation_id: op_id, request_id: 51, job_uri: job_uri.as_bytes().to_vec(), ..Request::default() };
        let n = handle_empty(&mut service, &req, &mut out);
        status_of(&out, n)
    };
    let retained = "ipp://192.168.8.1:631/ipp/print/job-1";
    assert_eq!(0x0404, op(proto::OP_CANCEL_JOB, retained), "joburi: cancel retained not-possible");
    assert_eq!(
        0x0406,
        op(proto::OP_CANCEL_JOB, "ipp://192.168.8.1:631/ipp/print/job-9"),
        "joburi: cancel unknown not-found"
    );
    assert_eq!(proto::STATUS_OK, op(proto::OP_GET_JOB_ATTRS, retained), "joburi: get retained via uri");
}

#[test]
fn get_job_attributes_unknown_uri() {
    // An unknown job-uri on Get-Job-Attributes is not-found, not the missing-id shortcut.
    let mut service = new_service(config_8_1(), 2, 2);
    let mut out = [0u8; 4096];
    print_black_page(&mut service, 60, &mut out);

    let req = Request {
        operation_id: proto::OP_GET_JOB_ATTRS,
        request_id: 61,
        job_uri: b"ipp://192.168.8.1:631/ipp/print/job-9".to_vec(),
        ..Request::default()
    };
    let n = handle_empty(&mut service, &req, &mut out);
    assert_eq!(0x0406, status_of(&out, n), "joburi: get unknown uri not-found");
}

#[test]
fn prefix_across_groups() {
    // The mandatory prefix may not cross groups, in either direction.
    {
        // Operation group, job group, then charset and language.
        let mut v = Vec::new();
        head(&mut v, proto::OP_PRINT_JOB, 71);
        v.push(proto::TAG_OPERATION_ATTRS);
        v.push(proto::TAG_JOB_ATTRS);
        v.push(proto::VTAG_CHARSET);
        put_string(&mut v, "attributes-charset");
        put_string(&mut v, "utf-8");
        v.push(proto::VTAG_NATURAL_LANG);
        put_string(&mut v, "attributes-natural-language");
        put_string(&mut v, "en");
        v.push(proto::TAG_END_OF_ATTRS);
        assert!(!parse_bytes(v).0, "prefix: charset after a group switch rejected");
    }
    {
        // Charset, job group, language.
        let mut v = Vec::new();
        head(&mut v, proto::OP_PRINT_JOB, 72);
        v.push(proto::TAG_OPERATION_ATTRS);
        v.push(proto::VTAG_CHARSET);
        put_string(&mut v, "attributes-charset");
        put_string(&mut v, "utf-8");
        v.push(proto::TAG_JOB_ATTRS);
        v.push(proto::VTAG_NATURAL_LANG);
        put_string(&mut v, "attributes-natural-language");
        put_string(&mut v, "en");
        v.push(proto::TAG_END_OF_ATTRS);
        assert!(!parse_bytes(v).0, "prefix: language after a group switch rejected");
    }
}

#[test]
fn cancel_precedence_and_value_checks() {
    // Cancel-Job precedence: an explicit unknown uri outranks a retained id.
    let mut service = new_service(config_8_1(), 2, 2);
    let mut out = [0u8; 4096];
    print_black_page(&mut service, 70, &mut out);

    let req = Request {
        operation_id: proto::OP_CANCEL_JOB,
        request_id: 71,
        // Retained.
        job_id: 1,
        job_uri: b"ipp://192.168.8.1:631/ipp/print/job-9".to_vec(),
        ..Request::default()
    };
    let n = handle_empty(&mut service, &req, &mut out);
    assert_eq!(0x0406, status_of(&out, n), "precedence: unknown uri beats retained id");

    // Wrong-tag counterexamples for the acted-on attributes.
    let tag_rejected = |tag: u8, name: &str, val_len: u16, label: &str| {
        let mut v = Vec::new();
        head(&mut v, proto::OP_PRINT_JOB, 72);
        put_prefix(&mut v);
        v.push(tag);
        put_string(&mut v, name);
        put_u16(&mut v, val_len);
        // A complete value.
        v.extend(std::iter::repeat_n(b'a', usize::from(val_len)));
        v.push(proto::TAG_END_OF_ATTRS);
        assert!(!parse_bytes(v).0, "{label}");
    };
    tag_rejected(proto::VTAG_NAME, "document-format", 10, "tags: document-format needs MIME tag");
    tag_rejected(proto::VTAG_TEXT, "job-id", 4, "tags: job-id needs integer tag");
    tag_rejected(proto::VTAG_INTEGER, "attributes-natural-language", 2, "tags: language tag checked");

    // The charset value must be utf-8.
    let mut v = Vec::new();
    head(&mut v, proto::OP_PRINT_JOB, 73);
    v.push(proto::TAG_OPERATION_ATTRS);
    v.push(proto::VTAG_CHARSET);
    put_string(&mut v, "attributes-charset");
    put_string(&mut v, "utf-16");
    v.push(proto::VTAG_NATURAL_LANG);
    put_string(&mut v, "attributes-natural-language");
    put_string(&mut v, "en");
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "prefix: charset must be utf-8");

    // job-id upper boundary: 0x80000000 rejected, 0x7fffffff accepted.
    let mut v = Vec::new();
    head(&mut v, proto::OP_GET_JOB_ATTRS, 74);
    put_prefix(&mut v);
    v.push(proto::VTAG_INTEGER);
    put_string(&mut v, "job-id");
    put_u16(&mut v, 4);
    put_u32(&mut v, 0x8000_0000);
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "jobid: 0x80000000 rejected");

    // document-format: empty and control-byte values rejected.
    let mut v = Vec::new();
    head(&mut v, proto::OP_PRINT_JOB, 75);
    put_prefix(&mut v);
    v.push(proto::VTAG_MIME_TYPE);
    put_string(&mut v, "document-format");
    put_u16(&mut v, 1);
    // A control byte.
    v.push(0x01);
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "docformat: control byte rejected");
}

/// The smallest valid Get-Printer-Attributes request.
fn tiny_get_printer_attributes(request_id: u32) -> Vec<u8> {
    build_ipp_request(proto::OP_GET_PRINTER_ATTRS, request_id, None, &[])
}

#[test]
fn http_boundaries() {
    // HTTP boundaries: the header budget and the connection budgets.
    {
        // The C++ block encodes a Get-Printer-Attributes reply into a 512-byte buffer and
        // never reads the length (`(void)attrLen`).
        let mut service = new_service(ServiceConfig::default(), 4, 4);
        let attr = Request { operation_id: proto::OP_GET_PRINTER_ATTRS, request_id: 80, ..Request::default() };
        let mut out = [0u8; 512];
        let _attr_len = handle_empty(&mut service, &attr, &mut out);
    }

    // Exactly 64 headers pass; 65 get a 400.
    let tiny_ipp = tiny_get_printer_attributes(82);
    let header_probe = |count: usize, label: &str, expect_ok: bool| {
        let mut wire = b"POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\n".to_vec();
        wire.extend_from_slice("X-Pad: 1\r\n".repeat(count - 2).as_bytes());
        wire.extend_from_slice(format!("Content-Length: {}\r\n\r\n", tiny_ipp.len()).as_bytes());
        wire.extend_from_slice(&tiny_ipp);
        let mut sv2 = new_service(ServiceConfig::default(), 4, 4);
        let resp = serve_wire(&mut sv2, wire, usize::MAX);
        assert_eq!(contains(&resp, "200 OK"), expect_ok, "{label}");
    };
    header_probe(64, "headers: 64 accepted", true);
    header_probe(65, "headers: 65 rejected", false);

    // A duplicate conflicting Content-Length is a 400.
    {
        let wire = b"POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n";
        let mut sv2 = new_service(ServiceConfig::default(), 4, 4);
        let resp = serve_wire(&mut sv2, wire.to_vec(), usize::MAX);
        assert!(contains(&resp, "400 Bad Request"), "cl: conflicting values rejected");
    }

    // The 64-request budget closes the connection.
    {
        let req = http_post(&tiny_get_printer_attributes(81));
        let wire = req.repeat(70);
        let mut sv2 = new_service(ServiceConfig::default(), 4, 4);
        let resp = serve_wire(&mut sv2, wire, usize::MAX);
        assert_eq!(64, count(&resp, "200 OK"), "budget: at most 64 requests served");
    }
}

#[test]
fn get_jobs() {
    // Get-Jobs with which-jobs=completed returns the retained job; an unsupported value is
    // rejected. Both travel over the wire.
    let mut service = new_service(config_8_1(), 2, 2);
    let mut out = [0u8; 4096];
    print_black_page(&mut service, 90, &mut out);

    let get_jobs_request = |which_jobs: &str, request_id: u32| {
        let mut v = Vec::new();
        head(&mut v, proto::OP_GET_JOBS, request_id);
        put_prefix(&mut v);
        v.push(proto::VTAG_KEYWORD);
        put_string(&mut v, "which-jobs");
        put_string(&mut v, which_jobs);
        v.push(proto::TAG_END_OF_ATTRS);
        v
    };
    let mut get_jobs = |which_jobs: &str| {
        let n = parse_and_handle(&mut service, get_jobs_request(which_jobs, 91), 0, 0, &mut out);
        (status_of(&out, n), contains(&out[..n], "job-uri"))
    };
    let r = get_jobs("completed");
    assert_eq!(proto::STATUS_OK, r.0, "getjobs: completed status ok");
    assert!(r.1, "getjobs: retained job returned");
    let r = get_jobs("bogus");
    assert_eq!(0x040B, r.0, "getjobs: unsupported value rejected");
    {
        // The rejected value rides in an Unsupported Attributes group.
        let mut o = [0u8; 4096];
        let n = parse_and_handle(&mut service, get_jobs_request("bogus", 92), 0, 0, &mut o);
        let resp = &o[..n];
        let has_group = resp.contains(&proto::TAG_UNSUPPORTED_ATTRS);
        assert!(
            has_group && contains(resp, "which-jobs") && contains(resp, "bogus"),
            "getjobs: unsupported group carries the value"
        );
    }
    let mut get_jobs = |which_jobs: &str| {
        let n = parse_and_handle(&mut service, get_jobs_request(which_jobs, 91), 0, 0, &mut out);
        (status_of(&out, n), contains(&out[..n], "job-uri"))
    };
    let r = get_jobs("not-completed");
    assert_eq!(proto::STATUS_OK, r.0, "getjobs: not-completed ok and empty");
    assert!(!r.1, "getjobs: no job for not-completed");
}

#[test]
fn job_uri_over_the_wire() {
    // The advertised job-uri travels in the Print-Job response, and a wire-extracted uri
    // resolves the retained job.
    let mut service = new_service(config_8_1(), 2, 2);
    let mut out = [0u8; 4096];
    let doc = black_page();
    let len = doc.len() as u64;
    let job = Request { operation_id: proto::OP_PRINT_JOB, request_id: 95, ..Request::default() };
    let n = with_body(doc, len, |body| service.handle(&job, body, &mut out, 1));
    assert!(contains(&out[..n], "ipp://192.168.8.1:631/ipp/print/job-1"), "joburi: response advertises job uri");

    // A cancel request over the wire carrying that uri.
    let mut v = Vec::new();
    head(&mut v, proto::OP_CANCEL_JOB, 96);
    put_prefix(&mut v);
    v.push(proto::VTAG_URI);
    put_string(&mut v, "job-uri");
    put_string(&mut v, "ipp://192.168.8.1:631/ipp/print/job-1");
    v.push(proto::TAG_END_OF_ATTRS);
    let (ok, parsed) = parse_bytes(v);
    assert!(ok, "joburi: wire uri parses");
    assert_eq!(parsed.job_uri, b"ipp://192.168.8.1:631/ipp/print/job-1", "joburi: wire uri extracted");
    let n2 = handle_empty(&mut service, &parsed, &mut out);
    assert_eq!(0x0404, status_of(&out, n2), "joburi: wire uri resolves retained");
}

#[test]
fn omitted_format_default() {
    // An omitted format resolves to the URF default; only octet-stream auto-senses.
    let mut urf_doc = make_urf_header(2, 1);
    append_black_row(&mut urf_doc);
    let pwg = pwg_doc(&[
        (372, 2),  // cupsWidth
        (376, 1),  // cupsHeight
        (384, 8),  // bitsPerColor
        (388, 8),  // bitsPerPixel
        (392, 2),  // bytesPerLine
        (400, 18), // sGray
        (420, 1),  // numColors
    ]);

    let decode_as = |doc: &[u8], format: Option<&str>| {
        let v = build_ipp_request(proto::OP_PRINT_JOB, 98, format, doc);
        let mut service = new_service(ServiceConfig::default(), 2, 2);
        let mut o = [0u8; 4096];
        let n = parse_and_handle(&mut service, v, 0, 0, &mut o);
        status_of(&o, n)
    };
    assert_eq!(proto::STATUS_OK, decode_as(&urf_doc, None), "default: omitted+URF accepted");
    assert_eq!(proto::STATUS_CLIENT_FORMAT_ERROR, decode_as(&pwg, None), "default: omitted+PWG rejected");
    assert_eq!(
        proto::STATUS_OK,
        decode_as(&pwg, Some("application/octet-stream")),
        "default: octet-stream+PWG auto-senses"
    );
    assert_eq!(
        proto::STATUS_CLIENT_FORMAT_ERROR,
        decode_as(&pwg, Some("image/urf")),
        "default: urf-declared+PWG rejected"
    );
}

#[test]
fn pwg_negative_layout() {
    // PWG negative layout fields: each independent wire field rejects.
    let doc = pwg_doc(&[
        (372, 2),  // cupsWidth
        (376, 1),  // cupsHeight
        (384, 8),  // bitsPerColor
        (388, 8),  // bitsPerPixel
        (392, 2),  // bytesPerLine
        (396, 0),  // colorOrder
        (400, 18), // colorSpace sGray
        (420, 1),  // numColors
    ]);
    let rejects = |off: usize, v: u32, label: &str| {
        let mut bad = doc.clone();
        bad[4 + off..4 + off + 4].copy_from_slice(&v.to_be_bytes());
        assert_eq!(decode_into(RecordingSink::default(), bad, 1), DecodeResult::FormatError, "{label}");
    };
    rejects(384, 4, "pwg: bitsPerColor != 8 rejected");
    rejects(396, 1, "pwg: banded color order rejected");
    rejects(420, 3, "pwg: numColors mismatch rejected");
    rejects(392, 3, "pwg: wrong stride rejected");
}

#[test]
fn validate_job_format() {
    // Validate-Job rejects an unsupported declared format.
    let mut service = new_service(ServiceConfig::default(), 4, 4);
    let v = build_ipp_request(proto::OP_VALIDATE_JOB, 97, Some("application/pdf"), &[]);
    let mut out = [0u8; 512];
    let n = parse_and_handle(&mut service, v, 0, 0, &mut out);
    assert_eq!(proto::STATUS_CLIENT_FORMAT_NOT_SUPPORTED, status_of(&out, n), "validate: format rejection shared");
}

/// `RefusingSink`: refuses every page and row.
#[derive(Debug)]
struct RefusingSink {
    ends: i32,
    last_ok: bool,
}

impl PageSink for RefusingSink {
    fn on_page_begin(&mut self, _: u32, _: u32, _: u32, _: u32) -> bool {
        false
    }

    fn on_row(&mut self, _: &[u8], _: u32) -> bool {
        false
    }

    fn on_page_end(&mut self, ok: bool) {
        self.ends += 1;
        self.last_ok = ok;
    }
}

/// A Print-Job request with one attribute after the prefix: `tag`, `name`, the declared
/// value length and the value bytes.
fn one_attribute(request_id: u32, tag: u8, name: &str, val_len: u16, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    head(&mut v, proto::OP_PRINT_JOB, request_id);
    put_prefix(&mut v);
    v.push(tag);
    put_string(&mut v, name);
    put_u16(&mut v, val_len);
    v.extend_from_slice(value);
    v.push(proto::TAG_END_OF_ATTRS);
    v
}

#[test]
fn decoder_classification_and_boundaries() {
    // Decoder classification and boundary coverage.
    assert_eq!(
        decode_into(RecordingSink::default(), Vec::new(), 1),
        DecodeResult::FormatError,
        "decode: empty body format error"
    );
    assert_eq!(
        decode_into(RecordingSink::default(), vec![0x55, 0x4E, 0x49, 0x52], 0),
        DecodeResult::FormatError,
        "decode: zero page cap rejected"
    );
    let mut refusing = RefusingSink { ends: 0, last_ok: true };
    assert_eq!(decode_into(&mut refusing, black_page(), 1), DecodeResult::SinkAbort, "decode: refusing sink aborts");
    assert!(refusing.ends == 1 && !refusing.last_ok, "decode: refusing sink gets exactly one failed end");
    let mut doc2 = make_urf_header_with(2, 1, 8, 1);
    append_black_row(&mut doc2);
    assert_eq!(
        decode_into(RecordingSink::default(), doc2, 1),
        DecodeResult::FormatError,
        "decode: 8bpp rgb cs rejected"
    );

    // job-id 0x7fffffff parses (the integer(1:MAX) upper bound).
    let mut v = Vec::new();
    head(&mut v, proto::OP_GET_JOB_ATTRS, 99);
    put_prefix(&mut v);
    v.push(proto::VTAG_INTEGER);
    put_string(&mut v, "job-id");
    put_u16(&mut v, 4);
    put_u32(&mut v, 0x7fff_ffff);
    v.push(proto::TAG_END_OF_ATTRS);
    let (ok, parsed3) = parse_bytes(v);
    assert!(ok && parsed3.job_id == 0x7fff_ffff, "jobid: upper bound parses");

    // copies 0 and 0x80000000 rejected.
    let copies_rejected = |copies: u32, label: &str| {
        let v = one_attribute(100, proto::VTAG_INTEGER, "copies", 4, &copies.to_be_bytes());
        assert!(!parse_bytes(v).0, "{label}");
    };
    copies_rejected(0, "copies: zero rejected");
    copies_rejected(0x8000_0000, "copies: above int32 max rejected");

    // An empty document-format rejected.
    let v = one_attribute(101, proto::VTAG_MIME_TYPE, "document-format", 0, &[]);
    assert!(!parse_bytes(v).0, "docformat: empty rejected");

    // job-name as nameWithLanguage parses and extracts the name.
    let payload = [0, 2, b'e', b'n', 0, 4, b'p', b'a', b'g', b'e'];
    let v = one_attribute(102, proto::VTAG_NAME_WITH_LANG, "job-name", 10, &payload);
    let (ok, parsed) = parse_bytes(v);
    assert!(ok && parsed.job_name == b"page", "jobname: nameWithLanguage extracts the name");

    // The reserved delimiter 0x00 rejected.
    let mut v = Vec::new();
    head(&mut v, proto::OP_PRINT_JOB, 103);
    put_prefix(&mut v);
    v.push(0x00);
    v.push(proto::TAG_END_OF_ATTRS);
    assert!(!parse_bytes(v).0, "delim: reserved tag rejected");

    // A non-ASCII document-format rejected.
    let v = one_attribute(104, proto::VTAG_MIME_TYPE, "document-format", 4, &[0xE4, 0xB8, 0xAD, 0x80]);
    assert!(!parse_bytes(v).0, "docformat: non-ascii rejected");

    // A non-boolean fidelity octet rejected.
    let v = one_attribute(105, proto::VTAG_BOOLEAN, "ipp-attribute-fidelity", 1, &[2]);
    assert!(!parse_bytes(v).0, "fidelity: boolean octet checked");
}
