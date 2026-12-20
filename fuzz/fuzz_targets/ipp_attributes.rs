#![no_main]

use std::io;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use paperust_net::http_core::{Body, Conn, Framing, Transport};
use paperust_net::ipp::parser::{self, DOCUMENT_FORMAT_CAP, JOB_NAME_CAP, JOB_URI_CAP, Request, WHICH_JOBS_CAP};
use paperust_net::ipp::proto;
use paperust_net::ipp::writer::Writer;

// The IPP request parser: arbitrary bytes as a request body read in pieces whose size the first
// byte gives, whole and split, which must agree; a parsed request keeps its fields within their
// buffers and leaves the document unread. When the first byte is odd, the rest also chooses the
// fields of a request that the response writer encodes; the parser must give them back.
struct Peer<'a> {
    data: &'a [u8],
    piece: usize,
}

impl Transport for Peer<'_> {
    fn read_within(&mut self, buf: &mut [u8], _wait: Duration) -> io::Result<usize> {
        let n = self.data.len().min(buf.len()).min(self.piece);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }

    fn write_within(&mut self, _data: &[u8], _wait: Duration) -> io::Result<()> {
        Ok(())
    }
}

/// The parse of `data` read in pieces of `piece`, and the bytes it left unread.
fn parse(data: &[u8], piece: usize) -> (Option<Request>, usize) {
    let mut conn = Conn::new(Peer { data, piece }).with_max_buffer(64);
    let mut body = Body::new(&mut conn, Framing::Length(data.len() as u64), data.len() as u64);
    let mut request = Request::default();
    let parsed = parser::parse(&mut body, &mut request);
    let consumed = body.bytes_consumed();
    (parsed.then_some(request), usize::try_from(consumed).unwrap())
}

/// Takes `n` bytes off the front of `data`, fewer at its end.
fn take<'a>(data: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (front, rest) = data.split_at(n.min(data.len()));
    *data = rest;
    front
}

/// A request the writer encodes from `data`, and the fields the parser must give back.
fn written(mut data: &[u8]) -> (Vec<u8>, Request) {
    let mut fields = Request::default();
    let header = take(&mut data, 7);
    let byte = |at: usize| header.get(at).copied().unwrap_or(0);
    fields.operation_id = u16::from_be_bytes([byte(0), byte(1)]);
    fields.request_id = u32::from_be_bytes([byte(2), byte(3), byte(4), byte(5)]);
    let present = byte(6);
    // Printable values of the lengths their buffers take; the job name excludes DEL too.
    let mut text = |cap: usize, printable: fn(u8) -> bool| {
        let len = usize::from(take(&mut data, 1).first().copied().unwrap_or(0)) % (cap - 1) + 1;
        let value: Vec<u8> =
            take(&mut data, len).iter().map(|byte| byte % 95 + 0x20).filter(|byte| printable(*byte)).collect();
        if value.is_empty() { b"x".to_vec() } else { value }
    };
    if present & 1 != 0 {
        fields.document_format = text(DOCUMENT_FORMAT_CAP, |_| true);
    }
    if present & 2 != 0 {
        fields.job_name = text(JOB_NAME_CAP, |byte| byte != 0x7F);
    }
    if present & 4 != 0 {
        fields.which_jobs = text(WHICH_JOBS_CAP, |_| true);
    }
    if present & 8 != 0 {
        fields.job_uri = text(JOB_URI_CAP, |_| true);
    }
    let mut number = || {
        let bytes = take(&mut data, 4);
        let value = bytes.iter().fold(0u32, |value, byte| value << 8 | u32::from(*byte)) & 0x7FFF_FFFF;
        i32::try_from(value.max(1)).unwrap()
    };
    if present & 16 != 0 {
        fields.copies = number();
    }
    if present & 32 != 0 {
        fields.job_id = number();
    }
    if present & 64 != 0 {
        fields.attribute_fidelity = true;
    }

    let mut buf = vec![0u8; 4096];
    let mut writer = Writer::new(&mut buf);
    writer.begin(fields.ver_major, fields.ver_minor, fields.operation_id, fields.request_id);
    writer.begin_group(proto::TAG_OPERATION_ATTRS);
    writer.add_string(proto::VTAG_CHARSET, b"attributes-charset", b"utf-8");
    writer.add_string(proto::VTAG_NATURAL_LANG, b"attributes-natural-language", b"en-us");
    let strings = [
        (proto::VTAG_MIME_TYPE, b"document-format".as_slice(), &fields.document_format),
        (proto::VTAG_NAME, b"job-name", &fields.job_name),
        (proto::VTAG_KEYWORD, b"which-jobs", &fields.which_jobs),
        (proto::VTAG_URI, b"job-uri", &fields.job_uri),
    ];
    for (tag, name, value) in strings {
        if !value.is_empty() {
            writer.add_string(tag, name, value);
        }
    }
    writer.begin_group(proto::TAG_JOB_ATTRS);
    if fields.copies != -1 {
        writer.add_integer(b"copies", fields.copies);
    }
    if fields.job_id != -1 {
        writer.add_integer(b"job-id", fields.job_id);
    }
    if fields.attribute_fidelity {
        writer.add_boolean(b"ipp-attribute-fidelity", true);
    }
    writer.add_string(proto::VTAG_KEYWORD, b"x-unknown", b"skipped");
    writer.end();
    assert!(!writer.overflow());
    let size = writer.size();
    buf.truncate(size);
    (buf, fields)
}

fuzz_target!(|data: &[u8]| {
    let Some((&piece, data)) = data.split_first() else { return };
    let (whole, used) = parse(data, data.len().max(1));
    let (split, split_used) = parse(data, usize::from(piece).max(1));
    assert_eq!(whole, split);
    if let Some(request) = &whole {
        assert_eq!(used, split_used, "the document starts at the same byte");
        assert!(request.document_format.len() < DOCUMENT_FORMAT_CAP);
        assert!(request.which_jobs.len() < WHICH_JOBS_CAP);
        assert!(request.job_uri.len() < JOB_URI_CAP);
        assert!(request.job_name.len() < JOB_NAME_CAP);
        assert!(request.copies == -1 || request.copies >= 1);
        assert!(request.job_id == -1 || request.job_id >= 1);
    }

    if piece & 1 == 1 {
        let (mut encoded, fields) = written(data);
        let document = encoded.len();
        encoded.extend_from_slice(b"UNIRAST\0");
        let (parsed, used) = parse(&encoded, usize::from(piece >> 1).max(1));
        assert_eq!(parsed.as_ref(), Some(&fields), "a written request parses back");
        assert_eq!(used, document, "the document is left unread");
    }
});
