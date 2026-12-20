#![no_main]

use std::io;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use paperust_net::http_core::{Body, Conn, Framing, Transport};
use paperust_net::ipp::http::HttpConnection;
use paperust_net::ipp::parser::{self, Request};
use paperust_net::ipp::scaler::ScaledPageSink;
use paperust_net::ipp::service::{Service, ServiceConfig};

// An IPP client on the printer's connection: arbitrary bytes as HTTP requests carrying IPP
// (attributes, then URF or PWG raster), read in pieces whose size the first byte gives. The
// pages go through the scaler to a consumer that checks every row lands in the letterbox of
// the page, and every IPP response the printer sends must parse as IPP again (the parser of
// requests takes it: the same groups, a status code where the operation is).
const PAGE_W: i32 = 480;
const PAGE_H: i32 = 800;
const MAX_JOB: u32 = 256 * 1024;

struct Peer<'a> {
    data: &'a [u8],
    piece: usize,
    sent: Vec<u8>,
}

impl Transport for Peer<'_> {
    fn read_within(&mut self, buf: &mut [u8], _wait: Duration) -> io::Result<usize> {
        let n = self.data.len().min(buf.len()).min(self.piece);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }

    fn write_within(&mut self, data: &[u8], _wait: Duration) -> io::Result<()> {
        self.sent.extend_from_slice(data);
        Ok(())
    }
}

/// Bytes sent back for the peer to parse; nobody writes to it.
struct Reply<'a> {
    data: &'a [u8],
}

impl Transport for Reply<'_> {
    fn read_within(&mut self, buf: &mut [u8], _wait: Duration) -> io::Result<usize> {
        let n = self.data.len().min(buf.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }

    fn write_within(&mut self, _data: &[u8], _wait: Duration) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Panel {
    /// The letterbox of the page being drawn.
    page: Option<(i32, i32, i32, i32)>,
}

impl ScaledPageSink for Panel {
    fn on_scaled_page_begin(&mut self, _page_index: u32, x: i32, y: i32, w: i32, h: i32) -> bool {
        assert!(x >= 0 && y >= 0 && w >= 1 && h >= 1, "box {x},{y} {w}x{h}");
        assert!(x + w <= PAGE_W && y + h <= PAGE_H, "box {x},{y} {w}x{h} off the page");
        self.page = Some((x, y, w, h));
        true
    }

    fn on_scaled_row(&mut self, y: i32, x_offset: i32, row_bits: &[u8], width: i32) -> bool {
        let (x, top, w, h) = self.page.expect("a row inside a page");
        assert_eq!((x_offset, width), (x, w));
        assert!((top..top + h).contains(&y), "row {y} outside {top}..{}", top + h);
        assert_eq!(row_bits.len(), usize::try_from(width).unwrap().div_ceil(8));
        true
    }

    fn on_scaled_page_end(&mut self, _ok: bool, _page_index: u32) {
        self.page = None;
    }
}

/// Every `application/ipp` response in `sent` parses as an IPP message.
fn check_replies(mut sent: &[u8]) {
    while let Some(end) = sent.windows(4).position(|window| window == b"\r\n\r\n").map(|at| at + 4) {
        let head = std::str::from_utf8(&sent[..end]).expect("a response head is text");
        let field =
            |name: &str| head.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": ")).map(str::trim);
        let length: usize = field("Content-Length").map_or(0, |length| length.parse().expect("a length"));
        let body = &sent[end..end + length];
        if field("Content-Type") == Some("application/ipp") {
            let mut conn = Conn::new(Reply { data: body });
            let mut reader = Body::new(&mut conn, Framing::Length(length as u64), length as u64);
            assert!(parser::parse(&mut reader, &mut Request::default()), "a response of the printer parses");
        }
        sent = &sent[end + length..];
    }
    assert!(sent.is_empty(), "the replies end with a whole response");
}

fuzz_target!(|data: &[u8]| {
    let Some((&piece, data)) = data.split_first() else { return };
    let config = ServiceConfig { max_job_bytes: MAX_JOB, max_pages: 2, ..ServiceConfig::default() };
    let mut service = Service::new(config, Panel::default(), PAGE_W, PAGE_H);
    let mut conn = Conn::new(Peer { data, piece: usize::from(piece).max(1), sent: Vec::new() });
    HttpConnection::new(&mut service, MAX_JOB).serve(&mut conn, || 0);
    assert!(service.consumer().page.is_none(), "every page ends");
    check_replies(&conn.into_inner().sent);
});
