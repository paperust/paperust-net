#![no_main]

use std::io;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use paperust_net::http_core::{Body, Conn, Framing, Transport};
use paperust_net::ipp::proto;
use paperust_net::ipp::raster::{DecodeResult, MAX_HEIGHT_PX, MAX_WIDTH_PX, PageSink, RasterDecoder};

// The raster decoder of the printer (URF and PWG, modified PackBits rows): arbitrary bytes as a
// document, read whole and in pieces whose size the first byte gives, which must decode to the
// same pages. Every page ends once, rows have the page's width, and no page gets more rows than
// its height. When the first byte is odd, the rest also gives a small gray page that a PackBits
// encoder of this file writes as URF; it must decode to the same rows.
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

/// What the decoder hands out, checked as it comes. Rows are kept as (hash, repeat) unless
/// `keep` asks for the rows themselves.
#[derive(Default, PartialEq, Debug)]
struct Pages {
    keep: bool,
    open: Option<(u32, u32, u32)>,
    pages: Vec<(u32, u32, bool)>,
    rows: Vec<(u64, u32)>,
    kept: Vec<Vec<u8>>,
}

impl PageSink for Pages {
    fn on_page_begin(&mut self, width: u32, height: u32, _dpi: u32, page_index: u32) -> bool {
        assert!(self.open.is_none(), "a page begins inside another");
        assert!((1..=MAX_WIDTH_PX).contains(&width) && (1..=MAX_HEIGHT_PX).contains(&height));
        assert_eq!(page_index as usize, self.pages.len());
        self.open = Some((width, height, 0));
        true
    }

    fn on_row(&mut self, gray: &[u8], repeat_count: u32) -> bool {
        let (width, height, rows) = self.open.as_mut().expect("a row inside a page");
        assert_eq!(gray.len(), *width as usize);
        assert!(repeat_count >= 1 && *rows + repeat_count <= *height, "rows past the height");
        *rows += repeat_count;
        let hash = gray
            .iter()
            .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3));
        self.rows.push((hash, repeat_count));
        if self.keep {
            self.kept.extend(std::iter::repeat_n(gray.to_vec(), repeat_count as usize));
        }
        true
    }

    fn on_page_end(&mut self, ok: bool) {
        let (width, height, rows) = self.open.take().expect("a page ends once");
        assert!(!ok || rows == height, "a page ends well with all its rows");
        self.pages.push((width, height, ok));
    }
}

fn decode(data: &[u8], piece: usize, keep: bool) -> (DecodeResult, Pages) {
    let mut conn = Conn::new(Peer { data, piece }).with_max_buffer(64);
    let mut body = Body::new(&mut conn, Framing::Length(data.len() as u64), 1 << 20);
    let mut decoder = RasterDecoder::new(Pages { keep, ..Pages::default() });
    let result = decoder.decode(&mut body, 3, 0);
    let mut pages = std::mem::take(decoder.sink_mut());
    assert!(pages.open.is_none(), "every page that began ended");
    pages.keep = false;
    (result, pages)
}

/// One row as modified PackBits: runs of equal pixels, literals between them.
fn encode_row(row: &[u8], out: &mut Vec<u8>) {
    let mut x = 0;
    while x < row.len() {
        let run = row[x..].iter().take(128).take_while(|pixel| **pixel == row[x]).count();
        if run >= 2 {
            out.push((run - 1) as u8);
            out.push(row[x]);
            x += run;
            continue;
        }
        let mut end = x + 1;
        while end < row.len() && end - x < 128 && !(end + 1 < row.len() && row[end] == row[end + 1]) {
            end += 1;
        }
        out.push((257 - (end - x)) as u8);
        out.extend_from_slice(&row[x..end]);
        x = end;
    }
}

/// A gray page from `data` (width, height, pixels) as a one-page URF document, and its rows.
fn urf(data: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (width, height) = (usize::from(data[0] % 64) + 1, usize::from(data[1] % 16) + 1);
    let pixels = &data[2..];
    let rows: Vec<Vec<u8>> =
        (0..height).map(|y| (0..width).map(|x| pixels.get(y * width + x).copied().unwrap_or(0xFF)).collect()).collect();
    let mut doc = proto::SYNC_APPLE.to_be_bytes().to_vec();
    doc.extend_from_slice(b"AST\0");
    doc.extend_from_slice(&1u32.to_be_bytes());
    let mut header = [0u8; proto::URF_HDR_SIZE];
    header[proto::URF_OFF_BPP] = 8;
    header[proto::URF_OFF_WIDTH..][..4].copy_from_slice(&(width as u32).to_be_bytes());
    header[proto::URF_OFF_HEIGHT..][..4].copy_from_slice(&(height as u32).to_be_bytes());
    header[proto::URF_OFF_DPI..][..4].copy_from_slice(&300u32.to_be_bytes());
    doc.extend_from_slice(&header);
    let mut y = 0;
    while y < height {
        let repeat = rows[y..].iter().take(256).take_while(|row| **row == rows[y]).count();
        doc.push((repeat - 1) as u8);
        encode_row(&rows[y], &mut doc);
        y += repeat;
    }
    (doc, rows)
}

fuzz_target!(|data: &[u8]| {
    let Some((&piece, data)) = data.split_first() else { return };
    let whole = decode(data, data.len().max(1), false);
    let split = decode(data, usize::from(piece).max(1), false);
    assert_eq!(whole, split);
    if whole.0 == DecodeResult::Ok {
        assert!(whole.1.pages.iter().all(|page| page.2), "a document decodes with every page whole");
    }

    if piece & 1 == 1 && data.len() >= 2 {
        let (doc, rows) = urf(data);
        let (result, pages) = decode(&doc, usize::from(piece >> 1).max(1), true);
        assert_eq!(result, DecodeResult::Ok);
        assert_eq!(pages.kept, rows, "the encoded page decodes to its rows");
    }
});
