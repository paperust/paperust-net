//! `RasterDecoder` and `PageSink`: a streaming decoder for Apple raster (image/urf) and PWG
//! raster (image/pwg-raster), per CUPS `raster-stream.c`. Both formats use the same modified
//! PackBits row compression; only their headers differ.
//!
//! Memory: one row buffer for the widest accepted page plus a small literal-run scratch. Each
//! row goes decoded and converted to the sink, then is discarded, so peak memory does not
//! depend on page or job size.

use super::be_u32;
use super::proto;
use super::transport::{BodyReader, Transport};

/// `PageSink`: the consumer of decoded raster pages. Rows arrive top to bottom as 8-bit gray
/// (255 = white); the decoder has already converted the color. `repeat_count >= 1` counts the
/// consecutive occurrences of the row: the sink applies it, the decoder never materializes
/// duplicate rows.
pub trait PageSink {
    /// False aborts the job, for example on unacceptable page dimensions.
    fn on_page_begin(&mut self, width_px: u32, height_px: u32, dpi: u32, page_index: u32) -> bool;
    /// `gray` holds one row, `widthPx` pixels.
    fn on_row(&mut self, gray: &[u8], repeat_count: u32) -> bool;
    fn on_page_end(&mut self, ok: bool);
}

impl<P: PageSink + ?Sized> PageSink for &mut P {
    fn on_page_begin(&mut self, width_px: u32, height_px: u32, dpi: u32, page_index: u32) -> bool {
        (**self).on_page_begin(width_px, height_px, dpi, page_index)
    }

    fn on_row(&mut self, gray: &[u8], repeat_count: u32) -> bool {
        (**self).on_row(gray, repeat_count)
    }

    fn on_page_end(&mut self, ok: bool) {
        (**self).on_page_end(ok)
    }
}

/// `RasterDecoder::Result`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeResult {
    /// The whole document decoded.
    Ok,
    /// A malformed or unsupported stream.
    FormatError,
    /// A page wider than [`MAX_WIDTH_PX`] or taller than [`MAX_HEIGHT_PX`].
    TooWide,
    /// The sink refused the page or a row, or the body cap was crossed.
    SinkAbort,
    /// The body ended early or the transport died.
    TransportError,
}

/// 300 dpi Letter is 2550x3300 px; anything beyond is rejected up front (line RLE makes
/// oversized dimensions a decompression bomb).
pub const MAX_WIDTH_PX: u32 = 2560;
/// See [`MAX_WIDTH_PX`].
pub const MAX_HEIGHT_PX: u32 = 4096;

/// One literal run: at most 128 pixels of at most 3 bytes.
const LITERAL_CAP: usize = 128 * 3;
/// The PWG page header prefix with every field we read.
const PWG_PREFIX: usize = proto::PWG_OFF_NUM_COLORS + 4;

/// Integer Rec.601 luma (`rgbToGray`); matches what a mono laser driver would do.
fn rgb_to_gray(px: &[u8]) -> u8 {
    match px {
        &[r, g, b, ..] => ((u32::from(r) * 77 + u32::from(g) * 150 + u32::from(b) * 29) >> 8) as u8,
        _ => 0,
    }
}

/// The arguments of `decodePage`: one page header.
struct Page {
    width: u32,
    height: u32,
    bytes_per_pixel: u32,
    white_is_ff: bool,
    dpi: u32,
    index: u32,
}

/// `RasterDecoder`. It owns its sink; [`RasterDecoder::sink`] gives it back.
pub struct RasterDecoder<P> {
    sink: P,
    /// The gray output row handed to the sink. Heap buffers keep the decoder small to move.
    row: Box<[u8]>,
    literal: Box<[u8]>,
    pwg_hdr: Box<[u8]>,
}

impl<P: PageSink> RasterDecoder<P> {
    pub fn new(sink: P) -> Self {
        Self {
            sink,
            row: vec![0; MAX_WIDTH_PX as usize].into_boxed_slice(),
            literal: vec![0; LITERAL_CAP].into_boxed_slice(),
            pwg_hdr: vec![0; PWG_PREFIX].into_boxed_slice(),
        }
    }

    pub fn sink(&self) -> &P {
        &self.sink
    }

    pub fn sink_mut(&mut self) -> &mut P {
        &mut self.sink
    }

    /// `RasterDecoder::decode`: consumes the document body. `max_pages` caps the pages
    /// decoded; the caller drains the rest. An `expected_sync` of 0 auto-senses; otherwise the
    /// document must open with that sync word, so a declared format must match the body
    /// (RFC 8011).
    pub fn decode<T: Transport>(
        &mut self,
        body: &mut BodyReader<'_, T>,
        max_pages: u32,
        expected_sync: u32,
    ) -> DecodeResult {
        // No page may decode.
        if max_pages == 0 {
            return DecodeResult::FormatError;
        }
        let mut sync = [0u8; 4];
        // Probe the first sync byte so a clean empty body reads as a format error, not a
        // transport error.
        match body.read(&mut sync[..1]) {
            Ok(0) => return DecodeResult::FormatError,
            Err(_) => return DecodeResult::TransportError,
            Ok(_) => {}
        }
        if !body.read_exact(&mut sync[1..]) {
            return DecodeResult::TransportError;
        }
        let sync_word = u32::from_be_bytes(sync);
        if expected_sync != 0 && sync_word != expected_sync {
            return DecodeResult::FormatError;
        }
        match sync_word {
            proto::SYNC_APPLE => self.decode_urf(body, max_pages),
            proto::SYNC_PWG => self.decode_pwg(body, max_pages),
            _ => DecodeResult::FormatError,
        }
    }

    fn decode_urf<T: Transport>(&mut self, body: &mut BodyReader<'_, T>, max_pages: u32) -> DecodeResult {
        // "UNIR" already consumed; the rest of the file header is "AST\0" + u32 page count.
        let mut rest = [0u8; 8];
        if !body.read_exact(&mut rest) {
            return DecodeResult::TransportError;
        }
        if !rest.starts_with(b"AST\0") {
            return DecodeResult::FormatError;
        }
        let page_count = be_u32(&rest, 4);

        // A count of zero means the producer does not know the total. Decode pages until the
        // stream ends cleanly.
        let known_count = page_count > 0;
        let mut pages_decoded = 0u32;
        let pages = if known_count { page_count.min(max_pages) } else { max_pages };
        for p in 0..pages {
            let mut hdr = [0u8; proto::URF_HDR_SIZE];
            match body.read(&mut hdr[..1]) {
                Ok(0) => {
                    // The body cap is a failure, not a clean end of stream.
                    if body.exceeded_cap() {
                        return DecodeResult::SinkAbort;
                    }
                    if !known_count {
                        break;
                    }
                    return DecodeResult::TransportError;
                }
                Err(_) => return DecodeResult::TransportError,
                Ok(_) => {}
            }
            if !body.read_exact(&mut hdr[1..]) {
                return DecodeResult::TransportError;
            }

            let bpp = u32::from(hdr[proto::URF_OFF_BPP]);
            let cspace = hdr[proto::URF_OFF_COLORSPACE];
            let width = be_u32(&hdr, proto::URF_OFF_WIDTH);
            let height = be_u32(&hdr, proto::URF_OFF_HEIGHT);
            let dpi = be_u32(&hdr, proto::URF_OFF_DPI);

            let cspace_ok = match bpp {
                // One-channel gray: 0=sGray, 4=DeviceGray (raster-stream.c rawcspace[]).
                8 => cspace == 0 || cspace == 4,
                // Three-channel RGB: 1=sRGB, 5=RGB.
                24 => cspace == 1 || cspace == 5,
                _ => false,
            };
            if !cspace_ok {
                return DecodeResult::FormatError;
            }
            let page = Page { width, height, bytes_per_pixel: bpp / 8, white_is_ff: true, dpi, index: p };
            let r = self.decode_page(body, page);
            if r != DecodeResult::Ok {
                return r;
            }
            pages_decoded += 1;
        }
        // An unknown-count stream with no page is not a document.
        if !known_count && pages_decoded == 0 {
            return DecodeResult::FormatError;
        }
        DecodeResult::Ok
    }

    fn decode_pwg<T: Transport>(&mut self, body: &mut BodyReader<'_, T>, max_pages: u32) -> DecodeResult {
        // Pages follow until the body ends.
        for p in 0..max_pages {
            // Probe one byte to detect the end of the stream cleanly.
            match body.read(self.pwg_hdr.get_mut(..1).unwrap_or_default()) {
                Ok(0) => {
                    if body.exceeded_cap() {
                        return DecodeResult::SinkAbort;
                    }
                    return if p > 0 { DecodeResult::Ok } else { DecodeResult::FormatError };
                }
                Err(_) => return DecodeResult::TransportError,
                Ok(_) => {}
            }
            if !body.read_exact(self.pwg_hdr.get_mut(1..).unwrap_or_default())
                || !skip_remainder(body, proto::PWG_HDR_SIZE - PWG_PREFIX)
            {
                return DecodeResult::TransportError;
            }

            let hdr = &self.pwg_hdr;
            let width = be_u32(hdr, proto::PWG_OFF_WIDTH);
            let height = be_u32(hdr, proto::PWG_OFF_HEIGHT);
            let dpi = be_u32(hdr, proto::PWG_OFF_HW_RES_X);
            let bits_per_color = be_u32(hdr, proto::PWG_OFF_BITS_PER_COLOR);
            let bits_per_pixel = be_u32(hdr, proto::PWG_OFF_BITS_PER_PIXEL);
            let bytes_per_line = be_u32(hdr, proto::PWG_OFF_BYTES_PER_LINE);
            let color_order = be_u32(hdr, proto::PWG_OFF_COLOR_ORDER);
            let cspace = be_u32(hdr, proto::PWG_OFF_COLOR_SPACE);
            let num_colors = be_u32(hdr, proto::PWG_OFF_NUM_COLORS);

            // The sink contract says 255 is white: accept only the color spaces that agree.
            // The line layout must match the row decoder: any other stride shifts every later
            // row. The product wraps as the C++ u32 multiply does.
            if bits_per_color != 8 || color_order != 0 || bytes_per_line != width.wrapping_mul(bits_per_pixel / 8) {
                return DecodeResult::FormatError;
            }
            let layout_ok = match bits_per_pixel {
                8 => (cspace == proto::CSPACE_W || cspace == proto::CSPACE_SW) && num_colors == 1,
                24 => (cspace == proto::CSPACE_RGB || cspace == proto::CSPACE_SRGB) && num_colors == 3,
                _ => false,
            };
            if !layout_ok {
                return DecodeResult::FormatError;
            }
            let page = Page { width, height, bytes_per_pixel: bits_per_pixel / 8, white_is_ff: true, dpi, index: p };
            let r = self.decode_page(body, page);
            if r != DecodeResult::Ok {
                return r;
            }
        }
        DecodeResult::Ok
    }

    /// `decodePage`: one page of PackBits rows.
    fn decode_page<T: Transport>(&mut self, body: &mut BodyReader<'_, T>, page: Page) -> DecodeResult {
        let Page { width, height, bytes_per_pixel, white_is_ff, dpi, index: page_index } = page;
        // Both bounds guard against decompression bombs. Line RLE repeats one encoded row up
        // to 256 times; an oversized height would block the only firmware task long past any
        // byte cap.
        if width == 0 || height == 0 || width > MAX_WIDTH_PX || height > MAX_HEIGHT_PX {
            return DecodeResult::TooWide;
        }

        if !self.sink.on_page_begin(width, height, dpi, page_index) {
            // Page end is exactly-once, even when begin refuses.
            self.sink.on_page_end(false);
            return DecodeResult::SinkAbort;
        }

        let white = if white_is_ff { 0xFF } else { 0x00 };
        let width = width as usize;
        let bpp = bytes_per_pixel as usize;
        let mut rows_done = 0u32;
        let mut fail = DecodeResult::Ok;
        // A short read is a transport error, or a sink abort when the body cap ended it.
        let short_read = |body: &BodyReader<'_, T>| {
            if body.exceeded_cap() { DecodeResult::SinkAbort } else { DecodeResult::TransportError }
        };

        'rows: while rows_done < height {
            let mut line_repeat_byte = [0u8; 1];
            if !body.read_exact(&mut line_repeat_byte) {
                fail = short_read(body);
                break;
            }
            let line_repeat = u32::from(line_repeat_byte[0]) + 1;
            // A repeat beyond the remaining rows means a corrupted record.
            if line_repeat > height - rows_done {
                self.sink.on_page_end(false);
                return DecodeResult::FormatError;
            }

            // Decode one row of `width` pixels (modified PackBits, raster-stream.c).
            let mut x = 0usize;
            while x < width {
                let mut control = [0u8; 1];
                if !body.read_exact(&mut control) {
                    fail = short_read(body);
                    break 'rows;
                }
                let [control] = control;
                if control == 128 {
                    // Fill the rest of the line with white.
                    self.row.get_mut(x..width).unwrap_or_default().fill(white);
                    x = width;
                } else if control > 128 {
                    // 257 - control literal pixels follow. A packet beyond the row end would
                    // shift every later byte, so reject it.
                    let count = 257 - usize::from(control);
                    if count > width - x {
                        fail = DecodeResult::FormatError;
                        break 'rows;
                    }
                    let literal = self.literal.get_mut(..count * bpp).unwrap_or_default();
                    if !body.read_exact(literal) {
                        fail = short_read(body);
                        break 'rows;
                    }
                    let target = self.row.get_mut(x..x + count).unwrap_or_default();
                    if bpp == 1 {
                        target.copy_from_slice(literal.get(..target.len()).unwrap_or_default());
                    } else {
                        for (pixel, rgb) in target.iter_mut().zip(literal.as_chunks::<3>().0) {
                            *pixel = rgb_to_gray(rgb);
                        }
                    }
                    x += count;
                } else {
                    // The next pixel repeats control + 1 times. A run beyond the row end would
                    // shift every later byte, so reject it like a literal overrun.
                    let count = usize::from(control) + 1;
                    if count > width - x {
                        fail = DecodeResult::FormatError;
                        break 'rows;
                    }
                    let mut px = [0u8; 3];
                    if !body.read_exact(px.get_mut(..bpp).unwrap_or_default()) {
                        fail = short_read(body);
                        break 'rows;
                    }
                    let gray = if bpp == 1 { px[0] } else { rgb_to_gray(&px) };
                    self.row.get_mut(x..x + count).unwrap_or_default().fill(gray);
                    x += count;
                }
            }

            if !self.sink.on_row(self.row.get(..width).unwrap_or_default(), line_repeat) {
                fail = DecodeResult::SinkAbort;
                break;
            }
            rows_done += line_repeat;
        }

        let ok = fail == DecodeResult::Ok;
        self.sink.on_page_end(ok);
        fail
    }
}

/// `skipRemainder`: reads and discards `len` bytes.
fn skip_remainder<T: Transport>(body: &mut BodyReader<'_, T>, mut len: usize) -> bool {
    let mut scratch = [0u8; 128];
    while len > 0 {
        let chunk = len.min(scratch.len());
        if !body.read_exact(&mut scratch[..chunk]) {
            return false;
        }
        len -= chunk;
    }
    true
}
