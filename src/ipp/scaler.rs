//! `PageScaler` and `ScaledPageSink`: gray pages of any size from the raster decoder become
//! finished 1-bit target rows (box downsample and Floyd-Steinberg dither), letterboxed to the
//! target page size.
//!
//! The scaler holds no page bitmap: a second full-page copy costs 48 KB, which the device
//! lacks with WiFi active. The consumer draws each row directly into the panel framebuffer.

use super::raster::PageSink;

/// `ScaledPageSink`. The consumer commits a page only when the service accepts the whole job:
/// page-end callbacks arrive before the service validates the remaining request body, so
/// committing there can show a printout the job then rejects.
pub trait ScaledPageSink {
    fn on_scaled_page_begin(&mut self, page_index: u32, box_x: i32, box_y: i32, box_w: i32, box_h: i32) -> bool;
    /// `row_bits`: MSB first, bit set = black, `width` pixels wide, drawn at target row `y`
    /// from column `x_offset`.
    fn on_scaled_row(&mut self, y: i32, x_offset: i32, row_bits: &[u8], width: i32) -> bool;
    fn on_scaled_page_end(&mut self, ok: bool, page_index: u32);
    /// The service validated the complete job: commit the shown page now.
    fn on_job_accepted(&mut self) {}
}

impl<S: ScaledPageSink + ?Sized> ScaledPageSink for &mut S {
    fn on_scaled_page_begin(&mut self, page_index: u32, box_x: i32, box_y: i32, box_w: i32, box_h: i32) -> bool {
        (**self).on_scaled_page_begin(page_index, box_x, box_y, box_w, box_h)
    }

    fn on_scaled_row(&mut self, y: i32, x_offset: i32, row_bits: &[u8], width: i32) -> bool {
        (**self).on_scaled_row(y, x_offset, row_bits, width)
    }

    fn on_scaled_page_end(&mut self, ok: bool, page_index: u32) {
        (**self).on_scaled_page_end(ok, page_index)
    }

    fn on_job_accepted(&mut self) {
        (**self).on_job_accepted()
    }
}

/// `MAX_TARGET_WIDTH`.
pub const MAX_TARGET_WIDTH: i32 = 800;
/// `MAX_ROW_BYTES`.
pub const MAX_ROW_BYTES: usize = (MAX_TARGET_WIDTH as usize).div_ceil(8);
const TARGET_WIDTH: usize = MAX_TARGET_WIDTH as usize;

/// `PageScaler`. It owns its consumer; [`PageScaler::consumer`] gives it back.
pub struct PageScaler<S> {
    out_w: i32,
    out_h: i32,
    consumer: S,

    src_w: u32,
    src_h: u32,
    src_y: u32,
    cur_page: u32,
    box_x: i32,
    box_y: i32,
    box_w: i32,
    box_h: i32,
    cur_target_row: i32,
    active: bool,
    aborted: bool,

    // Heap buffers: together they are too big for a firmware stack.
    sum: Box<[u32]>,
    /// A max-size page packs more than 65535 samples per bucket.
    cnt: Box<[u32]>,
    /// Floyd-Steinberg error carried into the next row.
    err: Box<[i16]>,
    next_err: Box<[i16]>,
    row_bits: [u8; MAX_ROW_BYTES],
}

impl<S: ScaledPageSink> PageScaler<S> {
    pub fn new(out_w: i32, out_h: i32, consumer: S) -> Self {
        Self {
            out_w,
            out_h,
            consumer,
            src_w: 0,
            src_h: 0,
            src_y: 0,
            cur_page: 0,
            box_x: 0,
            box_y: 0,
            box_w: 0,
            box_h: 0,
            cur_target_row: -1,
            active: false,
            aborted: false,
            sum: vec![0; TARGET_WIDTH].into_boxed_slice(),
            cnt: vec![0; TARGET_WIDTH].into_boxed_slice(),
            err: vec![0; TARGET_WIDTH + 2].into_boxed_slice(),
            next_err: vec![0; TARGET_WIDTH + 2].into_boxed_slice(),
            row_bits: [0; MAX_ROW_BYTES],
        }
    }

    pub fn consumer(&self) -> &S {
        &self.consumer
    }

    pub fn consumer_mut(&mut self) -> &mut S {
        &mut self.consumer
    }

    /// `resetAccumulators`.
    fn reset_accumulators(&mut self) {
        self.sum.fill(0);
        self.cnt.fill(0);
    }

    /// Emits the current packed row, `box_w` pixels, at target row `r` of the box.
    fn emit_row(&mut self, r: i32) -> bool {
        let (y, x, w) = (self.box_y.wrapping_add(r), self.box_x, self.box_w);
        let bytes = usize::try_from(w).map_or(0, |w| w.div_ceil(8));
        let bits = self.row_bits.get(..bytes).unwrap_or_default();
        self.consumer.on_scaled_row(y, x, bits, w)
    }

    /// `flushTargetRow`: dithers the accumulated target row and hands it to the consumer.
    fn flush_target_row(&mut self) {
        if self.cur_target_row < 0 || self.cur_target_row >= self.box_h {
            self.reset_accumulators();
            return;
        }

        self.row_bits.fill(0);
        self.next_err.fill(0);

        let mut carry_right = 0i32;
        let mut last_avg = 255i32;
        let box_w = usize::try_from(self.box_w).unwrap_or(0).min(TARGET_WIDTH);
        for x in 0..box_w {
            // An upscale maps several target columns to one source sample and leaves the
            // in-between buckets empty; fill them with the previous column.
            let (sum, cnt) = (self.sum.get(x).copied().unwrap_or(0), self.cnt.get(x).copied().unwrap_or(0));
            // The average of 8-bit samples fits i32.
            let avg = sum.checked_div(cnt).map_or(last_avg, |avg| avg as i32);
            last_avg = avg;
            let carried = i32::from(self.err.get(x + 1).copied().unwrap_or(0));
            let v = (avg + carried + carry_right).clamp(0, 255);
            // 0 = black.
            let out = if v < 128 { 0 } else { 255 };
            let e = v - out;
            carry_right = (e * 7) / 16;
            for (at, share) in [(x, (e * 3) / 16), (x + 1, (e * 5) / 16), (x + 2, e / 16)] {
                if let Some(slot) = self.next_err.get_mut(at) {
                    // The C++ adds in int and stores back into int16_t.
                    *slot = (i32::from(*slot) + share) as i16;
                }
            }
            if out == 0
                && let Some(byte) = self.row_bits.get_mut(x >> 3)
            {
                *byte |= 0x80 >> (x & 7);
            }
        }
        self.err.copy_from_slice(&self.next_err);
        self.reset_accumulators();

        if !self.emit_row(self.cur_target_row) {
            self.aborted = true;
        }
    }
}

impl<S: ScaledPageSink> PageSink for PageScaler<S> {
    /// `PageScaler::onPageBegin`: fits the source into the target with its aspect ratio and
    /// centres the letterbox.
    fn on_page_begin(&mut self, width_px: u32, height_px: u32, _dpi: u32, page_index: u32) -> bool {
        if width_px == 0 || height_px == 0 {
            return false;
        }
        self.src_w = width_px;
        self.src_h = height_px;
        self.src_y = 0;
        self.cur_page = page_index;
        self.aborted = false;

        // The products and casts wrap as the C++ u64 math and int conversions do.
        let (src_w, src_h) = (u64::from(width_px), u64::from(height_px));
        let mut w = self.out_w;
        let mut h = ((self.out_w as u64).wrapping_mul(src_h) / src_w) as i32;
        if h > self.out_h {
            h = self.out_h;
            w = ((self.out_h as u64).wrapping_mul(src_w) / src_h) as i32;
            if w > self.out_w {
                w = self.out_w;
            }
        }
        w = w.clamp(1, MAX_TARGET_WIDTH);
        h = h.max(1);
        self.box_w = w;
        self.box_h = h;
        self.box_x = self.out_w.wrapping_sub(w) / 2;
        self.box_y = self.out_h.wrapping_sub(h) / 2;

        self.err.fill(0);
        self.reset_accumulators();
        self.cur_target_row = 0;
        self.active = true;

        self.consumer.on_scaled_page_begin(page_index, self.box_x, self.box_y, self.box_w, self.box_h)
    }

    /// `PageScaler::onRow`: adds `repeat_count` copies of the row to the target buckets.
    fn on_row(&mut self, gray: &[u8], repeat_count: u32) -> bool {
        if !self.active || u32::try_from(gray.len()) != Ok(self.src_w) {
            return false;
        }
        // box_w and box_h are at least 1 after on_page_begin.
        let (box_w, box_h) = (self.box_w as u64, self.box_h as u64);
        let src_w = u64::from(self.src_w);
        let mut rep = 0;
        while rep < repeat_count && self.src_y < self.src_h {
            // src_y < src_h and box_h < 2^31 keep the product within u64.
            let ty = (u64::from(self.src_y) * box_h / u64::from(self.src_h)) as i32;
            if ty != self.cur_target_row {
                self.flush_target_row();
                if self.aborted {
                    return false;
                }
                // Upscaling skips target rows: repeat the flushed row so no stripe of
                // background is left inside the letterbox.
                let mut r = self.cur_target_row + 1;
                while r < ty && r < self.box_h {
                    if !self.emit_row(r) {
                        self.aborted = true;
                        return false;
                    }
                    r += 1;
                }
                self.cur_target_row = ty;
            }
            for (sx, sample) in gray.iter().enumerate() {
                let tx = (sx as u64 * box_w / src_w) as usize;
                if let (Some(sum), Some(cnt)) = (self.sum.get_mut(tx), self.cnt.get_mut(tx)) {
                    *sum = sum.wrapping_add(u32::from(*sample));
                    *cnt = cnt.wrapping_add(1);
                }
            }
            rep += 1;
            self.src_y += 1;
        }
        true
    }

    /// `PageScaler::onPageEnd`. A final-row consumer rejection reaches `on_scaled_page_end`
    /// but cannot travel back through this unit return, as in C++.
    fn on_page_end(&mut self, ok: bool) {
        if !self.active {
            return;
        }
        if ok && !self.aborted {
            self.flush_target_row();
            // The last source row's content fills every target row to the box bottom.
            let mut r = self.cur_target_row + 1;
            while !self.aborted && r < self.box_h {
                if !self.emit_row(r) {
                    self.aborted = true;
                }
                r += 1;
            }
        }
        self.active = false;
        self.consumer.on_scaled_page_end(ok && !self.aborted, self.cur_page);
    }
}
