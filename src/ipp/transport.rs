//! `IppTransport.h`: the byte transport of the IPP server core, a small buffered reader over
//! it, and the HTTP body framing (identity and chunked) with a cumulative byte cap.

use std::io;

use crate::http::hex_value;

/// Size of the read buffer of [`ByteReader`].
const READ_BUF: usize = 512;
/// Size of the chunk size line buffer (`line[32]`); a line holds one byte less.
const CHUNK_LINE_CAP: usize = 32;
/// Trailer field lines accepted after the last chunk.
const MAX_TRAILER_LINES: usize = 32;

/// `IppTransport`: the connection to one client. The firmware implements it over a socket.
pub trait Transport {
    /// Blocking read of up to `buf.len()` bytes: `Ok(n > 0)` bytes read, `Ok(0)` on an orderly
    /// close, an error on failure or timeout.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Writes all of `buf`.
    fn write(&mut self, buf: &[u8]) -> io::Result<()>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read(buf)
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        (**self).write(buf)
    }
}

/// `IppByteReader`: parses byte by byte without a transport read per byte. The buffer is a
/// fixed member.
pub struct ByteReader<T> {
    io: T,
    buf: [u8; READ_BUF],
    fill: usize,
    pos: usize,
}

impl<T: Transport> ByteReader<T> {
    pub fn new(io: T) -> Self {
        Self { io, buf: [0; READ_BUF], fill: 0, pos: 0 }
    }

    /// The transport, for the responses written between reads.
    pub fn transport(&mut self) -> &mut T {
        &mut self.io
    }

    /// Refills the buffer; false on close or error.
    fn refill(&mut self) -> bool {
        match self.io.read(&mut self.buf) {
            Ok(n) if n > 0 => {
                // A transport cannot report more than it was given room for.
                self.fill = n.min(READ_BUF);
                self.pos = 0;
                true
            }
            _ => false,
        }
    }

    /// `readByte`: `None` on close or error.
    pub fn read_byte(&mut self) -> Option<u8> {
        if self.pos >= self.fill && !self.refill() {
            return None;
        }
        let byte = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }

    /// `readExact`: fills all of `out`.
    pub fn read_exact(&mut self, out: &mut [u8]) -> bool {
        let mut done = 0;
        while done < out.len() {
            if self.pos < self.fill {
                let chunk = (self.fill - self.pos).min(out.len() - done);
                match (out.get_mut(done..done + chunk), self.buf.get(self.pos..self.pos + chunk)) {
                    (Some(target), Some(source)) => target.copy_from_slice(source),
                    _ => return false,
                }
                self.pos += chunk;
                done += chunk;
            } else if !self.refill() {
                return false;
            }
        }
        true
    }

    /// `skipExact`: reads and discards `len` bytes.
    pub fn skip_exact(&mut self, mut len: usize) -> bool {
        let mut scratch = [0u8; 64];
        while len > 0 {
            let chunk = len.min(scratch.len());
            if !self.read_exact(&mut scratch[..chunk]) {
                return false;
            }
            len -= chunk;
        }
        true
    }

    /// `readLine`: reads a line ended by LF, with an optional CR before it, into `out`
    /// without the line break. False at the end of input, on a NUL byte, or when the line
    /// does not fit a buffer of `cap` bytes (`cap - 1` bytes of text).
    pub fn read_line(&mut self, out: &mut Vec<u8>, cap: usize) -> bool {
        out.clear();
        // C++ writes `out[maxLen - 1]`: a zero-size buffer has no slot at all.
        if cap == 0 {
            return false;
        }
        while out.len() + 1 < cap {
            let Some(c) = self.read_byte() else { return false };
            // NUL has no place in these text lines.
            if c == 0 {
                return false;
            }
            if c == b'\n' {
                if out.last() == Some(&b'\r') {
                    out.pop();
                }
                return true;
            }
            out.push(c);
        }
        // The line fills the buffer. Accept it only when the next byte ends it.
        match self.read_byte() {
            Some(b'\n') => {
                // The line break started inside the buffer: strip its CR.
                if out.last() == Some(&b'\r') {
                    out.pop();
                }
                true
            }
            // The break lies fully outside: a stored trailing CR is data.
            Some(b'\r') => self.read_byte() == Some(b'\n'),
            _ => false,
        }
    }
}

/// A body read failed: the transport ended or failed, or the framing is malformed. It
/// latches: every later read fails too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyError;

/// `IppBodyReader`: the HTTP body over a [`ByteReader`], identity with a Content-Length or
/// chunked. A cumulative byte cap stops a client from streaming unbounded data at the
/// device.
pub struct BodyReader<'a, T> {
    input: &'a mut ByteReader<T>,
    chunked: bool,
    /// Bytes left in the current chunk, or in the identity body.
    remaining: u64,
    consumed: u64,
    cap_bytes: u64,
    done: bool,
    over_cap: bool,
    /// Latched: framing errors close the body.
    framing_failed: bool,
    /// A payload chunk must end with an empty line.
    after_payload: bool,
    line: Vec<u8>,
}

impl<'a, T: Transport> BodyReader<'a, T> {
    pub fn new(input: &'a mut ByteReader<T>, chunked: bool, content_length: u64, cap_bytes: u64) -> Self {
        Self {
            input,
            chunked,
            remaining: if chunked { 0 } else { content_length },
            consumed: 0,
            cap_bytes,
            done: !chunked && content_length == 0,
            over_cap: false,
            framing_failed: false,
            after_payload: false,
            line: Vec::with_capacity(CHUNK_LINE_CAP),
        }
    }

    /// `exceededCap`.
    pub fn exceeded_cap(&self) -> bool {
        self.over_cap
    }

    /// `bytesConsumed`.
    pub fn bytes_consumed(&self) -> u64 {
        self.consumed
    }

    fn fail_framing(&mut self) -> bool {
        self.framing_failed = true;
        false
    }

    /// `nextChunkHeader`: reads the next chunk size line, and the trailer section after the
    /// last chunk.
    fn next_chunk_header(&mut self) -> bool {
        if self.framing_failed {
            return false;
        }
        if !self.input.read_line(&mut self.line, CHUNK_LINE_CAP) {
            return self.fail_framing();
        }
        if self.after_payload {
            // The payload must end with a line break before the next size line.
            if !self.line.is_empty() || !self.input.read_line(&mut self.line, CHUNK_LINE_CAP) {
                return self.fail_framing();
            }
        }
        let mut size = 0u64;
        let mut digits = 0;
        while let Some(digit) = self.line.get(digits).and_then(|byte| hex_value(*byte)) {
            // The bound below keeps `size * 16 + 15` within u64.
            size = size * 16 + u64::from(digit);
            digits += 1;
            if size > (u64::MAX - 15) / 16 {
                return self.fail_framing();
            }
        }
        if digits == 0 {
            return self.fail_framing();
        }
        // Only chunk extensions (";name=value") may follow the size field.
        if !matches!(self.line.get(digits), None | Some(b';')) {
            return self.fail_framing();
        }
        self.remaining = size;
        self.after_payload = size > 0;
        if size == 0 {
            // Consume the trailer section through the empty line. Only that line completes
            // the body. A bounded line count stops endless trailer fields.
            let mut trailer_lines = 0;
            loop {
                if !self.input.read_line(&mut self.line, CHUNK_LINE_CAP) {
                    return self.fail_framing();
                }
                if self.line.is_empty() {
                    self.done = true;
                    return true;
                }
                if trailer_lines >= MAX_TRAILER_LINES {
                    return self.fail_framing();
                }
                trailer_lines += 1;
            }
        }
        true
    }

    /// `read`: `Ok(n > 0)` bytes read, `Ok(0)` at the end of the body or past the cap, an
    /// error on a transport or framing failure.
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, BodyError> {
        if self.framing_failed {
            return Err(BodyError);
        }
        if self.done || self.over_cap {
            return Ok(0);
        }
        if self.chunked && self.remaining == 0 {
            if !self.next_chunk_header() {
                return Err(BodyError);
            }
            if self.done {
                return Ok(0);
            }
        }
        let want = usize::try_from(self.remaining).map_or(out.len(), |remaining| remaining.min(out.len()));
        // A failed payload read latches: later drains must not retry into a partial body.
        let read = match out.get_mut(..want) {
            Some(target) => self.input.read_exact(target),
            None => false,
        };
        if !read {
            self.fail_framing();
            return Err(BodyError);
        }
        // `want` is at most `remaining`.
        self.remaining -= want as u64;
        self.consumed = self.consumed.saturating_add(want as u64);
        if self.consumed > self.cap_bytes {
            self.over_cap = true;
            return Ok(0);
        }
        if !self.chunked && self.remaining == 0 {
            self.done = true;
        }
        Ok(want)
    }

    /// `readExact`: fills all of `out`; false at the end of the body or on an error.
    pub fn read_exact(&mut self, out: &mut [u8]) -> bool {
        let mut done = 0;
        while done < out.len() {
            let Some(rest) = out.get_mut(done..) else { return false };
            match self.read(rest) {
                Ok(n) if n > 0 => done += n,
                _ => return false,
            }
        }
        true
    }

    /// `drain`: consumes the rest of the body for connection reuse, bounded by the cap.
    /// False when the transport or the framing fails.
    pub fn drain(&mut self) -> bool {
        let mut scratch = [0u8; 256];
        while !self.done && !self.over_cap {
            if self.read(&mut scratch).is_err() {
                return false;
            }
        }
        true
    }
}
