//! [`ChunkDecoder`]: an incremental, bounded decoder of the chunked transfer coding (RFC 9112,
//! 7.1) that emits the payload only. Input may arrive split anywhere; the output may be a buffer
//! of its own or the input buffer itself (decoding in place).

use super::{MAX_CHUNK_LINE, MAX_TRAILERS, hex_value, is_ows, is_token_char};

/// The chunk-size and trailer line buffer: a line holds one byte less.
const CHUNK_LINE_CAP: usize = MAX_CHUNK_LINE + 1;

/// The state after a feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkFeed {
    NeedInput,
    Complete,
    Invalid,
}

/// The outcome of one [`ChunkDecoder`] feed: the status, the input bytes consumed and the
/// decoded bytes written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkStep {
    pub status: ChunkFeed,
    pub used: usize,
    pub produced: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    Line,
    Data,
    DataCr,
    DataLf,
    Trailers,
    Done,
    Failed,
}

/// The decoder. A size line holds the hex size and optional extensions
/// (`*(OWS ";" OWS token [OWS "=" OWS (token / quoted-string)])`), at most
/// [`super::MAX_CHUNK_LINE`] bytes; after the last chunk come at most [`super::MAX_TRAILERS`]
/// trailer fields, which are checked and dropped. Anything else is [`ChunkFeed::Invalid`], and
/// stays so.
#[derive(Debug, Clone)]
pub struct ChunkDecoder {
    state: ChunkState,
    /// The payload the body must have: exactly, or at most.
    expected_bytes: u64,
    exact: bool,
    decoded_bytes: u64,
    chunk_remaining: u64,
    line: [u8; CHUNK_LINE_CAP],
    line_len: usize,
    trailer_lines: usize,
    saw_cr: bool,
}

/// Where the decoder reads its input and writes its output: two buffers, or one buffer
/// decoded in place.
trait Window {
    fn input_len(&self) -> usize;
    fn output_cap(&self) -> usize;
    fn byte(&self, at: usize) -> Option<u8>;
    /// Moves `len` input bytes from `from` to output position `to`; false when out of range.
    fn copy(&mut self, from: usize, to: usize, len: usize) -> bool;
}

struct Split<'a> {
    input: &'a [u8],
    output: &'a mut [u8],
}

impl Window for Split<'_> {
    fn input_len(&self) -> usize {
        self.input.len()
    }

    fn output_cap(&self) -> usize {
        self.output.len()
    }

    fn byte(&self, at: usize) -> Option<u8> {
        self.input.get(at).copied()
    }

    fn copy(&mut self, from: usize, to: usize, len: usize) -> bool {
        match (self.input.get(from..from + len), self.output.get_mut(to..to + len)) {
            (Some(source), Some(target)) => {
                target.copy_from_slice(source);
                true
            }
            _ => false,
        }
    }
}

struct Shared<'a> {
    buf: &'a mut [u8],
    input_len: usize,
}

impl Window for Shared<'_> {
    fn input_len(&self) -> usize {
        self.input_len
    }

    fn output_cap(&self) -> usize {
        self.buf.len()
    }

    fn byte(&self, at: usize) -> Option<u8> {
        if at < self.input_len { self.buf.get(at).copied() } else { None }
    }

    fn copy(&mut self, from: usize, to: usize, len: usize) -> bool {
        // `memmove`: the output never runs ahead of the input, so unread input survives.
        if from + len > self.input_len || to + len > self.buf.len() {
            return false;
        }
        self.buf.copy_within(from..from + len, to);
        true
    }
}

/// `*(OWS ";" OWS token [OWS "=" OWS (token / quoted-string)])` from
/// `index` to the end of the line.
fn parse_chunk_extensions(line: &[u8], mut i: usize) -> bool {
    // Reads past the end as the C string terminator.
    let at = |i: usize| line.get(i).copied().unwrap_or(0);
    loop {
        let before_whitespace = i;
        while is_ows(at(i)) {
            i += 1;
        }
        if at(i) != b';' {
            // Whitespace must be followed by an extension, not end the line.
            return i == before_whitespace && at(i) == 0;
        }
        i += 1;
        while is_ows(at(i)) {
            i += 1;
        }
        let name = i;
        while is_token_char(at(i)) {
            i += 1;
        }
        if i == name {
            return false;
        }
        let mut equals = i;
        while is_ows(at(equals)) {
            equals += 1;
        }
        if at(equals) != b'=' {
            continue;
        }
        i = equals + 1;
        while is_ows(at(i)) {
            i += 1;
        }
        if at(i) == b'"' {
            i += 1;
            let mut closed = false;
            while at(i) != 0 {
                let c = at(i);
                i += 1;
                if c == b'"' {
                    closed = true;
                    break;
                }
                if c == b'\\' {
                    let escaped = at(i);
                    i += 1;
                    if escaped == 0 || (escaped != b'\t' && (escaped < 32 || escaped == 127)) {
                        return false;
                    }
                } else if !(c == b'\t'
                    || c == b' '
                    || c == b'!'
                    || (b'#'..=b'[').contains(&c)
                    || (b']'..=b'~').contains(&c)
                    || c >= 128)
                {
                    return false;
                }
            }
            if !closed {
                return false;
            }
        } else {
            let value = i;
            while is_token_char(at(i)) {
                i += 1;
            }
            if i == value {
                return false;
            }
        }
    }
}

/// a token name, a colon and a value without control bytes but tab.
fn valid_trailer(line: &[u8]) -> bool {
    let Some(colon) = memchr::memchr(b':', line) else { return false };
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    !name.is_empty()
        && name.iter().all(|byte| is_token_char(*byte))
        && value.iter().all(|byte| (*byte >= 32 || *byte == b'\t') && *byte != 127)
}

/// Parses the hex chunk size at the start of `line`: the size and the index after the digits,
/// or `None` on overflow.
fn parse_chunk_size(line: &[u8]) -> Option<(u64, usize)> {
    let mut size = 0u64;
    let mut i = 0;
    while let Some(digit) = line.get(i).and_then(|byte| hex_value(*byte)) {
        size = size.checked_mul(16)?.checked_add(u64::from(digit))?;
        i += 1;
    }
    Some((size, i))
}

impl ChunkDecoder {
    /// A body of exactly `expected_bytes` of payload: a chunk past them fails before any of it is
    /// emitted, and so does a body that ends short.
    pub fn new(expected_bytes: u64) -> Self {
        Self {
            state: ChunkState::Line,
            expected_bytes,
            exact: true,
            decoded_bytes: 0,
            chunk_remaining: 0,
            line: [0; CHUNK_LINE_CAP],
            line_len: 0,
            trailer_lines: 0,
            saw_cr: false,
        }
    }

    /// A body of any size (its reader bounds it).
    pub fn unbounded() -> Self {
        Self { exact: false, expected_bytes: u64::MAX, ..Self::new(0) }
    }

    /// Decodes `input` into `output`.
    pub fn feed(&mut self, input: &[u8], output: &mut [u8]) -> ChunkStep {
        self.run(&mut Split { input, output })
    }

    /// Decodes `buf[..input_len]` into the start of `buf` (which may be larger than the input):
    /// the output never runs ahead of the input.
    pub fn feed_in_place(&mut self, buf: &mut [u8], input_len: usize) -> ChunkStep {
        // An input that does not exist is Invalid.
        if input_len > buf.len() {
            return ChunkStep { status: ChunkFeed::Invalid, used: 0, produced: 0 };
        }
        self.run(&mut Shared { buf, input_len })
    }

    fn run(&mut self, io: &mut impl Window) -> ChunkStep {
        let mut step = ChunkStep { status: ChunkFeed::NeedInput, used: 0, produced: 0 };
        match self.state {
            ChunkState::Failed => return ChunkStep { status: ChunkFeed::Invalid, ..step },
            ChunkState::Done => return ChunkStep { status: ChunkFeed::Complete, ..step },
            _ => {}
        }
        let input_len = io.input_len();
        while step.used < input_len {
            if self.state == ChunkState::Data {
                let room = io.output_cap().saturating_sub(step.produced);
                if room == 0 {
                    return step;
                }
                let available = input_len - step.used;
                let take = usize::try_from(self.chunk_remaining).map_or(available, |left| left.min(available));
                let copy = take.min(room);
                if !io.copy(step.used, step.produced, copy) {
                    return self.fail(step);
                }
                step.used += copy;
                step.produced += copy;
                // `copy` is at most `chunk_remaining`, so neither counter wraps.
                self.chunk_remaining -= copy as u64;
                self.decoded_bytes += copy as u64;
                if self.chunk_remaining == 0 {
                    self.state = ChunkState::DataCr;
                }
                continue;
            }

            let Some(c) = io.byte(step.used) else { return self.fail(step) };
            step.used += 1;
            match self.state {
                ChunkState::DataCr => {
                    if c != b'\r' {
                        return self.fail(step);
                    }
                    self.state = ChunkState::DataLf;
                }
                ChunkState::DataLf => {
                    if c != b'\n' {
                        return self.fail(step);
                    }
                    self.state = ChunkState::Line;
                }
                ChunkState::Line | ChunkState::Trailers if self.saw_cr => {
                    if c != b'\n' {
                        return self.fail(step);
                    }
                    self.saw_cr = false;
                    if let Some(status) = self.end_line() {
                        return match status {
                            ChunkFeed::Invalid => self.fail(step),
                            _ => ChunkStep { status, ..step },
                        };
                    }
                }
                ChunkState::Line | ChunkState::Trailers => {
                    if c == b'\r' {
                        self.saw_cr = true;
                        continue;
                    }
                    // Bytes from 128 up pass (obs-text).
                    if (c < 32 && c != b'\t') || c == 127 || self.line_len + 1 >= CHUNK_LINE_CAP {
                        return self.fail(step);
                    }
                    let Some(slot) = self.line.get_mut(self.line_len) else { return self.fail(step) };
                    *slot = c;
                    self.line_len += 1;
                }
                ChunkState::Data | ChunkState::Done | ChunkState::Failed => {}
            }
        }
        if self.state == ChunkState::Done {
            step.status = ChunkFeed::Complete;
        }
        step
    }

    /// Handles a complete size or trailer line: `Some` ends the feed with that status.
    fn end_line(&mut self) -> Option<ChunkFeed> {
        let line = self.line.get(..self.line_len).unwrap_or(&[]);
        if self.state == ChunkState::Trailers {
            if line.is_empty() {
                if self.exact && self.decoded_bytes != self.expected_bytes {
                    return Some(ChunkFeed::Invalid);
                }
                self.state = ChunkState::Done;
                return Some(ChunkFeed::Complete);
            }
            self.trailer_lines += 1;
            if self.trailer_lines > MAX_TRAILERS || !valid_trailer(line) {
                return Some(ChunkFeed::Invalid);
            }
            self.line_len = 0;
            return None;
        }
        let Some((size, digits)) = parse_chunk_size(line) else { return Some(ChunkFeed::Invalid) };
        if digits == 0 || !parse_chunk_extensions(line, digits) {
            return Some(ChunkFeed::Invalid);
        }
        self.line_len = 0;
        if size == 0 {
            self.state = ChunkState::Trailers;
        } else {
            // A chunk past the announced length fails before any of it is emitted.
            if self.decoded_bytes > self.expected_bytes || size > self.expected_bytes - self.decoded_bytes {
                return Some(ChunkFeed::Invalid);
            }
            self.chunk_remaining = size;
            self.state = ChunkState::Data;
        }
        None
    }

    fn fail(&mut self, step: ChunkStep) -> ChunkStep {
        self.state = ChunkState::Failed;
        ChunkStep { status: ChunkFeed::Invalid, ..step }
    }
}
