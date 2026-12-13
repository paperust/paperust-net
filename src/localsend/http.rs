//! `LocalsendHttp`: request-line, header, chunked-body and query helpers of the LocalSend
//! server. They work on plain bytes, so the host tests run them.

use super::until_nul;
use crate::http::hex_value;

const API_PREFIX: &[u8] = b"/api/localsend/v2/";

/// Longest upload target (`MAX_TARGET_LEN`): the API prefix, `upload?`, and the three query
/// parameters with a worst-case percent-encoded 64-byte file id (3 chars per byte).
pub const MAX_TARGET_LEN: usize = 18 + 7 + (10 + 16) + (1 + 7 + 64 * 3) + (1 + 6 + 16);

/// Trailer lines accepted after the last chunk.
const MAX_TRAILER_LINES: usize = 32;
/// Size of the chunk metadata line buffer (`line_`); a line holds one byte less.
const CHUNK_LINE_CAP: usize = 128;

/// `LocalsendRoute`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Unknown,
    Register,
    PrepareUpload,
    Upload,
    Cancel,
    Info,
}

/// `matchLocalsendRoute`: exact match against the five v2 endpoints. `upload` and `cancel`
/// carry their query string, so they match on the `name?` prefix.
pub fn match_route(method: &[u8], target: &[u8]) -> Route {
    let (method, target) = (until_nul(method), until_nul(target));
    let Some(route) = target.strip_prefix(API_PREFIX) else { return Route::Unknown };
    let post = method == b"POST";
    if post && route == b"register" {
        Route::Register
    } else if post && route == b"prepare-upload" {
        Route::PrepareUpload
    } else if post && route.starts_with(b"upload?") {
        Route::Upload
    } else if post && route.starts_with(b"cancel?") {
        Route::Cancel
    } else if method == b"GET" && route == b"info" {
        Route::Info
    } else {
        Route::Unknown
    }
}

/// The method and target of a request line, copied out so the line buffer can be reused for
/// the header lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLine {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
}

/// Splits `bytes` at the first `byte`: the part before it and the part after it.
fn split_once(bytes: &[u8], byte: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|b| *b == byte)?;
    Some((bytes.get(..at)?, bytes.get(at + 1..)?))
}

/// `localsendParseRequestLine`: splits `METHOD SP target SP version`. `None` on a malformed
/// line or a token that does not fit its cap (terminator included, as in C++).
pub fn parse_request_line(line: &[u8], method_cap: usize, target_cap: usize) -> Option<RequestLine> {
    let line = until_nul(line);
    if method_cap == 0 || target_cap == 0 {
        return None;
    }
    let (method, rest) = split_once(line, b' ')?;
    let (target, version) = split_once(rest, b' ')?;
    // Only the first byte of the version is checked, as in C++: it must exist.
    if version.is_empty()
        || method.is_empty()
        || method.len() >= method_cap
        || target.is_empty()
        || target.len() >= target_cap
    {
        return None;
    }
    Some(RequestLine { method: method.to_vec(), target: target.to_vec() })
}

/// `HeaderFeed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderFeed {
    More,
    Done,
    Overflow,
}

/// `LocalsendHeaderParser`: consumes one header line (without CRLF) at a time and records the
/// body framing. Conflicting or malformed framing sets `invalid`.
#[derive(Debug, Clone, Default)]
pub struct HeaderParser {
    pub content_length: u64,
    pub chunked: bool,
    pub invalid: bool,
    lines: usize,
    has_content_length: bool,
    has_transfer_encoding: bool,
}

fn is_ows(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

fn trim_ows_start(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes
        && is_ows(*first)
    {
        bytes = rest;
    }
    bytes
}

fn trim_ows_end(mut bytes: &[u8]) -> &[u8] {
    while let [rest @ .., last] = bytes
        && is_ows(*last)
    {
        bytes = rest;
    }
    bytes
}

fn strip_prefix_ignore_case<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let head = line.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) { line.get(prefix.len()..) } else { None }
}

/// `parseContentLength`: decimal digits between optional whitespace, without overflow.
fn parse_content_length(value: &[u8]) -> Option<u64> {
    let value = trim_ows_end(trim_ows_start(value));
    if value.is_empty() {
        return None;
    }
    value.iter().try_fold(0u64, |n, byte| {
        let digit = char::from(*byte).to_digit(10)?;
        n.checked_mul(10)?.checked_add(u64::from(digit))
    })
}

impl HeaderParser {
    /// `MAX_LINES`: header lines before the terminator.
    pub const MAX_LINES: usize = 32;

    pub fn new() -> Self {
        Self::default()
    }

    /// `LocalsendHeaderParser::feed`: `Done` on the blank terminator line, `Overflow` when
    /// the line cap is reached first.
    pub fn feed(&mut self, line: &[u8]) -> HeaderFeed {
        let line = until_nul(line);
        if line.is_empty() {
            return HeaderFeed::Done;
        }
        if self.lines >= Self::MAX_LINES {
            return HeaderFeed::Overflow;
        }
        self.lines += 1;
        if let Some(value) = strip_prefix_ignore_case(line, b"Content-Length:") {
            match parse_content_length(value) {
                Some(length) if !self.has_content_length => {
                    self.content_length = length;
                    self.has_content_length = true;
                }
                _ => self.invalid = true,
            }
        } else if let Some(value) = strip_prefix_ignore_case(line, b"Transfer-Encoding:") {
            let value = trim_ows_end(trim_ows_start(value));
            // Only a lone `chunked` coding is supported; anything else is ambiguous framing.
            if self.has_transfer_encoding || self.has_content_length || !value.eq_ignore_ascii_case(b"chunked") {
                self.invalid = true;
            } else {
                self.chunked = true;
                self.has_transfer_encoding = true;
            }
        }
        if self.has_content_length && self.has_transfer_encoding {
            self.invalid = true;
        }
        HeaderFeed::More
    }
}

/// `ChunkFeed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkFeed {
    NeedInput,
    Complete,
    Invalid,
}

/// The outcome of one [`ChunkDecoder`] feed: the status, the input bytes consumed and the
/// decoded bytes written (`inputUsed`, `outputLen`).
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

/// `LocalsendChunkDecoder`: an incremental, bounded HTTP chunk decoder that emits decoded
/// bytes only and insists on exactly `expected_bytes` of payload.
#[derive(Debug, Clone)]
pub struct ChunkDecoder {
    state: ChunkState,
    expected_bytes: u64,
    decoded_bytes: u64,
    chunk_remaining: u64,
    line: [u8; CHUNK_LINE_CAP],
    line_len: usize,
    trailer_lines: usize,
    saw_cr: bool,
}

/// Where the decoder reads its input and writes its output: two buffers, or one buffer
/// decoded in place (the C++ decoder accepts overlapping pointers).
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

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// `parseChunkExtensions`: `*(OWS ";" OWS token [OWS "=" OWS (token / quoted-string)])` from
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

/// `validTrailer`: a token name, a colon and a value without control bytes but tab.
fn valid_trailer(line: &[u8]) -> bool {
    let Some((name, value)) = split_once(line, b':') else { return false };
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
    pub fn new(expected_bytes: u64) -> Self {
        Self {
            state: ChunkState::Line,
            expected_bytes,
            decoded_bytes: 0,
            chunk_remaining: 0,
            line: [0; CHUNK_LINE_CAP],
            line_len: 0,
            trailer_lines: 0,
            saw_cr: false,
        }
    }

    /// `LocalsendChunkDecoder::feed` with separate input and output buffers.
    pub fn feed(&mut self, input: &[u8], output: &mut [u8]) -> ChunkStep {
        self.run(&mut Split { input, output })
    }

    /// `LocalsendChunkDecoder::feed` with the output overlapping the input: decodes
    /// `buf[..input_len]` into the start of `buf`, which may be larger than the input.
    pub fn feed_in_place(&mut self, buf: &mut [u8], input_len: usize) -> ChunkStep {
        // The C++ argument check: an input that does not exist is Invalid.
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
                    // Bytes from 128 up pass, as on the device where `char` is unsigned.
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
                if self.decoded_bytes != self.expected_bytes {
                    return Some(ChunkFeed::Invalid);
                }
                self.state = ChunkState::Done;
                return Some(ChunkFeed::Complete);
            }
            self.trailer_lines += 1;
            if self.trailer_lines > MAX_TRAILER_LINES || !valid_trailer(line) {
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

/// `bodyDest`: the room for one body read at `offset` of `buf`, or `None` when the offset
/// already fills the buffer. Drain mode passes offset 0.
pub fn body_dest(buf: &mut [u8], offset: u64) -> Option<&mut [u8]> {
    let offset = usize::try_from(offset).ok()?;
    if offset >= buf.len() {
        return None;
    }
    buf.get_mut(offset..)
}

/// `reasonPhrase`: unknown codes map to "OK".
pub fn reason_phrase(code: u16) -> &'static str {
    match code {
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

/// `queryParam`: the percent-decoded value of `key` in the query of `target`. Senders
/// form-encode ids, so `+` is a space. `None` when the key is absent, the value does not fit
/// `cap`, or it carries a malformed or NUL escape.
pub fn query_param(target: &[u8], key: &[u8], cap: usize) -> Option<Vec<u8>> {
    let (target, key) = (until_nul(target), until_nul(key));
    if cap == 0 {
        return None;
    }
    let (_, mut query) = split_once(target, b'?')?;
    while !query.is_empty() {
        if query.starts_with(key) && query.get(key.len()) == Some(&b'=') {
            return decode_value(query.get(key.len() + 1..)?, cap);
        }
        (_, query) = split_once(query, b'&')?;
    }
    None
}

/// Decodes one query value up to `&` or the end.
fn decode_value(value: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&byte) = value.get(i)
        && byte != b'&'
    {
        i += 1;
        let c = match byte {
            b'+' => b' ',
            b'%' => {
                // The escape may read across `&`, as the C++ does; `&` is no hex digit anyway.
                let high = hex_value(*value.get(i)?);
                let low = hex_value(*value.get(i + 1)?);
                i += 2;
                match (high, low) {
                    (Some(high), Some(low)) if high * 16 + low >= 1 => high * 16 + low,
                    _ => return None,
                }
            }
            other => other,
        };
        if out.len() + 1 >= cap {
            return None;
        }
        out.push(c);
    }
    Some(out)
}
