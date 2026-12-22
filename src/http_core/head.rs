//! The head of a request: the request line and the header fields, parsed as a whole.

use super::{MAX_HEADERS, MAX_METHOD, MAX_TARGET, is_token_char, trim_ows};

/// Why no head was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadError {
    /// The peer closed before a request began: nothing to answer.
    Closed,
    /// The transport failed or the service is stopping: nothing to answer.
    Failed,
    /// The peer closed its side in the middle of the head: 400.
    Cut,
    /// The head did not come within [`super::HEAD_WAIT`] (or a read stalled, or the budget ran
    /// out): 408.
    TimedOut,
    /// The head is larger than [`super::MAX_HEAD`] or has more than [`super::MAX_HEADERS`]
    /// fields: 431.
    TooLarge,
    /// The request target is longer than [`super::MAX_TARGET`]: 414.
    UriTooLong,
    /// The request line or a header field is malformed: 400.
    Malformed,
    /// The body framing is ambiguous or not supported (RFC 9112, 6.3): 400.
    Framing,
}

impl HeadError {
    /// The status to answer with, `None` when nobody is there to read it.
    pub fn status(self) -> Option<u16> {
        match self {
            HeadError::Closed | HeadError::Failed => None,
            HeadError::TimedOut => Some(408),
            HeadError::TooLarge => Some(431),
            HeadError::UriTooLong => Some(414),
            HeadError::Cut | HeadError::Malformed | HeadError::Framing => Some(400),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
}

/// How the body of a request is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// No body.
    None,
    /// `Content-Length` bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
}

/// A parsed head; the slices are those of the connection's buffer.
#[derive(Debug, Clone, Copy)]
pub struct Head<'b> {
    pub method: &'b [u8],
    /// The request target as sent: the path and the query.
    pub target: &'b [u8],
    pub version: Version,
    pub framing: Framing,
    /// Whether the client keeps the connection for another request: HTTP/1.1 unless
    /// `Connection: close`, HTTP/1.0 only with `Connection: keep-alive`.
    pub keep_alive: bool,
    /// `Expect: 100-continue`.
    pub expect_continue: bool,
    /// The header field lines.
    fields: &'b [u8],
}

impl<'b> Head<'b> {
    /// The fields as names and values, the values without the whitespace around them.
    pub fn headers(&self) -> Headers<'b> {
        Headers { rest: self.fields }
    }

    /// The value of the first field named `name` (ignoring ASCII case).
    pub fn header(&self, name: &str) -> Option<&'b [u8]> {
        self.headers().find(|(field, _)| field.eq_ignore_ascii_case(name.as_bytes())).map(|(_, value)| value)
    }

    /// The target before `?`.
    pub fn path(&self) -> &'b [u8] {
        self.target.split(|byte| *byte == b'?').next().unwrap_or_default()
    }

    /// The target after the first `?`.
    pub fn query(&self) -> Option<&'b [u8]> {
        let at = memchr::memchr(b'?', self.target)?;
        self.target.get(at + 1..)
    }
}

/// The fields of a [`Head`].
#[derive(Debug, Clone)]
pub struct Headers<'b> {
    rest: &'b [u8],
}

impl<'b> Iterator for Headers<'b> {
    type Item = (&'b [u8], &'b [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        // The fields were checked by `parse_head`: each line has a colon.
        loop {
            let (line, rest) = split_line(self.rest)?;
            self.rest = rest;
            if let Some(colon) = memchr::memchr(b':', line) {
                return Some((&line[..colon], trim_ows(&line[colon + 1..])));
            }
        }
    }
}

/// The first line of `bytes` without its line break (LF, or CRLF), and what follows it.
fn split_line(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = memchr::memchr(b'\n', bytes)?;
    let line = &bytes[..at];
    Some((line.strip_suffix(b"\r").unwrap_or(line), &bytes[at + 1..]))
}

/// The length of the head at the start of `bytes`, through the blank line that ends it, once
/// it is all there. `from` is where to look again (what was looked at before, less 3 bytes).
pub fn head_end(bytes: &[u8], from: usize) -> Option<usize> {
    let from = from.min(bytes.len());
    for at in memchr::memchr_iter(b'\n', &bytes[from..]).map(|at| at + from) {
        match bytes.get(at + 1..) {
            Some([b'\n', ..]) => return Some(at + 2),
            Some([b'\r', b'\n', ..]) => return Some(at + 3),
            _ => {}
        }
    }
    None
}

/// A field value: any byte but the controls other than tab.
fn valid_value(value: &[u8]) -> bool {
    value.iter().all(|byte| (*byte >= 0x20 || *byte == b'\t') && *byte != 0x7f)
}

/// Whether a comma-separated list holds `token` (ignoring ASCII case).
fn has_token(list: &[u8], token: &[u8]) -> bool {
    list.split(|byte| *byte == b',').any(|item| trim_ows(item).eq_ignore_ascii_case(token))
}

/// `Content-Length`: decimal digits only, without overflow.
fn content_length(value: &[u8]) -> Option<u64> {
    if value.is_empty() {
        return None;
    }
    value.iter().try_fold(0u64, |n, byte| {
        let digit = char::from(*byte).to_digit(10)?;
        n.checked_mul(10)?.checked_add(u64::from(digit))
    })
}

/// Parses a whole head, as [`head_end`] delimits it: `METHOD SP target SP HTTP/1.x`, then
/// `name: value` fields up to the blank line. Lines end with CRLF or LF; a CR anywhere else,
/// a folded line, a field name that is not a token (or a space before its colon), or a control
/// byte in a value is [`HeadError::Malformed`]. The body framing follows RFC 9112, 6.3, and
/// refuses anything a proxy could read another way: `Transfer-Encoding` other than a lone
/// `chunked`, repeated, or together with `Content-Length`; `Content-Length` repeated or not a
/// plain number.
pub fn parse_head(bytes: &[u8]) -> Result<Head<'_>, HeadError> {
    let (line, fields) = split_line(bytes).ok_or(HeadError::Malformed)?;
    // A request line longer than any with a target of the longest allowed is too long for its
    // target, however its spaces split it.
    if line.len() > MAX_METHOD + MAX_TARGET + b"  HTTP/1.1".len() {
        return Err(HeadError::UriTooLong);
    }
    if memchr::memchr(b'\r', line).is_some() {
        return Err(HeadError::Malformed);
    }
    let mut parts = line.splitn(3, |byte| *byte == b' ');
    let (method, target, version) = match (parts.next(), parts.next(), parts.next()) {
        (Some(method), Some(target), Some(version)) => (method, target, version),
        _ => return Err(HeadError::Malformed),
    };
    if method.is_empty() || method.len() > MAX_METHOD || !method.iter().all(|byte| is_token_char(*byte)) {
        return Err(HeadError::Malformed);
    }
    if target.len() > MAX_TARGET {
        return Err(HeadError::UriTooLong);
    }
    if target.is_empty() || !target.iter().all(|byte| byte.is_ascii_graphic() || *byte >= 0x80) {
        return Err(HeadError::Malformed);
    }
    let version = match version {
        b"HTTP/1.1" => Version::Http11,
        b"HTTP/1.0" => Version::Http10,
        _ => return Err(HeadError::Malformed),
    };
    let Fields { framing, close, keep, expect_continue, lines } = parse_fields(fields)?;
    let keep_alive = match version {
        Version::Http11 => !close,
        Version::Http10 => keep && !close,
    };
    Ok(Head { method, target, version, framing, keep_alive, expect_continue, fields: lines })
}

/// What the header fields of a request or a response say.
struct Fields<'b> {
    framing: Framing,
    /// `Connection: close` and `Connection: keep-alive`.
    close: bool,
    keep: bool,
    expect_continue: bool,
    /// The field lines, without the blank line after them.
    lines: &'b [u8],
}

/// Checks the field lines up to the blank line, as [`parse_head`] says.
fn parse_fields(fields: &[u8]) -> Result<Fields<'_>, HeadError> {
    let mut length = None;
    let mut chunked = None;
    let mut close = false;
    let mut keep = false;
    let mut expect_continue = false;
    let mut count = 0;
    let mut rest = fields;
    loop {
        let (line, next) = split_line(rest).ok_or(HeadError::Malformed)?;
        rest = next;
        if line.is_empty() {
            break;
        }
        count += 1;
        if count > MAX_HEADERS {
            return Err(HeadError::TooLarge);
        }
        let colon = memchr::memchr(b':', line).ok_or(HeadError::Malformed)?;
        let (name, value) = (&line[..colon], trim_ows(&line[colon + 1..]));
        if name.is_empty() || !name.iter().all(|byte| is_token_char(*byte)) || !valid_value(value) {
            return Err(HeadError::Malformed);
        }
        if name.eq_ignore_ascii_case(b"Content-Length") {
            if length.is_some() {
                return Err(HeadError::Framing);
            }
            length = Some(content_length(value).ok_or(HeadError::Framing)?);
        } else if name.eq_ignore_ascii_case(b"Transfer-Encoding") {
            if chunked.is_some() || !value.eq_ignore_ascii_case(b"chunked") {
                return Err(HeadError::Framing);
            }
            chunked = Some(());
        } else if name.eq_ignore_ascii_case(b"Connection") {
            close |= has_token(value, b"close");
            keep |= has_token(value, b"keep-alive");
        } else if name.eq_ignore_ascii_case(b"Expect") {
            expect_continue = value.eq_ignore_ascii_case(b"100-continue");
        }
    }
    let framing = match (length, chunked) {
        (Some(_), Some(())) => return Err(HeadError::Framing),
        (None, Some(())) => Framing::Chunked,
        (Some(0) | None, None) => Framing::None,
        (Some(length), None) => Framing::Length(length),
    };
    let lines = &fields[..fields.len() - rest.len()];
    Ok(Fields { framing, close, keep, expect_continue, lines })
}

/// The head of a response; the slices are those of the connection's buffer.
#[derive(Debug, Clone, Copy)]
pub struct ResponseHead<'b> {
    pub status: u16,
    /// [`Framing::None`] also when the response does not say how long its body is: the
    /// end of the connection would end it, which a cut connection cannot be told from.
    pub framing: Framing,
    fields: &'b [u8],
}

impl<'b> ResponseHead<'b> {
    /// The value of the first field named `name` (ignoring ASCII case).
    pub fn header(&self, name: &str) -> Option<&'b [u8]> {
        let mut fields = Headers { rest: self.fields };
        fields.find(|(field, _)| field.eq_ignore_ascii_case(name.as_bytes())).map(|(_, value)| value)
    }
}

/// Parses the head of a response: `HTTP/1.x SP status SP reason` (the reason may be missing),
/// then the fields under the rules of [`parse_head`].
pub fn parse_response_head(bytes: &[u8]) -> Result<ResponseHead<'_>, HeadError> {
    let (line, fields) = split_line(bytes).ok_or(HeadError::Malformed)?;
    let rest = line.strip_prefix(b"HTTP/1.1 ").or_else(|| line.strip_prefix(b"HTTP/1.0 "));
    let (code, reason) = rest.and_then(|rest| rest.split_at_checked(3)).ok_or(HeadError::Malformed)?;
    if !code.iter().all(u8::is_ascii_digit) || !(reason.is_empty() || reason.starts_with(b" ")) {
        return Err(HeadError::Malformed);
    }
    let status = code.iter().fold(0, |status, digit| status * 10 + u16::from(digit - b'0'));
    let Fields { framing, lines, .. } = parse_fields(fields)?;
    Ok(ResponseHead { status, framing, fields: lines })
}
