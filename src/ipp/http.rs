//! `HttpIppConnection`: a minimal HTTP/1.1 server loop for one client connection with IPP.
//! It handles POST application/ipp with identity or chunked framing, `Expect: 100-continue`
//! and keep-alive; any other request gets a terse error. The stream is parsed in place
//! instead of buffering whole request bodies.

use super::parser::{self, Request};
use super::scaler::ScaledPageSink;
use super::service::Service;
use super::transport::{BodyReader, ByteReader, Transport};

/// `RESPONSE_CAP`: the IPP response buffer.
pub const RESPONSE_CAP: usize = 4096;
/// The request and header line buffer (`line[512]`).
const LINE_CAP: usize = 512;
/// Requests served per connection: a client cannot monopolize the single server task with
/// endless keep-alive requests.
const MAX_REQUESTS: u32 = 64;
/// Seconds a connection may last, by the same reasoning.
const MAX_SECONDS: u32 = 120;
/// Header lines per request: a slow client cannot hold the server task in the header loop.
const MAX_HEADERS: usize = 64;
/// Headroom of the body cap over the job cap, so a maximal job's attributes still fit.
const ATTRIBUTE_HEADROOM: u64 = 64 * 1024;

/// `headerIs`: a case-insensitive header name match, followed by the colon.
fn header_is(line: &[u8], name: &[u8]) -> bool {
    line.get(..name.len()).is_some_and(|head| head.eq_ignore_ascii_case(name)) && line.get(name.len()) == Some(&b':')
}

/// `headerValue`: the value after the first colon without leading blanks; empty without a
/// colon.
fn header_value(line: &[u8]) -> &[u8] {
    let Some(colon) = line.iter().position(|byte| *byte == b':') else { return &[] };
    let value = line.get(colon + 1..).unwrap_or_default();
    let blanks = value.iter().take_while(|byte| **byte == b' ' || **byte == b'\t').count();
    value.get(blanks..).unwrap_or_default()
}

/// `valueContains`: a case-insensitive substring search, adequate for header token tests.
fn value_contains(value: &[u8], token: &[u8]) -> bool {
    if token.is_empty() {
        // The C++ loop matches an empty token at the first byte of a nonempty value.
        return !value.is_empty();
    }
    value.windows(token.len()).any(|window| window.eq_ignore_ascii_case(token))
}

/// `parseContentLength`: decimal digits with optional surrounding blanks. Anything else is
/// malformed framing. The overflow guard rejects values above `(u64::MAX - 9) / 10` before
/// the last digit, as in C++.
fn parse_content_length(s: &[u8]) -> Option<u64> {
    let is_blank = |byte: &&u8| **byte == b' ' || **byte == b'\t';
    let mut rest = s.iter().skip_while(is_blank).peekable();
    let mut v = 0u64;
    let mut digits = false;
    while let Some(digit) = rest.peek().and_then(|byte| char::from(**byte).to_digit(10)) {
        digits = true;
        if v > (u64::MAX - 9) / 10 {
            return None;
        }
        v = v * 10 + u64::from(digit);
        rest.next();
    }
    let trailing_ok = rest.find(|byte| !is_blank(byte)).is_none();
    (digits && trailing_ok).then_some(v)
}

/// `sendSimple`: a plain-text response that closes the connection.
fn send_simple<T: Transport>(io: &mut T, status: &str, body: &str) -> bool {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    io.write(hdr.as_bytes()).is_ok() && io.write(body.as_bytes()).is_ok()
}

/// `sendIppResponse`.
fn send_ipp_response<T: Transport>(io: &mut T, ipp: &[u8], keep_alive: bool) -> bool {
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        ipp.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    io.write(hdr.as_bytes()).is_ok() && io.write(ipp).is_ok()
}

/// `HttpIppConnection`.
pub struct HttpConnection<'a, S> {
    service: &'a mut Service<S>,
    max_job_bytes: u32,
    resp_buf: Box<[u8]>,
    line: Vec<u8>,
}

impl<'a, S: ScaledPageSink> HttpConnection<'a, S> {
    pub fn new(service: &'a mut Service<S>, max_job_bytes: u32) -> Self {
        Self {
            service,
            max_job_bytes,
            resp_buf: vec![0; RESPONSE_CAP].into_boxed_slice(),
            line: Vec::with_capacity(LINE_CAP),
        }
    }

    /// `serve`: serves requests on `io` until the peer closes the connection, an error, a
    /// `Connection: close`, or a connection budget runs out. `up_time` gives the seconds
    /// since boot.
    pub fn serve<T: Transport + ?Sized>(&mut self, io: &mut T, mut up_time: impl FnMut() -> u32) {
        let start = up_time();
        let mut requests = 0u32;
        let mut input = ByteReader::new(io);
        loop {
            requests += 1;
            if requests > MAX_REQUESTS || up_time().wrapping_sub(start) >= MAX_SECONDS {
                break;
            }
            // False on close, error, or a response that ends the connection.
            if !self.handle_one(&mut input, &mut up_time) {
                break;
            }
        }
    }

    /// `handleOne`: one request; true when the connection stays open.
    fn handle_one<T: Transport>(&mut self, input: &mut ByteReader<T>, up_time: &mut impl FnMut() -> u32) -> bool {
        // Idle close or timeout.
        if !input.read_line(&mut self.line, LINE_CAP) {
            return false;
        }
        // A stray blank line between requests.
        if self.line.is_empty() {
            return true;
        }

        let is_post = self.line.starts_with(b"POST ");
        let is_get = self.line.starts_with(b"GET ");

        let mut content_length = 0u64;
        let mut saw_content_length = false;
        let mut chunked = false;
        let mut expect_continue = false;
        let mut is_ipp = false;
        let mut keep_alive = true;
        let mut header_count = 0;
        loop {
            if !input.read_line(&mut self.line, LINE_CAP) {
                return false;
            }
            let line = self.line.as_slice();
            if line.is_empty() {
                break;
            }
            if header_count >= MAX_HEADERS {
                send_simple(input.transport(), "400 Bad Request", "too many headers\n");
                return false;
            }
            header_count += 1;
            if header_is(line, b"Content-Length") {
                match parse_content_length(header_value(line)) {
                    Some(parsed) if !saw_content_length || parsed == content_length => {
                        content_length = parsed;
                        saw_content_length = true;
                    }
                    _ => {
                        send_simple(input.transport(), "400 Bad Request", "malformed Content-Length\n");
                        return false;
                    }
                }
            } else if header_is(line, b"Transfer-Encoding") {
                chunked = value_contains(header_value(line), b"chunked");
            } else if header_is(line, b"Expect") {
                expect_continue = value_contains(header_value(line), b"100-continue");
            } else if header_is(line, b"Content-Type") {
                is_ipp = value_contains(header_value(line), b"application/ipp");
            } else if header_is(line, b"Connection") && value_contains(header_value(line), b"close") {
                keep_alive = false;
            }
        }

        if is_get {
            // A health probe convenience, not part of the IPP surface. The response
            // advertises Connection: close, so honor it and stop serving.
            send_simple(input.transport(), "200 OK", "PapyriX IPP printer\n");
            return false;
        }
        if !is_post || !is_ipp {
            send_simple(input.transport(), "404 Not Found", "IPP endpoint only\n");
            return false;
        }

        if expect_continue && input.transport().write(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
            return false;
        }

        // The cap covers IPP attributes and document data.
        let cap = u64::from(self.max_job_bytes) + ATTRIBUTE_HEADROOM;
        let mut body = BodyReader::new(input, chunked, content_length, cap);

        let mut req = Request::default();
        if !parser::parse(&mut body, &mut req) {
            send_simple(input.transport(), "400 Bad Request", "malformed IPP\n");
            return false;
        }

        let ipp_len = self.service.handle(&req, &mut body, &mut self.resp_buf, up_time());
        if ipp_len == 0 {
            send_simple(input.transport(), "500 Internal Server Error", "response encode failure\n");
            return false;
        }

        // Leftover body (error paths, extra pages) must be consumed for keep-alive. A failed
        // or over-cap drain is a malformed request: never send the precomputed success, not
        // even for operations that read no document. Drain before checking the cap: a cap
        // crossed inside the drain must not look like a clean empty body.
        let drained = body.drain();
        if !drained || body.exceeded_cap() {
            send_simple(input.transport(), "400 Bad Request", "malformed body\n");
            return false;
        }

        let ipp = self.resp_buf.get(..ipp_len).unwrap_or_default();
        if !send_ipp_response(input.transport(), ipp, keep_alive) {
            return false;
        }
        keep_alive
    }
}
