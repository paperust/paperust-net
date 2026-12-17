//! A small HTTP/1.1 server over any byte stream, with the limits of the patched Arduino
//! `WebServer` of the C++ firmware (`scripts/patches/arduino-esp32-3.3.7-webserver.patch`):
//! every protocol line is bounded in length and time, the request line and headers share one
//! deadline, query arguments are capped, multipart metadata is bounded and file data streams
//! to an [`UploadSink`]. One request per connection, as in Arduino (`Connection: close`).

use std::io::{self, ErrorKind};
use std::time::{Duration, Instant};

/// Longest protocol line (`WEBSERVER_MAX_LINE_LEN`).
pub const MAX_LINE_LEN: usize = 4096;
/// Longest request target (`WEBSERVER_MAX_URI_LEN`, raised to 4096 in `platformio.ini`).
pub const MAX_URI_LEN: usize = 4096;
/// Query arguments kept (`WEBSERVER_MAX_QUERY_ARGS`).
pub const MAX_QUERY_ARGS: usize = 256;
/// Form fields kept (`WEBSERVER_MAX_POST_ARGS`).
pub const MAX_POST_ARGS: usize = 32;
/// Longest form field value (`WEBSERVER_MAX_POST_ARG_LEN`).
pub const MAX_POST_ARG_LEN: usize = 16384;
/// Lines skipped between multipart parts (`WEBSERVER_MAX_MULTIPART_SKIP_LINES`).
pub const MAX_MULTIPART_SKIP_LINES: usize = 64;
/// Longest multipart boundary (RFC 2046).
pub const MAX_BOUNDARY_LEN: usize = 70;
/// Time for one protocol line (`WEBSERVER_MAX_LINE_WAIT`).
pub const MAX_LINE_WAIT: Duration = Duration::from_millis(5000);
/// Time for the request line and all headers, and for multipart metadata
/// (`WEBSERVER_MAX_HEADER_WAIT`).
pub const MAX_HEADER_WAIT: Duration = Duration::from_millis(10000);
/// Silence after which a reader gives up (the client timeout, `HTTP_MAX_SEND_WAIT`), and the
/// longest run of blank multipart lines (`HTTP_MAX_POST_WAIT`).
pub const IDLE_TIMEOUT: Duration = Duration::from_millis(5000);
/// Bytes of file data handed to the sink at once (`HTTP_UPLOAD_BUFLEN`).
pub const UPLOAD_CHUNK: usize = 1436;

/// A connection to one client.
pub trait Connection {
    /// Reads what has arrived, waiting at most `wait`: `Ok(0)` when the peer has closed,
    /// an error of kind `WouldBlock` or `TimedOut` when nothing came in time.
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize>;
    fn write_all(&mut self, data: &[u8]) -> io::Result<()>;

    /// Writes all of `data`, giving up when the peer has not taken it within about `wait`; a
    /// connection that cannot tell takes as long as [`Connection::write_all`] does.
    fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()> {
        let _ = wait;
        self.write_all(data)
    }
}

impl Connection for std::net::TcpStream {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        self.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        io::Read::read(self, buf)
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        // A client that stops reading gives up the connection, as `HTTP_MAX_SEND_WAIT` does.
        self.set_write_timeout(Some(IDLE_TIMEOUT))?;
        io::Write::write_all(self, data)
    }

    fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(wait.clamp(Duration::from_millis(1), IDLE_TIMEOUT)))?;
        io::Write::write_all(self, data)
    }
}

/// A connection with an overall deadline that grows with the data moved: `budget`, plus a
/// second for each `bytes_per_second` read or written, so that a client trickling bytes cannot
/// hold a server that serves one connection at a time for long. Writes go out in pieces of 4 KiB,
/// so one large write cannot stretch past the deadline either. Once the time is spent, reads and
/// writes fail with [`ErrorKind::ConnectionAborted`]: unlike a read that timed out, which the
/// reader of a request tries again until its own timeouts, the connection is over. A piece is
/// written within the time left ([`Connection::write_within`]), so a client that does not read
/// cannot stretch it either; [`Budgeted::with_read_cap`] also bounds the bytes read.
#[derive(Debug)]
pub struct Budgeted<C> {
    conn: C,
    started: Instant,
    transferred: u64,
    budget: Duration,
    bytes_per_second: u64,
    read: u64,
    read_cap: u64,
}

impl<C: Connection> Budgeted<C> {
    /// `conn` with `budget` from now, growing by a second per `bytes_per_second` moved (at
    /// least 1).
    pub fn new(conn: C, budget: Duration, bytes_per_second: u64) -> Self {
        Self {
            conn,
            started: Instant::now(),
            transferred: 0,
            budget,
            bytes_per_second: bytes_per_second.max(1),
            read: 0,
            read_cap: u64::MAX,
        }
    }

    /// At most `max` bytes are read in all, the request with its body; past them reads fail as
    /// for a spent budget.
    pub fn with_read_cap(mut self, max: u64) -> Self {
        self.read_cap = max;
        self
    }

    /// The connection back.
    pub fn into_inner(self) -> C {
        self.conn
    }

    /// The time left, `None` once it is spent.
    pub fn left(&self) -> Option<Duration> {
        let allowed = self.budget + Duration::from_secs(self.transferred / self.bytes_per_second);
        allowed.checked_sub(self.started.elapsed()).filter(|left| !left.is_zero())
    }
}

/// The error of a [`Budgeted`] connection whose time is spent.
fn spent() -> io::Error {
    io::Error::new(ErrorKind::ConnectionAborted, "the time of the connection is spent")
}

impl<C: Connection> Connection for Budgeted<C> {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        let Some(left) = self.left() else {
            return Err(spent());
        };
        let room = usize::try_from(self.read_cap - self.read).unwrap_or(usize::MAX).min(buf.len());
        if room == 0 && !buf.is_empty() {
            return Err(io::Error::new(ErrorKind::ConnectionAborted, "the request is too large"));
        }
        let read = self.conn.read_within(&mut buf[..room], wait.min(left))?;
        self.transferred += read as u64;
        self.read += read as u64;
        Ok(read)
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_within(data, Duration::MAX)
    }

    fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()> {
        let deadline = Instant::now().checked_add(wait);
        for piece in data.chunks(4096) {
            let Some(left) = self.left() else {
                return Err(spent());
            };
            let wait = deadline.map_or(left, |deadline| left.min(deadline.saturating_duration_since(Instant::now())));
            if wait.is_zero() {
                return Err(spent());
            }
            self.conn.write_within(piece, wait)?;
            self.transferred += piece.len() as u64;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Other,
}

/// A parsed request: the path without the query, and the arguments of the query and of a
/// multipart form, URL-decoded, form fields first as in Arduino.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    pub path: String,
    pub args: Vec<(Vec<u8>, Vec<u8>)>,
    pub if_none_match: Option<Vec<u8>>,
    pub origin: Option<Vec<u8>>,
    pub host: Option<Vec<u8>>,
    /// The `Cookie` header.
    pub cookie: Option<Vec<u8>>,
    /// The `X-Paperust-Code` header: the access code, for clients other than the page.
    pub access_code: Option<Vec<u8>>,
}

impl Request {
    pub fn new(method: Method, path: &str) -> Self {
        Self {
            method,
            path: path.to_string(),
            args: Vec::new(),
            if_none_match: None,
            origin: None,
            host: None,
            cookie: None,
            access_code: None,
        }
    }

    /// `arg(name)`: the first argument of that name.
    pub fn arg(&self, name: &str) -> Option<&[u8]> {
        self.args.iter().find(|(key, _)| key == name.as_bytes()).map(|(_, value)| value.as_slice())
    }

    pub fn has_arg(&self, name: &str) -> bool {
        self.arg(name).is_some()
    }
}

/// What a route sends back.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Body,
}

#[derive(Debug)]
pub enum Body {
    Bytes(Vec<u8>),
    /// Headers only, with this Content-Length (a 304 of a gzip page).
    Length(usize),
    /// Streamed with chunked transfer encoding.
    Stream(Box<dyn BodyStream>),
}

/// A body made while it is sent: a directory listing or a file.
pub trait BodyStream: std::fmt::Debug {
    /// The length when known in advance; otherwise the body is chunked.
    fn length(&self) -> Option<u64>;
    /// Writes the next piece into `out`; `Ok(false)` at the end. An error drops the
    /// connection, as the C++ server does when a listing or download fails part-way.
    fn next(&mut self, out: &mut Vec<u8>) -> io::Result<bool>;
}

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self { status, content_type, headers: Vec::new(), body: Body::Bytes(body.into()) }
    }

    pub fn text(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self::new(status, "text/plain", body)
    }

    pub fn body_bytes(&self) -> &[u8] {
        match &self.body {
            Body::Bytes(bytes) => bytes,
            _ => &[],
        }
    }
}

/// Receives the file parts of a multipart form, as the upload callback of Arduino does.
pub trait UploadSink {
    /// `UPLOAD_FILE_START`: a file part begins; `request` holds the query arguments.
    fn start(&mut self, request: &Request, file_name: &[u8]);
    fn write(&mut self, data: &[u8]);
    fn end(&mut self);
    /// `UPLOAD_FILE_ABORTED`: the form broke off.
    fn abort(&mut self);
}

/// The application side of the server.
pub trait Handler: UploadSink {
    /// Called once the headers of `request` are read, before its body: an answer refuses it
    /// then (the address or the credentials are wrong), so that no body is read for a client
    /// that may not send one. `None` reads on.
    fn accepts(&mut self, request: &Request) -> Option<Response> {
        let _ = request;
        None
    }

    /// Called before a multipart form of `request` is read: whether its path takes uploads.
    fn takes_upload(&self, request: &Request) -> bool;
    fn handle(&mut self, request: &Request) -> Response;
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        303 => "See Other",
        304 => "Not Modified",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "",
    }
}

enum Line {
    Ok(Vec<u8>),
    TooLong,
    TimedOut,
}

/// Buffered input of a connection.
struct Input<'a, C: Connection> {
    conn: &'a mut C,
    buf: Box<[u8; 1024]>,
    start: usize,
    end: usize,
    closed: bool,
}

enum Byte {
    Some(u8),
    Wait,
    Closed,
}

impl<'a, C: Connection> Input<'a, C> {
    fn new(conn: &'a mut C) -> Self {
        Self { conn, buf: Box::new([0; 1024]), start: 0, end: 0, closed: false }
    }

    fn byte(&mut self, wait: Duration) -> Byte {
        if self.start < self.end {
            let byte = self.buf[self.start];
            self.start += 1;
            return Byte::Some(byte);
        }
        if self.closed {
            return Byte::Closed;
        }
        match self.conn.read_within(&mut self.buf[..], wait) {
            Ok(0) => {
                self.closed = true;
                Byte::Closed
            }
            Ok(n) => {
                self.start = 1;
                self.end = n.min(self.buf.len());
                Byte::Some(self.buf[0])
            }
            Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) =>
            {
                Byte::Wait
            }
            Err(_) => {
                self.closed = true;
                Byte::Closed
            }
        }
    }

    /// `readLineWithLimit`: a line ended by CRLF, at most `max` bytes, within the line wait
    /// and what is left of the phase; a CR not followed by LF, silence or a closed peer is a
    /// timeout.
    fn line(&mut self, max: usize, phase: Option<(Instant, Duration)>) -> Line {
        let line_start = Instant::now();
        let mut last_activity = line_start;
        let mut line = Vec::new();
        let mut saw_cr = false;
        loop {
            let now = Instant::now();
            let mut left =
                [IDLE_TIMEOUT.saturating_sub(now - last_activity), MAX_LINE_WAIT.saturating_sub(now - line_start)];
            if let Some((start, budget)) = phase {
                left[0] = left[0].min(budget.saturating_sub(now - start));
            }
            let wait = left[0].min(left[1]);
            if wait.is_zero() {
                return Line::TimedOut;
            }
            match self.byte(wait.min(Duration::from_millis(100))) {
                Byte::Wait => continue,
                Byte::Closed => return Line::TimedOut,
                Byte::Some(byte) => {
                    last_activity = Instant::now();
                    if saw_cr {
                        return if byte == b'\n' { Line::Ok(line) } else { Line::TimedOut };
                    }
                    if byte == b'\r' {
                        saw_cr = true;
                        continue;
                    }
                    if line.len() >= max {
                        return Line::TooLong;
                    }
                    line.push(byte);
                }
            }
        }
    }

    /// A byte of file data: waits up to the idle timeout.
    fn data_byte(&mut self) -> Option<u8> {
        let start = Instant::now();
        loop {
            let left = IDLE_TIMEOUT.saturating_sub(start.elapsed());
            if left.is_zero() {
                return None;
            }
            match self.byte(left.min(Duration::from_millis(100))) {
                Byte::Some(byte) => return Some(byte),
                Byte::Wait => continue,
                Byte::Closed => return None,
            }
        }
    }
}

pub(crate) fn hex_value(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).and_then(|value| u8::try_from(value).ok())
}

/// Arduino `urlDecode`: `+` is a space, `%XY` a byte read as `strtol("0xXY", 16)` reads it.
pub fn url_decode(text: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut i = 0;
    while let Some(&byte) = text.get(i) {
        i += 1;
        if byte == b'%' && i + 1 < text.len() {
            let (high, low) = (text[i], text[i + 1]);
            i += 2;
            decoded.push(match (hex_value(high), hex_value(low)) {
                (Some(high), Some(low)) => high * 16 + low,
                (Some(high), None) => high,
                _ => 0,
            });
        } else if byte == b'+' {
            decoded.push(b' ');
        } else {
            decoded.push(byte);
        }
    }
    decoded
}

/// `_parseArguments`: `key=value` pairs split by `&`; pieces without `=` are skipped; at most
/// [`MAX_QUERY_ARGS`].
pub fn parse_arguments(data: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut args = Vec::new();
    for piece in data.split(|byte| *byte == b'&') {
        if args.len() >= MAX_QUERY_ARGS {
            break;
        }
        if let Some(equal) = piece.iter().position(|byte| *byte == b'=') {
            args.push((url_decode(&piece[..equal]), url_decode(&piece[equal + 1..])));
        }
    }
    args
}

/// `sendErrorResponse`: a bodiless answer, then a short drain so closing keeps it.
fn send_error<C: Connection>(input: &mut Input<'_, C>, status: u16) {
    let head = format!("HTTP/1.1 {status} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", reason(status));
    let _ = input.conn.write_all(head.as_bytes());
    drain(input);
}

/// Reads past a little of what the client still sends, so that closing does not reset the
/// connection before it read the answer.
fn drain<C: Connection>(input: &mut Input<'_, C>) {
    let start = Instant::now();
    let mut drained = 0;
    let mut sink = [0u8; 64];
    while drained < 2 * MAX_LINE_LEN && start.elapsed() < Duration::from_millis(50) {
        match input.conn.read_within(&mut sink, Duration::from_millis(10)) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
}

fn header_value<'b>(line: &'b [u8], name: &str) -> Option<&'b [u8]> {
    let colon = line.iter().position(|byte| *byte == b':')?;
    if !line[..colon].eq_ignore_ascii_case(name.as_bytes()) {
        return None;
    }
    let value = &line[colon + 1..];
    let skip = value.iter().take_while(|byte| **byte == b' ' || **byte == b'\t').count();
    Some(&value[skip..])
}

fn starts_with_ignore_case(line: &[u8], prefix: &[u8]) -> bool {
    line.len() >= prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// The value of `key="..."` in a Content-Disposition line.
fn disposition_param(line: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let mut search = 0;
    while let Some(offset) = line[search..].windows(key.len() + 2).position(|window| {
        window[..key.len()].eq_ignore_ascii_case(key) && window[key.len()] == b'=' && window[key.len() + 1] == b'"'
    }) {
        let at = search + offset;
        // A whole parameter: `name=` must not match the tail of `filename=`.
        let whole = at == 0 || matches!(line[at - 1], b' ' | b';' | b'\t');
        let value_start = at + key.len() + 2;
        if whole {
            let end = line[value_start..].iter().position(|byte| *byte == b'"')?;
            return Some(line[value_start..value_start + end].to_vec());
        }
        search = value_start;
    }
    None
}

/// Serves one connection: reads a request, lets `handler` answer it and closes.
pub fn serve<C: Connection, H: Handler>(conn: &mut C, handler: &mut H) {
    let Some(request) = read_request(conn, handler) else { return };
    let response = handler.handle(&request);
    let _ = write_response(conn, response);
}

/// Reads one request as [`serve`] does, file parts of a multipart form going to `handler` as
/// they arrive, without answering it: a server that answers later (a long poll) keeps the
/// connection and calls [`write_response`] when it has the answer. `None` when the request was
/// malformed or cut off, or [`Handler::accepts`] refused it before its body; an answer has then
/// been sent where [`serve`] sends one (the refusal itself). Bytes the
/// client sent after the request are dropped (one request per connection).
pub fn read_request<C: Connection, H: Handler>(conn: &mut C, handler: &mut H) -> Option<Request> {
    let mut input = Input::new(conn);
    read_from(&mut input, handler)
}

fn read_from<C: Connection, H: Handler>(input: &mut Input<'_, C>, handler: &mut H) -> Option<Request> {
    let phase = Some((Instant::now(), MAX_HEADER_WAIT));
    let line = match input.line(MAX_LINE_LEN, phase) {
        Line::Ok(line) => line,
        Line::TooLong => return error(input, 414),
        Line::TimedOut => return error(input, 408),
    };
    let mut parts = line.splitn(3, |byte| *byte == b' ');
    let (method, target) = (parts.next()?, parts.next()?);
    // Arduino needs two spaces in the request line; without them it drops the connection.
    parts.next()?;
    // Arduino counts the path and the query, not the `?` between them.
    if target.len() - usize::from(target.contains(&b'?')) > MAX_URI_LEN {
        return error(input, 414);
    }
    let (path, query) = match target.iter().position(|byte| *byte == b'?') {
        Some(at) => (&target[..at], &target[at + 1..]),
        None => (target, &[][..]),
    };
    let method = match method {
        b"GET" => Method::Get,
        b"POST" => Method::Post,
        _ => Method::Other,
    };
    let mut request = Request {
        method,
        path: String::from_utf8_lossy(path).into_owned(),
        args: parse_arguments(query),
        if_none_match: None,
        origin: None,
        host: None,
        cookie: None,
        access_code: None,
    };
    let mut url_encoded = false;
    let mut boundary = None;
    let mut content_length = 0usize;
    loop {
        let line = match input.line(MAX_LINE_LEN, phase) {
            Line::Ok(line) => line,
            Line::TooLong => return error(input, 431),
            Line::TimedOut => return error(input, 408),
        };
        if line.is_empty() {
            break;
        }
        if !line.contains(&b':') {
            break;
        }
        if let Some(value) = header_value(&line, "Content-Type") {
            if starts_with_ignore_case(value, b"multipart/") {
                let at = value.iter().position(|byte| *byte == b'=').map_or(0, |at| at + 1);
                let found: Vec<u8> = value[at..].iter().copied().filter(|byte| *byte != b'"').collect();
                if found.len() > MAX_BOUNDARY_LEN {
                    return None;
                }
                boundary = Some(found);
            } else if starts_with_ignore_case(value, b"application/x-www-form-urlencoded") {
                url_encoded = true;
            }
        } else if let Some(value) = header_value(&line, "Content-Length") {
            content_length = std::str::from_utf8(value).ok().and_then(|text| text.trim().parse().ok()).unwrap_or(0);
        } else if let Some(value) = header_value(&line, "If-None-Match") {
            request.if_none_match = Some(value.to_vec());
        } else if let Some(value) = header_value(&line, "Origin") {
            request.origin = Some(value.to_vec());
        } else if let Some(value) = header_value(&line, "Host") {
            request.host = Some(value.to_vec());
        } else if let Some(value) = header_value(&line, "Cookie") {
            request.cookie = Some(value.to_vec());
        } else if let Some(value) = header_value(&line, "X-Paperust-Code") {
            request.access_code = Some(value.to_vec());
        }
    }
    if let Some(response) = handler.accepts(&request) {
        let _ = write_response(input.conn, response);
        drain(input);
        return None;
    }
    if method == Method::Post {
        if let Some(boundary) = boundary {
            if !read_form(input, handler, &mut request, &boundary) {
                return None;
            }
        } else {
            // A URL-encoded body adds to the query arguments, as in Arduino; any other body is
            // read past (bounded) so the answer is not lost.
            let mut body = Vec::new();
            while body.len() < content_length.min(MAX_POST_ARG_LEN) {
                let Some(byte) = input.data_byte() else { break };
                body.push(byte);
            }
            if url_encoded {
                let room = MAX_QUERY_ARGS.saturating_sub(request.args.len());
                request.args.extend(parse_arguments(&body).into_iter().take(room));
            }
        }
    }
    Some(request)
}

fn error<C: Connection>(input: &mut Input<'_, C>, status: u16) -> Option<Request> {
    send_error(input, status);
    None
}

/// `_parseForm`: fields become arguments, file parts stream to the handler. False drops the
/// connection without an answer, as Arduino does.
fn read_form<C: Connection, H: Handler>(
    input: &mut Input<'_, C>,
    handler: &mut H,
    request: &mut Request,
    boundary: &[u8],
) -> bool {
    let mut metadata_start = Instant::now();
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(boundary);
    let mut first = Vec::new();
    for _ in 0..3 {
        match input.line(MAX_LINE_LEN, Some((metadata_start, MAX_HEADER_WAIT))) {
            Line::Ok(line) => first = line,
            _ => return false,
        }
        if !first.is_empty() {
            break;
        }
    }
    if first != delimiter {
        // Arduino answers the request without the form.
        return true;
    }
    let takes_upload = handler.takes_upload(request);
    let mut fields: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut uploading = false;
    let mut skipped = 0usize;
    let mut empty_run: Option<Instant> = None;
    let mut closing = delimiter.clone();
    closing.extend_from_slice(b"--");
    let abort = |handler: &mut H, uploading: bool| {
        if uploading {
            handler.abort();
        }
        false
    };
    loop {
        let line = match input.line(MAX_LINE_LEN, Some((metadata_start, MAX_HEADER_WAIT))) {
            Line::Ok(line) => line,
            _ => return abort(handler, uploading),
        };
        if line.is_empty() {
            let started = *empty_run.get_or_insert_with(Instant::now);
            if started.elapsed() > IDLE_TIMEOUT {
                return abort(handler, uploading);
            }
            skipped += 1;
            if skipped > MAX_MULTIPART_SKIP_LINES {
                return abort(handler, uploading);
            }
            continue;
        }
        empty_run = None;
        if line.len() > 19 && starts_with_ignore_case(&line, b"Content-Disposition") {
            skipped = 0;
            let name = disposition_param(&line, b"name").unwrap_or_default();
            let file_name = disposition_param(&line, b"filename");
            // Part headers up to the blank line.
            loop {
                match input.line(MAX_LINE_LEN, Some((metadata_start, MAX_HEADER_WAIT))) {
                    Line::Ok(header) if header.is_empty() => break,
                    Line::Ok(_) => {}
                    _ => return abort(handler, uploading),
                }
            }
            match file_name {
                None => {
                    let mut value: Vec<u8> = Vec::new();
                    let ended;
                    loop {
                        let line = match input.line(MAX_POST_ARG_LEN, Some((metadata_start, MAX_HEADER_WAIT))) {
                            Line::Ok(line) => line,
                            _ => return abort(handler, uploading),
                        };
                        if line.starts_with(&delimiter) {
                            ended = line == closing;
                            break;
                        }
                        if value.len() + line.len() + usize::from(!value.is_empty()) > MAX_POST_ARG_LEN {
                            return abort(handler, uploading);
                        }
                        if !value.is_empty() {
                            value.push(b'\n');
                        }
                        value.extend_from_slice(&line);
                    }
                    if fields.len() >= MAX_POST_ARGS {
                        return abort(handler, uploading);
                    }
                    fields.push((name, value));
                    if ended {
                        break;
                    }
                }
                Some(file_name) => {
                    if takes_upload {
                        handler.start(request, &file_name);
                        uploading = true;
                    }
                    match read_file_data(input, handler, takes_upload, &delimiter) {
                        None => return abort(handler, uploading),
                        Some(more) => {
                            if takes_upload {
                                handler.end();
                                uploading = false;
                            }
                            if !more {
                                break;
                            }
                            metadata_start = Instant::now();
                        }
                    }
                }
            }
        } else if line == closing {
            break;
        } else {
            skipped += 1;
            if skipped > MAX_MULTIPART_SKIP_LINES {
                return abort(handler, uploading);
            }
        }
    }
    // Form fields first, then the query, at most MAX_POST_ARGS in all.
    let room = MAX_POST_ARGS.saturating_sub(fields.len());
    fields.extend(request.args.drain(..).take(room));
    request.args = fields;
    true
}

/// Streams file data up to `CRLF delimiter`; `Some(true)` when another part follows,
/// `Some(false)` at the end of the form, `None` when the data broke off.
fn read_file_data<C: Connection, H: Handler>(
    input: &mut Input<'_, C>,
    handler: &mut H,
    deliver: bool,
    delimiter: &[u8],
) -> Option<bool> {
    let mut marker = b"\r\n".to_vec();
    marker.extend_from_slice(delimiter);
    let mut chunk = Vec::with_capacity(UPLOAD_CHUNK + marker.len());
    // How much of the marker the tail of the data matches.
    let mut matched = 0usize;
    loop {
        let byte = input.data_byte()?;
        if byte == marker[matched] {
            matched += 1;
            if matched == marker.len() {
                break;
            }
            continue;
        }
        // A mismatch: the matched bytes were data, except a new start of the marker.
        if matched > 0 {
            let mut pending = marker[..matched].to_vec();
            pending.push(byte);
            // Re-scan the pending bytes for the longest suffix that starts the marker.
            let mut keep = 0;
            for start in 1..=pending.len() {
                let tail = &pending[start..];
                if marker.starts_with(tail) {
                    keep = tail.len();
                    break;
                }
            }
            chunk.extend_from_slice(&pending[..pending.len() - keep]);
            matched = keep;
        } else {
            chunk.push(byte);
        }
        if chunk.len() >= UPLOAD_CHUNK {
            if deliver {
                handler.write(&chunk);
            }
            chunk.clear();
        }
    }
    if deliver && !chunk.is_empty() {
        handler.write(&chunk);
    }
    // The rest of the delimiter line: `--` ends the form, nothing means another part.
    match input.line(MAX_LINE_LEN, Some((Instant::now(), MAX_HEADER_WAIT))) {
        Line::Ok(rest) if rest == b"--" => Some(false),
        Line::Ok(_) => Some(true),
        _ => None,
    }
}

/// Writes a response: Arduino's headers, then the body, a streamed one in chunks when its
/// length is not known.
pub fn write_response<C: Connection>(conn: &mut C, response: Response) -> io::Result<()> {
    let Response { status, content_type, headers, body } = response;
    let mut head = format!("HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\n", reason(status));
    for (name, value) in &headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    let length = match &body {
        Body::Bytes(bytes) => Some(bytes.len() as u64),
        Body::Length(length) => Some(*length as u64),
        Body::Stream(stream) => stream.length(),
    };
    match length {
        Some(length) => head.push_str(&format!("Content-Length: {length}\r\n")),
        None => head.push_str("Transfer-Encoding: chunked\r\n"),
    }
    head.push_str("Connection: close\r\n\r\n");
    conn.write_all(head.as_bytes())?;
    match body {
        Body::Bytes(bytes) => conn.write_all(&bytes),
        Body::Length(_) => Ok(()),
        Body::Stream(mut stream) => {
            let mut piece = Vec::new();
            loop {
                piece.clear();
                let more = stream.next(&mut piece)?;
                if !piece.is_empty() {
                    if length.is_none() {
                        conn.write_all(format!("{:x}\r\n", piece.len()).as_bytes())?;
                        conn.write_all(&piece)?;
                        conn.write_all(b"\r\n")?;
                    } else {
                        conn.write_all(&piece)?;
                    }
                }
                if !more {
                    break;
                }
            }
            if length.is_none() {
                conn.write_all(b"0\r\n\r\n")?;
            }
            Ok(())
        }
    }
}
