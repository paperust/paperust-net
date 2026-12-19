//! The reader's web server over the HTTP core ([`crate::http_core`]): a request is read as a
//! whole head within the core's limits, its query and form arguments are decoded (capped at
//! [`MAX_QUERY_ARGS`] and [`MAX_POST_ARGS`]), a multipart form is scanned for its boundary with
//! `memchr::memmem` over the connection's buffer and its file parts stream to an [`UploadSink`]
//! in whole slices, and the answer goes out with `Connection: close`: one request per
//! connection. The time of a connection is the [`Conn`]'s: its stall limit, and the budget its
//! server gives it ([`Conn::with_budget`]).

pub mod server;

use std::io;
use std::time::{Duration, Instant};

use memchr::memmem::Finder;

use crate::http_core::{Body as BodyReader, Conn, Framing, Transport, hex_value, reason};

/// The longest line of a multipart form's metadata (a delimiter, a part header).
pub const MAX_LINE_LEN: usize = 4096;
/// Query arguments kept.
pub const MAX_QUERY_ARGS: usize = 256;
/// Form fields kept.
pub const MAX_POST_ARGS: usize = 32;
/// Longest form field value, and the most of a body other than a multipart form read.
pub const MAX_POST_ARG_LEN: usize = 16384;
/// Lines skipped between multipart parts, and header lines of one part.
pub const MAX_MULTIPART_SKIP_LINES: usize = 64;
/// Longest multipart boundary (RFC 2046).
pub const MAX_BOUNDARY_LEN: usize = 70;
/// The headers of a form part and the value of a field must come within this long, so a client
/// trickling them cannot hold the server; a file's data is bounded by the connection's budget.
pub const MAX_PART_WAIT: Duration = Duration::from_secs(5);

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

/// The `boundary` parameter of a `Content-Type` value: found by its name (in any case) among
/// the parameters after the first `;`, up to the next `;`, its quotes removed.
fn boundary_param(value: &[u8]) -> Option<Vec<u8>> {
    value.split(|byte| *byte == b';').skip(1).find_map(|param| {
        let param = crate::http_core::trim_ows(param);
        let (name, value) = param.split_at(param.iter().position(|byte| *byte == b'=')?);
        if !crate::http_core::trim_ows(name).eq_ignore_ascii_case(b"boundary") {
            return None;
        }
        let value = crate::http_core::trim_ows(&value[1..]);
        let value = value.strip_prefix(b"\"").and_then(|inner| inner.strip_suffix(b"\"")).unwrap_or(value);
        Some(value.to_vec())
    })
}

/// A bodiless answer, then a short drain so that closing keeps it.
fn send_error<T: Transport>(conn: &mut Conn<T>, status: u16) {
    let head = format!("HTTP/1.1 {status} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", reason(status));
    let _ = conn.write_all(head.as_bytes());
    drain(conn);
}

/// Reads past a little of what the client still sends, so that closing does not reset the
/// connection before it read the answer.
fn drain<T: Transport>(conn: &mut Conn<T>) {
    conn.drain_briefly(std::time::Duration::from_millis(50), 2 * MAX_LINE_LEN);
}

/// Serves one connection: reads a request, lets `handler` answer it.
pub fn serve<T: Transport, H: Handler>(conn: &mut Conn<T>, handler: &mut H) {
    let Some(request) = read_request(conn, handler) else { return };
    let response = handler.handle(&request);
    let _ = write_response(conn, response);
}

/// Reads one request as [`serve`] does, file parts of a multipart form going to `handler` as
/// they arrive, without answering it: a server that answers later (a long poll) keeps the
/// connection and calls [`write_response`] when it has the answer. `None` when the request was
/// malformed or cut off, or [`Handler::accepts`] refused it before its body; an answer has then
/// been sent where [`serve`] sends one (the error, or the refusal itself). Bytes the client sent
/// after the request are dropped (one request per connection).
pub fn read_request<T: Transport, H: Handler>(conn: &mut Conn<T>, handler: &mut H) -> Option<Request> {
    let head = match conn.read_head() {
        Ok(head) => head,
        Err(error) => {
            if let Some(status) = error.status() {
                send_error(conn, status);
            }
            return None;
        }
    };
    let method = match head.method {
        b"GET" => Method::Get,
        b"POST" => Method::Post,
        _ => Method::Other,
    };
    let field = |name: &str| head.header(name).map(<[u8]>::to_vec);
    let mut request = Request {
        method,
        path: String::from_utf8_lossy(head.path()).into_owned(),
        args: parse_arguments(head.query().unwrap_or_default()),
        if_none_match: field("If-None-Match"),
        origin: field("Origin"),
        host: field("Host"),
        cookie: field("Cookie"),
        access_code: field("X-Paperust-Code"),
    };
    let mut url_encoded = false;
    let mut boundary = None;
    if let Some(value) = head.header("Content-Type") {
        if starts_with_ignore_case(value, b"multipart/") {
            match boundary_param(value) {
                Some(found) if !found.is_empty() && found.len() <= MAX_BOUNDARY_LEN => boundary = Some(found),
                _ => return error(conn, 400),
            }
        } else if starts_with_ignore_case(value, b"application/x-www-form-urlencoded") {
            url_encoded = true;
        }
    }
    let (framing, expect_continue) = (head.framing, head.expect_continue);
    if let Some(response) = handler.accepts(&request) {
        let _ = write_response(conn, response);
        drain(conn);
        return None;
    }
    if method != Method::Post || framing == Framing::None {
        return Some(request);
    }
    if expect_continue && conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
        return None;
    }
    let mut body = BodyReader::new(conn, framing, u64::MAX);
    match boundary {
        Some(boundary) => {
            if !read_form(&mut body, handler, &mut request, &boundary) {
                return None;
            }
        }
        None => {
            // A URL-encoded body adds to the query arguments; any other body is read past
            // (bounded) so the answer is not lost.
            let mut data = Vec::new();
            while data.len() < MAX_POST_ARG_LEN {
                let Ok(available) = body.fill_buf() else { break };
                if available.is_empty() {
                    break;
                }
                let take = available.len().min(MAX_POST_ARG_LEN - data.len());
                data.extend_from_slice(&available[..take]);
                body.consume(take);
            }
            if url_encoded {
                let room = MAX_QUERY_ARGS.saturating_sub(request.args.len());
                request.args.extend(parse_arguments(&data).into_iter().take(room));
            }
        }
    }
    Some(request)
}

fn error<T: Transport>(conn: &mut Conn<T>, status: u16) -> Option<Request> {
    send_error(conn, status);
    None
}

/// Why a form stopped being read.
enum Cut {
    /// The body ended or broke off, or a line was too long.
    Broken,
}

/// A line of the form's metadata, without its line break (LF, or CRLF), at most `max` bytes.
fn form_line<T: Transport>(body: &mut BodyReader<'_, T>, max: usize) -> Result<Vec<u8>, Cut> {
    let mut scanned = 0;
    loop {
        let available = body.available();
        if let Some(at) = memchr::memchr(b'\n', &available[scanned..]).map(|at| at + scanned) {
            let line = &available[..at];
            let line = line.strip_suffix(b"\r").unwrap_or(line).to_vec();
            body.consume(at + 1);
            return if line.len() > max { Err(Cut::Broken) } else { Ok(line) };
        }
        scanned = available.len();
        if scanned > max + 1 {
            return Err(Cut::Broken);
        }
        match body.fill_more() {
            Ok(0) | Err(_) => return Err(Cut::Broken),
            Ok(_) => {}
        }
    }
}

/// How many bytes at the end of `data` may start `marker`: the longest such tail, shorter than
/// the marker (which starts with CR).
fn marker_tail(data: &[u8], marker: &[u8]) -> usize {
    let from = data.len().saturating_sub(marker.len() - 1);
    memchr::memchr_iter(b'\r', &data[from..])
        .map(|at| from + at)
        .find(|at| marker.starts_with(&data[*at..]))
        .map_or(0, |at| data.len() - at)
}

/// Hands the data of a part to `deliver` in whole slices of the connection's buffer, up to the
/// marker `CRLF --boundary` (`finder`), then reads the rest of the delimiter line: `Some(true)`
/// when another part follows, `Some(false)` at the end of the form, `None` when the data broke
/// off (or `deliver` refused it).
fn part_data<T: Transport>(
    body: &mut BodyReader<'_, T>,
    finder: &Finder<'_>,
    mut deliver: impl FnMut(&[u8]) -> bool,
) -> Option<bool> {
    let marker = finder.needle();
    loop {
        // A stopping service writes nothing more of what is buffered.
        if body.conn().get_ref().is_stopped() {
            return None;
        }
        let available = body.available();
        if let Some(at) = finder.find(available) {
            if !deliver(&available[..at]) {
                return None;
            }
            body.consume(at + marker.len());
            // The rest of the delimiter line: `--` ends the form, nothing means another part.
            return match form_line(body, MAX_LINE_LEN) {
                Ok(rest) => Some(rest != b"--"),
                Err(Cut::Broken) => None,
            };
        }
        let safe = available.len() - marker_tail(available, marker);
        if safe > 0 {
            if !deliver(&available[..safe]) {
                return None;
            }
            body.consume(safe);
        }
        match body.fill_more() {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

/// Reads a multipart form: fields become arguments, file parts stream to the handler. False
/// drops the connection without an answer (a file being uploaded is aborted).
fn read_form<T: Transport, H: Handler>(
    body: &mut BodyReader<'_, T>,
    handler: &mut H,
    request: &mut Request,
    boundary: &[u8],
) -> bool {
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(boundary);
    let mut first = Vec::new();
    for _ in 0..3 {
        match form_line(body, MAX_LINE_LEN) {
            Ok(line) => first = line,
            Err(_) => return false,
        }
        if !first.is_empty() {
            break;
        }
    }
    if first != delimiter {
        // The request is answered without the form.
        return true;
    }
    let mut marker = b"\r\n".to_vec();
    marker.extend_from_slice(&delimiter);
    let finder = Finder::new(&marker);
    let takes_upload = handler.takes_upload(request);
    let mut fields: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut skipped = 0usize;
    let mut closing = delimiter.clone();
    closing.extend_from_slice(b"--");
    loop {
        let Ok(line) = form_line(body, MAX_LINE_LEN) else { return false };
        if line.len() > 19 && starts_with_ignore_case(&line, b"Content-Disposition") {
            skipped = 0;
            let started = Instant::now();
            let late = || started.elapsed() > MAX_PART_WAIT;
            let name = disposition_param(&line, b"name").unwrap_or_default();
            let file_name = disposition_param(&line, b"filename");
            // Part headers up to the blank line.
            let mut headers = 0;
            loop {
                match form_line(body, MAX_LINE_LEN) {
                    _ if late() => return false,
                    Ok(header) if header.is_empty() => break,
                    Ok(_) if headers < MAX_MULTIPART_SKIP_LINES => headers += 1,
                    _ => return false,
                }
            }
            let more = match file_name {
                None => {
                    let mut value = Vec::new();
                    let more = part_data(body, &finder, |data| {
                        value.extend_from_slice(data);
                        value.len() <= MAX_POST_ARG_LEN && !late()
                    });
                    if more.is_none() {
                        return false;
                    }
                    // Fields past MAX_POST_ARGS are read past and ignored, as query arguments are.
                    if fields.len() < MAX_POST_ARGS {
                        fields.push((name, value));
                    }
                    more
                }
                Some(file_name) => {
                    if takes_upload {
                        handler.start(request, &file_name);
                    }
                    let more = part_data(body, &finder, |data| {
                        if takes_upload && !data.is_empty() {
                            handler.write(data);
                        }
                        true
                    });
                    if takes_upload {
                        match more {
                            Some(_) => handler.end(),
                            None => handler.abort(),
                        }
                    }
                    more
                }
            };
            match more {
                Some(true) => {}
                Some(false) => break,
                None => return false,
            }
        } else if line == closing {
            break;
        } else {
            skipped += 1;
            if skipped > MAX_MULTIPART_SKIP_LINES {
                return false;
            }
        }
    }
    // Form fields first, then the query, at most MAX_POST_ARGS in all.
    let room = MAX_POST_ARGS.saturating_sub(fields.len());
    fields.extend(request.args.drain(..).take(room));
    request.args = fields;
    true
}

/// Writes a response: the status line and headers, then the body, a streamed one in chunks when
/// its length is not known.
pub fn write_response<T: Transport>(conn: &mut Conn<T>, response: Response) -> io::Result<()> {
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
