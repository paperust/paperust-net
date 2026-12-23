//! An HTTP client for downloads: one `GET`, redirects followed, the body handed out in
//! slices, over any [`Transport`].
//!
//! The server and everything between are hostile until checked. The head obeys the limits of
//! [`crate::http_core`]; a body must say its size (`Content-Length`, or chunked), so a cut
//! connection is never taken for the end; it is read only up to the size the caller allows; a
//! server that trickles bytes is given up after [`STALL`] without any or once it is slower
//! than [`SLOWEST`]. A redirect is followed [`MAX_REDIRECTS`] times, and never from `https` to
//! `http`. Nothing about the device is sent but the name of the program given, and a user's
//! password ([`Basic`]) goes to the server it belongs to and to no other.
//!
//! TLS is the platform's: [`Connect`] opens the connection a [`Url`] asks for. [`Plain`] knows
//! `http` alone.

use std::fmt;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::http_core::{Body, BodyError, Conn, Framing, HeadError, MAX_TARGET, Socket, Transport};

/// Redirects followed for one download.
pub const MAX_REDIRECTS: usize = 5;
/// The wait for a connection to one address.
pub const CONNECT_WAIT: Duration = Duration::from_secs(10);
/// Addresses of one name tried.
const MAX_ADDRESSES: usize = 3;
/// The wait for the head of an answer.
pub const HEAD_WAIT: Duration = Duration::from_secs(15);
/// A read that gets nothing for this long ends the download.
pub const STALL: Duration = Duration::from_secs(15);
/// The slowest download, in bytes a second, after a minute's grace.
pub const SLOWEST: u64 = 4 * 1024;
const GRACE: Duration = Duration::from_secs(60);

/// An absolute `http` or `https` URL without a user, a password or a fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub tls: bool,
    /// A name or an IPv4 address.
    pub host: String,
    pub port: u16,
    /// The path and the query, from `/`.
    pub target: String,
}

impl Url {
    pub fn parse(text: &str) -> Option<Url> {
        let (scheme, rest) = text.split_once("://")?;
        let tls = match scheme {
            scheme if scheme.eq_ignore_ascii_case("https") => true,
            scheme if scheme.eq_ignore_ascii_case("http") => false,
            _ => return None,
        };
        let rest = rest.split('#').next().unwrap_or_default();
        let (authority, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, port.parse().ok().filter(|_| port.bytes().all(|b| b.is_ascii_digit()))?),
            None => (authority, if tls { 443 } else { 80 }),
        };
        let in_host = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_');
        if host.is_empty() || host.len() > 253 || !host.bytes().all(in_host) {
            return None;
        }
        Some(Url { tls, host: host.to_ascii_lowercase(), port, target: checked_target(target)? })
    }

    /// Where `reference`, a link in a document from this URL, leads (RFC 3986, 5.2): an absolute
    /// URL, one of the same scheme (`//host/a`), a path from the root or from the document's
    /// folder, or a query. Spaces and letters beyond ASCII, which real catalogs leave as they are,
    /// are percent-encoded. `None` for another scheme and for what [`Url::parse`] refuses.
    pub fn join(&self, reference: &str) -> Option<Url> {
        let reference = reference.trim_matches(|c: char| c.is_ascii_whitespace());
        let reference = encoded(reference.split('#').next().unwrap_or_default());
        if has_scheme(&reference) {
            return Url::parse(&reference);
        }
        if reference.starts_with("//") {
            return Url::parse(&format!("{}:{reference}", if self.tls { "https" } else { "http" }));
        }
        let base = self.target.split('?').next().unwrap_or_default();
        let (path, query) = reference.split_at(reference.find('?').unwrap_or(reference.len()));
        let target = if reference.is_empty() {
            self.target.clone()
        } else if path.is_empty() {
            format!("{base}{query}")
        } else {
            let folder = if path.starts_with('/') { "" } else { &base[..=base.rfind('/').unwrap_or_default()] };
            format!("{}{query}", without_dots(&format!("{folder}{path}")))
        };
        Some(Url { target: checked_target(&target)?, ..self.clone() })
    }

    /// Whether `other` is on the same server: the same scheme, host and port.
    pub fn same_origin(&self, other: &Url) -> bool {
        (self.tls, &self.host, self.port) == (other.tls, &other.host, other.port)
    }

    /// The host, and the port unless it is the scheme's own: the `Host` header.
    fn authority(&self) -> String {
        if self.port == if self.tls { 443 } else { 80 } {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}{}", if self.tls { "https" } else { "http" }, self.authority(), self.target)
    }
}

/// Whether `reference` begins with a scheme (`mailto:`).
fn has_scheme(reference: &str) -> bool {
    reference.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    })
}

/// `text` with every byte that may not stand in a URL percent-encoded; `%` stays.
fn encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_graphic() && !matches!(byte, b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `text` as the value of a query: all but letters, digits and `-._~` percent-encoded.
pub fn encode_query(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The path without its `.` and `..` segments (RFC 3986, 5.2.4).
fn without_dots(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut segments = path.strip_prefix('/').unwrap_or(path).split('/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        match segment {
            "." | ".." => {
                if segment == ".." {
                    kept.pop();
                }
                // `a/..` is the folder, with its slash.
                if last {
                    kept.push("");
                }
            }
            segment => kept.push(segment),
        }
    }
    format!("/{}", kept.join("/"))
}

/// A user and a password for one server (HTTP Basic, RFC 7617).
#[derive(Clone)]
pub struct Basic {
    origin: Url,
    /// `user:password` in base64.
    credentials: String,
}

impl Basic {
    /// For the server of `url`.
    pub fn new(url: &Url, user: &str, password: &str) -> Self {
        Self { origin: url.clone(), credentials: base64(format!("{user}:{password}").as_bytes()) }
    }

    /// The header for a request to `url`: empty for another server. The same host over TLS after a
    /// redirect, both at the ports of their schemes, is the same server.
    fn header(&self, url: &Url) -> String {
        let own = &self.origin;
        let upgraded = !own.tls && url.tls && own.host == url.host && (own.port, url.port) == (80, 443);
        if own.same_origin(url) || upgraded {
            format!("Authorization: Basic {}\r\n", self.credentials)
        } else {
            String::new()
        }
    }
}

impl fmt::Debug for Basic {
    // The password stays out of logs and panic messages.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Basic({})", self.origin.authority())
    }
}

fn base64(data: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for group in data.chunks(3) {
        let byte = |index: usize| u32::from(group.get(index).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for index in 0..4 {
            let letter = LETTERS[(bits >> (18 - 6 * index) & 63) as usize];
            out.push(if index <= group.len() { char::from(letter) } else { '=' });
        }
    }
    out
}

/// `target` as the request line takes it, from `/`.
fn checked_target(target: &str) -> Option<String> {
    let slash = if target.starts_with('/') { "" } else { "/" };
    (target.len() < MAX_TARGET && target.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| format!("{slash}{target}"))
}

/// Opens connections for [`get`] and [`fetch`].
pub trait Connect {
    /// A connection to the server of `url`, encrypted and with its certificate checked against
    /// the host when [`Url::tls`]. `stop` ends the waits of the connection.
    fn connect(&self, url: &Url, stop: &Arc<AtomicBool>) -> io::Result<Box<dyn Transport>>;
}

/// Connections without TLS; an `https` URL is `Unsupported`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Plain;

impl Connect for Plain {
    fn connect(&self, url: &Url, stop: &Arc<AtomicBool>) -> io::Result<Box<dyn Transport>> {
        if url.tls {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(Box::new(Socket::new(open(url, stop)?).with_stop(Arc::clone(stop))))
    }
}

/// The TCP connection to the server of `url`, for [`Plain`] and for a TLS stack to talk over.
pub fn open(url: &Url, stop: &AtomicBool) -> io::Result<TcpStream> {
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    // lwIP runs IPv4 only.
    let addresses = (url.host.as_str(), url.port).to_socket_addrs()?.filter(std::net::SocketAddr::is_ipv4);
    for address in addresses.take(MAX_ADDRESSES) {
        if stop.load(Ordering::Relaxed) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        match TcpStream::connect_timeout(&address, CONNECT_WAIT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// Why a download failed.
#[derive(Debug)]
pub enum FetchError {
    /// The stop flag was set.
    Stopped,
    /// The connection: no address, refused, a certificate, cut or too slow.
    Connection(io::Error),
    /// An answer other than 200, such as 404.
    Status(u16),
    /// An answer that is not HTTP or breaks its limits, says no size, or redirects badly.
    Protocol,
    /// The body is larger than allowed.
    TooLarge,
    /// The sink's own error.
    Sink(io::Error),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Stopped => f.write_str("stopped"),
            FetchError::Connection(error) => write!(f, "connection: {error}"),
            FetchError::Status(status) => write!(f, "answered {status}"),
            FetchError::Protocol => f.write_str("not a usable answer"),
            FetchError::TooLarge => f.write_str("larger than allowed"),
            FetchError::Sink(error) => write!(f, "not stored: {error}"),
        }
    }
}

impl std::error::Error for FetchError {}

/// What to download, and how to ask for it.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub url: &'a Url,
    /// The name of the program.
    pub agent: &'a str,
    /// The `Accept` header, such as `*/*`.
    pub accept: &'a str,
    pub credentials: Option<&'a Basic>,
    /// The largest body taken.
    pub max: u64,
}

/// What an answer says before its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Start {
    /// The URL that answered, after the redirects.
    pub url: Url,
    /// The size of the body, unless it comes in chunks.
    pub length: Option<u64>,
}

/// Takes the body of a download.
pub trait Sink {
    /// Once, before the body: an error refuses it.
    fn start(&mut self, start: &Start) -> io::Result<()>;
    fn write(&mut self, data: &[u8]) -> io::Result<()>;
}

/// A sink that wants the bytes alone.
struct Bytes<'a>(&'a mut dyn FnMut(&[u8]) -> io::Result<()>);

impl Sink for Bytes<'_> {
    fn start(&mut self, _: &Start) -> io::Result<()> {
        Ok(())
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        (self.0)(data)
    }
}

/// Downloads `url` into `sink`, at most `max` bytes, naming the program `agent`; the size.
/// What the sink got before an error is not the whole body.
pub fn get(
    connect: &dyn Connect,
    url: &Url,
    agent: &str,
    max: u64,
    stop: &Arc<AtomicBool>,
    sink: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> Result<u64, FetchError> {
    let request = Request { url, agent, accept: "*/*", credentials: None, max };
    fetch(connect, &request, stop, &mut Bytes(sink))
}

/// Downloads what `request` asks for into `sink`; the size. What the sink got before an error
/// is not the whole body.
pub fn fetch(
    connect: &dyn Connect,
    request: &Request<'_>,
    stop: &Arc<AtomicBool>,
    sink: &mut dyn Sink,
) -> Result<u64, FetchError> {
    let mut url = request.url.clone();
    for _ in 0..=MAX_REDIRECTS {
        match get_once(connect, &url, request, stop, sink) {
            Err(_) if stop.load(Ordering::Relaxed) => return Err(FetchError::Stopped),
            Err(error) => return Err(error),
            Ok(Answer::Whole(size)) => return Ok(size),
            Ok(Answer::Moved(next)) if url.tls && !next.tls => return Err(FetchError::Protocol),
            Ok(Answer::Moved(next)) => url = next,
        }
    }
    Err(FetchError::Protocol)
}

enum Answer {
    Whole(u64),
    Moved(Url),
}

fn get_once(
    connect: &dyn Connect,
    url: &Url,
    request: &Request<'_>,
    stop: &Arc<AtomicBool>,
    sink: &mut dyn Sink,
) -> Result<Answer, FetchError> {
    let mut transport = connect.connect(url, stop).map_err(FetchError::Connection)?;
    let mut conn = Conn::new(&mut *transport).with_stall(STALL).with_head_wait(HEAD_WAIT).with_budget(GRACE, SLOWEST);
    let lines = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: {}\r\n{}Connection: close\r\n\r\n",
        url.target,
        url.authority(),
        request.agent,
        request.accept,
        request.credentials.map(|credentials| credentials.header(url)).unwrap_or_default(),
    );
    conn.write_all(lines.as_bytes()).map_err(FetchError::Connection)?;
    let head = conn.read_response_head().map_err(|error| match error {
        HeadError::Closed | HeadError::Cut | HeadError::Failed => {
            FetchError::Connection(io::ErrorKind::UnexpectedEof.into())
        }
        HeadError::TimedOut => FetchError::Connection(io::ErrorKind::TimedOut.into()),
        _ => FetchError::Protocol,
    })?;
    let framing = head.framing;
    match head.status {
        200 => {}
        301 | 302 | 303 | 307 | 308 => {
            let location = head.header("Location").and_then(|value| std::str::from_utf8(value).ok());
            let next = location
                .filter(|location| !location.trim().is_empty())
                .and_then(|location| url.join(location))
                .ok_or(FetchError::Protocol)?;
            return Ok(Answer::Moved(next));
        }
        status => return Err(FetchError::Status(status)),
    }
    match framing {
        Framing::Length(length) if length > request.max => return Err(FetchError::TooLarge),
        Framing::None => return Err(FetchError::Protocol),
        _ => {}
    }
    let length = if let Framing::Length(length) = framing { Some(length) } else { None };
    sink.start(&Start { url: url.clone(), length }).map_err(FetchError::Sink)?;
    let mut body = Body::new(&mut conn, framing, request.max);
    loop {
        let count = match body.fill_buf() {
            Ok([]) => break,
            Ok(data) => {
                sink.write(data).map_err(FetchError::Sink)?;
                data.len()
            }
            Err(BodyError::Cut) => return Err(FetchError::Connection(io::ErrorKind::UnexpectedEof.into())),
            Err(BodyError::Framing) => return Err(FetchError::Protocol),
        };
        body.consume(count);
    }
    if body.exceeded_cap() { Err(FetchError::TooLarge) } else { Ok(Answer::Whole(body.bytes_consumed())) }
}

#[cfg(test)]
mod tests;
