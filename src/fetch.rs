//! An HTTP client for downloads: one `GET`, redirects followed, the body handed out in
//! slices, over any [`Transport`].
//!
//! The server and everything between are hostile until checked. The head obeys the limits of
//! [`crate::http_core`]; a body must say its size (`Content-Length`, or chunked), so a cut
//! connection is never taken for the end; it is read only up to the size the caller allows; a
//! server that trickles bytes is given up after [`STALL`] without any or once it is slower
//! than [`SLOWEST`]. A redirect is followed [`MAX_REDIRECTS`] times, and never from `https` to
//! `http`. Nothing about the device is sent but the name of the program given.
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
        let in_host = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-');
        if host.is_empty() || host.len() > 253 || !host.bytes().all(in_host) {
            return None;
        }
        Some(Url { tls, host: host.to_ascii_lowercase(), port, target: checked_target(target)? })
    }

    /// Where a `Location` of an answer from this URL leads: an absolute URL or a path from the
    /// root; other forms (which no download needs) are refused.
    fn redirect(&self, location: &str) -> Option<Url> {
        if location.starts_with('/') && !location.starts_with("//") {
            let target = location.split('#').next().unwrap_or_default();
            return Some(Url { target: checked_target(target)?, ..self.clone() });
        }
        Url::parse(location)
    }
}

/// `target` as the request line takes it, from `/`.
fn checked_target(target: &str) -> Option<String> {
    let slash = if target.starts_with('/') { "" } else { "/" };
    (target.len() < MAX_TARGET && target.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| format!("{slash}{target}"))
}

/// Opens connections for [`get`].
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
    let mut url = url.clone();
    for _ in 0..=MAX_REDIRECTS {
        match get_once(connect, &url, agent, max, stop, sink) {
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
    agent: &str,
    max: u64,
    stop: &Arc<AtomicBool>,
    sink: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> Result<Answer, FetchError> {
    let mut transport = connect.connect(url, stop).map_err(FetchError::Connection)?;
    let mut conn = Conn::new(&mut *transport).with_stall(STALL).with_head_wait(HEAD_WAIT).with_budget(GRACE, SLOWEST);
    let port = if url.port == if url.tls { 443 } else { 80 } { String::new() } else { format!(":{}", url.port) };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}{port}\r\nUser-Agent: {agent}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.target, url.host
    );
    conn.write_all(request.as_bytes()).map_err(FetchError::Connection)?;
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
            let next = location.and_then(|location| url.redirect(location)).ok_or(FetchError::Protocol)?;
            return Ok(Answer::Moved(next));
        }
        status => return Err(FetchError::Status(status)),
    }
    match framing {
        Framing::Length(length) if length > max => return Err(FetchError::TooLarge),
        Framing::None => return Err(FetchError::Protocol),
        _ => {}
    }
    let mut body = Body::new(&mut conn, framing, max);
    loop {
        let count = match body.fill_buf() {
            Ok([]) => break,
            Ok(data) => {
                sink(data).map_err(FetchError::Sink)?;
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
