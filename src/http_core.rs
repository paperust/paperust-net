//! The one HTTP/1.1 layer under every service of the crate: the web server ([`crate::http`]),
//! the LocalSend receiver and the IPP printer, and the connection the Calibre session talks
//! over.
//!
//! - [`Transport`]: the byte stream of one peer, with waits bounded by the caller. Implemented
//!   for `TcpStream` and for [`Socket`], a `TcpStream` of a service thread that sees its stop
//!   flag within [`STOP_CHECK`].
//! - [`Conn`]: a buffered connection over a transport, with a stall limit per read, a wait per
//!   write and an optional deadline budget that grows with the bytes moved (a client trickling
//!   bytes cannot hold a server for long), plus an optional cap on the bytes read.
//! - [`Conn::read_head`] and [`parse_head`]: the request line and the header fields, read and
//!   checked as a whole against the limits below, with the body framing decided by RFC 9112
//!   (one `Content-Length`, or `Transfer-Encoding: chunked` alone; anything ambiguous is
//!   refused).
//! - [`Body`]: the body of a request, identity or chunked ([`ChunkDecoder`], decoded in place in
//!   the connection's buffer), handed out as slices of that buffer, with a cap on its size.
//!
//! The limits of the head are the same for every service; the body limits and the keep-alive
//! policy are the services' own and are listed in the crate's README.

mod body;
mod chunked;
mod conn;
mod head;
mod transport;

use std::time::Duration;

pub use body::{Body, BodyError};
pub use chunked::{ChunkDecoder, ChunkFeed, ChunkStep};
pub use conn::{Conn, ConnError};
pub use head::{Framing, Head, HeadError, Headers, ResponseHead, Version, head_end, parse_head, parse_response_head};
pub use transport::{STOP_CHECK, Socket, Transport};

/// The largest head (request line, header fields and the blank line that ends them).
pub const MAX_HEAD: usize = 8 * 1024;
/// The longest request target (path and query); longer is answered 414.
pub const MAX_TARGET: usize = 4096;
/// The longest method.
pub const MAX_METHOD: usize = 16;
/// The most header fields of a head; more is answered 431.
pub const MAX_HEADERS: usize = 64;
/// The time for a whole head, from the first read on: a client sending it byte by byte is cut
/// off (answered 408). A head comes in one or two packets; a slow-loris client holds a
/// one-at-a-time server no longer than a stalled read does.
pub const HEAD_WAIT: Duration = Duration::from_secs(5);
/// A read that gets nothing for this long ends the connection.
pub const STALL: Duration = Duration::from_secs(5);
/// A write the peer does not take for this long ends the connection.
pub const WRITE_WAIT: Duration = Duration::from_secs(10);
/// The buffer a connection starts with; it grows up to [`MAX_HEAD`] only for a head that needs
/// it.
pub const BUFFER: usize = 4096;
/// The longest chunk-size line, extensions included.
pub const MAX_CHUNK_LINE: usize = 127;
/// The most trailer fields after the last chunk.
pub const MAX_TRAILERS: usize = 32;

/// The reason phrase of a status code; empty for codes the services do not send.
pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        303 => "See Other",
        304 => "Not Modified",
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

/// The value of a hex digit.
pub(crate) fn hex_value(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).and_then(|value| u8::try_from(value).ok())
}

/// A `tchar` of RFC 9110: the bytes of methods, field names and chunk extensions.
pub(crate) fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Optional whitespace.
pub(crate) fn is_ows(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

/// `bytes` without optional whitespace around it.
pub(crate) fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| !is_ows(*byte)).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|byte| !is_ows(*byte)).map_or(start, |end| end + 1);
    bytes.get(start..end).unwrap_or_default()
}
