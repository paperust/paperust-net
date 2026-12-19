//! `HttpIppConnection`: the HTTP/1.1 loop of one client connection with IPP, over the HTTP core
//! ([`crate::http_core`]). It serves POST `application/ipp` with identity or chunked bodies,
//! `Expect: 100-continue` and keep-alive (at most [`MAX_REQUESTS`] requests and [`MAX_SECONDS`]
//! per connection); any other request gets a terse error and the connection ends. The body is
//! parsed as it streams instead of being buffered whole.

use super::parser::{self, Request};
use super::scaler::ScaledPageSink;
use super::service::Service;
use crate::http_core::{Body, Conn, Transport, reason};

/// `RESPONSE_CAP`: the IPP response buffer.
pub const RESPONSE_CAP: usize = 4096;
/// Requests served per connection: a client cannot monopolize the single server task with
/// endless keep-alive requests.
pub const MAX_REQUESTS: u32 = 64;
/// Seconds a connection may last, by the same reasoning.
pub const MAX_SECONDS: u32 = 120;
/// Headroom of the body cap over the job cap, so a maximal job's attributes still fit.
const ATTRIBUTE_HEADROOM: u64 = 64 * 1024;

/// `valueContains`: a case-insensitive substring search, adequate for header token tests.
fn value_contains(value: &[u8], token: &[u8]) -> bool {
    value.windows(token.len()).any(|window| window.eq_ignore_ascii_case(token))
}

/// `sendSimple`: a plain-text response that closes the connection.
fn send_simple<T: Transport>(conn: &mut Conn<T>, status: u16, body: &str) -> bool {
    let hdr = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reason(status),
        body.len()
    );
    conn.write_all(hdr.as_bytes()).is_ok() && conn.write_all(body.as_bytes()).is_ok()
}

/// `sendIppResponse`.
fn send_ipp_response<T: Transport>(conn: &mut Conn<T>, ipp: &[u8], keep_alive: bool) -> bool {
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        ipp.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    conn.write_all(hdr.as_bytes()).is_ok() && conn.write_all(ipp).is_ok()
}

/// `HttpIppConnection`.
pub struct HttpConnection<'a, S> {
    service: &'a mut Service<S>,
    max_job_bytes: u32,
    resp_buf: Box<[u8]>,
}

impl<'a, S: ScaledPageSink> HttpConnection<'a, S> {
    pub fn new(service: &'a mut Service<S>, max_job_bytes: u32) -> Self {
        Self { service, max_job_bytes, resp_buf: vec![0; RESPONSE_CAP].into_boxed_slice() }
    }

    /// `serve`: serves requests on `conn` until the peer closes the connection, an error, a
    /// `Connection: close`, or a connection budget runs out. `up_time` gives the seconds
    /// since boot.
    pub fn serve<T: Transport>(&mut self, conn: &mut Conn<T>, mut up_time: impl FnMut() -> u32) {
        let start = up_time();
        let mut requests = 0u32;
        loop {
            requests += 1;
            if requests > MAX_REQUESTS || up_time().wrapping_sub(start) >= MAX_SECONDS {
                break;
            }
            // False on close, error, or a response that ends the connection.
            if !self.handle_one(conn, &mut up_time) {
                break;
            }
        }
    }

    /// `handleOne`: one request; true when the connection stays open.
    fn handle_one<T: Transport>(&mut self, conn: &mut Conn<T>, up_time: &mut impl FnMut() -> u32) -> bool {
        let head = match conn.read_head() {
            Ok(head) => head,
            Err(error) => {
                // An idle keep-alive connection that ends or times out gets no answer.
                if let Some(status) = error.status().filter(|status| *status != 408) {
                    send_simple(conn, status, "malformed request\n");
                }
                return false;
            }
        };
        let is_post = head.method == b"POST";
        let is_get = head.method == b"GET";
        let is_ipp = head.header("Content-Type").is_some_and(|value| value_contains(value, b"application/ipp"));
        let (framing, keep_alive, expect_continue) = (head.framing, head.keep_alive, head.expect_continue);

        if is_get {
            // A health probe convenience, not part of the IPP surface. The response
            // advertises Connection: close, so honor it and stop serving.
            send_simple(conn, 200, "Paperust IPP printer\n");
            return false;
        }
        if !is_post || !is_ipp {
            send_simple(conn, 404, "IPP endpoint only\n");
            return false;
        }

        if expect_continue && conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err() {
            return false;
        }

        // The cap covers IPP attributes and document data.
        let cap = u64::from(self.max_job_bytes) + ATTRIBUTE_HEADROOM;
        let mut body = Body::new(conn, framing, cap);

        let mut req = Request::default();
        if !parser::parse(&mut body, &mut req) {
            send_simple(body.conn(), 400, "malformed IPP\n");
            return false;
        }

        let ipp_len = self.service.handle(&req, &mut body, &mut self.resp_buf, up_time());
        if ipp_len == 0 {
            send_simple(body.conn(), 500, "response encode failure\n");
            return false;
        }

        // Leftover body (error paths, extra pages) must be consumed for keep-alive. A failed
        // or over-cap drain is a malformed request: never send the precomputed success, not
        // even for operations that read no document. Drain before checking the cap: a cap
        // crossed inside the drain must not look like a clean empty body.
        let drained = body.drain();
        if !drained || body.exceeded_cap() {
            send_simple(body.conn(), 400, "malformed body\n");
            return false;
        }

        let ipp = self.resp_buf.get(..ipp_len).unwrap_or_default();
        if !send_ipp_response(conn, ipp, keep_alive) {
            return false;
        }
        keep_alive
    }
}
