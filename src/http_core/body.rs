//! [`Body`]: the body of a request over its [`Conn`], handed out as slices of the connection's
//! buffer. A chunked body is decoded in place: the buffer holds the decoded bytes not taken
//! yet, then the raw bytes not decoded yet.

use super::chunked::{ChunkDecoder, ChunkFeed};
use super::conn::Conn;
use super::head::Framing;
use super::transport::Transport;

/// A body read failed. It latches: every later read fails too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    /// The connection ended, stalled, ran out of time or failed before the body did.
    Cut,
    /// The chunked framing is malformed, or a body of an expected size has another.
    Framing,
}

#[derive(Debug)]
enum Kind {
    /// Bytes of the body not taken yet.
    Length(u64),
    /// Decoded bytes at the start of the buffer, not taken yet.
    Chunked { decoder: ChunkDecoder, ready: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    /// Every byte of the body is in the buffer (decoded) or taken.
    Ended,
    Failed(BodyError),
}

/// The body of one request on `conn`. What follows the body (a pipelined request) stays in the
/// connection's buffer. A body longer than `cap` bytes ends there ([`Body::exceeded_cap`]).
#[derive(Debug)]
pub struct Body<'c, T> {
    conn: &'c mut Conn<T>,
    kind: Kind,
    state: State,
    consumed: u64,
    cap: u64,
    over_cap: bool,
}

impl<'c, T: Transport> Body<'c, T> {
    /// The body `framing` delimits, of any size up to `cap`.
    pub fn new(conn: &'c mut Conn<T>, framing: Framing, cap: u64) -> Self {
        let kind = match framing {
            Framing::None => Kind::Length(0),
            Framing::Length(length) => Kind::Length(length),
            Framing::Chunked => Kind::Chunked { decoder: ChunkDecoder::unbounded(), ready: 0 },
        };
        Self::with_kind(conn, kind, cap)
    }

    /// The body `framing` delimits, which must be exactly `size` bytes: a chunked body of
    /// another size fails ([`BodyError::Framing`]) before the chunk that passes `size` is
    /// emitted. The caller checks a `Content-Length` against `size` itself.
    pub fn exact(conn: &'c mut Conn<T>, framing: Framing, size: u64) -> Self {
        let kind = match framing {
            Framing::Chunked => Kind::Chunked { decoder: ChunkDecoder::new(size), ready: 0 },
            Framing::None => Kind::Length(0),
            Framing::Length(length) => Kind::Length(length),
        };
        Self::with_kind(conn, kind, u64::MAX)
    }

    fn with_kind(conn: &'c mut Conn<T>, kind: Kind, cap: u64) -> Self {
        let state = if matches!(kind, Kind::Length(0)) { State::Ended } else { State::Open };
        Self { conn, kind, state, consumed: 0, cap, over_cap: false }
    }

    /// Whether the body passed its cap; reads end there.
    pub fn exceeded_cap(&self) -> bool {
        self.over_cap
    }

    /// The bytes of the body taken so far.
    pub fn bytes_consumed(&self) -> u64 {
        self.consumed
    }

    /// Whether every byte of the body was taken.
    pub fn is_done(&self) -> bool {
        self.state == State::Ended && self.available().is_empty()
    }

    /// The bytes of the body read and not taken yet.
    pub fn available(&self) -> &[u8] {
        if self.over_cap {
            return &[];
        }
        let buffered = self.conn.buffered();
        let len = match &self.kind {
            Kind::Length(left) => usize::try_from(*left).map_or(buffered.len(), |left| left.min(buffered.len())),
            Kind::Chunked { ready, .. } => *ready,
        };
        buffered.get(..len).unwrap_or_default()
    }

    /// Takes `count` bytes of [`Body::available`].
    pub fn consume(&mut self, count: usize) {
        let count = count.min(self.available().len());
        self.conn.consume(count);
        match &mut self.kind {
            Kind::Length(left) => {
                *left -= count as u64;
                if *left == 0 {
                    self.state = State::Ended;
                }
            }
            Kind::Chunked { ready, .. } => *ready -= count,
        }
        self.consumed = self.consumed.saturating_add(count as u64);
        if self.consumed > self.cap {
            self.over_cap = true;
        }
    }

    fn fail(&mut self, error: BodyError) -> Result<usize, BodyError> {
        self.state = State::Failed(error);
        Err(error)
    }

    /// Reads more of the body after what is available: the count of bytes added, 0 at the end
    /// of the body (or past its cap).
    pub fn fill_more(&mut self) -> Result<usize, BodyError> {
        loop {
            match self.state {
                State::Failed(error) => return Err(error),
                State::Ended => return Ok(0),
                State::Open if self.over_cap => return Ok(0),
                State::Open => {}
            }
            match &mut self.kind {
                Kind::Length(left) => {
                    let (left, buffered) = (*left, self.conn.buffered().len() as u64);
                    if buffered >= left {
                        self.state = State::Ended;
                        return Ok(0);
                    }
                    return match self.conn.fill() {
                        Ok(read) => Ok(usize::try_from(left - buffered).map_or(read, |more| more.min(read))),
                        Err(_) => self.fail(BodyError::Cut),
                    };
                }
                Kind::Chunked { decoder, ready } => {
                    let raw = self.conn.buffered().len() - *ready;
                    if raw > 0 {
                        let step = self.conn.decode_in_place(*ready, |input| decoder.feed_in_place(input, raw));
                        *ready += step.produced;
                        match step.status {
                            // The bytes decoded before the fault are the body's still; the
                            // fault comes with the next read.
                            ChunkFeed::Invalid if step.produced > 0 => {
                                self.state = State::Failed(BodyError::Framing);
                                return Ok(step.produced);
                            }
                            ChunkFeed::Invalid => {
                                self.state = State::Failed(BodyError::Framing);
                                return Err(BodyError::Framing);
                            }
                            ChunkFeed::Complete => self.state = State::Ended,
                            ChunkFeed::NeedInput => {}
                        }
                        if step.produced > 0 || self.state == State::Ended {
                            return Ok(step.produced);
                        }
                        if step.used > 0 && step.used < raw {
                            continue;
                        }
                    }
                    if self.conn.fill().is_err() {
                        return self.fail(BodyError::Cut);
                    }
                }
            }
        }
    }

    /// [`Body::available`], after [`Body::fill_more`] when nothing is: empty at the end of the
    /// body.
    pub fn fill_buf(&mut self) -> Result<&[u8], BodyError> {
        while self.available().is_empty() {
            if self.fill_more()? == 0 {
                break;
            }
        }
        Ok(self.available())
    }

    /// Reads into `out`: `Ok(n > 0)` bytes read, `Ok(0)` at the end of the body or past the cap.
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, BodyError> {
        if out.is_empty() {
            return Ok(0);
        }
        let available = self.fill_buf()?;
        let count = available.len().min(out.len());
        out[..count].copy_from_slice(&available[..count]);
        self.consume(count);
        Ok(if self.over_cap { 0 } else { count })
    }

    /// Fills all of `out`; false at the end of the body, past the cap or on an error.
    pub fn read_exact(&mut self, out: &mut [u8]) -> bool {
        let mut done = 0;
        while done < out.len() {
            match self.read(&mut out[done..]) {
                Ok(n) if n > 0 => done += n,
                _ => return false,
            }
        }
        true
    }

    /// Reads and drops the rest of the body, so that the connection can serve another request,
    /// bounded by the cap. False when the connection or the framing fails.
    pub fn drain(&mut self) -> bool {
        loop {
            match self.fill_buf() {
                Ok([]) => return true,
                Ok(available) => {
                    let count = available.len();
                    self.consume(count);
                    if self.over_cap {
                        return true;
                    }
                }
                Err(_) => return false,
            }
        }
    }

    /// The connection, for an answer written while the body is read.
    pub fn conn(&mut self) -> &mut Conn<T> {
        self.conn
    }
}
