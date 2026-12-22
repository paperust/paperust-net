//! [`Conn`]: a buffered connection with bounded waits and a deadline budget.

use std::io::{self, ErrorKind};
use std::time::{Duration, Instant};

use super::chunked::ChunkStep;
use super::head::{Head, HeadError, ResponseHead, head_end, parse_head, parse_response_head};
use super::transport::Transport;
use super::{BUFFER, HEAD_WAIT, MAX_HEAD, MAX_TARGET, STALL, WRITE_WAIT};

/// Writes go out in pieces this large, so that one large write cannot stretch past a budget.
const WRITE_PIECE: usize = 4096;

/// Why a connection gave nothing more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnError {
    /// The peer closed the connection.
    Closed,
    /// Nothing came within the stall limit (or the wait asked for).
    Stalled,
    /// The time of the connection is spent ([`Conn::with_budget`]).
    Spent,
    /// The bytes the connection may read are read ([`Conn::with_read_cap`]).
    TooLarge,
    /// The buffer is full of bytes nobody took, and may not grow.
    Full,
    /// The transport failed, or its service is stopping.
    Failed(ErrorKind),
}

impl From<ConnError> for io::Error {
    fn from(error: ConnError) -> Self {
        match error {
            ConnError::Closed => io::Error::new(ErrorKind::UnexpectedEof, "the peer closed the connection"),
            ConnError::Stalled => ErrorKind::TimedOut.into(),
            ConnError::Spent => io::Error::new(ErrorKind::ConnectionAborted, "the time of the connection is spent"),
            ConnError::TooLarge => io::Error::new(ErrorKind::ConnectionAborted, "the request is too large"),
            ConnError::Full => io::Error::new(ErrorKind::OutOfMemory, "the connection's buffer is full"),
            ConnError::Failed(kind) => kind.into(),
        }
    }
}

/// An overall deadline that grows with the data moved: `base`, plus a second for each
/// `bytes_per_second` read or written (none for 0, a fixed deadline).
#[derive(Debug, Clone, Copy)]
struct Budget {
    started: Instant,
    base: Duration,
    bytes_per_second: u64,
    moved: u64,
}

impl Budget {
    fn left(&self) -> Option<Duration> {
        let earned = self.moved.checked_div(self.bytes_per_second).unwrap_or(0);
        let allowed = self.base.saturating_add(Duration::from_secs(earned));
        allowed.checked_sub(self.started.elapsed()).filter(|left| !left.is_zero())
    }
}

/// A buffered connection over a [`Transport`]. Every read waits at most the stall limit
/// ([`super::STALL`] unless set) and every write at most the write wait ([`super::WRITE_WAIT`]),
/// both within the budget if there is one. The buffer starts at [`super::BUFFER`] bytes and grows
/// up to its maximum ([`super::MAX_HEAD`]) only when the bytes not yet taken fill it.
#[derive(Debug)]
pub struct Conn<T> {
    io: T,
    buf: Vec<u8>,
    start: usize,
    end: usize,
    max_buf: usize,
    closed: bool,
    stall: Duration,
    write_wait: Duration,
    head_wait: Duration,
    budget: Option<Budget>,
    read: u64,
    read_cap: u64,
}

impl<T: Transport> Conn<T> {
    pub fn new(io: T) -> Self {
        Self {
            io,
            buf: Vec::new(),
            start: 0,
            end: 0,
            max_buf: MAX_HEAD,
            closed: false,
            stall: STALL,
            write_wait: WRITE_WAIT,
            head_wait: HEAD_WAIT,
            budget: None,
            read: 0,
            read_cap: u64::MAX,
        }
    }

    /// A buffer of at most `max` bytes (at least 16); it starts at the smaller of `max` and
    /// [`super::BUFFER`].
    pub fn with_max_buffer(mut self, max: usize) -> Self {
        self.max_buf = max.max(16);
        self
    }

    /// Reads wait at most `stall` for the next bytes.
    pub fn with_stall(mut self, stall: Duration) -> Self {
        self.stall = stall;
        self
    }

    pub fn set_stall(&mut self, stall: Duration) {
        self.stall = stall;
    }

    /// Writes wait at most `wait` for the peer to take them.
    pub fn with_write_wait(mut self, wait: Duration) -> Self {
        self.write_wait = wait;
        self
    }

    /// A head must come within `wait` ([`super::HEAD_WAIT`] unless set).
    pub fn with_head_wait(mut self, wait: Duration) -> Self {
        self.head_wait = wait;
        self
    }

    /// The connection ends `base` from now, plus a second for each `bytes_per_second` moved
    /// either way (a fixed deadline for 0). Once the time is spent, reads and writes fail with
    /// [`ConnError::Spent`].
    pub fn with_budget(mut self, base: Duration, bytes_per_second: u64) -> Self {
        self.budget = Some(Budget { started: Instant::now(), base, bytes_per_second, moved: 0 });
        self
    }

    /// No budget any more: reads and writes are bounded by the stall and write waits only.
    pub fn clear_budget(&mut self) {
        self.budget = None;
    }

    /// At most `max` bytes are read in all; past them reads fail with [`ConnError::TooLarge`].
    pub fn with_read_cap(mut self, max: u64) -> Self {
        self.read_cap = max;
        self
    }

    pub fn get_ref(&self) -> &T {
        &self.io
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.io
    }

    /// The transport back; what was buffered is dropped.
    pub fn into_inner(self) -> T {
        self.io
    }

    /// The time left of the budget: `None` once it is spent, [`Duration::MAX`] without one.
    pub fn left(&self) -> Option<Duration> {
        match &self.budget {
            Some(budget) => budget.left(),
            None => Some(Duration::MAX),
        }
    }

    /// The bytes read and not taken yet.
    pub fn buffered(&self) -> &[u8] {
        self.buf.get(self.start..self.end).unwrap_or_default()
    }

    /// Takes `count` buffered bytes (at most all of them).
    pub fn consume(&mut self, count: usize) {
        self.start = (self.start + count).min(self.end);
    }

    /// Whether the peer has closed its side and every byte it sent was taken.
    pub fn is_drained(&self) -> bool {
        self.closed && self.start == self.end
    }

    /// Makes room after the buffered bytes: moves them to the front, or grows the buffer.
    fn make_room(&mut self) -> Result<(), ConnError> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        if self.end < self.buf.len() {
            return Ok(());
        }
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
            return Ok(());
        }
        let size = if self.buf.is_empty() { BUFFER.min(self.max_buf) } else { (self.buf.len() * 2).min(self.max_buf) };
        if size <= self.buf.len() {
            return Err(ConnError::Full);
        }
        self.buf.resize(size, 0);
        Ok(())
    }

    /// Counts what a read gave.
    fn account(&mut self, result: io::Result<usize>, len: usize) -> Result<usize, ConnError> {
        match result {
            Ok(0) if len > 0 => {
                self.closed = true;
                Err(ConnError::Closed)
            }
            Ok(n) => {
                let n = n.min(len);
                self.read += n as u64;
                if let Some(budget) = &mut self.budget {
                    budget.moved += n as u64;
                }
                Ok(n)
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Err(if self.left().is_none() { ConnError::Spent } else { ConnError::Stalled })
            }
            Err(error) => Err(ConnError::Failed(error.kind())),
        }
    }

    /// Reads more after the buffered bytes, waiting at most the stall limit: the count read.
    pub fn fill(&mut self) -> Result<usize, ConnError> {
        self.fill_within(self.stall)
    }

    /// Reads more after the buffered bytes, waiting at most `wait`: the count read.
    pub fn fill_within(&mut self, wait: Duration) -> Result<usize, ConnError> {
        if self.closed {
            return Err(ConnError::Closed);
        }
        let left = self.left().ok_or(ConnError::Spent)?;
        let cap = self.cap()?;
        self.make_room()?;
        let (end, len) = (self.end, (self.buf.len() - self.end).min(cap));
        let result = self.io.read_within(&mut self.buf[end..end + len], wait.min(left));
        let n = self.account(result, len)?;
        self.end += n;
        Ok(n)
    }

    /// The bytes the read cap still allows, at least one.
    fn cap(&self) -> Result<usize, ConnError> {
        match usize::try_from(self.read_cap.saturating_sub(self.read)).unwrap_or(usize::MAX) {
            0 => Err(ConnError::TooLarge),
            cap => Ok(cap),
        }
    }

    /// Whether a read would not wait: bytes are buffered, the peer closed, or bytes came within
    /// `wait` (`Ok(false)` when none did).
    pub fn poll_readable(&mut self, wait: Duration) -> io::Result<bool> {
        if self.start < self.end || self.closed {
            return Ok(true);
        }
        match self.fill_within(wait) {
            Ok(_) | Err(ConnError::Closed) => Ok(true),
            Err(ConnError::Stalled) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Reads into `out`: buffered bytes first, otherwise what one read of the transport gives
    /// within `wait` (straight into `out` when it is at least as large as the buffer). `Ok(0)`
    /// once the peer has closed; a read that got nothing in time fails with `TimedOut`, other
    /// failures keep the transport's kind.
    pub fn read_within(&mut self, out: &mut [u8], wait: Duration) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.start == self.end {
            if self.closed {
                return Ok(0);
            }
            if out.len() >= self.buf.len().max(BUFFER.min(self.max_buf)) {
                let left = self.left().ok_or(ConnError::Spent)?;
                let len = out.len().min(self.cap()?);
                let result = self.io.read_within(&mut out[..len], wait.min(left));
                return match self.account(result, len) {
                    Ok(n) => Ok(n),
                    Err(ConnError::Closed) => Ok(0),
                    Err(error) => Err(error.into()),
                };
            }
            match self.fill_within(wait) {
                Ok(_) => {}
                Err(ConnError::Closed) => return Ok(0),
                Err(error) => return Err(error.into()),
            }
        }
        let available = self.buffered();
        let count = available.len().min(out.len());
        out[..count].copy_from_slice(&available[..count]);
        self.consume(count);
        Ok(count)
    }

    /// Fills all of `out`, each read within the stall limit.
    pub fn read_exact(&mut self, out: &mut [u8]) -> Result<(), ConnError> {
        let mut done = 0;
        while done < out.len() {
            if self.start == self.end {
                self.fill()?;
            }
            let available = self.buffered();
            let count = available.len().min(out.len() - done);
            out[done..done + count].copy_from_slice(&available[..count]);
            self.consume(count);
            done += count;
        }
        Ok(())
    }

    /// Writes all of `data` within the write wait and the budget.
    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.write_within(data, self.write_wait)
    }

    /// Writes all of `data` within `wait` and the budget, in pieces of 4 KiB so that neither a
    /// large write nor a client that does not read stretches past the budget.
    pub fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()> {
        let deadline = Instant::now().checked_add(wait);
        for piece in data.chunks(WRITE_PIECE) {
            let left = self.left().ok_or(ConnError::Spent)?;
            let wait = deadline.map_or(left, |deadline| left.min(deadline.saturating_duration_since(Instant::now())));
            if wait.is_zero() {
                return Err(if self.left().is_none() { ConnError::Spent } else { ConnError::Stalled }.into());
            }
            self.io.write_within(piece, wait)?;
            if let Some(budget) = &mut self.budget {
                budget.moved += piece.len() as u64;
            }
        }
        Ok(())
    }

    /// Reads past what the peer still sends, for at most `time` and `max` bytes, so that closing
    /// does not reset the connection before it read the answer.
    pub fn drain_briefly(&mut self, time: Duration, max: usize) {
        let start = Instant::now();
        let mut drained = self.end - self.start;
        self.start = self.end;
        while drained < max && start.elapsed() < time {
            match self.fill_within(Duration::from_millis(10)) {
                Ok(n) => {
                    drained += n;
                    self.start = self.end;
                }
                Err(ConnError::Stalled) => {}
                Err(_) => break,
            }
        }
    }

    /// Decodes the buffered bytes after the first `skip` in place with `decode`, which gets them
    /// and writes its output at their start; the bytes it used and did not write are dropped,
    /// so the output is followed by the input not used yet.
    pub(super) fn decode_in_place(&mut self, skip: usize, decode: impl FnOnce(&mut [u8]) -> ChunkStep) -> ChunkStep {
        let from = (self.start + skip).min(self.end);
        let step = decode(&mut self.buf[from..self.end]);
        let (used, produced) = (step.used.min(self.end - from), step.produced.min(step.used));
        if produced < used {
            self.buf.copy_within(from + used..self.end, from + produced);
            self.end -= used - produced;
        }
        step
    }

    /// Reads the head of the next request: blank lines before it are skipped (RFC 9112, 2.2),
    /// then the request line and the header fields, within the head wait and
    /// [`super::MAX_HEAD`]. The head is taken from the buffer; what follows it (the body, a
    /// pipelined request) stays.
    pub fn read_head(&mut self) -> Result<Head<'_>, HeadError> {
        let head = self.take_head()?;
        parse_head(&self.buf[head])
    }

    /// Reads the head of a response, for a client, as [`Conn::read_head`] reads a request's.
    pub fn read_response_head(&mut self) -> Result<ResponseHead<'_>, HeadError> {
        let head = self.take_head()?;
        parse_response_head(&self.buf[head])
    }

    /// Waits for a whole head and takes it from the buffer: where it lies there.
    fn take_head(&mut self) -> Result<std::ops::Range<usize>, HeadError> {
        // A head wait too long for the clock is no limit.
        let deadline = Instant::now().checked_add(self.head_wait);
        let read_before = self.read;
        // A peer that sent nothing (an idle keep-alive connection, a probe) is not answered.
        let silent = |conn: &Self| conn.read == read_before && conn.start == conn.end;
        let mut scanned = 0;
        let len = loop {
            loop {
                let blank = match self.buffered() {
                    [b'\r', b'\n', ..] => 2,
                    [b'\n', ..] => 1,
                    _ => break,
                };
                self.consume(blank);
                scanned = 0;
            }
            let buffered = self.buffered();
            if let Some(len) = head_end(buffered, scanned) {
                break len;
            }
            scanned = buffered.len().saturating_sub(3);
            if buffered.len() >= self.max_buf {
                return Err(if memchr::memchr(b'\n', buffered).is_none() && buffered.len() > MAX_TARGET {
                    HeadError::UriTooLong
                } else {
                    HeadError::TooLarge
                });
            }
            let left = deadline.map_or(Some(Duration::MAX), |deadline| deadline.checked_duration_since(Instant::now()));
            let Some(left) = left.filter(|left| !left.is_zero()) else {
                return Err(if silent(self) { HeadError::Closed } else { HeadError::TimedOut });
            };
            match self.fill_within(left.min(self.stall)) {
                Ok(_) => {}
                Err(ConnError::Closed) if self.start == self.end => return Err(HeadError::Closed),
                Err(ConnError::Closed) => return Err(HeadError::Cut),
                Err(ConnError::Failed(_)) => return Err(HeadError::Failed),
                Err(ConnError::Stalled | ConnError::Spent) if silent(self) => return Err(HeadError::Closed),
                Err(ConnError::Stalled | ConnError::Spent) => return Err(HeadError::TimedOut),
                Err(ConnError::Full | ConnError::TooLarge) => return Err(HeadError::TooLarge),
            }
        };
        let start = self.start;
        self.start += len;
        Ok(start..start + len)
    }
}
