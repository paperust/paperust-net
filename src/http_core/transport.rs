//! The byte stream under a [`super::Conn`]: one trait, implemented for `TcpStream` and for the
//! [`Socket`] of a service thread.

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The longest a stopped service thread runs on: every wait of a [`Socket`] is cut into slices
/// this long.
pub const STOP_CHECK: Duration = Duration::from_millis(100);
/// The shortest wait given to a socket: zero means "forever" to it.
const MIN_WAIT: Duration = Duration::from_millis(1);
/// The longest wait given to a socket at once, so that no timeout overflows its `timeval`.
const MAX_WAIT: Duration = Duration::from_secs(3600);

/// The connection to one peer.
pub trait Transport {
    /// Reads what has arrived, waiting at most `wait`: `Ok(0)` when the peer has closed, an
    /// error of kind `WouldBlock` or `TimedOut` when nothing came in time.
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize>;

    /// Writes all of `data`, giving up with `TimedOut` when the peer has not taken it within
    /// about `wait`.
    fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()>;

    /// Whether the service behind this connection is stopping, so that what is already
    /// buffered is not acted on (written to the card) any more.
    fn is_stopped(&self) -> bool {
        false
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        (**self).read_within(buf, wait)
    }

    fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()> {
        (**self).write_within(data, wait)
    }

    fn is_stopped(&self) -> bool {
        (**self).is_stopped()
    }
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        (**self).read_within(buf, wait)
    }

    fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()> {
        (**self).write_within(data, wait)
    }

    fn is_stopped(&self) -> bool {
        (**self).is_stopped()
    }
}

fn is_timeout(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// The time left until `deadline`, `None` once it has passed; no deadline leaves [`MAX_WAIT`].
fn left(deadline: Option<Instant>) -> Option<Duration> {
    match deadline {
        Some(deadline) => Some(deadline.saturating_duration_since(Instant::now())).filter(|left| !left.is_zero()),
        None => Some(MAX_WAIT),
    }
}

/// Writes `data` to `stream` before `deadline`, each wait at most `slice`; `check` is asked
/// before every wait and may end the write with its error.
fn write_sliced(
    stream: &mut TcpStream,
    mut data: &[u8],
    mut deadline: Option<Instant>,
    slice: Duration,
    mut check: impl FnMut(&mut Option<Instant>) -> io::Result<()>,
) -> io::Result<()> {
    while !data.is_empty() {
        check(&mut deadline)?;
        let Some(left) = left(deadline) else { return Err(ErrorKind::TimedOut.into()) };
        stream.set_write_timeout(Some(left.clamp(MIN_WAIT, slice)))?;
        match stream.write(data) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => data = data.get(n..).unwrap_or_default(),
            Err(error) if is_timeout(error.kind()) || error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

impl Transport for TcpStream {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        self.set_read_timeout(Some(wait.clamp(MIN_WAIT, MAX_WAIT)))?;
        loop {
            match self.read(buf) {
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()> {
        write_sliced(self, data, Instant::now().checked_add(wait), MAX_WAIT, |_| Ok(()))
    }
}

/// The TCP connection of a service thread: every wait is cut into slices of [`STOP_CHECK`], so
/// that the thread sees its stop flag within that time, and `tick` (if any) runs at every slice
/// (the printer answers mDNS queries meanwhile). Once stopped, reads fail at once with
/// `ConnectionAborted`, and writes after the grace given by [`Socket::with_stop_grace`] (none by
/// default).
pub struct Socket<'a> {
    stream: TcpStream,
    stop: Option<Arc<AtomicBool>>,
    grace: Duration,
    tick: Option<&'a dyn Fn()>,
}

impl std::fmt::Debug for Socket<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socket").field("stream", &self.stream).field("grace", &self.grace).finish_non_exhaustive()
    }
}

fn stopped() -> io::Error {
    io::Error::new(ErrorKind::ConnectionAborted, "the service is stopping")
}

impl<'a> Socket<'a> {
    /// `stream`, made blocking (a listener's non-blocking mode is inherited on some systems).
    pub fn new(stream: TcpStream) -> Self {
        let _ = stream.set_nonblocking(false);
        Self { stream, stop: None, grace: Duration::ZERO, tick: None }
    }

    /// Ends the waits when `stop` is set.
    pub fn with_stop(mut self, stop: Arc<AtomicBool>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// A write still gets this long after the stop, so that a last answer goes out.
    pub fn with_stop_grace(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }

    /// Runs `tick` at every slice of a wait.
    pub fn with_tick(mut self, tick: &'a dyn Fn()) -> Self {
        self.tick = Some(tick);
        self
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    pub fn into_inner(self) -> TcpStream {
        self.stream
    }

    fn stopped(&self) -> bool {
        self.stop.as_ref().is_some_and(|stop| stop.load(Ordering::Relaxed))
    }
}

impl Transport for Socket<'_> {
    fn is_stopped(&self) -> bool {
        self.stopped()
    }

    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        let deadline = Instant::now().checked_add(wait);
        loop {
            if self.stopped() {
                return Err(stopped());
            }
            if let Some(tick) = self.tick {
                tick();
            }
            let Some(left) = left(deadline) else { return Err(ErrorKind::TimedOut.into()) };
            self.stream.set_read_timeout(Some(left.clamp(MIN_WAIT, STOP_CHECK)))?;
            match self.stream.read(buf) {
                Err(error) if is_timeout(error.kind()) || error.kind() == ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()> {
        let (stop, grace, tick) = (self.stop.clone(), self.grace, self.tick);
        let mut stopped_seen = false;
        write_sliced(&mut self.stream, data, Instant::now().checked_add(wait), STOP_CHECK, |deadline| {
            if !stopped_seen && stop.as_ref().is_some_and(|stop| stop.load(Ordering::Relaxed)) {
                if grace.is_zero() {
                    return Err(stopped());
                }
                stopped_seen = true;
                let until = Instant::now() + grace;
                *deadline = Some(deadline.map_or(until, |deadline| deadline.min(until)));
            }
            if let Some(tick) = tick {
                tick();
            }
            Ok(())
        })
    }
}
