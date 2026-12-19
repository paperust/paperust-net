//! The web server on a thread of its own, so that the main loop never waits for a client: the
//! pattern of the other runners of the crate. The thread accepts one connection at a time and
//! serves it with [`super::serve`] over a [`Socket`] that sees the stop flag within
//! [`STOP_CHECK`](crate::http_core::STOP_CHECK), within the budget of [`Options`]; after each
//! connection the [`Site`] gives its news (the files it deleted), which wait in a bounded queue
//! for [`Link::poll`] with a note of the connection served (its peer and time, for a log).
//! After each answer the thread closes its side and reads what the client still sends for a
//! moment, so that closing does not reset the connection before the client read the answer.
//! Dropping the [`Link`] stops the thread and waits for it, at most
//! [`JOIN_WAIT`]; a thread still held then (by a write to the card) ends on its own, and
//! [`crate::workers_running`] counts it until it does.

use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::{Handler, serve};
use crate::http_core::{Conn, Socket};
use crate::worker::{self, Updates, Worker};

/// Dropping a [`Link`] waits this long for its thread.
pub const JOIN_WAIT: Duration = Duration::from_secs(2);
/// The wait between two looks at the listener while no client comes.
const IDLE_TICK: Duration = Duration::from_millis(20);
/// After an answer, what the client still sends is read for at most this long and this many
/// bytes, or until it closes.
const LINGER: Duration = Duration::from_millis(200);
const LINGER_BYTES: usize = 64 * 1024;

/// What the main loop hears from the thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event<N> {
    /// News of the site.
    News(N),
    /// A connection was served (dropped when the queue is full).
    Served { peer: SocketAddr, time: Duration },
}

/// The routes of a server on its thread.
pub trait Site: Handler + Send + 'static {
    /// What the main loop hears of.
    type News: Send + 'static;

    /// The news of the connection just served.
    fn news(&mut self) -> Vec<Self::News>;
}

/// How the thread serves.
#[derive(Debug, Clone)]
pub struct Options {
    /// A connection gets this long, plus a second for each `bytes_per_second` it moves either
    /// way ([`Conn::with_budget`]).
    pub budget: Duration,
    pub bytes_per_second: u64,
    /// The stack of the thread.
    pub stack_size: usize,
    /// The name of the thread.
    pub name: String,
    /// Called on the thread as it ends (the firmware logs how much of the stack it used).
    pub at_end: Option<fn()>,
}

/// A server running on its own thread. Dropping it stops the server and waits for the thread
/// (at most [`JOIN_WAIT`]).
pub struct Link<N> {
    updates: Receiver<Event<N>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    port: u16,
    ended: bool,
}

impl<N: Send + 'static> Link<N> {
    /// Serves `site` on `listener` from a new thread.
    pub fn start<S: Site<News = N>>(listener: TcpListener, site: S, options: Options) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let (sender, updates) = worker::queue(&stop);
        let worker = Worker::enter();
        let thread = std::thread::Builder::new().name(options.name.clone()).stack_size(options.stack_size).spawn({
            let stop = Arc::clone(&stop);
            move || {
                let _worker = worker;
                run(listener, site, &options, &stop, &sender);
                if let Some(at_end) = options.at_end {
                    at_end();
                }
            }
        })?;
        Ok(Self { updates, stop, thread: Some(thread), port, ended: false })
    }

    /// The port the server listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The next event, if any came.
    pub fn poll(&mut self) -> Option<Event<N>> {
        if self.ended {
            return None;
        }
        match self.updates.try_recv() {
            Ok(news) => Some(news),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                self.ended = true;
                None
            }
        }
    }

    /// Whether the thread has ended by itself (it failed).
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Stops the server, waits for its thread, and gives the events not polled yet.
    pub fn finish(mut self) -> Vec<Event<N>> {
        worker::stop_and_drain(&self.stop, self.thread.take(), &self.updates, JOIN_WAIT)
    }
}

impl<N> Drop for Link<N> {
    fn drop(&mut self) {
        worker::stop_and_drain(&self.stop, self.thread.take(), &self.updates, JOIN_WAIT);
    }
}

fn run<S: Site>(
    listener: TcpListener,
    mut site: S,
    options: &Options,
    stop: &Arc<AtomicBool>,
    news: &Updates<Event<S::News>>,
) {
    while !stop.load(Ordering::Relaxed) {
        let Ok((stream, peer)) = listener.accept() else {
            std::thread::sleep(IDLE_TICK);
            continue;
        };
        // An accepted socket may inherit the listener's non-blocking mode (lwIP, BSD); the
        // reads wait with timeouts.
        if stream.set_nonblocking(false).is_err() {
            continue;
        }
        let _ = stream.set_nodelay(true);
        let started = Instant::now();
        let socket = Socket::new(stream).with_stop(Arc::clone(stop));
        let mut conn = Conn::new(socket).with_budget(options.budget, options.bytes_per_second);
        serve(&mut conn, &mut site);
        let _ = conn.get_ref().stream().shutdown(Shutdown::Write);
        conn.drain_briefly(LINGER, LINGER_BYTES);
        let _ = conn.into_inner().into_inner().shutdown(Shutdown::Both);
        for item in site.news() {
            news.send(Event::News(item));
        }
        news.offer(Event::Served { peer, time: started.elapsed() });
    }
}
