//! What the receiver threads (Calibre, LocalSend) share: a count of the threads still
//! running, a bounded queue of updates to the main loop, and a stop that waits for the thread
//! while it empties the queue.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Updates a thread may have queued for the main loop.
pub(crate) const QUEUE: usize = 32;

/// Threads of the network receivers that may still write to the card.
static WORKERS: AtomicUsize = AtomicUsize::new(0);

/// How many receiver threads (Calibre, LocalSend) are still running, stopped or not. A stop
/// waits for its thread only so long; the platform waits for this to reach 0 before it
/// unmounts the card.
pub fn workers_running() -> usize {
    WORKERS.load(Ordering::Acquire)
}

/// Counts a receiver thread from its start until it ends; moved into the thread.
pub(crate) struct Worker(());

impl Worker {
    pub(crate) fn enter() -> Self {
        WORKERS.fetch_add(1, Ordering::AcqRel);
        Worker(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The sending end of the queue, on the thread.
pub(crate) struct Updates<T> {
    sender: SyncSender<T>,
    stop: Arc<AtomicBool>,
}

/// A queue for a thread with the stop flag `stop`.
pub(crate) fn queue<T>(stop: &Arc<AtomicBool>) -> (Updates<T>, Receiver<T>) {
    let (sender, receiver) = mpsc::sync_channel(QUEUE);
    (Updates { sender, stop: Arc::clone(stop) }, receiver)
}

impl<T> Updates<T> {
    /// News that must arrive (a file stored, a book deleted, the end): waits while the queue
    /// is full; the main loop empties it, and so does a stop. A main loop that went away stops
    /// the thread.
    pub(crate) fn send(&self, update: T) {
        if self.sender.send(update).is_err() {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    /// News that the next one replaces (progress): dropped while the queue is full.
    pub(crate) fn offer(&self, update: T) {
        if let Err(TrySendError::Disconnected(_)) = self.sender.try_send(update) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }
}

impl<T> Clone for Updates<T> {
    fn clone(&self) -> Self {
        Self { sender: self.sender.clone(), stop: Arc::clone(&self.stop) }
    }
}

/// Sets `stop` and waits for `thread`, at most `wait`, emptying the queue meanwhile so that
/// a thread waiting in [`Updates::send`] can end; the updates it took, in order, then what
/// is left. A thread still running then (held by the card) is left to end on its own, which
/// [`workers_running`] tells.
pub(crate) fn stop_and_drain<T>(
    stop: &AtomicBool,
    thread: Option<JoinHandle<()>>,
    updates: &Receiver<T>,
    wait: Duration,
) -> Vec<T> {
    stop.store(true, Ordering::Relaxed);
    let mut taken = Vec::new();
    let drain = |taken: &mut Vec<T>| {
        while let Ok(update) = updates.try_recv() {
            taken.push(update);
        }
    };
    if let Some(thread) = thread {
        let deadline = Instant::now() + wait;
        while !thread.is_finished() && Instant::now() < deadline {
            drain(&mut taken);
            std::thread::sleep(Duration::from_millis(10));
        }
        if thread.is_finished() {
            let _ = thread.join();
        }
    }
    drain(&mut taken);
    taken
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_is_dropped_when_full_and_a_stop_frees_a_waiting_sender() {
        let stop = Arc::new(AtomicBool::new(false));
        let (updates, receiver) = queue::<u32>(&stop);
        for progress in 0..100 {
            updates.offer(progress);
        }
        let worker = Worker::enter();
        assert!(workers_running() >= 1);
        let thread = std::thread::spawn(move || {
            let _worker = worker;
            // Full: waits until the stop empties the queue.
            updates.send(1000);
        });
        let taken = stop_and_drain(&stop, Some(thread), &receiver, Duration::from_secs(5));
        assert_eq!(taken.len(), QUEUE + 1);
        assert_eq!(taken.last(), Some(&1000), "what must arrive does");
        assert!(stop.load(Ordering::Relaxed));
    }
}
