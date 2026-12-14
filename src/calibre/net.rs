//! The Calibre client over real sockets (`std::net`), for the firmware and the simulator
//! alike: UDP discovery, the TCP connection, and books written under the card's books folder
//! with `std::fs`. A session runs on a thread of its own, since a book arrives within one
//! [`Session::process`] call; the main loop only polls [`Link::poll`] for [`Update`]s and drops
//! the [`Link`] to stop it. Every socket wait is cut into slices of [`STOP_CHECK`], so a
//! stopped session lets go within that time; dropping the [`Link`] waits for the thread (at
//! most [`JOIN_WAIT`]). A book is written to a temporary file in the reader's data folder and
//! renamed over its place only when all of it arrived, so a broken transfer leaves an earlier
//! copy as it was.
//!
//! Everything from the network is hostile: the core bounds the messages and checks the
//! book paths; [`Card`] writes only below the books folder, to paths that pass
//! [`is_safe_web_path`] (no `..`, no hidden or empty components, no backslash, colon or
//! control byte). The password never leaves [`Options`] but as the handshake's hash, and
//! [`Options`] does not show it in `Debug`.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::config::{BookMeta, DeviceConfig};
use super::discovery::{BROADCAST_INTERVAL_MS, BROADCAST_PORTS, Discovery, DiscoverySocket, MAX_BROADCASTS};
use super::session::{Events, Session, Transport};
use super::storage::Storage;
use super::{Error, MAX_PATH_LEN};
use crate::names::is_safe_web_path;
use crate::server::{DATA_DIR, image_cache_path};

/// The longest a stopped session runs on: every wait is cut into slices this long.
pub const STOP_CHECK: Duration = Duration::from_millis(100);
/// A read of book data that gets nothing for this long is a stall; three in a row end the
/// transfer (the core's count).
const READ_WAIT: Duration = Duration::from_secs(10);
/// A write that cannot go out for this long ends the session.
const WRITE_WAIT: Duration = Duration::from_secs(10);
/// The TCP connection to the Calibre found must open within this.
const CONNECT_WAIT: Duration = Duration::from_secs(5);
/// How long the session waits for a message before it looks at the stop flag again.
const IDLE_WAIT_MS: u32 = 200;
/// Discovery is polled this often.
const DISCOVERY_TICK: Duration = Duration::from_millis(50);
/// Progress is reported at most this often, so the panel is not refreshed for every chunk.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);
/// Dropping a [`Link`] waits this long for its thread, which sees the stop flag within
/// [`STOP_CHECK`] unless a connection attempt or a write to the card holds it.
pub const JOIN_WAIT: Duration = Duration::from_secs(2);
/// Calibre that sends nothing for this long after the connection is taken as gone. C has no
/// limit; Calibre's driver keeps a quiet connection alive with NOOP messages well within it
/// (`std` has no TCP keepalive on stable, so this is the only check of a dead peer).
pub const IDLE_LIMIT: Duration = Duration::from_secs(5 * 60);
/// The stack of the session thread: the buffers are on the heap.
const STACK_SIZE: usize = 16 * 1024;
/// The book formats offered to Calibre: those the reader opens.
pub const EXTENSIONS: [&str; 7] = ["epub", "fb2", "fbz", "txt", "md", "html", "htm"];
/// The name Calibre shows for the device.
pub const DEVICE_NAME: &str = "Paperust";

/// Where the device looks for Calibre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// `hello` to the broadcast address at each of [`BROADCAST_PORTS`], as C does.
    Broadcast,
    /// `hello` to this one address only (a Calibre at a known place, or a test).
    At(SocketAddrV4),
}

/// What a session needs.
#[derive(Clone)]
pub struct Options {
    /// The mount point of the card.
    pub card: PathBuf,
    /// The books folder as a path from the card's root (`/books`); empty or `/` for the root.
    pub books_dir: String,
    pub lookup: Lookup,
    /// Discovery gives up when nothing answered this long after it started.
    pub give_up_after: Duration,
    /// The connection ends as [`End::Disconnected`] after this long without a message.
    pub idle_limit: Duration,
    password: Vec<u8>,
}

impl std::fmt::Debug for Options {
    // The password stays out of logs and panic messages.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("card", &self.card)
            .field("books_dir", &self.books_dir)
            .field("lookup", &self.lookup)
            .field("give_up_after", &self.give_up_after)
            .field("idle_limit", &self.idle_limit)
            .finish_non_exhaustive()
    }
}

impl Options {
    /// Broadcast discovery, given up two seconds after the last of the C broadcasts;
    /// [`IDLE_LIMIT`]; no password.
    pub fn new(card: impl Into<PathBuf>, books_dir: impl Into<String>) -> Self {
        let broadcasts = u64::from(MAX_BROADCASTS) * u64::from(BROADCAST_INTERVAL_MS);
        Self {
            card: card.into(),
            books_dir: books_dir.into(),
            lookup: Lookup::Broadcast,
            give_up_after: Duration::from_millis(broadcasts) + Duration::from_secs(2),
            idle_limit: IDLE_LIMIT,
            password: Vec::new(),
        }
    }

    /// The password set in Calibre for wireless devices; empty for none.
    pub fn with_password(mut self, password: &[u8]) -> Self {
        self.password = password.to_vec();
        self
    }
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// No Calibre answered the discovery.
    NotFound,
    /// Calibre closed the connection.
    Disconnected,
    Failed(Error),
}

/// What a session reports to the main loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// The handshake completed; `library` is the name Calibre gave its library, empty until it
    /// says. Sent again when the name changes.
    Connected { library: String },
    /// Bytes of a book received so far (at most once a second, and at the start).
    Receiving { title: String, received: u64, total: u64 },
    /// A book was stored at `path`, from the card's root (`/books/Author/Title.epub`).
    Received { path: String },
    /// Calibre deleted the book at `path`, from the card's root.
    Deleted { path: String },
    /// The last update of a session.
    Ended(End),
}

/// A text from Calibre for the screen: lossy UTF-8 without control characters.
fn shown(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().filter(|c| !c.is_control()).collect()
}

/// The books folder as the core joins it: `/books`, or empty for the card's root.
fn books_dir(folder: &str) -> String {
    let folder = folder.trim_matches('/');
    if folder.is_empty() { String::new() } else { format!("/{folder}") }
}

/// The card under its mount point: paths are absolute from the card's root, UTF-8 and
/// [`is_safe_web_path`]; anything else is refused with [`io::ErrorKind::InvalidInput`].
#[derive(Debug, Clone)]
pub struct Card {
    root: PathBuf,
}

impl Card {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The file of the card path `path`.
    pub fn resolve(&self, path: &[u8]) -> io::Result<PathBuf> {
        let refused = || io::Error::from(io::ErrorKind::InvalidInput);
        let text = std::str::from_utf8(path).map_err(|_| refused())?;
        if text.len() <= 1 || !is_safe_web_path(path) {
            return Err(refused());
        }
        Ok(self.root.join(text.trim_start_matches('/')))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Temporary files get distinct names within the process.
static NEXT_TEMPORARY: AtomicU32 = AtomicU32::new(0);

/// A book being received: the temporary file and where it goes when complete.
pub struct Incoming {
    file: File,
    temporary: PathBuf,
    target: PathBuf,
    /// The card path of the target, for the image cache beside it.
    path: String,
}

impl Card {
    /// A new temporary file in the reader's data folder (`UploadState::begin`).
    fn temporary(&self) -> io::Result<(File, PathBuf)> {
        let data_dir = self.root.join(DATA_DIR);
        std::fs::create_dir_all(&data_dir)?;
        for _ in 0..16 {
            let id = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
            let temporary = data_dir.join(format!(".calibre-{id:08x}.tmp"));
            match File::options().write(true).create_new(true).open(&temporary) {
                Ok(file) => return Ok((file, temporary)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }

    /// Puts a complete book in place (`UploadState::finish`): an earlier copy is kept aside
    /// until the new one is renamed in (FAT does not rename over a file), and put back if
    /// that fails.
    fn put_in_place(&self, temporary: &Path, target: &Path) -> io::Result<()> {
        if !target.exists() {
            return std::fs::rename(temporary, target);
        }
        let backup = temporary.with_extension("bak");
        std::fs::rename(target, &backup)?;
        if let Err(error) = std::fs::rename(temporary, target) {
            let _ = std::fs::rename(&backup, target);
            return Err(error);
        }
        let _ = std::fs::remove_file(&backup);
        Ok(())
    }
}

impl Storage for Card {
    type File = Incoming;

    fn mkdir_p(&mut self, path: &[u8]) -> io::Result<()> {
        match self.resolve(path)?.parent() {
            Some(parent) => std::fs::create_dir_all(parent),
            None => Ok(()),
        }
    }

    /// The book goes to a temporary file; the target is untouched until [`Storage::finish`].
    fn open_write(&mut self, path: &[u8]) -> io::Result<Incoming> {
        let target = self.resolve(path)?;
        if target.exists() && !target.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (file, temporary) = self.temporary()?;
        // `resolve` accepted only UTF-8.
        let path = String::from_utf8_lossy(path).into_owned();
        Ok(Incoming { file, temporary, target, path })
    }

    fn write(&mut self, incoming: &mut Incoming, data: &[u8]) -> io::Result<usize> {
        incoming.file.write_all(data)?;
        Ok(data.len())
    }

    /// Closes without a complete book: the temporary file goes, the target stays as it was.
    fn close(&mut self, incoming: Incoming) {
        drop(incoming.file);
        let _ = std::fs::remove_file(&incoming.temporary);
    }

    fn unlink(&mut self, path: &[u8]) -> io::Result<()> {
        match std::fs::remove_file(self.resolve(path)?) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }

    fn exists(&mut self, path: &[u8]) -> bool {
        self.resolve(path).is_ok_and(|file| file.is_file())
    }

    /// A complete book is written out (a failed sync fails it) and renamed over its place;
    /// otherwise, or on any failure, only the temporary file is removed.
    fn finish(&mut self, incoming: Incoming, _path: &[u8], complete: bool) -> io::Result<()> {
        if !complete {
            self.close(incoming);
            return Ok(());
        }
        if let Err(error) = incoming.file.sync_all() {
            self.close(incoming);
            return Err(error);
        }
        let Incoming { file, temporary, target, path } = incoming;
        drop(file);
        if let Err(error) = self.put_in_place(&temporary, &target) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        // A picture made of an earlier copy is stale, as after an upload over the web. The
        // cache is hidden, so it is no path `resolve` takes; it only differs from the checked
        // path in its last part.
        let cache = image_cache_path(&path);
        let _ = std::fs::remove_file(self.root.join(cache.trim_start_matches('/')));
        Ok(())
    }
}

/// One discovery socket: an ephemeral UDP port with broadcasting on, non-blocking.
struct Probe {
    socket: UdpSocket,
    /// Where `hello` goes instead of the broadcast address, if anywhere.
    at: Option<SocketAddrV4>,
}

impl Probe {
    fn open(at: Option<SocketAddrV4>) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.set_broadcast(true)?;
        socket.set_nonblocking(true)?;
        Ok(Self { socket, at })
    }
}

impl DiscoverySocket for Probe {
    fn send_broadcast(&mut self, port: u16, payload: &[u8]) -> io::Result<()> {
        let to = self.at.unwrap_or(SocketAddrV4::new(Ipv4Addr::BROADCAST, port));
        self.socket.send_to(payload, to).map(|_| ())
    }

    fn try_recv_from(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Ipv4Addr)>> {
        match self.socket.recv_from(buf) {
            Ok((len, SocketAddr::V4(from))) => Ok(Some((len, *from.ip()))),
            // Calibre answers over IPv4 only.
            Ok((_, SocketAddr::V6(_))) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// The TCP connection to Calibre. Waits are sliced so that the stop flag is seen.
struct Wire {
    stream: TcpStream,
    stop: Arc<AtomicBool>,
}

impl Wire {
    fn stopped() -> io::Error {
        io::Error::from(io::ErrorKind::ConnectionAborted)
    }

    /// Calls `attempt` with read timeouts of at most [`STOP_CHECK`] until it gives something
    /// other than a timeout, the stop flag is set, or `wait` has passed (`Ok(None)`).
    fn sliced<T>(
        &mut self,
        wait: Duration,
        mut attempt: impl FnMut(&mut TcpStream) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        let deadline = Instant::now() + wait;
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Err(Self::stopped());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            // A zero timeout means "block forever" to the socket.
            self.stream.set_read_timeout(Some(left.clamp(Duration::from_millis(1), STOP_CHECK)))?;
            match attempt(&mut self.stream) {
                Ok(value) => return Ok(Some(value)),
                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

impl Transport for Wire {
    fn wait_readable(&mut self, timeout_ms: u32) -> io::Result<bool> {
        // Data or an orderly close (a peek of 0 bytes) both make a read return at once.
        let readable =
            self.sliced(Duration::from_millis(u64::from(timeout_ms)), |stream| stream.peek(&mut [0u8; 1]))?;
        Ok(readable.is_some())
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.sliced(READ_WAIT, |stream| stream.read(buf))?.ok_or_else(|| io::ErrorKind::TimedOut.into())
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(Self::stopped());
        }
        self.stream.set_write_timeout(Some(WRITE_WAIT))?;
        self.stream.write_all(buf)
    }
}

/// The session's callbacks: updates to the main loop, deletions on the card.
struct Reporter {
    updates: Sender<Update>,
    stop: Arc<AtomicBool>,
    card: Card,
    books_dir: String,
    title: String,
    last_progress: Option<Instant>,
}

impl Reporter {
    /// Sends an update; a main loop that went away stops the session.
    fn send(&self, update: Update) {
        if self.updates.send(update).is_err() {
            self.stop.store(true, Ordering::Relaxed);
        }
    }
}

impl Events for Reporter {
    fn on_start(&mut self, meta: &BookMeta) {
        self.title = shown(&meta.title);
        if self.title.is_empty() {
            // Without a title, the file name.
            let name = meta.lpath.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
            self.title = shown(name);
        }
        self.last_progress = Some(Instant::now());
        self.send(Update::Receiving { title: self.title.clone(), received: 0, total: meta.size });
    }

    fn on_progress(&mut self, current: u64, total: u64) -> bool {
        if self.stop.load(Ordering::Relaxed) {
            return false;
        }
        if self.last_progress.is_none_or(|last| last.elapsed() >= PROGRESS_EVERY) {
            self.last_progress = Some(Instant::now());
            self.send(Update::Receiving { title: self.title.clone(), received: current, total });
        }
        true
    }

    fn on_book(&mut self, _meta: &BookMeta, path: &[u8]) {
        self.send(Update::Received { path: shown(path) });
    }

    fn on_delete(&mut self, lpath: &[u8]) -> bool {
        if self.stop.load(Ordering::Relaxed) {
            return false;
        }
        let mut path = self.books_dir.clone().into_bytes();
        path.push(b'/');
        path.extend_from_slice(lpath);
        if path.len() >= MAX_PATH_LEN {
            return false;
        }
        let Ok(file) = self.card.resolve(&path) else { return false };
        // Books only: a folder is never removed.
        if !file.is_file() || std::fs::remove_file(&file).is_err() {
            return false;
        }
        self.send(Update::Deleted { path: shown(&path) });
        true
    }
}

/// A source of random words for the device uuid, from the standard library's seeded hasher.
fn random_word() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    // Each `RandomState` has fresh keys; the low half of the empty hash is random enough for
    // a uuid that only tells devices apart.
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u32
}

/// The device as the firmware of C++ describes it, with the reader's formats.
fn device_config() -> DeviceConfig {
    let mut config = DeviceConfig::new(random_word);
    config.set_device_name(DEVICE_NAME.as_bytes());
    config.set_manufacturer(DEVICE_NAME.as_bytes());
    for extension in EXTENSIONS {
        // Fewer than `MAX_EXTENSIONS`, so none is refused.
        let _ = config.add_extension(extension.as_bytes());
    }
    config
}

/// Finds Calibre: its address, or how the search ended.
fn discover(options: &Options, stop: &AtomicBool) -> Result<SocketAddrV4, Option<End>> {
    let at = match options.lookup {
        Lookup::Broadcast => None,
        Lookup::At(address) => Some(address),
    };
    // One socket per port to broadcast to; one in all for a known address.
    let count = if at.is_some() { 1 } else { BROADCAST_PORTS.len() };
    let sockets = (0..count).map(|_| Probe::open(at).ok()).collect();
    let mut discovery = Discovery::start(sockets).map_err(|error| Some(End::Failed(error)))?;
    let started = Instant::now();
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(None);
        }
        let now_ms = started.elapsed().as_millis() as u32;
        if let Some(found) = discovery.process(now_ms) {
            return Ok(found);
        }
        if started.elapsed() >= options.give_up_after {
            return Err(Some(End::NotFound));
        }
        std::thread::sleep(DISCOVERY_TICK);
    }
}

/// A whole session: discovery, connection, messages until Calibre closes, it fails or the
/// stop flag is set. `None` when stopped.
fn run(options: Options, stop: Arc<AtomicBool>, updates: Sender<Update>) -> Option<End> {
    let found = match discover(&options, &stop) {
        Ok(found) => found,
        Err(end) => return end,
    };
    let stream = match TcpStream::connect_timeout(&SocketAddr::V4(found), CONNECT_WAIT) {
        Ok(stream) => stream,
        Err(_) => return Some(End::Failed(Error::Connect)),
    };
    let _ = stream.set_nodelay(true);
    let books_dir = books_dir(&options.books_dir);
    let card = Card::new(&options.card);
    let reporter = Reporter {
        updates,
        stop: Arc::clone(&stop),
        card: card.clone(),
        books_dir: books_dir.clone(),
        title: String::new(),
        last_progress: None,
    };
    let wire = Wire { stream, stop: Arc::clone(&stop) };
    let started = Instant::now();
    let clock = move || started.elapsed().as_millis() as u32;
    let mut session = Session::new(device_config(), wire, card, reporter, clock);
    session.set_books_dir(books_dir.as_bytes());
    if !session.set_password(&options.password) {
        return Some(End::Failed(Error::Auth));
    }

    let mut announced: Option<Vec<u8>> = None;
    let mut heard = Instant::now();
    loop {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        // The core waits for a message in one go; waiting here first keeps it short.
        match session.transport_mut().wait_readable(IDLE_WAIT_MS) {
            Ok(true) => heard = Instant::now(),
            Ok(false) if heard.elapsed() >= options.idle_limit => return Some(End::Disconnected),
            Ok(false) => continue,
            Err(_) if stop.load(Ordering::Relaxed) => return None,
            Err(_) => return Some(End::Failed(Error::Socket)),
        }
        match session.process(0) {
            Ok(()) => {}
            Err(_) if stop.load(Ordering::Relaxed) => return None,
            Err(Error::Disconnected) => return Some(End::Disconnected),
            Err(error) => return Some(End::Failed(error)),
        }
        if session.is_connected() && announced.as_deref() != Some(session.library_name()) {
            announced = Some(session.library_name().to_vec());
            let library = shown(session.library_name());
            session.events().send(Update::Connected { library });
        }
    }
}

/// A session running on its own thread. Dropping it stops the session and waits for the
/// thread (at most [`JOIN_WAIT`]).
pub struct Link {
    updates: Receiver<Update>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    ended: bool,
}

impl Link {
    /// Starts a session; an error if the thread could not start.
    pub fn start(options: Options) -> io::Result<Self> {
        let (sender, updates) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new().name("calibre".into()).stack_size(STACK_SIZE).spawn(move || {
            let reported = sender.clone();
            if let Some(end) = run(options, flag, sender) {
                let _ = reported.send(Update::Ended(end));
            }
        })?;
        Ok(Self { updates, stop, thread: Some(thread), ended: false })
    }

    /// The next update, if one came. A session that went away without a word (a stopped
    /// one, or a panic) has ended with [`Error::Socket`].
    pub fn poll(&mut self) -> Option<Update> {
        if self.ended {
            return None;
        }
        let update = match self.updates.try_recv() {
            Ok(update) => update,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => Update::Ended(End::Failed(Error::Socket)),
        };
        self.ended = matches!(update, Update::Ended(_));
        Some(update)
    }

    /// Whether the last update has come.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Stops the session, waits for its thread, and gives the news of what it already did
    /// to the card that was not polled yet: books received and deleted. The rest of the news
    /// is about a session that is over.
    pub fn finish(mut self) -> Vec<Update> {
        self.halt();
        std::iter::from_fn(|| self.updates.try_recv().ok())
            .filter(|update| matches!(update, Update::Received { .. } | Update::Deleted { .. }))
            .collect()
    }

    /// Sets the stop flag and waits for the thread, at most [`JOIN_WAIT`]; a thread still
    /// held then (by a connection attempt or the card) is left to end on its own.
    fn halt(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let Some(thread) = self.thread.take() else { return };
        let deadline = Instant::now() + JOIN_WAIT;
        while !thread.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if thread.is_finished() {
            let _ = thread.join();
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.halt();
    }
}

/// The session of a [`Driver`].
#[derive(Default)]
enum Slot {
    #[default]
    Idle,
    Running(Link),
    /// The last session ended; none starts until the screen stops wanting one.
    Ended,
}

/// Keeps one session running while the screen wants it: the platform calls
/// [`Driver::step`] from its main loop.
#[derive(Default)]
pub struct Driver {
    slot: Slot,
    /// Books received and deleted by a stopped session, still to be told.
    pending: std::collections::VecDeque<Update>,
}

impl Driver {
    /// Starts a session when `wanted` and none runs, stops it when not `wanted`, and gives
    /// the next update. A session that ended is not started again until a call with `wanted`
    /// false: the screen asks for a new one by not wanting the old one first. The books a
    /// stopped session received or deleted are still told, before anything else.
    pub fn step(&mut self, wanted: bool, options: impl FnOnce() -> Options) -> Option<Update> {
        if !wanted {
            self.stop();
        }
        if let Some(update) = self.pending.pop_front() {
            return Some(update);
        }
        if !wanted {
            return None;
        }
        match &mut self.slot {
            Slot::Idle => match Link::start(options()) {
                Ok(link) => {
                    self.slot = Slot::Running(link);
                    None
                }
                Err(_) => {
                    self.slot = Slot::Ended;
                    Some(Update::Ended(End::Failed(Error::NoMem)))
                }
            },
            Slot::Running(link) => {
                let update = link.poll();
                if link.ended() {
                    self.slot = Slot::Ended;
                }
                update
            }
            Slot::Ended => None,
        }
    }

    /// Stops the session, if one runs, keeping what it did to the card for [`Driver::step`].
    pub fn stop(&mut self) {
        if let Slot::Running(link) = std::mem::take(&mut self.slot) {
            self.pending.extend(link.finish());
        }
    }

    /// Whether a session is running (started and not ended).
    pub fn running(&self) -> bool {
        matches!(self.slot, Slot::Running(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_paths_stay_on_the_card() {
        let card = Card::new("/sd");
        assert_eq!(card.resolve(b"/books/A/B.epub").unwrap(), PathBuf::from("/sd/books/A/B.epub"));
        assert_eq!(card.resolve(b"/B.epub").unwrap(), PathBuf::from("/sd/B.epub"));
        for hostile in [
            b"".as_slice(),
            b"/",
            b"books/x.epub",
            b"/books/../x.epub",
            b"/books/./x.epub",
            b"/books//x.epub",
            b"/.config/paperust/settings.txt",
            b"/books/a\\b.epub",
            b"/C:/x.epub",
            b"/books/\x01.epub",
            b"/books/\xff.epub",
        ] {
            assert!(card.resolve(hostile).is_err(), "{:?}", String::from_utf8_lossy(hostile));
        }
    }

    #[test]
    fn the_books_folder_is_joined_as_the_core_joins_it() {
        assert_eq!(books_dir("books"), "/books");
        assert_eq!(books_dir("/a/b/"), "/a/b");
        assert_eq!(books_dir(""), "");
        assert_eq!(books_dir("/"), "");
    }

    #[test]
    fn calibre_texts_lose_control_characters() {
        assert_eq!(shown(b"A\nB\x1b[2J\xff"), "AB[2J\u{fffd}");
    }

    #[test]
    fn options_keep_the_password_out_of_debug() {
        let options = Options::new("/sd", "books").with_password(b"zebra42");
        let shown = format!("{options:?} {options:#?}");
        assert!(!shown.contains("zebra42"), "{shown}");
    }

    #[test]
    fn the_device_offers_the_reader_formats() {
        let config = device_config();
        assert_eq!(config.extensions().len(), EXTENSIONS.len());
        assert_eq!(config.device_name(), DEVICE_NAME.as_bytes());
        assert_eq!(config.device_store_uuid().len(), 36);
    }
}
