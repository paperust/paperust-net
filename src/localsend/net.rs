//! The LocalSend receiver over real sockets (`std::net`), for the firmware and the simulator
//! alike: the port of the transport of `LocalsendApp.cpp`. Multicast announces
//! (`224.0.0.167:53317`, three at start and an answer to each sender's announce) and the plain
//! HTTP server of the v2 API on port 53317 (`"protocol":"http"`: the sender must have
//! encryption off, as in C++), one client at a time, on a thread of its own with a stop flag;
//! the main loop polls [`Link::poll`] for [`Update`]s and drops the [`Link`] to stop it, which
//! waits for the thread (at most [`JOIN_WAIT`]).
//!
//! Everything from the network is hostile. Lines are bounded (request line and headers 320
//! bytes, 32 headers), control bodies to 16 KiB, a connection to 120 s until its file body is
//! validated, any read to a 2.5 s stall; file names go through the core's sanitizer and then
//! [`crate::names::is_safe_web_path`] ([`Card`]); a file arrives in a temporary file and takes
//! its place in the receive folder only when complete; uploads are bound to the session, the
//! file token and the sender's address by the core.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::http::{
    ChunkDecoder, ChunkFeed, HeaderFeed, HeaderParser, MAX_TARGET_LEN, Route, match_route, parse_request_line,
    query_param, reason_phrase,
};
use super::json::{Prepare, parse_prepare};
use super::service::{IncomingFile, MAX_FILES, PrepareStatus, Service, make_collision_name};
use crate::card::{Card, FreeSpace};
use crate::worker::{self, Updates, Worker};

/// `LOCALSEND_PORT`: HTTP and multicast.
pub const PORT: u16 = 53317;
/// The multicast group of LocalSend discovery.
pub const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
/// The name senders show for the device (`DEVICE_ALIAS`).
pub const ALIAS: &str = "Paperust";
/// `RECEIVE_DIR`: where received files go, from the card's root.
pub const RECEIVE_DIR: &str = "/received";
/// The longest a stopped receiver runs on: every wait is cut into slices this long.
pub const STOP_CHECK: Duration = Duration::from_millis(100);
/// Dropping a [`Link`] waits this long for its thread.
pub const JOIN_WAIT: Duration = Duration::from_secs(2);
/// `JSON_BODY_CAP`: prepare-upload and register bodies.
const JSON_BODY_CAP: u64 = 16 * 1024;
/// `CLIENT_READ_TIMEOUT_MS`: a read that gets nothing for this long ends the connection.
const READ_STALL: Duration = Duration::from_millis(2500);
/// `CONNECTION_BUDGET_MS`: a connection gets this long, until its file body is validated.
const CONNECTION_BUDGET: Duration = Duration::from_secs(120);
/// A reply that cannot go out for this long ends the connection.
const WRITE_WAIT: Duration = Duration::from_secs(10);
/// After a stop, a reply gets only this long, so the thread ends well within [`JOIN_WAIT`].
const STOPPED_WRITE_WAIT: Duration = Duration::from_millis(500);
/// `ANNOUNCE_INTERVAL_MS` and `ANNOUNCE_COUNT`.
const ANNOUNCE_EVERY: Duration = Duration::from_secs(3);
const ANNOUNCE_COUNT: u8 = 3;
/// `REQUEST_LINE_CAP`: request and header lines, terminator included.
const LINE_CAP: usize = 320;
/// The method buffer (`method[8]`).
const METHOD_CAP: usize = 8;
/// The announce and info documents (`char body[384]`).
const DOCUMENT_CAP: usize = 384;
/// `resp[3 * 1024]`.
const PREPARE_RESPONSE_CAP: usize = 3 * 1024;
/// `relName[160]`, and the collision indexes tried (`index > 99`).
const NAME_CAP: usize = 160;
const MAX_COLLISION: i32 = 99;
/// The size of reads and of the chunk decoder's output.
const IO_CHUNK: usize = 4096;
/// The wait between two looks at the sockets while nothing happens.
const IDLE_TICK: Duration = Duration::from_millis(20);
/// Progress is reported at most this often.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);
/// The stack of the receiver thread; the JSON scanner nests at most ten deep.
const STACK_SIZE: usize = 24 * 1024;

/// What a receiver needs.
#[derive(Debug, Clone)]
pub struct Options {
    /// The mount point of the card.
    pub card: PathBuf,
    /// The receive folder from the card's root ([`RECEIVE_DIR`]).
    pub folder: String,
    pub alias: String,
    /// Identifies the device to senders across sessions (C++: from the MAC address).
    pub fingerprint: String,
    /// The HTTP server's address.
    pub listen: SocketAddrV4,
    /// The discovery socket's address.
    pub discovery: SocketAddrV4,
    /// Where announces go.
    pub announce_to: SocketAddrV4,
    /// The interface on which the discovery socket joins [`MULTICAST_GROUP`]; `None` joins
    /// nothing (tests on loopback).
    pub group_interface: Option<Ipv4Addr>,
    /// A clock in milliseconds for the session's expiry, instead of the thread's own (tests).
    pub clock: Option<Arc<AtomicU32>>,
    /// Measures the card's free space: files that would leave less than
    /// [`crate::card::FREE_RESERVE`] are refused. `None` sets no limit.
    pub free_space: Option<FreeSpace>,
}

impl Options {
    /// The C++ receiver on `interface`, the device's address: port 53317, announces to the
    /// group, [`RECEIVE_DIR`], [`ALIAS`], and a random fingerprint.
    pub fn new(card: impl Into<PathBuf>, interface: Ipv4Addr) -> Self {
        let fingerprint = format!("{:08x}{:08x}", crate::random_word(), crate::random_word());
        Self {
            card: card.into(),
            folder: RECEIVE_DIR.to_string(),
            alias: ALIAS.to_string(),
            fingerprint,
            listen: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT),
            discovery: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT),
            announce_to: SocketAddrV4::new(MULTICAST_GROUP, PORT),
            group_interface: Some(interface),
            clock: None,
            free_space: None,
        }
    }
}

/// What the receiver reports to the main loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// Listening and announced.
    Ready,
    /// Bytes of the file `name` received so far (at most once a second, and at the start).
    Receiving { name: String, received: u64, total: u64 },
    /// The file `name` was stored at `path`, from the card's root (`/received/a.epub`).
    Received { path: String, name: String },
    /// The file being received did not arrive whole (a broken connection, a stop, the card).
    Dropped,
    /// The receiver could not start (the port or the multicast group); the last update.
    Failed,
}

/// A text for the screen: lossy UTF-8 without control characters.
fn shown(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).chars().filter(|c| !c.is_control()).collect()
}

/// A client connection: reads through a buffer, each wait sliced so the stop flag is seen.
struct Client<'a> {
    stream: TcpStream,
    stop: &'a AtomicBool,
    buf: Vec<u8>,
    start: usize,
    end: usize,
    started: Instant,
    /// The connection budget applies (until a file body is validated).
    budgeted: bool,
}

impl Client<'_> {
    /// Reads more into the buffer: false at the end of the stream, on an error, a stall, the
    /// budget, or a stop.
    fn fill(&mut self) -> bool {
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        if self.end >= self.buf.len() {
            return false;
        }
        let stall = Instant::now() + READ_STALL;
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return false;
            }
            if self.budgeted && self.started.elapsed() >= CONNECTION_BUDGET {
                return false;
            }
            let left = stall.saturating_duration_since(Instant::now());
            if self.stream.set_read_timeout(Some(left.clamp(Duration::from_millis(1), STOP_CHECK))).is_err() {
                return false;
            }
            let Some(room) = self.buf.get_mut(self.end..) else { return false };
            match self.stream.read(room) {
                Ok(0) => return false,
                Ok(n) => {
                    self.end += n.min(room.len());
                    return true;
                }
                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    if Instant::now() >= stall {
                        return false;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
    }

    fn pending(&self) -> &[u8] {
        self.buf.get(self.start..self.end).unwrap_or_default()
    }

    /// One line without its CRLF; `None` past `cap - 1` bytes (`readLine`).
    fn line(&mut self, cap: usize) -> Option<Vec<u8>> {
        let mut scanned = 0;
        loop {
            if let Some(at) = self.pending().iter().skip(scanned).position(|byte| *byte == b'\n') {
                let at = scanned + at;
                let mut line = self.pending().get(..at)?.to_vec();
                self.start += at + 1;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return (line.len() + 1 < cap).then_some(line);
            }
            scanned = self.pending().len();
            if scanned + 1 >= cap || !self.fill() {
                return None;
            }
        }
    }

    /// Exactly `len` bytes of body, handed to `sink` piece by piece; false when they do not
    /// all come or `sink` refuses one.
    fn body(&mut self, len: u64, mut sink: impl FnMut(&[u8]) -> bool) -> bool {
        let mut left = len;
        while left > 0 {
            if self.pending().is_empty() && !self.fill() {
                return false;
            }
            let take = self.pending().len().min(usize::try_from(left).unwrap_or(usize::MAX));
            let Some(piece) = self.buf.get(self.start..self.start + take) else { return false };
            if !sink(piece) {
                return false;
            }
            self.start += take;
            left -= take as u64;
        }
        true
    }

    /// A chunked body of exactly `expected` decoded bytes, handed to `sink`.
    fn chunked(&mut self, expected: u64, mut sink: impl FnMut(&[u8]) -> bool) -> bool {
        let mut decoder = ChunkDecoder::new(expected);
        let mut out = vec![0u8; IO_CHUNK];
        loop {
            if self.pending().is_empty() && !self.fill() {
                return false;
            }
            let step = decoder.feed(self.buf.get(self.start..self.end).unwrap_or_default(), &mut out);
            self.start += step.used;
            if step.produced > 0 && !sink(out.get(..step.produced).unwrap_or_default()) {
                return false;
            }
            match step.status {
                ChunkFeed::Complete => return true,
                ChunkFeed::Invalid => return false,
                // Nothing taken: the input holds less than the decoder needs.
                ChunkFeed::NeedInput if step.used == 0 && step.produced == 0 => {
                    if !self.fill() {
                        return false;
                    }
                }
                ChunkFeed::NeedInput => {}
            }
        }
    }

    /// Writes `data` in waits of [`STOP_CHECK`]: [`WRITE_WAIT`] in all, or
    /// [`STOPPED_WRITE_WAIT`] from a stop on.
    fn write_all(&mut self, mut data: &[u8]) -> bool {
        let mut deadline = Instant::now() + WRITE_WAIT;
        let mut stopped = false;
        while !data.is_empty() {
            if !stopped && self.stop.load(Ordering::Relaxed) {
                stopped = true;
                deadline = deadline.min(Instant::now() + STOPPED_WRITE_WAIT);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            if self.stream.set_write_timeout(Some(left.min(STOP_CHECK))).is_err() {
                return false;
            }
            match self.stream.write(data) {
                Ok(0) => return false,
                Ok(n) => data = data.get(n..).unwrap_or_default(),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return false,
            }
        }
        true
    }

    /// `sendEmpty`.
    fn empty(&mut self, code: u16) {
        let head = format!("HTTP/1.1 {code} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", reason_phrase(code));
        self.write_all(head.as_bytes());
    }

    /// `sendJson`.
    fn json(&mut self, code: u16, body: &[u8]) {
        let head = format!(
            "HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reason_phrase(code),
            body.len()
        );
        if self.write_all(head.as_bytes()) {
            self.write_all(body);
        }
    }
}

/// The receiver on its thread.
struct Server {
    options: Options,
    service: Service<fn() -> u32>,
    card: Card,
    stop: Arc<AtomicBool>,
    updates: Updates<Update>,
    started: Instant,
}

impl Server {
    fn now_ms(&self) -> u32 {
        match &self.options.clock {
            Some(clock) => clock.load(Ordering::Relaxed),
            None => self.started.elapsed().as_millis() as u32,
        }
    }

    /// News for the main loop; progress is dropped while the queue is full, the rest waits.
    fn send(&self, update: Update) {
        match update {
            Update::Receiving { .. } => self.updates.offer(update),
            update => self.updates.send(update),
        }
    }

    /// `sendAnnounce`.
    fn announce(&self, udp: &UdpSocket, announce: bool) {
        if let Some(body) = self.service.build_announce(announce, DOCUMENT_CAP) {
            let _ = udp.send_to(&body, self.options.announce_to);
        }
    }

    /// `pollDiscovery`: answers a sender's announce with our own, not our own echo.
    fn poll_discovery(&self, udp: &UdpSocket) {
        let mut packet = [0u8; DOCUMENT_CAP - 1];
        // A few datagrams a pass at most, so a flood cannot hold the server.
        for _ in 0..4 {
            let Ok((len, _)) = udp.recv_from(&mut packet) else { return };
            let packet = packet.get(..len).unwrap_or_default();
            let has = |needle: &[u8]| packet.windows(needle.len()).any(|window| window == needle);
            if has(b"\"announce\":true") && !has(self.options.fingerprint.as_bytes()) {
                self.announce(udp, false);
            }
        }
    }

    fn run(mut self, listener: TcpListener, udp: UdpSocket) {
        self.announce(&udp, true);
        let mut announces_left = ANNOUNCE_COUNT - 1;
        let mut last_announce = Instant::now();
        self.send(Update::Ready);
        while !self.stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, SocketAddr::V4(peer))) => {
                    let started = Instant::now();
                    let stop = Arc::clone(&self.stop);
                    let mut client = Client {
                        stream,
                        stop: &stop,
                        buf: vec![0u8; IO_CHUNK],
                        start: 0,
                        end: 0,
                        started,
                        budgeted: true,
                    };
                    let _ = client.stream.set_nonblocking(false);
                    let _ = client.stream.set_nodelay(true);
                    self.serve(&mut client, &peer.ip().to_string());
                    let _ = client.stream.shutdown(std::net::Shutdown::Both);
                    // The next sender may be waiting in the backlog: no idle wait.
                    continue;
                }
                // The server listens on IPv4 only.
                Ok(_) => {}
                Err(_) => {}
            }
            self.poll_discovery(&udp);
            if announces_left > 0 && last_announce.elapsed() >= ANNOUNCE_EVERY {
                self.announce(&udp, true);
                announces_left -= 1;
                last_announce = Instant::now();
            }
            std::thread::sleep(IDLE_TICK);
        }
    }

    /// `serveClient`.
    fn serve(&mut self, client: &mut Client<'_>, client_ip: &str) {
        let Some(line) = client.line(LINE_CAP) else { return };
        let Some(request) = parse_request_line(&line, METHOD_CAP, MAX_TARGET_LEN + 1) else { return };
        let mut headers = HeaderParser::new();
        loop {
            let Some(line) = client.line(LINE_CAP) else { return };
            match headers.feed(&line) {
                HeaderFeed::Done => break,
                HeaderFeed::More => {}
                HeaderFeed::Overflow => return client.empty(400),
            }
        }
        if headers.invalid {
            return client.empty(400);
        }
        let route = match_route(&request.method, &request.target);
        if headers.chunked && route != Route::Upload {
            return client.empty(400);
        }
        match route {
            Route::Register => {
                if headers.content_length > JSON_BODY_CAP {
                    return client.empty(400);
                }
                if !client.body(headers.content_length, |_| true) {
                    return;
                }
                self.info(client);
            }
            Route::PrepareUpload => self.prepare(client, headers.content_length, client_ip),
            Route::Upload => self.upload(client, &request.target, &headers, client_ip),
            Route::Cancel => {
                if let Some(session) = query_param(&request.target, b"sessionId", 17) {
                    self.service.cancel(&session, client_ip);
                }
                client.empty(200);
            }
            Route::Info => self.info(client),
            Route::Unknown => client.empty(404),
        }
    }

    fn info(&self, client: &mut Client<'_>) {
        match self.service.build_info(DOCUMENT_CAP) {
            Some(info) => client.json(200, &info),
            None => client.empty(500),
        }
    }

    /// `handlePrepareUpload`.
    fn prepare(&mut self, client: &mut Client<'_>, length: u64, client_ip: &str) {
        if length == 0 || length > JSON_BODY_CAP {
            return client.empty(400);
        }
        let mut body = Vec::new();
        if !client.body(length, |piece| {
            body.extend_from_slice(piece);
            true
        }) {
            return;
        }
        let offers = match parse_prepare(&body, MAX_FILES) {
            Prepare::Invalid => return client.empty(400),
            Prepare::Files(offers) if offers.is_empty() => return client.empty(204),
            Prepare::Files(offers) => offers,
        };
        // Files the card has no room for are left out, as the core leaves out those over its
        // limit; none left is refused the same way.
        let offered = offers.len();
        let offers: Vec<_> = offers.into_iter().filter(|offer| self.card.fits(offer.size)).collect();
        if offers.is_empty() && offered > 0 {
            return client.empty(400);
        }
        let files: Vec<IncomingFile<'_>> = offers
            .iter()
            .map(|offer| IncomingFile { id: &offer.id, file_name: &offer.file_name, size: offer.size })
            .collect();
        let now = self.now_ms();
        match self.service.prepare_upload(&files, now, client_ip) {
            PrepareStatus::NoFiles => client.empty(204),
            PrepareStatus::Invalid => client.empty(400),
            PrepareStatus::Busy => client.empty(409),
            PrepareStatus::Ok => match self.service.build_prepare_response(PREPARE_RESPONSE_CAP) {
                Some(response) => client.json(200, &response),
                None => {
                    self.service.end_session();
                    client.empty(500);
                }
            },
        }
    }

    /// The free name in the receive folder for `name`: `name`, `name (1)`, … (`index > 99`
    /// gives up), as a card path and as shown.
    fn free_path(&self, name: &[u8]) -> Option<(String, String)> {
        let folder = self.options.folder.trim_end_matches('/');
        for index in 0..=MAX_COLLISION {
            let candidate = make_collision_name(name, NAME_CAP, index)?;
            let candidate = String::from_utf8(candidate).ok()?;
            let path = format!("{folder}/{candidate}");
            if !self.card.resolve(path.as_bytes()).ok()?.exists() {
                return Some((path, candidate));
            }
        }
        None
    }

    /// `handleUpload`.
    fn upload(&mut self, client: &mut Client<'_>, target: &[u8], headers: &HeaderParser, client_ip: &str) {
        let params = (
            query_param(target, b"sessionId", 17),
            query_param(target, b"fileId", 65),
            query_param(target, b"token", 17),
        );
        let (Some(session), Some(file_id), Some(token)) = params else { return client.empty(400) };
        let now = self.now_ms();
        let Some(entry) = self.service.validate_upload(&session, &file_id, &token, now, client_ip) else {
            return client.empty(403);
        };
        let (id, name, size) = (entry.id.clone(), entry.file_name.clone(), entry.size);
        if !headers.chunked && headers.content_length != size {
            return client.empty(400);
        }
        // The room may have gone since the prepare.
        if !self.card.fits(size) {
            return client.empty(500);
        }
        // A validated file body has no overall budget, only the stall limit and a stop.
        client.budgeted = false;

        let Some((path, shown_name)) = self.free_path(&name) else { return client.empty(500) };
        let Ok(file) = self.card.resolve(path.as_bytes()) else { return client.empty(500) };
        let folder_made = file.parent().is_some_and(|folder| std::fs::create_dir_all(folder).is_ok());
        let incoming = if folder_made { self.card.incoming(path.as_bytes(), "localsend").ok() } else { None };
        let Some(mut incoming) = incoming else { return client.empty(500) };

        let shown_name = shown(shown_name.as_bytes());
        self.send(Update::Receiving { name: shown_name.clone(), received: 0, total: size });
        let mut written = 0u64;
        let mut last_progress = Instant::now();
        let updates = &self.updates;
        let mut sink = |piece: &[u8]| {
            if incoming.write_all(piece).is_err() {
                return false;
            }
            written += piece.len() as u64;
            if last_progress.elapsed() >= PROGRESS_EVERY {
                last_progress = Instant::now();
                updates.offer(Update::Receiving { name: shown_name.clone(), received: written, total: size });
            }
            true
        };
        let read = if headers.chunked { client.chunked(size, &mut sink) } else { client.body(size, &mut sink) };
        // A partial file is not a received file: drop it before telling the reader, so the
        // temporary file is gone by the time `Dropped` arrives.
        let kept = if read && written == size {
            incoming.commit().is_ok()
        } else {
            drop(incoming);
            false
        };
        if !kept {
            self.send(Update::Dropped);
            return client.empty(500);
        }
        let now = self.now_ms();
        self.service.mark_received(&id, now);
        self.send(Update::Received { path, name: shown_name });
        client.empty(200);
    }
}

/// A receiver running on its own thread. Dropping it stops the receiver and waits for the
/// thread (at most [`JOIN_WAIT`]).
pub struct Link {
    updates: Receiver<Update>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    port: u16,
    discovery_port: u16,
    ended: bool,
}

impl Link {
    /// Opens the sockets (an error if the port or the group cannot be had) and starts the
    /// receiver.
    pub fn start(options: Options) -> io::Result<Self> {
        let listener = TcpListener::bind(options.listen)?;
        listener.set_nonblocking(true)?;
        let udp = UdpSocket::bind(options.discovery)?;
        udp.set_nonblocking(true)?;
        if let Some(interface) = options.group_interface {
            udp.join_multicast_v4(&MULTICAST_GROUP, &interface)?;
        }
        let port = listener.local_addr()?.port();
        let discovery_port = udp.local_addr()?.port();
        let rng: fn() -> u32 = crate::random_word;
        let service = Service::new(&options.alias, &options.fingerprint, port, rng);
        let stop = Arc::new(AtomicBool::new(false));
        let (sender, updates) = worker::queue(&stop);
        let receiver = Server {
            card: Card::new(&options.card).with_free_space(options.free_space.clone()),
            options,
            service,
            stop: Arc::clone(&stop),
            updates: sender,
            started: Instant::now(),
        };
        let thread = std::thread::Builder::new().name("localsend".into()).stack_size(STACK_SIZE).spawn({
            let worker = Worker::enter();
            move || {
                let _worker = worker;
                receiver.run(listener, udp);
            }
        })?;
        Ok(Self { updates, stop, thread: Some(thread), port, discovery_port, ended: false })
    }

    /// The port of the HTTP server.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The port of the discovery socket.
    pub fn discovery_port(&self) -> u16 {
        self.discovery_port
    }

    /// The next update, if one came. A receiver that went away without a word has failed.
    pub fn poll(&mut self) -> Option<Update> {
        if self.ended {
            return None;
        }
        let update = match self.updates.try_recv() {
            Ok(update) => update,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => Update::Failed,
        };
        self.ended = update == Update::Failed;
        Some(update)
    }

    /// Whether the last update has come.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Stops the receiver, waits for its thread, and gives the files it stored that were not
    /// polled yet; the rest of the news is about a receiver that is gone.
    pub fn finish(mut self) -> Vec<Update> {
        self.halt().into_iter().filter(|update| matches!(update, Update::Received { .. })).collect()
    }

    /// Sets the stop flag and waits for the thread, at most [`JOIN_WAIT`], taking what it
    /// queued meanwhile; a thread still held then (by a write to the card) is left to end on
    /// its own ([`crate::workers_running`]).
    fn halt(&mut self) -> Vec<Update> {
        worker::stop_and_drain(&self.stop, self.thread.take(), &self.updates, JOIN_WAIT)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.halt();
    }
}

/// The receiver of a [`Driver`].
#[derive(Default)]
enum Slot {
    #[default]
    Idle,
    Running(Link),
    /// The receiver failed; none starts until the screen stops wanting one.
    Ended,
}

/// Keeps one receiver running while the screen wants it: the platform calls
/// [`Driver::step`] from its main loop.
#[derive(Default)]
pub struct Driver {
    slot: Slot,
    /// Files stored by a stopped receiver, still to be told.
    pending: std::collections::VecDeque<Update>,
}

impl Driver {
    /// Starts a receiver when `wanted` and none runs, stops it when not `wanted`, and gives
    /// the next update; a failed start is [`Update::Failed`]. A receiver that failed is not
    /// started again until a call with `wanted` false. Files a stopped receiver stored are
    /// still told, before anything else.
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
                    Some(Update::Failed)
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

    /// Stops the receiver, if one runs, keeping the files it stored for [`Driver::step`].
    pub fn stop(&mut self) {
        if let Slot::Running(link) = std::mem::take(&mut self.slot) {
            self.pending.extend(link.finish());
        }
    }

    /// Whether a receiver is running.
    pub fn running(&self) -> bool {
        matches!(self.slot, Slot::Running(_))
    }
}
