//! The LocalSend receiver over real sockets (`std::net`), for the firmware and the simulator
//! alike: the port of the transport of `LocalsendApp.cpp`. Multicast announces
//! (`224.0.0.167:53317`, three at start and an answer to each sender's announce) and the
//! server of the v2 API on port 53317, one client at a time, on a thread of its own with a stop
//! flag;
//! the main loop polls [`Link::poll`] for [`Update`]s and drops the [`Link`] to stop it, which
//! waits for the thread (at most [`JOIN_WAIT`]).
//!
//! The protocol is the one the announce names, whatever the sender's own setting: plain HTTP as
//! in C++, or HTTPS when the platform gives the receiver its TLS ([`Options::tls`]). The port
//! then takes both, told apart by the first byte: a sender that knows no announce tries its own.
//!
//! Everything from the network is hostile. The head has the HTTP core's limits
//! ([`crate::http_core::MAX_HEAD`], [`crate::http_core::MAX_HEADERS`]), the target at most
//! [`MAX_TARGET_LEN`], control bodies 16 KiB, a connection 120 s until its file body is
//! validated, any read the core's stall ([`crate::http_core::STALL`]); file names go through the
//! core's sanitizer and then
//! [`crate::names::is_safe_web_path`] ([`Card`]); a file arrives in a temporary file and takes
//! its place in the receive folder only when complete; uploads are bound to the session, the
//! file token and the sender's address by the core.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::http::{MAX_TARGET_LEN, Route, match_route, query_param};
use super::json::{Prepare, parse_prepare};
use super::service::{IncomingFile, MAX_FILES, PrepareStatus, Service, make_collision_name};
use crate::card::{Card, FreeSpace};
use crate::http_core::{Body, Conn, Framing, Socket, Transport, reason};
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
pub const STOP_CHECK: Duration = crate::http_core::STOP_CHECK;
/// Dropping a [`Link`] waits this long for its thread.
pub const JOIN_WAIT: Duration = Duration::from_secs(2);
/// `JSON_BODY_CAP`: prepare-upload and register bodies.
const JSON_BODY_CAP: u64 = 16 * 1024;
/// `CONNECTION_BUDGET_MS`: a connection gets this long, until its file body is validated.
const CONNECTION_BUDGET: Duration = Duration::from_secs(120);
/// A reply that cannot go out for this long ends the connection.
const WRITE_WAIT: Duration = Duration::from_secs(10);
/// After a stop, a reply gets only this long, so the thread ends well within [`JOIN_WAIT`].
const STOPPED_WRITE_WAIT: Duration = Duration::from_millis(500);
/// `ANNOUNCE_INTERVAL_MS` and `ANNOUNCE_COUNT`.
const ANNOUNCE_EVERY: Duration = Duration::from_secs(3);
const ANNOUNCE_COUNT: u8 = 3;
/// The announce and info documents (`char body[384]`).
const DOCUMENT_CAP: usize = 384;
/// `resp[3 * 1024]`.
const PREPARE_RESPONSE_CAP: usize = 3 * 1024;
/// `relName[160]`, and the collision indexes tried (`index > 99`).
const NAME_CAP: usize = 160;
const MAX_COLLISION: i32 = 99;
/// The wait between two looks at the sockets while nothing happens.
const IDLE_TICK: Duration = Duration::from_millis(20);
/// Progress is reported at most this often.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);
/// The first bytes of a connection must come within this.
const FIRST_BYTE_WAIT: Duration = Duration::from_secs(5);
/// The first byte of a TLS connection: the type of a handshake record.
const TLS_HANDSHAKE: u8 = 0x16;
/// The stack of the receiver thread, the handshake of [`Tls`] included; the JSON scanner nests
/// at most ten deep.
const STACK_SIZE: usize = 24 * 1024;

/// The TLS of the receiver, which the platform brings.
pub trait Tls: Send + Sync {
    /// The SHA-256 of the server's certificate (DER) in upper-case hex: the device's fingerprint,
    /// which senders hold the certificate against.
    fn fingerprint(&self) -> String;

    /// Does the handshake on `stream` as the server, on the receiver's thread. The handshake is
    /// bounded, and every wait, of the connection too, ends when `stop` is set.
    fn accept(&self, stream: TcpStream, stop: &Arc<AtomicBool>) -> io::Result<Box<dyn Transport>>;
}

/// What a receiver needs.
#[derive(Clone)]
pub struct Options {
    /// The mount point of the card.
    pub card: PathBuf,
    /// The receive folder from the card's root ([`RECEIVE_DIR`]).
    pub folder: String,
    pub alias: String,
    /// Identifies the device to senders across sessions (C++: from the MAC address); with
    /// [`Options::tls`] its fingerprint does instead.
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
    /// Announces HTTPS and takes it, beside plain HTTP. `None` takes HTTP only.
    pub tls: Option<Arc<dyn Tls>>,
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
            tls: None,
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

/// A client connection: the HTTP core's, over a transport that sees the stop flag.
type Client<'a> = Conn<Box<dyn Transport + 'a>>;

/// `sendEmpty`.
fn empty(client: &mut Client<'_>, code: u16) {
    let head = format!("HTTP/1.1 {code} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", reason(code));
    let _ = client.write_all(head.as_bytes());
}

/// `sendJson`.
fn json(client: &mut Client<'_>, code: u16, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reason(code),
        body.len()
    );
    if client.write_all(head.as_bytes()).is_ok() {
        let _ = client.write_all(body);
    }
}

/// Hands the whole `body` to `sink` piece by piece; false when it does not all come, its
/// framing fails or `sink` refuses a piece.
fn stream_body(body: &mut Body<'_, Box<dyn Transport + '_>>, mut sink: impl FnMut(&[u8]) -> bool) -> bool {
    loop {
        match body.fill_buf() {
            Ok([]) => return body.is_done(),
            Ok(piece) => {
                if !sink(piece) {
                    return false;
                }
                let count = piece.len();
                body.consume(count);
            }
            Err(_) => return false,
        }
    }
}

/// The plain connection, shut down both ways when the client is done with.
struct Plain(Socket<'static>);

impl Transport for Plain {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        self.0.read_within(buf, wait)
    }

    fn write_within(&mut self, data: &[u8], wait: Duration) -> io::Result<()> {
        self.0.write_within(data, wait)
    }

    fn is_stopped(&self) -> bool {
        self.0.is_stopped()
    }
}

impl Drop for Plain {
    fn drop(&mut self) {
        let _ = self.0.stream().shutdown(std::net::Shutdown::Both);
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
                    let _ = stream.set_nodelay(true);
                    if let Some(transport) = self.transport(stream) {
                        let mut client =
                            Conn::new(transport).with_budget(CONNECTION_BUDGET, 0).with_write_wait(WRITE_WAIT);
                        self.serve(&mut client, &peer.ip().to_string());
                    }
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

    /// The connection a client opened: over TLS if it starts so and the receiver has it. `None`
    /// when nothing comes or the handshake fails.
    fn transport(&self, stream: TcpStream) -> Option<Box<dyn Transport>> {
        if let Some(tls) = &self.options.tls
            && self.first_byte(&stream)? == TLS_HANDSHAKE
        {
            return tls.accept(stream, &self.stop).ok();
        }
        let socket = Socket::new(stream).with_stop(Arc::clone(&self.stop)).with_stop_grace(STOPPED_WRITE_WAIT);
        Some(Box::new(Plain(socket)))
    }

    /// The first byte of `stream`, left there; `None` when none comes in time.
    fn first_byte(&self, stream: &TcpStream) -> Option<u8> {
        let deadline = Instant::now() + FIRST_BYTE_WAIT;
        let mut byte = [0u8];
        stream.set_nonblocking(false).ok()?;
        stream.set_read_timeout(Some(STOP_CHECK)).ok()?;
        while !self.stop.load(Ordering::Relaxed) && Instant::now() < deadline {
            match stream.peek(&mut byte) {
                Ok(0) => return None,
                Ok(_) => return Some(byte[0]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return None,
            }
        }
        None
    }

    /// `serveClient`.
    fn serve(&mut self, client: &mut Client<'_>, client_ip: &str) {
        let head = match client.read_head() {
            Ok(head) => head,
            Err(error) => {
                if let Some(status) = error.status() {
                    empty(client, status);
                }
                return;
            }
        };
        if head.target.len() > MAX_TARGET_LEN {
            return empty(client, 414);
        }
        let route = match_route(head.method, head.target);
        let (target, framing) = (head.target.to_vec(), head.framing);
        let length = match framing {
            Framing::Length(length) => length,
            Framing::None | Framing::Chunked => 0,
        };
        if framing == Framing::Chunked && route != Route::Upload {
            return empty(client, 400);
        }
        match route {
            Route::Register => {
                if length > JSON_BODY_CAP {
                    return empty(client, 400);
                }
                if !stream_body(&mut Body::new(client, framing, JSON_BODY_CAP), |_| true) {
                    return;
                }
                self.info(client);
            }
            Route::PrepareUpload => self.prepare(client, framing, length, client_ip),
            Route::Upload => self.upload(client, &target, framing, client_ip),
            Route::Cancel => {
                if let Some(session) = query_param(&target, b"sessionId", 17) {
                    self.service.cancel(&session, client_ip);
                }
                empty(client, 200);
            }
            Route::Info => self.info(client),
            Route::Unknown => empty(client, 404),
        }
    }

    fn info(&self, client: &mut Client<'_>) {
        match self.service.build_info(DOCUMENT_CAP) {
            Some(info) => json(client, 200, &info),
            None => empty(client, 500),
        }
    }

    /// `handlePrepareUpload`.
    fn prepare(&mut self, client: &mut Client<'_>, framing: Framing, length: u64, client_ip: &str) {
        if length == 0 || length > JSON_BODY_CAP {
            return empty(client, 400);
        }
        let mut body = Vec::new();
        if !stream_body(&mut Body::new(client, framing, JSON_BODY_CAP), |piece| {
            body.extend_from_slice(piece);
            true
        }) {
            return;
        }
        let offers = match parse_prepare(&body, MAX_FILES) {
            Prepare::Invalid => return empty(client, 400),
            Prepare::Files(offers) if offers.is_empty() => return empty(client, 204),
            Prepare::Files(offers) => offers,
        };
        // Files the card has no room for are left out, as the core leaves out those over its
        // limit; none left is refused the same way.
        let offered = offers.len();
        let offers: Vec<_> = offers.into_iter().filter(|offer| self.card.fits(offer.size)).collect();
        if offers.is_empty() && offered > 0 {
            return empty(client, 400);
        }
        let files: Vec<IncomingFile<'_>> = offers
            .iter()
            .map(|offer| IncomingFile { id: &offer.id, file_name: &offer.file_name, size: offer.size })
            .collect();
        let now = self.now_ms();
        match self.service.prepare_upload(&files, now, client_ip) {
            PrepareStatus::NoFiles => empty(client, 204),
            PrepareStatus::Invalid => empty(client, 400),
            PrepareStatus::Busy => empty(client, 409),
            PrepareStatus::Ok => match self.service.build_prepare_response(PREPARE_RESPONSE_CAP) {
                Some(response) => json(client, 200, &response),
                None => {
                    self.service.end_session();
                    empty(client, 500);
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
    fn upload(&mut self, client: &mut Client<'_>, target: &[u8], framing: Framing, client_ip: &str) {
        let params = (
            query_param(target, b"sessionId", 17),
            query_param(target, b"fileId", 65),
            query_param(target, b"token", 17),
        );
        let (Some(session), Some(file_id), Some(token)) = params else { return empty(client, 400) };
        let now = self.now_ms();
        let Some(entry) = self.service.validate_upload(&session, &file_id, &token, now, client_ip) else {
            return empty(client, 403);
        };
        let (id, name, size) = (entry.id.clone(), entry.file_name.clone(), entry.size);
        let length_ok = match framing {
            Framing::Chunked => true,
            Framing::Length(length) => length == size,
            Framing::None => size == 0,
        };
        if !length_ok {
            return empty(client, 400);
        }
        // The room may have gone since the prepare.
        if !self.card.fits(size) {
            return empty(client, 500);
        }
        // A validated file body has no overall budget, only the stall limit and a stop.
        client.clear_budget();

        let Some((path, shown_name)) = self.free_path(&name) else { return empty(client, 500) };
        let Ok(file) = self.card.resolve(path.as_bytes()) else { return empty(client, 500) };
        let folder_made = file.parent().is_some_and(|folder| std::fs::create_dir_all(folder).is_ok());
        let incoming = if folder_made { self.card.incoming(path.as_bytes(), "localsend").ok() } else { None };
        let Some(mut incoming) = incoming else { return empty(client, 500) };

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
        let read = stream_body(&mut Body::exact(client, framing, size), &mut sink);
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
            return empty(client, 500);
        }
        let now = self.now_ms();
        self.service.mark_received(&id, now);
        self.send(Update::Received { path, name: shown_name });
        empty(client, 200);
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
    pub fn start(mut options: Options) -> io::Result<Self> {
        if let Some(tls) = &options.tls {
            options.fingerprint = tls.fingerprint();
        }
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
        let service = if options.tls.is_some() { service.with_https() } else { service };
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
