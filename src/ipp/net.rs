//! The IPP printer over real sockets (`std::net`), for the firmware and the simulator alike:
//! the port of the transport of `PrinterApp.cpp`. An IPP server on port 631, one client at a
//! time, and its DNS-SD advertisement (`_ipp._tcp` with the `_universal` subtype, which
//! AirPrint clients need to print without a driver) by the responder of [`crate::mdns`], on a
//! thread of its own with a stop flag; the main loop polls [`Link::poll`] for [`Update`]s and
//! drops the [`Link`] to stop it, which waits for the thread (at most [`JOIN_WAIT`]).
//!
//! Every page of a job (up to [`MAX_PAGES`]) is scaled to the screen, dithered to one bit, and
//! stored as a 1-bit BMP `print-NNNNNN.bmp` in the printouts folder: written to a closed
//! temporary file when the page is complete, and renamed to the next free name when the
//! service accepts the whole job.
//!
//! Everything from the network is hostile. The core bounds lines, headers, bodies and pages;
//! the socket here bounds time: a read gets nothing for 2.5 s, or the connection reaches 120 s
//! (the core checks its own 120 s only between requests), and the connection ends.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::http::HttpConnection;
use super::scaler::ScaledPageSink;
use super::service::{Service, ServiceConfig};
use super::transport::Transport;
use crate::card::{Card, FreeSpace, Staged};
use crate::mdns::{self, Advertiser, Responder, ServiceInfo};
use crate::worker::{self, Updates, Worker};

/// `IPP_PORT`.
pub const PORT: u16 = 631;
/// The name clients show for the printer (`PRINTER_NAME`).
pub const NAME: &str = "Paperust";
/// The mDNS host name, `paperust.local` (`MDNS_HOSTNAME`).
pub const HOST: &str = "paperust";
/// `QUEUE_DIR`: where printouts go, from the card's root.
pub const FOLDER: &str = "/printouts";
/// The longest a stopped printer runs on: every wait is cut into slices this long.
pub const STOP_CHECK: Duration = Duration::from_millis(100);
/// Dropping a [`Link`] waits this long for its thread.
pub const JOIN_WAIT: Duration = Duration::from_secs(2);
/// `CLIENT_READ_TIMEOUT_MS`.
const READ_STALL: Duration = Duration::from_millis(2500);
/// `CONNECTION_BUDGET_MS`.
const CONNECTION_BUDGET: Duration = Duration::from_secs(120);
/// A response that cannot go out for this long ends the connection.
const WRITE_WAIT: Duration = Duration::from_secs(10);
/// The wait between two looks at the sockets while nothing happens.
const IDLE_TICK: Duration = Duration::from_millis(20);
/// The second announcement follows the first after this long (RFC 6762, 8.3).
const ANNOUNCE_AGAIN: Duration = Duration::from_secs(1);
/// Names tried for a printout (`allocatePrintName(..., 64, ...)`).
const NAME_ATTEMPTS: u32 = 64;
/// Pages printed of one job; the rest are drained unprinted. A bound on the files one job
/// leaves on the card, equal to the printouts the reader's printer screen pages through, so a
/// whole job can be looked at.
pub const MAX_PAGES: u32 = 64;
/// Entries of the printouts folder read for the next sequence number.
const MAX_SCANNED: usize = 4096;
/// The stack of the printer thread; the core's buffers are on the heap.
const STACK_SIZE: usize = 24 * 1024;
/// The largest page row, in bytes, a printout may have (`rowPadded > 128`): 1024 pixels.
const MAX_BMP_ROW: usize = 128;

/// The DNS-SD TXT record of the C++ printer, after `UUID`'s place is filled.
fn txt(uuid: &str) -> Vec<String> {
    vec![
        "txtvers=1".into(),
        "qtotal=1".into(),
        "rp=ipp/print".into(),
        format!("ty={NAME}"),
        format!("adminurl=http://{HOST}.local:{PORT}/"),
        "pdl=image/urf,image/pwg-raster".into(),
        "URF=V1.4,W8,SRGB24,CP1,RS300,DM1".into(),
        "Color=F".into(),
        "Duplex=F".into(),
        format!("UUID={uuid}"),
    ]
}

/// The printer's uuid from six bytes of the device (its MAC address), as C++ forms it.
pub fn uuid_from(bytes: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = bytes;
    format!("5c01d2{a:02x}-41{b:02x}-4a{c:02x}-8b{d:02x}-{e:02x}{f:02x}9c3af00d")
}

/// Where the DNS-SD advertisement goes.
#[derive(Debug, Clone)]
pub struct Advertising {
    /// The responder's socket address (port 5353 on the device).
    pub bind: SocketAddrV4,
    /// The interface on which it joins the group; `None` joins nothing (tests on loopback).
    pub interface: Option<Ipv4Addr>,
    /// Where announcements go: the group, or a test socket.
    pub group: SocketAddrV4,
}

/// What a printer needs.
#[derive(Debug, Clone)]
pub struct Options {
    /// The mount point of the card.
    pub card: PathBuf,
    /// The printouts folder from the card's root ([`FOLDER`]).
    pub folder: String,
    /// The device's address, for the printer uri and the mDNS host record.
    pub ip: Ipv4Addr,
    /// The mask of its subnet: mDNS queries from elsewhere are ignored.
    pub netmask: Ipv4Addr,
    /// The IPP server's address.
    pub listen: SocketAddrV4,
    /// The DNS-SD advertisement; `None` advertises nothing.
    pub advertising: Option<Advertising>,
    /// The printer's uuid, bare (`uuid_from`).
    pub uuid: String,
    /// The page size, the screen in portrait.
    pub page_width: i32,
    pub page_height: i32,
    /// Measures the card's free space: a page whose printout would leave less than
    /// [`crate::card::FREE_RESERVE`] is refused. `None` sets no limit.
    pub free_space: Option<FreeSpace>,
}

impl Options {
    /// The C++ printer on `ip`: port 631, advertised on the group from `ip`, a random uuid,
    /// [`FOLDER`], the screen of the X4 Pro.
    pub fn new(card: impl Into<PathBuf>, ip: Ipv4Addr) -> Self {
        let random = crate::random_word().to_be_bytes();
        let more = crate::random_word().to_be_bytes();
        let uuid = uuid_from([random[0], random[1], random[2], random[3], more[0], more[1]]);
        Self {
            card: card.into(),
            folder: FOLDER.to_string(),
            ip,
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            listen: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT),
            advertising: Some(Advertising {
                bind: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, mdns::PORT),
                interface: Some(ip),
                group: SocketAddrV4::new(mdns::GROUP, mdns::PORT),
            }),
            uuid,
            page_width: 480,
            page_height: 800,
            free_space: None,
        }
    }

    fn printer_uri(&self, port: u16) -> String {
        format!("ipp://{}:{port}/ipp/print", self.ip)
    }
}

/// What the printer reports to the main loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// Listening and advertised.
    Ready,
    /// A page is coming.
    Printing,
    /// A job was stored: the paths of its pages in order, from the card's root
    /// (`/printouts/print-000001.bmp`). Never empty.
    Printed { paths: Vec<String> },
    /// The job did not print: refused, broken, or no room or name on the card.
    PrintFailed,
    /// The printer could not start (the port); the last update.
    Failed,
}

/// The connection to one client: reads and writes in waits of [`STOP_CHECK`].
struct Socket<'a> {
    stream: TcpStream,
    stop: &'a AtomicBool,
    /// The end of the connection's budget.
    deadline: Instant,
    /// Queries are answered while a client is served, every [`STOP_CHECK`] at most.
    advertiser: Option<&'a Advertiser>,
    last_poll: Instant,
}

impl Socket<'_> {
    fn advertise(&mut self) {
        if let Some(advertiser) = self.advertiser
            && self.last_poll.elapsed() >= STOP_CHECK
        {
            self.last_poll = Instant::now();
            advertiser.poll();
        }
    }
}

impl Transport for Socket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let stall = Instant::now() + READ_STALL;
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.advertise();
            let now = Instant::now();
            let until = stall.min(self.deadline);
            if now >= until {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let wait = (until - now).clamp(Duration::from_millis(1), STOP_CHECK);
            self.stream.set_read_timeout(Some(wait))?;
            match self.stream.read(buf) {
                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    fn write(&mut self, mut buf: &[u8]) -> io::Result<()> {
        let until = Instant::now() + WRITE_WAIT;
        while !buf.is_empty() {
            // After a stop nothing more goes out: the thread ends at once.
            if self.stop.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.stream.set_write_timeout(Some(left.min(STOP_CHECK)))?;
            match self.stream.write(buf) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => buf = buf.get(n..).unwrap_or_default(),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// `print-NNNNNN.bmp` and its number (`parsePrintSequence`): up to ten digits, at most
/// `u32::MAX`.
pub fn print_sequence(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("print-")?.strip_suffix(".bmp")?;
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().and_then(|value| u32::try_from(value).ok())
}

/// The 1-bit BMP of a page (`saveFramebufferAsBmp`): `bits` holds `height` rows of
/// `row_bytes`, MSB first, set = black; the palette is 0 black, 1 white, rows bottom-up.
fn bmp(bits: &[u8], width: i32, height: i32) -> Option<Vec<u8>> {
    let row_bytes = usize::try_from(width).ok()?.div_ceil(8);
    let padded = (row_bytes + 3) & !3;
    let rows = usize::try_from(height).ok()?;
    if padded > MAX_BMP_ROW || bits.len() != row_bytes * rows {
        return None;
    }
    let pixel_bytes = u32::try_from(padded * rows).ok()?;
    let file_size = 14 + 40 + 8 + pixel_bytes;
    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&62u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&pixel_bytes.to_le_bytes());
    // 72 dpi.
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0]);
    for row in bits.chunks(row_bytes.max(1)).rev() {
        // Set bits are black, which is palette entry 0.
        out.extend(row.iter().map(|byte| !byte));
        // The padding bits past the width are white either way.
        out.resize(out.len() + padded - row_bytes, 0);
    }
    Some(out)
}

/// The page consumer: rows into a page of its own; each complete page goes to a closed
/// temporary file, and the files take their places when the job is accepted.
struct PrinterSink {
    card: Card,
    folder: String,
    width: i32,
    height: i32,
    row_bytes: usize,
    page: Vec<u8>,
    /// The complete pages of the job, waiting for its acceptance. They hold no open file.
    staged: Vec<Staged>,
    /// A complete page of the job could not be staged: the job prints nothing.
    unstored: bool,
    next_sequence: u32,
    updates: Updates<Update>,
}

impl PrinterSink {
    fn new(card: Card, folder: String, width: i32, height: i32, updates: Updates<Update>) -> Self {
        let row_bytes = usize::try_from(width).unwrap_or(0).div_ceil(8);
        let rows = usize::try_from(height).unwrap_or(0);
        let next_sequence = Self::next_sequence(&card, &folder);
        Self {
            card,
            folder,
            width,
            height,
            row_bytes,
            page: vec![0; row_bytes * rows],
            staged: Vec::new(),
            unstored: false,
            next_sequence,
            updates,
        }
    }

    /// One past the greatest printout of the folder (`nextPrintSequence`); it saturates.
    fn next_sequence(card: &Card, folder: &str) -> u32 {
        let Ok(dir) = card.resolve(folder.as_bytes()) else { return 0 };
        let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
        let greatest = entries
            .take(MAX_SCANNED)
            .flatten()
            .filter_map(|entry| entry.file_name().to_str().and_then(print_sequence))
            .max();
        greatest.map_or(0, |greatest| greatest.saturating_add(1))
    }

    /// Writes the page to a closed temporary file.
    fn stage(&self) -> Option<Staged> {
        let image = bmp(&self.page, self.width, self.height)?;
        if !self.card.fits(image.len() as u64) {
            return None;
        }
        self.card.stage(&image, "ipp").ok()
    }

    /// Puts a staged page in the next free `print-NNNNNN.bmp` (`savePrintout`); its card path.
    /// The name is chosen now, not when the page was staged, so a file that came meanwhile is
    /// not replaced.
    fn place(&mut self, page: &Staged) -> Option<String> {
        let folder = self.folder.trim_end_matches('/');
        std::fs::create_dir_all(self.card.resolve(folder.as_bytes()).ok()?).ok()?;
        let mut sequence = self.next_sequence;
        for _ in 0..NAME_ATTEMPTS {
            let path = format!("{folder}/print-{sequence:06}.bmp");
            if !self.card.resolve(path.as_bytes()).ok()?.exists() {
                page.place(&self.card, path.as_bytes()).ok()?;
                // The last number has no successor: it stays, and the next page finds it taken.
                self.next_sequence = sequence.saturating_add(1);
                return Some(path);
            }
            sequence = sequence.checked_add(1)?;
        }
        None
    }

    /// Forgets the job being received, its temporary files with it; whether it had a complete
    /// page.
    fn abandon(&mut self) -> bool {
        let had_page = !self.staged.is_empty() || self.unstored;
        self.staged.clear();
        self.unstored = false;
        had_page
    }
}

impl ScaledPageSink for PrinterSink {
    fn on_scaled_page_begin(&mut self, page_index: u32, _x: i32, _y: i32, _width: i32, _height: i32) -> bool {
        if page_index == 0 {
            self.abandon();
        }
        self.page.fill(0);
        // No room for the printout: the job fails before it is read.
        let size = 62 + ((self.row_bytes + 3) & !3) * self.page.len().checked_div(self.row_bytes).unwrap_or(0);
        if !self.card.fits(size as u64) {
            return false;
        }
        self.updates.offer(Update::Printing);
        true
    }

    fn on_scaled_row(&mut self, y: i32, x_offset: i32, row_bits: &[u8], width: i32) -> bool {
        let Ok(y) = usize::try_from(y) else { return true };
        let Some(row) = self.page.get_mut(y * self.row_bytes..(y + 1) * self.row_bytes) else { return true };
        for x in 0..width.max(0) {
            let set = row_bits.get((x >> 3) as usize).is_some_and(|byte| byte & (0x80 >> (x & 7)) != 0);
            let column = x_offset + x;
            if set
                && (0..self.width).contains(&column)
                && let Some(byte) = row.get_mut((column >> 3) as usize)
            {
                *byte |= 0x80 >> (column & 7);
            }
        }
        true
    }

    fn on_scaled_page_end(&mut self, ok: bool, _page_index: u32) {
        if !ok {
            self.abandon();
            self.updates.send(Update::PrintFailed);
            return;
        }
        if self.unstored {
            return;
        }
        match self.stage() {
            Some(page) => self.staged.push(page),
            None => {
                self.staged.clear();
                self.unstored = true;
            }
        }
    }

    /// `onJobAccepted`: the pages take their places only now, in order, and one update tells
    /// the job. If a page cannot take its place, the pages before it stay and the rest are
    /// dropped; `Printed` lists the pages kept, `PrintFailed` tells that none was.
    fn on_job_accepted(&mut self) {
        let staged = std::mem::take(&mut self.staged);
        if std::mem::take(&mut self.unstored) {
            self.updates.send(Update::PrintFailed);
            return;
        }
        if staged.is_empty() {
            return;
        }
        let mut paths = Vec::with_capacity(staged.len());
        for page in &staged {
            match self.place(page) {
                Some(path) => paths.push(path),
                None => break,
            }
        }
        // One update per job: the response to the client waits for this send.
        if paths.is_empty() {
            self.updates.send(Update::PrintFailed);
        } else {
            self.updates.send(Update::Printed { paths });
        }
    }
}

/// The printer on its thread.
struct Printer {
    stop: Arc<AtomicBool>,
    updates: Updates<Update>,
    service: Box<Service<PrinterSink>>,
    max_job_bytes: u32,
    advertiser: Option<Advertiser>,
    started: Instant,
}

impl Printer {
    fn run(mut self, listener: TcpListener) {
        if let Some(advertiser) = &self.advertiser {
            advertiser.announce(false);
        }
        let mut announced_again = false;
        self.updates.send(Update::Ready);
        while !self.stop.load(Ordering::Relaxed) {
            if let Ok((stream, _)) = listener.accept() {
                self.serve(stream);
                // Between back-to-back clients too.
                if let Some(advertiser) = &self.advertiser {
                    advertiser.poll();
                }
                continue;
            }
            if let Some(advertiser) = &self.advertiser {
                advertiser.poll();
                if !announced_again && self.started.elapsed() >= ANNOUNCE_AGAIN {
                    announced_again = true;
                    advertiser.announce(false);
                }
            }
            std::thread::sleep(IDLE_TICK);
        }
        if let Some(advertiser) = &self.advertiser {
            advertiser.announce(true);
        }
    }

    /// One client until it closes, fails or runs out of time.
    fn serve(&mut self, stream: TcpStream) {
        if stream.set_nonblocking(false).is_err() {
            return;
        }
        let _ = stream.set_nodelay(true);
        let stop = Arc::clone(&self.stop);
        let mut socket = Socket {
            stream,
            stop: &stop,
            deadline: Instant::now() + CONNECTION_BUDGET,
            advertiser: self.advertiser.as_ref(),
            last_poll: Instant::now(),
        };
        let started = self.started;
        let up_time = move || started.elapsed().as_secs() as u32;
        let jobs = self.service.jobs_completed();
        HttpConnection::new(&mut self.service, self.max_job_bytes).serve(&mut socket, up_time);
        let _ = socket.stream.shutdown(std::net::Shutdown::Both);
        // A job the service refused after a page was complete did not print.
        let had_page = self.service.consumer_mut().abandon();
        if had_page && self.service.jobs_completed() == jobs {
            self.updates.send(Update::PrintFailed);
        }
    }
}

/// A printer running on its own thread. Dropping it stops the printer, says goodbye on
/// mDNS, and waits for the thread (at most [`JOIN_WAIT`]).
pub struct Link {
    updates: Receiver<Update>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    port: u16,
    mdns_port: Option<u16>,
    ended: bool,
}

impl Link {
    /// Opens the sockets (an error if a port cannot be had) and starts the printer.
    pub fn start(options: Options) -> io::Result<Self> {
        let listener = TcpListener::bind(options.listen)?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let advertiser = match &options.advertising {
            Some(advertising) => {
                let responder = Responder::new(ServiceInfo {
                    instance: NAME.to_string(),
                    service: "_ipp._tcp".to_string(),
                    subtypes: vec!["_universal".to_string()],
                    host: HOST.to_string(),
                    ip: options.ip,
                    netmask: options.netmask,
                    port,
                    txt: txt(&options.uuid),
                });
                Some(Advertiser::new(responder, advertising.bind, advertising.interface, advertising.group)?)
            }
            None => None,
        };
        let mdns_port = advertiser.as_ref().map(Advertiser::port);
        let config = ServiceConfig {
            printer_name: NAME.to_string(),
            make_and_model: format!("{NAME} E-Reader"),
            printer_uri: options.printer_uri(port),
            uuid_uri: format!("urn:uuid:{}", options.uuid),
            more_info_url: format!("http://{HOST}.local:{PORT}/"),
            max_pages: MAX_PAGES,
            ..ServiceConfig::default()
        };
        let max_job_bytes = config.max_job_bytes;
        let stop = Arc::new(AtomicBool::new(false));
        let (sender, updates) = worker::queue(&stop);
        let card = Card::new(&options.card).with_free_space(options.free_space.clone());
        let sink =
            PrinterSink::new(card, options.folder.clone(), options.page_width, options.page_height, sender.clone());
        let service = Box::new(Service::new(config, sink, options.page_width, options.page_height));
        let printer = Printer {
            stop: Arc::clone(&stop),
            updates: sender,
            service,
            max_job_bytes,
            advertiser,
            started: Instant::now(),
        };
        let worker = Worker::enter();
        let thread = std::thread::Builder::new().name("ipp".into()).stack_size(STACK_SIZE).spawn(move || {
            let _worker = worker;
            printer.run(listener);
        })?;
        Ok(Self { updates, stop, thread: Some(thread), port, mdns_port, ended: false })
    }

    /// The port of the IPP server.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The port of the mDNS responder, if it advertises.
    pub fn mdns_port(&self) -> Option<u16> {
        self.mdns_port
    }

    /// The next update, if one came. A printer that went away without a word has failed.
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

    /// Stops the printer, waits for its thread, and gives the printouts it stored that were
    /// not polled yet.
    pub fn finish(mut self) -> Vec<Update> {
        self.halt().into_iter().filter(|update| matches!(update, Update::Printed { .. })).collect()
    }

    fn halt(&mut self) -> Vec<Update> {
        worker::stop_and_drain(&self.stop, self.thread.take(), &self.updates, JOIN_WAIT)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.halt();
    }
}

/// The printer of a [`Driver`].
#[derive(Default)]
enum Slot {
    #[default]
    Idle,
    Running(Link),
    /// The printer failed; none starts until the screen stops wanting one.
    Ended,
}

/// Keeps one printer running while the screen wants it: the platform calls
/// [`Driver::step`] from its main loop.
#[derive(Default)]
pub struct Driver {
    slot: Slot,
    /// Printouts stored by a stopped printer, still to be told.
    pending: std::collections::VecDeque<Update>,
}

impl Driver {
    /// Starts a printer when `wanted` and none runs, stops it when not `wanted`, and gives
    /// the next update; a failed start is [`Update::Failed`]. A printer that failed is not
    /// started again until a call with `wanted` false. Printouts a stopped printer stored are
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

    /// Stops the printer, if one runs, keeping the printouts it stored for [`Driver::step`].
    pub fn stop(&mut self) {
        if let Slot::Running(link) = std::mem::take(&mut self.slot) {
            self.pending.extend(link.finish());
        }
    }

    /// Whether a printer is running.
    pub fn running(&self) -> bool {
        matches!(self.slot, Slot::Running(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sink on a fresh card folder, and the main loop's end of its queue.
    fn sink(name: &str) -> (PrinterSink, std::sync::mpsc::Receiver<Update>, PathBuf) {
        let root = std::env::temp_dir().join(format!("paperust-ipp-sink-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (updates, receiver) = worker::queue(&stop);
        (PrinterSink::new(Card::new(&root), FOLDER.into(), 8, 2, updates), receiver, root)
    }

    /// The updates queued but `Printing`, the progress news that may be dropped.
    fn told(updates: &std::sync::mpsc::Receiver<Update>) -> Vec<Update> {
        updates.try_iter().filter(|update| *update != Update::Printing).collect()
    }

    /// One page through the sink, black when `black`.
    fn page(sink: &mut PrinterSink, index: u32, black: bool) {
        assert!(sink.on_scaled_page_begin(index, 0, 0, 8, 2));
        for y in 0..2 {
            assert!(sink.on_scaled_row(y, 0, &[if black { 0xFF } else { 0 }], 8));
        }
        sink.on_scaled_page_end(true, index);
    }

    #[test]
    fn a_long_job_is_staged_in_closed_files_and_told_once() {
        // More pages than the device's FAT opens files and than the queue holds updates: the
        // staged pages hold no open file, and the job is one update.
        let (mut sink, updates, root) = sink("long");
        for index in 0..40 {
            page(&mut sink, index, index == 0);
        }
        assert_eq!(told(&updates), [], "nothing told before the job is accepted");
        assert!(!root.join("printouts").exists());
        sink.on_job_accepted();
        let [Update::Printed { paths }] = &told(&updates)[..] else { panic!("one update per job") };
        assert_eq!(paths.len(), 40);
        assert_eq!(paths[0], "/printouts/print-000000.bmp");
        assert_eq!(paths[39], "/printouts/print-000039.bmp");
        assert_eq!(std::fs::read_dir(root.join("printouts")).unwrap().count(), 40);
        assert_eq!(std::fs::read_dir(root.join(crate::card::DATA_DIR)).unwrap().count(), 0, "no temporary file");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn names_are_chosen_when_the_job_is_accepted() {
        let (mut sink, updates, root) = sink("names");
        page(&mut sink, 0, true);
        page(&mut sink, 1, false);
        // A file that came while the job was read keeps its place.
        std::fs::create_dir_all(root.join("printouts")).unwrap();
        std::fs::write(root.join("printouts/print-000000.bmp"), "meanwhile").unwrap();
        sink.on_job_accepted();
        let paths = vec!["/printouts/print-000001.bmp".to_string(), "/printouts/print-000002.bmp".to_string()];
        assert_eq!(told(&updates), [Update::Printed { paths }]);
        assert_eq!(std::fs::read(root.join("printouts/print-000000.bmp")).unwrap(), b"meanwhile");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_refused_job_leaves_no_temporary_file() {
        let (mut sink, updates, root) = sink("refused");
        page(&mut sink, 0, true);
        page(&mut sink, 1, true);
        assert_eq!(std::fs::read_dir(root.join(crate::card::DATA_DIR)).unwrap().count(), 2);
        assert!(sink.abandon());
        assert_eq!(std::fs::read_dir(root.join(crate::card::DATA_DIR)).unwrap().count(), 0);
        sink.on_job_accepted();
        assert_eq!(told(&updates), [], "an abandoned job tells nothing");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn printout_names_and_the_uuid() {
        assert_eq!(print_sequence("print-000000.bmp"), Some(0));
        assert_eq!(print_sequence("print-4294967295.bmp"), Some(u32::MAX));
        for name in ["print-4294967296.bmp", "print-.bmp", "print-notes.bmp", "print-12.png", "x-1.bmp", "print-+1.bmp"]
        {
            assert_eq!(print_sequence(name), None, "{name}");
        }
        assert_eq!(uuid_from([1, 2, 3, 4, 5, 6]), "5c01d201-4102-4a03-8b04-05069c3af00d");
    }

    #[test]
    fn a_page_becomes_a_one_bit_bmp() {
        // 10 x 2: the first row black from x = 1, the second white.
        let bits = [0x7F, 0xC0, 0, 0];
        let image = bmp(&bits, 10, 2).unwrap();
        assert_eq!(image.len(), 62 + 2 * 4);
        assert_eq!(&image[..2], b"BM");
        assert_eq!(u32::from_le_bytes(image[2..6].try_into().unwrap()), 70);
        assert_eq!(&image[54..62], &[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0]);
        // Bottom-up: the white row first; padding zero.
        assert_eq!(&image[62..66], &[0xFF, 0xFF, 0, 0]);
        assert_eq!(&image[66..70], &[0x80, 0x3F, 0, 0]);
        let mut reader = paperust_image::BmpReader::new(std::io::Cursor::new(image), false).unwrap();
        assert_eq!((reader.width(), reader.height(), reader.bpp()), (10, 2, 1));
        let mut row = [0u8; 4];
        reader.read_raw_row(&mut row, 0).unwrap();
        assert!(bmp(&bits, 10, 3).is_none(), "rows missing");
        assert!(bmp(&vec![0; 130 * 2], 1040, 2).is_none(), "wider than MAX_BMP_ROW");
    }
}
