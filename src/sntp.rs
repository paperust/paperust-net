//! A minimal SNTP client (RFC 4330) for setting the clock, as the C++ clock app does with the
//! ESP-IDF SNTP client (`configTime` on `pool.ntp.org` and `time.nist.gov`, up to 10 s). The
//! main loop starts a [`Link`] and polls it; the query runs on a thread of its own with a stop
//! flag, so name resolution cannot hold the loop.
//!
//! An answer is hostile until checked: at least 48 bytes, a server's mode, version 1 to 4,
//! a synchronized leap indicator, a stratum from 1 to 15 (stratum 0 is a kiss-o'-death and
//! ends the tries of that server), our own transmit timestamp echoed as its origin (so a
//! forged or late answer is ignored), a transmit timestamp set, and a time from 2025 to 2100.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::worker::{self, Updates, Worker};

/// The NTP port.
pub const PORT: u16 = 123;
/// The servers of C++ when none is configured (`DEFAULT_NTP_SERVERS`, the first two).
pub const SERVERS: [&str; 2] = ["pool.ntp.org", "time.nist.gov"];
/// The longest a sync takes (the 10 s wait of `synchronize`).
pub const TOTAL_WAIT: Duration = Duration::from_secs(10);
/// One address of a server gets this long.
const SERVER_WAIT: Duration = Duration::from_secs(3);
/// Addresses of one name tried.
const MAX_ADDRESSES: usize = 2;
/// Every wait is cut into slices this long, so a stop is seen.
pub const STOP_CHECK: Duration = Duration::from_millis(100);
/// Dropping a [`Link`] waits this long for its thread (name resolution can hold it longer).
pub const JOIN_WAIT: Duration = Duration::from_secs(2);
const STACK_SIZE: usize = 12 * 1024;
/// Seconds from 1900 (NTP) to 1970 (Unix).
const NTP_TO_UNIX: i64 = 2_208_988_800;
/// 2025-01-01 and 2100-01-01 UTC: an answer outside is wrong, whatever its checks say.
pub const EARLIEST: i64 = 1_735_689_600;
pub const LATEST: i64 = 4_102_444_800;
const PACKET: usize = 48;

/// Why an answer was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    Short,
    NotServer,
    Version,
    Unsynchronized,
    /// Stratum 0: the server asks not to be asked (RATE, DENY, ...).
    KissOfDeath,
    Stratum,
    /// Not the answer to our request.
    Origin,
    NoTime,
    OutOfRange,
}

/// The request: version 4, client mode, `nonce` as the transmit timestamp, which the server
/// echoes as the origin timestamp.
pub fn request(nonce: [u8; 8]) -> [u8; PACKET] {
    let mut packet = [0u8; PACKET];
    packet[0] = 0x23;
    packet[40..48].copy_from_slice(&nonce);
    packet
}

fn be32(packet: &[u8], at: usize) -> u32 {
    match packet.get(at..at + 4) {
        Some(&[a, b, c, d]) => u32::from_be_bytes([a, b, c, d]),
        _ => 0,
    }
}

/// The time of an answer to the request with `nonce`, in Unix milliseconds.
pub fn parse(packet: &[u8], nonce: [u8; 8]) -> Result<i64, Rejected> {
    let first = *packet.first().ok_or(Rejected::Short)?;
    if packet.len() < PACKET {
        return Err(Rejected::Short);
    }
    let (leap, version, mode) = (first >> 6, (first >> 3) & 7, first & 7);
    if mode != 4 {
        return Err(Rejected::NotServer);
    }
    if !(1..=4).contains(&version) {
        return Err(Rejected::Version);
    }
    if packet.get(24..32) != Some(&nonce[..]) {
        return Err(Rejected::Origin);
    }
    match packet.get(1).copied().unwrap_or(0) {
        0 => return Err(Rejected::KissOfDeath),
        1..=15 => {}
        _ => return Err(Rejected::Stratum),
    }
    if leap == 3 {
        return Err(Rejected::Unsynchronized);
    }
    let (seconds, fraction) = (be32(packet, 40), be32(packet, 44));
    if seconds == 0 && fraction == 0 {
        return Err(Rejected::NoTime);
    }
    // Era 0 ends in 2036: a seconds count with the top bit clear is past it (RFC 4330, 3).
    let era = if seconds & 0x8000_0000 == 0 { 1i64 << 32 } else { 0 };
    let unix = i64::from(seconds) + era - NTP_TO_UNIX;
    if !(EARLIEST..LATEST).contains(&unix) {
        return Err(Rejected::OutOfRange);
    }
    Ok(unix * 1000 + ((i64::from(fraction) * 1000) >> 32))
}

/// What a sync gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Update {
    /// UTC in Unix milliseconds, at the moment it is told.
    Synced { unix_ms: i64 },
    /// No server answered in time.
    Failed,
}

/// The servers to ask, in order: names or addresses, with or without a port.
#[derive(Debug, Clone)]
pub struct Options {
    pub servers: Vec<String>,
    pub total_wait: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self { servers: SERVERS.iter().map(|server| server.to_string()).collect(), total_wait: TOTAL_WAIT }
    }
}

/// The addresses of `server`, IPv4 first, at most [`MAX_ADDRESSES`].
fn addresses(server: &str) -> Vec<SocketAddr> {
    let found = if server.contains(':') { server.to_socket_addrs() } else { (server, PORT).to_socket_addrs() };
    let mut found: Vec<SocketAddr> = found.map(|found| found.collect()).unwrap_or_default();
    found.sort_by_key(|address| !address.is_ipv4());
    found.truncate(MAX_ADDRESSES);
    found
}

/// Asks `address` once; the time, or `Err` with whether to try the server's other addresses.
fn ask(address: SocketAddr, stop: &AtomicBool, deadline: Instant) -> Result<i64, bool> {
    let local: SocketAddr = if address.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let socket = UdpSocket::bind(local).map_err(|_| true)?;
    socket.connect(address).map_err(|_| true)?;
    let nonce = (u64::from(crate::random_word()) << 32 | u64::from(crate::random_word())).to_be_bytes();
    let sent = Instant::now();
    socket.send(&request(nonce)).map_err(|_| true)?;
    let until = deadline.min(sent + SERVER_WAIT);
    let mut buf = [0u8; 128];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(false);
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(true);
        }
        socket.set_read_timeout(Some(left.min(STOP_CHECK))).map_err(|_| true)?;
        match socket.recv(&mut buf) {
            Ok(len) => match parse(buf.get(..len).unwrap_or_default(), nonce) {
                // Half the round trip: the answer was made about then.
                Ok(unix_ms) => return Ok(unix_ms + sent.elapsed().as_millis() as i64 / 2),
                Err(Rejected::KissOfDeath) => return Err(false),
                // Not ours, or broken: wait on for the real answer.
                Err(_) => {}
            },
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            // An ICMP "unreachable" shows as a refused receive: the next address.
            Err(_) => return Err(true),
        }
    }
}

/// The servers in order until one answers, the stop, or the deadline.
fn run(options: &Options, stop: &AtomicBool) -> Option<Update> {
    let deadline = Instant::now() + options.total_wait;
    for server in &options.servers {
        for address in addresses(server) {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            if Instant::now() >= deadline {
                return Some(Update::Failed);
            }
            match ask(address, stop, deadline) {
                Ok(unix_ms) => return Some(Update::Synced { unix_ms }),
                Err(true) => {}
                Err(false) => break,
            }
        }
    }
    (!stop.load(Ordering::Relaxed)).then_some(Update::Failed)
}

/// A sync running on its own thread; dropping it stops it, waiting at most [`JOIN_WAIT`].
pub struct Link {
    updates: Receiver<Update>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// The result was given.
    ended: bool,
}

impl Link {
    pub fn start(options: Options) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let (sender, updates): (Updates<Update>, _) = worker::queue(&stop);
        let flag = Arc::clone(&stop);
        let worker = Worker::enter();
        let thread = std::thread::Builder::new().name("sntp".into()).stack_size(STACK_SIZE).spawn(move || {
            let _worker = worker;
            if let Some(update) = run(&options, &flag) {
                sender.send(update);
            }
        })?;
        Ok(Self { updates, stop, thread: Some(thread), ended: false })
    }

    /// The result, once it came; a thread that went away without one failed.
    pub fn poll(&mut self) -> Option<Update> {
        if self.ended {
            return None;
        }
        let update = match self.updates.try_recv() {
            Ok(update) => update,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => Update::Failed,
        };
        self.ended = true;
        Some(update)
    }

    pub fn ended(&self) -> bool {
        self.ended
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        worker::stop_and_drain(&self.stop, self.thread.take(), &self.updates, JOIN_WAIT);
    }
}

/// The sync of a [`Driver`].
#[derive(Default)]
enum Slot {
    #[default]
    Idle,
    Running(Link),
    /// Done; none starts until the screen stops wanting one.
    Ended,
}

/// Runs one sync while the screen wants it: the platform calls [`Driver::step`] from its
/// main loop.
#[derive(Default)]
pub struct Driver {
    slot: Slot,
}

impl Driver {
    /// Starts a sync when `wanted` and none ran since the last call with `wanted` false, and
    /// gives its result; a thread that cannot start is [`Update::Failed`].
    pub fn step(&mut self, wanted: bool, options: impl FnOnce() -> Options) -> Option<Update> {
        if !wanted {
            self.slot = Slot::Idle;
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

    /// Stops a sync under way; its result is dropped.
    pub fn stop(&mut self) {
        self.slot = Slot::Idle;
    }

    pub fn running(&self) -> bool {
        matches!(self.slot, Slot::Running(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    /// An answer: version 4, server mode, stratum 2, at NTP seconds `seconds` and half a
    /// second.
    fn answer(seconds: u32) -> Vec<u8> {
        let mut packet = vec![0u8; PACKET];
        packet[0] = 0x24;
        packet[1] = 2;
        packet[24..32].copy_from_slice(&NONCE);
        packet[40..44].copy_from_slice(&seconds.to_be_bytes());
        packet[44..48].copy_from_slice(&0x8000_0000u32.to_be_bytes());
        packet
    }

    /// 2026-12-14 00:00:00 UTC in NTP seconds.
    const DECEMBER: u32 = (1_797_206_400 + NTP_TO_UNIX) as u32;

    #[test]
    fn a_good_answer_gives_the_time() {
        assert_eq!(parse(&answer(DECEMBER), NONCE), Ok(1_797_206_400_500));
        // Version 3, a leap second announced, extension fields after the 48 bytes.
        let mut older = answer(DECEMBER);
        older[0] = 0x5C;
        older.extend_from_slice(&[0; 20]);
        assert!(parse(&older, NONCE).is_ok());
        // Past 2036: era 1.
        let era_one = (2_100_000_000i64 + NTP_TO_UNIX - (1i64 << 32)) as u32;
        assert_eq!(parse(&answer(era_one), NONCE), Ok(2_100_000_000_500));
        let request = request(NONCE);
        assert_eq!((request[0], &request[40..48]), (0x23, &NONCE[..]));
    }

    #[test]
    fn bad_answers_are_refused() {
        type Spoil = fn(&mut Vec<u8>);
        let cases: [(Spoil, Rejected); 9] = [
            (|p| p.truncate(47), Rejected::Short),
            (|p| p[0] = 0x23, Rejected::NotServer),
            (|p| p[0] = 0x25, Rejected::NotServer),
            (|p| p[0] = 0x3C, Rejected::Version),
            (|p| p[0] = 0xE4, Rejected::Unsynchronized),
            (|p| p[1] = 0, Rejected::KissOfDeath),
            (|p| p[1] = 16, Rejected::Stratum),
            (|p| p[31] ^= 1, Rejected::Origin),
            (|p| p[40..48].fill(0), Rejected::NoTime),
        ];
        for (spoil, rejected) in cases {
            let mut packet = answer(DECEMBER);
            spoil(&mut packet);
            assert_eq!(parse(&packet, NONCE), Err(rejected));
        }
        // 2024 and 2100 are out of range.
        let early = (EARLIEST - 1 + NTP_TO_UNIX) as u32;
        assert_eq!(parse(&answer(early), NONCE), Err(Rejected::OutOfRange));
        let late = (LATEST + NTP_TO_UNIX - (1i64 << 32)) as u32;
        assert_eq!(parse(&answer(late), NONCE), Err(Rejected::OutOfRange));
        assert_eq!(parse(&[], NONCE), Err(Rejected::Short));
    }
}
