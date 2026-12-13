//! UDP discovery (`calibre_start_discovery`, `calibre_process_discovery`): the device
//! broadcasts `hello` to the ports Calibre listens on, and Calibre answers with
//! `calibre wireless device client (on <host>);<content port>,<smart device port>`. The
//! device then connects to the sender of the answer at the smart device port.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

use super::{DEFAULT_PORT, Error, until_nul};

/// `CALIBRE_BROADCAST_PORTS`.
pub const BROADCAST_PORTS: [u16; 5] = [54982, 48123, 39001, 44044, 59678];
/// The broadcast payload.
pub const HELLO: &[u8] = b"hello";
/// `CALIBRE_MAX_DISCOVERY_BROADCASTS`.
pub const MAX_BROADCASTS: u8 = 20;
/// Time between two broadcasts.
pub const BROADCAST_INTERVAL_MS: u32 = 500;
/// The receive buffer (`buf[256]`): a datagram is read into one byte less.
pub const DATAGRAM_CAP: usize = 256;

/// One discovery socket, bound to an ephemeral port with broadcasting enabled.
pub trait DiscoverySocket {
    /// Sends `payload` to the broadcast address at `port`.
    fn send_broadcast(&mut self, port: u16, payload: &[u8]) -> io::Result<()>;
    /// Non-blocking receive: the datagram length and the sender, `Ok(None)` when none is
    /// pending. A longer datagram is cut to `buf`.
    fn try_recv_from(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Ipv4Addr)>>;
}

/// The smart device port of a Calibre answer, `None` when the datagram is no answer. As in
/// C: only the first 255 bytes count, up to a NUL; the answer is anything containing
/// `calibre`; the port is read with `strtol` after the last comma, and is
/// [`DEFAULT_PORT`] when that is not a number in `1..=65535`.
pub fn parse_reply(datagram: &[u8]) -> Option<u16> {
    let text = until_nul(datagram.get(..DATAGRAM_CAP - 1).unwrap_or(datagram));
    if !text.windows(7).any(|window| window == b"calibre") {
        return None;
    }
    let after_comma = text.iter().rposition(|byte| *byte == b',').and_then(|comma| text.get(comma + 1..));
    Some(after_comma.and_then(strtol_port).unwrap_or(DEFAULT_PORT))
}

/// `strtol(s, &end, 10)` limited to a port: leading blanks, a sign, digits.
fn strtol_port(s: &[u8]) -> Option<u16> {
    let s = &s[s.iter().take_while(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)).count()..];
    let (negative, digits) = match s.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, s),
    };
    let digits: Vec<u32> = digits.iter().map_while(|byte| char::from(*byte).to_digit(10)).collect();
    if digits.is_empty() || negative {
        return None;
    }
    // Saturates like strtol; anything above 65535 is out of range anyway.
    let value = digits.iter().fold(0u32, |acc, digit| acc.saturating_mul(10).saturating_add(*digit));
    u16::try_from(value).ok().filter(|port| *port > 0)
}

/// The discovery state of a connection: the sockets, one per [`BROADCAST_PORTS`] entry
/// (a socket that failed to open is `None`), and the Calibre found so far.
pub struct Discovery<S> {
    sockets: Vec<Option<S>>,
    broadcast_count: u8,
    last_broadcast_ms: u32,
    found: Option<SocketAddrV4>,
}

impl<S: DiscoverySocket> Discovery<S> {
    /// `calibre_start_discovery`: [`Error::Socket`] when no socket opened. Sockets beyond
    /// the port list are dropped.
    pub fn start(mut sockets: Vec<Option<S>>) -> Result<Self, Error> {
        sockets.truncate(BROADCAST_PORTS.len());
        if sockets.iter().all(Option::is_none) {
            return Err(Error::Socket);
        }
        // The last broadcast at time 0 makes the first one due at 500 ms, as in C.
        Ok(Self { sockets, broadcast_count: 0, last_broadcast_ms: 0, found: None })
    }

    /// Broadcasts sent so far.
    pub fn broadcast_count(&self) -> u8 {
        self.broadcast_count
    }

    /// The Calibre to connect to: the sender of the last answer and its port.
    pub fn found(&self) -> Option<SocketAddrV4> {
        self.found
    }

    /// `calibre_process_discovery`: broadcasts `hello` when due, then reads at most one
    /// datagram per socket. A later answer replaces an earlier one, as in C.
    pub fn process(&mut self, now_ms: u32) -> Option<SocketAddrV4> {
        if self.found.is_none()
            && self.broadcast_count < MAX_BROADCASTS
            && now_ms.wrapping_sub(self.last_broadcast_ms) >= BROADCAST_INTERVAL_MS
        {
            for (socket, port) in self.sockets.iter_mut().zip(BROADCAST_PORTS) {
                if let Some(socket) = socket {
                    // A failed send is only logged in C.
                    let _ = socket.send_broadcast(port, HELLO);
                }
            }
            self.last_broadcast_ms = now_ms;
            self.broadcast_count += 1;
        }

        let mut buf = [0u8; DATAGRAM_CAP - 1];
        for socket in self.sockets.iter_mut().flatten() {
            let Ok(Some((len, from))) = socket.try_recv_from(&mut buf) else { continue };
            let datagram = buf.get(..len.min(buf.len())).unwrap_or_default();
            if len > 0
                && let Some(port) = parse_reply(datagram)
            {
                self.found = Some(SocketAddrV4::new(from, port));
            }
        }
        self.found
    }

    /// `calibre_stop_discovery`: gives the sockets back to be closed.
    pub fn stop(self) -> Vec<Option<S>> {
        self.sockets
    }
}
