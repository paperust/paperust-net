//! An mDNS / DNS-SD responder (RFC 6762, RFC 6763) for one host and a registry of services, on
//! one socket on port 5353: the host name (`paperust.local`, an A record and an NSEC that says
//! it has no other address), and for each service its pointers (the type, its subtypes, and
//! the meta-query of the types), SRV, TXT and NSEC.
//!
//! - [`wire`]: the packet codec. Every packet is hostile: names follow at most
//!   [`wire::MAX_JUMPS`] compression pointers, each pointing strictly before itself, and are at
//!   most [`wire::MAX_NAME`] bytes long; anything malformed is dropped whole.
//! - [`Responder`]: the protocol, without sockets. Its names are probed three times, 250 ms
//!   apart, before they are used, and a name another device has is renamed (`paperust-2.local`,
//!   `Paperust (2)`); a simultaneous probe is settled by the tiebreak of RFC 6762, 8.2. Owned
//!   names are announced twice, a second apart; a conflicting record seen later sends the name
//!   back to probing (RFC 6762, 9). Queries are answered with known-answer suppression (7.1),
//!   at once for unique records and for unicast questions, after 20 to 120 ms when a shared
//!   record is in the answer; legacy resolvers (a source port other than 5353) get their id and
//!   questions back, TTLs of at most 10 s and at most 512 bytes. A removed service and a
//!   stopping responder say goodbye (TTL 0). Packets from outside the device's subnet are
//!   ignored (RFC 6762, 11), so the responder cannot be made to send to a third party, and a
//!   reply is never larger than [`wire::MAX_PACKET_OUT`].
//! - [`Advertiser`]: a responder on a non-blocking `std::net` socket, stepped by its owner's
//!   loop.
//!
//! Not done: answers to queries whose known answers span several packets (the TC bit) are not
//! held back for the rest; duplicate answers of other responders are not suppressed; there is
//! no IPv6.

mod responder;
pub mod wire;

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Instant;

pub use responder::{
    ANNOUNCE_GAP, ANNOUNCEMENTS, HOST_TTL, MAX_LEGACY_REPLY, MAX_SERVICES, MULTICAST_GAP, OTHER_TTL, PROBE_WAIT,
    PROBES, Responder, Service, Transmit,
};

/// The mDNS port and IPv4 group.
pub const PORT: u16 = 5353;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The largest packet read; a longer one is cut there and fails to parse where it is cut.
pub const MAX_PACKET: usize = 1500;
/// Packets read in one [`Advertiser::poll`], so a flood cannot hold the caller.
const READS_PER_POLL: usize = 8;

/// A source of random bytes (the probe and answer delays).
pub type Random = fn(&mut [u8]);

/// A [`Responder`] on a socket: the group joined on an interface, non-blocking. Dropping it
/// says goodbye.
pub struct Advertiser {
    socket: UdpSocket,
    responder: Responder,
    group: SocketAddr,
}

impl Advertiser {
    /// Binds `bind` (port 5353 on the device), joins [`GROUP`] on `interface` if given, and
    /// sends to `group` (the group, or a test socket).
    pub fn new(
        responder: Responder,
        bind: SocketAddrV4,
        interface: Option<Ipv4Addr>,
        group: SocketAddrV4,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        if let Some(interface) = interface {
            socket.join_multicast_v4(&GROUP, &interface)?;
            socket.set_multicast_ttl_v4(255)?;
        }
        Ok(Self { socket, responder, group: SocketAddr::V4(group) })
    }

    /// The local port.
    pub fn port(&self) -> u16 {
        self.socket.local_addr().map(|address| address.port()).unwrap_or(0)
    }

    pub fn responder(&self) -> &Responder {
        &self.responder
    }

    /// The responder, to add or remove services.
    pub fn responder_mut(&mut self) -> &mut Responder {
        &mut self.responder
    }

    /// Takes the waiting packets (a few at most) and sends what is due by `now`.
    pub fn poll(&mut self, now: Instant) {
        let mut packet = [0u8; MAX_PACKET];
        for _ in 0..READS_PER_POLL {
            let Ok((len, from)) = self.socket.recv_from(&mut packet) else { break };
            self.responder.handle(packet.get(..len).unwrap_or_default(), from, now);
        }
        while let Some(transmit) = self.responder.poll(now) {
            let _ = self.socket.send_to(&transmit.packet, transmit.to.unwrap_or(self.group));
        }
    }
}

impl Drop for Advertiser {
    fn drop(&mut self) {
        if let Some(goodbye) = self.responder.goodbye() {
            let _ = self.socket.send_to(&goodbye.packet, self.group);
        }
    }
}
