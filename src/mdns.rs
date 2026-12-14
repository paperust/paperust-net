//! A minimal mDNS / DNS-SD responder (RFC 6762, RFC 6763) for one service instance: what the
//! C++ printer asked of `ESPmDNS` and the ESP-IDF `mdns` component. It answers queries for
//! the service type, its subtypes, the instance (SRV, TXT) and the host (A), announces them at
//! start and says goodbye (TTL 0) at the end. No probing and no conflict resolution: the names
//! are taken as given.
//!
//! Every packet is hostile: names are read with at most [`MAX_JUMPS`] compression pointers,
//! each pointing backwards, [`MAX_NAME`] bytes in all; at most [`MAX_QUESTIONS`] questions of a
//! packet are looked at, up to the first repeated one; responses (and anything that is not a
//! standard query) are ignored, and so is every packet from outside the device's subnet
//! (RFC 6762, 11), so the responder cannot be made to send to a third party. A reply holds
//! each record at most once and never more than [`MAX_REPLY`] bytes: a query cannot make it
//! much larger than itself.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};

/// The mDNS port and IPv4 group.
pub const PORT: u16 = 5353;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// Compression pointers followed in one name.
const MAX_JUMPS: usize = 16;
/// The longest name, in presentation form.
const MAX_NAME: usize = 255;
/// Questions looked at in one packet.
const MAX_QUESTIONS: usize = 16;
/// The largest packet read; a longer one is cut there and fails to parse where it is cut.
pub const MAX_PACKET: usize = 1500;
/// The largest reply; records that would make it larger are left out.
pub const MAX_REPLY: usize = 512;
/// Records about the host and the instance live this long (RFC 6762 recommends 120 s for
/// host names and 75 minutes for the rest); legacy unicast answers get at most 10 s.
const HOST_TTL: u32 = 120;
const OTHER_TTL: u32 = 4500;
const LEGACY_TTL: u32 = 10;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
/// The cache-flush bit of a unique record's class, and the unicast-response bit of a
/// question's.
const TOP_BIT: u16 = 0x8000;
/// The meta-query that lists the service types (RFC 6763, 9).
const SERVICES: &str = "_services._dns-sd._udp.local";

/// The service a responder advertises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    /// The instance label, such as `Paperust`.
    pub instance: String,
    /// The service type, such as `_ipp._tcp`.
    pub service: String,
    /// Subtypes, such as `_universal`.
    pub subtypes: Vec<String>,
    /// The host label, such as `paperust` for `paperust.local`.
    pub host: String,
    pub ip: Ipv4Addr,
    /// The mask of the device's subnet: queries from elsewhere are ignored.
    pub netmask: Ipv4Addr,
    pub port: u16,
    /// TXT entries, `key=value`, each at most 255 bytes.
    pub txt: Vec<String>,
}

impl ServiceInfo {
    fn service_name(&self) -> String {
        format!("{}.local", self.service)
    }

    fn instance_name(&self) -> String {
        format!("{}.{}.local", self.instance, self.service)
    }

    fn host_name(&self) -> String {
        format!("{}.local", self.host)
    }

    fn subtype_name(&self, subtype: &str) -> String {
        format!("{subtype}._sub.{}.local", self.service)
    }
}

/// A question of a query: the name in lower case, the type, and whether a unicast answer was
/// asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Question {
    name: String,
    kind: u16,
    unicast: bool,
}

/// A query as read: its id and questions.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Query {
    id: u16,
    questions: Vec<Question>,
}

fn be16(packet: &[u8], at: usize) -> Option<u16> {
    let bytes = packet.get(at..at + 2)?;
    Some(u16::from_be_bytes([*bytes.first()?, *bytes.get(1)?]))
}

/// The name at `at`, lower case and dotted, and where the bytes after it start.
fn read_name(packet: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut after = None;
    let mut jumps = 0;
    loop {
        let len = *packet.get(at)?;
        match len {
            0 => {
                return Some((name, after.unwrap_or(at + 1)));
            }
            0xC0..=0xFF => {
                let target = usize::from(be16(packet, at)? & 0x3FFF);
                jumps += 1;
                // Backwards only: no loops, and no reading of what is not there yet.
                if jumps > MAX_JUMPS || target >= at {
                    return None;
                }
                after.get_or_insert(at + 2);
                at = target;
            }
            1..=63 => {
                let label = packet.get(at + 1..at + 1 + usize::from(len))?;
                if !name.is_empty() {
                    name.push('.');
                }
                // Labels of other names may hold any bytes; ours are ASCII, so others only
                // need to stay different.
                name.extend(label.iter().map(|byte| char::from(byte.to_ascii_lowercase())));
                if name.len() > MAX_NAME {
                    return None;
                }
                at += 1 + usize::from(len);
            }
            // 0x40 and 0x80: reserved label types.
            _ => return None,
        }
    }
}

/// The questions of a standard query; `None` for responses, other opcodes and broken packets.
fn read_query(packet: &[u8]) -> Option<Query> {
    let id = be16(packet, 0)?;
    let flags = be16(packet, 2)?;
    // A response, or an opcode other than QUERY.
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 {
        return None;
    }
    let count = usize::from(be16(packet, 4)?);
    let mut at = 12;
    let mut questions = Vec::new();
    for _ in 0..count.min(MAX_QUESTIONS) {
        let (name, next) = read_name(packet, at)?;
        let kind = be16(packet, next)?;
        let class = be16(packet, next + 2)?;
        at = next + 4;
        if class & !TOP_BIT == CLASS_IN || class & !TOP_BIT == TYPE_ANY {
            // A repeated question asks nothing new: the rest of the packet is not looked at.
            if questions.iter().any(|seen: &Question| seen.name == name && seen.kind == kind) {
                break;
            }
            questions.push(Question { name, kind, unicast: class & TOP_BIT != 0 });
        }
    }
    Some(Query { id, questions })
}

/// Appends `name` in wire form, uncompressed.
fn write_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|label| !label.is_empty()) {
        let label = label.as_bytes();
        let label = label.get(..63).unwrap_or(label);
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
}

/// One resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Record {
    Ptr { name: String, target: String },
    Srv { name: String, port: u16, target: String },
    Txt { name: String, entries: Vec<String> },
    A { name: String, ip: Ipv4Addr },
}

impl Record {
    fn write(&self, out: &mut Vec<u8>, ttl: Option<u32>, flush: bool) {
        let (name, kind, unique, default_ttl) = match self {
            Record::Ptr { name, .. } => (name, TYPE_PTR, false, OTHER_TTL),
            Record::Srv { name, .. } => (name, TYPE_SRV, true, HOST_TTL),
            Record::Txt { name, .. } => (name, TYPE_TXT, true, OTHER_TTL),
            Record::A { name, .. } => (name, TYPE_A, true, HOST_TTL),
        };
        write_name(out, name);
        out.extend_from_slice(&kind.to_be_bytes());
        let class = if unique && flush { CLASS_IN | TOP_BIT } else { CLASS_IN };
        out.extend_from_slice(&class.to_be_bytes());
        out.extend_from_slice(&ttl.unwrap_or(default_ttl).min(default_ttl).to_be_bytes());
        let mut data = Vec::new();
        match self {
            Record::Ptr { target, .. } => write_name(&mut data, target),
            Record::Srv { port, target, .. } => {
                data.extend_from_slice(&[0, 0, 0, 0]);
                data.extend_from_slice(&port.to_be_bytes());
                write_name(&mut data, target);
            }
            Record::Txt { entries, .. } => {
                for entry in entries {
                    let entry = entry.as_bytes();
                    let entry = entry.get(..255).unwrap_or(entry);
                    data.push(entry.len() as u8);
                    data.extend_from_slice(entry);
                }
                if entries.is_empty() {
                    data.push(0);
                }
            }
            Record::A { ip, .. } => data.extend_from_slice(&ip.octets()),
        }
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
}

/// Answers for one service instance.
#[derive(Debug, Clone)]
pub struct Responder {
    info: ServiceInfo,
}

/// A packet to send and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub packet: Vec<u8>,
    /// `None`: to the group.
    pub to: Option<SocketAddr>,
}

impl Responder {
    pub fn new(info: ServiceInfo) -> Self {
        Self { info }
    }

    fn srv(&self) -> Record {
        Record::Srv { name: self.info.instance_name(), port: self.info.port, target: self.info.host_name() }
    }

    fn txt(&self) -> Record {
        Record::Txt { name: self.info.instance_name(), entries: self.info.txt.clone() }
    }

    fn a(&self) -> Record {
        Record::A { name: self.info.host_name(), ip: self.info.ip }
    }

    fn pointers(&self) -> Vec<Record> {
        let instance = self.info.instance_name();
        let mut records = vec![
            Record::Ptr { name: SERVICES.to_string(), target: self.info.service_name() },
            Record::Ptr { name: self.info.service_name(), target: instance.clone() },
        ];
        records.extend(
            self.info
                .subtypes
                .iter()
                .map(|subtype| Record::Ptr { name: self.info.subtype_name(subtype), target: instance.clone() }),
        );
        records
    }

    /// Everything, as announced at start and withdrawn at the end.
    fn all(&self) -> Vec<Record> {
        let mut records = self.pointers();
        records.extend([self.srv(), self.txt(), self.a()]);
        records
    }

    /// The answers and additional records for `question`.
    fn answer(&self, question: &Question, answers: &mut Vec<Record>, additional: &mut Vec<Record>) {
        let wants = |kind: u16| question.kind == kind || question.kind == TYPE_ANY;
        let name = question.name.as_str();
        let lower = |text: String| text.to_ascii_lowercase();
        let instance_details = |additional: &mut Vec<Record>| additional.extend([self.srv(), self.txt(), self.a()]);
        if name == SERVICES && wants(TYPE_PTR) {
            answers.push(Record::Ptr { name: SERVICES.to_string(), target: self.info.service_name() });
        } else if name == lower(self.info.service_name()) && wants(TYPE_PTR) {
            answers.push(Record::Ptr { name: self.info.service_name(), target: self.info.instance_name() });
            instance_details(additional);
        } else if let Some(subtype) =
            self.info.subtypes.iter().find(|subtype| name == lower(self.info.subtype_name(subtype)))
        {
            if wants(TYPE_PTR) {
                answers.push(Record::Ptr { name: self.info.subtype_name(subtype), target: self.info.instance_name() });
                instance_details(additional);
            }
        } else if name == lower(self.info.instance_name()) {
            if wants(TYPE_SRV) {
                answers.push(self.srv());
                additional.push(self.a());
            }
            if wants(TYPE_TXT) {
                answers.push(self.txt());
            }
        } else if name == lower(self.info.host_name()) && wants(TYPE_A) {
            answers.push(self.a());
        }
    }

    /// Whether `from` is on the device's subnet.
    fn on_link(&self, from: SocketAddr) -> bool {
        let SocketAddr::V4(from) = from else { return false };
        let mask = u32::from(self.info.netmask);
        u32::from(*from.ip()) & mask == u32::from(self.info.ip) & mask
    }

    /// The reply to a packet from `from`, if it asks about us and comes from our subnet.
    pub fn reply(&self, packet: &[u8], from: SocketAddr) -> Option<Reply> {
        if !self.on_link(from) {
            return None;
        }
        let query = read_query(packet)?;
        let (mut found, mut found_additional) = (Vec::new(), Vec::new());
        for question in &query.questions {
            self.answer(question, &mut found, &mut found_additional);
        }
        // Each record once in the whole reply; additional records not among the answers.
        let mut answers: Vec<Record> = Vec::new();
        for record in found {
            if !answers.contains(&record) {
                answers.push(record);
            }
        }
        let mut additional: Vec<Record> = Vec::new();
        for record in found_additional {
            if !answers.contains(&record) && !additional.contains(&record) {
                additional.push(record);
            }
        }
        if answers.is_empty() {
            return None;
        }
        // A resolver that is no mDNS responder asks from another port (legacy unicast): it
        // gets the id and the questions back and short lives, without cache-flush bits.
        let legacy = from.port() != PORT;
        let mut out = Vec::new();
        out.extend_from_slice(&(if legacy { query.id } else { 0 }).to_be_bytes());
        out.extend_from_slice(&0x8400u16.to_be_bytes());
        let questions: &[Question] = if legacy { &query.questions } else { &[] };
        // The counts are filled in once it is known what fits.
        out.extend_from_slice(&[0; 8]);
        let mut written = [0u16; 3];
        for question in questions {
            let mut entry = Vec::new();
            write_name(&mut entry, &question.name);
            entry.extend_from_slice(&question.kind.to_be_bytes());
            entry.extend_from_slice(&CLASS_IN.to_be_bytes());
            if out.len() + entry.len() > MAX_REPLY {
                break;
            }
            out.extend_from_slice(&entry);
            written[0] += 1;
        }
        let ttl = legacy.then_some(LEGACY_TTL);
        for (section, records) in [(1, &answers), (2, &additional)] {
            for record in records {
                let mut entry = Vec::new();
                record.write(&mut entry, ttl, !legacy);
                if out.len() + entry.len() > MAX_REPLY {
                    break;
                }
                out.extend_from_slice(&entry);
                written[section] += 1;
            }
        }
        if written[1] == 0 {
            return None;
        }
        for (at, count) in [(4, written[0]), (6, written[1]), (10, written[2])] {
            out[at..at + 2].copy_from_slice(&count.to_be_bytes());
        }
        let unicast = legacy || query.questions.iter().all(|question| question.unicast);
        Some(Reply { packet: out, to: unicast.then_some(from) })
    }

    /// An unsolicited response with every record: the announcement, or with `goodbye` the
    /// withdrawal (TTL 0).
    pub fn announcement(&self, goodbye: bool) -> Vec<u8> {
        let records = self.all();
        let mut out = vec![0, 0, 0x84, 0, 0, 0];
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        for record in &records {
            record.write(&mut out, goodbye.then_some(0), true);
        }
        out
    }
}

/// A responder on a socket: the group joined on `interface`, non-blocking.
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
    ) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        if let Some(interface) = interface {
            socket.join_multicast_v4(&GROUP, &interface)?;
            socket.set_multicast_ttl_v4(255)?;
        }
        Ok(Self { socket, responder, group: SocketAddr::V4(group) })
    }

    pub fn port(&self) -> u16 {
        self.socket.local_addr().map(|address| address.port()).unwrap_or(0)
    }

    pub fn announce(&self, goodbye: bool) {
        let _ = self.socket.send_to(&self.responder.announcement(goodbye), self.group);
    }

    /// Answers the waiting queries, at most a few, so a flood cannot hold the caller.
    pub fn poll(&self) {
        let mut packet = [0u8; MAX_PACKET];
        for _ in 0..8 {
            let Ok((len, from)) = self.socket.recv_from(&mut packet) else { return };
            if let Some(reply) = self.responder.reply(packet.get(..len).unwrap_or_default(), from) {
                let _ = self.socket.send_to(&reply.packet, reply.to.unwrap_or(self.group));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> ServiceInfo {
        ServiceInfo {
            instance: "Paperust".into(),
            service: "_ipp._tcp".into(),
            subtypes: vec!["_universal".into()],
            host: "paperust".into(),
            ip: Ipv4Addr::new(192, 168, 4, 1),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            port: 631,
            txt: vec!["txtvers=1".into(), "rp=ipp/print".into()],
        }
    }

    fn query(id: u16, questions: &[(&str, u16, u16)]) -> Vec<u8> {
        let mut out = id.to_be_bytes().to_vec();
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&(questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for (name, kind, class) in questions {
            write_name(&mut out, name);
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&class.to_be_bytes());
        }
        out
    }

    /// The records of a response: name, type, ttl and rdata, read back.
    fn records(packet: &[u8]) -> Vec<(String, u16, u32, Vec<u8>)> {
        let questions = be16(packet, 4).unwrap();
        let count = be16(packet, 6).unwrap() + be16(packet, 8).unwrap() + be16(packet, 10).unwrap();
        let mut at = 12;
        for _ in 0..questions {
            at = read_name(packet, at).unwrap().1 + 4;
        }
        let mut out = Vec::new();
        for _ in 0..count {
            let (name, next) = read_name(packet, at).unwrap();
            let kind = be16(packet, next).unwrap();
            let ttl = u32::from_be_bytes(packet[next + 4..next + 8].try_into().unwrap());
            let len = usize::from(be16(packet, next + 8).unwrap());
            out.push((name, kind, ttl, packet[next + 10..next + 10 + len].to_vec()));
            at = next + 10 + len;
        }
        assert_eq!(at, packet.len());
        out
    }

    fn from_mdns() -> SocketAddr {
        SocketAddr::from(([192, 168, 4, 2], PORT))
    }

    #[test]
    fn the_service_and_its_subtype_are_answered_with_the_details() {
        let responder = Responder::new(info());
        for name in ["_ipp._tcp.local", "_universal._sub._IPP._tcp.local"] {
            let reply = responder.reply(&query(7, &[(name, TYPE_PTR, CLASS_IN)]), from_mdns()).unwrap();
            assert_eq!(reply.to, None, "to the group");
            assert_eq!(be16(&reply.packet, 0), Some(0));
            let found = records(&reply.packet);
            let kinds: Vec<u16> = found.iter().map(|record| record.1).collect();
            assert_eq!(kinds, [TYPE_PTR, TYPE_SRV, TYPE_TXT, TYPE_A]);
            assert_eq!(found[1].3[4..6], 631u16.to_be_bytes());
            assert_eq!(found[2].3, b"\x09txtvers=1\x0crp=ipp/print");
            assert_eq!(found[3].3, [192, 168, 4, 1]);
            assert_eq!(found[0].0, name.to_ascii_lowercase());
        }
        let host = responder.reply(&query(0, &[("PAPERUST.local", TYPE_A, CLASS_IN | TOP_BIT)]), from_mdns()).unwrap();
        assert_eq!(host.to, Some(from_mdns()), "a unicast answer was asked for");
        let services = responder.reply(&query(0, &[(SERVICES, TYPE_PTR, CLASS_IN)]), from_mdns()).unwrap();
        assert_eq!(records(&services.packet)[0].3, b"\x04_ipp\x04_tcp\x05local\x00");
        assert!(responder.reply(&query(0, &[("_http._tcp.local", TYPE_PTR, CLASS_IN)]), from_mdns()).is_none());
        assert!(responder.reply(&query(0, &[("paperust.local", 28, CLASS_IN)]), from_mdns()).is_none());
    }

    #[test]
    fn legacy_resolvers_get_their_question_back() {
        let responder = Responder::new(info());
        let from = SocketAddr::from(([192, 168, 4, 9], 40000));
        let reply = responder.reply(&query(0x1234, &[("Paperust._ipp._tcp.local", TYPE_ANY, CLASS_IN)]), from).unwrap();
        assert_eq!(reply.to, Some(from));
        assert_eq!(be16(&reply.packet, 0), Some(0x1234));
        assert_eq!(be16(&reply.packet, 4), Some(1));
        assert!(records(&reply.packet).iter().all(|record| record.2 <= LEGACY_TTL));
    }

    #[test]
    fn replies_are_bounded_and_off_link_queries_ignored() {
        let responder = Responder::new(info());
        // Every question twice, and asked again after a repeat: each record once.
        let all = [
            ("_ipp._tcp.local", TYPE_PTR, CLASS_IN),
            ("_universal._sub._ipp._tcp.local", TYPE_PTR, CLASS_IN),
            ("Paperust._ipp._tcp.local", TYPE_ANY, CLASS_IN),
            ("paperust.local", TYPE_A, CLASS_IN),
            ("_ipp._tcp.local", TYPE_PTR, CLASS_IN),
            (SERVICES, TYPE_PTR, CLASS_IN),
        ];
        let reply = responder.reply(&query(0, &all), from_mdns()).unwrap();
        let found = records(&reply.packet);
        for (index, record) in found.iter().enumerate() {
            assert!(!found[..index].contains(record), "{record:?} twice");
        }
        assert!(!found.iter().any(|record| record.0 == SERVICES), "not past the repeated question");
        assert!(reply.packet.len() <= MAX_REPLY);
        // A legacy query that echoes long questions still fits.
        let long = "a".repeat(60);
        let name = format!("{long}.{long}.{long}.{long}.local");
        let mut many: Vec<(&str, u16, u16)> = vec![(name.as_str(), TYPE_A, CLASS_IN); 1];
        many.push(("_ipp._tcp.local", TYPE_PTR, CLASS_IN));
        let reply = responder.reply(&query(1, &many), SocketAddr::from(([192, 168, 4, 9], 40000))).unwrap();
        assert!(reply.packet.len() <= MAX_REPLY);
        records(&reply.packet);
        // From another network: nothing, not even to the group.
        for from in [SocketAddr::from(([10, 0, 0, 2], PORT)), SocketAddr::from(([8, 8, 8, 8], 40000))] {
            assert!(responder.reply(&query(0, &all[..1]), from).is_none());
        }
    }

    #[test]
    fn announcements_and_goodbyes_carry_every_record() {
        let responder = Responder::new(info());
        let hello = records(&responder.announcement(false));
        assert_eq!(hello.len(), 6);
        assert!(hello.iter().all(|record| record.2 > 0));
        assert!(records(&responder.announcement(true)).iter().all(|record| record.2 == 0));
    }

    #[test]
    fn hostile_packets_are_ignored() {
        let responder = Responder::new(info());
        let mut response = query(0, &[("_ipp._tcp.local", TYPE_PTR, CLASS_IN)]);
        response[2] = 0x84;
        // A pointer to itself, a forward pointer, a reserved label type, a cut name, a name
        // longer than 255, a count larger than the questions, garbage.
        let mut looped = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 12, 0, 1];
        let forward = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 20, 0, 12, 0, 1, 0, 0, 3, b'a', b'b', b'c', 0];
        let reserved = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x41, 0, 0, 12, 0, 1];
        let cut = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, b'a'];
        let mut long = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for _ in 0..5 {
            long.push(63);
            long.extend_from_slice(&[b'a'; 63]);
        }
        long.extend_from_slice(&[0, 0, 12, 0, 1]);
        let mut many = query(0, &[("_ipp._tcp.local", TYPE_PTR, CLASS_IN)]);
        many[5] = 200;
        for packet in [&response, &looped, &forward, &reserved, &cut, &long, &many, &vec![0xFF; 11], &Vec::new()] {
            assert!(responder.reply(packet, from_mdns()).is_none(), "{packet:?}");
        }
        // A chain of backward pointers longer than the limit.
        looped = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        let mut previous = 12u16;
        for _ in 0..20 {
            let at = looped.len() as u16;
            looped.extend_from_slice(&(0xC000 | previous).to_be_bytes());
            previous = at;
        }
        let question = looped.len();
        looped.extend_from_slice(&(0xC000 | previous).to_be_bytes());
        looped.extend_from_slice(&[0, 12, 0, 1]);
        looped[12] = 0;
        assert!(read_name(&looped, question).is_none());
        // Every cut of a good query is safe.
        let good = query(0, &[("_ipp._tcp.local", TYPE_PTR, CLASS_IN), ("paperust.local", TYPE_A, CLASS_IN)]);
        for len in 0..good.len() {
            let _ = responder.reply(&good[..len], from_mdns());
        }
    }

    #[test]
    fn the_advertiser_answers_on_a_socket() {
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let std::net::SocketAddr::V4(group) = listener.local_addr().unwrap() else { unreachable!() };
        let local = ServiceInfo { ip: Ipv4Addr::LOCALHOST, netmask: Ipv4Addr::new(255, 0, 0, 0), ..info() };
        let advertiser =
            Advertiser::new(Responder::new(local), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), None, group).unwrap();
        advertiser.announce(false);
        let mut buf = [0u8; MAX_PACKET];
        let len = listener.recv(&mut buf).unwrap();
        assert_eq!(records(&buf[..len]).len(), 6);
        // A legacy query from the test socket is answered to it.
        let to = (Ipv4Addr::LOCALHOST, advertiser.port());
        listener.send_to(&query(9, &[("paperust.local", TYPE_A, CLASS_IN)]), to).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        listener.set_nonblocking(true).unwrap();
        let len = loop {
            advertiser.poll();
            if let Ok(len) = listener.recv(&mut buf) {
                break len;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        assert_eq!(be16(&buf, 0), Some(9));
        assert_eq!(records(&buf[..len])[0].3, [127, 0, 0, 1]);
    }
}
