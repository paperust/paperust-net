//! The DNS message format as mDNS uses it (RFC 1035, 4.1; RFC 6762, 18): names, questions and
//! resource records, read from hostile packets and written with name compression.
//!
//! Reading is bounded: a name follows at most [`MAX_JUMPS`] compression pointers, each pointing
//! strictly before itself, and is at most [`MAX_NAME`] bytes long in wire form, so every name
//! read ends; at most [`MAX_QUESTIONS`] questions and [`MAX_RECORDS`] records of a packet are
//! kept. Anything malformed fails the whole packet.

use std::cmp::Ordering;
use std::fmt;
use std::net::Ipv4Addr;

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_NSEC: u16 = 47;
pub const TYPE_ANY: u16 = 255;
pub const CLASS_IN: u16 = 1;
pub const CLASS_ANY: u16 = 255;
/// The cache-flush bit of a record's class, and the unicast-response bit of a question's.
pub const TOP_BIT: u16 = 0x8000;
/// Header flags: a response, and an authoritative answer.
pub const FLAG_RESPONSE: u16 = 0x8000;
pub const FLAG_AUTHORITATIVE: u16 = 0x0400;
/// The truncation bit: more known answers follow in other packets.
pub const FLAG_TRUNCATED: u16 = 0x0200;
const OPCODE_MASK: u16 = 0x7800;

/// Compression pointers followed in one name.
pub const MAX_JUMPS: usize = 16;
/// The longest name in wire form, the root's zero included (RFC 1035, 2.3.4).
pub const MAX_NAME: usize = 255;
/// Questions of a packet kept; the rest are read past.
pub const MAX_QUESTIONS: usize = 16;
/// Records of a packet kept, over all sections; the rest are read past.
pub const MAX_RECORDS: usize = 48;
/// The largest packet a writer makes without being told otherwise; leaves room for the IP and
/// UDP headers in an Ethernet frame (RFC 6762, 17).
pub const MAX_PACKET_OUT: usize = 1400;

/// Why a packet was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// It ends inside a field.
    Truncated,
    /// A label of a reserved type (0x40, 0x80), or a name or label too long.
    BadName,
    /// A compression pointer that does not point back, or one too many.
    BadPointer,
    /// A record whose data does not match its type.
    BadRecord,
}

fn be16(packet: &[u8], at: usize) -> Result<u16, WireError> {
    let bytes = packet.get(at..at.wrapping_add(2)).ok_or(WireError::Truncated)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn be32(packet: &[u8], at: usize) -> Result<u32, WireError> {
    let bytes = packet.get(at..at.wrapping_add(4)).ok_or(WireError::Truncated)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// A domain name in uncompressed wire form: labels of 1 to 63 bytes, each after its length,
/// and the root's zero. Compared without regard to ASCII case, as DNS compares names; the
/// length bytes are below `A`, so comparing the wire forms that way is exact.
#[derive(Clone)]
pub struct Name(Vec<u8>);

impl Name {
    /// The name of `labels`, each 1 to 63 bytes and any bytes (an instance label may hold
    /// spaces or dots), `None` if one is empty or too long or the name is.
    pub fn from_labels<'a>(labels: impl IntoIterator<Item = &'a str>) -> Option<Name> {
        let mut wire = Vec::new();
        for label in labels {
            let len = u8::try_from(label.len()).ok().filter(|len| (1..=63).contains(len))?;
            wire.push(len);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        (wire.len() <= MAX_NAME).then_some(Name(wire))
    }

    /// The name of a dotted string whose labels hold no dots, such as `_ipp._tcp.local`.
    pub fn new(dotted: &str) -> Option<Name> {
        Name::from_labels(dotted.split('.').filter(|label| !label.is_empty()))
    }

    /// `label` in front of `parent`.
    pub fn child(label: &str, parent: &Name) -> Option<Name> {
        let len = u8::try_from(label.len()).ok().filter(|len| (1..=63).contains(len))?;
        let mut wire = Vec::with_capacity(1 + label.len() + parent.0.len());
        wire.push(len);
        wire.extend_from_slice(label.as_bytes());
        wire.extend_from_slice(&parent.0);
        (wire.len() <= MAX_NAME).then_some(Name(wire))
    }

    /// The name at `start` of `packet` and where the bytes after it start.
    pub fn read(packet: &[u8], start: usize) -> Result<(Name, usize), WireError> {
        let mut wire = Vec::with_capacity(32);
        let mut at = start;
        let mut after = None;
        let mut jumps = 0;
        loop {
            let len = *packet.get(at).ok_or(WireError::Truncated)?;
            match len {
                0 => {
                    wire.push(0);
                    return Ok((Name(wire), after.unwrap_or(at + 1)));
                }
                1..=63 => {
                    let len = usize::from(len);
                    let label = packet.get(at + 1..at + 1 + len).ok_or(WireError::Truncated)?;
                    // Room for this label and the root's zero.
                    if wire.len() + 1 + len + 1 > MAX_NAME {
                        return Err(WireError::BadName);
                    }
                    wire.push(len as u8);
                    wire.extend_from_slice(label);
                    at += 1 + len;
                }
                0xC0..=0xFF => {
                    let target = usize::from(be16(packet, at)? & 0x3FFF);
                    jumps += 1;
                    // Strictly backwards: with the jump and length limits, every name ends.
                    if jumps > MAX_JUMPS || target >= at {
                        return Err(WireError::BadPointer);
                    }
                    after.get_or_insert(at + 2);
                    at = target;
                }
                // 0x40 and 0x80: reserved label types.
                _ => return Err(WireError::BadName),
            }
        }
    }

    /// The wire form, uncompressed.
    pub fn wire(&self) -> &[u8] {
        &self.0
    }

    /// The labels, first to last.
    pub fn labels(&self) -> Labels<'_> {
        Labels { rest: &self.0 }
    }

    /// The first label.
    pub fn first_label(&self) -> &[u8] {
        self.labels().next().unwrap_or_default()
    }

    /// The wire form in lower case, for comparisons that order names.
    fn lowered(&self) -> Vec<u8> {
        self.0.to_ascii_lowercase()
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Eq for Name {}

/// The labels of a [`Name`].
pub struct Labels<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (&len, rest) = self.rest.split_first()?;
        let label = rest.get(..usize::from(len)).filter(|label| !label.is_empty())?;
        self.rest = rest.get(usize::from(len)..).unwrap_or_default();
        Some(label)
    }
}

impl fmt::Display for Name {
    /// Dotted, with dots and backslashes in labels escaped and other bytes outside printable
    /// ASCII as `\DDD`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for label in self.labels() {
            for &byte in label {
                match byte {
                    b'.' | b'\\' => write!(f, "\\{}", char::from(byte))?,
                    0x21..=0x7E => write!(f, "{}", char::from(byte))?,
                    _ => write!(f, "\\{byte:03}")?,
                }
            }
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

/// A question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub kind: u16,
    /// The class without the unicast-response bit.
    pub class: u16,
    /// The unicast-response bit (a QU question, RFC 6762, 5.4).
    pub unicast: bool,
}

impl Question {
    /// Whether the question asks for records of `kind` and class IN.
    pub fn asks(&self, kind: u16) -> bool {
        (self.kind == kind || self.kind == TYPE_ANY) && (self.class == CLASS_IN || self.class == CLASS_ANY)
    }
}

/// The data of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Ptr(Name),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    /// The character strings, each after its length, as on the wire.
    Txt(Vec<u8>),
    /// The next name and the types present (RFC 4034, 4.1; the restricted form of RFC 6762,
    /// 6.1: one window, types below 256).
    Nsec {
        next: Name,
        types: Vec<u16>,
    },
    /// Any other type, read and kept as it came.
    Other(Vec<u8>),
}

impl RData {
    /// The TXT data of `entries` (`key=value`), each cut to 255 bytes; one empty string when
    /// there are none (RFC 6763, 6.1).
    pub fn txt(entries: &[String]) -> RData {
        let mut data = Vec::new();
        for entry in entries {
            let entry = entry.as_bytes();
            let entry = entry.get(..255).unwrap_or(entry);
            data.push(entry.len() as u8);
            data.extend_from_slice(entry);
        }
        if data.is_empty() {
            data.push(0);
        }
        RData::Txt(data)
    }

    /// The data in canonical form: names uncompressed and in lower case. Two records hold the
    /// same data when these are equal, and RFC 6762, 8.2 orders data by them.
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_to(&mut out, None);
        out
    }

    /// Appends the data, its names compressed through `names` if given, else uncompressed and
    /// lower case.
    fn write_to(&self, out: &mut Vec<u8>, mut names: Option<&mut Compression>) {
        let mut name = |out: &mut Vec<u8>, name: &Name| match names.as_deref_mut() {
            Some(names) => names.write(out, name),
            None => out.extend_from_slice(&name.lowered()),
        };
        match self {
            RData::A(ip) => out.extend_from_slice(&ip.octets()),
            RData::Ptr(target) => name(out, target),
            RData::Srv { priority, weight, port, target } => {
                out.extend_from_slice(&priority.to_be_bytes());
                out.extend_from_slice(&weight.to_be_bytes());
                out.extend_from_slice(&port.to_be_bytes());
                name(out, target);
            }
            RData::Txt(data) | RData::Other(data) => out.extend_from_slice(data),
            RData::Nsec { next, types } => {
                // Names in NSEC data are never compressed (RFC 4034, 4.1.1; RFC 6762, 18.14
                // allows it, but not every reader takes it).
                out.extend_from_slice(next.wire());
                let mut bitmap = [0u8; 32];
                let mut len = 0;
                for &kind in types.iter().filter(|&&kind| kind < 256) {
                    let byte = usize::from(kind / 8);
                    bitmap[byte] |= 0x80 >> (kind % 8);
                    len = len.max(byte + 1);
                }
                out.push(0);
                out.push(len as u8);
                out.extend_from_slice(&bitmap[..len]);
            }
        }
    }
}

/// A resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub kind: u16,
    /// The class without the cache-flush bit.
    pub class: u16,
    /// The cache-flush bit: the record is unique to its owner (RFC 6762, 10.2).
    pub flush: bool,
    pub ttl: u32,
    pub data: RData,
}

impl Record {
    /// A record of class IN.
    pub fn new(name: Name, kind: u16, flush: bool, ttl: u32, data: RData) -> Record {
        Record { name, kind, class: CLASS_IN, flush, ttl, data }
    }

    /// Whether `other` is the same record: name, type, class and data, whatever the TTL.
    pub fn same(&self, other: &Record) -> bool {
        self.kind == other.kind
            && self.class == other.class
            && self.name == other.name
            && self.data.canonical() == other.data.canonical()
    }

    /// The order of RFC 6762, 8.2.1: class, then type, then the data byte by byte.
    pub fn order(&self, other: &Record) -> Ordering {
        (self.class, self.kind)
            .cmp(&(other.class, other.kind))
            .then_with(|| self.data.canonical().cmp(&other.data.canonical()))
    }

    /// Reads the record at `at` and where the next one starts.
    fn read(packet: &[u8], at: usize) -> Result<(Record, usize), WireError> {
        let (name, at) = Name::read(packet, at)?;
        let kind = be16(packet, at)?;
        let class = be16(packet, at + 2)?;
        let ttl = be32(packet, at + 4)?;
        let len = usize::from(be16(packet, at + 8)?);
        let start = at + 10;
        let end = start + len;
        let data = packet.get(start..end).ok_or(WireError::Truncated)?;
        // Names in the data may point anywhere before them; they must end inside it.
        let name_in_data = |at: usize| -> Result<Name, WireError> {
            let (name, next) = Name::read(packet, at)?;
            if next != end {
                return Err(WireError::BadRecord);
            }
            Ok(name)
        };
        let data = match kind {
            TYPE_A => {
                let octets: [u8; 4] = data.try_into().map_err(|_| WireError::BadRecord)?;
                RData::A(Ipv4Addr::from(octets))
            }
            TYPE_PTR => RData::Ptr(name_in_data(start)?),
            TYPE_SRV => {
                if len < 7 {
                    return Err(WireError::BadRecord);
                }
                RData::Srv {
                    priority: be16(packet, start)?,
                    weight: be16(packet, start + 2)?,
                    port: be16(packet, start + 4)?,
                    target: name_in_data(start + 6)?,
                }
            }
            TYPE_TXT => RData::Txt(data.to_vec()),
            _ => RData::Other(data.to_vec()),
        };
        let record = Record { name, kind, class: class & !TOP_BIT, flush: class & TOP_BIT != 0, ttl, data };
        Ok((record, end))
    }
}

/// A packet as read: its header, the first [`MAX_QUESTIONS`] questions, and the first
/// [`MAX_RECORDS`] records of the other sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    /// Reads `packet`; any malformed part fails it whole.
    pub fn parse(packet: &[u8]) -> Result<Message, WireError> {
        let id = be16(packet, 0)?;
        let flags = be16(packet, 2)?;
        let counts = [be16(packet, 4)?, be16(packet, 6)?, be16(packet, 8)?, be16(packet, 10)?];
        let mut at = 12;
        let mut questions = Vec::new();
        for _ in 0..counts[0] {
            let (name, next) = Name::read(packet, at)?;
            let kind = be16(packet, next)?;
            let class = be16(packet, next + 2)?;
            at = next + 4;
            if questions.len() < MAX_QUESTIONS {
                questions.push(Question { name, kind, class: class & !TOP_BIT, unicast: class & TOP_BIT != 0 });
            }
        }
        let mut sections: [Vec<Record>; 3] = Default::default();
        let mut kept = 0;
        for (section, &count) in sections.iter_mut().zip(&counts[1..]) {
            for _ in 0..count {
                let (record, next) = Record::read(packet, at)?;
                at = next;
                if kept < MAX_RECORDS {
                    section.push(record);
                    kept += 1;
                }
            }
        }
        let [answers, authority, additional] = sections;
        Ok(Message { id, flags, questions, answers, authority, additional })
    }

    pub fn is_response(&self) -> bool {
        self.flags & FLAG_RESPONSE != 0
    }

    /// A standard query or response (opcode 0); mDNS ignores the others (RFC 6762, 18.3).
    pub fn is_standard(&self) -> bool {
        self.flags & OPCODE_MASK == 0
    }
}

/// The sections a record goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Answer,
    Authority,
    Additional,
}

/// The names written so far in a packet, as suffixes and where they start.
#[derive(Debug, Default)]
struct Compression {
    /// The wire form of each suffix written in full and its offset in the packet.
    suffixes: Vec<(Vec<u8>, u16)>,
}

impl Compression {
    /// Appends `name` to `out`, its longest suffix already written replaced by a pointer.
    fn write(&mut self, out: &mut Vec<u8>, name: &Name) {
        let wire = name.wire();
        // The start of each label, then the root.
        let mut starts = Vec::with_capacity(8);
        let mut at = 0;
        while let Some(&len) = wire.get(at) {
            if len == 0 {
                break;
            }
            starts.push(at);
            at += 1 + usize::from(len);
        }
        for (index, &start) in starts.iter().enumerate() {
            let suffix = &wire[start..];
            let found = self.suffixes.iter().find(|(known, _)| known.eq_ignore_ascii_case(suffix));
            if let Some(&(_, offset)) = found {
                self.remember(out.len(), wire, &starts[..index]);
                out.extend_from_slice(&wire[..start]);
                out.extend_from_slice(&(0xC000 | offset).to_be_bytes());
                return;
            }
        }
        self.remember(out.len(), wire, &starts);
        out.extend_from_slice(wire);
    }

    /// Records the suffixes of `wire` starting at `starts`, written from `base` on.
    fn remember(&mut self, base: usize, wire: &[u8], starts: &[usize]) {
        for &start in starts {
            // Pointers hold 14 bits; packets here are far smaller.
            if let Ok(offset) = u16::try_from(base + start)
                && offset < 0x4000
            {
                self.suffixes.push((wire[start..].to_vec(), offset));
            }
        }
    }
}

/// Builds a packet: questions, then records section by section, the counts filled in at the
/// end. A part that would take the packet past its limit is left out.
#[derive(Debug)]
pub struct Writer {
    out: Vec<u8>,
    names: Compression,
    counts: [u16; 4],
    limit: usize,
    /// Something was left out for want of room.
    full: bool,
}

impl Writer {
    /// A packet with `id` and `flags` of at most `limit` bytes.
    pub fn new(id: u16, flags: u16, limit: usize) -> Writer {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&[0; 8]);
        Writer { out, names: Compression::default(), counts: [0; 4], limit, full: false }
    }

    /// Adds a question; false if it did not fit.
    pub fn question(&mut self, question: &Question) -> bool {
        let mark = self.mark();
        self.names.write(&mut self.out, &question.name);
        self.out.extend_from_slice(&question.kind.to_be_bytes());
        let class = question.class | if question.unicast { TOP_BIT } else { 0 };
        self.out.extend_from_slice(&class.to_be_bytes());
        self.commit(mark, 0)
    }

    /// Adds `record` to `section` with `ttl` in place of its own if given; false if it did not
    /// fit. Records must come in section order.
    pub fn record(&mut self, section: Section, record: &Record, ttl: Option<u32>) -> bool {
        let mark = self.mark();
        self.names.write(&mut self.out, &record.name);
        self.out.extend_from_slice(&record.kind.to_be_bytes());
        let class = record.class | if record.flush { TOP_BIT } else { 0 };
        self.out.extend_from_slice(&class.to_be_bytes());
        self.out.extend_from_slice(&ttl.unwrap_or(record.ttl).to_be_bytes());
        let len_at = self.out.len();
        self.out.extend_from_slice(&[0, 0]);
        record.data.write_to(&mut self.out, Some(&mut self.names));
        let len = self.out.len() - len_at - 2;
        // Data never comes near 64 KiB here: the packet limit is far below.
        self.out[len_at..len_at + 2].copy_from_slice(&(len as u16).to_be_bytes());
        let index = match section {
            Section::Answer => 1,
            Section::Authority => 2,
            Section::Additional => 3,
        };
        self.commit(mark, index)
    }

    fn mark(&self) -> (usize, usize) {
        (self.out.len(), self.names.suffixes.len())
    }

    fn commit(&mut self, (len, names): (usize, usize), count: usize) -> bool {
        if self.out.len() > self.limit {
            self.out.truncate(len);
            self.names.suffixes.truncate(names);
            self.full = true;
            return false;
        }
        self.counts[count] += 1;
        true
    }

    /// The records (not questions) written so far.
    pub fn records(&self) -> usize {
        self.counts[1..].iter().map(|&count| usize::from(count)).sum()
    }

    /// The answers written so far.
    pub fn answers(&self) -> usize {
        usize::from(self.counts[1])
    }

    /// Whether something was left out for want of room.
    pub fn full(&self) -> bool {
        self.full
    }

    /// The packet.
    pub fn finish(mut self) -> Vec<u8> {
        for (index, count) in self.counts.iter().enumerate() {
            self.out[4 + 2 * index..6 + 2 * index].copy_from_slice(&count.to_be_bytes());
        }
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        Name::new(text).unwrap()
    }

    #[test]
    fn names_compare_without_case_and_print_escaped() {
        assert_eq!(name("Paperust.LOCAL"), name("paperust.local"));
        assert_ne!(name("paperust.local"), name("paperust-2.local"));
        let odd = Name::from_labels(["a.b", "c\\d", "é"]).unwrap();
        assert_eq!(odd.to_string(), "a\\.b.c\\\\d.\\195\\169.");
        assert!(Name::from_labels(["a"; 128]).is_none(), "too long");
        assert!(Name::from_labels([""]).is_none());
        assert!(Name::new(&"x".repeat(64)).is_none());
        assert_eq!(Name::from_labels([]).unwrap().wire(), [0]);
    }

    #[test]
    fn names_are_compressed_and_read_back() {
        let mut writer = Writer::new(0, FLAG_RESPONSE, MAX_PACKET_OUT);
        let srv = Record::new(
            name("Paperust._http._tcp.local"),
            TYPE_SRV,
            true,
            120,
            RData::Srv { priority: 0, weight: 0, port: 80, target: name("paperust.local") },
        );
        let ptr =
            Record::new(name("_http._tcp.local"), TYPE_PTR, false, 4500, RData::Ptr(name("Paperust._http._tcp.local")));
        let a = Record::new(name("PAPERUST.local"), TYPE_A, true, 120, RData::A(Ipv4Addr::new(10, 0, 0, 2)));
        for record in [&ptr, &srv, &a] {
            assert!(writer.record(Section::Answer, record, None));
        }
        let packet = writer.finish();
        // `local` once, `_http._tcp` once, the instance once; the host once (case aside).
        assert_eq!(packet.windows(6).filter(|window| window == b"\x05local").count(), 1);
        assert_eq!(packet.windows(6).filter(|window| window == b"\x05_http").count(), 1);
        assert!(packet.len() < 100, "{}", packet.len());
        let message = Message::parse(&packet).unwrap();
        assert_eq!(message.answers, [ptr, srv, a]);
    }

    #[test]
    fn a_writer_leaves_out_what_does_not_fit() {
        let mut writer = Writer::new(0, FLAG_RESPONSE, 80);
        let txt = Record::new(name("x.local"), TYPE_TXT, true, 1, RData::txt(&["a".repeat(30)]));
        assert!(writer.record(Section::Answer, &txt, None));
        assert!(!writer.record(Section::Answer, &txt, None));
        assert!(writer.full());
        let packet = writer.finish();
        assert!(packet.len() <= 80);
        assert_eq!(Message::parse(&packet).unwrap().answers.len(), 1);
    }

    #[test]
    fn nsec_lists_its_types() {
        let nsec = RData::Nsec { next: name("p.local"), types: vec![TYPE_TXT, TYPE_SRV] };
        let data = nsec.canonical();
        assert_eq!(&data[..9], b"\x01p\x05local\x00");
        assert_eq!(&data[9..], [0, 5, 0, 0, 0x80, 0, 0x40]);
        let host = RData::Nsec { next: name("p.local"), types: vec![TYPE_A] };
        assert_eq!(&host.canonical()[9..], [0, 1, 0x40]);
    }

    #[test]
    fn hostile_names_fail() {
        let header = [0u8, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let with = |name: &[u8]| {
            let mut packet = header.to_vec();
            packet.extend_from_slice(name);
            packet.extend_from_slice(&[0, 1, 0, 1]);
            packet
        };
        // A pointer to itself, forwards, a reserved label type, a cut label.
        assert_eq!(Message::parse(&with(&[0xC0, 12])), Err(WireError::BadPointer));
        assert_eq!(Message::parse(&with(&[0xC0, 20, 0, 0, 0, 0, 1, b'a', 0])), Err(WireError::BadPointer));
        assert_eq!(Message::parse(&with(&[0x41, 0])), Err(WireError::BadName));
        assert_eq!(Message::parse(&with(&[10, b'a'])).unwrap_err(), WireError::Truncated);
        // A label then a pointer back to it: the name repeats until the jumps run out.
        assert_eq!(Message::parse(&with(&[1, b'a', 0xC0, 12])), Err(WireError::BadPointer));
        // Longer than 255 bytes.
        let mut long = Vec::new();
        for _ in 0..5 {
            long.push(63);
            long.extend_from_slice(&[b'a'; 63]);
        }
        long.push(0);
        assert_eq!(Message::parse(&with(&long)), Err(WireError::BadName));
        // A chain of backward pointers longer than the limit.
        let mut chain = header.to_vec();
        chain.push(0);
        let mut previous = 12u16;
        for _ in 0..20 {
            let at = chain.len() as u16;
            chain.extend_from_slice(&(0xC000 | previous).to_be_bytes());
            previous = at;
        }
        let question = chain.len();
        chain.extend_from_slice(&(0xC000 | previous).to_be_bytes());
        assert_eq!(Name::read(&chain, question).unwrap_err(), WireError::BadPointer);
        // Every cut of a good packet fails cleanly.
        let mut writer = Writer::new(7, 0, MAX_PACKET_OUT);
        writer.question(&Question { name: name("a.b.local"), kind: TYPE_A, class: CLASS_IN, unicast: true });
        writer.record(
            Section::Answer,
            &Record::new(name("b.local"), TYPE_PTR, false, 9, RData::Ptr(name("a.b.local"))),
            None,
        );
        let packet = writer.finish();
        Message::parse(&packet).unwrap();
        for len in 0..packet.len() {
            assert!(Message::parse(&packet[..len]).is_err(), "{len}");
        }
    }

    #[test]
    fn records_with_bad_data_fail() {
        let mut packet = vec![0u8, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        packet.extend_from_slice(b"\x01a\x00\x00\x01\x00\x01\x00\x00\x00\x01\x00\x03\x01\x02\x03");
        assert_eq!(Message::parse(&packet), Err(WireError::BadRecord), "an A record of 3 bytes");
        let mut packet = vec![0u8, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        // A PTR whose name runs past its data.
        packet.extend_from_slice(b"\x01a\x00\x00\x0c\x00\x01\x00\x00\x00\x01\x00\x02\x01b\x00");
        assert_eq!(Message::parse(&packet), Err(WireError::BadRecord));
    }
}
