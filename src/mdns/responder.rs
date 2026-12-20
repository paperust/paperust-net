//! The responder itself, without sockets: packets and the time go in, packets to send come out.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::wire::{
    CLASS_IN, FLAG_AUTHORITATIVE, FLAG_RESPONSE, MAX_PACKET_OUT, Message, Name, Question, RData, Record, Section,
    TYPE_A, TYPE_ANY, TYPE_NSEC, TYPE_PTR, TYPE_SRV, TYPE_TXT, Writer,
};
use super::{PORT, Random};

/// Address and host records live this long, the rest 75 minutes (RFC 6762, 10); legacy
/// unicast answers get at most 10 s (6.7).
pub const HOST_TTL: u32 = 120;
pub const OTHER_TTL: u32 = 4500;
const LEGACY_TTL: u32 = 10;
/// The largest answer to a legacy resolver, which may not take more (RFC 1035, 4.2.1).
pub const MAX_LEGACY_REPLY: usize = 512;
/// Probes of a name, and the wait after each (RFC 6762, 8.1).
pub const PROBES: u8 = 3;
pub const PROBE_WAIT: Duration = Duration::from_millis(250);
/// Announcements of a name once it is ours, the first gap between them, doubled after each
/// (RFC 6762, 8.3).
pub const ANNOUNCEMENTS: u8 = 2;
pub const ANNOUNCE_GAP: Duration = Duration::from_secs(1);
/// A host that lost a simultaneous probe waits this long before probing again (RFC 6762, 8.2).
pub const LOST_TIEBREAK_WAIT: Duration = Duration::from_secs(1);
/// After [`MAX_CONFLICTS`] conflicts within [`CONFLICT_WINDOW`], probes wait this long (8.1).
const MAX_CONFLICTS: usize = 15;
const CONFLICT_WINDOW: Duration = Duration::from_secs(10);
const CONFLICT_WAIT: Duration = Duration::from_secs(5);
/// Renames tried before a name is given up: `paperust-2` to `paperust-99`.
const MAX_RENAMES: u32 = 98;
/// Answers holding shared records wait a random 20 to 120 ms, so that the answers of several
/// responders do not collide (RFC 6762, 6).
const SHARED_DELAY_MIN: u64 = 20;
const SHARED_DELAY_SPAN: u64 = 100;
/// Answers waiting to go, at most; a flood of queries cannot queue more.
const MAX_QUEUED: usize = 8;
/// Goodbyes waiting to go, at most, besides the answers: a goodbye is never dropped for answers.
const MAX_GOODBYES: usize = MAX_SERVICES + 1;
/// A record is multicast at most once a second, except to defend a name against a probe (RFC
/// 6762, 6), so that a flood of queries cannot make the responder flood the link.
pub const MULTICAST_GAP: Duration = Duration::from_secs(1);
/// Services registered at most.
pub const MAX_SERVICES: usize = 4;

/// The meta-query that lists the service types (RFC 6763, 9).
const SERVICES: &str = "_services._dns-sd._udp.local";

/// A service to advertise: one instance of one type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// The instance label as people read it, such as `Paperust`; renamed `Paperust (2)` and on
    /// when another device has it.
    pub instance: String,
    /// The service type, such as `_ipp._tcp`; one instance per type.
    pub kind: String,
    /// Subtypes, such as `_universal`.
    pub subtypes: Vec<String>,
    pub port: u16,
    /// TXT entries, `key=value`, each at most 255 bytes.
    pub txt: Vec<String>,
}

/// A packet to send and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmit {
    pub packet: Vec<u8>,
    /// `None`: to the group.
    pub to: Option<SocketAddr>,
}

/// Where a unique name is in its life (RFC 6762, 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// `sent` probes have gone; the next step is due at the name's `due`.
    Probing { sent: u8 },
    /// The name is ours; `sent` announcements have gone.
    Announcing { sent: u8 },
    /// Announced; answered until removed.
    Ready,
    /// No free name was found: nothing is answered for it.
    GaveUp,
}

#[derive(Debug, Clone, Copy)]
struct Life {
    phase: Phase,
    due: Instant,
}

impl Life {
    fn probing(due: Instant) -> Self {
        Life { phase: Phase::Probing { sent: 0 }, due }
    }

    /// Ours: answered (announcing or announced).
    fn owned(&self) -> bool {
        matches!(self.phase, Phase::Announcing { .. } | Phase::Ready)
    }

    /// Announced at least once: others may have its records in their caches.
    fn announced(&self) -> bool {
        matches!(self.phase, Phase::Announcing { sent: 1.. } | Phase::Ready)
    }
}

#[derive(Debug, Clone)]
struct Entry {
    service: Service,
    /// The instance label now, after renames.
    instance: String,
    renames: u32,
    life: Life,
}

/// A record as the multicast rate limit tells records apart: its name and type.
type RecordKey = (Name, u16);

fn key(record: &Record) -> RecordKey {
    (record.name.clone(), record.kind)
}

/// A packet waiting for its time.
#[derive(Debug)]
struct Queued {
    at: Instant,
    transmit: Transmit,
    /// The types of the services whose records it holds: removing one drops it.
    kinds: Vec<String>,
    /// The records it multicasts, for the rate limit.
    keys: Vec<RecordKey>,
    goodbye: bool,
}

/// An mDNS responder for one host name and address and a registry of services (RFC 6762,
/// RFC 6763). It probes its names before it uses them and renames them when another device
/// has them (`paperust-2.local`, `Paperust (2)`), announces them, answers queries for them
/// (with known-answer suppression), and says goodbye when a service or the responder goes.
///
/// It does no I/O: [`Responder::handle`] takes a packet that came, [`Responder::poll`] gives
/// the next packet to send, [`Responder::next_due`] when to call it again.
#[derive(Debug)]
pub struct Responder {
    base_host: String,
    host: String,
    host_renames: u32,
    host_life: Life,
    ip: Ipv4Addr,
    netmask: Ipv4Addr,
    entries: Vec<Entry>,
    /// Packets that wait for their time: delayed answers and goodbyes.
    queue: Vec<Queued>,
    /// When each record was last multicast, within the last [`MULTICAST_GAP`].
    multicast: Vec<(RecordKey, Instant)>,
    conflicts: Vec<Instant>,
    random: Random,
}

impl Responder {
    /// A responder for the host label `host` (`paperust` for `paperust.local`) at `ip` on a
    /// subnet of `netmask`; queries from elsewhere are ignored. `None` for a label that cannot
    /// be a name. The first probe goes within 250 ms of `now`.
    pub fn new(host: &str, ip: Ipv4Addr, netmask: Ipv4Addr, random: Random, now: Instant) -> Option<Self> {
        Name::new(&format!("{host}.local")).filter(|name| name.labels().count() == 2)?;
        let mut responder = Responder {
            base_host: host.to_string(),
            host: host.to_string(),
            host_renames: 0,
            host_life: Life::probing(now),
            ip,
            netmask,
            entries: Vec::new(),
            queue: Vec::new(),
            multicast: Vec::new(),
            conflicts: Vec::new(),
            random,
        };
        responder.host_life.due = now + responder.random_delay(0, PROBE_WAIT.as_millis() as u64);
        Some(responder)
    }

    /// The host label now, after renames: `paperust` or `paperust-2`.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Whether the host name is ours: probed and not lost since.
    pub fn host_ready(&self) -> bool {
        self.host_life.owned()
    }

    /// The instance label of the service of type `kind` now, after renames.
    pub fn instance(&self, kind: &str) -> Option<&str> {
        self.entry(kind).map(|entry| entry.instance.as_str())
    }

    /// Whether the service of type `kind` is announced or being announced.
    pub fn service_ready(&self, kind: &str) -> bool {
        self.entry(kind).is_some_and(|entry| entry.life.owned())
    }

    /// The services registered.
    pub fn services(&self) -> impl Iterator<Item = &Service> {
        self.entries.iter().map(|entry| &entry.service)
    }

    fn entry(&self, kind: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.service.kind.eq_ignore_ascii_case(kind))
    }

    /// Registers `service`, or replaces the one of its type (which says goodbye first if it
    /// changed). Its instance name is probed before it is used. False if its names cannot be
    /// names or [`MAX_SERVICES`] are registered.
    pub fn add(&mut self, service: Service, now: Instant) -> bool {
        if let Some(entry) = self.entry(&service.kind) {
            if entry.service == service {
                return true;
            }
            self.remove(&service.kind.clone(), now);
        }
        let valid = Name::from_labels([service.instance.as_str()]).is_some()
            && service_name(&service.kind).is_some()
            && service.subtypes.iter().all(|subtype| subtype_name(subtype, &service.kind).is_some());
        if !valid || self.entries.len() >= MAX_SERVICES {
            return false;
        }
        let due = now + self.random_delay(0, PROBE_WAIT.as_millis() as u64);
        let instance = service.instance.clone();
        self.entries.push(Entry { service, instance, renames: 0, life: Life::probing(due) });
        true
    }

    /// Removes the service of type `kind`; one that was announced says goodbye. Answers still
    /// waiting that hold its records are dropped; the others go.
    pub fn remove(&mut self, kind: &str, now: Instant) {
        let Some(index) = self.entries.iter().position(|entry| entry.service.kind.eq_ignore_ascii_case(kind)) else {
            return;
        };
        let entry = self.entries.remove(index);
        self.queue
            .retain(|queued| queued.goodbye || !queued.kinds.iter().any(|queued| queued.eq_ignore_ascii_case(kind)));
        if entry.life.announced() {
            let records = self.service_records(&entry);
            if let Some(packet) = unsolicited(&records, Some(0)) {
                let goodbyes = self.queue.iter().filter(|queued| queued.goodbye).count();
                if goodbyes < MAX_GOODBYES {
                    let transmit = Transmit { packet, to: None };
                    self.queue.push(Queued { at: now, transmit, kinds: Vec::new(), keys: Vec::new(), goodbye: true });
                }
            }
        }
    }

    /// The goodbye of everything announced (TTL 0), to send as the responder stops; nothing is
    /// answered afterwards.
    pub fn goodbye(&mut self) -> Option<Transmit> {
        let mut records = Vec::new();
        for entry in &self.entries {
            if entry.life.announced() {
                records.extend(self.service_records(entry));
            }
        }
        if self.host_life.announced() {
            records.extend(self.host_records());
        }
        self.entries.clear();
        self.host_life.phase = Phase::GaveUp;
        self.queue.clear();
        unsolicited(&records, Some(0)).map(|packet| Transmit { packet, to: None })
    }

    /// When [`Responder::poll`] has something to send next.
    pub fn next_due(&self) -> Option<Instant> {
        let stepping = |life: &Life| matches!(life.phase, Phase::Probing { .. } | Phase::Announcing { .. });
        // Services announce once the host name is ours.
        let host_owned = self.host_life.owned();
        let services = self
            .entries
            .iter()
            .map(|entry| &entry.life)
            .filter(|life| host_owned || matches!(life.phase, Phase::Probing { .. }));
        let lives = std::iter::once(&self.host_life).chain(services);
        lives.filter(|life| stepping(life)).map(|life| life.due).chain(self.queue.iter().map(|queued| queued.at)).min()
    }

    /// The next packet to send by `now`: a waiting answer or goodbye, a probe, an
    /// announcement. Call until `None`.
    pub fn poll(&mut self, now: Instant) -> Option<Transmit> {
        if let Some(index) = self.queue.iter().position(|queued| queued.at <= now) {
            let queued = self.queue.remove(index);
            if queued.transmit.to.is_none() {
                self.multicast_sent(queued.keys, now);
            }
            return Some(queued.transmit);
        }
        self.step_lives(now);
        if let Some(probe) = self.probe(now) {
            return Some(probe);
        }
        self.announce(now)
    }

    /// Moves names whose last probe went unanswered to announcing.
    fn step_lives(&mut self, now: Instant) {
        let lives = std::iter::once(&mut self.host_life).chain(self.entries.iter_mut().map(|entry| &mut entry.life));
        for life in lives {
            if life.phase == (Phase::Probing { sent: PROBES }) && life.due <= now {
                *life = Life { phase: Phase::Announcing { sent: 0 }, due: now };
            }
        }
    }

    /// One probe for every name due: its questions (QU on the first) and the records it would
    /// own in the authority section (RFC 6762, 8.1, 8.2).
    fn probe(&mut self, now: Instant) -> Option<Transmit> {
        let due = |life: &Life| matches!(life.phase, Phase::Probing { sent } if sent < PROBES) && life.due <= now;
        let host = due(&self.host_life);
        let entries: Vec<usize> = (0..self.entries.len()).filter(|&index| due(&self.entries[index].life)).collect();
        if !host && entries.is_empty() {
            return None;
        }
        let mut names = Vec::new();
        let mut records = Vec::new();
        if host {
            names.push((self.host_name(), self.host_life.phase == Phase::Probing { sent: 0 }));
            records.extend(self.host_unique());
        }
        for &index in &entries {
            let entry = &self.entries[index];
            names.push((self.instance_name(entry), entry.life.phase == Phase::Probing { sent: 0 }));
            records.extend(self.instance_unique(entry));
        }
        let mut writer = Writer::new(0, 0, MAX_PACKET_OUT);
        for (name, first) in names.into_iter().filter_map(|(name, first)| Some((name?, first))) {
            writer.question(&Question { name, kind: TYPE_ANY, class: CLASS_IN, unicast: first });
        }
        for record in &records {
            writer.record(Section::Authority, record, None);
        }
        let step = |life: &mut Life| {
            if let Phase::Probing { sent } = life.phase {
                *life = Life { phase: Phase::Probing { sent: sent + 1 }, due: now + PROBE_WAIT };
            }
        };
        if host {
            step(&mut self.host_life);
        }
        for index in entries {
            step(&mut self.entries[index].life);
        }
        Some(Transmit { packet: writer.finish(), to: None })
    }

    /// One announcement of every name due (RFC 6762, 8.3). Services wait for the host name.
    fn announce(&mut self, now: Instant) -> Option<Transmit> {
        let due = |life: &Life| matches!(life.phase, Phase::Announcing { .. }) && life.due <= now;
        let host = due(&self.host_life);
        let host_owned = self.host_life.owned();
        let entries: Vec<usize> =
            (0..self.entries.len()).filter(|&index| host_owned && due(&self.entries[index].life)).collect();
        if !host && entries.is_empty() {
            return None;
        }
        let mut records = Vec::new();
        if host {
            records.extend(self.host_records());
        }
        for &index in &entries {
            records.extend(self.service_records(&self.entries[index]));
        }
        let step = |life: &mut Life| {
            if let Phase::Announcing { sent } = life.phase {
                let sent = sent + 1;
                *life = if sent >= ANNOUNCEMENTS {
                    Life { phase: Phase::Ready, due: now }
                } else {
                    Life { phase: Phase::Announcing { sent }, due: now + ANNOUNCE_GAP * (1 << (sent - 1)) }
                };
            }
        };
        if host {
            step(&mut self.host_life);
        }
        for index in entries {
            step(&mut self.entries[index].life);
        }
        self.multicast_sent(records.iter().map(key).collect(), now);
        unsolicited(&records, None).map(|packet| Transmit { packet, to: None })
    }

    /// Notes that the records of `keys` were multicast at `now`.
    fn multicast_sent(&mut self, keys: Vec<RecordKey>, now: Instant) {
        self.multicast.retain(|(key, at)| now.duration_since(*at) < MULTICAST_GAP && !keys.contains(key));
        self.multicast.extend(keys.into_iter().map(|key| (key, now)));
    }

    /// Whether `record` went out by multicast within the last [`MULTICAST_GAP`], or waits to.
    fn multicast_recently(&self, record: &Record, now: Instant) -> bool {
        let key = key(record);
        self.multicast.iter().any(|(sent, at)| *sent == key && now.duration_since(*at) < MULTICAST_GAP)
            || self.queue.iter().any(|queued| queued.transmit.to.is_none() && queued.keys.contains(&key))
    }

    /// Takes a packet from `from`: answers a query about our names, or notes a conflict in a
    /// response or a probe. Packets from outside the subnet are ignored (RFC 6762, 11), so the
    /// responder cannot be made to send to a third party.
    pub fn handle(&mut self, packet: &[u8], from: SocketAddr, now: Instant) {
        if !self.on_link(from) {
            return;
        }
        let Ok(message) = Message::parse(packet) else { return };
        if !message.is_standard() {
            return;
        }
        if message.is_response() {
            self.check_response(&message, now);
        } else {
            self.check_probe(&message, now);
            self.answer(&message, from, now);
        }
    }

    fn on_link(&self, from: SocketAddr) -> bool {
        let SocketAddr::V4(from) = from else { return false };
        let mask = u32::from(self.netmask);
        u32::from(*from.ip()) & mask == u32::from(self.ip) & mask
    }

    /// A response that holds records of a name we probe, or other data for a unique record
    /// we own, is a conflict (RFC 6762, 8.1, 9). Goodbyes are not.
    fn check_response(&mut self, message: &Message, now: Instant) {
        let records: Vec<&Record> = message.answers.iter().chain(&message.additional).filter(|r| r.ttl > 0).collect();
        if records.is_empty() {
            return;
        }
        if let Some(host) = self.host_name() {
            let ours = self.host_unique();
            if conflicts(&self.host_life, &host, &ours, &records) {
                self.host_conflict(now);
            }
        }
        for index in 0..self.entries.len() {
            let entry = &self.entries[index];
            let Some(name) = self.instance_name(entry) else { continue };
            let ours = self.instance_unique(entry);
            if conflicts(&entry.life, &name, &ours, &records) {
                self.service_conflict(index, now);
            }
        }
    }

    /// A probe of another host for a name we probe too: the lexicographically later set of
    /// records wins; the loser waits a second and probes again (RFC 6762, 8.2).
    fn check_probe(&mut self, message: &Message, now: Instant) {
        if message.authority.is_empty() {
            return;
        }
        let lost = |life: &Life, name: Option<Name>, ours: Vec<Record>| -> bool {
            let Some(name) = name else { return false };
            if !matches!(life.phase, Phase::Probing { .. }) {
                return false;
            }
            let theirs: Vec<&Record> = message.authority.iter().filter(|record| record.name == name).collect();
            !theirs.is_empty() && tiebreak(&ours, &theirs) == std::cmp::Ordering::Less
        };
        if lost(&self.host_life, self.host_name(), self.host_unique()) {
            self.host_life = Life::probing(now + LOST_TIEBREAK_WAIT);
        }
        for index in 0..self.entries.len() {
            let entry = &self.entries[index];
            if lost(&entry.life, self.instance_name(entry), self.instance_unique(entry)) {
                self.entries[index].life = Life::probing(now + LOST_TIEBREAK_WAIT);
            }
        }
    }

    /// Notes a conflict; the next probe waits longer once they come too often.
    fn conflict_wait(&mut self, now: Instant) -> Instant {
        self.conflicts.retain(|at| now.duration_since(*at) < CONFLICT_WINDOW);
        self.conflicts.push(now);
        if self.conflicts.len() > MAX_CONFLICTS {
            now + CONFLICT_WAIT
        } else {
            now + self.random_delay(0, PROBE_WAIT.as_millis() as u64)
        }
    }

    /// The host name is another's: while probing, take the next name; once owned, probe it
    /// again (RFC 6762, 9). Services already announced are announced again with the new name.
    fn host_conflict(&mut self, now: Instant) {
        let due = self.conflict_wait(now);
        if matches!(self.host_life.phase, Phase::Probing { .. }) {
            self.host_renames += 1;
            if self.host_renames > MAX_RENAMES {
                self.host_life.phase = Phase::GaveUp;
                return;
            }
            self.host = format!("{}-{}", self.base_host, self.host_renames + 1);
            for entry in &mut self.entries {
                if entry.life.owned() {
                    entry.life = Life { phase: Phase::Announcing { sent: 0 }, due };
                }
            }
        }
        self.host_life = Life::probing(due);
    }

    fn service_conflict(&mut self, index: usize, now: Instant) {
        let due = self.conflict_wait(now);
        let entry = &mut self.entries[index];
        if matches!(entry.life.phase, Phase::Probing { .. }) {
            entry.renames += 1;
            if entry.renames > MAX_RENAMES {
                entry.life.phase = Phase::GaveUp;
                return;
            }
            entry.instance = format!("{} ({})", entry.service.instance, entry.renames + 1);
            if Name::from_labels([entry.instance.as_str()]).is_none() {
                entry.life.phase = Phase::GaveUp;
                return;
            }
        }
        entry.life = Life::probing(due);
    }

    /// The names we own (the host, the instances) that the authority section of `message`
    /// claims: a probe that conflicts with us.
    fn probed_own_names(&self, message: &Message) -> Vec<Name> {
        if message.authority.is_empty() {
            return Vec::new();
        }
        let host = self.host_name().filter(|_| self.host_life.owned());
        let instances =
            self.entries.iter().filter(|entry| entry.life.owned()).filter_map(|entry| self.instance_name(entry));
        host.into_iter()
            .chain(instances)
            .filter(|name| message.authority.iter().any(|record| record.name == *name))
            .collect()
    }

    /// Answers the questions of a query about names we own, leaving out the answers the
    /// asker already knows (RFC 6762, 7.1).
    fn answer(&mut self, message: &Message, from: SocketAddr, now: Instant) {
        // A resolver that is no mDNS responder asks from another port (legacy unicast, RFC
        // 6762, 6.7): it gets the id and the questions back, short lives, no cache-flush bits.
        let legacy = from.port() != PORT;
        let mut answers: Vec<Record> = Vec::new();
        let mut additional: Vec<Record> = Vec::new();
        for question in &message.questions {
            self.answer_question(question, &mut answers, &mut additional);
        }
        let known = |record: &Record| {
            message.answers.iter().any(|known| known.same(record) && u64::from(known.ttl) * 2 >= u64::from(record.ttl))
        };
        dedup(&mut answers);
        answers.retain(|record| !known(record));
        dedup(&mut additional);
        additional.retain(|record| !known(record) && !answers.iter().any(|answer| answer.same(record)));
        let unicast = legacy || message.questions.iter().all(|question| question.unicast);
        // A probe for a name we own is defended at once whatever was sent (RFC 6762, 6, 8.1):
        // only the answers of that name. Anything else, a "probe" for other names included,
        // waits out the one multicast a second.
        if !unicast {
            let defended = self.probed_own_names(message);
            answers.retain(|record| defended.contains(&record.name) || !self.multicast_recently(record, now));
            additional.retain(|record| !self.multicast_recently(record, now));
        }
        if answers.is_empty() {
            return;
        }
        let shared = answers.iter().any(|record| !record.flush);
        let (id, limit, ttl) =
            if legacy { (message.id, MAX_LEGACY_REPLY, Some(LEGACY_TTL)) } else { (0, MAX_PACKET_OUT, None) };
        let mut writer = Writer::new(id, FLAG_RESPONSE | FLAG_AUTHORITATIVE, limit);
        if legacy {
            for question in &message.questions {
                let question = Question { unicast: false, ..question.clone() };
                if !writer.question(&question) {
                    break;
                }
            }
        }
        for (section, records) in [(Section::Answer, &answers), (Section::Additional, &additional)] {
            for record in records {
                let record = if legacy { Record { flush: false, ..record.clone() } } else { record.clone() };
                let ttl = ttl.map(|ttl| ttl.min(record.ttl));
                writer.record(section, &record, ttl);
            }
        }
        if writer.answers() == 0 {
            return;
        }
        let transmit = Transmit { packet: writer.finish(), to: unicast.then_some(from) };
        // Answers to one asker and answers of unique records only go at once (RFC 6762, 6).
        let at = if unicast || !shared { now } else { now + self.random_delay(SHARED_DELAY_MIN, SHARED_DELAY_SPAN) };
        let sent: Vec<&Record> = answers.iter().chain(&additional).collect();
        let kinds = self
            .entries
            .iter()
            .filter(|entry| {
                let records = self.service_records(entry);
                sent.iter().any(|record| records.iter().any(|own| own.same(record)))
            })
            .map(|entry| entry.service.kind.clone())
            .collect();
        let keys = if unicast { Vec::new() } else { sent.iter().map(|record| key(record)).collect() };
        if self.queue.iter().filter(|queued| !queued.goodbye).count() < MAX_QUEUED {
            self.queue.push(Queued { at, transmit, kinds, keys, goodbye: false });
        }
    }

    fn answer_question(&self, question: &Question, answers: &mut Vec<Record>, additional: &mut Vec<Record>) {
        let host_owned = self.host_life.owned();
        let host_records = || if host_owned { self.host_records() } else { Vec::new() };
        if let Some(host) = self.host_name().filter(|host| host_owned && *host == question.name) {
            let [a, nsec] = self.host_records_pair(host);
            if question.asks(TYPE_A) {
                answers.push(a);
                additional.push(nsec);
            } else {
                // A type the host has not, such as AAAA: say so (RFC 6762, 6.1).
                answers.push(nsec);
            }
            return;
        }
        if Name::new(SERVICES).is_some_and(|services| services == question.name) && question.asks(TYPE_PTR) {
            for entry in self.entries.iter().filter(|entry| entry.life.owned()) {
                if let (Some(services), Some(kind)) = (Name::new(SERVICES), service_name(&entry.service.kind)) {
                    answers.push(Record::new(services, TYPE_PTR, false, OTHER_TTL, RData::Ptr(kind)));
                }
            }
            return;
        }
        for entry in self.entries.iter().filter(|entry| entry.life.owned()) {
            let Some(instance) = self.instance_name(entry) else { continue };
            let browsed = service_name(&entry.service.kind).is_some_and(|kind| kind == question.name)
                || entry.service.subtypes.iter().any(|subtype| {
                    subtype_name(subtype, &entry.service.kind).is_some_and(|name| name == question.name)
                });
            if browsed {
                if question.asks(TYPE_PTR) {
                    answers.push(Record::new(question.name.clone(), TYPE_PTR, false, OTHER_TTL, RData::Ptr(instance)));
                    // The details of the instance and its host (RFC 6763, 12.1).
                    additional.extend(self.instance_unique(entry));
                    additional.extend(self.instance_nsec(entry));
                    additional.extend(host_records());
                }
                continue;
            }
            if instance == question.name {
                let [srv, txt] = self.instance_pair(entry, instance);
                let mut any = false;
                if question.asks(TYPE_SRV) {
                    answers.push(srv);
                    additional.extend(host_records());
                    any = true;
                }
                if question.asks(TYPE_TXT) {
                    answers.push(txt);
                    any = true;
                }
                if !any {
                    answers.extend(self.instance_nsec(entry));
                } else {
                    additional.extend(self.instance_nsec(entry));
                }
            }
        }
    }

    fn host_name(&self) -> Option<Name> {
        Name::new(&format!("{}.local", self.host))
    }

    fn instance_name(&self, entry: &Entry) -> Option<Name> {
        Name::child(&entry.instance, &service_name(&entry.service.kind)?)
    }

    fn host_records_pair(&self, host: Name) -> [Record; 2] {
        let a = Record::new(host.clone(), TYPE_A, true, HOST_TTL, RData::A(self.ip));
        let nsec =
            Record::new(host.clone(), TYPE_NSEC, true, HOST_TTL, RData::Nsec { next: host, types: vec![TYPE_A] });
        [a, nsec]
    }

    /// The host's address and the NSEC that says it has no other.
    fn host_records(&self) -> Vec<Record> {
        self.host_name().map(|host| self.host_records_pair(host).to_vec()).unwrap_or_default()
    }

    /// The records a probe of the host name proposes.
    fn host_unique(&self) -> Vec<Record> {
        self.host_records().into_iter().filter(|record| record.kind == TYPE_A).collect()
    }

    fn instance_pair(&self, entry: &Entry, instance: Name) -> [Record; 2] {
        let target = self.host_name().unwrap_or_else(|| instance.clone());
        let srv = Record::new(
            instance.clone(),
            TYPE_SRV,
            true,
            HOST_TTL,
            RData::Srv { priority: 0, weight: 0, port: entry.service.port, target },
        );
        let txt = Record::new(instance, TYPE_TXT, true, OTHER_TTL, RData::txt(&entry.service.txt));
        [srv, txt]
    }

    /// The SRV and TXT records of an instance: what a probe of its name proposes.
    fn instance_unique(&self, entry: &Entry) -> Vec<Record> {
        self.instance_name(entry).map(|instance| self.instance_pair(entry, instance).to_vec()).unwrap_or_default()
    }

    fn instance_nsec(&self, entry: &Entry) -> Option<Record> {
        let instance = self.instance_name(entry)?;
        let types = vec![TYPE_TXT, TYPE_SRV];
        Some(Record::new(instance.clone(), TYPE_NSEC, true, HOST_TTL, RData::Nsec { next: instance, types }))
    }

    /// Every record of a service: the pointers, then its own.
    fn service_records(&self, entry: &Entry) -> Vec<Record> {
        let (Some(kind), Some(instance)) = (service_name(&entry.service.kind), self.instance_name(entry)) else {
            return Vec::new();
        };
        let mut records = Vec::new();
        if let Some(services) = Name::new(SERVICES) {
            records.push(Record::new(services, TYPE_PTR, false, OTHER_TTL, RData::Ptr(kind.clone())));
        }
        records.push(Record::new(kind, TYPE_PTR, false, OTHER_TTL, RData::Ptr(instance.clone())));
        for subtype in &entry.service.subtypes {
            if let Some(name) = subtype_name(subtype, &entry.service.kind) {
                records.push(Record::new(name, TYPE_PTR, false, OTHER_TTL, RData::Ptr(instance.clone())));
            }
        }
        records.extend(self.instance_unique(entry));
        records.extend(self.instance_nsec(entry));
        records
    }

    /// A random wait of `min` to `min + span` milliseconds.
    fn random_delay(&self, min: u64, span: u64) -> Duration {
        let mut bytes = [0u8; 2];
        (self.random)(&mut bytes);
        Duration::from_millis(min + u64::from(u16::from_le_bytes(bytes)) % (span + 1))
    }
}

/// `<kind>.local`.
fn service_name(kind: &str) -> Option<Name> {
    Name::new(&format!("{kind}.local")).filter(|name| name.labels().count() == 3)
}

/// `<subtype>._sub.<kind>.local`.
fn subtype_name(subtype: &str, kind: &str) -> Option<Name> {
    Name::new(&format!("{subtype}._sub.{kind}.local")).filter(|name| name.labels().count() == 5)
}

/// Whether `records` of others conflict with a unique name of ours in `life`: any record of it
/// while we probe; while we own it, a record of one of our types with other data.
fn conflicts(life: &Life, name: &Name, ours: &[Record], records: &[&Record]) -> bool {
    let theirs = records.iter().filter(|record| record.name == *name);
    match life.phase {
        Phase::Probing { .. } => theirs.into_iter().any(|record| !ours.iter().any(|own| own.same(record))),
        Phase::Announcing { .. } | Phase::Ready => theirs.into_iter().any(|record| {
            let same_type: Vec<&Record> = ours.iter().filter(|own| own.kind == record.kind).collect();
            !same_type.is_empty() && !same_type.iter().any(|own| own.same(record))
        }),
        Phase::GaveUp => false,
    }
}

/// RFC 6762, 8.2: both sets sorted, compared record by record; a set that runs out first is
/// the earlier one. `Less`: ours is earlier and loses.
fn tiebreak(ours: &[Record], theirs: &[&Record]) -> std::cmp::Ordering {
    let mut ours: Vec<&Record> = ours.iter().collect();
    let mut theirs = theirs.to_vec();
    ours.sort_by(|a, b| a.order(b));
    theirs.sort_by(|a, b| a.order(b));
    for (own, other) in ours.iter().zip(&theirs) {
        let order = own.order(other);
        if order.is_ne() {
            return order;
        }
    }
    ours.len().cmp(&theirs.len())
}

fn dedup(records: &mut Vec<Record>) {
    let mut kept: Vec<Record> = Vec::with_capacity(records.len());
    for record in records.drain(..) {
        if !kept.iter().any(|known| known.same(&record)) {
            kept.push(record);
        }
    }
    *records = kept;
}

/// An unsolicited response with `records`, each with `ttl` in place of its own if given (0 for
/// a goodbye). `None` when there are none.
fn unsolicited(records: &[Record], ttl: Option<u32>) -> Option<Vec<u8>> {
    if records.is_empty() {
        return None;
    }
    let mut writer = Writer::new(0, FLAG_RESPONSE | FLAG_AUTHORITATIVE, MAX_PACKET_OUT);
    for record in records {
        writer.record(Section::Answer, record, ttl);
    }
    Some(writer.finish())
}
