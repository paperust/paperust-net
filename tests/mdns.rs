//! The mDNS responder: probing, conflicts and renames, announcements, answers, goodbyes, on a
//! clock the tests move, and over a socket on loopback. The client packets are built as the
//! resolvers of macOS, Windows, Android and Avahi send them (their fields and sections as seen
//! in captures; the names are ours).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use paperust_net::ipp;
use paperust_net::mdns::wire::{
    CLASS_IN, FLAG_RESPONSE, MAX_PACKET_OUT, Message, Name, Question, RData, Record, Section, TYPE_A, TYPE_AAAA,
    TYPE_ANY, TYPE_NSEC, TYPE_OPT, TYPE_PTR, TYPE_SRV, TYPE_TXT, Writer,
};
use paperust_net::mdns::{
    ANNOUNCE_GAP, Advertiser, HOST_TTL, MAX_LEGACY_REPLY, MULTICAST_GAP, OTHER_TTL, PORT, PROBE_WAIT, Responder,
    Service, Transmit,
};

const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 4, 1);
const MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

/// The smallest delays: every random byte 0.
fn zeros(out: &mut [u8]) {
    out.fill(0);
}

/// The largest delays.
fn ones(out: &mut [u8]) {
    out.fill(0xFF);
}

fn name(text: &str) -> Name {
    Name::new(text).unwrap()
}

fn peer(port: u16) -> SocketAddr {
    SocketAddr::from(([192, 168, 4, 2], port))
}

fn web() -> Service {
    Service {
        instance: "Paperust".into(),
        kind: "_http._tcp".into(),
        subtypes: Vec::new(),
        port: 80,
        txt: vec!["path=/".into()],
    }
}

/// A responder and the time.
struct Bench {
    responder: Responder,
    now: Instant,
}

impl Bench {
    fn new(random: fn(&mut [u8])) -> Self {
        let now = Instant::now();
        Bench { responder: Responder::new("paperust", IP, MASK, random, now).unwrap(), now }
    }

    /// Everything sent from now until `by`, with when it went.
    fn run(&mut self, by: Duration) -> Vec<(Duration, Transmit)> {
        let start = self.now;
        let end = start + by;
        let mut sent = Vec::new();
        loop {
            while let Some(transmit) = self.responder.poll(self.now) {
                sent.push((self.now - start, transmit));
            }
            match self.responder.next_due() {
                Some(due) if due <= end => self.now = due.max(self.now),
                _ => break,
            }
        }
        self.now = end;
        sent
    }

    /// Runs until both the host and the services are announced.
    fn settle(&mut self) {
        self.run(Duration::from_secs(5));
        assert!(self.responder.host_ready());
    }

    fn handle(&mut self, packet: &[u8], from: SocketAddr) {
        self.responder.handle(packet, from, self.now);
    }

    /// What `packet` from `from` brings within 200 ms.
    fn ask_quickly(&mut self, packet: &[u8], from: SocketAddr) -> Vec<(Duration, Transmit)> {
        self.handle(packet, from);
        self.run(Duration::from_millis(200))
    }

    /// What `packet` from `from` brings, and then a wait past the multicast rate limit, so that
    /// the next question is answered in full.
    fn ask(&mut self, packet: &[u8], from: SocketAddr) -> Vec<(Duration, Transmit)> {
        self.handle(packet, from);
        self.run(MULTICAST_GAP + Duration::from_millis(200))
    }
}

fn query(questions: &[(&str, u16, bool)], known: &[Record]) -> Vec<u8> {
    let mut writer = Writer::new(0, 0, MAX_PACKET_OUT);
    for &(text, kind, unicast) in questions {
        writer.question(&Question { name: name(text), kind, class: CLASS_IN, unicast });
    }
    for record in known {
        writer.record(Section::Answer, record, None);
    }
    writer.finish()
}

fn response(records: &[Record]) -> Vec<u8> {
    let mut writer = Writer::new(0, FLAG_RESPONSE | 0x0400, MAX_PACKET_OUT);
    for record in records {
        writer.record(Section::Answer, record, None);
    }
    writer.finish()
}

fn a(host: &str, ip: [u8; 4]) -> Record {
    Record::new(name(host), TYPE_A, true, HOST_TTL, RData::A(Ipv4Addr::from(ip)))
}

fn parse(transmit: &Transmit) -> Message {
    Message::parse(&transmit.packet).unwrap()
}

/// The records of every section, with their section's initial.
fn all(message: &Message) -> Vec<(char, Record)> {
    let tag = |section: char, records: &[Record]| records.iter().map(move |r| (section, r.clone())).collect::<Vec<_>>();
    let mut out = tag('n', &message.answers);
    out.extend(tag('u', &message.authority));
    out.extend(tag('d', &message.additional));
    out
}

#[test]
fn names_are_probed_three_times_then_announced_twice() {
    let mut bench = Bench::new(ones);
    bench.responder.add(web(), bench.now);
    let sent = bench.run(Duration::from_secs(10));
    let kinds: Vec<(Duration, bool)> = sent.iter().map(|(at, t)| (*at, parse(t).is_response())).collect();
    // Three probes 250 ms apart, the first within 250 ms; 250 ms after the last the first
    // announcement; the second a second later.
    assert_eq!(kinds.len(), 5, "{kinds:?}");
    let first = kinds[0].0;
    assert!(first <= PROBE_WAIT);
    assert_eq!(kinds[1].0 - first, PROBE_WAIT);
    assert_eq!(kinds[2].0 - first, PROBE_WAIT * 2);
    assert_eq!(kinds[3], (first + PROBE_WAIT * 3, true));
    assert_eq!(kinds[4], (first + PROBE_WAIT * 3 + ANNOUNCE_GAP, true));
    assert!(kinds[..3].iter().all(|(_, response)| !response));
    assert!(sent.iter().all(|(_, transmit)| transmit.to.is_none()), "all to the group");

    // A probe asks ANY for each name, QU the first time, with the records it would own.
    let probe = parse(&sent[0].1);
    let asked: Vec<(String, u16, bool)> =
        probe.questions.iter().map(|q| (q.name.to_string(), q.kind, q.unicast)).collect();
    assert_eq!(
        asked,
        [("paperust.local.".into(), TYPE_ANY, true), ("Paperust._http._tcp.local.".into(), TYPE_ANY, true)]
    );
    let proposed: Vec<u16> = probe.authority.iter().map(|record| record.kind).collect();
    assert_eq!(proposed, [TYPE_A, TYPE_SRV, TYPE_TXT]);
    assert!(parse(&sent[1].1).questions.iter().all(|question| !question.unicast));

    // An announcement holds every record, unique ones with the cache-flush bit.
    let announced = parse(&sent[3].1);
    let records: Vec<(String, u16, bool, u32)> =
        announced.answers.iter().map(|r| (r.name.to_string(), r.kind, r.flush, r.ttl)).collect();
    assert_eq!(
        records,
        [
            ("paperust.local.".into(), TYPE_A, true, HOST_TTL),
            ("paperust.local.".into(), TYPE_NSEC, true, HOST_TTL),
            ("_services._dns-sd._udp.local.".into(), TYPE_PTR, false, OTHER_TTL),
            ("_http._tcp.local.".into(), TYPE_PTR, false, OTHER_TTL),
            ("Paperust._http._tcp.local.".into(), TYPE_SRV, true, HOST_TTL),
            ("Paperust._http._tcp.local.".into(), TYPE_TXT, true, OTHER_TTL),
            ("Paperust._http._tcp.local.".into(), TYPE_NSEC, true, HOST_TTL),
        ]
    );
    assert_eq!(announced.answers[0].data, RData::A(IP));
    assert!(bench.responder.service_ready("_http._tcp"));
    assert_eq!(bench.run(Duration::from_secs(60)).len(), 0, "quiet afterwards");
}

#[test]
fn nothing_is_answered_while_probing() {
    let mut bench = Bench::new(ones);
    bench.responder.add(web(), bench.now);
    bench.run(Duration::from_millis(300));
    let asked = query(&[("paperust.local", TYPE_A, false), ("_http._tcp.local", TYPE_PTR, false)], &[]);
    let sent = bench.ask_quickly(&asked, peer(PORT));
    assert!(sent.iter().all(|(_, transmit)| !parse(transmit).is_response()), "only probes");
}

#[test]
fn a_taken_host_name_is_renamed() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    let first = bench.run(Duration::from_millis(1));
    assert_eq!(first.len(), 1, "the first probe");
    // Another device answers for paperust.local.
    bench.handle(&response(&[a("paperust.local", [192, 168, 4, 77])]), peer(PORT));
    assert_eq!(bench.responder.host(), "paperust-2");
    let sent = bench.run(Duration::from_secs(5));
    let probes: Vec<Message> = sent.iter().map(|(_, t)| parse(t)).filter(|m| !m.is_response()).collect();
    assert!(probes.iter().all(|probe| probe.questions.iter().all(|q| q.name != name("paperust.local"))));
    assert!(probes.iter().any(|probe| probe.questions.iter().any(|q| q.name == name("paperust-2.local"))));
    assert!(bench.responder.host_ready());
    let announced = parse(&sent.iter().find(|(_, t)| parse(t).is_response()).unwrap().1);
    let srv = announced.answers.iter().find(|r| r.kind == TYPE_SRV).unwrap();
    assert!(matches!(&srv.data, RData::Srv { target, port: 80, .. } if *target == name("paperust-2.local")));
    // The old name is not ours; the new one is.
    assert!(bench.ask(&query(&[("paperust.local", TYPE_A, true)], &[]), peer(PORT)).is_empty());
    let answer = bench.ask(&query(&[("paperust-2.local", TYPE_A, true)], &[]), peer(PORT));
    assert_eq!(parse(&answer[0].1).answers[0].data, RData::A(IP));
    // A third device with paperust-2 as well, after us: it is the one that renames, we keep it.
    bench.handle(&response(&[a("paperust-2.local", [192, 168, 4, 1])]), peer(PORT));
    assert_eq!(bench.responder.host(), "paperust-2", "the same record is no conflict");
}

#[test]
fn a_taken_instance_name_is_renamed() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.run(Duration::from_millis(1));
    let srv = Record::new(
        name("Paperust._http._tcp.local"),
        TYPE_SRV,
        true,
        HOST_TTL,
        RData::Srv { priority: 0, weight: 0, port: 8080, target: name("other.local") },
    );
    bench.handle(&response(&[srv]), peer(PORT));
    assert_eq!(bench.responder.instance("_http._tcp"), Some("Paperust (2)"));
    assert_eq!(bench.responder.host(), "paperust", "the host keeps its name");
    bench.settle();
    let browse = bench.ask(&query(&[("_http._tcp.local", TYPE_PTR, false)], &[]), peer(PORT));
    let answer = parse(&browse[0].1);
    assert_eq!(answer.answers[0].data, RData::Ptr(name("Paperust (2)._http._tcp.local")));
}

#[test]
fn a_simultaneous_probe_is_settled_by_the_tiebreak() {
    // Their address is greater: they win, we wait a second and probe again.
    let mut bench = Bench::new(zeros);
    bench.run(Duration::from_millis(1));
    let mut probe = Writer::new(0, 0, MAX_PACKET_OUT);
    probe.question(&Question { name: name("paperust.local"), kind: TYPE_ANY, class: CLASS_IN, unicast: true });
    probe.record(Section::Authority, &a("paperust.local", [192, 168, 4, 200]), None);
    let probe = probe.finish();
    bench.handle(&probe, peer(PORT));
    let sent = bench.run(Duration::from_millis(999));
    assert!(sent.is_empty(), "deferred: {sent:?}");
    let sent = bench.run(Duration::from_millis(1));
    assert_eq!(sent.len(), 1, "probing again after a second");
    assert_eq!(bench.responder.host(), "paperust", "a lost tiebreak is no rename");

    // Their address is smaller: we win and go on.
    let mut bench = Bench::new(zeros);
    bench.run(Duration::from_millis(1));
    let mut probe = Writer::new(0, 0, MAX_PACKET_OUT);
    probe.question(&Question { name: name("paperust.local"), kind: TYPE_ANY, class: CLASS_IN, unicast: true });
    probe.record(Section::Authority, &a("paperust.local", [192, 168, 4, 0]), None);
    bench.handle(&probe.finish(), peer(PORT));
    let sent = bench.run(PROBE_WAIT);
    assert_eq!(sent.len(), 1, "the second probe on time");
    // Our own probe, looped back by the group, is a tie: nothing happens.
    bench.handle(&sent[0].1.packet, SocketAddr::from((IP, PORT)));
    bench.settle();
    assert_eq!(bench.responder.host(), "paperust");
}

#[test]
fn a_conflict_after_announcing_probes_again_then_renames() {
    let mut bench = Bench::new(zeros);
    bench.settle();
    // Someone claims paperust.local with another address.
    bench.handle(&response(&[a("paperust.local", [192, 168, 4, 9])]), peer(PORT));
    assert!(!bench.responder.host_ready());
    assert_eq!(bench.responder.host(), "paperust", "probed again first");
    let sent = bench.run(Duration::from_millis(1));
    assert_eq!(parse(&sent[0].1).questions[0].name, name("paperust.local"));
    // The probe is answered by the other device: now it is a rename.
    bench.handle(&response(&[a("paperust.local", [192, 168, 4, 9])]), peer(PORT));
    assert_eq!(bench.responder.host(), "paperust-2");
    bench.settle();
    // A goodbye of another device is no conflict.
    let mut gone = a("paperust-2.local", [192, 168, 4, 9]);
    gone.ttl = 0;
    bench.handle(&response(&[gone]), peer(PORT));
    assert!(bench.responder.host_ready());
}

#[test]
fn queries_get_the_records_with_their_details() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.responder.add(ipp::net::advertisement("5c01d201-4102-4a03-8b04-05069c3af00d", 631), bench.now);
    bench.settle();

    // Browsing: the pointer, then SRV, TXT, NSEC and the address; to the group after a delay.
    let sent = bench.ask(&query(&[("_ipp._tcp.local", TYPE_PTR, false)], &[]), peer(PORT));
    assert_eq!(sent.len(), 1);
    assert!(sent[0].0 >= Duration::from_millis(20), "a shared answer waits");
    assert_eq!(sent[0].1.to, None);
    let answer = parse(&sent[0].1);
    let got: Vec<(char, u16)> = all(&answer).iter().map(|(section, r)| (*section, r.kind)).collect();
    assert_eq!(
        got,
        [('n', TYPE_PTR), ('d', TYPE_SRV), ('d', TYPE_TXT), ('d', TYPE_NSEC), ('d', TYPE_A), ('d', TYPE_NSEC)]
    );
    let RData::Txt(txt) = &answer.additional[1].data else { panic!() };
    let has = |needle: &[u8]| txt.windows(needle.len()).any(|window| window == needle);
    assert!(has(b"URF=V1.4,W8,SRGB24,CP1,RS300,DM1") && has(b"rp=ipp/print"));
    assert!(matches!(answer.additional[0].data, RData::Srv { port: 631, .. }));
    // The subtype AirPrint asks for.
    let sent = bench.ask(&query(&[("_universal._sub._ipp._tcp.local", TYPE_PTR, false)], &[]), peer(PORT));
    assert_eq!(parse(&sent[0].1).answers[0].data, RData::Ptr(name("Paperust._ipp._tcp.local")));
    // The types.
    let sent = bench.ask(&query(&[("_services._dns-sd._udp.local", TYPE_PTR, false)], &[]), peer(PORT));
    let types: Vec<RData> = parse(&sent[0].1).answers.into_iter().map(|record| record.data).collect();
    assert_eq!(types, [RData::Ptr(name("_http._tcp.local")), RData::Ptr(name("_ipp._tcp.local"))]);
    // A unique record asked for unicast: at once, to the asker.
    let sent = bench.ask(&query(&[("Paperust._http._tcp.local", TYPE_SRV, true)], &[]), peer(PORT));
    assert_eq!((sent[0].0, sent[0].1.to), (Duration::ZERO, Some(peer(PORT))));
    let answer = parse(&sent[0].1);
    assert_eq!(answer.answers[0].kind, TYPE_SRV);
    assert!(answer.additional.iter().any(|record| record.kind == TYPE_A));
    // No IPv6 address: an NSEC says so, at once.
    let sent = bench.ask(&query(&[("paperust.local", TYPE_AAAA, false)], &[]), peer(PORT));
    let answer = parse(&sent[0].1);
    assert_eq!(sent[0].0, Duration::ZERO);
    assert_eq!(answer.answers[0].kind, TYPE_NSEC);
    // Names of others and types of none of ours bring nothing.
    for (text, kind) in [("other.local", TYPE_A), ("_smb._tcp.local", TYPE_PTR), ("_http._tcp.local", TYPE_SRV)] {
        assert!(bench.ask(&query(&[(text, kind, false)], &[]), peer(PORT)).is_empty(), "{text}");
    }
}

#[test]
fn known_answers_are_not_repeated() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.settle();
    let pointer = |ttl: u32| {
        let mut record =
            Record::new(name("_http._tcp.local"), TYPE_PTR, false, ttl, RData::Ptr(name("paperust._HTTP._tcp.local")));
        record.ttl = ttl;
        record
    };
    // Known with more than half its life left: no answer.
    let sent = bench.ask(&query(&[("_http._tcp.local", TYPE_PTR, false)], &[pointer(OTHER_TTL / 2)]), peer(PORT));
    assert!(sent.is_empty());
    // Known but nearly expired: answered.
    let sent = bench.ask(&query(&[("_http._tcp.local", TYPE_PTR, false)], &[pointer(OTHER_TTL / 2 - 1)]), peer(PORT));
    assert_eq!(sent.len(), 1);
    // A known address leaves only the NSEC of the host.
    let sent =
        bench.ask(&query(&[("paperust.local", TYPE_A, false)], &[a("paperust.local", [192, 168, 4, 1])]), peer(PORT));
    assert!(sent.is_empty(), "the answer is known");
}

#[test]
fn legacy_resolvers_get_short_unicast_answers() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.settle();
    let from = SocketAddr::from(([192, 168, 4, 9], 51000));
    let mut packet = query(&[("_http._tcp.local", TYPE_PTR, false)], &[]);
    packet[..2].copy_from_slice(&0x1234u16.to_be_bytes());
    let sent = bench.ask(&packet, from);
    assert_eq!((sent[0].0, sent[0].1.to), (Duration::ZERO, Some(from)));
    let answer = parse(&sent[0].1);
    assert_eq!(answer.id, 0x1234);
    assert_eq!(answer.questions.len(), 1, "the question back");
    assert!(all(&answer).iter().all(|(_, record)| record.ttl <= 10 && !record.flush));
    // A long echoed question still leaves the answer within 512 bytes.
    let long = format!("{0}.{0}.{0}.{0}.local", "a".repeat(60));
    let mut packet = query(&[(&long, TYPE_A, false), ("_http._tcp.local", TYPE_PTR, false)], &[]);
    packet[1] = 7;
    let sent = bench.ask(&packet, from);
    assert!(sent[0].1.packet.len() <= MAX_LEGACY_REPLY);
    parse(&sent[0].1);
}

#[test]
fn goodbyes_withdraw_what_was_announced() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.responder.add(ipp::net::advertisement("u", 631), bench.now);
    bench.settle();
    bench.responder.remove("_ipp._tcp", bench.now);
    let sent = bench.run(Duration::from_millis(1));
    let goodbye = parse(&sent[0].1);
    assert!(goodbye.answers.iter().all(|record| record.ttl == 0));
    let names: Vec<String> = goodbye.answers.iter().map(|record| record.name.to_string()).collect();
    assert!(names.contains(&"_ipp._tcp.local.".into()) && names.contains(&"_universal._sub._ipp._tcp.local.".into()));
    assert!(!names.iter().any(|name| name.contains("_http") || name == "paperust.local."));
    assert!(bench.ask(&query(&[("_ipp._tcp.local", TYPE_PTR, false)], &[]), peer(PORT)).is_empty());
    // Stopping: the rest, then nothing more.
    let last = bench.responder.goodbye().unwrap();
    let records = parse(&last).answers;
    assert_eq!(records.len(), 7);
    assert!(records.iter().all(|record| record.ttl == 0));
    assert!(bench.ask(&query(&[("paperust.local", TYPE_A, true)], &[]), peer(PORT)).is_empty());
    // A service removed before it was announced leaves without a word.
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.run(Duration::from_millis(300));
    bench.responder.remove("_http._tcp", bench.now);
    assert!(bench.run(Duration::from_secs(3)).iter().all(|(_, t)| parse(t).answers.iter().all(|r| r.ttl > 0)));
}

#[test]
fn foreign_and_odd_packets_are_ignored() {
    let mut bench = Bench::new(zeros);
    bench.settle();
    let asked = query(&[("paperust.local", TYPE_A, false)], &[]);
    // Another subnet, even to the group; IPv6.
    for from in [SocketAddr::from(([10, 0, 0, 2], PORT)), SocketAddr::from(([8, 8, 8, 8], 40000))] {
        assert!(bench.ask(&asked, from).is_empty());
    }
    assert!(bench.ask(&asked, "[fe80::1]:5353".parse().unwrap()).is_empty());
    // Another opcode; a response with our question.
    let mut update = asked.clone();
    update[2] = 0x28;
    assert!(bench.ask(&update, peer(PORT)).is_empty());
    let mut answer = asked.clone();
    answer[2] = 0x84;
    assert!(bench.ask(&answer, peer(PORT)).is_empty());
    // Garbage.
    assert!(bench.ask(&[0xFF; 40], peer(PORT)).is_empty());
}

#[test]
fn the_resolvers_of_real_systems_are_answered() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.settle();

    // macOS (mDNSResponder, `dns-sd -G v4v6 paperust.local`, `ping paperust.local`): A and
    // AAAA in one packet, the second name a pointer to the first, QU on the first query, and
    // an OPT record with the Owner option in the additional section.
    let mut mac = vec![0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1];
    mac.extend_from_slice(b"\x08paperust\x05local\x00\x00\x01\x80\x01");
    mac.extend_from_slice(b"\xc0\x0c\x00\x1c\x80\x01");
    mac.extend_from_slice(&[0, (TYPE_OPT >> 8) as u8, TYPE_OPT as u8, 0x05, 0xa0, 0, 0, 0x11, 0x94, 0, 0x12]);
    mac.extend_from_slice(&[0, 4, 0, 14, 0, 1, 0x8c, 0x85, 0x90, 0x12, 0x34, 0x56, 0x8c, 0x85, 0x90, 0x12, 0x34, 0x56]);
    let sent = bench.ask(&mac, peer(PORT));
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1.to, Some(peer(PORT)), "QU: to the asker");
    let answer = parse(&sent[0].1);
    let got: Vec<u16> = answer.answers.iter().map(|record| record.kind).collect();
    assert_eq!(got, [TYPE_A, TYPE_NSEC], "the address, and no IPv6 one");

    // macOS browsing (`dns-sd -B _http._tcp`, Safari's Bonjour list) after its first try,
    // with the pointer it knows from before, its TTL past half: answered again.
    let mut known =
        Record::new(name("_http._tcp.local"), TYPE_PTR, false, 1000, RData::Ptr(name("Paperust._http._tcp.local")));
    known.ttl = 1000;
    let sent = bench.ask(&query(&[("_http._tcp.local", TYPE_PTR, false)], &[known]), peer(PORT));
    assert_eq!(parse(&sent[0].1).answers.len(), 1);

    // Windows 10 and 11 (the DNS client's mDNS, `ping paperust.local`): QM questions for A and
    // AAAA from port 5353, no compression in the second name.
    let mut windows = vec![0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0];
    windows.extend_from_slice(b"\x08paperust\x05local\x00\x00\x01\x00\x01");
    windows.extend_from_slice(b"\x08paperust\x05local\x00\x00\x1c\x00\x01");
    let sent = bench.ask(&windows, SocketAddr::from(([192, 168, 4, 30], PORT)));
    assert_eq!((sent[0].0, sent[0].1.to), (Duration::ZERO, None), "unique records: at once, to the group");
    let records: Vec<u16> = all(&parse(&sent[0].1)).iter().map(|(_, record)| record.kind).collect();
    assert_eq!(records, [TYPE_A, TYPE_NSEC]);

    // Windows' older resolver path (and `nslookup paperust.local 224.0.0.251`): a legacy
    // query with a random id from an ephemeral port.
    let mut legacy = vec![0xbe, 0xef, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    legacy.extend_from_slice(b"\x08paperust\x05local\x00\x00\x01\x00\x01");
    let from = SocketAddr::from(([192, 168, 4, 30], 61234));
    let sent = bench.ask(&legacy, from);
    let answer = parse(&sent[0].1);
    assert_eq!((answer.id, answer.questions.len(), sent[0].1.to), (0xbeef, 1, Some(from)));

    // Android (NsdManager, through mDNSResponder or its own resolver since Android 14): PTR
    // queries for the type, QU first, and the SRV and A of the instance it then resolves.
    let sent = bench.ask(&query(&[("_http._tcp.local", TYPE_PTR, true)], &[]), peer(PORT));
    assert_eq!(sent[0].1.to, Some(peer(PORT)));
    let sent = bench.ask(
        &query(&[("Paperust._http._tcp.local", TYPE_SRV, false), ("Paperust._http._tcp.local", TYPE_TXT, false)], &[]),
        peer(PORT),
    );
    let got: Vec<u16> = parse(&sent[0].1).answers.iter().map(|record| record.kind).collect();
    assert_eq!(got, [TYPE_SRV, TYPE_TXT]);

    // Avahi probing for a name of its own: no conflict, and its ANY question is not ours.
    let mut avahi = Writer::new(0, 0, MAX_PACKET_OUT);
    avahi.question(&Question { name: name("laptop.local"), kind: TYPE_ANY, class: CLASS_IN, unicast: true });
    avahi.record(Section::Authority, &a("laptop.local", [192, 168, 4, 40]), None);
    assert!(bench.ask(&avahi.finish(), peer(PORT)).is_empty());
    assert!(bench.responder.host_ready());
    // Another device probing for our name gets our records, at once.
    let mut rival = Writer::new(0, 0, MAX_PACKET_OUT);
    rival.question(&Question { name: name("paperust.local"), kind: TYPE_ANY, class: CLASS_IN, unicast: false });
    rival.record(Section::Authority, &a("paperust.local", [192, 168, 4, 41]), None);
    let sent = bench.ask(&rival.finish(), peer(PORT));
    assert_eq!(sent[0].0, Duration::ZERO);
    assert_eq!(parse(&sent[0].1).answers[0].data, RData::A(IP));
    assert_eq!(bench.responder.host(), "paperust", "an owner does not yield to a probe");
}

#[test]
fn replies_stay_within_the_packet_limit() {
    let mut bench = Bench::new(zeros);
    let txt: Vec<String> = (0..8).map(|index| format!("k{index}={}", "v".repeat(200))).collect();
    bench.responder.add(Service { txt, ..web() }, bench.now);
    bench.settle();
    let sent =
        bench.ask(&query(&[("_http._tcp.local", TYPE_PTR, false), ("paperust.local", TYPE_A, false)], &[]), peer(PORT));
    assert!(sent[0].1.packet.len() <= MAX_PACKET_OUT);
    assert!(!parse(&sent[0].1).answers.is_empty());
    // A service whose names cannot be names is refused.
    assert!(!bench.responder.add(Service { kind: "_http".into(), ..web() }, bench.now));
    assert!(!bench.responder.add(Service { instance: "x".repeat(64), ..web() }, bench.now));
}

#[test]
fn the_advertiser_answers_on_a_socket_and_says_goodbye() {
    let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let SocketAddr::V4(group) = listener.local_addr().unwrap() else { unreachable!() };
    let now = Instant::now();
    let responder = Responder::new("paperust", Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0), zeros, now).unwrap();
    let mut advertiser = Advertiser::new(responder, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), None, group).unwrap();
    advertiser.responder_mut().add(web(), now);
    let mut buf = [0u8; 1500];
    // Probes, then announcements, as the loop polls.
    let deadline = now + Duration::from_secs(5);
    let mut announced = false;
    listener.set_nonblocking(true).unwrap();
    while !announced {
        assert!(Instant::now() < deadline);
        advertiser.poll(Instant::now());
        while let Ok(len) = listener.recv(&mut buf) {
            announced |= Message::parse(&buf[..len]).unwrap().is_response();
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // A legacy query from the test socket is answered to it.
    let mut asked = query(&[("paperust.local", TYPE_A, false)], &[]);
    asked[1] = 9;
    listener.send_to(&asked, (Ipv4Addr::LOCALHOST, advertiser.port())).unwrap();
    let answer = loop {
        assert!(Instant::now() < deadline);
        advertiser.poll(Instant::now());
        if let Ok(len) = listener.recv(&mut buf)
            && buf[..2] == [0, 9]
        {
            break Message::parse(&buf[..len]).unwrap();
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(answer.answers[0].data, RData::A(Ipv4Addr::LOCALHOST));
    // Dropped: the goodbye.
    drop(advertiser);
    listener.set_nonblocking(false).unwrap();
    let goodbye = loop {
        let len = listener.recv(&mut buf).unwrap();
        let message = Message::parse(&buf[..len]).unwrap();
        if message.is_response() && message.answers.iter().all(|record| record.ttl == 0) {
            break message;
        }
    };
    assert_eq!(goodbye.answers.len(), 7, "the service's five records and the host's two");
}

#[test]
fn a_record_is_multicast_at_most_once_a_second() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.settle();
    let asked = query(&[("paperust.local", TYPE_A, false)], &[]);
    assert_eq!(bench.ask_quickly(&asked, peer(PORT)).len(), 1);
    // Asked again within the second, by anyone: nothing to the group.
    assert!(bench.ask_quickly(&asked, SocketAddr::from(([192, 168, 4, 31], PORT))).is_empty());
    // Asked for unicast, or by a legacy resolver: answered, to the asker alone.
    let sent = bench.ask_quickly(&query(&[("paperust.local", TYPE_A, true)], &[]), peer(PORT));
    assert_eq!(sent[0].1.to, Some(peer(PORT)));
    let sent = bench.ask_quickly(&asked, peer(40_000));
    assert_eq!(sent[0].1.to, Some(peer(40_000)));
    // A probe for the name is answered at once whatever went out before (RFC 6762, 6).
    let mut probe = Writer::new(0, 0, MAX_PACKET_OUT);
    probe.question(&Question { name: name("paperust.local"), kind: TYPE_ANY, class: CLASS_IN, unicast: false });
    probe.record(Section::Authority, &a("paperust.local", [192, 168, 4, 77]), None);
    let sent = bench.ask_quickly(&probe.finish(), peer(PORT));
    assert_eq!((sent.len(), sent[0].1.to), (1, None));
    // A second later, to the group again.
    bench.run(MULTICAST_GAP);
    assert_eq!(bench.ask_quickly(&asked, peer(PORT)).len(), 1);
    // A flood of the same question brings one answer a second.
    bench.run(MULTICAST_GAP);
    let mut answers = 0;
    for _ in 0..50 {
        answers += bench.ask_quickly(&asked, peer(PORT)).len();
    }
    assert_eq!(answers, 10, "50 questions over 10 s");
}

#[test]
fn only_a_probe_for_our_own_name_skips_the_rate_limit() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.settle();
    let asked = query(&[("paperust.local", TYPE_A, false)], &[]);
    assert_eq!(bench.ask_quickly(&asked, peer(PORT)).len(), 1);
    // "Probes" that claim other names: rate-limited like any query, however many come.
    let fake = |claimed: &str, browse: bool| {
        let mut probe = Writer::new(0, 0, MAX_PACKET_OUT);
        probe.question(&Question { name: name("paperust.local"), kind: TYPE_A, class: CLASS_IN, unicast: false });
        if browse {
            let kind = TYPE_PTR;
            probe.question(&Question { name: name("_http._tcp.local"), kind, class: CLASS_IN, unicast: false });
        }
        probe.record(Section::Authority, &a(claimed, [192, 168, 4, 77]), None);
        probe.finish()
    };
    let mut answers = 0;
    for index in 0..20 {
        answers += bench.ask_quickly(&fake(&format!("other-{index}.local"), false), peer(PORT)).len();
    }
    assert_eq!(answers, 4, "20 fake probes over 4 s: one answer a second");
    bench.ask_quickly(&query(&[("_http._tcp.local", TYPE_PTR, false)], &[]), peer(PORT));
    // A probe that conflicts with the host name: defended at once, with that name's answers
    // only; the browse answer asked alongside still waits.
    let sent = bench.ask_quickly(&fake("paperust.local", true), peer(PORT));
    assert_eq!((sent.len(), sent[0].1.to), (1, None));
    let message = parse(&sent[0].1);
    assert!(message.answers.iter().all(|record| record.name == name("paperust.local")), "{message:?}");
    assert!(message.additional.iter().all(|record| record.name != name("paperust.local")));
}

#[test]
fn removing_a_service_drops_only_its_waiting_answers() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.responder.add(ipp::net::advertisement("5c01d201-4102-4a03-8b04-05069c3af00d", 631), bench.now);
    bench.settle();
    // Two browse answers wait their 20 ms; the printer goes before they leave.
    bench.handle(&query(&[("_ipp._tcp.local", TYPE_PTR, false)], &[]), peer(PORT));
    bench.handle(&query(&[("_http._tcp.local", TYPE_PTR, false)], &[]), peer(PORT));
    bench.responder.remove("_ipp._tcp", bench.now);
    let sent = bench.run(Duration::from_millis(200));
    let goodbyes: Vec<&Transmit> = sent.iter().map(|(_, t)| t).filter(|t| parse(t).answers[0].ttl == 0).collect();
    assert_eq!(goodbyes.len(), 1);
    assert!(parse(goodbyes[0]).answers.iter().all(|record| record.ttl == 0));
    let answers: Vec<Message> = sent.iter().map(|(_, t)| parse(t)).filter(|m| m.answers[0].ttl > 0).collect();
    assert_eq!(answers.len(), 1, "the web server's answer still goes");
    assert_eq!(answers[0].answers[0].data, RData::Ptr(name("Paperust._http._tcp.local")));
    assert!(answers[0].additional.iter().all(|record| !record.name.to_string().contains("_ipp")));
}

#[test]
fn goodbyes_are_never_dropped_for_answers() {
    let mut bench = Bench::new(zeros);
    bench.responder.add(web(), bench.now);
    bench.settle();
    // Unicast answers from many askers fill the queue before anything is sent.
    for host in 10..30u8 {
        let asker = SocketAddr::from(([192, 168, 4, host], PORT));
        bench.handle(&query(&[("paperust.local", TYPE_A, true)], &[]), asker);
    }
    bench.responder.remove("_http._tcp", bench.now);
    let sent = bench.run(Duration::from_millis(200));
    let goodbyes = sent.iter().filter(|(_, t)| parse(t).answers.iter().all(|record| record.ttl == 0)).count();
    assert_eq!(goodbyes, 1);
    assert_eq!(sent.len() - goodbyes, 8, "answers are capped, the goodbye is not");
}
