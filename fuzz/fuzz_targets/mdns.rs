#![no_main]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use paperust_net::mdns::wire::{MAX_PACKET_OUT, Message};
use paperust_net::mdns::{MAX_LEGACY_REPLY, PORT, Responder, Service};

// The mDNS packet codec and responder: arbitrary bytes as a packet, parsed (names with
// compression pointers must end), then given to a responder that owns its names, as a query or
// response from the group's port and from a legacy resolver. Every packet it sends must parse
// and stay within its limit.
fn zeros(out: &mut [u8]) {
    out.fill(0);
}

fn responder(now: Instant) -> Responder {
    let ip = Ipv4Addr::new(192, 168, 4, 1);
    let mut responder = Responder::new("paperust", ip, Ipv4Addr::new(255, 255, 255, 0), zeros, now).unwrap();
    responder.add(
        Service {
            instance: "Paperust".into(),
            kind: "_ipp._tcp".into(),
            subtypes: vec!["_universal".into()],
            port: 631,
            txt: vec!["rp=ipp/print".into()],
        },
        now,
    );
    responder
}

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = Message::parse(data) {
        for record in message.answers.iter().chain(&message.authority).chain(&message.additional) {
            assert!(record.name.wire().len() <= 255);
        }
    }
    let start = Instant::now();
    let mut responder = responder(start);
    // Owned: past the probes and the announcements.
    let mut now = start;
    while let Some(due) = responder.next_due() {
        now = due;
        while responder.poll(now).is_some() {}
        if now - start > Duration::from_secs(10) {
            break;
        }
    }
    for port in [PORT, 40000] {
        responder.handle(data, SocketAddr::from(([192, 168, 4, 2], port)), now);
        let later = now + Duration::from_secs(1);
        while let Some(transmit) = responder.poll(later) {
            let limit = if transmit.to.is_some_and(|to| to.port() != PORT) { MAX_LEGACY_REPLY } else { MAX_PACKET_OUT };
            assert!(transmit.packet.len() <= limit);
            Message::parse(&transmit.packet).expect("what we send parses");
        }
    }
});
