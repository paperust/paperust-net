//! The SNTP client over real sockets on localhost against fake servers.

use std::net::UdpSocket;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use paperust_net::sntp::{Driver, Link, Options, Update};

/// 2026-12-14 00:00:00 UTC.
const DECEMBER_UNIX: i64 = 1_797_206_400;
const NTP_TO_UNIX: i64 = 2_208_988_800;

/// A server on loopback answering each request through `answer(request) -> packets`.
fn server(answer: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> (String, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let address = socket.local_addr().unwrap().to_string();
    let thread = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((len, from)) = socket.recv_from(&mut buf) {
            for packet in answer(&buf[..len]) {
                let _ = socket.send_to(&packet, from);
            }
        }
    });
    (address, thread)
}

/// A proper answer to `request` at `unix` seconds.
fn reply(request: &[u8], unix: i64, stratum: u8) -> Vec<u8> {
    let mut packet = vec![0u8; 48];
    packet[0] = 0x24;
    packet[1] = stratum;
    packet[24..32].copy_from_slice(&request[40..48]);
    packet[40..44].copy_from_slice(&((unix + NTP_TO_UNIX) as u32).to_be_bytes());
    packet
}

fn sync(servers: Vec<String>, total_wait: Duration) -> (Update, Duration) {
    let started = Instant::now();
    let mut link = Link::start(Options { servers, total_wait }).unwrap();
    loop {
        if let Some(update) = link.poll() {
            return (update, started.elapsed());
        }
        assert!(started.elapsed() < Duration::from_secs(20), "no result");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_server_sets_the_time() {
    let (address, _server) = server(|request| vec![reply(request, DECEMBER_UNIX, 2)]);
    let (update, _) = sync(vec![address], Duration::from_secs(5));
    let Update::Synced { unix_ms } = update else { panic!("{update:?}") };
    assert!((DECEMBER_UNIX * 1000..DECEMBER_UNIX * 1000 + 1000).contains(&unix_ms), "{unix_ms}");
}

#[test]
fn forged_answers_are_ignored_and_the_real_one_taken() {
    let (address, _server) = server(|request| {
        let mut forged = reply(request, DECEMBER_UNIX + 9999, 2);
        forged[24] ^= 0xFF;
        let mut broken = reply(request, DECEMBER_UNIX + 9999, 2);
        broken[0] = 0x23;
        vec![vec![0x24; 7], forged, broken, reply(request, DECEMBER_UNIX, 3)]
    });
    let (update, _) = sync(vec![address], Duration::from_secs(5));
    let Update::Synced { unix_ms } = update else { panic!("{update:?}") };
    assert_eq!(unix_ms.div_euclid(1000), DECEMBER_UNIX);
}

#[test]
fn a_kiss_of_death_moves_on_to_the_next_server() {
    let (deny, _first) = server(|request| vec![reply(request, DECEMBER_UNIX + 9999, 0)]);
    let (good, _second) = server(|request| vec![reply(request, DECEMBER_UNIX, 1)]);
    let (update, elapsed) = sync(vec![deny, good], Duration::from_secs(8));
    let Update::Synced { unix_ms } = update else { panic!("{update:?}") };
    assert_eq!(unix_ms.div_euclid(1000), DECEMBER_UNIX);
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[test]
fn silence_and_old_times_fail_within_the_wait() {
    let (silent, _first) = server(|_| Vec::new());
    let (old, _second) = server(|request| vec![reply(request, 1_600_000_000, 2)]);
    let (update, elapsed) = sync(vec![silent, old, "no-such-host.invalid".into()], Duration::from_secs(2));
    assert_eq!(update, Update::Failed);
    assert!(elapsed >= Duration::from_secs(2) && elapsed < Duration::from_secs(5), "{elapsed:?}");
}

#[test]
fn the_driver_runs_once_while_wanted_and_stops_at_once() {
    let (address, _server) = server(|_| Vec::new());
    let options = || Options { servers: vec![address.clone()], total_wait: Duration::from_secs(30) };
    let mut driver = Driver::default();
    assert_eq!(driver.step(true, options), None);
    assert!(driver.running());
    let started = Instant::now();
    assert_eq!(driver.step(false, options), None);
    assert!(!driver.running());
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());

    let (good, _second) = server(|request| vec![reply(request, DECEMBER_UNIX, 2)]);
    let options = || Options { servers: vec![good.clone()], total_wait: Duration::from_secs(5) };
    let started = Instant::now();
    let update = loop {
        if let Some(update) = driver.step(true, options) {
            break update;
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(matches!(update, Update::Synced { .. }));
    assert!(!driver.running());
    // Done: no second sync until the screen lets go.
    assert_eq!(driver.step(true, options), None);
    assert!(!driver.running());
}
