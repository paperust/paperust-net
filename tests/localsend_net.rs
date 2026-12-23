//! The LocalSend receiver over real sockets on localhost: a fake sender announces itself,
//! prepares uploads and sends files over HTTP; the files land in a temporary card.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use paperust_net::http_core::Transport;
use paperust_net::localsend::net::{Driver, Link, Options, Tls, Update};

const FINGERPRINT: &str = "devicefingerprnt";

fn card(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("paperust-localsend-net-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// A receiver on loopback that announces to `sender` (a test socket), with a test clock.
fn options(root: &Path, sender: &UdpSocket, clock: &Arc<AtomicU32>) -> Options {
    let mut options = Options::new(root, Ipv4Addr::LOCALHOST);
    options.fingerprint = FINGERPRINT.into();
    options.listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    options.discovery = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let std::net::SocketAddr::V4(to) = sender.local_addr().unwrap() else { unreachable!() };
    options.announce_to = to;
    options.group_interface = None;
    options.clock = Some(Arc::clone(clock));
    options
}

fn sender() -> UdpSocket {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    socket
}

/// A request to `address`: the status and the body of the answer; 0 when the connection
/// closed without one.
fn request(address: (Ipv4Addr, u16), raw: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    // A refused request may be answered before all of it went out.
    let _ = stream.write_all(raw);
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    let answer = String::from_utf8_lossy(&answer).into_owned();
    let status = answer.get(9..12).and_then(|code| code.parse().ok()).unwrap_or(0);
    let body = answer.split_once("\r\n\r\n").map(|(_, body)| body.to_string()).unwrap_or_default();
    (status, body)
}

fn post(port: u16, target: &str, body: &[u8]) -> (u16, String) {
    let mut raw = format!("POST {target} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    raw.extend_from_slice(body);
    request((Ipv4Addr::LOCALHOST, port), &raw)
}

fn prepare(port: u16, files: &str) -> (u16, String) {
    let body = format!(r#"{{"info":{{"alias":"Phone","version":"2.0"}},"files":{{{files}}}}}"#);
    post(port, "/api/localsend/v2/prepare-upload", body.as_bytes())
}

fn file(id: &str, name: &str, size: u64) -> String {
    format!(r#""{id}":{{"id":"{id}","fileName":"{name}","size":{size},"fileType":"text/plain","preview":"xx"}}"#)
}

/// The string value of `key` in a JSON answer.
fn value(json: &str, key: &str) -> Option<String> {
    let start = json.find(&format!("\"{key}\":\""))? + key.len() + 4;
    Some(json[start..].split('"').next()?.to_string())
}

fn upload_target(session: &str, id: &str, token: &str) -> String {
    format!("/api/localsend/v2/upload?sessionId={session}&fileId={id}&token={token}")
}

/// Updates of `link` until `done` says so.
fn updates_until(link: &mut Link, done: impl Fn(&[Update]) -> bool) -> Vec<Update> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut updates = Vec::new();
    while !done(&updates) {
        assert!(Instant::now() < deadline, "no such updates: {updates:?}");
        match link.poll() {
            Some(update) => updates.push(update),
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    updates
}

/// Files left in the reader's data folder.
fn leftovers(root: &Path) -> Vec<String> {
    match std::fs::read_dir(root.join(".config/paperust")) {
        Ok(entries) => entries.map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect(),
        Err(_) => Vec::new(),
    }
}

#[test]
fn the_device_announces_itself_and_answers_senders() {
    let root = card("announce");
    let udp = sender();
    let clock = Arc::new(AtomicU32::new(0));
    let link = Link::start(options(&root, &udp, &clock)).unwrap();
    let mut buf = [0u8; 512];
    let len = udp.recv(&mut buf).unwrap();
    let announce = String::from_utf8_lossy(&buf[..len]).into_owned();
    assert!(announce.contains(r#""alias":"Paperust""#), "{announce}");
    assert!(announce.contains(r#""announce":true"#) && announce.contains(r#""protocol":"http""#), "{announce}");
    assert!(announce.contains(&format!(r#""port":{}"#, link.port())), "{announce}");

    // Our own echo gets no answer; a sender's announce does.
    let discovery = (Ipv4Addr::LOCALHOST, link.discovery_port());
    udp.send_to(format!(r#"{{"fingerprint":"{FINGERPRINT}","announce":true}}"#).as_bytes(), discovery).unwrap();
    udp.send_to(br#"{"alias":"Phone","fingerprint":"phone","announce":true}"#, discovery).unwrap();
    let len = udp.recv(&mut buf).unwrap();
    let answer = String::from_utf8_lossy(&buf[..len]).into_owned();
    assert!(answer.contains(r#""announce":false"#), "{answer}");
    drop(link);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn files_are_received_under_safe_names_with_their_tokens() {
    let root = card("upload");
    std::fs::create_dir_all(root.join("received")).unwrap();
    std::fs::write(root.join("received/Book.epub"), "earlier").unwrap();
    let udp = sender();
    let clock = Arc::new(AtomicU32::new(1000));
    let mut link = Link::start(options(&root, &udp, &clock)).unwrap();
    let port = link.port();
    updates_until(&mut link, |updates| updates.contains(&Update::Ready));

    let (status, info) = request((Ipv4Addr::LOCALHOST, port), b"GET /api/localsend/v2/info HTTP/1.1\r\n\r\n");
    assert_eq!(status, 200);
    assert!(info.contains(r#""alias":"Paperust""#), "{info}");
    let (status, _) = post(port, "/api/localsend/v2/register", br#"{"alias":"Phone"}"#);
    assert_eq!(status, 200);

    let files = [file("a", "../../evil.txt", 5), file("big", "big.bin", 300_000_000), file("c", "Book.epub", 4)];
    let (status, answer) = prepare(port, &files.join(","));
    assert_eq!(status, 200, "{answer}");
    let session = value(&answer, "sessionId").unwrap();
    let (token_a, token_c) = (value(&answer, "a").unwrap(), value(&answer, "c").unwrap());
    assert!(value(&answer, "big").is_none(), "a file over 256 MB is left out: {answer}");
    // Another sender is busy-refused while the session runs.
    assert_eq!(prepare(port, &file("x", "x.txt", 1)).0, 409);

    // A wrong token, a wrong session, a length that is not the file's.
    assert_eq!(post(port, &upload_target(&session, "a", "0000000000000000"), b"hello").0, 403);
    assert_eq!(post(port, &upload_target("0000000000000000", "a", &token_a), b"hello").0, 403);
    assert_eq!(post(port, &upload_target(&session, "a", &token_a), b"hell").0, 400);
    assert_eq!(post(port, &upload_target(&session, "a", &token_a), b"hello").0, 200);
    assert_eq!(post(port, &upload_target(&session, "a", &token_a), b"hello").0, 403, "a file is received once");
    assert_eq!(std::fs::read(root.join("received/evil.txt")).unwrap(), b"hello");
    assert!(!root.join("evil.txt").exists());

    // Chunked, and beside a file of the same name.
    let mut raw = format!(
        "POST {} HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nbo\r\n2;x=y\r\nok\r\n0\r\n\r\n",
        upload_target(&session, "c", &token_c)
    )
    .into_bytes();
    assert_eq!(request((Ipv4Addr::LOCALHOST, port), &raw).0, 200);
    assert_eq!(std::fs::read(root.join("received/Book (1).epub")).unwrap(), b"book");
    assert_eq!(std::fs::read(root.join("received/Book.epub")).unwrap(), b"earlier");
    // Every file came: the session is over, a new one can start.
    assert_eq!(prepare(port, &file("x", "x.txt", 1)).0, 200);
    raw.clear();

    let updates = updates_until(&mut link, |updates| {
        updates.iter().filter(|update| matches!(update, Update::Received { .. })).count() == 2
    });
    assert!(updates.contains(&Update::Receiving { name: "evil.txt".into(), received: 0, total: 5 }), "{updates:?}");
    assert!(updates.contains(&Update::Received { path: "/received/evil.txt".into(), name: "evil.txt".into() }));
    assert!(
        updates.contains(&Update::Received { path: "/received/Book (1).epub".into(), name: "Book (1).epub".into() })
    );
    assert!(leftovers(&root).is_empty(), "{:?}", leftovers(&root));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn hostile_requests_are_refused_and_bounded() {
    let root = card("hostile");
    let udp = sender();
    let clock = Arc::new(AtomicU32::new(0));
    let link = Link::start(options(&root, &udp, &clock)).unwrap();
    let address = (Ipv4Addr::LOCALHOST, link.port());

    // A target longer than any of the API's, and one longer than the HTTP core takes.
    let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(1000));
    assert_eq!(request(address, long.as_bytes()).0, 414);
    let endless = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(10_000));
    assert_eq!(request(address, endless.as_bytes()).0, 414);
    // Too many headers.
    let mut many = "GET /api/localsend/v2/info HTTP/1.1\r\n".to_string();
    for i in 0..=paperust_net::http_core::MAX_HEADERS {
        many.push_str(&format!("X-{i}: y\r\n"));
    }
    many.push_str("\r\n");
    assert_eq!(request(address, many.as_bytes()).0, 431);
    // Framing: both lengths, chunked where only uploads take it, a body over 16 KiB.
    let both =
        b"POST /api/localsend/v2/prepare-upload HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}";
    assert_eq!(request(address, both).0, 400);
    let chunked = b"POST /api/localsend/v2/prepare-upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert_eq!(request(address, chunked).0, 400);
    let big = b"POST /api/localsend/v2/prepare-upload HTTP/1.1\r\nContent-Length: 20000\r\n\r\n";
    assert_eq!(request(address, big).0, 400);
    assert_eq!(request(address, b"GET /etc/passwd HTTP/1.1\r\n\r\n").0, 404);

    // Bodies: not JSON, nested too deep, no files, no usable file.
    let port = link.port();
    assert_eq!(post(port, "/api/localsend/v2/prepare-upload", b"{\"files\":").0, 400);
    let deep = format!(r#"{{"files":{{}},"x":{}{}}}"#, "[".repeat(50), "]".repeat(50));
    assert_eq!(post(port, "/api/localsend/v2/prepare-upload", deep.as_bytes()).0, 400);
    assert_eq!(prepare(port, "").0, 204);
    assert_eq!(prepare(port, &[file("a", "..", 1), file("b", "/", 1)].join(",")).0, 400);

    // An upload cut short leaves nothing behind.
    let (status, answer) = prepare(port, &file("a", "cut.txt", 10));
    assert_eq!(status, 200);
    let (session, token) = (value(&answer, "sessionId").unwrap(), value(&answer, "a").unwrap());
    let mut stream = TcpStream::connect(address).unwrap();
    let head = format!("POST {} HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc", upload_target(&session, "a", &token));
    stream.write_all(head.as_bytes()).unwrap();
    drop(stream);
    let mut link = link;
    let updates = updates_until(&mut link, |updates| updates.contains(&Update::Dropped));
    assert!(!updates.iter().any(|update| matches!(update, Update::Received { .. })));
    assert!(!root.join("received/cut.txt").exists());
    assert!(leftovers(&root).is_empty(), "{:?}", leftovers(&root));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_session_expires_and_binds_to_its_sender() {
    let root = card("expiry");
    let udp = sender();
    let clock = Arc::new(AtomicU32::new(0));
    let mut options = options(&root, &udp, &clock);
    // On every address, so a second local address can play another sender.
    options.listen = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    let link = Link::start(options).unwrap();
    let port = link.port();

    let (_, answer) = prepare(port, &file("a", "late.txt", 2));
    let (session, token) = (value(&answer, "sessionId").unwrap(), value(&answer, "a").unwrap());
    // A minute and a bit without a word: the session is gone, a new one can start.
    clock.store(61_000, Ordering::Relaxed);
    assert_eq!(post(port, &upload_target(&session, "a", &token), b"ok").0, 403);
    let (status, answer) = prepare(port, &file("a", "late.txt", 2));
    assert_eq!(status, 200);
    let (session, token) = (value(&answer, "sessionId").unwrap(), value(&answer, "a").unwrap());

    // The machine's own address on its network, if it has one, is another sender.
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let other = probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok().and_then(|()| probe.local_addr().ok());
    if let Some(std::net::SocketAddr::V4(other)) = other.filter(|address| !address.ip().is_loopback()) {
        let raw = format!("POST {} HTTP/1.1\r\nContent-Length: 2\r\n\r\nok", upload_target(&session, "a", &token));
        assert_eq!(request((*other.ip(), port), raw.as_bytes()).0, 403, "only the sender that prepared");
    }
    assert_eq!(post(port, &upload_target(&session, "a", &token), b"ok").0, 200);
    drop(link);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn the_driver_reports_a_port_in_use_and_stops_the_receiver() {
    let root = card("driver");
    let udp = sender();
    let clock = Arc::new(AtomicU32::new(0));
    let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let busy = || {
        let mut options = options(&root, &udp, &clock);
        options.listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, taken.local_addr().unwrap().port());
        options
    };
    let mut driver = Driver::default();
    assert_eq!(driver.step(true, busy), Some(Update::Failed));
    assert_eq!(driver.step(true, busy), None, "not again until asked anew");
    driver.step(false, busy);

    assert_eq!(driver.step(true, || options(&root, &udp, &clock)), None);
    assert!(driver.running());
    let deadline = Instant::now() + Duration::from_secs(5);
    while driver.step(true, || options(&root, &udp, &clock)) != Some(Update::Ready) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    driver.step(false, || options(&root, &udp, &clock));
    assert!(!driver.running());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn files_the_card_has_no_room_for_are_refused() {
    use paperust_net::card::{FREE_RESERVE, FreeSpace};
    use std::sync::atomic::AtomicU64;
    let root = card("room");
    let udp = sender();
    let clock = Arc::new(AtomicU32::new(0));
    let free = Arc::new(AtomicU64::new(FREE_RESERVE + 10));
    let mut options = options(&root, &udp, &clock);
    let measured = Arc::clone(&free);
    options.free_space = Some(FreeSpace::new(move || Some(measured.load(Ordering::Relaxed))));
    let link = Link::start(options).unwrap();
    let port = link.port();

    assert_eq!(prepare(port, &file("big", "big.bin", 11)).0, 400, "nothing fits");
    let (status, answer) = prepare(port, &[file("a", "a.txt", 5), file("big", "big.bin", 11)].join(","));
    assert_eq!(status, 200);
    assert!(value(&answer, "big").is_none(), "left out: {answer}");
    let (session, token) = (value(&answer, "sessionId").unwrap(), value(&answer, "a").unwrap());
    // The room went before the upload: refused, nothing written; a wrong length stays 400.
    free.store(FREE_RESERVE + 4, Ordering::Relaxed);
    assert_eq!(post(port, &upload_target(&session, "a", &token), b"hell").0, 400);
    assert_eq!(post(port, &upload_target(&session, "a", &token), b"hello").0, 500);
    assert!(!root.join("received/a.txt").exists());
    free.store(FREE_RESERVE + 5, Ordering::Relaxed);
    assert_eq!(post(port, &upload_target(&session, "a", &token), b"hello").0, 200);
    drop(link);
    std::fs::remove_dir_all(&root).unwrap();
}

/// Stands in for the platform's TLS: takes a two-byte greeting as the handshake.
struct FakeTls;

impl Tls for FakeTls {
    fn fingerprint(&self) -> String {
        "CERTIFICATE".into()
    }

    fn accept(&self, mut stream: TcpStream, _: &Arc<AtomicBool>) -> io::Result<Box<dyn Transport>> {
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting)?;
        match greeting {
            [0x16, 1] => Ok(Box::new(stream)),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

#[test]
fn a_receiver_with_tls_announces_it_and_takes_plain_senders_too() {
    let root = card("tls");
    let udp = sender();
    let clock = Arc::new(AtomicU32::new(0));
    let mut options = options(&root, &udp, &clock);
    options.tls = Some(Arc::new(FakeTls));
    let link = Link::start(options).unwrap();
    let mut buf = [0u8; 512];
    let len = udp.recv(&mut buf).unwrap();
    let announce = String::from_utf8_lossy(&buf[..len]).into_owned();
    assert!(announce.contains(r#""protocol":"https""#), "{announce}");
    assert!(announce.contains(r#""fingerprint":"CERTIFICATE""#), "{announce}");

    let address = (Ipv4Addr::LOCALHOST, link.port());
    let info = b"GET /api/localsend/v2/info HTTP/1.1\r\n\r\n";
    let (status, body) = request(address, &[b"\x16\x01", &info[..]].concat());
    assert_eq!(status, 200, "over TLS");
    assert!(body.contains(r#""fingerprint":"CERTIFICATE""#), "{body}");
    assert_eq!(request(address, info).0, 200, "plain");
    assert_eq!(request(address, &[b"\x16\x02", &info[..]].concat()).0, 0, "a failed handshake");
    // A client that says nothing and goes away does not hold the receiver.
    drop(TcpStream::connect(address).unwrap());
    assert_eq!(request(address, info).0, 200, "after a silent one");
    drop(link);
    std::fs::remove_dir_all(&root).unwrap();
}
