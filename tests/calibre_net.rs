//! The Calibre client over real sockets on localhost: a fake Calibre answers the discovery
//! over UDP and drives a session over TCP, the books land in a temporary card.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use paperust_net::calibre::Error;
use paperust_net::calibre::net::{Driver, End, Link, Lookup, Options, Update};
use paperust_net::calibre::sha1::sha1_hex;

/// A fresh card folder for one test.
fn card(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("paperust-calibre-net-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// A fake Calibre: its discovery socket and the port it listens on for the device.
struct Calibre {
    udp: UdpSocket,
    listener: TcpListener,
}

impl Calibre {
    fn new() -> Self {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        Self { udp, listener }
    }

    fn lookup(&self) -> Lookup {
        let std::net::SocketAddr::V4(address) = self.udp.local_addr().unwrap() else { unreachable!() };
        Lookup::At(address)
    }

    /// Answers one `hello` with the port of the listener, then takes the device's connection.
    fn accept(&self) -> TcpStream {
        let mut buf = [0u8; 64];
        let (len, from) = self.udp.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hello");
        let port = self.listener.local_addr().unwrap().port();
        let reply = format!("calibre wireless device client (on test);9090,{port}");
        self.udp.send_to(reply.as_bytes(), from).unwrap();
        let (stream, _) = self.listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream
    }
}

fn send(stream: &mut TcpStream, json: &str) {
    stream.write_all(format!("{}{json}", json.len()).as_bytes()).unwrap();
}

/// One message from the device, without its length.
fn receive(stream: &mut TcpStream) -> String {
    let mut digits = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).unwrap();
        if !byte[0].is_ascii_digit() {
            break;
        }
        digits.push(byte[0]);
    }
    let len: usize = String::from_utf8(digits).unwrap().parse().unwrap();
    let mut message = vec![byte[0]];
    message.resize(len, 0);
    stream.read_exact(&mut message[1..]).unwrap();
    String::from_utf8(message).unwrap()
}

/// The handshake as Calibre starts it; the device's answer to the init info.
fn handshake(stream: &mut TcpStream, challenge: &str) -> String {
    send(stream, &format!(r#"[9, {{"passwordChallenge": "{challenge}", "serverProtocolVersion": 1}}]"#));
    let init = receive(stream);
    send(stream, r#"[19, {"libraryName": "Test\nLibrary", "libraryUuid": "lib-1"}]"#);
    assert_eq!(receive(stream), "[0, {}]");
    init
}

fn book_request(lpath: &str, length: usize, title: &str) -> String {
    format!(r#"[8, {{"lpath": "{lpath}", "length": {length}, "metadata": {{"title": "{title}"}}}}]"#)
}

/// Updates of `link` until it ends.
fn updates_until_end(link: &mut Link) -> Vec<Update> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut updates = Vec::new();
    while Instant::now() < deadline {
        match link.poll() {
            Some(update) => {
                let end = matches!(update, Update::Ended(_));
                updates.push(update);
                if end {
                    return updates;
                }
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    panic!("the session did not end: {updates:?}");
}

fn options(root: &Path, calibre: &Calibre) -> Options {
    let mut options = Options::new(root, "/books");
    options.lookup = calibre.lookup();
    options
}

#[test]
fn a_book_is_received_and_another_deleted() {
    let root = card("book");
    std::fs::create_dir_all(root.join("books/Author")).unwrap();
    std::fs::write(root.join("books/Author/Old.epub"), "old").unwrap();
    std::fs::write(root.join("outside.epub"), "keep").unwrap();
    let calibre = Calibre::new();
    let mut link = Link::start(options(&root, &calibre)).unwrap();

    let data: Vec<u8> = (0..10_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut stream = calibre.accept();
    let init = handshake(&mut stream, "");
    assert!(init.starts_with("[0, {"), "{init}");
    assert!(init.contains(r#""deviceName": "Paperust""#), "{init}");
    assert!(init.contains(r#""passwordHash": """#), "no password, no hash: {init}");
    assert!(init.contains(r#""acceptedExtensions": ["epub", "fb2""#), "{init}");

    send(&mut stream, &book_request("Author/Book.epub", data.len(), "The \\u001bBook"));
    assert_eq!(receive(&mut stream), r#"[0, {"willAccept": true}]"#);
    stream.write_all(&data).unwrap();

    // Hostile paths get an error and write nothing.
    for lpath in ["../evil.epub", ".hidden/x.epub", "C:/x.epub", "a\\\\b.epub", "/abs.epub", "x.exe"] {
        send(&mut stream, &book_request(lpath, 3, "Evil"));
        let reply = receive(&mut stream);
        assert!(reply.starts_with("[20, "), "{lpath}: {reply}");
    }

    send(&mut stream, r#"[13, {"lpaths": ["Author/Old.epub", "../outside.epub", "Author", "Author/Missing.epub"]}]"#);
    assert_eq!(receive(&mut stream), r#"[0, {"count": 1}]"#);
    drop(stream);

    let updates = updates_until_end(&mut link);
    // Connected after the handshake, again when the library has a name (without its control
    // character).
    assert_eq!(updates[0], Update::Connected { library: String::new() });
    assert_eq!(updates[1], Update::Connected { library: "TestLibrary".into() });
    assert_eq!(updates[2], Update::Receiving { title: "The Book".into(), received: 0, total: 10_000 });
    assert!(updates.contains(&Update::Received { path: "/books/Author/Book.epub".into() }), "{updates:?}");
    assert!(updates.contains(&Update::Deleted { path: "/books/Author/Old.epub".into() }), "{updates:?}");
    assert_eq!(updates.last(), Some(&Update::Ended(End::Disconnected)));
    assert!(link.poll().is_none(), "nothing after the end");

    assert_eq!(std::fs::read(root.join("books/Author/Book.epub")).unwrap(), data);
    assert!(!root.join("books/Author/Old.epub").exists());
    assert_eq!(std::fs::read(root.join("outside.epub")).unwrap(), b"keep");
    assert!(root.join("books/Author").is_dir(), "folders are never deleted");
    assert!(!root.join("evil.epub").exists() && !root.join("books/.hidden").exists());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn the_password_is_answered_with_its_hash() {
    let root = card("password");
    let calibre = Calibre::new();
    let mut link = Link::start(options(&root, &calibre).with_password(b"zebra42")).unwrap();
    let mut stream = calibre.accept();
    let init = handshake(&mut stream, "c-123");
    let hash = sha1_hex(b"zebra42c-123");
    assert!(init.contains(&format!(r#""passwordHash": "{hash}""#)), "{init}");
    assert!(!init.contains("zebra42"));
    drop(stream);
    assert_eq!(updates_until_end(&mut link).last(), Some(&Update::Ended(End::Disconnected)));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_hostile_length_ends_the_session() {
    let root = card("length");
    let calibre = Calibre::new();
    let mut link = Link::start(options(&root, &calibre)).unwrap();
    let mut stream = calibre.accept();
    handshake(&mut stream, "");
    // Past the 1 MB limit: nothing is allocated for it.
    stream.write_all(b"999999999999[9, {}]").unwrap();
    let updates = updates_until_end(&mut link);
    assert_eq!(updates.last(), Some(&Update::Ended(End::Failed(Error::Protocol))));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_book_cut_short_leaves_no_file() {
    let root = card("short");
    let calibre = Calibre::new();
    let mut link = Link::start(options(&root, &calibre)).unwrap();
    let mut stream = calibre.accept();
    handshake(&mut stream, "");
    send(&mut stream, &book_request("Short.epub", 5000, "Short"));
    receive(&mut stream);
    stream.write_all(&[1u8; 100]).unwrap();
    drop(stream);
    let updates = updates_until_end(&mut link);
    assert!(matches!(updates.last(), Some(Update::Ended(_))));
    assert!(!updates.iter().any(|update| matches!(update, Update::Received { .. })));
    assert!(!root.join("books/Short.epub").exists(), "the partial file is removed");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn dropping_the_link_closes_the_connection() {
    let root = card("stop");
    let calibre = Calibre::new();
    let link = Link::start(options(&root, &calibre)).unwrap();
    let mut stream = calibre.accept();
    handshake(&mut stream, "");
    let stopped = Instant::now();
    drop(link);
    // The session lets go of the socket: Calibre reads the end of the stream.
    let mut buf = [0u8; 16];
    assert_eq!(stream.read(&mut buf).unwrap(), 0);
    assert!(stopped.elapsed() < Duration::from_secs(5));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn without_an_answer_calibre_is_not_found_and_the_driver_waits_to_be_asked_again() {
    let root = card("silent");
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let std::net::SocketAddr::V4(address) = silent.local_addr().unwrap() else { unreachable!() };
    let options = || {
        let mut options = Options::new(&root, "books");
        options.lookup = Lookup::At(SocketAddrV4::new(*address.ip(), address.port()));
        options.give_up_after = Duration::from_millis(700);
        options
    };
    let mut driver = Driver::default();
    assert_eq!(driver.step(true, options), None);
    assert!(driver.running());
    let deadline = Instant::now() + Duration::from_secs(10);
    let end = loop {
        assert!(Instant::now() < deadline, "no end");
        if let Some(update) = driver.step(true, options) {
            break update;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(end, Update::Ended(End::NotFound));
    // The hello was heard: the device asked.
    let mut buf = [0u8; 16];
    silent.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    assert_eq!(silent.recv_from(&mut buf).unwrap().0, 5);

    // Still wanted: not started again until the screen lets go of it.
    assert_eq!(driver.step(true, options), None);
    assert!(!driver.running());
    assert_eq!(driver.step(false, options), None);
    assert_eq!(driver.step(true, options), None);
    assert!(driver.running(), "a new session");
    driver.step(false, options);
    assert!(!driver.running());
    std::fs::remove_dir_all(&root).unwrap();
}

/// Files left in the reader's data folder (temporary books, backups).
fn leftovers(root: &Path) -> Vec<String> {
    match std::fs::read_dir(root.join(".config/paperust")) {
        // The device uuid is kept there on purpose.
        Ok(entries) => entries
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != paperust_net::calibre::identity::FILE)
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[test]
fn a_broken_resend_keeps_the_earlier_copy_and_a_whole_one_replaces_it() {
    let root = card("resend");
    std::fs::create_dir_all(root.join("books/Author")).unwrap();
    std::fs::write(root.join("books/Author/Book.epub"), "old book").unwrap();
    std::fs::write(root.join("books/Author/.Book.epub.bmp"), "stale picture").unwrap();

    // Calibre closes halfway through the resend.
    let calibre = Calibre::new();
    let mut link = Link::start(options(&root, &calibre)).unwrap();
    let mut stream = calibre.accept();
    handshake(&mut stream, "");
    send(&mut stream, &book_request("Author/Book.epub", 5000, "Book"));
    assert_eq!(receive(&mut stream), r#"[0, {"willAccept": true}]"#);
    stream.write_all(&[7u8; 1000]).unwrap();
    drop(stream);
    assert!(matches!(updates_until_end(&mut link).last(), Some(Update::Ended(_))));
    assert_eq!(std::fs::read(root.join("books/Author/Book.epub")).unwrap(), b"old book");
    assert!(leftovers(&root).is_empty(), "{:?}", leftovers(&root));

    // A whole resend replaces it, and the picture made of the old copy goes.
    let calibre = Calibre::new();
    let mut link = Link::start(options(&root, &calibre)).unwrap();
    let mut stream = calibre.accept();
    handshake(&mut stream, "");
    send(&mut stream, &book_request("Author/Book.epub", 8, "Book"));
    receive(&mut stream);
    stream.write_all(b"new book").unwrap();
    drop(stream);
    let updates = updates_until_end(&mut link);
    assert!(updates.contains(&Update::Received { path: "/books/Author/Book.epub".into() }));
    assert_eq!(std::fs::read(root.join("books/Author/Book.epub")).unwrap(), b"new book");
    assert!(!root.join("books/Author/.Book.epub.bmp").exists());
    assert!(leftovers(&root).is_empty(), "{:?}", leftovers(&root));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_silent_calibre_is_taken_as_gone() {
    let root = card("idle");
    let calibre = Calibre::new();
    let mut options = options(&root, &calibre);
    options.idle_limit = Duration::from_millis(500);
    let mut link = Link::start(options).unwrap();
    let mut stream = calibre.accept();
    handshake(&mut stream, "");
    let updates = updates_until_end(&mut link);
    assert_eq!(updates.last(), Some(&Update::Ended(End::Disconnected)));
    // The device let go of the connection.
    let mut buf = [0u8; 16];
    assert_eq!(stream.read(&mut buf).unwrap(), 0);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn books_of_a_stopped_session_are_still_told() {
    let root = card("drain");
    let calibre = Calibre::new();
    let mut driver = Driver::default();
    assert_eq!(driver.step(true, || options(&root, &calibre)), None);
    let mut stream = calibre.accept();
    handshake(&mut stream, "");
    send(&mut stream, &book_request("Kept.epub", 4, "Kept"));
    receive(&mut stream);
    stream.write_all(b"book").unwrap();
    // The answer to a keep-alive comes after the book is stored and told.
    send(&mut stream, "[12, {}]");
    assert_eq!(receive(&mut stream), "[0, {}]");

    // Stopped before the news was polled: the book is told, the rest of the news is not.
    assert_eq!(
        driver.step(false, || options(&root, &calibre)),
        Some(Update::Received { path: "/books/Kept.epub".into() })
    );
    assert_eq!(driver.step(false, || options(&root, &calibre)), None);
    assert!(!driver.running());
    let mut buf = [0u8; 16];
    assert_eq!(stream.read(&mut buf).unwrap(), 0, "the session has let go");
    std::fs::remove_dir_all(&root).unwrap();
}

/// The `device_store_uuid` of the device's answer to the init info.
fn device_uuid(init: &str) -> String {
    let start = init.find(r#""device_store_uuid": ""#).unwrap() + r#""device_store_uuid": ""#.len();
    init[start..start + 36].to_string()
}

#[test]
fn the_device_uuid_is_the_same_in_every_session() {
    let root = card("uuid");
    let mut uuids = Vec::new();
    for _ in 0..2 {
        let calibre = Calibre::new();
        let mut link = Link::start(options(&root, &calibre)).unwrap();
        let mut stream = calibre.accept();
        uuids.push(device_uuid(&handshake(&mut stream, "")));
        drop(stream);
        updates_until_end(&mut link);
    }
    assert_eq!(uuids[0], uuids[1]);
    assert!(paperust_net::calibre::identity::valid_uuid(&uuids[0]), "{uuids:?}");
    let kept = std::fs::read_to_string(root.join(".config/paperust/calibre-device.txt")).unwrap();
    assert!(kept.contains(&uuids[0]), "{kept}");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_wrong_password_ends_the_session_as_such() {
    let root = card("wrong-password");
    let calibre = Calibre::new();
    let mut link = Link::start(options(&root, &calibre).with_password(b"secret")).unwrap();
    let mut stream = calibre.accept();
    send(&mut stream, r#"[9, {"passwordChallenge": "abc", "serverProtocolVersion": 1}]"#);
    let init = receive(&mut stream);
    assert!(init.contains(&sha1_hex(b"secretabc")), "{init}");
    // Calibre's answer to a hash it does not accept, then it closes.
    send(&mut stream, r#"[17, {"messageKind": 1, "currentLibraryName": "Lib", "currentLibraryUUID": "x"}]"#);
    let updates = updates_until_end(&mut link);
    assert_eq!(updates.last(), Some(&Update::Ended(End::Failed(Error::Auth))), "{updates:?}");
    drop(stream);
    std::fs::remove_dir_all(&root).unwrap();
}
