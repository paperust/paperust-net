//! The IPP printer over real sockets on localhost: a fake client sends URF and PWG jobs over
//! HTTP, and asks for the printer over mDNS; printouts land in a temporary card.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use paperust_net::card::{FREE_RESERVE, FreeSpace};
use paperust_net::ipp::net::{Advertising, Driver, Link, Options, Update};
use paperust_net::ipp::proto;

fn card(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("paperust-ipp-net-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// A printer on loopback with a 16 x 8 page, without mDNS.
fn options(root: &Path) -> Options {
    let mut options = Options::new(root, Ipv4Addr::LOCALHOST);
    options.listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    options.netmask = Ipv4Addr::new(255, 0, 0, 0);
    options.advertising = None;
    options.uuid = "5c01d201-4102-4a03-8b04-05069c3af00d".into();
    options.page_width = 16;
    options.page_height = 8;
    options
}

fn put_string(v: &mut Vec<u8>, s: &str) {
    v.extend_from_slice(&(s.len() as u16).to_be_bytes());
    v.extend_from_slice(s.as_bytes());
}

/// A Print-Job request with `doc` as `format`.
fn print_job(request_id: u32, format: &str, doc: &[u8]) -> Vec<u8> {
    let mut v = vec![1, 1];
    v.extend_from_slice(&proto::OP_PRINT_JOB.to_be_bytes());
    v.extend_from_slice(&request_id.to_be_bytes());
    v.push(proto::TAG_OPERATION_ATTRS);
    v.push(proto::VTAG_CHARSET);
    put_string(&mut v, "attributes-charset");
    put_string(&mut v, "utf-8");
    v.push(proto::VTAG_NATURAL_LANG);
    put_string(&mut v, "attributes-natural-language");
    put_string(&mut v, "en");
    v.push(proto::VTAG_MIME_TYPE);
    put_string(&mut v, "document-format");
    put_string(&mut v, format);
    v.push(proto::TAG_END_OF_ATTRS);
    v.extend_from_slice(doc);
    v
}

/// A one-page URF document, 8-bit gray, `width` x `height`, every row black.
fn urf_page(width: u32, height: u32) -> Vec<u8> {
    urf_pages(&[(width, height, 0)])
}

/// A URF document of `pages`: width, height and the gray of every row.
fn urf_pages(pages: &[(u32, u32, u8)]) -> Vec<u8> {
    let mut doc = proto::SYNC_APPLE.to_be_bytes().to_vec();
    doc.extend_from_slice(b"AST\0");
    doc.extend_from_slice(&(pages.len() as u32).to_be_bytes());
    for &(width, height, gray) in pages {
        let mut header = vec![0u8; proto::URF_HDR_SIZE];
        header[proto::URF_OFF_BPP] = 8;
        header[12..16].copy_from_slice(&width.to_be_bytes());
        header[16..20].copy_from_slice(&height.to_be_bytes());
        header[22] = 0x01;
        header[23] = 0x2C;
        doc.extend_from_slice(&header);
        for _ in 0..height {
            // One repeat of the row; one run of `width` pixels.
            doc.extend_from_slice(&[0, (width - 1) as u8, gray]);
        }
    }
    doc
}

/// A POST to the printer: the HTTP status line's code and the IPP status; `None` for no
/// answer.
fn post(port: u16, ipp: &[u8], chunked: bool) -> Option<(u16, u16)> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut wire =
        b"POST /ipp/print HTTP/1.1\r\nHost: x\r\nContent-Type: application/ipp\r\nConnection: close\r\n".to_vec();
    if chunked {
        wire.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        for piece in ipp.chunks(100) {
            wire.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            wire.extend_from_slice(piece);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
    } else {
        wire.extend_from_slice(format!("Content-Length: {}\r\n\r\n", ipp.len()).as_bytes());
        wire.extend_from_slice(ipp);
    }
    let _ = stream.write_all(&wire);
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    let http: u16 = std::str::from_utf8(answer.get(9..12)?).ok()?.parse().ok()?;
    let body = answer.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let ipp = u16::from_be_bytes([*answer.get(body + 2)?, *answer.get(body + 3)?]);
    Some((http, ipp))
}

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

fn printed(updates: &[Update]) -> usize {
    updates.iter().filter(|update| matches!(update, Update::Printed { .. })).count()
}

#[test]
fn jobs_are_printed_to_printouts() {
    let root = card("print");
    std::fs::create_dir_all(root.join("printouts")).unwrap();
    std::fs::write(root.join("printouts/print-000041.bmp"), "earlier").unwrap();
    let mut link = Link::start(options(&root)).unwrap();
    let port = link.port();
    updates_until(&mut link, |updates| updates.contains(&Update::Ready));

    assert_eq!(post(port, &print_job(1, "image/urf", &urf_page(16, 8)), false), Some((200, proto::STATUS_OK)));
    // Chunked, a smaller page, letterboxed.
    assert_eq!(post(port, &print_job(2, "image/urf", &urf_page(8, 8)), true), Some((200, proto::STATUS_OK)));
    let updates = updates_until(&mut link, |updates| printed(updates) == 2);
    assert!(updates.contains(&Update::Printing));
    let printed_paths = |path: &str| Update::Printed { paths: vec![path.into()] };
    assert!(updates.contains(&printed_paths("/printouts/print-000042.bmp")), "{updates:?}");
    assert!(updates.contains(&printed_paths("/printouts/print-000043.bmp")));
    assert_eq!(std::fs::read(root.join("printouts/print-000041.bmp")).unwrap(), b"earlier");

    // The page as it is stored: 1-bit, the screen's size, black where the job was.
    let file = std::fs::File::open(root.join("printouts/print-000042.bmp")).unwrap();
    let mut bitmap = paperust_image::BmpReader::new(std::io::BufReader::new(file), false).unwrap();
    assert_eq!((bitmap.width(), bitmap.height(), bitmap.bpp()), (16, 8, 1));
    let mut row = [0u8; 4];
    bitmap.read_raw_row(&mut row, 0).unwrap();
    assert_eq!(&row[..2], &[0, 0], "black is palette entry 0");
    // Closed before the folder is removed: FAT refuses to delete an open file.
    drop(bitmap);

    // Refused jobs store nothing: a format it does not print, a broken document.
    assert_eq!(
        post(port, &print_job(3, "application/pdf", b"%PDF"), false).map(|(_, ipp)| ipp),
        Some(proto::STATUS_CLIENT_FORMAT_NOT_SUPPORTED)
    );
    let mut broken = urf_page(16, 8);
    broken.truncate(broken.len() - 5);
    let status = post(port, &print_job(4, "image/urf", &broken), false).map(|(_, ipp)| ipp);
    assert_ne!(status, Some(proto::STATUS_OK));
    let updates = updates_until(&mut link, |updates| updates.contains(&Update::PrintFailed));
    assert_eq!(printed(&updates), 0);
    let names = std::fs::read_dir(root.join("printouts")).unwrap().count();
    assert_eq!(names, 3);
    assert_eq!(std::fs::read_dir(root.join(".config/paperust")).unwrap().count(), 0, "no temporary file is left");
    drop(link);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_job_of_several_pages_prints_every_page() {
    let root = card("pages");
    let mut link = Link::start(options(&root)).unwrap();
    let port = link.port();
    // A black page, then two white ones: one printout each, in order, told in one update.
    let doc = urf_pages(&[(16, 8, 0), (16, 8, 255), (16, 8, 255)]);
    assert_eq!(post(port, &print_job(1, "image/urf", &doc), false).map(|(_, ipp)| ipp), Some(proto::STATUS_OK));
    let updates = updates_until(&mut link, |updates| printed(updates) == 1);
    let paths = ["/printouts/print-000000.bmp", "/printouts/print-000001.bmp", "/printouts/print-000002.bmp"];
    assert!(updates.contains(&Update::Printed { paths: paths.map(String::from).to_vec() }), "{updates:?}");
    drop(link);
    let mut names: Vec<_> =
        std::fs::read_dir(root.join("printouts")).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    names.sort();
    assert_eq!(names, ["print-000000.bmp", "print-000001.bmp", "print-000002.bmp"]);
    for (name, first_row) in [("print-000000.bmp", [0, 0]), ("print-000001.bmp", [0xFF, 0xFF])] {
        let file = std::fs::File::open(root.join("printouts").join(name)).unwrap();
        let mut bitmap = paperust_image::BmpReader::new(std::io::BufReader::new(file), false).unwrap();
        let mut row = [0u8; 4];
        bitmap.read_raw_row(&mut row, 0).unwrap();
        assert_eq!(&row[..2], &first_row, "{name}");
    }
    assert_eq!(std::fs::read_dir(root.join(".config/paperust")).unwrap().count(), 0, "no temporary file is left");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_full_card_refuses_the_page() {
    let root = card("full");
    let mut options = options(&root);
    let free = Arc::new(AtomicU64::new(FREE_RESERVE + 10));
    let measured = Arc::clone(&free);
    options.free_space = Some(FreeSpace::new(move || Some(measured.load(Ordering::Relaxed))));
    let mut link = Link::start(options).unwrap();
    let port = link.port();
    let (_, status) = post(port, &print_job(1, "image/urf", &urf_page(16, 8)), false).unwrap();
    assert_eq!(status, proto::STATUS_SERVER_INTERNAL_ERROR);
    updates_until(&mut link, |updates| updates.contains(&Update::PrintFailed));
    assert!(!root.join("printouts").exists());
    free.store(FREE_RESERVE + 1000, Ordering::Relaxed);
    assert_eq!(
        post(port, &print_job(2, "image/urf", &urf_page(16, 8)), false).map(|(_, ipp)| ipp),
        Some(proto::STATUS_OK)
    );
    updates_until(&mut link, |updates| printed(updates) == 1);
    drop(link);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn hostile_clients_are_cut_off() {
    let root = card("hostile");
    let link = Link::start(options(&root)).unwrap();
    let port = link.port();
    // A body that stops coming: a read gets the core's stall (5 s), then the connection ends.
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    let job = print_job(1, "image/urf", &urf_page(16, 8));
    let head =
        format!("POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n", job.len());
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&job[..job.len() / 2]).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let started = Instant::now();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    let waited = started.elapsed();
    let stall = paperust_net::http_core::STALL;
    assert!(waited >= stall - Duration::from_millis(200) && waited < stall * 2, "cut off after the stall: {waited:?}");
    // Not IPP, a huge length, garbage.
    let get = {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        answer
    };
    assert!(get.starts_with(b"HTTP/1.1 "), "the socket answers GET");
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    let _ = stream
        .write_all(b"POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: 99999999999\r\n\r\n");
    drop(stream);
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    let _ = stream.write_all(&[0xFF; 4096]);
    drop(stream);
    assert!(post(port, &print_job(2, "image/urf", &urf_page(16, 8)), false).is_some(), "still serving");
    drop(link);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn the_printer_is_found_over_mdns() {
    let root = card("mdns");
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let std::net::SocketAddr::V4(group) = client.local_addr().unwrap() else { unreachable!() };
    let mut options = options(&root);
    options.advertising = Some(Advertising { bind: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), interface: None, group });
    let link = Link::start(options).unwrap();
    let mut buf = [0u8; 1500];
    // The announcement: every record, the TXT record among them.
    let len = client.recv(&mut buf).unwrap();
    let announcement = &buf[..len];
    let has = |packet: &[u8], needle: &[u8]| packet.windows(needle.len()).any(|window| window == needle);
    assert!(has(announcement, b"\x08Paperust\x04_ipp\x04_tcp\x05local\x00"));
    assert!(has(announcement, b"\x0a_universal\x04_sub"));
    assert!(has(announcement, b"URF=V1.4,W8,SRGB24,CP1,RS300,DM1"));
    assert!(has(announcement, b"UUID=5c01d201-4102-4a03-8b04-05069c3af00d"));
    assert!(has(announcement, &link.port().to_be_bytes()));
    // A legacy query for the service is answered to the asker.
    let mut query = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(b"\x04_ipp\x04_tcp\x05local\x00\x00\x0c\x00\x01");
    client.send_to(&query, (Ipv4Addr::LOCALHOST, link.mdns_port().unwrap())).unwrap();
    let answer = loop {
        let len = client.recv(&mut buf).unwrap();
        if buf[..2] == [0x12, 0x34] {
            break buf[..len].to_vec();
        }
    };
    assert!(has(&answer, b"\x08Paperust\x04_ipp"));

    // While a client is served (its body stalls), queries are still answered.
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, link.port())).unwrap();
    let job = print_job(1, "image/urf", &urf_page(16, 8));
    let head =
        format!("POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n", job.len());
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&job[..20]).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    query[1] = 0x35;
    let asked = Instant::now();
    client.send_to(&query, (Ipv4Addr::LOCALHOST, link.mdns_port().unwrap())).unwrap();
    loop {
        let len = client.recv(&mut buf).unwrap();
        if buf[..2] == [0x12, 0x35] {
            assert!(has(&buf[..len], b"\x08Paperust\x04_ipp"));
            break;
        }
    }
    assert!(asked.elapsed() < Duration::from_secs(1), "answered during the job: {:?}", asked.elapsed());
    drop(stream);
    // Stopping says goodbye: the records again, with TTL 0.
    drop(link);
    let goodbye = loop {
        let len = client.recv(&mut buf).unwrap();
        if buf[..2] == [0, 0] && has(&buf[..len], b"\x00\x00\x00\x00\x00\x04\x7f\x00\x00\x01") {
            break true;
        }
    };
    assert!(goodbye);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn the_driver_reports_a_port_in_use() {
    let root = card("driver");
    let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let busy = || {
        let mut options = options(&root);
        options.listen = SocketAddrV4::new(Ipv4Addr::LOCALHOST, taken.local_addr().unwrap().port());
        options
    };
    let mut driver = Driver::default();
    assert_eq!(driver.step(true, busy), Some(Update::Failed));
    assert_eq!(driver.step(true, busy), None, "not again until asked anew");
    driver.step(false, busy);
    assert_eq!(driver.step(true, || options(&root)), None);
    assert!(driver.running());
    driver.step(false, || options(&root));
    assert!(!driver.running());
    std::fs::remove_dir_all(&root).unwrap();
}
