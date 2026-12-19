//! The web server over the HTTP core: reading a request without answering it, writing the
//! answer afterwards, the connection budget, and multipart forms however their bytes arrive.

use std::io;
use std::time::Duration;

use paperust_net::http::{Handler, Method, Request, Response, UploadSink, read_request, serve, write_response};
use paperust_net::http_core::{Conn, Transport};

/// A client that sent `input`, in reads of at most `piece` bytes (7 unless set), and reads what
/// the server writes.
struct Client {
    input: Vec<u8>,
    at: usize,
    piece: usize,
    output: Vec<u8>,
}

impl Client {
    fn new(input: &[u8]) -> Conn<Self> {
        Conn::new(Self::raw(input))
    }

    fn raw(input: &[u8]) -> Self {
        Self { input: input.to_vec(), at: 0, piece: 7, output: Vec::new() }
    }
}

impl Transport for Client {
    fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        let count = buf.len().min(self.input.len() - self.at).min(self.piece);
        buf[..count].copy_from_slice(&self.input[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }

    fn write_within(&mut self, data: &[u8], _: Duration) -> io::Result<()> {
        self.output.extend_from_slice(data);
        Ok(())
    }
}

/// Keeps the file parts it is given, and counts the ends and aborts.
#[derive(Default)]
struct Files {
    parts: Vec<(Vec<u8>, Vec<u8>)>,
    ended: usize,
    aborted: usize,
}

impl UploadSink for Files {
    fn start(&mut self, _: &Request, file_name: &[u8]) {
        self.parts.push((file_name.to_vec(), Vec::new()));
    }

    fn write(&mut self, data: &[u8]) {
        if let Some((_, data_so_far)) = self.parts.last_mut() {
            data_so_far.extend_from_slice(data);
        }
    }

    fn end(&mut self) {
        self.ended += 1;
    }

    fn abort(&mut self) {
        self.aborted += 1;
    }
}

impl Handler for Files {
    fn takes_upload(&self, _: &Request) -> bool {
        true
    }

    fn handle(&mut self, _: &Request) -> Response {
        Response::text(500, "not asked")
    }
}

#[test]
fn a_request_is_read_without_an_answer_and_answered_later() {
    let mut client =
        Client::new(b"GET /api/frame?after=3&wait=100 HTTP/1.1\r\nHost: dev\r\nX-Paperust-Code: AB\r\n\r\n");
    let mut files = Files::default();
    let request = read_request(&mut client, &mut files).expect("a request");
    assert_eq!(request.method, Method::Get);
    assert_eq!(request.path, "/api/frame");
    assert_eq!(request.arg("after"), Some(&b"3"[..]));
    assert_eq!(request.access_code.as_deref(), Some(&b"AB"[..]));
    assert!(client.get_ref().output.is_empty(), "nothing is answered yet");

    write_response(&mut client, Response::new(204, "text/plain", Vec::new())).unwrap();
    let head = String::from_utf8(client.into_inner().output).unwrap();
    assert!(head.starts_with("HTTP/1.1 204 No Content\r\n"), "{head}");
}

#[test]
fn a_multipart_upload_reaches_the_sink_while_the_request_is_read() {
    let body =
        b"--b\r\nContent-Disposition: form-data; name=\"frame\"; filename=\"f.bin\"\r\n\r\n\x00\x01\xff\r\n--b--\r\n";
    let head = format!(
        "POST /api/display?format=raw HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut client = Client::new(&[head.as_bytes(), body].concat());
    let mut files = Files::default();
    let request = read_request(&mut client, &mut files).expect("a request");
    assert_eq!(request.arg("format"), Some(&b"raw"[..]));
    assert_eq!(files.parts, vec![(b"f.bin".to_vec(), vec![0, 1, 0xff])]);
}

#[test]
fn a_malformed_request_is_answered_with_its_error() {
    let mut client = Client::new(&[b"GET /".repeat(1000).as_slice(), b" HTTP/1.1\r\n\r\n"].concat());
    assert!(read_request(&mut client, &mut Files::default()).is_none());
    assert!(String::from_utf8_lossy(&client.get_ref().output).starts_with("HTTP/1.1 414 URI Too Long"));
}

#[test]
fn the_new_reasons_are_named() {
    for (status, reason) in [
        (202, "Accepted"),
        (409, "Conflict"),
        (410, "Gone"),
        (413, "Content Too Large"),
        (415, "Unsupported Media Type"),
        (429, "Too Many Requests"),
        (503, "Service Unavailable"),
    ] {
        let mut client = Client::new(b"");
        write_response(&mut client, Response::text(status, "x")).unwrap();
        let expected = format!("HTTP/1.1 {status} {reason}\r\n");
        assert!(client.get_ref().output.starts_with(expected.as_bytes()), "{status}");
    }
}

#[test]
fn a_budget_grows_with_the_data_and_runs_out() {
    let mut budgeted = Conn::new(Client::raw(&[7; 64])).with_budget(Duration::from_millis(30), 16);
    let mut buf = [0; 64];
    budgeted.read_exact(&mut buf).unwrap();
    // 64 bytes at 16 a second earn four more seconds.
    assert!(budgeted.left().unwrap() > Duration::from_secs(3));

    let mut short = Conn::new(Client::raw(b"")).with_budget(Duration::from_millis(5), 1_000_000);
    std::thread::sleep(Duration::from_millis(10));
    assert!(short.left().is_none());
    let spent = io::ErrorKind::ConnectionAborted;
    assert_eq!(short.read_within(&mut buf, Duration::from_secs(1)).unwrap_err().kind(), spent);
    assert_eq!(short.write_all(b"late").unwrap_err().kind(), spent);
    assert!(short.into_inner().output.is_empty());
}

/// A client that sends half a request and then nothing, over a real socket.
fn half_request(request: &[u8]) -> (std::net::TcpStream, std::net::TcpStream) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    Write::write_all(&mut client, request).unwrap();
    let (server, _) = listener.accept().unwrap();
    (client, server)
}

#[test]
fn a_spent_budget_ends_the_reading_of_a_slow_request_at_once() {
    // Headers that never end, and a body that never comes: with the budget spent the reader
    // gives up then, not after its stall and head waits of 5 s (spinning meanwhile).
    for request in [&b"GET / HTTP/1.1\r\nHost: dev\r\n"[..], b"POST /f HTTP/1.1\r\nContent-Length: 1000\r\n\r\nab"] {
        let (_client, server) = half_request(request);
        let mut budgeted = Conn::new(server).with_budget(Duration::from_millis(300), 1_000_000);
        let started = std::time::Instant::now();
        let _ = read_request(&mut budgeted, &mut Files::default());
        let took = started.elapsed();
        assert!(took < Duration::from_secs(2), "{took:?}");
    }
}

/// Refuses every request before its body, as a server checking credentials does.
#[derive(Default)]
struct Refusing(Files);

impl UploadSink for Refusing {
    fn start(&mut self, request: &Request, file_name: &[u8]) {
        self.0.start(request, file_name);
    }

    fn write(&mut self, data: &[u8]) {
        self.0.write(data);
    }

    fn end(&mut self) {}

    fn abort(&mut self) {}
}

impl Handler for Refusing {
    fn accepts(&mut self, request: &Request) -> Option<Response> {
        (request.access_code.as_deref() != Some(b"RIGHT")).then(|| Response::text(401, "code"))
    }

    fn takes_upload(&self, _: &Request) -> bool {
        true
    }

    fn handle(&mut self, _: &Request) -> Response {
        Response::text(500, "not asked")
    }
}

#[test]
fn a_refused_request_is_answered_before_its_body_is_read() {
    let body = [
        b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"f\"\r\n\r\n".as_slice(),
        &[7; 100_000],
        b"\r\n--b--\r\n",
    ]
    .concat();
    let head = format!(
        "POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut client = Client::new(&[head.as_bytes(), &body].concat());
    let mut refusing = Refusing::default();
    assert!(read_request(&mut client, &mut refusing).is_none());
    assert!(String::from_utf8_lossy(&client.get_ref().output).starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(refusing.0.parts.is_empty(), "no part reached the sink");
    // The headers and a short drain, not the body.
    assert!(client.get_ref().at < head.len() + 2 * 4096 + 4096, "{} bytes read", client.get_ref().at);

    let right = head.replace("POST /up HTTP/1.1\r\n", "POST /up HTTP/1.1\r\nX-Paperust-Code: RIGHT\r\n");
    let mut client = Client::new(&[right.as_bytes(), &body].concat());
    let mut accepted = Refusing::default();
    assert!(read_request(&mut client, &mut accepted).is_some());
    assert_eq!(accepted.0.parts[0].1.len(), 100_000);
}

#[test]
fn a_read_cap_bounds_the_bytes_of_a_request() {
    let mut capped = Conn::new(Client::raw(&[1; 100])).with_budget(Duration::from_secs(5), 1_000).with_read_cap(10);
    let mut buf = [0; 64];
    let mut read = 0;
    let error = loop {
        match capped.read_within(&mut buf, Duration::from_millis(1)) {
            Ok(count) => read += count,
            Err(error) => break error,
        }
    };
    assert_eq!((read, error.kind()), (10, io::ErrorKind::ConnectionAborted));
}

/// Takes writes only within the time it is given; records each wait.
struct Slow {
    waits: Vec<Duration>,
}

impl Transport for Slow {
    fn read_within(&mut self, _: &mut [u8], _: Duration) -> io::Result<usize> {
        Ok(0)
    }

    fn write_within(&mut self, _: &[u8], wait: Duration) -> io::Result<()> {
        self.waits.push(wait);
        Ok(())
    }
}

#[test]
fn a_budgeted_write_waits_no_longer_than_the_time_left() {
    let mut budgeted = Conn::new(Slow { waits: Vec::new() }).with_budget(Duration::from_millis(500), 1_000_000);
    budgeted.write_all(&[0; 10_000]).unwrap();
    let waits = budgeted.into_inner().waits;
    assert_eq!(waits.len(), 3, "4 KiB pieces");
    assert!(waits.iter().all(|wait| *wait <= Duration::from_millis(500) && !wait.is_zero()));
}

#[test]
fn a_client_that_does_not_read_is_dropped_at_the_end_of_the_budget() {
    use std::io::Read;
    let (mut client, server) = half_request(b"");
    // No time earned per byte (a fixed deadline): Linux loopback buffers take megabytes, and a
    // byte rate would let the budget grow while they fill.
    let mut budgeted = Conn::new(server).with_budget(Duration::from_millis(300), 0);
    let started = std::time::Instant::now();
    // Far more than the socket buffers hold, while the client reads nothing.
    let written = budgeted.write_all(&vec![0; 64 << 20]);
    let took = started.elapsed();
    assert!(written.is_err());
    assert!(took < Duration::from_secs(2), "{took:?}");
    drop(budgeted);
    let mut sink = Vec::new();
    let _ = client.read_to_end(&mut sink);
}

/// A form with a field and two files whose data holds pieces of the delimiter.
fn tricky_form() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    // Every prefix of the marker `\r\n--b` but the marker itself.
    let first: Vec<u8> =
        b"\r\n--\r\n-\r\r\n--a\r\n\r--B\r".iter().copied().cycle().take(700).chain(*b"\r\n-").collect();
    let second: Vec<u8> = (0..=255u8).cycle().take(3000).collect();
    let body = [
        b"--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nline one\r\nline two\r\n".as_slice(),
        b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"one.bin\"\r\nContent-Type: x/y\r\n\r\n",
        &first,
        b"\r\n--b\r\nContent-Disposition: form-data; name=\"g\"; filename=\"two.bin\"\r\n\r\n",
        &second,
        b"\r\n--b--\r\n",
    ]
    .concat();
    (body, first, second)
}

fn form_request(body: &[u8], extra: &str) -> Vec<u8> {
    let head = format!(
        "POST /up?q=1 HTTP/1.1\r\n{extra}Content-Type: multipart/form-data; boundary=\"b\"\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

/// A transport that gives the first `split` bytes in one read, then the rest in reads of
/// `piece`.
struct Split {
    input: Vec<u8>,
    at: usize,
    split: usize,
    piece: usize,
}

impl Transport for Split {
    fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        let limit = if self.at < self.split { self.split - self.at } else { self.piece };
        let count = buf.len().min(self.input.len() - self.at).min(limit);
        buf[..count].copy_from_slice(&self.input[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }

    fn write_within(&mut self, _: &[u8], _: Duration) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_boundary_split_at_every_offset_is_found() {
    let (body, first, second) = tricky_form();
    let request = form_request(&body, "");
    for piece in [1, 3, 4096] {
        for split in 0..request.len() {
            let mut conn = Conn::new(Split { input: request.clone(), at: 0, split, piece });
            let mut files = Files::default();
            let parsed = read_request(&mut conn, &mut files).unwrap_or_else(|| panic!("split {split} piece {piece}"));
            assert_eq!(parsed.arg("note"), Some(&b"line one\r\nline two"[..]), "split {split} piece {piece}");
            assert_eq!(parsed.arg("q"), Some(&b"1"[..]));
            assert_eq!(files.parts.len(), 2, "split {split} piece {piece}");
            assert!(files.parts[0].1 == first, "split {split} piece {piece}");
            assert!(files.parts[1].1 == second, "split {split} piece {piece}");
            assert_eq!((files.ended, files.aborted), (2, 0));
        }
    }
}

#[test]
fn a_truncated_form_aborts_the_file_it_was_receiving() {
    let (body, first, _) = tricky_form();
    let request = form_request(&body, "");
    let body_start = request.len() - body.len();
    for cut in body_start..request.len() - 1 {
        let mut conn = Client::new(&request[..cut]);
        let mut files = Files::default();
        assert!(read_request(&mut conn, &mut files).is_none(), "cut at {cut}");
        assert_eq!(files.parts.len(), files.ended + files.aborted, "cut at {cut}: every file ended or aborted");
        assert!(files.aborted <= 1 && files.ended <= 1, "cut at {cut}");
        if files.ended == 1 {
            assert!(files.parts[0].1 == first, "cut at {cut}: a file ends only when whole");
        }
    }
}

#[test]
fn a_chunked_form_is_read() {
    let (body, first, second) = tricky_form();
    let mut chunked = Vec::new();
    for piece in body.chunks(333) {
        chunked.extend_from_slice(format!("{:x};ext=1\r\n", piece.len()).as_bytes());
        chunked.extend_from_slice(piece);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\nX-Trailer: t\r\n\r\n");
    let head =
        "POST /up HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n";
    let mut conn = Client::new(&[head.as_bytes(), &chunked].concat());
    let mut files = Files::default();
    assert!(read_request(&mut conn, &mut files).is_some());
    assert!(files.parts[0].1 == first && files.parts[1].1 == second);
}

#[test]
fn expect_continue_is_answered_before_the_body() {
    let (body, ..) = tricky_form();
    let mut conn = Client::new(&form_request(&body, "Expect: 100-continue\r\n"));
    let mut files = Files::default();
    serve(&mut conn, &mut files);
    let output = String::from_utf8_lossy(&conn.get_ref().output).into_owned();
    assert!(output.starts_with("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 500 "), "{output}");
    assert_eq!(files.parts.len(), 2);
}

#[test]
fn oversized_heads_are_refused() {
    let answer = |request: Vec<u8>| {
        let mut conn = Client::new(&request);
        assert!(read_request(&mut conn, &mut Files::default()).is_none());
        String::from_utf8_lossy(&conn.get_ref().output).lines().next().unwrap_or_default().to_string()
    };
    let big = format!("GET / HTTP/1.1\r\nCookie: {}\r\n\r\n", "c".repeat(9000));
    assert_eq!(answer(big.into_bytes()), "HTTP/1.1 431 Request Header Fields Too Large");
    let many = format!("GET / HTTP/1.1\r\n{}\r\n", "X-A: b\r\n".repeat(65));
    assert_eq!(answer(many.into_bytes()), "HTTP/1.1 431 Request Header Fields Too Large");
    let endless = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(9000));
    assert_eq!(answer(endless.into_bytes()), "HTTP/1.1 414 URI Too Long");
    assert_eq!(answer(b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n".to_vec()), "HTTP/1.1 400 Bad Request");
    assert_eq!(answer(b"GET / HTTP/2\r\n\r\n".to_vec()), "HTTP/1.1 400 Bad Request");
    let smuggled = b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec();
    assert_eq!(answer(smuggled), "HTTP/1.1 400 Bad Request");
    // A boundary longer than RFC 2046 allows.
    let long = format!(
        "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary={}\r\nContent-Length: 1\r\n\r\nx",
        "b".repeat(71)
    );
    assert_eq!(answer(long.into_bytes()), "HTTP/1.1 400 Bad Request");
}

/// Sends one byte every 20 ms and never ends its head.
struct Trickle {
    output: Vec<u8>,
}

impl Transport for Trickle {
    fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        std::thread::sleep(Duration::from_millis(20));
        buf[0] = b'a';
        Ok(1)
    }

    fn write_within(&mut self, data: &[u8], _: Duration) -> io::Result<()> {
        self.output.extend_from_slice(data);
        Ok(())
    }
}

#[test]
fn a_slow_head_is_cut_off_at_the_head_wait() {
    let mut conn = Conn::new(Trickle { output: Vec::new() }).with_head_wait(Duration::from_millis(300));
    let started = std::time::Instant::now();
    assert!(read_request(&mut conn, &mut Files::default()).is_none());
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(2), "{took:?}");
    assert!(conn.get_ref().output.starts_with(b"HTTP/1.1 408 Request Timeout\r\n"));
}

#[test]
fn a_url_encoded_body_adds_arguments() {
    let mut conn = Client::new(
        b"POST /f?a=1 HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 12\r\n\r\nb=2&c=x+y%21",
    );
    let request = read_request(&mut conn, &mut Files::default()).unwrap();
    assert_eq!(
        (request.arg("a"), request.arg("b"), request.arg("c")),
        (Some(&b"1"[..]), Some(&b"2"[..]), Some(&b"x y!"[..]))
    );
}

/// A site that counts the bytes uploaded to it and tells the main loop of each file.
#[derive(Default)]
struct Counting {
    received: usize,
    finished: Vec<usize>,
}

impl UploadSink for Counting {
    fn start(&mut self, _: &Request, _: &[u8]) {
        self.received = 0;
    }

    fn write(&mut self, data: &[u8]) {
        self.received += data.len();
    }

    fn end(&mut self) {
        self.finished.push(self.received);
    }

    fn abort(&mut self) {}
}

impl Handler for Counting {
    fn takes_upload(&self, _: &Request) -> bool {
        true
    }

    fn handle(&mut self, request: &Request) -> Response {
        Response::text(200, format!("{} {}", request.path, self.received))
    }
}

impl paperust_net::http::server::Site for Counting {
    type News = usize;

    fn news(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.finished)
    }
}

/// Set by the end hook of the server thread in the test below.
static ENDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[test]
fn the_server_thread_serves_tells_and_stops_while_a_client_hangs() {
    use paperust_net::http::server::{Event, JOIN_WAIT, Link, Options};
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let options = Options {
        budget: Duration::from_secs(30),
        bytes_per_second: 4096,
        stack_size: 64 * 1024,
        name: "web".into(),
        at_end: Some(|| ENDED.store(true, std::sync::atomic::Ordering::Relaxed)),
    };
    let before = paperust_net::workers_running();
    let mut link = Link::start(listener, Counting::default(), options).unwrap();
    let address = ("127.0.0.1", link.port());

    let (body, ..) = tricky_form();
    let mut client = std::net::TcpStream::connect(address).unwrap();
    client.write_all(&form_request(&body, "")).unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n") && answer.ends_with("/up 3000"), "{answer}");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let (mut news, mut served) = (Vec::new(), Vec::new());
    while (news.len() < 2 || served.is_empty()) && std::time::Instant::now() < deadline {
        news.extend(link.poll().into_iter().filter_map(|event| match event {
            Event::News(news) => Some(news),
            Event::Served { peer, .. } => {
                served.push(peer);
                None
            }
        }));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(news, [703, 3000]);
    assert_eq!(served, [client.local_addr().unwrap()], "the connection is noted for the log");

    // A client that sends half a head holds the thread; a stop still ends it at once.
    let mut hanging = std::net::TcpStream::connect(address).unwrap();
    hanging.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let started = std::time::Instant::now();
    assert!(link.finish().iter().all(|event| matches!(event, Event::Served { .. })));
    assert!(ENDED.load(std::sync::atomic::Ordering::Relaxed), "the end hook ran on the thread");
    assert!(started.elapsed() < JOIN_WAIT, "{:?}", started.elapsed());
    assert!(paperust_net::workers_running() <= before);
}

/// A client that sends `start` at once, then `then` over and over, a byte every 10 ms.
struct Dribble {
    start: Vec<u8>,
    then: &'static [u8],
    sent: usize,
    output: Vec<u8>,
}

impl Transport for Dribble {
    fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        if let Some(rest) = self.start.get(self.sent..).filter(|rest| !rest.is_empty()) {
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            self.sent += n;
            return Ok(n);
        }
        std::thread::sleep(Duration::from_millis(10));
        buf[0] = self.then[(self.sent - self.start.len()) % self.then.len()];
        self.sent += 1;
        Ok(1)
    }

    fn write_within(&mut self, data: &[u8], _: Duration) -> io::Result<()> {
        self.output.extend_from_slice(data);
        Ok(())
    }
}

#[test]
fn a_trickled_form_field_is_cut_off_at_the_part_wait() {
    use paperust_net::http::MAX_PART_WAIT;
    let start = b"POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: 100000\r\n\r\n\
        --b\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\n";
    for then in [&b"\r\n"[..], b"X-Slow: x\r\n"] {
        let mut start = start.to_vec();
        if then != b"\r\n" {
            // Headers of the part that never end.
            start.truncate(start.len() - 2);
        }
        let mut conn = Conn::new(Dribble { start, then, sent: 0, output: Vec::new() });
        let started = std::time::Instant::now();
        assert!(read_request(&mut conn, &mut Files::default()).is_none());
        let took = started.elapsed();
        assert!(took >= MAX_PART_WAIT && took < MAX_PART_WAIT * 2, "{took:?}");
        assert!(conn.get_ref().output.is_empty(), "a broken form gets no answer");
    }
}

#[test]
fn the_boundary_is_found_by_its_name() {
    let form = b"--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--b--\r\n";
    for content_type in [
        "multipart/form-data; boundary=b",
        "multipart/form-data; BOUNDARY=\"b\"; charset=utf-8",
        "multipart/form-data; charset=a=b; boundary = b ",
    ] {
        let mut raw =
            format!("POST /f HTTP/1.1\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n", form.len())
                .into_bytes();
        raw.extend_from_slice(form);
        let request = read_request(&mut Client::new(&raw), &mut Files::default());
        assert_eq!(
            request.and_then(|request| request.arg("x").map(<[u8]>::to_vec)).as_deref(),
            Some(&b"1"[..]),
            "{content_type}"
        );
    }
    let mut missing =
        Client::new(b"POST /f HTTP/1.1\r\nContent-Type: multipart/form-data; charset=b\r\nContent-Length: 1\r\n\r\nx");
    assert!(read_request(&mut missing, &mut Files::default()).is_none());
    assert!(missing.get_ref().output.starts_with(b"HTTP/1.1 400 "));
}

#[test]
fn form_fields_past_the_limit_are_ignored() {
    use paperust_net::http::MAX_POST_ARGS;
    let mut form = Vec::new();
    for i in 0..MAX_POST_ARGS + 5 {
        form.extend_from_slice(
            format!("--b\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\n{i}\r\n").as_bytes(),
        );
    }
    form.extend_from_slice(b"--b--\r\n");
    let mut raw = format!(
        "POST /f?q=1 HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\n\r\n",
        form.len()
    )
    .into_bytes();
    raw.extend_from_slice(&form);
    let request = read_request(&mut Client::new(&raw), &mut Files::default()).expect("the request is read");
    assert_eq!(request.args.len(), MAX_POST_ARGS);
    assert_eq!(request.arg("f0"), Some(&b"0"[..]));
    assert_eq!(request.arg(&format!("f{}", MAX_POST_ARGS - 1)), Some(format!("{}", MAX_POST_ARGS - 1).as_bytes()));
    assert_eq!(request.arg("q"), None, "no room left for the query");
}

/// A client whose service starts stopping once `stop_at` bytes were read.
struct Stopping {
    input: Vec<u8>,
    at: usize,
    stop_at: usize,
}

impl Transport for Stopping {
    fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        let n = (self.input.len() - self.at).min(buf.len()).min(1000);
        buf[..n].copy_from_slice(&self.input[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }

    fn write_within(&mut self, _: &[u8], _: Duration) -> io::Result<()> {
        Ok(())
    }

    fn is_stopped(&self) -> bool {
        self.at >= self.stop_at
    }
}

#[test]
fn a_stopping_service_writes_nothing_more_of_an_upload() {
    let file = vec![b'x'; 100_000];
    let mut body = b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n".to_vec();
    body.extend_from_slice(&file);
    body.extend_from_slice(b"\r\n--b--\r\n");
    let mut input = format!(
        "POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    input.extend_from_slice(&body);
    let mut conn = Conn::new(Stopping { input, at: 0, stop_at: 20_000 });
    let mut sink = Counting::default();
    assert!(read_request(&mut conn, &mut sink).is_none(), "the form breaks off");
    assert!(sink.received <= 20_000, "{} bytes written after the stop", sink.received);
    assert!(sink.finished.is_empty(), "the upload did not end");
}
