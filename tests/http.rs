//! The parts of the HTTP core a server that answers later builds on: reading a request without
//! answering it, writing the answer afterwards, and the connection budget.

use std::io;
use std::time::Duration;

use paperust_net::http::{
    Budgeted, Connection, Handler, Method, Request, Response, UploadSink, read_request, write_response,
};

/// A client that sent `input` and reads what the server writes.
struct Client {
    input: Vec<u8>,
    at: usize,
    output: Vec<u8>,
}

impl Client {
    fn new(input: &[u8]) -> Self {
        Self { input: input.to_vec(), at: 0, output: Vec::new() }
    }
}

impl Connection for Client {
    fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        let count = buf.len().min(self.input.len() - self.at).min(7);
        buf[..count].copy_from_slice(&self.input[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.output.extend_from_slice(data);
        Ok(())
    }
}

/// Keeps the file parts it is given.
#[derive(Default)]
struct Files {
    parts: Vec<(Vec<u8>, Vec<u8>)>,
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

    fn end(&mut self) {}

    fn abort(&mut self) {}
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
    assert!(client.output.is_empty(), "nothing is answered yet");

    write_response(&mut client, Response::new(204, "text/plain", Vec::new())).unwrap();
    let head = String::from_utf8(client.output).unwrap();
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
    assert!(String::from_utf8_lossy(&client.output).starts_with("HTTP/1.1 414 URI Too Long"));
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
        assert!(client.output.starts_with(expected.as_bytes()), "{status}");
    }
}

#[test]
fn a_budget_grows_with_the_data_and_runs_out() {
    let mut budgeted = Budgeted::new(Client::new(&[7; 64]), Duration::from_millis(30), 16);
    let mut buf = [0; 64];
    let mut read = 0;
    while read < 64 {
        read += budgeted.read_within(&mut buf[read..], Duration::from_millis(1)).unwrap();
    }
    // 64 bytes at 16 a second earn four more seconds.
    assert!(budgeted.left().unwrap() > Duration::from_secs(3));

    let mut short = Budgeted::new(Client::new(b""), Duration::from_millis(5), 1_000_000);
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
    // gives up then, not after its own timeouts of 5 and 10 s (spinning meanwhile).
    for request in [&b"GET / HTTP/1.1\r\nHost: dev\r\n"[..], b"POST /f HTTP/1.1\r\nContent-Length: 1000\r\n\r\nab"] {
        let (_client, server) = half_request(request);
        let mut budgeted = Budgeted::new(server, Duration::from_millis(300), 1_000_000);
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
    assert!(String::from_utf8_lossy(&client.output).starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(refusing.0.parts.is_empty(), "no part reached the sink");
    // The headers and a short drain, not the body.
    assert!(client.at < head.len() + 2 * 4096 + 64, "{} bytes read", client.at);

    let right = head.replace("POST /up HTTP/1.1\r\n", "POST /up HTTP/1.1\r\nX-Paperust-Code: RIGHT\r\n");
    let mut client = Client::new(&[right.as_bytes(), &body].concat());
    let mut accepted = Refusing::default();
    assert!(read_request(&mut client, &mut accepted).is_some());
    assert_eq!(accepted.0.parts[0].1.len(), 100_000);
}

#[test]
fn a_read_cap_bounds_the_bytes_of_a_request() {
    let mut capped = Budgeted::new(Client::new(&[1; 100]), Duration::from_secs(5), 1_000).with_read_cap(10);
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

impl Connection for Slow {
    fn read_within(&mut self, _: &mut [u8], _: Duration) -> io::Result<usize> {
        Ok(0)
    }

    fn write_all(&mut self, _: &[u8]) -> io::Result<()> {
        panic!("a budgeted write gives its time");
    }

    fn write_within(&mut self, _: &[u8], wait: Duration) -> io::Result<()> {
        self.waits.push(wait);
        Ok(())
    }
}

#[test]
fn a_budgeted_write_waits_no_longer_than_the_time_left() {
    let mut budgeted = Budgeted::new(Slow { waits: Vec::new() }, Duration::from_millis(500), 1_000_000);
    budgeted.write_all(&[0; 10_000]).unwrap();
    let waits = budgeted.into_inner().waits;
    assert_eq!(waits.len(), 3, "4 KiB pieces");
    assert!(waits.iter().all(|wait| *wait <= Duration::from_millis(500) && !wait.is_zero()));
}

#[test]
fn a_client_that_does_not_read_is_dropped_at_the_end_of_the_budget() {
    use std::io::Read;
    let (mut client, server) = half_request(b"");
    // No time earned per byte: Linux loopback buffers take megabytes, and a byte rate would let
    // the budget grow while they fill.
    let mut budgeted = Budgeted::new(server, Duration::from_millis(300), 1 << 40);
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
