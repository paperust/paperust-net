use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread::JoinHandle;

/// A server that gives each connection the next of `answers`, then closes it; the requests.
fn server(answers: Vec<Vec<u8>>) -> (String, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let thread = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for answer in answers {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
                request.push(byte[0]);
            }
            requests.push(String::from_utf8(request).unwrap());
            // The client may have hung up on a refused answer.
            let _ = stream.write_all(&answer);
        }
        requests
    });
    (base, thread)
}

fn fetched(url: &str, max: u64) -> (Result<u64, FetchError>, Vec<u8>) {
    let mut got = Vec::new();
    let stop = Arc::new(AtomicBool::new(false));
    let result = get(&Plain, &Url::parse(url).unwrap(), "test/1", max, &stop, &mut |data| {
        got.extend_from_slice(data);
        Ok(())
    });
    (result, got)
}

fn answer(head: &str, body: &[u8]) -> Vec<u8> {
    [format!("HTTP/1.1 {}\r\n\r\n", head.replace('\n', "\r\n")).as_bytes(), body].concat()
}

#[test]
fn urls_are_split_and_checked() {
    let url = Url::parse("https://GitHub.com/a/b?c=%20d#e").unwrap();
    assert_eq!((url.tls, url.host.as_str(), url.port, url.target.as_str()), (true, "github.com", 443, "/a/b?c=%20d"));
    let url = Url::parse("http://10.0.0.1:8080").unwrap();
    assert_eq!((url.tls, url.host.as_str(), url.port, url.target.as_str()), (false, "10.0.0.1", 8080, "/"));
    assert_eq!(Url::parse("http://a?b").unwrap().target, "/?b");
    for bad in [
        "",
        "a.b/c",
        "ftp://a/",
        "http://",
        "http:///a",
        "http://u:p@a/",
        "http://a:/",
        "http://a:+80/",
        "http://a:99999/",
        "http://a/b c",
        "http://a/b\r\nX: y",
        "http://a\r\nb/",
        "http://[::1]/",
        "http://a/\u{e9}",
    ] {
        assert_eq!(Url::parse(bad), None, "{bad:?}");
    }
    assert_eq!(Url::parse(&format!("http://a/{}", "b".repeat(MAX_TARGET))), None);
}

#[test]
fn a_body_arrives_whole_whatever_its_framing() {
    let data: Vec<u8> = (0..100_000u32).map(|n| n as u8).collect();
    let mut chunked = Vec::new();
    for part in data.chunks(7000) {
        chunked.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        chunked.extend_from_slice(part);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let (base, thread) = server(vec![
        answer("200 OK\nContent-Length: 100000", &data),
        answer("200 OK\nTransfer-Encoding: chunked", &chunked),
    ]);
    for _ in 0..2 {
        let (result, got) = fetched(&format!("{base}/a?b"), 100_000);
        assert_eq!(result.unwrap(), 100_000);
        assert!(got == data);
    }
    let requests = thread.join().unwrap();
    let host = base.strip_prefix("http://").unwrap();
    assert!(requests[0].starts_with(&format!("GET /a?b HTTP/1.1\r\nHost: {host}\r\nUser-Agent: test/1\r\n")));
}

#[test]
fn a_body_past_its_limit_cut_or_without_a_size_is_an_error() {
    let (base, thread) = server(vec![
        answer("200 OK\nContent-Length: 11", b"12345678901"),
        answer("200 OK\nTransfer-Encoding: chunked", b"b\r\n12345678901\r\n0\r\n\r\n"),
        answer("200 OK\nContent-Length: 10", b"123456789"),
        answer("200 OK\nTransfer-Encoding: chunked", b"9\r\n123456789\r\n"),
        answer("200 OK", b"123"),
        answer("404 Not Found\nContent-Length: 3", b"123"),
        b"SSH-2.0-x\r\n\r\n".to_vec(),
        Vec::new(),
    ]);
    let next = || fetched(&base, 10).0.unwrap_err();
    assert!(matches!(next(), FetchError::TooLarge));
    assert!(matches!(next(), FetchError::TooLarge));
    assert!(matches!(next(), FetchError::Connection(_)));
    assert!(matches!(next(), FetchError::Connection(_)));
    assert!(matches!(next(), FetchError::Protocol));
    assert!(matches!(next(), FetchError::Status(404)));
    assert!(matches!(next(), FetchError::Protocol));
    assert!(matches!(next(), FetchError::Connection(_)));
    thread.join().unwrap();
}

#[test]
fn redirects_are_followed_a_few_times() {
    let moved = |to: &str| answer(&format!("302 Found\nLocation: {to}\nContent-Length: 0"), b"");
    let (last, last_thread) = server(vec![answer("200 OK\nContent-Length: 2", b"ok")]);
    let (base, thread) = server(vec![moved("/next?x"), moved(&format!("{last}/file"))]);
    assert_eq!(fetched(&base, 10).1, b"ok");
    assert!(thread.join().unwrap()[1].starts_with("GET /next?x "));
    assert!(last_thread.join().unwrap()[0].starts_with("GET /file "));

    let (base, thread) = server(vec![moved("/"); MAX_REDIRECTS + 1]);
    assert!(matches!(fetched(&base, 10).0, Err(FetchError::Protocol)));
    thread.join().unwrap();
    for bad in ["ftp://a/", "mailto:a@b", "http://u:p@a/", "//", ""] {
        let (base, thread) = server(vec![moved(bad)]);
        assert!(matches!(fetched(&base, 10).0, Err(FetchError::Protocol)), "{bad:?}");
        thread.join().unwrap();
    }
}

/// Answers every connection, TLS asked for or not, with `0`.
struct Fixed(Vec<u8>);

struct Canned(io::Cursor<Vec<u8>>);

impl Transport for Canned {
    fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
        self.0.read(buf)
    }

    fn write_within(&mut self, _: &[u8], _: Duration) -> io::Result<()> {
        Ok(())
    }
}

impl Connect for Fixed {
    fn connect(&self, _: &Url, _: &Arc<AtomicBool>) -> io::Result<Box<dyn Transport>> {
        Ok(Box::new(Canned(io::Cursor::new(self.0.clone()))))
    }
}

#[test]
fn a_redirect_never_drops_tls_and_plain_never_speaks_it() {
    let moved = Fixed(answer("302 Found\nLocation: http://a/b\nContent-Length: 0", b""));
    let stop = Arc::new(AtomicBool::new(false));
    let secure = Url::parse("https://a/").unwrap();
    let result = get(&moved, &secure, "test/1", 10, &stop, &mut |_| Ok(()));
    assert!(matches!(result, Err(FetchError::Protocol)));
    let result = get(&Plain, &secure, "test/1", 10, &stop, &mut |_| Ok(()));
    assert!(matches!(result, Err(FetchError::Connection(error)) if error.kind() == io::ErrorKind::Unsupported));
}

#[test]
fn a_stop_and_a_full_card_end_a_download() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(&answer("200 OK\nContent-Length: 10", b"12345")).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        flag.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(500));
    });
    let started = std::time::Instant::now();
    assert!(matches!(get(&Plain, &url, "test/1", 10, &stop, &mut |_| Ok(())), Err(FetchError::Stopped)));
    assert!(started.elapsed() < Duration::from_secs(3));
    thread.join().unwrap();

    let (base, thread) = server(vec![answer("200 OK\nContent-Length: 5", b"12345")]);
    let url = Url::parse(&base).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let full = get(&Plain, &url, "test/1", 10, &stop, &mut |_| Err(io::ErrorKind::StorageFull.into()));
    assert!(matches!(full, Err(FetchError::Sink(_))));
    thread.join().unwrap();
}

#[test]
fn links_are_resolved_as_a_browser_does() {
    let base = Url::parse("https://a.b:8443/opds/new/list.xml?page=2").unwrap();
    for (link, expected) in [
        ("https://c.d/x", "https://c.d/x"),
        ("HTTP://C.D", "http://c.d/"),
        ("//c.d:80/x?y", "https://c.d:80/x?y"),
        ("/root/x#part", "https://a.b:8443/root/x"),
        ("next", "https://a.b:8443/opds/new/next"),
        ("./next/", "https://a.b:8443/opds/new/next/"),
        ("../x/../y?q=../z", "https://a.b:8443/opds/y?q=../z"),
        ("../../../../x", "https://a.b:8443/x"),
        ("..", "https://a.b:8443/opds/"),
        (".", "https://a.b:8443/opds/new/"),
        ("?page=3", "https://a.b:8443/opds/new/list.xml?page=3"),
        ("", "https://a.b:8443/opds/new/list.xml?page=2"),
        ("#top", "https://a.b:8443/opds/new/list.xml?page=2"),
        (" /\u{44f} b/%20<\"> ", "https://a.b:8443/%D1%8F%20b/%20%3C%22%3E"),
        ("x/a:b", "https://a.b:8443/opds/new/x/a:b"),
        ("/a\r\nHost: evil", "https://a.b:8443/a%0D%0AHost:%20evil"),
    ] {
        assert_eq!(base.join(link).map(|url| url.to_string()).as_deref(), Some(expected), "{link:?}");
    }
    for bad in ["mailto:a@b", "javascript:x", "ftp://a/", "http://\u{44f}/", "//", "http:/x"] {
        assert_eq!(base.join(bad), None, "{bad:?}");
    }
    assert_eq!(Url::parse("http://a:80/b").unwrap().to_string(), "http://a/b");
    assert_eq!(encode_query("a b&\u{44f}/~"), "a%20b%26%D1%8F%2F~");
}

#[test]
fn a_password_goes_to_its_own_server_alone() {
    let moved = |to: &str| answer(&format!("302 Found\nLocation: {to}\nContent-Length: 0"), b"");
    let (other, other_thread) = server(vec![answer("200 OK\nContent-Length: 2", b"ok")]);
    let (base, thread) = server(vec![moved("/next"), moved(&format!("{other}/file"))]);
    let url = Url::parse(&base).unwrap();
    let credentials = Basic::new(&url, "Aladdin", "open sesame");
    assert!(!format!("{credentials:?}").contains("QWxh"));
    let request = Request { url: &url, agent: "test/1", accept: "a/b", credentials: Some(&credentials), max: 10 };
    struct Seen(Option<Start>, Vec<u8>);
    impl Sink for Seen {
        fn start(&mut self, start: &Start) -> io::Result<()> {
            self.0 = Some(start.clone());
            Ok(())
        }
        fn write(&mut self, data: &[u8]) -> io::Result<()> {
            self.1.extend_from_slice(data);
            Ok(())
        }
    }
    let mut seen = Seen(None, Vec::new());
    assert_eq!(fetch(&Plain, &request, &Arc::new(AtomicBool::new(false)), &mut seen).unwrap(), 2);
    let start = seen.0.unwrap();
    assert_eq!((start.url.to_string(), start.length), (format!("{other}/file"), Some(2)));
    for request in thread.join().unwrap() {
        assert!(request.contains("\r\nAccept: a/b\r\nAuthorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n"));
    }
    assert!(!other_thread.join().unwrap()[0].contains("Authorization"));
    assert_eq!((base64(b""), base64(b"a"), base64(b"ab")), (String::new(), "YQ==".into(), "YWI=".into()));
}
