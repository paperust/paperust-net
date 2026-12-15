//! The routes and limits of the web server over scripted connections, with the cases of
//! `UploadStateTest.cpp` that need no failing card, and attempts to leave the card.

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

use paperust_net::http::{Connection, UploadSink, serve};
use paperust_net::server::{Host, Server, Status, image_cache_path, matches_etag};

/// A client that sends its pieces, then closes or stays silent, and records the answer.
struct Script {
    pieces: VecDeque<Vec<u8>>,
    close: bool,
    out: Vec<u8>,
}

impl Script {
    fn new(request: &[u8]) -> Self {
        Self::pieces(vec![request.to_vec()])
    }

    fn pieces(pieces: Vec<Vec<u8>>) -> Self {
        Self { pieces: pieces.into(), close: true, out: Vec::new() }
    }

    fn status(&self) -> Option<u16> {
        let line = self.out.split(|byte| *byte == b'\r').next()?;
        std::str::from_utf8(line).ok()?.split(' ').nth(1)?.parse().ok()
    }

    fn body(&self) -> Vec<u8> {
        let at = self.out.windows(4).position(|window| window == b"\r\n\r\n").map_or(self.out.len(), |at| at + 4);
        let head = String::from_utf8_lossy(&self.out[..at]);
        let body = &self.out[at..];
        if !head.contains("Transfer-Encoding: chunked") {
            return body.to_vec();
        }
        let mut data = Vec::new();
        let mut rest = body;
        loop {
            let line_end = rest.windows(2).position(|window| window == b"\r\n").unwrap();
            let size = usize::from_str_radix(std::str::from_utf8(&rest[..line_end]).unwrap(), 16).unwrap();
            if size == 0 {
                return data;
            }
            data.extend_from_slice(&rest[line_end + 2..line_end + 2 + size]);
            rest = &rest[line_end + 4 + size..];
        }
    }
}

impl Connection for Script {
    fn read_within(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize> {
        let Some(mut piece) = self.pieces.pop_front() else {
            if self.close {
                return Ok(0);
            }
            std::thread::sleep(wait);
            return Err(ErrorKind::WouldBlock.into());
        };
        let n = piece.len().min(buf.len());
        buf[..n].copy_from_slice(&piece[..n]);
        if n < piece.len() {
            self.pieces.push_front(piece.split_off(n));
        }
        Ok(n)
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.out.extend_from_slice(data);
        Ok(())
    }
}

struct Device;

impl Host for Device {
    fn status(&self) -> Status {
        Status {
            version: "0.0.0".into(),
            ip: "127.0.0.1".into(),
            access_point: false,
            rssi: -50,
            free_heap: 1,
            uptime_seconds: 7,
        }
    }
}

fn card(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("paperust-net-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn request(server: &mut Server<Device>, text: &[u8]) -> Script {
    let mut script = Script::new(text);
    serve(&mut script, server);
    script
}

fn get(server: &mut Server<Device>, target: &str) -> Script {
    request(server, format!("GET {target} HTTP/1.1\r\nHost: reader\r\n\r\n").as_bytes())
}

fn post(server: &mut Server<Device>, target: &str) -> Script {
    request(server, format!("POST {target} HTTP/1.1\r\nHost: reader\r\nContent-Length: 0\r\n\r\n").as_bytes())
}

fn multipart(target: &str, fields: &[(&str, &str)], file: Option<(&str, &[u8])>) -> Vec<u8> {
    let boundary = "PaperustBoundary";
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes(),
        );
    }
    if let Some((name, data)) = file {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let mut text = format!(
        "POST {target} HTTP/1.1\r\nHost: reader\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    text.extend_from_slice(&body);
    text
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn status_page_and_listing() {
    let root = card("listing");
    std::fs::create_dir_all(root.join("Books")).unwrap();
    std::fs::create_dir_all(root.join(".config/paperust")).unwrap();
    std::fs::write(root.join("Books/a \"b\".epub"), b"12345").unwrap();
    std::fs::write(root.join("Books/.hidden"), b"").unwrap();
    std::fs::write(root.join("firmware.bin"), b"").unwrap();
    let mut server = Server::new(&root, Device);

    let status = get(&mut server, "/api/status");
    assert_eq!(status.status(), Some(200));
    assert_eq!(
        String::from_utf8(status.body()).unwrap(),
        r#"{"version":"0.0.0","ip":"127.0.0.1","mode":"STA","rssi":-50,"freeHeap":1,"uptime":7}"#
    );

    let page = get(&mut server, "/");
    assert_eq!(page.status(), Some(200));
    assert!(page.body().starts_with(&[0x1f, 0x8b]), "the page is gzipped");
    let head = String::from_utf8_lossy(&page.out);
    let etag = head.lines().find_map(|line| line.strip_prefix("ETag: ")).unwrap().to_string();
    let cached = request(&mut server, format!("GET / HTTP/1.1\r\nIf-None-Match: W/{etag}\r\n\r\n").as_bytes());
    assert_eq!(cached.status(), Some(304));
    assert!(cached.body().is_empty());

    let root_list = String::from_utf8(get(&mut server, "/api/files").body()).unwrap();
    assert_eq!(root_list, r#"[{"name":"Books","isDirectory":true,"size":0,"isEpub":false}]"#);
    let books = String::from_utf8(get(&mut server, "/api/files?path=Books/").body()).unwrap();
    assert_eq!(books, r#"[{"name":"a \"b\".epub","isDirectory":false,"size":5,"isEpub":true}]"#);
    assert_eq!(get(&mut server, "/api/files?path=/missing").status(), Some(404));
    assert_eq!(get(&mut server, "/nowhere").status(), Some(404));
    assert_eq!(post(&mut server, "/").status(), Some(404), "routes match the method");

    let download = get(&mut server, "/download?path=%2FBooks%2Fa%20%22b%22.epub");
    assert_eq!(download.status(), Some(200));
    assert_eq!(download.body(), b"12345");
}

#[test]
fn folders_rename_and_delete() {
    let root = card("manage");
    let mut server = Server::new(&root, Device);
    assert_eq!(post(&mut server, "/mkdir?name=Books").status(), Some(200));
    assert!(root.join("Books").is_dir());
    assert_eq!(String::from_utf8(post(&mut server, "/mkdir?name=Books").body()).unwrap(), "Folder already exists");
    // Form fields come first, as the page sends them.
    let form = multipart("/mkdir", &[("name", "Sa\u{301}ch"), ("path", "/Books")], None);
    assert_eq!(request(&mut server, &form).status(), Some(200));
    assert!(root.join("Books/Sách").is_dir(), "names are stored in NFC");
    assert_eq!(
        String::from_utf8(post(&mut server, "/mkdir?name=%E4%B8%AD").body()).unwrap(),
        "CJK filenames are not supported"
    );

    std::fs::write(root.join("Books/photo.jpg"), b"jpeg").unwrap();
    std::fs::write(root.join("Books/.photo.jpg.bmp"), b"cache").unwrap();
    assert_eq!(post(&mut server, "/rename?path=/Books/photo.jpg&newName=pic.jpg").status(), Some(200));
    assert!(root.join("Books/pic.jpg").is_file());
    assert!(!root.join("Books/.photo.jpg.bmp").exists(), "the image cache goes with the old name");
    assert_eq!(post(&mut server, "/rename?path=/Books/pic.jpg&newName=Sách").status(), Some(400));
    assert_eq!(post(&mut server, "/rename?path=/Books/none&newName=x").status(), Some(404));

    std::fs::write(root.join("Books/.pic.jpg.bmp"), b"cache").unwrap();
    assert_eq!(post(&mut server, "/delete?path=/Books&type=folder").body(), b"Folder not empty");
    assert_eq!(post(&mut server, "/delete?path=/Books/pic.jpg").status(), Some(200));
    assert!(!root.join("Books/.pic.jpg.bmp").exists());
    assert_eq!(post(&mut server, "/delete?path=/Books/Sách&type=folder").status(), Some(200));
    std::fs::write(root.join("Books/.left.png.bmp"), b"cache").unwrap();
    assert_eq!(
        post(&mut server, "/delete?path=/Books&type=folder").status(),
        Some(200),
        "caches alone do not keep a folder"
    );
    assert_eq!(server.take_deleted(), ["/Books/pic.jpg", "/Books/Sách", "/Books"]);
    assert_eq!(post(&mut server, "/delete?path=/").body(), b"Cannot delete root");
}

#[test]
fn uploads_replace_files_safely() {
    let root = card("upload");
    std::fs::create_dir_all(root.join("Books")).unwrap();
    std::fs::write(root.join("Books/book.epub"), b"original").unwrap();
    let mut server = Server::new(&root, Device);

    // Data that holds pieces of the boundary must arrive whole.
    let mut data = b"\r\n--PaperustBoundar\r\n-".repeat(300);
    data.extend_from_slice(b"end\r");
    let form = multipart("/upload?path=%2FBooks", &[], Some(("book.epub", &data)));
    // Delivered in small pieces, as a slow network does.
    let mut script = Script::pieces(form.chunks(7).map(<[u8]>::to_vec).collect());
    serve(&mut script, &mut server);
    assert_eq!(script.status(), Some(200), "{}", String::from_utf8_lossy(&script.out));
    assert_eq!(String::from_utf8(script.body()).unwrap(), "File uploaded: book.epub");
    assert_eq!(std::fs::read(root.join("Books/book.epub")).unwrap(), data);
    let leftovers: Vec<_> = std::fs::read_dir(root.join(".config/paperust")).unwrap().flatten().collect();
    assert!(leftovers.is_empty(), "no temporary files stay");

    let rejected = request(&mut server, &multipart("/upload", &[], Some(("tool.exe", b"x"))));
    assert_eq!(rejected.body(), b"Unsupported file type");
    let fresh = post(&mut server, "/upload");
    assert_eq!(fresh.body(), b"Unknown error", "an earlier upload does not answer a later request");

    // A form that breaks off in the file: no answer, the original stays, nothing is left.
    let mut broken = multipart("/upload?path=/Books", &[], Some(("book.epub", b"replacement")));
    broken.truncate(broken.len() - 30);
    let script = request(&mut server, &broken);
    assert!(script.out.is_empty());
    assert_eq!(read(&root.join("Books/book.epub")).len(), data.len());
    assert_eq!(std::fs::read_dir(root.join(".config/paperust")).unwrap().count(), 0);

    let locale =
        request(&mut server, &multipart("/api/locale", &[], Some(("ru.txt", b"[x]\n_language_name = Russian\n"))));
    assert_eq!(locale.body(), b"Locale file uploaded");
    assert_eq!(
        String::from_utf8(get(&mut server, "/api/locale").body()).unwrap(),
        r#"{"exists":true,"size":29,"language":"Russian"}"#
    );
    assert_eq!(post(&mut server, "/api/locale-delete").body(), b"Locale file deleted");
    assert_eq!(post(&mut server, "/api/locale-delete").status(), Some(404));
    let firmware = request(&mut server, &multipart("/api/firmware", &[], Some(("fw.img", b"x"))));
    assert_eq!(firmware.body(), b"Only .bin files accepted");
    assert_eq!(get(&mut server, "/api/firmware").body(), br#"{"exists":false}"#);
}

#[test]
fn upload_state_keeps_the_original_until_done() {
    let root = card("state");
    std::fs::write(root.join("book.epub"), b"original").unwrap();
    let mut server = Server::new(&root, Device);
    let start = paperust_net::http::Request::new(paperust_net::http::Method::Post, "/upload");
    server.start(&start, b"book.epub");
    server.write(b"repl");
    assert_eq!(read(&root.join("book.epub")), "original", "transfer leaves the original unchanged");
    server.abort();
    assert_eq!(read(&root.join("book.epub")), "original", "abort preserves the original");
    assert_eq!(
        std::fs::read_dir(root.join(".config/paperust")).unwrap().count(),
        0,
        "abort removes its temporary file"
    );
    server.start(&start, b"book.epub");
    server.write(b"replacement");
    server.end();
    server.abort();
    assert_eq!(read(&root.join("book.epub")), "replacement", "late abort preserves a completed upload");
}

/// An answer that does nothing: refused, missing, too long, or failed.
fn refused(status: Option<u16>) -> bool {
    matches!(status, Some(400 | 403 | 404 | 414 | 500))
}

fn short(text: &str) -> &str {
    &text[..text.len().min(48)]
}

#[test]
fn requests_cannot_leave_the_card() {
    let outside = card("outside");
    std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
    let root = outside.join("card");
    std::fs::create_dir_all(root.join(".config/paperust")).unwrap();
    std::fs::write(root.join(".config/paperust/wifi.txt"), b"password").unwrap();
    std::fs::write(root.join("book.txt"), b"book").unwrap();
    let mut server = Server::new(&root, Device);
    let long = "a".repeat(10_000);
    let attempts = [
        "..%2fsecret.txt",
        "/..%2fsecret.txt",
        "/%2e%2e/secret.txt",
        "%2E%2E%2Fsecret.txt",
        "/book.txt%2f..%2f..%2fsecret.txt",
        "/..%5csecret.txt",
        "%5c..%5csecret.txt",
        "/book.txt%00.epub",
        "/.config/paperust/wifi.txt",
        "%2F.config%2Fpaperust%2Fwifi.txt",
        "/%2econfig/paperust/wifi.txt",
        "/firmware.bin",
    ];
    for attempt in attempts.iter().map(|attempt| attempt.to_string()).chain([format!("/{long}")]) {
        let download = get(&mut server, &format!("/download?path={attempt}"));
        assert!(refused(download.status()), "download {}: {:?}", short(&attempt), download.status());
        assert!(!download.body().windows(6).any(|window| window == b"secret" || window == b"passwo"));
        let list = get(&mut server, &format!("/api/files?path={attempt}"));
        assert!(refused(list.status()), "list {}", short(&attempt));
        for target in [
            format!("/delete?path={attempt}"),
            format!("/rename?path={attempt}&newName=x.txt"),
            format!("/mkdir?path={attempt}&name=x"),
            format!("/mkdir?name={attempt}"),
            format!("/rename?path=/book.txt&newName={attempt}"),
        ] {
            let answer = post(&mut server, &target);
            assert!(refused(answer.status()), "{}: {:?}", short(&target), answer.status());
        }
        let upload = request(&mut server, &multipart(&format!("/upload?path={attempt}"), &[], Some(("x.txt", b"x"))));
        assert!(refused(upload.status()), "upload into {}", short(&attempt));
    }
    // A file name in a form is taken as it is, not URL-decoded.
    for name in [
        "../secret.txt",
        "..\\secret.txt",
        "/secret.txt",
        ".config/x.txt",
        "x\u{0}.txt",
        ".hidden.txt",
        &format!("{long}.txt"),
    ] {
        let named = request(&mut server, &multipart("/upload", &[], Some((name, b"x"))));
        assert_ne!(named.status(), Some(200), "upload named {}", short(name));
    }
    assert_eq!(read(&outside.join("secret.txt")), "secret");
    assert_eq!(read(&root.join(".config/paperust/wifi.txt")), "password");
    assert_eq!(read(&root.join("book.txt")), "book");
    let names: Vec<_> = std::fs::read_dir(&outside).unwrap().flatten().map(|entry| entry.file_name()).collect();
    assert_eq!(names.len(), 2, "nothing new beside the card: {names:?}");
    let names: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().map(|entry| entry.file_name()).collect();
    assert_eq!(names.len(), 2, "nothing new on the card: {names:?}");
}

#[test]
fn protocol_limits_follow_the_patched_webserver() {
    let root = card("limits");
    let mut server = Server::new(&root, Device);
    let prefix = b"GET /api/status HTTP/1.1\r\nHost: reader\r\n".to_vec();
    let mut header = prefix.clone();
    header.extend_from_slice(&[b"X-Test: ".to_vec(), vec![b'x'; 8192], b"\r\n\r\n".to_vec()].concat());
    assert_eq!(request(&mut server, &header).status(), Some(431));
    let uri = [b"GET /".to_vec(), vec![b'x'; 5000], b" HTTP/1.1\r\n\r\n".to_vec()].concat();
    assert_eq!(request(&mut server, &uri).status(), Some(414));
    assert_eq!(request(&mut server, &prefix).status(), Some(408), "incomplete headers and EOF");
    let mut bare_cr = prefix.clone();
    bare_cr.extend_from_slice(b"X-Test: value\rx");
    assert_eq!(request(&mut server, &bare_cr).status(), Some(408), "CR without LF");
    assert!(request(&mut server, b"GET\r\n\r\n").out.is_empty(), "a request line without a target is dropped");

    let storm = format!("/api/files?path=/&{}", "&".repeat(3500));
    assert_eq!(get(&mut server, &storm).status(), Some(200));
    let many = format!("/api/files?{}path=/missing", "x=1&".repeat(256));
    assert_eq!(get(&mut server, &many).status(), Some(200), "the 257th argument is ignored");

    let boundary = "PapyrixBoundary";
    let part = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\n");
    let end = format!("\r\n--{boundary}--\r\n");
    let bodies = [
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\nvalue{end}", "x".repeat(5000)),
        format!("{part}{}x{end}", format!("{}\r\n", "x".repeat(1000)).repeat(17)),
        format!("{part}incomplete"),
        format!("--{boundary}\r\n{}", "\r\n".repeat(80)),
    ];
    for body in bodies {
        let text = format!(
            "POST /upload?path=/ HTTP/1.1\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        assert!(request(&mut server, text.as_bytes()).out.is_empty(), "a broken form gets no answer");
    }
    let long_boundary =
        format!("POST /upload HTTP/1.1\r\nContent-Type: multipart/form-data; boundary={}\r\n\r\n", "b".repeat(71));
    assert!(request(&mut server, long_boundary.as_bytes()).out.is_empty());
}

#[test]
fn helpers_follow_cpp() {
    assert_eq!(image_cache_path("/dir/photo.jpg"), "/dir/.photo.jpg.bmp");
    let long = format!("/d/{}.jpg", "я".repeat(130));
    let cache = image_cache_path(&long);
    let name = cache.rsplit('/').next().unwrap();
    assert!(name.len() <= 250 && name.ends_with(".jpg.bmp") && name.contains('~'), "{name}");
    assert!(matches_etag(b" *", b"\"a\""));
    assert!(matches_etag(b"\"x\", W/\"a\"", b"\"a\""));
    assert!(!matches_etag(b"\"x\" \"a\"", b"\"a\""));
    assert!(!matches_etag(b"a", b"\"a\""));
    assert!(!matches_etag(b"", b"\"a\""));
}

#[test]
fn review_cases() {
    let root = card("review");
    std::fs::create_dir_all(root.join("sleep")).unwrap();
    std::fs::write(root.join(".a.jpg.bmp"), b"cache").unwrap();
    let mut server = Server::new(&root, Device);
    for path in ["%2F%2F", "//", "/sleep//", "/sleep/", "/a//b"] {
        let answer = post(&mut server, &format!("/delete?path={path}&type=folder"));
        assert!(refused(answer.status()), "{path}: {:?}", answer.status());
    }
    assert!(root.join("sleep").is_dir() && root.join(".a.jpg.bmp").is_file());
    assert!(refused(post(&mut server, "/rename?path=//&newName=x").status()));

    // A URL-encoded body adds arguments, as in Arduino.
    let body = "name=Notes";
    let text = format!(
        "POST /mkdir HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(request(&mut server, text.as_bytes()).status(), Some(200));
    assert!(root.join("Notes").is_dir());

    server.restrict_origins(vec!["http://127.0.0.1:80".into()]);
    let foreign = request(&mut server, b"POST /mkdir?name=Evil HTTP/1.1\r\nOrigin: http://evil.example\r\n\r\n");
    assert_eq!(foreign.status(), Some(403));
    assert!(!root.join("Evil").exists());
    let own = request(&mut server, b"POST /mkdir?name=Own HTTP/1.1\r\nOrigin: http://127.0.0.1:80\r\n\r\n");
    assert_eq!(own.status(), Some(200));
}

#[test]
fn rebound_names_are_refused() {
    let root = card("rebind");
    let mut server = Server::new(&root, Device);
    server.restrict_hosts(vec!["127.0.0.1:80".into()]);
    let rebound = request(&mut server, b"POST /mkdir?name=Evil HTTP/1.1\r\nHost: evil.example:80\r\n\r\n");
    assert_eq!(rebound.status(), Some(403));
    assert!(!root.join("Evil").exists());
    assert_eq!(request(&mut server, b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n").status(), Some(200));
}

fn head(script: &Script) -> String {
    let at = script.out.windows(4).position(|window| window == b"\r\n\r\n").unwrap_or(script.out.len());
    String::from_utf8_lossy(&script.out[..at]).into_owned()
}

#[test]
fn the_access_code_guards_everything_but_the_page() {
    let root = card("access");
    let mut server = Server::new(&root, Device);
    server.require_code("ABCD2345");
    // The page asks for the code itself.
    assert_eq!(get(&mut server, "/").status(), Some(200));
    assert_eq!(get(&mut server, "/api/status").status(), Some(401));
    let mkdir =
        |code_header: &str| format!("POST /mkdir?name=Made HTTP/1.1\r\nHost: reader\r\n{code_header}\r\n").into_bytes();
    assert_eq!(request(&mut server, &mkdir("")).status(), Some(401));
    assert!(!root.join("Made").exists());
    // An upload without the code is read and dropped, never written.
    let form = multipart("/upload", &[], Some(("book.epub", b"data")));
    assert_eq!(request(&mut server, &form).status(), Some(401));
    assert!(!root.join("book.epub").exists());

    // A script sends the header; the page keeps a cookie; typed codes may be in lower case.
    assert_eq!(request(&mut server, &mkdir("X-Paperust-Code: ABCD2345\r\n")).status(), Some(200));
    assert!(root.join("Made").is_dir());
    let mut status = |cookie: &str| {
        let text =
            format!("GET /api/status HTTP/1.1\r\nHost: reader\r\nCookie: theme=dark; paperust_code={cookie}\r\n\r\n");
        request(&mut server, text.as_bytes()).status()
    };
    assert_eq!(status("ABCD2345"), Some(200));
    assert_eq!(status("abcd2345"), Some(200));

    // `/?code=` sets the cookie and goes back to the page; a wrong one goes back without it.
    let signed = get(&mut server, "/?code=abcd2345");
    assert_eq!(signed.status(), Some(303));
    assert!(head(&signed).contains("Set-Cookie: paperust_code=ABCD2345; Path=/; HttpOnly; SameSite=Strict"));
    let wrong = get(&mut server, "/?code=WRONG");
    assert_eq!(wrong.status(), Some(303));
    assert!(head(&wrong).contains("Location: /?wrong"));
    assert!(head(&wrong).contains("Set-Cookie: paperust_code=; Path=/; Max-Age=0"), "a wrong code drops the cookie");
}

#[test]
fn too_many_wrong_codes_lock_the_server() {
    let root = card("access-lock");
    let mut server = Server::new(&root, Device);
    server.require_code("ABCD2345");
    // Requests without a code are not guesses.
    for _ in 0..20 {
        assert_eq!(get(&mut server, "/api/status").status(), Some(401));
    }
    for guess in 1..paperust_net::server::MAX_WRONG_CODES {
        let text = format!("GET /api/status HTTP/1.1\r\nX-Paperust-Code: GUESS{guess}\r\n\r\n");
        assert_eq!(request(&mut server, text.as_bytes()).status(), Some(401));
    }
    let last = get(&mut server, "/?code=LAST");
    assert_eq!(last.status(), Some(303));
    assert!(head(&last).contains("Location: /\r\n"), "back to the page, which shows the refusal");
    // Now even the right code is refused, until a new server starts.
    let right = b"GET /api/status HTTP/1.1\r\nX-Paperust-Code: ABCD2345\r\n\r\n";
    assert_eq!(request(&mut server, right).status(), Some(403));
    assert_eq!(get(&mut server, "/").status(), Some(200), "the page still loads and shows the refusal");
}
