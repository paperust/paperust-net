//! The catalog client: feeds as real servers write them and as a hostile one might, and the driver
//! against a server on this computer.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use paperust_net::card::{DATA_DIR, FREE_RESERVE, FreeSpace};
use paperust_net::fetch::{Basic, Plain, Url};
use paperust_net::opds::feed::{MAX_DOWNLOADS, MAX_PAGE_BYTES, NotAFeed, parse, parse_search, search_url};
use paperust_net::opds::net::{Driver, Failure, Job, Options, Update};
use paperust_net::opds::{Download, Format, Kind, Page, Search};

const FEED: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:opds="http://opds-spec.org/2010/catalog">
  <id>x</id>
  <title>My &amp; your
     books</title>
  <author><name>The server</name></author>
  <link rel="self" type="application/atom+xml" href="/opds"/>
  <link rel="next" type="application/atom+xml" href="?page=2&amp;n=1"/>
  <link rel="search" type="application/opensearchdescription+xml" href="/osd.xml"/>
  <entry>
    <title>New books</title>
    <link rel="http://opds-spec.org/sort/new" type="application/atom+xml;profile=opds-catalog" href="new/"/>
  </entry>
  <entry>
    <title type="xhtml"><div>War <b>and</b> Peace</div></title>
    <author><name>Leo Tolstoy</name><uri>u</uri></author>
    <author><name>A. Translator</name></author>
    <content type="html">&lt;title&gt;no&lt;/title&gt;</content>
    <link rel="http://opds-spec.org/image" type="image/jpeg" href="/c.jpg"/>
    <link rel="alternate" type="application/atom+xml;type=entry;profile=opds-catalog" href="/book/1"/>
    <link rel="http://opds-spec.org/acquisition" type="application/epub+zip" href="/b/1.epub?a=1&b=2" length="1234"
      title="EPUB with images"/>
    <link rel="http://opds-spec.org/acquisition/open-access" type="application/fb2+zip" href="http://other/b/1.fb2.zip"/>
    <link rel="http://opds-spec.org/acquisition" type="application/x-mobipocket-ebook" href="/b/1.mobi"/>
  </entry>
  <atom:entry xmlns:atom="http://www.w3.org/2005/Atom">
    <atom:title><![CDATA[<For> sale]]></atom:title>
    <atom:link rel="http://opds-spec.org/acquisition/buy" type="application/epub+zip" href="/buy"/>
    <atom:link rel="alternate" type="application/atom+xml" href="/book/2"/>
  </atom:entry>
  <entry><title>Full entry</title><link type="application/atom+xml;type=entry" href="/book/3"/></entry>
  <entry><title>Nothing</title></entry>
</feed>"#;

fn base() -> Url {
    Url::parse("http://host:8080/opds/index.xml").unwrap()
}

fn read(feed: &str, skip: usize, count: usize) -> Result<Page, NotAFeed> {
    parse(feed.as_bytes(), &base(), skip, count)
}

#[test]
fn a_feed_gives_folders_and_books() {
    let page = read(FEED, 0, 50).unwrap();
    assert_eq!(page.title, "My & your books");
    assert_eq!(page.next.as_deref(), Some("http://host:8080/opds/index.xml?page=2&n=1"));
    assert_eq!(page.search, Some(Search::Description("http://host:8080/osd.xml".into())));
    assert_eq!((page.skipped, page.left, page.entries.len()), (0, 0, 5));
    assert_eq!(page.entries[0].kind, Kind::Feed("http://host:8080/opds/new/".into()));
    let book = &page.entries[1];
    assert_eq!((book.title.as_str(), book.author.as_str()), ("War and Peace", "Leo Tolstoy, A. Translator"));
    assert_eq!(
        book.kind,
        Kind::Book(vec![
            Download {
                url: "http://host:8080/b/1.epub?a=1&b=2".into(),
                format: Format::Epub,
                label: "EPUB with images".into(),
                size: Some(1234)
            },
            Download {
                url: "http://other/b/1.fb2.zip".into(),
                format: Format::Fb2Zip,
                label: String::new(),
                size: None
            },
        ])
    );
    assert_eq!((page.entries[2].title.as_str(), &page.entries[2].kind), ("<For> sale", &Kind::Other));
    assert_eq!(page.entries[3].kind, Kind::Feed("http://host:8080/book/3".into()));
    assert_eq!(page.entries[4].kind, Kind::Other);
}

#[test]
fn a_long_feed_is_read_in_windows() {
    let whole = read(FEED, 0, 50).unwrap();
    let mut entries = Vec::new();
    loop {
        let page = read(FEED, entries.len(), 2).unwrap();
        assert_eq!(page.skipped, entries.len());
        entries.extend(page.entries);
        assert_eq!(page.left, 5 - entries.len());
        if page.left == 0 {
            break;
        }
    }
    assert_eq!(entries, whole.entries);
    // A window also ends when its texts are long.
    let link = format!("<link type='application/atom+xml' href='/{}'/>", "a".repeat(900));
    let long = format!("<feed>{}</feed>", format!("<entry><title>t</title>{link}</entry>").repeat(100));
    let page = read(&long, 0, 100).unwrap();
    assert!(page.entries.len() > 10 && page.entries.len() * 900 < MAX_PAGE_BYTES);
    assert_eq!(page.entries.len() + page.left, 100);
}

#[test]
fn the_entry_of_one_book_is_a_page() {
    let entry = "<entry><title>T</title><author><name>A</name></author>\
        <link rel='http://opds-spec.org/acquisition' type='application/octet-stream' href='x.FB2.ZIP?k'/></entry>";
    let page = read(entry, 0, 10).unwrap();
    assert_eq!((page.title.as_str(), page.entries.len()), ("T", 1));
    assert!(matches!(&page.entries[0].kind, Kind::Book(formats) if formats[0].format == Format::Fb2Zip));
}

#[test]
fn what_is_no_feed_is_told_and_a_broken_feed_gives_its_start() {
    for bad in ["", "hello", "<html><body/></html>", "{\"metadata\":{}}", "<!-- x -->", "\0\0"] {
        assert_eq!(read(bad, 0, 10), Err(NotAFeed), "{bad:?}");
    }
    let start = "<feed><title>T</title><entry><title>One</title></entry>";
    let endless = "x".repeat(1 << 20);
    for tail in ["", "<entry><title>Two", "<<<", "<entry a='", &endless, &format!("<a b='{endless}'/>")] {
        let page = read(&format!("{start}{tail}<entry><title>Three</title></entry>"), 0, 10).unwrap();
        assert_eq!(page.entries[0].title, "One");
        assert!(page.entries.len() <= 2);
    }
    let deep = format!("{start}{}", "<a>".repeat(100_000));
    assert_eq!(read(&deep, 0, 10).unwrap().entries.len(), 1);
}

#[test]
fn texts_and_links_are_bounded() {
    let author = "<author><name>Somebody</name></author>".repeat(1000);
    let download = "<link rel='http://opds-spec.org/acquisition' type='application/epub+zip' href='a'/>".repeat(1000);
    let title = "\u{44f}".repeat(10_000);
    let page = read(
        &format!(
            "<feed><entry><title>{title}</title>{author}{download}</entry><entry><title>a&#7;&#x202e;b&nbsp;&bogus;c</title>\
             <link type='application/atom+xml' href='/{}'/><link type='application/atom+xml' href='javascript:x'/></entry></feed>",
            "a".repeat(5000)
        ),
        0,
        10,
    )
    .unwrap();
    let Kind::Book(downloads) = &page.entries[0].kind else { panic!() };
    assert_eq!(downloads.len(), MAX_DOWNLOADS);
    assert!(page.entries[0].title.len() <= 200 && page.entries[0].author.len() <= 120);
    assert_eq!(page.entries[1].kind, Kind::Other);
    assert!(!page.entries[1].title.contains('\u{7}'));
}

#[test]
fn searches_are_built_from_templates() {
    let description = r#"<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/">
        <Url type="text/html" template="/html?q={searchTerms}"/>
        <Url type="application/atom+xml;profile=opds-catalog" template="/s?q={searchTerms}&amp;p={startPage?}&amp;c={count}"/>
        </OpenSearchDescription>"#;
    let template = parse_search(description.as_bytes()).unwrap();
    assert_eq!(template, "/s?q={searchTerms}&p={startPage?}&c={count}");
    let url = search_url(&base(), &template, "war & \u{43c}\u{438}\u{440}").unwrap();
    assert_eq!(url.to_string(), "http://host:8080/s?q=war%20%26%20%D0%BC%D0%B8%D1%80&p=&c=20");
    assert_eq!(parse_search(&b"<OpenSearchDescription><Url type='text/html' template='/{searchTerms}'/>"[..]), None);
    assert_eq!(search_url(&base(), "/{searchTerms", "a"), None);
    let page = read(
        "<feed><link rel='search' type='application/atom+xml' href='/s/{searchTerms}'/>\
         <link rel='search' type='application/opensearchdescription+xml' href='/osd'/></feed>",
        0,
        1,
    );
    assert_eq!(page.unwrap().search, Some(Search::Template("/s/{searchTerms}".into())));
}

/// A server that answers by the path; and the requests it got.
fn server(answer: impl Fn(&str) -> Vec<u8> + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|count| count == 1) {
                request.push(byte[0]);
            }
            let _ = stream.write_all(&answer(&String::from_utf8_lossy(&request)));
        }
    });
    base
}

fn ok(body: &[u8]) -> Vec<u8> {
    [format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes(), body].concat()
}

struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("paperust-opds-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let root = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Root(root)
    }

    fn options(&self) -> Options {
        Options {
            card: self.0.clone(),
            books_dir: "/books".into(),
            free_space: None,
            connect: Arc::new(Plain),
            agent: "test/1".into(),
            credentials: None,
            stack_size: 256 * 1024,
            at_end: None,
        }
    }

    /// Nothing temporary is left.
    fn clean(&self) -> bool {
        std::fs::read_dir(self.0.join(DATA_DIR)).map_or(0, Iterator::count) == 0
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Steps until the request `id` is answered; the progress on the way is left out.
fn answer(driver: &mut Driver, id: u32, options: &Options, job: &Job) -> Update {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match driver.step(Some(id), || Some((options.clone(), job.clone()))) {
            Some((of, update)) if !matches!(update, Update::Progress { .. }) => {
                assert_eq!(of, id);
                return update;
            }
            _ => std::thread::sleep(Duration::from_millis(2)),
        }
        assert!(Instant::now() < deadline);
    }
}

fn book(base: &str, path: &str, format: Format) -> Job {
    Job::Book { url: format!("{base}{path}"), format, author: "A/B".into(), title: "What? 1.5".into() }
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .map(|entries| entries.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

#[test]
fn pages_searches_and_books_come_through_the_driver() {
    let epub = [b"PK\x03\x04".as_slice(), &[7; 300_000]].concat();
    let body = epub.clone();
    let base = server(move |request| {
        let path = request.split(' ').nth(1).unwrap_or_default();
        match path {
            "/opds" => ok(FEED.as_bytes()),
            "/osd.xml" => ok(b"<O><Url type='application/atom+xml' template='find?q={searchTerms}'/></O>"),
            "/find?q=a%20b" => ok(b"<feed><title>Found</title></feed>"),
            "/1.epub" => ok(&body),
            "/zipped" => ok(b"PK\x03\x04fb2"),
            "/page" => ok(b"\n<!DOCTYPE html><html>log in</html>"),
            "/cut" => ok(&body)[..1000].to_vec(),
            "/private" if request.contains("Authorization: Basic dTpw\r\n") => ok(b"<feed/>"),
            "/private" => b"HTTP/1.1 401 No\r\nContent-Length: 0\r\n\r\n".to_vec(),
            _ => b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n".to_vec(),
        }
    });
    let root = Root::new();
    let mut options = root.options();
    let mut driver = Driver::default();
    let page = |path: &str| Job::Page { url: format!("{base}{path}"), skip: 1, count: 2 };

    let Update::Page(got) = answer(&mut driver, 1, &options, &page("/opds")) else { panic!() };
    assert_eq!((got.skipped, got.entries.len(), got.left), (1, 2, 2));
    assert_eq!(got.url, format!("{base}/opds"));
    // Answered: not asked again while it is wanted.
    assert_eq!(driver.step(Some(1), || panic!()), None);
    let search = Job::Search { base: got.url.clone(), search: got.search.unwrap(), words: "a b".into(), count: 5 };
    let Update::Page(found) = answer(&mut driver, 2, &options, &search) else { panic!() };
    assert_eq!(found.title, "Found");

    let saved = |update| match update {
        Update::Saved { path } => path,
        other => panic!("{other:?}"),
    };
    let first = saved(answer(&mut driver, 3, &options, &book(&base, "/1.epub", Format::Epub)));
    assert_eq!(first, "/books/A B - What 1.5.epub");
    assert_eq!(std::fs::read(root.0.join(&first[1..])).unwrap(), epub);
    let second = saved(answer(&mut driver, 4, &options, &book(&base, "/1.epub", Format::Epub)));
    assert_eq!(second, "/books/A B - What 1.5 (1).epub");
    let zipped = saved(answer(&mut driver, 5, &options, &book(&base, "/zipped", Format::Fb2)));
    assert_eq!(zipped, "/books/A B - What 1.5.fb2.zip");

    let mut id = 5;
    let mut fails = |options: &Options, job: Job| {
        id += 1;
        match answer(&mut driver, id, options, &job) {
            Update::Failed(failure) => failure,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(fails(&options, book(&base, "/page", Format::Epub)), Failure::NotTheBook);
    assert_eq!(fails(&options, book(&base, "/page", Format::Txt)), Failure::NotTheBook);
    assert_eq!(fails(&options, book(&base, "/cut", Format::Epub)), Failure::Network);
    assert_eq!(fails(&options, page("/none")), Failure::Status(404));
    assert_eq!(fails(&options, page("/page")), Failure::NotACatalog);
    assert_eq!(fails(&options, page("/private")), Failure::Password);
    assert_eq!(fails(&options, Job::Page { url: "https://127.0.0.1/".into(), skip: 0, count: 1 }), Failure::Tls);
    assert_eq!(fails(&options, Job::Page { url: "nowhere".into(), skip: 0, count: 1 }), Failure::Address);
    options.free_space = Some(FreeSpace::new(|| Some(FREE_RESERVE + 1000)));
    assert_eq!(fails(&options, book(&base, "/1.epub", Format::Epub)), Failure::Full);
    assert_eq!(fails(&options, page("/opds")), Failure::Full);
    options.free_space = None;
    options.credentials = Some(Basic::new(&Url::parse(&base).unwrap(), "u", "p"));
    assert!(matches!(answer(&mut driver, 100, &options, &page("/private")), Update::Page(_)));

    assert_eq!(names(&root.0.join("books")).len(), 3);
    assert!(root.clean(), "temporary files are left");
}

#[test]
fn a_request_no_longer_wanted_ends_and_the_next_one_waits_for_it() {
    let base = server(|request| {
        if request.contains(" /slow ") {
            std::thread::sleep(Duration::from_millis(300));
        }
        ok(b"<feed><title>T</title></feed>")
    });
    let root = Root::new();
    let options = root.options();
    let mut driver = Driver::default();
    let job = |path: &str| Job::Page { url: format!("{base}{path}"), skip: 0, count: 1 };
    assert_eq!(driver.step(Some(1), || Some((options.clone(), job("/slow")))), None);
    assert!(driver.running());
    std::thread::sleep(Duration::from_millis(50));
    // Another request: the first one's answer is never given.
    assert!(matches!(answer(&mut driver, 2, &options, &job("/")), Update::Page(_)));
    // Stopped and wanted again before it ended, as when a lost link is back: asked anew.
    assert_eq!(driver.step(Some(3), || Some((options.clone(), job("/slow")))), None);
    assert_eq!(driver.step(None, || panic!()), None);
    assert!(matches!(answer(&mut driver, 3, &options, &job("/slow")), Update::Page(_)));
    let deadline = Instant::now() + Duration::from_secs(5);
    while driver.running() {
        assert_eq!(driver.step(None, || panic!()), None);
        assert!(Instant::now() < deadline);
    }
    assert!(root.clean());
}

#[test]
fn a_feed_with_slips_is_read_to_its_end() {
    let entry = "<entry><title>One</title></entry>";
    let titles = |feed: &[u8]| -> Vec<String> {
        let page = parse(feed, &base(), 0, 50).unwrap();
        page.entries.into_iter().map(|entry| entry.title).collect()
    };
    let feed = format!("<feed>{entry}<entry><title>Tom & Jerry</title></entry>{entry}</feed><br/>\n<b>Warning</b>");
    assert_eq!(titles(feed.as_bytes()), ["One", "Tom & Jerry", "One"]);
    let mut other =
        b"<?xml version='1.0' encoding='windows-1251'?><feed><entry><title>\xCA\xED</title></entry>".to_vec();
    other.extend_from_slice(format!("{entry}</feed>").as_bytes());
    assert_eq!(titles(&other), ["??", "One"]);
    // What is too long to keep does not end the feed.
    let long = "a".repeat(100_000);
    let feed = format!(
        "<feed><entry><title>T</title><content><![CDATA[{long}]]></content><link rel='http://opds-spec.org/image'
         href='data:{long}'/></entry><{long} {long}='{long}'>{long}</{long}><!--{long}-->{entry}</feed>"
    );
    assert_eq!(titles(feed.as_bytes()), ["T", "One"]);

    let page = read("<feed xml:base='http://h/other/'><link rel='next' href='n'/></feed>", 0, 9).unwrap();
    assert_eq!(page.next.as_deref(), Some("http://h/other/n"));
    let search = "<feed><link rel='search' type='application/opensearchdescription+xml' href='/osd'/>
        <link rel='search' type='text/html' href='/web?q={searchTerms}'/></feed>";
    assert_eq!(read(search, 0, 9).unwrap().search, Some(Search::Description("http://host:8080/osd".into())));
}

/// A server that sends the start of a book, calls `hook` and sends the rest; what the driver ends
/// with.
fn book_while(root: &Root, author: &str, title: &str, hook: impl FnOnce() + Send + 'static) -> Update {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/x", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.read(&mut [0; 1000]);
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1004\r\n\r\nPK\x03\x04").unwrap();
        stream.write_all(&[1; 500]).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        hook();
        stream.write_all(&[1; 500]).unwrap();
    });
    let job = Job::Book { url, format: Format::Epub, author: author.into(), title: title.into() };
    let mut driver = Driver::default();
    let update = loop {
        match driver.step(Some(1), || Some((root.options(), job.clone()))) {
            None | Some((_, Update::Progress { .. })) => std::thread::sleep(Duration::from_millis(5)),
            Some((_, update)) => break update,
        }
    };
    server.join().unwrap();
    update
}

#[test]
fn a_book_finds_a_name_of_its_own() {
    let root = Root::new();
    std::fs::create_dir_all(root.0.join("books")).unwrap();
    let saved = |path: &str| Update::Saved { path: path.into() };
    let quoted = "\"...And Ladies of the Club\"";
    assert_eq!(book_while(&root, "", quoted, || {}), saved("/books/And Ladies of the Club.epub"));
    assert_eq!(book_while(&root, "?.x", "T", || {}), saved("/books/x - T.epub"));
    let other = root.0.join("books/A - B.epub");
    let place = other.clone();
    let hook = move || std::fs::write(&place, "another").unwrap();
    assert_eq!(book_while(&root, "A", "B", hook), saved("/books/A - B (1).epub"));
    assert_eq!(std::fs::read(&other).unwrap(), b"another");
    assert!(root.clean());
}
