//! Recorded exchanges for the Calibre wireless client: scripted Calibre -> device messages go
//! through an in-memory transport, and the tests compare the device's replies byte for byte
//! and the storage effects. The C library has no tests; every expected reply below is
//! written out from the format strings of `calibre_protocol.c`, `calibre_common.c` and
//! `calibre_network.c` (`calibre_send_msg` frames a payload as `<len>[<op>, <payload>]`).

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use paperust_net::calibre::config::{BookMeta, DeviceConfig, gen_uuid};
use paperust_net::calibre::discovery::{self, Discovery, DiscoverySocket, parse_reply};
use paperust_net::calibre::session::{Events, Session, State, parse_book_metadata};
use paperust_net::calibre::storage::{Storage, validate_lpath, validate_size};
use paperust_net::calibre::{Error, MAX_BOOK_SIZE, json, sha1};
use paperust_net::http_core::Transport;

const UUID: &str = "11111111-2222-4333-8444-555555555555";

// ---------------------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------------------

/// What the peer does once the script is exhausted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AfterScript {
    /// Orderly close: readable, reads return 0.
    Close,
    /// Silence: never readable again.
    Silent,
}

/// The TCP connection: Calibre's bytes in, the device's bytes out.
struct Wire {
    inbound: Vec<u8>,
    pos: usize,
    outbound: Vec<u8>,
    /// Largest read, to split messages across reads.
    max_read: usize,
    after: AfterScript,
    /// Read errors raised once when the read position reaches the offset.
    read_errors: VecDeque<(usize, io::ErrorKind)>,
    fail_writes: bool,
}

impl Wire {
    fn new(inbound: Vec<u8>) -> Self {
        Self {
            inbound,
            pos: 0,
            outbound: Vec::new(),
            max_read: usize::MAX,
            after: AfterScript::Close,
            read_errors: VecDeque::new(),
            fail_writes: false,
        }
    }
}

impl Transport for Wire {
    /// The script, then a close or silence; an injected error comes once, at the first read that
    /// starts at or past its offset (the session reads ahead through its buffer).
    fn read_within(&mut self, buf: &mut [u8], _wait: Duration) -> io::Result<usize> {
        if self.read_errors.front().is_some_and(|(at, _)| *at <= self.pos) {
            let (_, kind) = self.read_errors.pop_front().unwrap();
            return Err(io::Error::from(kind));
        }
        let n = (self.inbound.len() - self.pos).min(buf.len()).min(self.max_read);
        if n == 0 && self.after == AfterScript::Silent {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        buf[..n].copy_from_slice(&self.inbound[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn write_within(&mut self, buf: &[u8], _wait: Duration) -> io::Result<()> {
        if self.fail_writes {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        self.outbound.extend_from_slice(buf);
        Ok(())
    }
}

/// An in-memory SD card. A file handle is its path.
#[derive(Default)]
struct MemStorage {
    files: BTreeMap<Vec<u8>, Vec<u8>>,
    mkdirs: Vec<Vec<u8>>,
    unlinked: Vec<Vec<u8>>,
    open_files: usize,
    fail_mkdir: bool,
    fail_open: bool,
    /// Writes fail once a file would grow past this.
    write_limit: Option<usize>,
}

impl Storage for MemStorage {
    type File = Vec<u8>;

    fn mkdir_p(&mut self, path: &[u8]) -> io::Result<()> {
        if self.fail_mkdir {
            return Err(io::Error::other("mkdir"));
        }
        self.mkdirs.push(path.to_vec());
        Ok(())
    }

    fn open_write(&mut self, path: &[u8]) -> io::Result<Vec<u8>> {
        if self.fail_open {
            return Err(io::Error::other("open"));
        }
        self.files.insert(path.to_vec(), Vec::new());
        self.open_files += 1;
        Ok(path.to_vec())
    }

    fn write(&mut self, file: &mut Vec<u8>, data: &[u8]) -> io::Result<usize> {
        let content = self.files.get_mut(file.as_slice()).expect("open file");
        if self.write_limit.is_some_and(|limit| content.len() + data.len() > limit) {
            return Err(io::Error::other("card full"));
        }
        content.extend_from_slice(data);
        Ok(data.len())
    }

    fn close(&mut self, _file: Vec<u8>) {
        self.open_files -= 1;
    }

    fn unlink(&mut self, path: &[u8]) -> io::Result<()> {
        self.files.remove(path);
        self.unlinked.push(path.to_vec());
        Ok(())
    }

    fn exists(&mut self, path: &[u8]) -> bool {
        self.files.contains_key(path)
    }
}

/// Records the callbacks.
#[derive(Default)]
struct Recorder {
    progress: Vec<(u64, u64)>,
    books: Vec<(BookMeta, Vec<u8>)>,
    messages: Vec<Vec<u8>>,
    delete_requests: Vec<Vec<u8>>,
    delete_succeeds: bool,
    /// Cancels the transfer once this many bytes arrived.
    cancel_at: Option<u64>,
}

impl Events for Recorder {
    fn on_progress(&mut self, current: u64, total: u64) -> bool {
        self.progress.push((current, total));
        self.cancel_at.is_none_or(|at| current < at)
    }

    fn on_book(&mut self, meta: &BookMeta, path: &[u8]) {
        self.books.push((meta.clone(), path.to_vec()));
    }

    fn on_message(&mut self, message: &[u8]) {
        self.messages.push(message.to_vec());
    }

    fn on_delete(&mut self, lpath: &[u8]) -> bool {
        self.delete_requests.push(lpath.to_vec());
        self.delete_succeeds
    }
}

type TestSession = Session<Wire, MemStorage, Recorder, Box<dyn FnMut() -> u32>>;

/// The firmware's config (`CalibreSyncState::initializeCalibre`) with a fixed uuid.
fn firmware_config() -> DeviceConfig {
    let mut config = DeviceConfig::new(|| 0);
    for ext in ["epub", "txt", "md", "xtc", "xtch"] {
        config.add_extension(ext.as_bytes()).unwrap();
    }
    config.set_device_store_uuid(UUID.as_bytes());
    config
}

/// A clock that advances `step` ms per reading.
fn clock(step: u32) -> Box<dyn FnMut() -> u32> {
    let mut now = 0u32;
    Box::new(move || {
        now = now.wrapping_add(step);
        now
    })
}

fn session_over(wire: Wire) -> TestSession {
    Session::new(firmware_config(), wire, MemStorage::default(), Recorder::default(), clock(1))
}

fn session(inbound: Vec<u8>) -> TestSession {
    session_over(Wire::new(inbound))
}

/// What Calibre puts on the wire for one message: the decimal length, then the JSON.
fn frame(json: &str) -> Vec<u8> {
    let mut out = json.len().to_string().into_bytes();
    out.extend_from_slice(json.as_bytes());
    out
}

/// A script of several messages.
fn script(messages: &[&str]) -> Vec<u8> {
    messages.iter().flat_map(|m| frame(m)).collect()
}

/// `calibre_send_msg(conn, op, payload)` as C frames it.
fn reply(op: u8, payload: &str) -> String {
    let msg = format!("[{op}, {payload}]");
    format!("{}{}", msg.len(), msg)
}

fn out(session: &TestSession) -> String {
    String::from_utf8_lossy(&session.transport().outbound).into_owned()
}

/// Runs `process(50)` once per scripted message.
fn run(session: &mut TestSession, steps: usize) -> Vec<Result<(), Error>> {
    (0..steps).map(|_| session.process(50)).collect()
}

/// The init reply of the firmware config, written out from the `calibre_handle_init_info`
/// format string.
fn init_reply(password_hash: &str) -> String {
    let payload = format!(
        "{{\"appName\": \"PapyriX Reader\",\"acceptedExtensions\": [\"epub\", \"txt\", \"md\", \"xtc\", \"xtch\"],\
         \"cacheUsesLpaths\": true,\"canAcceptLibraryInfo\": true,\"canDeleteMultipleBooks\": true,\
         \"canReceiveBookBinary\": true,\"canSendOkToSendbook\": true,\"canStreamBooks\": true,\
         \"canStreamMetadata\": true,\"canUseCachedMetadata\": true,\"ccVersionNumber\": 128,\
         \"coverHeight\": 240,\"deviceKind\": \"PapyriX E-Ink Reader\",\"deviceName\": \"PapyriX Reader\",\
         \"extensionPathLengths\": {{}},\"maxBookContentPacketLen\": 4096,\"passwordHash\": \"{password_hash}\",\
         \"useUuidFileNames\": false,\"versionOK\": true,\"device_store_uuid\": \"{UUID}\"}}"
    );
    reply(0, &payload)
}

const OK_EMPTY: &str = "7[0, {}]";

/// The `calibre_handle_device_info` reply of the firmware config.
fn device_info_reply() -> String {
    reply(
        0,
        &format!(
            "{{\"device_info\": {{\"device_store_uuid\": \"{UUID}\",\"device_name\": \"PapyriX Reader\"}},\
             \"device_version\": \"PapyriX 1.0\",\"version\": \"1.0\"}}"
        ),
    )
}

// ---------------------------------------------------------------------------------------
// Handshake and the simple opcodes
// ---------------------------------------------------------------------------------------

#[test]
fn handshake_without_password() {
    // GET_INITIALIZATION_INFO as Calibre sends it when it has no password: empty challenge.
    let mut s = session(frame(
        r#"[9, {"serverProtocolVersion": 1, "validExtensions": ["epub"], "passwordChallenge": "", "currentLibraryName": "Lib", "calibre_version": [7, 0, 0]}]"#,
    ));
    assert_eq!(s.state(), State::Handshake);
    assert!(!s.is_connected());
    assert_eq!(s.process(50), Ok(()));
    assert_eq!(out(&s), init_reply(""));
    assert_eq!(s.state(), State::Connected);
    assert!(s.is_connected());
}

#[test]
fn handshake_answers_password_challenge_with_sha1() {
    // Calibre's driver checks hex(sha1(password + challenge)). The hash below comes from
    // `printf 'secret2026-12-13T10:00:00.000000+00:00' | shasum -a 1`.
    let challenge = "2026-12-13T10:00:00.000000+00:00";
    let mut s = session(frame(&format!(
        r#"[9, {{"serverProtocolVersion": 1, "passwordChallenge": "{challenge}", "currentLibraryName": "Lib"}}]"#
    )));
    assert!(!s.set_password(&[b'p'; 65]), "a password longer than the C buffer is refused");
    assert!(s.set_password(b"secret"));
    assert_eq!(s.process(50), Ok(()));
    assert_eq!(out(&s), init_reply("40f223e9d72c162884a0b6c6f97f541560159abb"));
    // The password itself never goes on the wire (C sent it in clear text).
    assert!(!out(&s).contains("secret"));
    assert!(s.is_connected());
}

#[test]
fn handshake_without_challenge_hashes_password_alone() {
    // No challenge key: the hash covers the password alone (sha1("secret")).
    let mut s = session(frame(r#"[9, {"serverProtocolVersion": 1}]"#));
    assert!(s.set_password(b"secret"));
    s.process(50).unwrap();
    assert_eq!(out(&s), init_reply(&sha1::sha1_hex(b"secret")));
    assert_eq!(sha1::sha1_hex(b"secret"), "e5e9fa1ba31ecd1ae84f75caaa474f3a663f05f4");
}

#[test]
fn simple_opcodes() {
    // Every opcode with a fixed reply, and the ones that must stay silent, in one stream.
    let mut s = session(script(&[
        r#"[1, {"device_info": {"x": 1}}]"#,            // SET_CALIBRE_DEVICE_INFO
        r#"[2, {"name": "Reader"}]"#,                   // SET_CALIBRE_DEVICE_NAME
        "[3, {}]",                                      // GET_DEVICE_INFORMATION
        "[4, {}]",                                      // TOTAL_SPACE
        "[5, {}]",                                      // FREE_SPACE
        r#"[6, {"canStream": true, "canScan": true}]"#, // GET_BOOK_COUNT
        r#"[7, {"collections": {}}]"#,                  // SEND_BOOKLISTS: no reply
        r#"[16, {"title": "x", "lpath": "a.epub"}]"#,   // SEND_BOOK_METADATA
        "[0, {}]",                                      // OK from Calibre: no reply
        "[11, {}]",                                     // BOOK_DONE: not handled
        "[14, {}]",                                     // GET_BOOK_FILE_SEGMENT: not handled
        "[15, {}]",                                     // GET_BOOK_METADATA: not handled
        "[18, {}]",                                     // CALIBRE_BUSY: not handled
        "[20, {}]",                                     // ERROR: not handled
        "[255, {}]",                                    // unknown
    ]));
    let results = run(&mut s, 15);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    let expected = [
        OK_EMPTY.to_string(),
        OK_EMPTY.to_string(),
        device_info_reply(),
        reply(0, "{\"total_space_on_device\": 17179869184}"),
        reply(0, "{\"free_space_on_device\": 8589934592}"),
        reply(0, "{\"count\": 0, \"willStream\": true, \"willScan\": true}"),
        OK_EMPTY.to_string(),
    ]
    .concat();
    assert_eq!(out(&s), expected);
    assert_eq!(s.storage_info(), (16 << 30, 8 << 30));
}

#[test]
fn library_info_is_kept_and_cleared() {
    let mut s = session(script(&[
        r#"[19, {"libraryName": "My \"Lib\" \u00e9", "libraryUuid": "abc-123", "otherInfo": {}}]"#,
        r#"[19, {"libraryName": "Second"}]"#,
    ]));
    s.process(50).unwrap();
    assert_eq!(s.library_name(), "My \"Lib\" é".as_bytes());
    assert_eq!(s.library_uuid(), b"abc-123");
    s.process(50).unwrap();
    // An absent key clears the field, as the C buffer is reset on a miss.
    assert_eq!(s.library_name(), b"Second");
    assert_eq!(s.library_uuid(), b"");
    assert_eq!(out(&s), [OK_EMPTY, OK_EMPTY].concat());
}

#[test]
fn display_message() {
    let mut s = session(script(&[
        r#"[17, {"messageKind": 3, "message": "Caf\u00e9 \ud83d\ude00\nline"}]"#,
        r#"[17, {"messageKind": 3}]"#,
    ]));
    run(&mut s, 2);
    // "messageKind" is not "message": the scanner wants the closing quote after the key.
    assert_eq!(s.events().messages, vec!["Café 😀\nline".as_bytes().to_vec()]);
    // A message without text is still acknowledged.
    assert_eq!(out(&s), [OK_EMPTY, OK_EMPTY].concat());
}

#[test]
fn a_password_error_message_ends_the_session() {
    // `MESSAGE_PASSWORD_ERROR` of Calibre: sent without waiting for a reply, then Calibre
    // closes. C passed it on as a message; here it is `Auth`, and nothing is sent.
    let mut s = session(script(&[r#"[17, {"messageKind": 1, "currentLibraryName": "L", "currentLibraryUUID": "u"}]"#]));
    assert_eq!(s.process(50), Err(Error::Auth));
    assert!(s.events().messages.is_empty());
    assert_eq!(out(&s), "");
}

#[test]
fn noop_replies_only_to_empty_payload() {
    // `{}` and `{ }` are keep-alives; any payload, and no payload at all, means
    // wait_for_response=False.
    let mut s = session(script(&["[12, {}]", "[12, { }]", r#"[12, {"count": 3}]"#, r#"[12, {"priKey": 7}]"#, "[12]"]));
    assert!(run(&mut s, 5).iter().all(Result::is_ok));
    assert_eq!(out(&s), [OK_EMPTY, OK_EMPTY].concat());
}

#[test]
fn messages_split_across_reads() {
    // One byte per read: the prefix, the opcode and the payload reassemble.
    let mut wire = Wire::new(script(&["[3, {}]", "[12, {}]"]));
    wire.max_read = 1;
    let mut s = session_over(wire);
    run(&mut s, 2);
    assert_eq!(out(&s), [device_info_reply(), OK_EMPTY.to_string()].concat());
    // 159 bytes of payload, framed as `[0, ` + payload + `]`.
    assert!(out(&s).starts_with("164[0, {\"device_info\""));
}

#[test]
fn idle_until_readable() {
    // Nothing to read: process returns at once without touching the stream.
    let mut wire = Wire::new(Vec::new());
    wire.after = AfterScript::Silent;
    let mut s = session_over(wire);
    assert_eq!(s.process(50), Ok(()));
    assert_eq!(out(&s), "");
}

#[test]
fn device_name_and_extensions_are_cut_to_c_buffers() {
    let mut config = DeviceConfig::new(|| 0);
    config.set_device_name(&[b'n'; 100]);
    assert_eq!(config.device_name().len(), 63);
    for i in 0..16 {
        config.add_extension(format!("e{i}longext").as_bytes()).unwrap();
    }
    assert_eq!(config.add_extension(b"epub"), Err(Error::NoMem));
    assert_eq!(config.extensions()[0], b"e0longe");
    config.set_device_store_uuid(UUID.as_bytes());

    // The longest config still fits the 1024-byte init buffer.
    let mut s = Session::new(config, Wire::new(frame("[9, {}]")), MemStorage::default(), Recorder::default(), clock(1));
    s.process(50).unwrap();
    let text = out(&s);
    assert!(text.contains(&format!("\"deviceName\": \"{}\"", "n".repeat(63))));
    assert!(text.contains("[\"e0longe\", \"e1longe\", \"e2longe\""));
    assert!(text.contains("\"e15long\"]"));
}

#[test]
fn uuid_from_random_words() {
    // `%08x-%04x-4%03x-%04x-%04x%08x` with the version and variant bits.
    let mut words = [0x1234_5678u32, 0xABCD_EF01, 0xFFFF_FFFF, 0x0000_0001].into_iter();
    let uuid = gen_uuid(&mut || words.next().unwrap());
    assert_eq!(uuid, "12345678-abcd-4f01-bfff-ffff00000001");
    let mut words = [0u32; 4].into_iter();
    let config = DeviceConfig::new(move || words.next().unwrap());
    assert_eq!(config.device_store_uuid(), b"00000000-0000-4000-8000-000000000000");
}

// ---------------------------------------------------------------------------------------
// SEND_BOOK
// ---------------------------------------------------------------------------------------

/// `[0, ` (4) + `{"willAccept": true}` (20) + `]` (1).
const WILL_ACCEPT: &str = "25[0, {\"willAccept\": true}]";

fn error_reply(message: &str) -> String {
    reply(20, &format!("{{\"errorMessage\": \"{message}\"}}"))
}

fn book_request(lpath_json: &str, length: &str) -> String {
    format!(
        r#"[8, {{"lpath": "{lpath_json}", "length": {length}, "metadata": {{"title": "Book", "authors": ["A. Writer"], "uuid": "u-1", "calibre_id": 42, "lpath": "{lpath_json}"}}, "thisBook": 0, "totalBooks": 1, "willStreamBooks": true, "willStreamBinary": true, "wantsSendOkToSendbook": true, "canSupportLpathChanges": true}}]"#
    )
}

fn book_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 251) as u8).collect()
}

#[test]
fn send_book_streams_into_storage() {
    let data = book_bytes(5000);
    let mut inbound = frame(&book_request("Author/Book - Title.epub", "5000"));
    inbound.extend_from_slice(&data);
    inbound.extend_from_slice(&frame("[12, {}]"));
    let mut wire = Wire::new(inbound);
    wire.max_read = 1000;
    let mut s = session_over(wire);

    assert_eq!(s.process(50), Ok(()));
    // willAccept only: no BOOK_DONE after the data.
    assert_eq!(out(&s), WILL_ACCEPT);
    let path = b"/Calibre/Author/Book - Title.epub".to_vec();
    assert_eq!(s.storage().files.get(&path), Some(&data));
    assert_eq!(s.storage().mkdirs, vec![path.clone()]);
    assert_eq!(s.storage().open_files, 0);
    assert_eq!(s.events().progress, vec![(4096, 5000), (5000, 5000)]);
    let (meta, stored) = &s.events().books[0];
    assert_eq!(stored, &path);
    assert_eq!(meta.lpath, b"Author/Book - Title.epub");
    assert_eq!(meta.title, b"Book");
    // `authors` is a JSON array, which the string scanner does not read.
    assert_eq!(meta.authors, b"");
    assert_eq!(meta.uuid, b"u-1");
    assert_eq!(meta.calibre_id, 42);
    assert_eq!(meta.size, 5000);

    // The data was consumed exactly: the next message frames cleanly.
    assert_eq!(s.process(50), Ok(()));
    assert_eq!(out(&s), [WILL_ACCEPT, OK_EMPTY].concat());
}

#[test]
fn send_book_into_configured_folder() {
    let mut inbound = frame(&book_request("x.TXT", "3"));
    inbound.extend_from_slice(b"abc");
    let mut s = session(inbound);
    s.set_books_dir(b"/Books/Calibre");
    s.process(50).unwrap();
    assert_eq!(s.storage().files.get(b"/Books/Calibre/x.TXT".as_slice()), Some(&b"abc".to_vec()));
}

#[test]
fn send_book_rejects_paths_leaving_the_folder() {
    // Each request gets an ERROR reply and storage stays untouched.
    let hostile = [
        "../evil.epub",
        "a/../../evil.epub",
        "/etc/evil.epub",
        r"\/etc\/evil.epub",       // JSON-escaped slashes decode to an absolute path
        r"\u002e\u002e/evil.epub", // escaped dots decode to ..
        r"..\\evil.epub",          // backslash path, still ..
        "evil.exe",
        "dir.epub/evil", // the last dot is not the extension
        "noext",
    ];
    for lpath in hostile {
        let mut s = session(frame(&book_request(lpath, "10")));
        assert_eq!(s.process(50), Ok(()), "{lpath}");
        assert_eq!(out(&s), error_reply("Invalid file path"), "{lpath}");
        assert!(s.storage().mkdirs.is_empty() && s.storage().files.is_empty(), "{lpath}");
    }
}

#[test]
fn send_book_nul_in_lpath_ends_it() {
    // A decoded \u0000 ends the C string: the part after it cannot escape the folder.
    let mut inbound = frame(&book_request(r"good.epub\u0000/../../../evil", "2"));
    inbound.extend_from_slice(b"ok");
    let mut s = session(inbound);
    s.process(50).unwrap();
    assert_eq!(out(&s), WILL_ACCEPT);
    assert_eq!(s.storage().files.keys().collect::<Vec<_>>(), vec![&b"/Calibre/good.epub".to_vec()]);
}

#[test]
fn send_book_overlong_lpath_is_cut_and_rejected() {
    // The lpath buffer keeps 255 bytes: the extension of a longer path is cut off.
    let lpath = format!("{}.epub", "a".repeat(300));
    let mut s = session(frame(&book_request(&lpath, "10")));
    s.process(50).unwrap();
    assert_eq!(out(&s), error_reply("Invalid file path"));
}

#[test]
fn send_book_path_too_long() {
    // 251 + ".epub" fits the lpath buffer, but not with "/Calibre/" in front.
    let lpath = format!("{}.epub", "a".repeat(246));
    assert_eq!(lpath.len(), 251);
    let mut s = session(frame(&book_request(&lpath, "10")));
    s.process(50).unwrap();
    assert_eq!(out(&s), error_reply("Path too long"));
    assert!(s.storage().mkdirs.is_empty());
}

#[test]
fn send_book_missing_lpath() {
    let requests = [
        r#"[8, {"length": 10}]"#.to_string(),
        r#"[8, {"lpath": 5, "length": 10}]"#.to_string(),
        r#"[8, {"lpath": "", "length": 10}]"#.to_string(),
    ];
    for request in &requests {
        let mut s = session(frame(request));
        s.process(50).unwrap();
        assert_eq!(out(&s), error_reply("Missing or invalid file path"), "{request}");
    }
}

#[test]
fn send_book_size_limits() {
    let cases = [
        ("0", "Book has zero size"),
        ("\"10\"", "Book has zero size"),               // a string is no length
        ("99999999999999999999", "Book has zero size"), // strtoll overflow: not extracted
        ("104857601", "Book too large"),
        ("-1", "Book too large"), // wraps to 2^64 - 1
    ];
    for (length, message) in cases {
        let mut s = session(frame(&book_request("a.epub", length)));
        s.process(50).unwrap();
        assert_eq!(out(&s), error_reply(message), "{length}");
        assert!(s.storage().files.is_empty());
    }
    let mut s = session(frame(r#"[8, {"lpath": "a.epub"}]"#));
    s.process(50).unwrap();
    assert_eq!(out(&s), error_reply("Book has zero size"));

    assert!(validate_size(MAX_BOOK_SIZE));
    assert!(!validate_size(MAX_BOOK_SIZE + 1));
}

#[test]
fn send_book_largest_size_is_accepted_then_peer_closes() {
    // 100 MB is accepted; the peer closes after 10 bytes and the partial file is removed.
    let mut inbound = frame(&book_request("big.epub", "104857600"));
    inbound.extend_from_slice(&[1; 10]);
    let mut s = session(inbound);
    assert_eq!(s.process(50), Err(Error::Disconnected));
    assert_eq!(out(&s), WILL_ACCEPT);
    assert!(s.storage().files.is_empty());
    assert_eq!(s.storage().unlinked, vec![b"/Calibre/big.epub".to_vec()]);
    assert!(s.events().books.is_empty());
}

#[test]
fn send_book_storage_failures() {
    let mut s = session(frame(&book_request("a.epub", "10")));
    s.storage_mut().fail_mkdir = true;
    s.process(50).unwrap();
    assert_eq!(out(&s), error_reply("Failed to create directory"));

    let mut s = session(frame(&book_request("a.epub", "10")));
    s.storage_mut().fail_open = true;
    s.process(50).unwrap();
    assert_eq!(out(&s), error_reply("Failed to open file"));

    // The card fills up mid-transfer: no reply after willAccept, the partial file goes.
    let mut inbound = frame(&book_request("a.epub", "5000"));
    inbound.extend_from_slice(&book_bytes(5000));
    let mut s = session(inbound);
    s.storage_mut().write_limit = Some(4096);
    assert_eq!(s.process(50), Err(Error::WriteFile));
    assert_eq!(out(&s), WILL_ACCEPT);
    assert!(s.storage().files.is_empty());
    assert_eq!(s.storage().open_files, 0);
    assert_eq!(s.events().progress, vec![(4096, 5000)]);
}

#[test]
fn send_book_cancelled_by_progress() {
    let mut inbound = frame(&book_request("a.epub", "9000"));
    inbound.extend_from_slice(&book_bytes(9000));
    let mut s = session(inbound);
    s.events_mut().cancel_at = Some(4096);
    assert_eq!(s.process(50), Err(Error::Cancelled));
    assert!(s.storage().files.is_empty());
    assert_eq!(s.events().progress, vec![(4096, 9000)]);
    assert!(s.events().books.is_empty());
}

#[test]
fn send_book_stalls_after_three_empty_reads() {
    let request = frame(&book_request("a.epub", "100"));
    let at = request.len() + 40;
    let mut inbound = request;
    inbound.extend_from_slice(&book_bytes(100));

    // Two timeouts, then data: the transfer goes on.
    let mut wire = Wire::new(inbound.clone());
    wire.read_errors = VecDeque::from([(at, io::ErrorKind::WouldBlock), (at, io::ErrorKind::TimedOut)]);
    wire.max_read = 40;
    let mut s = session_over(wire);
    assert_eq!(s.process(50), Ok(()));
    assert_eq!(s.storage().files.get(b"/Calibre/a.epub".as_slice()).map(Vec::len), Some(100));

    // Interrupted reads do not count; three timeouts in a row are a stall.
    let mut wire = Wire::new(inbound);
    wire.read_errors = VecDeque::from([
        (at, io::ErrorKind::Interrupted),
        (at, io::ErrorKind::WouldBlock),
        (at, io::ErrorKind::WouldBlock),
        (at, io::ErrorKind::WouldBlock),
    ]);
    wire.max_read = 40;
    let mut s = session_over(wire);
    assert_eq!(s.process(50), Err(Error::Socket));
    assert!(s.storage().files.is_empty());
}

#[test]
fn lpath_validation() {
    let config = firmware_config();
    assert!(validate_lpath(b"a/b/c.EPUB", &config));
    assert!(validate_lpath(b"~/x.md", &config));
    assert!(!validate_lpath(b"", &config));
    assert!(!validate_lpath(b"a..b.epub", &config)); // any "..", as C
    assert!(!validate_lpath(b"x.pdf", &config));
    // Without configured extensions the default list applies.
    let bare = DeviceConfig::new(|| 0);
    assert!(validate_lpath(b"x.xtch", &bare));
    assert!(!validate_lpath(b"x.pdf", &bare));
}

#[test]
fn book_metadata_fields() {
    let meta = parse_book_metadata(
        br#"{"lpath": "a.epub", "title": "T\"q\"", "uuid": "0123456789012345678901234567890123456789", "length": 7, "calibre_id": 4294967297}"#,
    );
    assert_eq!(meta.title, b"T\"q\"");
    assert_eq!(meta.uuid.len(), 36);
    assert_eq!(meta.size, 7);
    assert_eq!(meta.calibre_id, 1); // cut to 32 bits
}

// ---------------------------------------------------------------------------------------
// DELETE_BOOK
// ---------------------------------------------------------------------------------------

#[test]
fn delete_books() {
    let request =
        r#"[13, {"lpaths": ["a/b.epub", "c.EPUB", "x.pdf", "../up.epub", "q\"uote.txt", "/abs.epub", "s\\t.md"]}]"#;
    let mut s = session(frame(request));
    s.events_mut().delete_succeeds = true;
    s.process(50).unwrap();
    assert_eq!(out(&s), reply(0, "{\"count\": 4}"));
    let offered: Vec<&[u8]> = s.events().delete_requests.iter().map(Vec::as_slice).collect();
    // Wrong extensions are skipped as in C; paths leaving the folder are skipped here.
    assert_eq!(offered, vec![&b"a/b.epub"[..], b"c.EPUB", b"q\"uote.txt", b"s\\t.md"]);

    // The callback decides the count.
    let mut s = session(frame(request));
    s.process(50).unwrap();
    assert_eq!(out(&s), reply(0, "{\"count\": 0}"));
    assert_eq!(s.events().delete_requests.len(), 4);
}

#[test]
fn delete_books_malformed() {
    let requests = [
        r#"[13, {}]"#,
        r#"[13, {"lpaths": "a.epub"}]"#,
        r#"[13, {"lpaths": ["a.epub""#,
        r#"[13, {"lpaths": ["a]b.epub"]}]"#, // the first ] ends the array, as in C
        r#"[13, {"lpaths": ["", "unterminated.epub]}]"#,
    ];
    for request in requests {
        let mut s = session(frame(request));
        s.events_mut().delete_succeeds = true;
        assert_eq!(s.process(50), Ok(()), "{request}");
        assert_eq!(out(&s), reply(0, "{\"count\": 0}"), "{request}");
        assert!(s.events().delete_requests.is_empty(), "{request}");
    }
}

#[test]
fn delete_paths_are_cut_to_255_bytes() {
    let long = format!("{}.epub", "a".repeat(250)); // 255 raw bytes: kept
    let longer = format!("{}.epub", "a".repeat(251)); // 256: skipped
    let paths = json::delete_lpaths(format!(r#"{{"lpaths": ["{long}", "{longer}"]}}"#).as_bytes());
    assert_eq!(paths, vec![long.into_bytes()]);
}

// ---------------------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------------------

#[test]
fn framing_rejects_bad_length_prefixes() {
    let cases = [
        (b"[0, {}]".to_vec(), "no prefix"),
        (b"0[0, {}]".to_vec(), "zero length"),
        (b"1048577[".to_vec(), "over 1 MB"),
        (format!("{:015}[0, {{}}]", 7).into_bytes(), "15 digits without an end"),
    ];
    for (inbound, case) in cases {
        let mut s = session(inbound);
        assert_eq!(s.process(50), Err(Error::Protocol), "{case}");
        assert_eq!(s.error_msg(), Some("Invalid message length"), "{case}");
        assert_eq!(out(&s), "", "{case}");
    }
    // 14 digits are fine, leading zeros included.
    let mut s = session(format!("{:014}[12, {{}}]", 8).into_bytes());
    assert_eq!(s.process(50), Ok(()));
    assert_eq!(out(&s), OK_EMPTY);
}

#[test]
fn framing_accepts_1mb_then_peer_closes() {
    // The largest length is accepted; the close mid-message ends the session.
    let mut s = session(b"1048576[12, {}".to_vec());
    assert_eq!(s.process(50), Err(Error::Disconnected));
    assert_eq!(s.state(), State::Idle);
    assert!(!s.is_connected());
    // An idle session reads nothing more.
    assert_eq!(s.process(50), Ok(()));
    assert_eq!(out(&s), "");
}

#[test]
fn truncated_message_disconnects_after_handshake() {
    let mut inbound = frame("[9, {}]");
    inbound.extend_from_slice(b"20[12, {}");
    let mut s = session(inbound);
    s.process(50).unwrap();
    assert!(s.is_connected());
    assert_eq!(s.process(50), Err(Error::Disconnected));
    assert_eq!(s.error_msg(), Some("Connection closed"));
    assert!(!s.is_connected());
    assert_eq!(s.state(), State::Idle);
}

#[test]
fn silent_peer_times_out() {
    // A prefix and half a message, then nothing: the receive deadline ends the wait.
    let mut wire = Wire::new(b"20[12, {".to_vec());
    wire.after = AfterScript::Silent;
    let mut s = Session::new(firmware_config(), wire, MemStorage::default(), Recorder::default(), clock(10));
    assert_eq!(s.process(50), Err(Error::Timeout));

    // The clock jumps past the deadline between two reads.
    let mut wire = Wire::new(b"20[12, {".to_vec());
    wire.after = AfterScript::Close;
    let mut s = Session::new(firmware_config(), wire, MemStorage::default(), Recorder::default(), clock(100));
    assert_eq!(s.process(50), Err(Error::Timeout));
}

#[test]
fn framing_rejects_bad_opcodes() {
    let cases = [
        ("[abc]", Error::JsonParse, "Missing or invalid opcode"),
        ("[-1, {}]", Error::JsonParse, "Missing or invalid opcode"),
        ("[", Error::JsonParse, "Missing or invalid opcode"),
        ("[256, {}]", Error::JsonParse, "Opcode out of range"),
        ("[99999999999999999999999, {}]", Error::JsonParse, "Opcode out of range"),
    ];
    for (message, error, text) in cases {
        let mut s = session(frame(message));
        assert_eq!(s.process(50), Err(error), "{message}");
        assert_eq!(s.error_msg(), Some(text), "{message}");
        assert_eq!(out(&s), "", "{message}");
    }
    // Blanks before the opcode, any first byte.
    let mut s = session(frame("{ \t12,,  {}]"));
    assert_eq!(s.process(50), Ok(()));
    assert_eq!(out(&s), OK_EMPTY);
}

#[test]
fn nul_in_message_ends_the_payload() {
    // The payload is a C string: the text after a NUL is gone, so the message has no
    // closing quote and no text, but is still acknowledged.
    let mut s = session(frame("[17, {\"message\": \"hi\0there\"}]"));
    s.process(50).unwrap();
    assert!(s.events().messages.is_empty());
    assert_eq!(out(&s), OK_EMPTY);
    // A NUL right after the opcode makes an empty NOOP payload: a keep-alive.
    let mut s = session(frame("[12\0, {\"count\": 1}]"));
    s.process(50).unwrap();
    assert_eq!(out(&s), OK_EMPTY);
}

#[test]
fn write_failure_is_a_socket_error() {
    let mut wire = Wire::new(frame("[12, {}]"));
    wire.fail_writes = true;
    let mut s = session_over(wire);
    assert_eq!(s.process(50), Err(Error::Socket));
    assert_eq!(s.last_error(), Some(Error::Socket));
}

#[test]
fn send_msg_limits() {
    let mut s = session(Vec::new());
    // The array must stay below the 2048-byte send buffer: 2047 bytes go, 2048 do not.
    // `[0, ` + payload + `]` is the payload and 5 bytes.
    let fits = format!("\"{}\"", "x".repeat(2047 - 5 - 2));
    assert_eq!(s.send_msg(0, fits.as_bytes()), Ok(()));
    assert_eq!(out(&s).len(), 4 + 2047);
    let too_big = format!("\"{}\"", "x".repeat(2048 - 5 - 2));
    assert_eq!(s.send_msg(0, too_big.as_bytes()), Err(Error::NoMem));
    assert_eq!(s.error_msg(), Some("Message too large"));
    assert_eq!(out(&s).len(), 4 + 2047);
}

// ---------------------------------------------------------------------------------------
// JSON scanner
// ---------------------------------------------------------------------------------------

#[test]
fn decode_string_escapes() {
    assert_eq!(json::decode_string(br#"a\"b\\c\/d\b\f\n\r\t"#, 64), b"a\"b\\c/d\x08\x0c\n\r\t");
    // A malformed \u is kept as it is.
    assert_eq!(json::decode_string(br"\uZZZZ", 64), br"\uZZZZ");
    assert_eq!(json::decode_string(br"a\u12", 64), br"a\u12");
    assert_eq!(json::decode_string(br"a\u12", 3), br"a\");
    // Unknown escapes keep the backslash; a trailing backslash is literal.
    assert_eq!(json::decode_string(br"\q", 64), br"\q");
    assert_eq!(json::decode_string(br"a\", 64), br"a\");
    // A surrogate pair is one character; a lone surrogate is U+FFFD.
    assert_eq!(json::decode_string(br"\ud83d", 64), "\u{FFFD}".as_bytes());
    assert_eq!(json::decode_string(br"\ude00", 64), "\u{FFFD}".as_bytes());
    assert_eq!(json::decode_string(br"\ud83d\ude00", 64), "😀".as_bytes());
    assert_eq!(json::decode_string(br"\ud83d\u0041", 64), "\u{FFFD}A".as_bytes());
    // The cap keeps cap - 1 bytes; a character that does not fit whole is dropped.
    assert_eq!(json::decode_string(b"abcdef", 4), b"abc");
    assert_eq!(json::decode_string(br"ab\u00e9", 4), b"ab");
    assert_eq!(json::decode_string(br"\u00e9x", 4), "éx".as_bytes());
    assert_eq!(json::decode_string(br"\u0000x", 8), b"\0x");
}

#[test]
fn extract_string_and_int() {
    let doc = br#"{"x": {"length": "a"}, "length": 7, "name": "first", "name": "second"}"#;
    assert_eq!(json::extract_int(doc, b"length"), Some(7));
    assert_eq!(json::extract_string(doc, b"name", 64), Some(b"first".to_vec()));
    assert_eq!(json::extract_string(doc, b"length", 64), Some(b"a".to_vec()));
    assert_eq!(json::extract_int(br#"{"n": 9223372036854775807}"#, b"n"), Some(i64::MAX));
    assert_eq!(json::extract_int(br#"{"n": -9223372036854775808}"#, b"n"), Some(i64::MIN));
    assert_eq!(json::extract_int(br#"{"n": 9223372036854775808}"#, b"n"), None);
    assert_eq!(json::extract_int(br#"{"n": -x, "n": 5}"#, b"n"), None); // a bare sign ends the search
    assert_eq!(json::extract_int(br#"{"n":   :	12abc}"#, b"n"), Some(12));
    // The key must leave 3 bytes after it, as `ptr < end - key_len - 3`.
    assert_eq!(json::extract_int(br#""n":1"#, b"n"), Some(1));
    assert_eq!(json::extract_int(br#""n":"#, b"n"), None);
    assert_eq!(json::extract_string(br#"{"lpath"#, b"lpath", 64), None);
    assert_eq!(json::extract_string(b"", b"lpath", 64), None);
    assert_eq!(json::extract_string(br#"{"k": "\"}"#, b"k", 64), None);
}

#[test]
fn error_message_escape() {
    assert_eq!(json::escape_error(br#"a"b\c"#), br#"a\"b\\c"#);
    let long = [b'"'; 100];
    // Escapes are kept whole within the 127 bytes.
    assert_eq!(json::escape_error(&long).len(), 126);
}

// ---------------------------------------------------------------------------------------
// SHA-1
// ---------------------------------------------------------------------------------------

#[test]
fn sha1_vectors() {
    // FIPS 180 examples and padding boundaries, checked against `shasum -a 1`.
    assert_eq!(sha1::sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(sha1::sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(
        sha1::sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    assert_eq!(sha1::sha1_hex(&vec![b'a'; 1_000_000]), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    let boundaries = [
        (55, "c1c8bbdc22796e28c0e15163d20899b65621d65a"),
        (56, "c2db330f6083854c99d4b5bfb6e8f29f201be699"),
        (63, "03f09f5b158a7a8cdad920bddc29b81c18a551f5"),
        (64, "0098ba824b5c16427bd7a1122a5a442a25ec644d"),
        (65, "11655326c708d70319be2610e8a57d9a5b959d3b"),
        (119, "ee971065aaa017e0632a8ca6c77bb3bf8b1dfc56"),
    ];
    for (len, digest) in boundaries {
        assert_eq!(sha1::sha1_hex(&vec![b'a'; len]), digest, "{len}");
    }
}

// ---------------------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------------------

#[test]
fn discovery_reply_parsing() {
    let reply = |text: &[u8]| parse_reply(text);
    assert_eq!(reply(b"calibre wireless device client (on desk);8080,9091"), Some(9091));
    assert_eq!(reply(b"calibre wireless device client (on desk)"), Some(9090));
    assert_eq!(reply(b"calibre;1,2,3"), Some(3)); // the last comma
    assert_eq!(reply(b"calibre;, 9092"), Some(9092)); // strtol skips blanks
    assert_eq!(reply(b"calibre;,+9093x"), Some(9093));
    assert_eq!(reply(b"calibre;,0"), Some(9090));
    assert_eq!(reply(b"calibre;,65536"), Some(9090));
    assert_eq!(reply(b"calibre;,99999999999999999999999"), Some(9090));
    assert_eq!(reply(b"calibre;,-5"), Some(9090));
    assert_eq!(reply(b"calibre;,abc"), Some(9090));
    assert_eq!(reply(b"calibre;,"), Some(9090));
    assert_eq!(reply(b"Calibre;,9091"), None); // case-sensitive, as strstr
    assert_eq!(reply(b"hello"), None);
    assert_eq!(reply(b""), None);
    assert_eq!(reply(b"xx\0calibre,9091"), None); // a NUL ends the C string
    assert_eq!(reply(b"calibre,9091\0,9092"), Some(9091));
    // Only 255 bytes are read: "calibre" past them does not count, nor a port past them.
    let mut late = vec![b'x'; 255];
    late.extend_from_slice(b"calibre,9091");
    assert_eq!(reply(&late), None);
    let mut cut = b"calibre,9091".to_vec();
    cut.resize(250, b' ');
    cut.extend_from_slice(b",1234567");
    assert_eq!(reply(&cut), Some(1234));
}

#[derive(Default)]
struct FakeUdp {
    sent: Vec<(u16, Vec<u8>)>,
    incoming: VecDeque<(Vec<u8>, Ipv4Addr)>,
}

impl DiscoverySocket for FakeUdp {
    fn send_broadcast(&mut self, port: u16, payload: &[u8]) -> io::Result<()> {
        self.sent.push((port, payload.to_vec()));
        Ok(())
    }

    fn try_recv_from(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Ipv4Addr)>> {
        let Some((datagram, from)) = self.incoming.pop_front() else { return Ok(None) };
        let n = datagram.len().min(buf.len());
        buf[..n].copy_from_slice(&datagram[..n]);
        Ok(Some((n, from)))
    }
}

fn sockets(present: [bool; 5]) -> Vec<Option<FakeUdp>> {
    present.iter().map(|p| p.then(FakeUdp::default)).collect()
}

fn sent_ports(d: Discovery<FakeUdp>) -> Vec<Vec<u16>> {
    d.stop()
        .into_iter()
        .map(|s| s.map(|s| s.sent.iter().map(|(port, _)| *port).collect()).unwrap_or_default())
        .collect()
}

#[test]
fn discovery_needs_a_socket() {
    assert_eq!(Discovery::<FakeUdp>::start(sockets([false; 5])).err(), Some(Error::Socket));
    assert!(Discovery::start(sockets([false, false, false, false, true])).is_ok());
}

#[test]
fn discovery_broadcast_schedule() {
    let mut d = Discovery::start(sockets([true, false, true, true, true])).unwrap();
    // The first broadcast is due 500 ms after time 0, as in C.
    assert_eq!(d.process(100), None);
    assert_eq!(d.broadcast_count(), 0);
    d.process(500);
    d.process(900);
    d.process(1000);
    assert_eq!(d.broadcast_count(), 2);
    // At most 20 broadcasts.
    for t in 0..40 {
        d.process(1500 + t * 500);
    }
    assert_eq!(d.broadcast_count(), discovery::MAX_BROADCASTS);
    let ports = sent_ports(d);
    assert_eq!(ports[0], vec![54982; 20]);
    assert!(ports[1].is_empty());
    assert_eq!(ports[2], vec![39001; 20]);
    assert_eq!(ports[4], vec![59678; 20]);
}

#[test]
fn discovery_finds_calibre() {
    let mut socks = sockets([true; 5]);
    let calibre = Ipv4Addr::new(192, 168, 1, 5);
    socks[1].as_mut().unwrap().incoming.push_back((b"not for us".to_vec(), Ipv4Addr::new(10, 0, 0, 1)));
    let mut d = Discovery::start(socks).unwrap();
    assert_eq!(d.process(500), None);
    let mut socks = d.stop();
    socks[2]
        .as_mut()
        .unwrap()
        .incoming
        .push_back((b"calibre wireless device client (on desk);8080,9091".to_vec(), calibre));
    let mut d = Discovery::start(socks).unwrap();
    assert_eq!(d.process(1000), Some(SocketAddrV4::new(calibre, 9091)));
    // Found: no more broadcasts, the answer stays.
    assert_eq!(d.process(2000), Some(SocketAddrV4::new(calibre, 9091)));
    let total: usize = sent_ports(d).iter().map(Vec::len).sum();
    assert_eq!(total, 10);
}

#[test]
fn discovery_later_answer_wins() {
    let mut socks = sockets([true; 5]);
    let first = Ipv4Addr::new(192, 168, 1, 5);
    let second = Ipv4Addr::new(192, 168, 1, 6);
    socks[0].as_mut().unwrap().incoming.push_back((b"calibre;,9001".to_vec(), first));
    socks[3].as_mut().unwrap().incoming.push_back((b"calibre;,9002".to_vec(), second));
    let mut d = Discovery::start(socks).unwrap();
    assert_eq!(d.process(0), Some(SocketAddrV4::new(second, 9002)));
}

#[test]
fn discovery_oversized_datagram() {
    // The receive buffer takes 255 bytes; the rest of the datagram is gone.
    let mut socks = sockets([true, false, false, false, false]);
    let mut datagram = vec![b'y'; 300];
    datagram.extend_from_slice(b"calibre,9091");
    socks[0].as_mut().unwrap().incoming.push_back((datagram, Ipv4Addr::LOCALHOST));
    let mut d = Discovery::start(socks).unwrap();
    assert_eq!(d.process(0), None);
}
