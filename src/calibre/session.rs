//! The TCP side of `calibre_conn_t`: the message framing of `calibre_network.c` and the
//! opcode handlers of `calibre_protocol.c`. A message is the ASCII decimal byte count of a
//! JSON array `[opcode, payload]` followed by the array; book data follows a SEND_BOOK
//! exchange as raw bytes.

use std::io;

use super::config::{BookMeta, DeviceConfig};
use super::json::{delete_lpaths, escape_error, extract_int, extract_string};
use super::sha1::sha1_hex;
use super::storage::{Storage, has_book_extension, is_contained, validate_lpath, validate_size};
use super::{
    Error, FILE_CHUNK_SIZE, JSON_BUF_SIZE, MAX_FIELD_LEN, MAX_MSG_LEN, MAX_PATH_LEN, PASSWORD_LEN, RECV_TIMEOUT_MS,
    c_copy, until_nul,
};

/// The opcodes of Calibre's `smart_device_app/driver.py` (`calibre_opcode_t`).
pub mod op {
    pub const OK: u8 = 0;
    pub const SET_CALIBRE_DEVICE_INFO: u8 = 1;
    pub const SET_CALIBRE_DEVICE_NAME: u8 = 2;
    pub const GET_DEVICE_INFORMATION: u8 = 3;
    pub const TOTAL_SPACE: u8 = 4;
    pub const FREE_SPACE: u8 = 5;
    pub const GET_BOOK_COUNT: u8 = 6;
    pub const SEND_BOOKLISTS: u8 = 7;
    pub const SEND_BOOK: u8 = 8;
    pub const GET_INITIALIZATION_INFO: u8 = 9;
    pub const BOOK_DONE: u8 = 11;
    pub const NOOP: u8 = 12;
    pub const DELETE_BOOK: u8 = 13;
    pub const GET_BOOK_FILE_SEGMENT: u8 = 14;
    pub const GET_BOOK_METADATA: u8 = 15;
    pub const SEND_BOOK_METADATA: u8 = 16;
    pub const DISPLAY_MESSAGE: u8 = 17;
    pub const CALIBRE_BUSY: u8 = 18;
    pub const SET_LIBRARY_INFO: u8 = 19;
    pub const ERROR: u8 = 20;
}

/// The storage reported to Calibre (`calibre_get_storage_info`): fixed estimates, as
/// Calibre uses them for display only.
pub const TOTAL_SPACE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// See [`TOTAL_SPACE_BYTES`].
pub const FREE_SPACE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// The init response buffer (`response[1024]`).
const INIT_RESPONSE_CAP: usize = 1024;
/// The extension list buffer (`ext_json[256]`).
const EXT_JSON_CAP: usize = 256;
/// The device info buffer (`response[384]`).
const DEVICE_INFO_CAP: usize = 384;
/// The total space buffer (`response[64]`).
const TOTAL_SPACE_CAP: usize = 64;
/// The free space buffer (`response[128]`).
const FREE_SPACE_CAP: usize = 128;
/// The length prefix buffer (`len_buf[16]`): at most 15 digits.
const LEN_PREFIX_CAP: usize = 16;
/// `library_name[64]`.
const LIBRARY_NAME_CAP: usize = 64;
/// `library_uuid[37]` and the book uuid.
const UUID_CAP: usize = 37;
/// `msg_buf[256]` of DISPLAY_MESSAGE.
const MESSAGE_CAP: usize = 256;
/// `messageKind` of a DISPLAY_MESSAGE when the password was wrong (`MESSAGE_PASSWORD_ERROR`
/// of Calibre's smart device driver).
const MESSAGE_PASSWORD_ERROR: i64 = 1;
/// `error_msg[128]`.
const ERROR_MSG_CAP: usize = 128;
/// Consecutive would-block reads after which a book transfer has stalled.
const MAX_STALLED_READS: u32 = 3;

/// The TCP connection to Calibre. The firmware implements it over a socket whose receive
/// timeout is [`RECV_TIMEOUT_MS`].
pub trait Transport {
    /// `calibre_socket_wait_readable`: `Ok(true)` when a read would not block (data or an
    /// orderly close), `Ok(false)` after `timeout_ms` without.
    fn wait_readable(&mut self, timeout_ms: u32) -> io::Result<bool>;
    /// Reads up to `buf.len()` bytes: `Ok(0)` on an orderly close.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Writes all of `buf`.
    fn write(&mut self, buf: &[u8]) -> io::Result<()>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn wait_readable(&mut self, timeout_ms: u32) -> io::Result<bool> {
        (**self).wait_readable(timeout_ms)
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read(buf)
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        (**self).write(buf)
    }
}

/// `calibre_callbacks_t`. Every method has the behaviour of an unset C callback.
pub trait Events {
    /// A book is about to arrive: Calibre was told `willAccept`. No C counterpart; it lets the
    /// screen name the book while its bytes come in.
    fn on_start(&mut self, _meta: &BookMeta) {}
    /// `on_progress`: bytes of the book received so far; false cancels the transfer.
    fn on_progress(&mut self, _current: u64, _total: u64) -> bool {
        true
    }
    /// `on_book`: a book was stored at `path` (books folder, `/`, lpath).
    fn on_book(&mut self, _meta: &BookMeta, _path: &[u8]) {}
    /// `on_message`: a DISPLAY_MESSAGE text.
    fn on_message(&mut self, _message: &[u8]) {}
    /// `on_delete`: Calibre asks to delete the book at `lpath`, relative to the books
    /// folder; true when it was deleted. `lpath` has no `..` and does not start with `/`, but
    /// may hold a backslash: join it as books folder, `/`, `lpath`, never on its own.
    fn on_delete(&mut self, _lpath: &[u8]) -> bool {
        false
    }
}

impl Events for () {}

/// `calibre_state_t`, the states a TCP session goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Idle,
    Handshake,
    Connected,
    ReceivingBook,
}

/// A zeroed buffer of `len` bytes, [`Error::NoMem`] when it cannot be allocated (`malloc`).
fn alloc(len: usize) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| Error::NoMem)?;
    buf.resize(len, 0);
    Ok(buf)
}

/// `text` cut to a C buffer of `cap` bytes, as `snprintf` cuts it.
fn cut(mut text: Vec<u8>, cap: usize) -> Vec<u8> {
    text.truncate(cap.saturating_sub(1));
    text
}

/// A connection to Calibre from the TCP connect on (`calibre_conn_t` without the UDP part).
/// `clock` gives milliseconds for the receive deadlines. The password lives only here and
/// never leaves the device: the handshake answers with its hash.
pub struct Session<T, S, E, C> {
    config: DeviceConfig,
    transport: T,
    storage: S,
    events: E,
    clock: C,
    books_dir: Vec<u8>,
    password: Vec<u8>,
    state: State,
    connected: bool,
    library_name: Vec<u8>,
    library_uuid: Vec<u8>,
    recv_buf: Vec<u8>,
    last_error: Option<Error>,
    error_msg: String,
}

impl<T: Transport, S: Storage, E: Events, C: FnMut() -> u32> Session<T, S, E, C> {
    /// `calibre_conn_create` and `calibre_connect` over an open connection: the session
    /// waits for the handshake, books go to `/Calibre`.
    pub fn new(config: DeviceConfig, transport: T, storage: S, events: E, clock: C) -> Self {
        Self {
            config,
            transport,
            storage,
            events,
            clock,
            books_dir: b"/Calibre".to_vec(),
            password: Vec::new(),
            state: State::Handshake,
            connected: false,
            library_name: Vec::new(),
            library_uuid: Vec::new(),
            recv_buf: Vec::new(),
            last_error: None,
            error_msg: String::new(),
        }
    }

    /// `calibre_set_books_dir`, cut to [`MAX_PATH_LEN`].
    pub fn set_books_dir(&mut self, path: &[u8]) {
        self.books_dir = c_copy(path, MAX_PATH_LEN);
    }

    /// `calibre_set_password`: empty disables it. Unlike the C, which cuts it to fit its buffer
    /// and then never logs in, a password longer than [`PASSWORD_LEN`] bytes is refused: false,
    /// and the one set before stays.
    pub fn set_password(&mut self, password: &[u8]) -> bool {
        if password.len() > PASSWORD_LEN {
            return false;
        }
        self.password = c_copy(password, PASSWORD_LEN + 1);
        true
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// `calibre_is_connected`: the handshake completed and the peer has not closed.
    pub fn is_connected(&self) -> bool {
        self.connected
    }

    pub fn config(&self) -> &DeviceConfig {
        &self.config
    }

    pub fn library_name(&self) -> &[u8] {
        &self.library_name
    }

    pub fn library_uuid(&self) -> &[u8] {
        &self.library_uuid
    }

    pub fn last_error(&self) -> Option<Error> {
        self.last_error
    }

    /// `calibre_get_error_msg`.
    pub fn error_msg(&self) -> Option<&str> {
        (!self.error_msg.is_empty()).then_some(self.error_msg.as_str())
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    pub fn events(&self) -> &E {
        &self.events
    }

    pub fn events_mut(&mut self) -> &mut E {
        &mut self.events
    }

    /// `calibre_get_storage_info`: total and free bytes.
    pub fn storage_info(&self) -> (u64, u64) {
        (TOTAL_SPACE_BYTES, FREE_SPACE_BYTES)
    }

    /// `calibre_disconnect`: the app closes the transport after this.
    pub fn disconnect(&mut self) {
        self.connected = false;
        self.state = State::Idle;
        self.recv_buf.clear();
    }

    /// `calibre_set_error`.
    fn fail(&mut self, err: Error, msg: &str) -> Error {
        self.last_error = Some(err);
        let mut end = msg.len().min(ERROR_MSG_CAP - 1);
        while !msg.is_char_boundary(end) {
            end -= 1;
        }
        self.error_msg = msg.get(..end).unwrap_or_default().to_string();
        err
    }

    /// `tcp_send_all`.
    fn send_all(&mut self, data: &[u8]) -> Result<(), Error> {
        match self.transport.write(data) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WriteZero => Err(self.fail(Error::Disconnected, "Connection closed")),
            Err(e) => Err(self.fail(Error::Socket, &e.to_string())),
        }
    }

    /// `calibre_send_msg`: `[opcode, payload]` with its length prefix; an empty payload is
    /// `{}`. [`Error::NoMem`] when the array does not fit [`JSON_BUF_SIZE`].
    pub fn send_msg(&mut self, opcode: u8, payload: &[u8]) -> Result<(), Error> {
        let payload = until_nul(payload);
        let mut msg = format!("[{opcode}, ").into_bytes();
        msg.extend_from_slice(if payload.is_empty() { b"{}" } else { payload });
        msg.push(b']');
        if msg.len() >= JSON_BUF_SIZE {
            return Err(self.fail(Error::NoMem, "Message too large"));
        }
        self.send_all(msg.len().to_string().as_bytes())?;
        self.send_all(&msg)
    }

    /// `calibre_send_ok`.
    fn send_ok(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.send_msg(op::OK, payload)
    }

    /// `calibre_send_error`.
    fn send_error(&mut self, msg: &str) -> Result<(), Error> {
        let mut response = b"{\"errorMessage\": \"".to_vec();
        response.extend_from_slice(&escape_error(msg.as_bytes()));
        response.extend_from_slice(b"\"}");
        self.send_msg(op::ERROR, &cut(response, 256))
    }

    /// `tcp_recv_exact`: fills `buf` before `timeout_ms` runs out.
    fn recv_exact(&mut self, buf: &mut [u8], timeout_ms: u32) -> Result<(), Error> {
        let start = (self.clock)();
        let mut done = 0;
        while done < buf.len() {
            // Wrapping subtraction survives the 32-bit clock rolling over.
            let elapsed = (self.clock)().wrapping_sub(start);
            if elapsed >= timeout_ms {
                return Err(Error::Timeout);
            }
            match self.transport.wait_readable(timeout_ms - elapsed) {
                Ok(true) => {}
                Ok(false) => return Err(Error::Timeout),
                Err(e) => return Err(self.fail(Error::Socket, &e.to_string())),
            }
            let Some(rest) = buf.get_mut(done..) else { break };
            match self.transport.read(rest) {
                Ok(0) => return Err(self.fail(Error::Disconnected, "Connection closed")),
                // A transport cannot report more than it was given room for.
                Ok(n) => done += n.min(rest.len()),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
                Err(e) => return Err(self.fail(Error::Socket, &e.to_string())),
            }
        }
        Ok(())
    }

    /// `calibre_recv_msg`: reads one message into the receive buffer and returns its opcode
    /// and the offset of its payload. The payload runs to the end of the message, closing
    /// `]` included, or to a NUL before it.
    fn recv_msg(&mut self, timeout_ms: u32) -> Result<(u8, usize), Error> {
        let mut len_buf = [0u8; LEN_PREFIX_CAP];
        let mut len_pos = 0;
        let mut first = None;
        while len_pos < LEN_PREFIX_CAP - 1 {
            let Some(slot) = len_buf.get_mut(len_pos..=len_pos) else { break };
            self.recv_exact(slot, timeout_ms)?;
            let byte = slot.first().copied().unwrap_or(0);
            if !byte.is_ascii_digit() {
                // The byte that ends the prefix is the first byte of the message.
                first = Some(byte);
                break;
            }
            len_pos += 1;
        }
        // C reads an uninitialized byte when 15 digits come without an end; this rejects it.
        let Some(first) = first else { return Err(self.fail(Error::Protocol, "Invalid message length")) };
        let msg_len = len_buf
            .get(..len_pos)
            .unwrap_or_default()
            .iter()
            .fold(0usize, |acc, digit| acc.saturating_mul(10).saturating_add(usize::from(digit - b'0')));
        if msg_len == 0 || msg_len > MAX_MSG_LEN {
            return Err(self.fail(Error::Protocol, "Invalid message length"));
        }

        let mut buf = std::mem::take(&mut self.recv_buf);
        buf.clear();
        if buf.try_reserve_exact(msg_len).is_err() {
            return Err(Error::NoMem);
        }
        buf.resize(msg_len, 0);
        if let Some(slot) = buf.first_mut() {
            *slot = first;
        }
        let read = self.recv_exact(buf.get_mut(1..).unwrap_or_default(), timeout_ms);
        self.recv_buf = buf;
        read?;

        // Past the message the C buffer holds its NUL terminator.
        let at = |i: usize| self.recv_buf.get(i).copied().unwrap_or(0);
        let mut p = 1;
        while matches!(at(p), b' ' | b'\t') {
            p += 1;
        }
        if !at(p).is_ascii_digit() {
            return Err(self.fail(Error::JsonParse, "Missing or invalid opcode"));
        }
        let mut opcode: u32 = 0;
        while at(p).is_ascii_digit() {
            opcode = opcode.saturating_mul(10).saturating_add(u32::from(at(p) - b'0'));
            p += 1;
        }
        let Ok(opcode) = u8::try_from(opcode) else {
            return Err(self.fail(Error::JsonParse, "Opcode out of range"));
        };
        while matches!(at(p), b',' | b' ' | b'\t') {
            p += 1;
        }
        Ok((opcode, p))
    }

    /// `calibre_process`: waits up to `timeout_ms` for a message and handles it. A zero
    /// timeout polls, and then gives the message [`RECV_TIMEOUT_MS`] to arrive.
    pub fn process(&mut self, timeout_ms: u32) -> Result<(), Error> {
        if self.state < State::Handshake {
            return Ok(());
        }
        match self.transport.wait_readable(timeout_ms) {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(e) => return Err(self.fail(Error::Socket, &e.to_string())),
        }
        let recv_timeout = if timeout_ms != 0 { timeout_ms } else { RECV_TIMEOUT_MS };
        let (opcode, start) = match self.recv_msg(recv_timeout) {
            Ok(message) => message,
            Err(Error::Disconnected) => {
                self.connected = false;
                self.state = State::Idle;
                return Err(Error::Disconnected);
            }
            Err(e) => return Err(e),
        };
        let buf = std::mem::take(&mut self.recv_buf);
        let payload = until_nul(buf.get(start..).unwrap_or_default());
        let result = self.dispatch(opcode, payload);
        self.recv_buf = buf;
        result
    }

    /// The opcode switch of `calibre_process`. Unknown opcodes get no reply.
    fn dispatch(&mut self, opcode: u8, payload: &[u8]) -> Result<(), Error> {
        match opcode {
            op::GET_INITIALIZATION_INFO => self.handle_init_info(payload),
            op::GET_DEVICE_INFORMATION => self.handle_device_info(),
            op::SET_CALIBRE_DEVICE_INFO | op::SET_CALIBRE_DEVICE_NAME => self.send_msg(op::OK, b"{}"),
            op::SET_LIBRARY_INFO => self.handle_library_info(payload),
            op::TOTAL_SPACE => self.handle_total_space(),
            op::FREE_SPACE => self.handle_free_space(),
            op::GET_BOOK_COUNT => self.send_ok(b"{\"count\": 0, \"willStream\": true, \"willScan\": true}"),
            op::SEND_BOOK => self.handle_send_book(payload),
            // Sent with wait_for_response=False: a reply would desync the stream.
            op::SEND_BOOKLISTS => Ok(()),
            op::SEND_BOOK_METADATA => self.send_ok(b""),
            op::DISPLAY_MESSAGE => self.handle_message(payload),
            op::DELETE_BOOK => self.handle_delete_book(payload),
            op::NOOP => self.handle_noop(payload),
            _ => Ok(()),
        }
    }

    /// `calibre_handle_init_info`: the device capabilities, and the answer to the password
    /// challenge. Moves the session to [`State::Connected`] once sent.
    fn handle_init_info(&mut self, payload: &[u8]) -> Result<(), Error> {
        let mut extensions = b"[".to_vec();
        for (i, ext) in self.config.extensions().iter().enumerate() {
            if extensions.len() >= EXT_JSON_CAP - 10 {
                break;
            }
            if i > 0 {
                extensions.extend_from_slice(b", ");
            }
            extensions.push(b'"');
            extensions.extend_from_slice(ext);
            extensions.push(b'"');
        }
        extensions.push(b']');
        let extensions = cut(extensions, EXT_JSON_CAP);

        let password_hash = if self.password.is_empty() {
            String::new()
        } else {
            // Calibre's driver checks hex(sha1(password + passwordChallenge)).
            let challenge = extract_string(payload, b"passwordChallenge", MAX_FIELD_LEN).unwrap_or_default();
            let mut secret = self.password.clone();
            secret.extend_from_slice(until_nul(&challenge));
            sha1_hex(&secret)
        };

        let mut response = Vec::with_capacity(INIT_RESPONSE_CAP);
        response.extend_from_slice(b"{\"appName\": \"PapyriX Reader\",\"acceptedExtensions\": ");
        response.extend_from_slice(&extensions);
        response.extend_from_slice(
            b",\"cacheUsesLpaths\": true,\"canAcceptLibraryInfo\": true,\"canDeleteMultipleBooks\": true,\
              \"canReceiveBookBinary\": true,\"canSendOkToSendbook\": true,\"canStreamBooks\": true,\
              \"canStreamMetadata\": true,\"canUseCachedMetadata\": true,\"ccVersionNumber\": 128,\
              \"coverHeight\": 240,\"deviceKind\": \"PapyriX E-Ink Reader\",\"deviceName\": \"",
        );
        response.extend_from_slice(self.config.device_name());
        response.extend_from_slice(b"\",\"extensionPathLengths\": {},\"maxBookContentPacketLen\": ");
        response.extend_from_slice(FILE_CHUNK_SIZE.to_string().as_bytes());
        response.extend_from_slice(b",\"passwordHash\": \"");
        response.extend_from_slice(password_hash.as_bytes());
        response.extend_from_slice(b"\",\"useUuidFileNames\": false,\"versionOK\": true,\"device_store_uuid\": \"");
        response.extend_from_slice(self.config.device_store_uuid());
        response.extend_from_slice(b"\"}");
        if response.len() >= INIT_RESPONSE_CAP {
            return Err(self.fail(Error::NoMem, "Response too large"));
        }

        self.send_ok(&response)?;
        self.state = State::Connected;
        self.connected = true;
        Ok(())
    }

    /// `calibre_handle_library_info`: keeps the library name and uuid; an absent one clears.
    fn handle_library_info(&mut self, payload: &[u8]) -> Result<(), Error> {
        let name = extract_string(payload, b"libraryName", LIBRARY_NAME_CAP).unwrap_or_default();
        let uuid = extract_string(payload, b"libraryUuid", UUID_CAP).unwrap_or_default();
        self.library_name = until_nul(&name).to_vec();
        self.library_uuid = until_nul(&uuid).to_vec();
        self.send_ok(b"")
    }

    /// `calibre_handle_device_info`.
    fn handle_device_info(&mut self) -> Result<(), Error> {
        let mut response = b"{\"device_info\": {\"device_store_uuid\": \"".to_vec();
        response.extend_from_slice(self.config.device_store_uuid());
        response.extend_from_slice(b"\",\"device_name\": \"");
        response.extend_from_slice(self.config.device_name());
        response.extend_from_slice(b"\"},\"device_version\": \"PapyriX 1.0\",\"version\": \"1.0\"}");
        self.send_ok(&cut(response, DEVICE_INFO_CAP))
    }

    /// `calibre_handle_total_space`.
    fn handle_total_space(&mut self) -> Result<(), Error> {
        let response = format!("{{\"total_space_on_device\": {TOTAL_SPACE_BYTES}}}").into_bytes();
        self.send_ok(&cut(response, TOTAL_SPACE_CAP))
    }

    /// `calibre_handle_free_space`.
    fn handle_free_space(&mut self) -> Result<(), Error> {
        let response = format!("{{\"free_space_on_device\": {FREE_SPACE_BYTES}}}").into_bytes();
        if response.len() >= FREE_SPACE_CAP {
            return self.send_ok(b"{\"free_space_on_device\": 0}");
        }
        self.send_ok(&response)
    }

    /// `calibre_handle_message`.
    fn handle_message(&mut self, payload: &[u8]) -> Result<(), Error> {
        // `MESSAGE_PASSWORD_ERROR` of Calibre's smart device driver: the password hash did not
        // match, and Calibre closes the connection without waiting for a reply. C passes it on
        // as any message; here it ends the session as [`Error::Auth`], so that the screen can
        // say the password is wrong.
        if extract_int(payload, b"messageKind") == Some(MESSAGE_PASSWORD_ERROR) {
            return Err(Error::Auth);
        }
        if let Some(message) = extract_string(payload, b"message", MESSAGE_CAP) {
            self.events.on_message(until_nul(&message));
        }
        self.send_ok(b"")
    }

    /// `calibre_handle_delete_book`: offers each listed path with a book extension to
    /// [`Events::on_delete`] and replies with the number deleted. Unlike C, a path that
    /// would leave the books folder is skipped here rather than left to the callback.
    fn handle_delete_book(&mut self, payload: &[u8]) -> Result<(), Error> {
        let mut deleted = 0u32;
        for path in delete_lpaths(payload) {
            if has_book_extension(&path, &self.config) && is_contained(&path) && self.events.on_delete(&path) {
                deleted += 1;
            }
        }
        self.send_ok(format!("{{\"count\": {deleted}}}").as_bytes())
    }

    /// `calibre_handle_noop`: an empty payload (`{}`) is a keep-alive that wants a reply;
    /// any other payload is sent with wait_for_response=False and must get none.
    fn handle_noop(&mut self, payload: &[u8]) -> Result<(), Error> {
        match payload.iter().find(|byte| !matches!(byte, b' ' | b'{')) {
            None | Some(b'}') => self.send_ok(b""),
            Some(_) => Ok(()),
        }
    }

    /// `calibre_handle_send_book`: checks the request, replies `willAccept`, then streams
    /// the book into storage. There is no reply after the data: Calibre reads none, and one
    /// would desync the next exchange. A failed transfer removes the partial file
    /// ([`Storage::finish`]).
    fn handle_send_book(&mut self, payload: &[u8]) -> Result<(), Error> {
        let meta = parse_book_metadata(payload);
        if meta.lpath.is_empty() {
            return self.send_error("Missing or invalid file path");
        }
        if !validate_lpath(&meta.lpath, &self.config) {
            return self.send_error("Invalid file path");
        }
        if !validate_size(meta.size) {
            return self.send_error(if meta.size == 0 { "Book has zero size" } else { "Book too large" });
        }

        let mut full_path = self.books_dir.clone();
        full_path.push(b'/');
        full_path.extend_from_slice(&meta.lpath);
        if full_path.len() >= MAX_PATH_LEN {
            return self.send_error("Path too long");
        }
        if self.storage.mkdir_p(&full_path).is_err() {
            return self.send_error("Failed to create directory");
        }
        let Ok(mut file) = self.storage.open_write(&full_path) else {
            return self.send_error("Failed to open file");
        };
        if let Err(e) = self.send_ok(b"{\"willAccept\": true}") {
            self.storage.close(file);
            return Err(e);
        }
        self.events.on_start(&meta);

        let result = self.receive_book_data(&mut file, meta.size);
        let finished = self.storage.finish(file, &full_path, result.is_ok());
        let result = result.and_then(|()| finished.map_err(|_| self.fail(Error::WriteFile, "Failed to save file")));
        if result.is_ok() {
            self.events.on_book(&meta, &full_path);
        }
        result
    }

    /// `receive_book_data`: `size` raw bytes in chunks of [`FILE_CHUNK_SIZE`]. Three
    /// would-block reads in a row (each one a socket receive timeout) count as a stall.
    fn receive_book_data(&mut self, file: &mut S::File, size: u64) -> Result<(), Error> {
        let mut chunk = alloc(FILE_CHUNK_SIZE)?;
        self.state = State::ReceivingBook;
        let result = self.receive_chunks(file, size, &mut chunk);
        self.state = State::Connected;
        result
    }

    fn receive_chunks(&mut self, file: &mut S::File, size: u64, chunk: &mut [u8]) -> Result<(), Error> {
        let mut received = 0u64;
        while received < size {
            // Bounded by the chunk size, so the cast is lossless.
            let to_receive = (size - received).min(FILE_CHUNK_SIZE as u64) as usize;
            let Some(buf) = chunk.get_mut(..to_receive) else { return Err(Error::NoMem) };
            let mut pos = 0;
            let mut stalled = 0;
            while pos < to_receive {
                let Some(rest) = buf.get_mut(pos..) else { break };
                match self.transport.read(rest) {
                    Ok(0) => return Err(Error::Disconnected),
                    Ok(n) => {
                        pos += n.min(rest.len());
                        stalled = 0;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                        stalled += 1;
                        if stalled >= MAX_STALLED_READS {
                            return Err(Error::Socket);
                        }
                    }
                    Err(_) => return Err(Error::Socket),
                }
            }
            match self.storage.write(file, buf) {
                Ok(n) if n == to_receive => {}
                _ => return Err(Error::WriteFile),
            }
            received += to_receive as u64;
            if !self.events.on_progress(received, size) {
                return Err(Error::Cancelled);
            }
        }
        Ok(())
    }
}

/// `parse_book_metadata`: the strings are C strings, so a decoded `\u0000` ends them. A
/// negative length wraps to a huge size and a large id is cut to 32 bits, as the C casts do.
pub fn parse_book_metadata(payload: &[u8]) -> BookMeta {
    let string = |key: &[u8], cap: usize| until_nul(&extract_string(payload, key, cap).unwrap_or_default()).to_vec();
    BookMeta {
        lpath: string(b"lpath", MAX_PATH_LEN),
        title: string(b"title", MAX_FIELD_LEN),
        authors: string(b"authors", MAX_FIELD_LEN),
        uuid: string(b"uuid", UUID_CAP),
        size: extract_int(payload, b"length").map_or(0, |size| size as u64),
        calibre_id: extract_int(payload, b"calibre_id").map_or(0, |id| id as u32),
    }
}
