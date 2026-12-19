//! The Calibre wireless device client (`lib/Calibre` of the C++ firmware): the "smart device"
//! protocol of Calibre's `smart_device_app` driver. The device finds Calibre over UDP
//! ([`discovery`]), connects to it over TCP, and answers length-prefixed JSON messages
//! ([`session`]); books stream into a [`storage::Storage`]. The core does no I/O of its own: bytes
//! come and go through a [`crate::http_core::Transport`] (buffered by a
//! [`crate::http_core::Conn`]), the clock is a callback, and the randomness
//! of the device uuid is an input. [`net`] runs it over `std::net` sockets on a thread.
//!
//! Where the C functions take `const char*`, these take byte slices and read them up to the
//! first NUL, as the C string would end there. A `cap` is the size of the C buffer,
//! terminator included: a string fits when it is at most `cap - 1` bytes long. The C
//! `CAL_LOG*` lines have no counterpart, so no secret can reach a log.

pub mod config;
pub mod discovery;
pub mod identity;
pub mod json;
pub mod net;
pub mod session;
pub mod sha1;
pub mod storage;

use std::fmt;

/// `CALIBRE_PROTOCOL_VERSION`.
pub const PROTOCOL_VERSION: i64 = 1;
/// `CALIBRE_MAX_DEVICE_NAME`: the device name buffer.
pub const MAX_DEVICE_NAME: usize = 64;
/// `CALIBRE_MAX_PATH_LEN`: the path buffers.
pub const MAX_PATH_LEN: usize = 256;
/// `CALIBRE_MAX_FIELD_LEN`: the title and authors buffers.
pub const MAX_FIELD_LEN: usize = 128;
/// `CALIBRE_JSON_BUF_SIZE`: the send buffer of one message.
pub const JSON_BUF_SIZE: usize = 2048;
/// `CALIBRE_FILE_CHUNK_SIZE`: book data is read and written in chunks of this size.
pub const FILE_CHUNK_SIZE: usize = 4096;
/// `CALIBRE_DEFAULT_PORT`.
pub const DEFAULT_PORT: u16 = 9090;
/// `CALIBRE_RECV_TIMEOUT_MS`.
pub const RECV_TIMEOUT_MS: u32 = 30000;
/// `CALIBRE_MAX_EXTENSIONS`.
pub const MAX_EXTENSIONS: usize = 16;
/// `CALIBRE_MAX_EXT_LEN`: the extension buffer.
pub const MAX_EXT_LEN: usize = 8;
/// `CALIBRE_MAX_MSG_LEN`: the longest message accepted (1 MB).
pub const MAX_MSG_LEN: usize = 1024 * 1024;
/// `CALIBRE_MAX_BOOK_SIZE` (100 MB).
pub const MAX_BOOK_SIZE: u64 = 100 * 1024 * 1024;
/// `CALIBRE_PASSWORD_HASH_LEN`: the password buffer holds this many bytes.
pub const PASSWORD_LEN: usize = 64;

/// `calibre_err_t` without `CALIBRE_OK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    NoMem,
    InvalidArg,
    Socket,
    Connect,
    Timeout,
    Protocol,
    JsonParse,
    Auth,
    WriteFile,
    SdCard,
    Disconnected,
    Cancelled,
    Busy,
}

impl Error {
    /// `calibre_err_str`.
    pub fn as_str(self) -> &'static str {
        match self {
            Error::NoMem => "Out of memory",
            Error::InvalidArg => "Invalid argument",
            Error::Socket => "Socket error",
            Error::Connect => "Connection failed",
            Error::Timeout => "Timeout",
            Error::Protocol => "Protocol error",
            Error::JsonParse => "JSON parse error",
            Error::Auth => "Authentication failed",
            Error::WriteFile => "File write error",
            Error::SdCard => "SD card error",
            Error::Disconnected => "Disconnected",
            Error::Cancelled => "Operation cancelled",
            Error::Busy => "Busy",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for Error {}

/// The C string view of `bytes`: everything before the first NUL.
fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|byte| *byte == 0).next().unwrap_or(bytes)
}

/// `calibre_strlcpy`: the C string `src` cut to fit a buffer of `cap` bytes.
fn c_copy(src: &[u8], cap: usize) -> Vec<u8> {
    let src = until_nul(src);
    src.get(..src.len().min(cap.saturating_sub(1))).unwrap_or_default().to_vec()
}
