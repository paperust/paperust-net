//! The LocalSend protocol v2 receive core (`lib/Localsend` of the C++ firmware): HTTP framing
//! helpers and the upload session, without I/O. The app feeds it bytes from a socket and the
//! parsed JSON fields; the clock (`now_ms`) and the randomness are inputs. [`json`] reads the
//! prepare-upload body, and [`net`] runs the receiver over `std::net` sockets on a thread.
//!
//! Where the C++ functions take `const char*`, these take byte slices and read them up to the
//! first NUL, as the C string would end there. A `cap` is the size of the C++ output buffer,
//! terminator included: a result fits when it is at most `cap - 1` bytes long.

pub mod http;
pub mod json;
pub mod net;
pub mod service;

/// The C string view of `bytes`: everything before the first NUL.
fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|byte| *byte == 0).next().unwrap_or(bytes)
}
