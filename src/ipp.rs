//! The IPP printer core (`lib/Ipp` of the C++ firmware): an HTTP/1.1 loop for one client, the
//! IPP request parser and response writer, the printer object, and the raster path
//! `RasterDecoder -> PageScaler -> ScaledPageSink`. It does no I/O of its own: bytes come and
//! go through a [`transport::Transport`], the clock is a callback, and pages leave through
//! [`scaler::ScaledPageSink`].
//!
//! Where the C++ functions take `const char*`, these take byte slices and read them up to the
//! first NUL, as the C string would end there; a C++ null pointer is the empty slice. A `cap`
//! is the size of the C++ buffer, terminator included: a string fits when it is at most
//! `cap - 1` bytes long. The C++ `IppLog` debug lines have no counterpart.

pub mod http;
pub mod net;
pub mod parser;
pub mod proto;
pub mod raster;
pub mod scaler;
pub mod service;
pub mod transport;
pub mod writer;

/// The C string view of `bytes`: everything before the first NUL.
fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|byte| *byte == 0).next().unwrap_or(bytes)
}

/// Big-endian `u32` at `at` (`beU32`, `readU32`); zero when out of range.
fn be_u32(bytes: &[u8], at: usize) -> u32 {
    match bytes.get(at..at + 4) {
        Some(&[a, b, c, d]) => u32::from_be_bytes([a, b, c, d]),
        _ => 0,
    }
}
