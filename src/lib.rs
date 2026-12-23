//! Transport-free cores of the reader's network services (`src/network` of the C++ firmware):
//! [`http`] is a small HTTP/1.1 server over any byte stream, [`names`] checks the names and paths
//! a browser or a sender gives, and [`card`] writes what arrives to the card. [`localsend`] is the
//! LocalSend receive core, [`ipp`] the IPP printer core, [`calibre`] the Calibre wireless device
//! client, [`fetch`] an HTTP client for downloads, [`opds`] a client of book catalogs, and [`mdns`] (one responder for the host name and every service) and [`sntp`]
//! announce the reader and set its clock. [`json`] reads the JSON of LocalSend and Calibre. The
//! routes of the
//! reader's own web file manager live in paperust (`crates/paperust-web`).

pub mod calibre;
pub mod card;
pub mod fetch;
pub mod http;
pub mod http_core;
pub mod ipp;
pub mod json;
pub mod localsend;
pub mod mdns;
pub mod names;
pub mod opds;
pub mod sntp;
mod worker;

/// Fills `out` from the system's random generator: `getrandom`, which is `esp_fill_random` under
/// ESP-IDF. Used for tokens, ids and nonces. On the ESP32 family the hardware generator is truly
/// random only while the radio is on (or an entropy source of the bootloader is enabled), which
/// is when the services that ask run.
pub fn fill_random(out: &mut [u8]) {
    // The generator of every supported system fills or fails for good (no `/dev/urandom`);
    // going on with bytes that are not random would give guessable tokens.
    if let Err(error) = getrandom::fill(out) {
        panic!("the system random generator failed: {error}");
    }
}

/// A random word from [`fill_random`].
pub(crate) fn random_word() -> u32 {
    let mut word = [0; 4];
    fill_random(&mut word);
    u32::from_le_bytes(word)
}

pub use worker::workers_running;
