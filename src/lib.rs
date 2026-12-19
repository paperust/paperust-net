//! Transport-free cores of the reader's network services (`src/network` of the C++ firmware):
//! [`http`] is a small HTTP/1.1 server over any byte stream, [`names`] checks the names and paths
//! a browser or a sender gives, and [`card`] writes what arrives to the card. [`localsend`] is the
//! LocalSend receive core, [`ipp`] the IPP printer core, [`calibre`] the Calibre wireless device
//! client, and [`mdns`] and [`sntp`] announce the reader and set its clock. The routes of the
//! reader's own web file manager live in paperust (`crates/paperust-web`).

pub mod calibre;
pub mod card;
pub mod http;
pub mod http_core;
pub mod ipp;
pub mod localsend;
pub mod mdns;
pub mod names;
pub mod sntp;
mod worker;

/// A random word, from the standard library's seeded hasher: each `RandomState` has fresh
/// keys (from the system's random source, on the device too), so the low half of the empty
/// hash differs from call to call. Enough for ids and tokens that only tell sessions apart.
pub(crate) fn random_word() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u32
}

pub use worker::workers_running;
