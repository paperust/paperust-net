//! The file web server of the reader (`src/network` of the C++ firmware): checks of the names
//! and paths a browser sends, and the routes as plain functions over a storage trait, so that
//! the device and the simulator serve the same pages. [`localsend`] is the LocalSend receive
//! core, also without transport, [`ipp`] the IPP printer core, and [`calibre`] the Calibre
//! wireless device client.

pub mod calibre;
pub mod card;
pub mod http;
pub mod ipp;
pub mod localsend;
pub mod mdns;
pub mod names;
mod page;
pub mod server;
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
