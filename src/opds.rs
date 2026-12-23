//! A client of OPDS 1.x catalogs (Atom feeds of books, <https://specs.opds.io/opds-1.2>):
//! [`feed`] reads a feed event by event, a window of its entries at a time, and [`net`] fetches
//! feeds and books on a thread of its own.
//!
//! What a catalog says is hostile until checked: every length has a limit, links are resolved and
//! checked by [`crate::fetch::Url`], and a book's name is made safe for the card. OPDS 2.0 (JSON),
//! facets, borrowing, buying and Digest passwords are not supported.

mod clean;
pub mod feed;
pub mod net;

pub use feed::{Download, Entry, Format, Kind, Page, Search};
