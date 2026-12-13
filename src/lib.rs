//! The file web server of the reader (`src/network` of the C++ firmware): checks of the names
//! and paths a browser sends, and the routes as plain functions over a storage trait, so that
//! the device and the simulator serve the same pages.

pub mod http;
pub mod names;
mod page;
pub mod server;
