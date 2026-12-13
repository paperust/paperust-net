//! The file web server of the reader (`src/network` of the C++ firmware): checks of the names
//! and paths a browser sends, and the routes as plain functions over a storage trait, so that
//! the device and the simulator serve the same pages. [`localsend`] is the LocalSend receive
//! core, also without transport, and [`ipp`] the IPP printer core.

pub mod http;
pub mod ipp;
pub mod localsend;
pub mod names;
mod page;
pub mod server;
