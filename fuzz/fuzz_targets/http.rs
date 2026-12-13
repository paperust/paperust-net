#![no_main]

use std::io;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use paperust_net::http::{Connection, serve};
use paperust_net::server::{Host, Server, Status};

// A request from the network to the web server over a scratch card: the bytes arrive at once,
// then the peer closes, so no limit waits.
struct Peer<'a> {
    data: &'a [u8],
}

impl Connection for Peer<'_> {
    fn read_within(&mut self, buf: &mut [u8], _wait: Duration) -> io::Result<usize> {
        let n = self.data.len().min(buf.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }

    fn write_all(&mut self, _data: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

struct Device;

impl Host for Device {
    fn status(&self) -> Status {
        Status::default()
    }
}

fuzz_target!(|data: &[u8]| {
    let card = std::env::temp_dir().join(format!("paperust-fuzz-http-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&card);
    let mut server = Server::new(&card, Device);
    serve(&mut Peer { data }, &mut server);
});
