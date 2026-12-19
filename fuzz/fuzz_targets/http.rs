#![no_main]

use std::io;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use paperust_net::http::{Handler, Request, Response, UploadSink, serve};
use paperust_net::http_core::{Conn, Transport};

// A request from the network to the HTTP core: the bytes arrive at once, then the peer closes,
// so no limit waits. The handler takes every upload and answers every request, so the request
// line, the headers, the query and the multipart forms are all parsed.
struct Peer<'a> {
    data: &'a [u8],
}

impl Transport for Peer<'_> {
    fn read_within(&mut self, buf: &mut [u8], _wait: Duration) -> io::Result<usize> {
        // Small reads, so that every boundary and line lands across reads somewhere.
        let n = self.data.len().min(buf.len()).min(61);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }

    fn write_within(&mut self, _data: &[u8], _wait: Duration) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Sink {
    received: usize,
}

impl UploadSink for Sink {
    fn start(&mut self, _request: &Request, _file_name: &[u8]) {}

    fn write(&mut self, data: &[u8]) {
        self.received += data.len();
    }

    fn end(&mut self) {}

    fn abort(&mut self) {}
}

impl Handler for Sink {
    fn takes_upload(&self, _request: &Request) -> bool {
        true
    }

    fn handle(&mut self, request: &Request) -> Response {
        Response::text(200, format!("{:?} {}", request.method, self.received))
    }
}

fuzz_target!(|data: &[u8]| {
    serve(&mut Conn::new(Peer { data }), &mut Sink::default());
});
