#![no_main]

use std::io;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use paperust_net::http_core::{Body, ChunkDecoder, ChunkFeed, Conn, Framing, Transport};

// The chunk decoder of the HTTP core: arbitrary bytes as a chunked body, decoded three ways
// that must agree: fed whole into a buffer of its own, fed in pieces of the size the first
// byte gives, and read through `Body` over a connection with a small buffer (decoded in place).
struct Peer<'a> {
    data: &'a [u8],
    piece: usize,
}

impl Transport for Peer<'_> {
    fn read_within(&mut self, buf: &mut [u8], _wait: Duration) -> io::Result<usize> {
        let n = self.data.len().min(buf.len()).min(self.piece);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }

    fn write_within(&mut self, _data: &[u8], _wait: Duration) -> io::Result<()> {
        Ok(())
    }
}

/// Feeds `data` in pieces of `piece` through an output of `out` bytes.
fn decode(data: &[u8], piece: usize, out: usize) -> (ChunkFeed, Vec<u8>) {
    let mut decoder = ChunkDecoder::unbounded();
    let mut output = vec![0u8; out];
    let mut decoded = Vec::new();
    let mut status = ChunkFeed::NeedInput;
    for block in data.chunks(piece) {
        let mut used = 0;
        while used < block.len() {
            let step = decoder.feed(&block[used..], &mut output);
            decoded.extend_from_slice(&output[..step.produced]);
            used += step.used;
            status = step.status;
            if status != ChunkFeed::NeedInput {
                return (status, decoded);
            }
            assert!(step.used > 0 || step.produced > 0, "progress");
        }
    }
    (status, decoded)
}

fuzz_target!(|data: &[u8]| {
    let Some((&piece, data)) = data.split_first() else { return };
    let piece = usize::from(piece).max(1);
    let (whole_status, whole) = decode(data, data.len().max(1), data.len().max(1));
    let (split_status, split) = decode(data, piece, 7);
    assert_eq!(whole_status, split_status);
    assert_eq!(whole, split);

    let mut conn = Conn::new(Peer { data, piece }).with_max_buffer(64);
    let mut body = Body::new(&mut conn, Framing::Chunked, u64::MAX);
    let mut read = Vec::new();
    let mut buf = [0u8; 13];
    let result = loop {
        match body.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => read.extend_from_slice(&buf[..n]),
            Err(error) => break Err(error),
        }
    };
    assert_eq!(read, whole[..read.len().min(whole.len())]);
    if whole_status == ChunkFeed::Complete {
        assert_eq!((result, read), (Ok(()), whole));
    }
});
