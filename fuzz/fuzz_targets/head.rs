#![no_main]

use std::io;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use paperust_net::http_core::{Conn, Framing, HeadError, Transport, head_end, parse_head};

// The head parser of the HTTP core: arbitrary bytes as a whole head, and as the start of a
// connection read in pieces whose size the first byte gives. Both must agree: a head the
// connection reads is the one `parse_head` gives for the same bytes.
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

fuzz_target!(|data: &[u8]| {
    let Some((&piece, data)) = data.split_first() else { return };
    if let Ok(head) = parse_head(data) {
        assert!(!head.method.is_empty() && !head.target.is_empty());
        if let Framing::Length(length) = head.framing {
            assert!(length > 0);
        }
        for (name, value) in head.headers() {
            assert!(!name.is_empty());
            assert!(!value.contains(&b'\n'));
        }
    }
    let _ = head_end(data, usize::from(piece));
    let mut conn = Conn::new(Peer { data, piece: usize::from(piece).max(1) });
    match conn.read_head() {
        Ok(head) => {
            let (method, target, framing) = (head.method.to_vec(), head.target.to_vec(), head.framing);
            let blank = data.iter().take_while(|byte| matches!(byte, b'\r' | b'\n')).count();
            let rest = &data[blank..];
            let end = head_end(rest, 0).expect("a head read has an end");
            let again = parse_head(&rest[..end]).expect("the same bytes parse");
            assert_eq!((again.method, again.target, again.framing), (&method[..], &target[..], framing));
        }
        Err(HeadError::Closed | HeadError::Failed | HeadError::TimedOut) => {}
        Err(error) => assert!(error.status().is_some()),
    }
});
