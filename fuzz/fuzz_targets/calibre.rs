#![no_main]

use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use paperust_net::calibre::config::{BookMeta, DeviceConfig};
use paperust_net::calibre::session::{Events, Session};
use paperust_net::calibre::storage::{Storage, is_contained};
use paperust_net::calibre::{MAX_BOOK_SIZE, MAX_PATH_LEN};
use paperust_net::http_core::Transport;

// A Calibre session over the wire: arbitrary bytes as what Calibre sends (length-prefixed JSON
// messages and book data), read in pieces whose size the first byte gives, into a card in memory.
// Every reply is a well-formed message, every file the session opens is closed or finished and
// lies in the books folder, no book grows past its declared length or the size limit, and every
// path Calibre asks to delete stays in the books folder.
struct Wire<'a> {
    data: &'a [u8],
    piece: usize,
    sent: Vec<u8>,
}

impl Transport for Wire<'_> {
    fn read_within(&mut self, buf: &mut [u8], _wait: Duration) -> io::Result<usize> {
        let n = self.data.len().min(buf.len()).min(self.piece);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }

    fn write_within(&mut self, data: &[u8], _wait: Duration) -> io::Result<()> {
        self.sent.extend_from_slice(data);
        Ok(())
    }
}

#[derive(Default)]
struct Card {
    files: BTreeMap<Vec<u8>, Vec<u8>>,
    open: usize,
    /// The size of every book finished whole.
    finished: Vec<u64>,
}

impl Storage for Card {
    type File = Vec<u8>;

    fn mkdir_p(&mut self, path: &[u8]) -> io::Result<()> {
        assert!(path.starts_with(b"/Calibre/"), "a folder outside the books: {path:?}");
        Ok(())
    }

    fn open_write(&mut self, path: &[u8]) -> io::Result<Vec<u8>> {
        let lpath = path.strip_prefix(b"/Calibre/").expect("a book in the books folder");
        assert!(is_contained(lpath) && lpath.len() < MAX_PATH_LEN, "{path:?}");
        self.files.insert(path.to_vec(), Vec::new());
        self.open += 1;
        Ok(path.to_vec())
    }

    fn write(&mut self, file: &mut Vec<u8>, data: &[u8]) -> io::Result<usize> {
        let content = self.files.get_mut(file.as_slice()).expect("an open file");
        content.extend_from_slice(data);
        assert!(content.len() as u64 <= MAX_BOOK_SIZE);
        Ok(data.len())
    }

    fn close(&mut self, _file: Vec<u8>) {
        self.open -= 1;
    }

    fn unlink(&mut self, path: &[u8]) -> io::Result<()> {
        self.files.remove(path);
        Ok(())
    }

    fn exists(&mut self, path: &[u8]) -> bool {
        self.files.contains_key(path)
    }

    fn finish(&mut self, file: Vec<u8>, path: &[u8], complete: bool) -> io::Result<()> {
        if complete {
            self.finished.push(self.files[path].len() as u64);
        } else {
            self.files.remove(path);
        }
        self.close(file);
        Ok(())
    }
}

#[derive(Default)]
struct Screen {
    books: Vec<u64>,
}

impl Events for Screen {
    fn on_book(&mut self, meta: &BookMeta, path: &[u8]) {
        assert!(path.starts_with(b"/Calibre/"));
        self.books.push(meta.size);
    }

    fn on_delete(&mut self, lpath: &[u8]) -> bool {
        assert!(is_contained(lpath), "a deletion outside the books: {lpath:?}");
        true
    }
}

/// The replies, `<len>[<op>, <payload>]` each.
fn check_replies(mut sent: &[u8]) {
    while !sent.is_empty() {
        let digits = sent.iter().take_while(|byte| byte.is_ascii_digit()).count();
        let len: usize = std::str::from_utf8(&sent[..digits]).unwrap().parse().expect("a length");
        let message = &sent[digits..digits + len];
        assert!(message.starts_with(b"[") && message.ends_with(b"]"), "{:?}", String::from_utf8_lossy(message));
        sent = &sent[digits + len..];
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&piece, data)) = data.split_first() else { return };
    let mut config = DeviceConfig::new(|| 7);
    for extension in ["epub", "txt", "md", "xtc", "xtch"] {
        config.add_extension(extension.as_bytes()).unwrap();
    }
    let wire = Wire { data, piece: usize::from(piece).max(1), sent: Vec::new() };
    let mut now = 0u32;
    let clock = move || {
        now = now.wrapping_add(1);
        now
    };
    let mut session = Session::new(config, wire, Card::default(), Screen::default(), clock);
    if piece & 1 == 1 {
        session.set_password(b"secret");
    }
    // Every message takes at least two bytes.
    for _ in 0..=data.len() / 2 {
        if session.process(50).is_err() {
            break;
        }
    }
    session.disconnect();
    assert_eq!(session.storage().open, 0, "every file is closed");
    assert_eq!(session.events().books, session.storage().finished, "a book told arrived whole");
    check_replies(&session.transport().sent);
});
