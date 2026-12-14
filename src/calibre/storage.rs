//! `calibre_storage.h`: the file operations the client needs, as a trait the firmware
//! implements over the SD card; and the checks of the book paths Calibre sends
//! (`calibre_validate_lpath`, `calibre_validate_size`).

use std::io;

use super::config::DeviceConfig;
use super::{MAX_BOOK_SIZE, MAX_PATH_LEN};

/// The extensions accepted when the device config lists none.
const DEFAULT_EXTENSIONS: [&[u8]; 5] = [b"epub", b"txt", b"md", b"xtc", b"xtch"];

/// The storage of the received books. Paths are full paths: the books folder, `/`, and a
/// relative path that passed [`validate_lpath`].
pub trait Storage {
    /// An open file (`calibre_file_t`).
    type File;

    /// `calibre_storage_mkdir_p`: creates every parent folder of the file `path`.
    fn mkdir_p(&mut self, path: &[u8]) -> io::Result<()>;
    /// `calibre_storage_open_write`: creates or truncates `path`.
    fn open_write(&mut self, path: &[u8]) -> io::Result<Self::File>;
    /// `calibre_storage_write`: the number of bytes written.
    fn write(&mut self, file: &mut Self::File, data: &[u8]) -> io::Result<usize>;
    /// `calibre_storage_close`.
    fn close(&mut self, file: Self::File);
    /// `calibre_storage_unlink`: removes `path`; a missing file is not an error.
    fn unlink(&mut self, path: &[u8]) -> io::Result<()>;
    /// `calibre_storage_exists`.
    fn exists(&mut self, path: &[u8]) -> bool;
    /// Ends the book at `path` after its data: `complete` when all of it arrived. The default
    /// is what C does: close, and remove the partial file (unchecked, as in C). A storage
    /// that writes elsewhere first puts the book in place here; an error fails the book.
    fn finish(&mut self, file: Self::File, path: &[u8], complete: bool) -> io::Result<()> {
        self.close(file);
        if !complete {
            let _ = self.unlink(path);
        }
        Ok(())
    }
}

/// The text after the last dot of `path`, without the dot.
fn extension(path: &[u8]) -> Option<&[u8]> {
    let dot = path.iter().rposition(|byte| *byte == b'.')?;
    path.get(dot + 1..)
}

/// `has_valid_book_extension` (protocol): the extension is one of the config's.
pub fn has_book_extension(path: &[u8], config: &DeviceConfig) -> bool {
    extension(path).is_some_and(|ext| config.extensions().iter().any(|known| ext.eq_ignore_ascii_case(known)))
}

/// `has_valid_extension` (common): the config's extensions, or the defaults when it has none.
fn has_valid_extension(path: &[u8], config: &DeviceConfig) -> bool {
    if !config.extensions().is_empty() {
        return has_book_extension(path, config);
    }
    extension(path).is_some_and(|ext| DEFAULT_EXTENSIONS.iter().any(|known| ext.eq_ignore_ascii_case(known)))
}

/// The containment part of [`validate_lpath`]: relative, and no `..` anywhere. With `/` as
/// the only separator the path cannot leave the books folder.
pub fn is_contained(lpath: &[u8]) -> bool {
    !lpath.is_empty() && lpath.first() != Some(&b'/') && !lpath.windows(2).any(|pair| pair == b"..")
}

/// `calibre_validate_lpath`: not empty, relative, no `..`, an accepted extension, and
/// shorter than [`MAX_PATH_LEN`]. `lpath` is read up to its first NUL, as in C.
pub fn validate_lpath(lpath: &[u8], config: &DeviceConfig) -> bool {
    let lpath = super::until_nul(lpath);
    is_contained(lpath) && has_valid_extension(lpath, config) && lpath.len() < MAX_PATH_LEN
}

/// `calibre_validate_size`.
pub fn validate_size(size: u64) -> bool {
    size > 0 && size <= MAX_BOOK_SIZE
}
