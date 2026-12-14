//! The card as the network receivers write to it: paths from the card's root that pass
//! [`is_safe_web_path`], and files that arrive in a temporary file in the reader's data folder
//! (as `UploadState` of C++ does) and take their place only when complete.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::names::is_safe_web_path;
use crate::server::{DATA_DIR, image_cache_path};

/// Room left free on the card whatever a sender offers: the reader's own files still fit.
pub const FREE_RESERVE: u64 = 16 * 1024 * 1024;

/// Bytes free on the card, as the platform measures them; `None` when it cannot tell.
#[derive(Clone)]
pub struct FreeSpace(Arc<dyn Fn() -> Option<u64> + Send + Sync>);

impl FreeSpace {
    pub fn new(measure: impl Fn() -> Option<u64> + Send + Sync + 'static) -> Self {
        Self(Arc::new(measure))
    }

    pub fn get(&self) -> Option<u64> {
        (self.0)()
    }
}

impl std::fmt::Debug for FreeSpace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FreeSpace(..)")
    }
}

/// The card under its mount point: paths are absolute from the card's root, UTF-8 and
/// [`is_safe_web_path`]; anything else is refused with [`io::ErrorKind::InvalidInput`].
#[derive(Debug, Clone)]
pub struct Card {
    root: PathBuf,
    free: Option<FreeSpace>,
}

/// The names of temporary files and backups in the data folder: of web uploads, Calibre and
/// LocalSend.
const TEMPORARY_KINDS: [&str; 3] = ["upload", "calibre", "localsend"];
/// Entries of the data folder looked at by [`sweep`].
const MAX_SWEPT_ENTRIES: usize = 1024;

/// Removes what interrupted receives left in the data folder of the card mounted at `root`:
/// temporary files and backups of earlier copies (`.upload-*`, `.calibre-*`, `.localsend-*`
/// ending in `.tmp` or `.bak`). Called at start, before anything receives. A backup is left
/// only by a power loss between the two renames of a replacement; its book is lost with it.
/// The number of files removed.
pub fn sweep(root: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(root.join(DATA_DIR)) else { return 0 };
    let mut removed = 0;
    for entry in entries.take(MAX_SWEPT_ENTRIES).flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let ours = TEMPORARY_KINDS.iter().any(|kind| {
            name.strip_prefix('.')
                .and_then(|rest| rest.strip_prefix(kind))
                .is_some_and(|rest| rest.starts_with('-') && (rest.ends_with(".tmp") || rest.ends_with(".bak")))
        });
        if ours && entry.file_type().is_ok_and(|kind| kind.is_file()) && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Temporary files get distinct names within the process.
static NEXT_TEMPORARY: AtomicU32 = AtomicU32::new(0);

/// A file being received: a temporary file and the place it takes when complete. Dropped
/// without [`Incoming::commit`], it leaves the place as it was.
pub struct Incoming {
    file: Option<File>,
    temporary: PathBuf,
    target: PathBuf,
    /// The card's root and the card path of the target, for the image cache beside it.
    root: PathBuf,
    path: String,
}

impl Card {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into(), free: None }
    }

    /// The card, measuring its free space with `free`.
    pub fn with_free_space(mut self, free: Option<FreeSpace>) -> Self {
        self.free = free;
        self
    }

    /// Whether a file of `size` bytes leaves [`FREE_RESERVE`] free; true when the free space
    /// is not known.
    pub fn fits(&self, size: u64) -> bool {
        match self.free.as_ref().and_then(FreeSpace::get) {
            Some(free) => size <= free.saturating_sub(FREE_RESERVE),
            None => true,
        }
    }

    /// The file of the card path `path`.
    pub fn resolve(&self, path: &[u8]) -> io::Result<PathBuf> {
        let refused = || io::Error::from(io::ErrorKind::InvalidInput);
        let text = std::str::from_utf8(path).map_err(|_| refused())?;
        if text.len() <= 1 || !is_safe_web_path(path) {
            return Err(refused());
        }
        Ok(self.root.join(text.trim_start_matches('/')))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Starts receiving the file of the card path `path`, a temporary file named after
    /// `kind`: the folder of `path` must exist, and `path` must not be a folder.
    pub fn incoming(&self, path: &[u8], kind: &str) -> io::Result<Incoming> {
        let target = self.resolve(path)?;
        if target.exists() && !target.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let data_dir = self.root.join(DATA_DIR);
        std::fs::create_dir_all(&data_dir)?;
        // `resolve` accepted only UTF-8.
        let path = String::from_utf8_lossy(path).into_owned();
        // Sixteen names, as in C++.
        for _ in 0..16 {
            let id = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
            let temporary = data_dir.join(format!(".{kind}-{id:08x}.tmp"));
            match File::options().write(true).create_new(true).open(&temporary) {
                Ok(file) => {
                    let root = self.root.clone();
                    return Ok(Incoming { file: Some(file), temporary, target, root, path });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
}

impl Incoming {
    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self.file.as_mut() {
            Some(file) => file.write_all(data),
            None => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    /// The file is complete: written out (a failed sync fails it) and renamed over its place,
    /// an earlier copy kept aside until then (FAT does not rename over a file) and put back if
    /// that fails (`UploadState::finish`). On failure only the temporary file goes.
    pub fn commit(mut self) -> io::Result<()> {
        let Some(file) = self.file.take() else { return Err(io::ErrorKind::NotConnected.into()) };
        file.sync_all()?;
        drop(file);
        put_in_place(&self.temporary, &self.target)?;
        // A picture made of an earlier copy is stale, as after an upload over the web. The
        // cache is hidden, so it is no path `resolve` takes; it only differs from the checked
        // path in its last part.
        let cache = image_cache_path(&self.path);
        let _ = std::fs::remove_file(self.root.join(cache.trim_start_matches('/')));
        Ok(())
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        // Committed or not, the temporary file has no use any more.
        self.file = None;
        let _ = std::fs::remove_file(&self.temporary);
    }
}

/// Renames `temporary` to `target`, keeping an earlier `target` aside until it is done, under
/// a name no other file has (a rename would replace it on the host).
fn put_in_place(temporary: &Path, target: &Path) -> io::Result<()> {
    if !target.exists() {
        return std::fs::rename(temporary, target);
    }
    let stem = temporary.file_stem().and_then(|stem| stem.to_str()).unwrap_or(".backup");
    let backup = (0..16)
        .map(|_| temporary.with_file_name(format!("{stem}-{:08x}.bak", crate::random_word())))
        .find(|backup| !backup.exists())
        .ok_or(io::ErrorKind::AlreadyExists)?;
    std::fs::rename(target, &backup)?;
    if let Err(error) = std::fs::rename(temporary, target) {
        let _ = std::fs::rename(&backup, target);
        return Err(error);
    }
    let _ = std::fs::remove_file(&backup);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_paths_stay_on_the_card() {
        let card = Card::new("/sd");
        assert_eq!(card.resolve(b"/books/A/B.epub").unwrap(), PathBuf::from("/sd/books/A/B.epub"));
        assert_eq!(card.resolve(b"/B.epub").unwrap(), PathBuf::from("/sd/B.epub"));
        for hostile in [
            b"".as_slice(),
            b"/",
            b"books/x.epub",
            b"/books/../x.epub",
            b"/books/./x.epub",
            b"/books//x.epub",
            b"/.config/paperust/settings.txt",
            b"/books/a\\b.epub",
            b"/C:/x.epub",
            b"/books/\x01.epub",
            b"/books/\xff.epub",
        ] {
            assert!(card.resolve(hostile).is_err(), "{:?}", String::from_utf8_lossy(hostile));
        }
    }

    #[test]
    fn a_file_takes_its_place_only_when_committed() {
        let root = std::env::temp_dir().join(format!("paperust-card-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::write(root.join("a/x.txt"), "old").unwrap();
        std::fs::write(root.join("a/.x.txt.bmp"), "cache").unwrap();
        let card = Card::new(&root);
        let mut incoming = card.incoming(b"/a/x.txt", "test").unwrap();
        incoming.write_all(b"new").unwrap();
        drop(incoming);
        assert_eq!(std::fs::read(root.join("a/x.txt")).unwrap(), b"old");
        let mut incoming = card.incoming(b"/a/x.txt", "test").unwrap();
        incoming.write_all(b"new").unwrap();
        incoming.commit().unwrap();
        assert_eq!(std::fs::read(root.join("a/x.txt")).unwrap(), b"new");
        assert!(!root.join("a/.x.txt.bmp").exists());
        assert_eq!(std::fs::read_dir(root.join(DATA_DIR)).unwrap().count(), 0, "no temporary file is left");
        assert!(card.incoming(b"/a", "test").is_err(), "a folder is no file");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_stale_backup_is_kept_apart_and_swept_at_start() {
        let root = std::env::temp_dir().join(format!("paperust-card-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join(DATA_DIR);
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(root.join("x.txt"), "old").unwrap();
        // What an earlier run left, under every name the counter may give again.
        for id in 0..64u32 {
            std::fs::write(data.join(format!(".test-{id:08x}.bak")), "stale").unwrap();
        }
        let card = Card::new(&root);
        let mut incoming = card.incoming(b"/x.txt", "test").unwrap();
        incoming.write_all(b"new").unwrap();
        incoming.commit().unwrap();
        assert_eq!(std::fs::read(root.join("x.txt")).unwrap(), b"new");
        assert_eq!(std::fs::read(data.join(".test-00000000.bak")).unwrap(), b"stale", "not replaced");

        for name in [".upload-00000001.tmp", ".calibre-00000002.bak", ".localsend-0000000a-12345678.bak"] {
            std::fs::write(data.join(name), "left").unwrap();
        }
        std::fs::write(data.join("settings.txt"), "keep").unwrap();
        std::fs::write(data.join(".calibre.tmp"), "keep").unwrap();
        std::fs::create_dir_all(data.join(".upload-dir.tmp")).unwrap();
        assert_eq!(sweep(&root), 3);
        let mut left: Vec<String> =
            std::fs::read_dir(&data).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
        left.sort();
        assert_eq!(left.iter().filter(|name| name.starts_with(".test-")).count(), 64, "not ours");
        assert!(left.contains(&"settings.txt".to_string()) && left.contains(&".calibre.tmp".to_string()));
        assert!(left.contains(&".upload-dir.tmp".to_string()), "folders stay");
        assert_eq!(sweep(&std::env::temp_dir().join("paperust-no-such-card")), 0);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn free_space_keeps_a_reserve() {
        assert!(Card::new("/sd").fits(u64::MAX), "unknown: no limit");
        let card = Card::new("/sd").with_free_space(Some(FreeSpace::new(|| Some(FREE_RESERVE + 100))));
        assert!(card.fits(100));
        assert!(!card.fits(101));
        let full = Card::new("/sd").with_free_space(Some(FreeSpace::new(|| Some(10))));
        assert!(full.fits(0) && !full.fits(1));
    }
}
