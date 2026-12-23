//! The card as the network receivers write to it: paths from the card's root that pass
//! [`is_safe_web_path`], and files that arrive in a temporary file in the reader's data folder
//! (as `UploadState` of C++ does) and take their place only when complete.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::names::{is_safe_web_path, is_valid_utf8};

/// The folder of the reader's own files, relative to the card (`PAPYRIX_DIR`): temporary files
/// of a receive and the notes of [`sweep`] live there.
pub const DATA_DIR: &str = ".config/paperust";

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

/// The names of temporary files and backups in the data folder: of web uploads, Calibre,
/// LocalSend, printouts and catalogs.
const TEMPORARY_KINDS: [&str; 5] = ["upload", "calibre", "localsend", "ipp", "opds"];
/// Entries of the data folder looked at by [`sweep`].
const MAX_SWEPT_ENTRIES: usize = 1024;

/// The ending of the note beside a backup that names the backup's place.
const PLACE_NOTE: &str = ".path";
/// The longest note read.
const MAX_NOTE: u64 = 1024;

/// What [`sweep`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Swept {
    /// Temporary files, backups whose place has the new file, and stray notes removed.
    pub removed: usize,
    /// Backups put back in their empty place.
    pub restored: usize,
}

/// The note beside `backup`: `<backup>.path`.
fn place_note(backup: &Path) -> PathBuf {
    let mut name = backup.file_name().unwrap_or_default().to_os_string();
    name.push(PLACE_NOTE);
    backup.with_file_name(name)
}

/// Before `target` is moved aside to `backup`, writes down where it goes back, as a card path
/// from `root`, so that [`sweep`] can put it back after a power loss between the two renames
/// of a replacement. A target outside `root` or not UTF-8 is refused.
pub fn note_place(root: &Path, backup: &Path, target: &Path) -> io::Result<()> {
    let refused = || io::Error::from(io::ErrorKind::InvalidInput);
    let relative = target.strip_prefix(root).map_err(|_| refused())?;
    let relative = relative.to_str().ok_or_else(refused)?;
    let mut note = File::create(place_note(backup))?;
    note.write_all(format!("/{}", relative.replace('\\', "/")).as_bytes())?;
    note.sync_all()
}

/// The place a note names: a card path [`Card::resolve`] takes, or a place inside the data
/// folder (which `resolve` refuses as hidden) whose path from there is as safe: the reader's own
/// files that a replacement may target, such as the fonts the web server takes. Only the
/// reader writes notes, and only into the data folder.
fn noted_place(card: &Card, note: &[u8]) -> Option<PathBuf> {
    if let Ok(place) = card.resolve(note) {
        return Some(place);
    }
    let inside = note.strip_prefix(b"/")?.strip_prefix(DATA_DIR.as_bytes())?;
    (inside.len() > 1 && is_safe_web_path(inside) && is_valid_utf8(inside))
        .then(|| card.root().join(DATA_DIR).join(String::from_utf8_lossy(&inside[1..]).as_ref()))
}

/// The backup is gone or not needed any more: its note goes too.
pub fn forget_place(backup: &Path) {
    let _ = std::fs::remove_file(place_note(backup));
}

/// `hiddenImageCachePath`: `/dir/photo.jpg` → `/dir/.photo.jpg.bmp`, long names bounded with
/// an FNV-1a hash.
pub fn image_cache_path(image: &str) -> String {
    let (prefix, base) = match image.rfind('/') {
        Some(slash) => (format!("{}/.", &image[..slash]), &image[slash + 1..]),
        None => (".".to_string(), image),
    };
    let mut base = base.as_bytes().to_vec();
    if base.len() + 5 > 250 {
        let dot = base.iter().rposition(|byte| *byte == b'.');
        let extension = match dot {
            Some(dot) if base.len() - dot <= 5 => base[dot..].to_vec(),
            _ => Vec::new(),
        };
        let hash = base.iter().fold(2_166_136_261u32, |hash, byte| (hash ^ u32::from(*byte)).wrapping_mul(16_777_619));
        let mut stem = 250 - 5 - extension.len() - 9;
        while stem > 0 && base.get(stem).is_some_and(|byte| byte & 0xC0 == 0x80) {
            stem -= 1;
        }
        base.truncate(stem);
        base.extend_from_slice(format!("~{hash:08x}").as_bytes());
        base.extend_from_slice(&extension);
    }
    format!("{prefix}{}.bmp", String::from_utf8_lossy(&base))
}

/// Whether `name` is a file of an interrupted receive ending in `ending`.
fn left_over(name: &str, ending: &str) -> bool {
    TEMPORARY_KINDS.iter().any(|kind| {
        name.strip_prefix('.')
            .and_then(|rest| rest.strip_prefix(kind))
            .is_some_and(|rest| rest.starts_with('-') && rest.ends_with(ending))
    })
}

/// Clears what interrupted receives left in the data folder of the card mounted at `root`
/// (`.upload-*`, `.calibre-*`, `.localsend-*`, `.ipp-*`), at start before anything receives:
/// temporary files go; a backup of an earlier copy, left by a power loss between the two
/// renames of a replacement, goes back to its place if the place is empty and goes if the
/// new copy took it or its folder is gone. A backup without a readable note of a safe place is
/// left as it is.
pub fn sweep(root: &Path) -> Swept {
    let mut swept = Swept::default();
    let data_dir = root.join(DATA_DIR);
    let Ok(entries) = std::fs::read_dir(&data_dir) else { return swept };
    let mut names: Vec<String> = entries
        .take(MAX_SWEPT_ENTRIES)
        .flatten()
        // Not `DirEntry::file_type`, which `std` for ESP-IDF does not know on FAT.
        .filter(|entry| entry.metadata().is_ok_and(|meta| meta.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    // Backups before their notes.
    names.sort_by_key(|name| name.ends_with(PLACE_NOTE));
    let card = Card::new(root);
    for name in names {
        let file = data_dir.join(&name);
        if left_over(&name, ".tmp") {
            swept.removed += usize::from(std::fs::remove_file(&file).is_ok());
        } else if left_over(&name, ".bak") {
            let mut note = Vec::new();
            let read =
                File::open(place_note(&file)).and_then(|note_file| note_file.take(MAX_NOTE).read_to_end(&mut note));
            let Some(place) = read.ok().and_then(|_| noted_place(&card, &note)) else { continue };
            // The new file took the place, or the folder of the place is gone (the user removed
            // it): the backup is not wanted any more, and is not tried again at every start.
            if place.exists() || !place.parent().is_some_and(Path::is_dir) {
                swept.removed += usize::from(std::fs::remove_file(&file).is_ok());
            } else if std::fs::rename(&file, &place).is_ok() {
                swept.restored += 1;
            } else {
                continue;
            }
            forget_place(&file);
        } else if let Some(backup) = name.strip_suffix(PLACE_NOTE).filter(|backup| left_over(backup, ".bak")) {
            // A note whose backup is gone: the replacement finished or never moved anything.
            if !data_dir.join(backup).exists() {
                swept.removed += usize::from(std::fs::remove_file(&file).is_ok());
            }
        }
    }
    swept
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
        let target = self.target(path)?;
        let (file, temporary) = self.temporary(kind)?;
        // `resolve` accepted only UTF-8.
        let path = String::from_utf8_lossy(path).into_owned();
        Ok(Incoming { file: Some(file), temporary, target, root: self.root.clone(), path })
    }

    /// Writes `data` whole to a new temporary file named after `kind`, synced and closed, to
    /// take its place later ([`Staged::place`]).
    pub fn stage(&self, data: &[u8], kind: &str) -> io::Result<Staged> {
        let (mut file, temporary) = self.temporary(kind)?;
        // From here on, an error removes the temporary file with `staged`.
        let staged = Staged { temporary };
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        Ok(staged)
    }

    /// A new temporary file named after `kind`, open for writing, and what removes it.
    pub(crate) fn temporary_file(&self, kind: &str) -> io::Result<(Staged, File)> {
        let (file, temporary) = self.temporary(kind)?;
        Ok((Staged { temporary }, file))
    }

    /// The file of the card path `path` as the target of a receive: not a folder.
    fn target(&self, path: &[u8]) -> io::Result<PathBuf> {
        let target = self.resolve(path)?;
        if target.exists() && !target.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(target)
    }

    /// A new temporary file in the data folder, named after `kind`.
    fn temporary(&self, kind: &str) -> io::Result<(File, PathBuf)> {
        let data_dir = self.root.join(DATA_DIR);
        std::fs::create_dir_all(&data_dir)?;
        // Sixteen names, as in C++.
        for _ in 0..16 {
            let id = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
            let temporary = data_dir.join(format!(".{kind}-{id:08x}.tmp"));
            match File::options().write(true).create_new(true).open(&temporary) {
                Ok(file) => return Ok((file, temporary)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
}

/// Removes the picture the image cache made of an earlier copy of the card path `path`: it is
/// stale, as after an upload over the web. The cache is hidden, so it is no path `resolve`
/// takes; it only differs from the checked path in its last part.
fn forget_cached_picture(root: &Path, path: &str) {
    let cache = image_cache_path(path);
    let _ = std::fs::remove_file(root.join(cache.trim_start_matches('/')));
}

/// A file written whole and closed in the data folder, waiting for its place. Unlike an
/// [`Incoming`] it holds no open file, so many can wait at once (the device's FAT opens only a
/// few files at a time). Dropped without [`Staged::place`], it is removed.
#[derive(Debug)]
pub struct Staged {
    temporary: PathBuf,
}

impl Staged {
    pub(crate) fn path(&self) -> &Path {
        &self.temporary
    }

    /// Takes the place of the card path `path` as [`Incoming::commit`] does; `path` must not
    /// be a folder. On failure the temporary file stays with `self`.
    pub fn place(&self, card: &Card, path: &[u8]) -> io::Result<()> {
        let target = card.target(path)?;
        put_in_place(card.root(), &self.temporary, &target)?;
        forget_cached_picture(card.root(), &String::from_utf8_lossy(path));
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Placed or not, the temporary file has no use any more.
        let _ = std::fs::remove_file(&self.temporary);
    }
}

impl Incoming {
    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self.file.as_mut() {
            Some(file) => file.write_all(data),
            None => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    /// Takes the place `path` of `card` instead of the one it was started for.
    pub(crate) fn redirect(&mut self, card: &Card, path: &str) -> io::Result<()> {
        self.target = card.target(path.as_bytes())?;
        self.path = path.to_string();
        Ok(())
    }

    /// The file is complete: written out (a failed sync fails it) and renamed over its place,
    /// an earlier copy kept aside until then (FAT does not rename over a file) and put back if
    /// that fails (`UploadState::finish`). On failure only the temporary file goes.
    pub fn commit(mut self) -> io::Result<()> {
        let Some(file) = self.file.take() else { return Err(io::ErrorKind::NotConnected.into()) };
        file.sync_all()?;
        drop(file);
        put_in_place(&self.root, &self.temporary, &self.target)?;
        forget_cached_picture(&self.root, &self.path);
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
fn put_in_place(root: &Path, temporary: &Path, target: &Path) -> io::Result<()> {
    if !target.exists() {
        return std::fs::rename(temporary, target);
    }
    let stem = temporary.file_stem().and_then(|stem| stem.to_str()).unwrap_or(".backup");
    let backup = (0..16)
        .map(|_| temporary.with_file_name(format!("{stem}-{:08x}.bak", crate::random_word())))
        .find(|backup| !backup.exists())
        .ok_or(io::ErrorKind::AlreadyExists)?;
    // A note that cannot be written (a nearly full card) does not stop the replacement: it
    // goes on as before notes, and only a power loss in between would lose the old copy.
    if note_place(root, &backup, target).is_err() {
        forget_place(&backup);
    }
    if let Err(error) = std::fs::rename(target, &backup) {
        forget_place(&backup);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(temporary, target) {
        if std::fs::rename(&backup, target).is_ok() {
            forget_place(&backup);
        }
        return Err(error);
    }
    let _ = std::fs::remove_file(&backup);
    forget_place(&backup);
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

    /// A file of the data folder that a replacement may target, as a reader's web upload does.
    const LOCALE: &str = "/.config/paperust/locale.txt";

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

        assert_eq!(std::fs::read_dir(&data).unwrap().count(), 64, "no backup or note of ours is left");

        std::fs::write(data.join(".upload-00000001.tmp"), "left").unwrap();
        std::fs::write(data.join("settings.txt"), "keep").unwrap();
        std::fs::write(data.join(".calibre.tmp"), "keep").unwrap();
        std::fs::create_dir_all(data.join(".upload-dir.tmp")).unwrap();
        // Power lost after the old copy went aside: it goes back to its empty place.
        std::fs::create_dir_all(root.join("books")).unwrap();
        std::fs::write(data.join(".calibre-00000002-0000aaaa.bak"), "old book").unwrap();
        std::fs::write(data.join(".calibre-00000002-0000aaaa.bak.path"), "/books/a.epub").unwrap();
        // Power lost after the new copy took the place: the old one goes.
        std::fs::write(root.join("x.txt"), "newest").unwrap();
        std::fs::write(data.join(".localsend-0000000a-12345678.bak"), "old").unwrap();
        std::fs::write(data.join(".localsend-0000000a-12345678.bak.path"), "/x.txt").unwrap();
        // Power lost before anything moved: a stray note.
        std::fs::write(data.join(".upload-00000003.bak.path"), "/x.txt").unwrap();
        // Files of the data folder, which `resolve` refuses: restored.
        std::fs::write(data.join(".upload-00000006.bak"), "old locale").unwrap();
        std::fs::write(data.join(".upload-00000006.bak.path"), LOCALE).unwrap();
        std::fs::create_dir_all(data.join("fonts/Serif")).unwrap();
        std::fs::write(data.join(".upload-00000008.bak"), "old font").unwrap();
        std::fs::write(data.join(".upload-00000008.bak.path"), "/.config/paperust/fonts/Serif/regular.epdfont")
            .unwrap();
        // No note, or a note of a place off limits: left alone.
        std::fs::write(data.join(".upload-00000004.bak"), "unknown").unwrap();
        for (id, hostile) in [
            (5, "/../../etc/passwd"),
            (9, "/.config/paperust/../../etc/passwd"),
            (10, "/.config/paperust/.upload-00000004.bak"),
            (11, "/.config/paperust"),
            (12, "/.config/paperust/"),
            (13, "/.config/paperustx/a.txt"),
        ] {
            std::fs::write(data.join(format!(".upload-{id:08x}.bak")), "hostile").unwrap();
            std::fs::write(data.join(format!(".upload-{id:08x}.bak.path")), hostile).unwrap();
        }

        assert_eq!(sweep(&root), Swept { removed: 3, restored: 3 });
        assert_eq!(std::fs::read(data.join("locale.txt")).unwrap(), b"old locale");
        assert_eq!(std::fs::read(data.join("fonts/Serif/regular.epdfont")).unwrap(), b"old font");
        assert_eq!(std::fs::read(root.join("books/a.epub")).unwrap(), b"old book");
        assert_eq!(std::fs::read(root.join("x.txt")).unwrap(), b"newest");
        let mut left: Vec<String> =
            std::fs::read_dir(&data).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
        left.retain(|name| !name.starts_with(".test-"));
        left.sort();
        assert_eq!(
            left,
            [
                ".calibre.tmp",
                ".upload-00000004.bak",
                ".upload-00000005.bak",
                ".upload-00000005.bak.path",
                ".upload-00000009.bak",
                ".upload-00000009.bak.path",
                ".upload-0000000a.bak",
                ".upload-0000000a.bak.path",
                ".upload-0000000b.bak",
                ".upload-0000000b.bak.path",
                ".upload-0000000c.bak",
                ".upload-0000000c.bak.path",
                ".upload-0000000d.bak",
                ".upload-0000000d.bak.path",
                ".upload-dir.tmp",
                "fonts",
                "locale.txt",
                "settings.txt"
            ]
        );
        // A locale backup whose place has the new file: removed with its note.
        std::fs::write(data.join(".upload-00000007.bak"), "older locale").unwrap();
        std::fs::write(data.join(".upload-00000007.bak.path"), LOCALE).unwrap();
        assert_eq!(sweep(&root), Swept { removed: 1, restored: 0 });
        assert_eq!(std::fs::read(data.join("locale.txt")).unwrap(), b"old locale");
        assert!(!data.join(".upload-00000007.bak.path").exists());
        // A backup whose folder is gone (a font family deleted since): removed with its note.
        std::fs::write(data.join(".upload-0000000e.bak"), "orphan").unwrap();
        std::fs::write(data.join(".upload-0000000e.bak.path"), "/.config/paperust/fonts/Gone/regular.epdfont").unwrap();
        std::fs::write(data.join(".calibre-0000000f-0000bbbb.bak"), "orphan book").unwrap();
        std::fs::write(data.join(".calibre-0000000f-0000bbbb.bak.path"), "/gone/a.epub").unwrap();
        assert_eq!(sweep(&root), Swept { removed: 2, restored: 0 });
        for name in [".upload-0000000e.bak", ".calibre-0000000f-0000bbbb.bak"] {
            assert!(!data.join(name).exists() && !data.join(format!("{name}.path")).exists(), "{name}");
        }
        assert!(!data.join("fonts/Gone").exists() && !root.join("gone").exists(), "no folder is made");
        assert_eq!(sweep(&std::env::temp_dir().join("paperust-no-such-card")), Swept::default());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_note_that_cannot_be_written_does_not_stop_a_replacement() {
        let root = std::env::temp_dir().join(format!("paperust-card-no-note-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (temporary, target) = (root.join(".test-1.tmp"), root.join("x.txt"));
        std::fs::write(&temporary, "new").unwrap();
        std::fs::write(&target, "old").unwrap();
        // A target outside the given root cannot be noted.
        put_in_place(Path::new("/elsewhere"), &temporary, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1, "no backup or note left");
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
