//! The device uuid Calibre knows the reader by (`device_store_uuid`), drawn once and kept on
//! the card, so that Calibre sees the same device in every session and keeps its record of
//! the books on it. The file is `calibre-device.txt` in the data folder:
//!
//! ```text
//! # Paperust Calibre device
//! version=1
//! uuid=0f1e2d3c-4b5a-4968-8776-655443322110
//! ```
//!
//! The file is hostile like anything on a card: it is read up to [`MAX_FILE_BYTES`], and one
//! without version 1 and a version 4 uuid in lowercase is drawn anew and written over.

use std::io::{self, Read};
use std::path::{Path, PathBuf};

use super::config::gen_uuid;

/// The file in the data folder.
pub const FILE: &str = "calibre-device.txt";
const VERSION: &str = "1";
const MAX_FILE_BYTES: u64 = 1024;

fn path(card: &Path) -> PathBuf {
    card.join(crate::server::DATA_DIR).join(FILE)
}

/// A version 4 uuid as [`gen_uuid`] writes it: lowercase hex in groups of 8-4-4-4-12, the
/// version digit 4 and a variant digit of 8 to b.
pub fn valid_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            14 => *byte == b'4',
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// The uuid of a file's text; `None` for anything but version 1 with one valid uuid.
pub fn parse(text: &str) -> Option<String> {
    let mut version = None;
    let mut uuid = None;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        match line.split_once('=') {
            Some(("version", value)) if version.is_none() => version = Some(value),
            Some(("uuid", value)) if uuid.is_none() => uuid = Some(value),
            _ => return None,
        }
    }
    uuid.filter(|uuid| version == Some(VERSION) && valid_uuid(uuid)).map(str::to_string)
}

fn read_file(path: &Path) -> Option<String> {
    let mut text = String::new();
    std::fs::File::open(path).ok()?.take(MAX_FILE_BYTES + 1).read_to_string(&mut text).ok()?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return None;
    }
    parse(&text)
}

fn write(card: &Path, uuid: &str) -> io::Result<()> {
    let path = path(card);
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    replace(&path, &format!("# Paperust Calibre device\nversion={VERSION}\nuuid={uuid}\n"))
}

/// Puts `text` in place of the file at `path` as `wifi.rs` saves: a temporary file, the old
/// file to `.bak`, the new one in place, then the backup goes. A failure leaves the old file
/// (or its backup, which loading falls back to) as it was.
fn replace(path: &Path, text: &str) -> io::Result<()> {
    let temporary = path.with_extension("txt.tmp");
    let backup = path.with_extension("txt.bak");
    let written = std::fs::File::create(&temporary).and_then(|mut file| {
        io::Write::write_all(&mut file, text.as_bytes())?;
        file.sync_all()
    });
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    // FAT cannot rename over an existing file: the old one steps aside first.
    let had_file = path.exists();
    if had_file {
        let _ = std::fs::remove_file(&backup);
        if let Err(error) = std::fs::rename(path, &backup) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
    }
    if let Err(error) = std::fs::rename(&temporary, path) {
        if had_file {
            let _ = std::fs::rename(&backup, path);
        }
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    let _ = std::fs::remove_file(&backup);
    Ok(())
}

/// The device uuid kept on the card at `card`: read, or drawn from `rng` and kept. If the
/// card cannot be written, the new uuid serves this session and another is drawn next time.
pub fn device_uuid(card: &Path, mut rng: impl FnMut() -> u32) -> String {
    let path = path(card);
    if let Some(uuid) = read_file(&path) {
        return uuid;
    }
    // A save cut short leaves the uuid in the backup: it is put back in place.
    let uuid = read_file(&path.with_extension("txt.bak")).unwrap_or_else(|| gen_uuid(&mut rng));
    // Not kept: the session goes on with it all the same.
    let _ = write(card, &uuid);
    uuid
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("paperust-calibre-uuid-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn the_uuid_is_drawn_once_and_kept() {
        let root = card("kept");
        let mut words = [1u32, 2, 3, 4, 5, 6, 7, 8].into_iter();
        let first = device_uuid(&root, || words.next().unwrap());
        assert!(valid_uuid(&first), "{first}");
        let again = device_uuid(&root, || panic!("drawn again"));
        assert_eq!(again, first);
        let text = std::fs::read_to_string(path(&root)).unwrap();
        assert_eq!(text, format!("# Paperust Calibre device\nversion=1\nuuid={first}\n"));
        assert!(!path(&root).with_extension("txt.tmp").exists());
        assert!(!path(&root).with_extension("txt.bak").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_damaged_file_is_drawn_anew() {
        let good = "0f1e2d3c-4b5a-4968-8776-655443322110";
        assert!(valid_uuid(good));
        assert_eq!(parse(&format!("version=1\nuuid={good}\n")), Some(good.to_string()));
        for bad in [
            format!("version=2\nuuid={good}\n"),
            format!("uuid={good}\n"),
            format!("version=1\nuuid={}\n", good.to_uppercase()),
            format!("version=1\nuuid={good}\nuuid={good}\n"),
            format!("version=1\nuuid={good}\nother=1\n"),
            "version=1\nuuid=0f1e2d3c-4b5a-3968-8776-655443322110\n".to_string(),
            "version=1\nuuid=0f1e2d3c-4b5a-4968-c776-655443322110\n".to_string(),
            "version=1\nuuid=0f1e2d3c-4b5a-4968-8776-65544332211\n".to_string(),
            "version=1\nuuid=0f1e2d3c\u{2d}4b5a-4968-8776-65544332211g\n".to_string(),
            "\u{0}\u{ff}".to_string(),
        ] {
            assert_eq!(parse(&bad), None, "{bad:?}");
        }
        let root = card("damaged");
        std::fs::create_dir_all(path(&root).parent().unwrap()).unwrap();
        std::fs::write(path(&root), "version=1\nuuid=nonsense\n").unwrap();
        let mut words = [9u32, 9, 9, 9].into_iter();
        let drawn = device_uuid(&root, || words.next().unwrap());
        assert!(valid_uuid(&drawn));
        assert_eq!(device_uuid(&root, || panic!("drawn again")), drawn, "written over");
        // A save cut short after the old file went to the backup: the backup is put back.
        std::fs::rename(path(&root), path(&root).with_extension("txt.bak")).unwrap();
        assert_eq!(device_uuid(&root, || panic!("drawn again")), drawn);
        assert!(path(&root).exists() && !path(&root).with_extension("txt.bak").exists());
        // A huge file is not read whole and is drawn anew.
        std::fs::write(path(&root), format!("version=1\nuuid={good}\n{}", "#".repeat(4096))).unwrap();
        let mut words = [7u32, 7, 7, 7].into_iter();
        assert_ne!(device_uuid(&root, || words.next().unwrap()), good);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
