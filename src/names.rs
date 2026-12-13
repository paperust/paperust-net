//! Names and paths from the browser (`WebFileNameValidation.cpp`): a name is valid UTF-8,
//! visible, without reserved characters or CJK (the fonts have none), at most 255 bytes; a path
//! is absolute, without hidden or `.`/`..` components, backslashes or control bytes, at most
//! 1023 bytes.

/// Longest name, in bytes (`MAX_FILE_NAME_BYTES`).
pub const MAX_FILE_NAME_BYTES: usize = 255;
/// Longest path, in bytes (`MAX_FILE_PATH_BYTES`).
pub const MAX_FILE_PATH_BYTES: usize = 1023;

/// Why a name is refused (`FileNameError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileNameError {
    Empty,
    InvalidUtf8,
    InvalidCharacter,
    HiddenName,
    TooLong,
    UnsupportedCjk,
}

impl FileNameError {
    /// `fileNameErrorMessage`: the text the browser shows.
    pub fn message(self) -> &'static str {
        match self {
            Self::Empty => "Name cannot be empty",
            Self::InvalidUtf8 => "Invalid UTF-8 in name",
            Self::InvalidCharacter => "Invalid characters in name",
            Self::HiddenName => "Hidden names are not supported",
            Self::TooLong => "Name is too long",
            Self::UnsupportedCjk => "CJK filenames are not supported",
        }
    }
}

/// `isValidUtf8`: strict UTF-8, without overlong forms, surrogates or code points past
/// U+10FFFF.
pub fn is_valid_utf8(name: &[u8]) -> bool {
    std::str::from_utf8(name).is_ok()
}

/// `ScriptDetector::isCjkCodepoint`.
pub fn is_cjk(c: char) -> bool {
    matches!(u32::from(c),
        0x4E00..=0x9FFF | 0x3400..=0x4DBF | 0xF900..=0xFAFF | 0x3040..=0x309F | 0x30A0..=0x30FF
        | 0xAC00..=0xD7AF | 0x20000..=0x2A6DF | 0xFF00..=0xFFEF)
}

fn is_reserved(c: char) -> bool {
    u32::from(c) < 0x20 || matches!(c, '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|')
}

/// `validateFileName`, in the order of its checks.
pub fn validate_file_name(name: &[u8]) -> Result<(), FileNameError> {
    if name.is_empty() {
        return Err(FileNameError::Empty);
    }
    if name.len() > MAX_FILE_NAME_BYTES {
        return Err(FileNameError::TooLong);
    }
    let Ok(text) = std::str::from_utf8(name) else { return Err(FileNameError::InvalidUtf8) };
    if text.starts_with('.') {
        return Err(FileNameError::HiddenName);
    }
    for c in text.chars() {
        if is_reserved(c) {
            return Err(FileNameError::InvalidCharacter);
        }
        if is_cjk(c) {
            return Err(FileNameError::UnsupportedCjk);
        }
    }
    Ok(())
}

/// `prepareWebFileName`: a name from the browser in NFC (macOS sends decomposed letters),
/// then checked.
pub fn prepare_file_name(name: &[u8]) -> Result<String, FileNameError> {
    if name.is_empty() {
        return Err(FileNameError::Empty);
    }
    if !is_valid_utf8(name) {
        return Err(FileNameError::InvalidUtf8);
    }
    let mut normalized = name.to_vec();
    paperust_text::normalize_nfc(&mut normalized);
    validate_file_name(&normalized)?;
    String::from_utf8(normalized).map_err(|_| FileNameError::InvalidUtf8)
}

/// `isSafeWebPath`, also refusing empty components and `:` (no FAT name has one; on
/// Windows it would name a drive).
pub fn is_safe_web_path(path: &[u8]) -> bool {
    if path.is_empty() || path.len() > MAX_FILE_PATH_BYTES || path[0] != b'/' {
        return false;
    }
    if path.len() == 1 {
        return true;
    }
    // Empty components (`/a//b`, `/a//`) are refused too: a trailing one would hide the name
    // the hidden-name checks look at, and `//` would stand for the card itself.
    path[1..].split(|byte| *byte == b'/').all(|component| {
        !component.is_empty()
            && component[0] != b'.'
            && component.iter().all(|byte| *byte >= 0x20 && *byte != b'\\' && *byte != b':')
    })
}

/// `canAppendPathComponent`: whether `parent` and a name of `name_length` bytes, with a slash
/// between them if needed, fit [`MAX_FILE_PATH_BYTES`].
pub fn can_append_path_component(parent_length: usize, parent_ends_with_slash: bool, name_length: usize) -> bool {
    let Some(remaining) = MAX_FILE_PATH_BYTES.checked_sub(parent_length) else { return false };
    let separator = usize::from(!parent_ends_with_slash);
    separator <= remaining && name_length <= remaining - separator
}

/// `prepareWebPath`: a path from the browser, absolute and without a trailing slash, if it
/// is safe.
pub fn prepare_web_path(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let mut path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    if path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
    is_safe_web_path(path.as_bytes()).then_some(path)
}

/// `appendWebPathComponent`.
pub fn append_path_component(path: &str, name: &str) -> Option<String> {
    let ends_with_slash = path.ends_with('/');
    if !can_append_path_component(path.len(), ends_with_slash, name.len()) {
        return None;
    }
    Some(if ends_with_slash { format!("{path}{name}") } else { format!("{path}/{name}") })
}
