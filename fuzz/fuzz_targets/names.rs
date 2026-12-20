#![no_main]

use libfuzzer_sys::fuzz_target;
use paperust_net::names::{
    MAX_FILE_NAME_BYTES, MAX_FILE_PATH_BYTES, append_path_component, is_safe_web_path, prepare_file_name,
    prepare_web_path, validate_file_name,
};

// Names and paths from a browser or a sender: arbitrary bytes as a name and as a path. A name
// prepared is valid and prepares to itself; a path prepared is safe and prepares to itself, and
// a valid name appended to it, when it fits, makes a safe path again.
fuzz_target!(|data: &[u8]| {
    let at = data.iter().position(|byte| *byte == 0xFF).unwrap_or(data.len());
    let (name, path) = (&data[..at], data.get(at + 1..).unwrap_or_default());
    if validate_file_name(name).is_ok() {
        assert!(!name.is_empty() && name.len() <= MAX_FILE_NAME_BYTES);
    }
    let prepared = prepare_file_name(name);
    if let Ok(prepared) = &prepared {
        assert_eq!(validate_file_name(prepared.as_bytes()), Ok(()));
        assert_eq!(prepare_file_name(prepared.as_bytes()).as_ref(), Ok(prepared), "NFC is idempotent");
    }
    if is_safe_web_path(path) {
        assert!(path.len() <= MAX_FILE_PATH_BYTES && path.first() == Some(&b'/'));
    }
    let Ok(path) = std::str::from_utf8(path) else { return };
    let Some(path) = prepare_web_path(path) else { return };
    assert!(is_safe_web_path(path.as_bytes()));
    assert_eq!(prepare_web_path(&path).as_ref(), Some(&path));
    if let (Ok(name), Some(joined)) =
        (&prepared, prepared.as_ref().ok().and_then(|name| append_path_component(&path, name)))
    {
        assert!(joined.len() <= MAX_FILE_PATH_BYTES);
        assert!(joined.ends_with(name.as_str()));
        assert!(is_safe_web_path(joined.as_bytes()), "{joined:?}");
    }
});
