//! The cases of `WebFileNameValidationTest.cpp`.

use paperust_net::names::{
    FileNameError, can_append_path_component, is_safe_web_path, is_valid_utf8, prepare_file_name, prepare_web_path,
    validate_file_name,
};

fn name(text: &[u8]) -> Result<(), FileNameError> {
    validate_file_name(text)
}

#[test]
fn file_names_are_validated() {
    for ok in ["Books", "Book 1.epub", "Книги", "Sách", "Tiếng Việt", "Δοκιμή", "หนังสือ", "كتاب"]
    {
        assert_eq!(name(ok.as_bytes()), Ok(()), "{ok}");
    }
    assert_eq!(name(b""), Err(FileNameError::Empty));
    for hidden in [&b"."[..], b"..", b".hidden"] {
        assert_eq!(name(hidden), Err(FileNameError::HiddenName));
    }
    for c in b"\"*/:<>?\\|".iter().copied().chain(0..0x20) {
        assert_eq!(name(&[b'a', c, b'b']), Err(FileNameError::InvalidCharacter), "byte {c}");
    }
    for bad in [&b"\xC0\xAF"[..], b"\xE2\x82", b"\xED\xA0\x80", b"\xF4\x90\x80\x80"] {
        assert_eq!(name(bad), Err(FileNameError::InvalidUtf8));
    }
    for cjk in ["中文", "かな", "カナ", "한글", "\u{20000}"] {
        assert_eq!(name(cjk.as_bytes()), Err(FileNameError::UnsupportedCjk), "{cjk}");
    }
    assert_eq!(name(&[b'a'; 255]), Ok(()));
    assert_eq!(name(&[b'a'; 256]), Err(FileNameError::TooLong));
    assert_eq!(name(format!("{}é", "a".repeat(253)).as_bytes()), Ok(()));
    assert_eq!(name(format!("{}é", "a".repeat(254)).as_bytes()), Err(FileNameError::TooLong));

    let decomposed = b"Sa\xCC\x81ch";
    assert!(is_valid_utf8(decomposed));
    assert_eq!(prepare_file_name(decomposed).as_deref(), Ok("Sách"));
    assert_eq!(FileNameError::UnsupportedCjk.message(), "CJK filenames are not supported");
}

#[test]
fn web_paths_are_validated() {
    for (path, expected) in [
        (&b"/Books/Novel.epub"[..], true),
        ("/Книги/Sách.epub".as_bytes(), true),
        (b"/", true),
        (b"Books/Novel.epub", false),
        (b"/.papyrix/wifi.bin", false),
        (b"/Books/.hidden/book.epub", false),
        (b"/Books/../wifi.bin", false),
        (b"/Books/./Novel.epub", false),
        (b"/Books\\Novel.epub", false),
        (b"/Books/\x01Novel.epub", false),
        (b"//", false),
        (b"/C:/Windows", false),
        (b"/Books//Novel.epub", false),
        (b"/sleep/", false),
    ] {
        assert_eq!(is_safe_web_path(path), expected, "{}", String::from_utf8_lossy(path));
    }
    assert!(!is_safe_web_path(format!("/{}", "a".repeat(1023)).as_bytes()));
    assert!(can_append_path_component(1018, false, 4));
    assert!(!can_append_path_component(1018, false, 5));
    assert!(can_append_path_component(1, true, 255));
    assert!(!can_append_path_component(2000, true, 0));

    assert_eq!(prepare_web_path("Books/").as_deref(), Some("/Books"));
    assert_eq!(prepare_web_path("/").as_deref(), Some("/"));
    assert_eq!(prepare_web_path(""), None);
    assert_eq!(prepare_web_path("/a/../b"), None);
}
