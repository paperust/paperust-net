//! `calibre_device_config_t` and `calibre_book_meta_t`: what the device tells Calibre about
//! itself, and what Calibre tells the device about a book.

use super::{Error, MAX_DEVICE_NAME, MAX_EXT_LEN, MAX_EXTENSIONS, c_copy};

/// `device_store_uuid[37]`.
const UUID_CAP: usize = 37;
/// `manufacturer[32]` and `model[32]`.
const LABEL_CAP: usize = 32;

/// `calibre_gen_uuid`: a version 4 uuid text from four random words.
pub fn gen_uuid(rng: &mut impl FnMut() -> u32) -> String {
    let (r1, r2, r3, r4) = (rng(), rng(), rng(), rng());
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:04x}{:08x}",
        r1,
        (r2 >> 16) & 0xFFFF,
        r2 & 0x0FFF,
        ((r3 >> 16) & 0x3FFF) | 0x8000,
        r3 & 0xFFFF,
        r4
    )
}

/// `calibre_device_config_t`. The strings are cut to their C buffers on the way in, so
/// the replies built from them have the C lengths. They are device-controlled and go into
/// the replies unescaped, as in C.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceConfig {
    device_name: Vec<u8>,
    device_store_uuid: Vec<u8>,
    manufacturer: Vec<u8>,
    model: Vec<u8>,
    pub cache_uses_lpath: bool,
    pub can_use_send: bool,
    pub can_delete_books: bool,
    pub can_receive: bool,
    extensions: Vec<Vec<u8>>,
}

impl DeviceConfig {
    /// `calibre_device_config_init`: the defaults, with a uuid drawn from `rng`.
    pub fn new(mut rng: impl FnMut() -> u32) -> Self {
        Self {
            device_name: b"PapyriX Reader".to_vec(),
            device_store_uuid: c_copy(gen_uuid(&mut rng).as_bytes(), UUID_CAP),
            manufacturer: b"PapyriX".to_vec(),
            model: b"X4".to_vec(),
            cache_uses_lpath: true,
            can_use_send: true,
            can_delete_books: false,
            can_receive: true,
            extensions: Vec::new(),
        }
    }

    /// `calibre_device_config_add_ext`: [`Error::NoMem`] once [`MAX_EXTENSIONS`] are set.
    pub fn add_extension(&mut self, ext: &[u8]) -> Result<(), Error> {
        if self.extensions.len() >= MAX_EXTENSIONS {
            return Err(Error::NoMem);
        }
        self.extensions.push(c_copy(ext, MAX_EXT_LEN));
        Ok(())
    }

    pub fn set_device_name(&mut self, name: &[u8]) {
        self.device_name = c_copy(name, MAX_DEVICE_NAME);
    }

    pub fn set_device_store_uuid(&mut self, uuid: &[u8]) {
        self.device_store_uuid = c_copy(uuid, UUID_CAP);
    }

    pub fn set_manufacturer(&mut self, manufacturer: &[u8]) {
        self.manufacturer = c_copy(manufacturer, LABEL_CAP);
    }

    pub fn set_model(&mut self, model: &[u8]) {
        self.model = c_copy(model, LABEL_CAP);
    }

    pub fn device_name(&self) -> &[u8] {
        &self.device_name
    }

    pub fn device_store_uuid(&self) -> &[u8] {
        &self.device_store_uuid
    }

    pub fn manufacturer(&self) -> &[u8] {
        &self.manufacturer
    }

    pub fn model(&self) -> &[u8] {
        &self.model
    }

    pub fn extensions(&self) -> &[Vec<u8>] {
        &self.extensions
    }
}

/// `calibre_book_meta_t`: the fields the device reads from a SEND_BOOK request. The
/// strings are JSON-decoded and cut to their C buffers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BookMeta {
    pub calibre_id: u32,
    pub uuid: Vec<u8>,
    pub lpath: Vec<u8>,
    pub title: Vec<u8>,
    pub authors: Vec<u8>,
    pub size: u64,
}
