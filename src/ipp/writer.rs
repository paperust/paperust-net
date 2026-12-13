//! `IppWriter`: builds an IPP response message (RFC 8010 encoding) in a caller-owned buffer.
//! Every append checks the bounds and [`Writer::overflow`] reports truncation, so the caller
//! can fail the request instead of sending a corrupt message.
//!
//! An empty name (the C++ null pointer or `""`) appends an additional value to the previous
//! attribute, forming a 1setOf. Names and values are C strings: they end at the first NUL.

use super::proto;
use super::until_nul;

/// RFC 8010 lengths are signed shorts.
const MAX_LEN: usize = 0x7FFF;

/// `IppWriter`.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
    overflowed: bool,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0, overflowed: false }
    }

    /// `size`: bytes written.
    pub fn size(&self) -> usize {
        self.len
    }

    /// `overflow`: some append did not fit, or a length was out of range.
    pub fn overflow(&self) -> bool {
        self.overflowed
    }

    /// `data`: the bytes written so far.
    pub fn data(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }

    fn put_byte(&mut self, b: u8) {
        match self.buf.get_mut(self.len) {
            Some(slot) => {
                *slot = b;
                self.len += 1;
            }
            None => self.overflowed = true,
        }
    }

    fn put_u16(&mut self, v: u16) {
        let [hi, lo] = v.to_be_bytes();
        self.put_byte(hi);
        self.put_byte(lo);
    }

    fn put_u32(&mut self, v: u32) {
        let [a, b, c, d] = v.to_be_bytes();
        self.put_u16(u16::from_be_bytes([a, b]));
        self.put_u16(u16::from_be_bytes([c, d]));
    }

    fn put_bytes(&mut self, bytes: &[u8]) {
        match self.buf.get_mut(self.len..self.len + bytes.len()) {
            Some(target) => {
                target.copy_from_slice(bytes);
                self.len += bytes.len();
            }
            None => self.overflowed = true,
        }
    }

    /// Writes `bytes` with its 16-bit length; the caller has checked the length.
    fn put_string(&mut self, bytes: &[u8]) {
        // Callers reject lengths above MAX_LEN, so the length fits.
        self.put_u16(bytes.len() as u16);
        if !bytes.is_empty() {
            self.put_bytes(bytes);
        }
    }

    /// `putHeaderAndName`: value tag and name (empty: an additional value of a 1setOf).
    fn put_header_and_name(&mut self, vtag: u8, name: &[u8]) {
        // Validate before emitting: nothing partial enters the buffer.
        let name = until_nul(name);
        if name.len() > MAX_LEN {
            self.overflowed = true;
            return;
        }
        self.put_byte(vtag);
        self.put_string(name);
    }

    /// `begin`: the message header with the version, status and request id.
    pub fn begin(&mut self, ver_major: u8, ver_minor: u8, status_code: u16, request_id: u32) {
        self.put_byte(ver_major);
        self.put_byte(ver_minor);
        self.put_u16(status_code);
        self.put_u32(request_id);
    }

    /// `beginGroup`.
    pub fn begin_group(&mut self, delimiter_tag: u8) {
        self.put_byte(delimiter_tag);
    }

    /// `end`: the end-of-attributes tag.
    pub fn end(&mut self) {
        self.put_byte(proto::TAG_END_OF_ATTRS);
    }

    /// `addString`.
    pub fn add_string(&mut self, vtag: u8, name: &[u8], value: &[u8]) {
        // Validate both lengths before emitting: nothing partial enters the buffer.
        let (name, value) = (until_nul(name), until_nul(value));
        if name.len() > MAX_LEN || value.len() > MAX_LEN {
            self.overflowed = true;
            return;
        }
        self.put_header_and_name(vtag, name);
        self.put_string(value);
    }

    /// `addInteger`.
    pub fn add_integer(&mut self, name: &[u8], v: i32) {
        self.put_header_and_name(proto::VTAG_INTEGER, name);
        self.put_u16(4);
        self.put_u32(v as u32);
    }

    /// `addEnum`: `additional` ignores `name`.
    pub fn add_enum(&mut self, name: &[u8], v: i32, additional: bool) {
        self.put_header_and_name(proto::VTAG_ENUM, if additional { b"" } else { name });
        self.put_u16(4);
        self.put_u32(v as u32);
    }

    /// `addBoolean`.
    pub fn add_boolean(&mut self, name: &[u8], v: bool) {
        self.put_header_and_name(proto::VTAG_BOOLEAN, name);
        self.put_u16(1);
        self.put_byte(u8::from(v));
    }

    /// `addResolution`: 9 octets, cross-feed res i32, feed res i32, units i8 (RFC 8010
    /// Table 6).
    pub fn add_resolution(&mut self, name: &[u8], dpi: i32, additional: bool) {
        self.put_header_and_name(proto::VTAG_RESOLUTION, if additional { b"" } else { name });
        self.put_u16(9);
        self.put_u32(dpi as u32);
        self.put_u32(dpi as u32);
        self.put_byte(proto::RES_UNITS_DPI);
    }

    /// `addRange`.
    pub fn add_range(&mut self, name: &[u8], lo: i32, hi: i32) {
        self.put_header_and_name(proto::VTAG_RANGE_OF_INT, name);
        self.put_u16(8);
        self.put_u32(lo as u32);
        self.put_u32(hi as u32);
    }

    /// `beginCollection`: begCollection.
    pub fn begin_collection(&mut self, name: &[u8]) {
        self.put_header_and_name(proto::VTAG_BEG_COLLECTION, name);
        self.put_u16(0);
    }

    /// The memberAttrName entry: it carries the member's name as its VALUE (RFC 8010 3.1.6).
    /// False when the name is too long.
    fn put_member_name(&mut self, member_name: &[u8]) -> bool {
        let member_name = until_nul(member_name);
        if member_name.len() > MAX_LEN {
            self.overflowed = true;
            return false;
        }
        self.put_header_and_name(proto::VTAG_MEMBER_NAME, b"");
        self.put_string(member_name);
        true
    }

    /// `addMemberString`.
    pub fn add_member_string(&mut self, vtag: u8, member_name: &[u8], value: &[u8]) {
        // Validate both lengths before emitting the member entry.
        if until_nul(value).len() > MAX_LEN {
            self.overflowed = true;
            return;
        }
        if self.put_member_name(member_name) {
            self.add_string(vtag, b"", value);
        }
    }

    /// `addMemberInteger`.
    pub fn add_member_integer(&mut self, member_name: &[u8], v: i32) {
        if self.put_member_name(member_name) {
            self.add_integer(b"", v);
        }
    }

    /// `beginMemberCollection`: a member whose value is a collection.
    pub fn begin_member_collection(&mut self, member_name: &[u8]) {
        if self.put_member_name(member_name) {
            self.begin_collection(b"");
        }
    }

    /// `endCollection`.
    pub fn end_collection(&mut self) {
        self.put_header_and_name(proto::VTAG_END_COLLECTION, b"");
        self.put_u16(0);
    }
}
