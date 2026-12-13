//! `IppParser`: the IPP request header and its attribute groups, read from the body stream.
//! Parsing stops after the end-of-attributes tag; the document data stays in the body reader
//! for the raster decoder. The parser extracts the few attributes the printer acts on and
//! validates and skips all others.

use super::proto;
use super::transport::{BodyReader, Transport};

/// `IppRequest::documentFormat` buffer size.
pub const DOCUMENT_FORMAT_CAP: usize = 48;
/// `IppRequest::whichJobs` buffer size.
pub const WHICH_JOBS_CAP: usize = 16;
/// `IppRequest::jobUri` buffer size.
pub const JOB_URI_CAP: usize = 112;
/// `IppRequest::jobName` buffer size.
pub const JOB_NAME_CAP: usize = 64;
/// The current attribute name buffer (`curName`); longer names are validated and cut.
const NAME_CAP: usize = 48;

/// `IppRequest`: the request header and the attributes the printer acts on. An empty string
/// field means the attribute was omitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub ver_major: u8,
    pub ver_minor: u8,
    pub operation_id: u16,
    pub request_id: u32,
    pub document_format: Vec<u8>,
    pub which_jobs: Vec<u8>,
    pub job_uri: Vec<u8>,
    pub attribute_fidelity: bool,
    /// -1 when omitted.
    pub copies: i32,
    pub job_name: Vec<u8>,
    /// -1 when omitted.
    pub job_id: i32,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            ver_major: 1,
            ver_minor: 1,
            operation_id: 0,
            request_id: 0,
            document_format: Vec::new(),
            which_jobs: Vec::new(),
            job_uri: Vec::new(),
            attribute_fidelity: false,
            copies: -1,
            job_name: Vec::new(),
            job_id: -1,
        }
    }
}

fn read_u16<T: Transport>(body: &mut BodyReader<'_, T>) -> Option<u16> {
    let mut b = [0u8; 2];
    body.read_exact(&mut b).then(|| u16::from_be_bytes(b))
}

fn read_u32<T: Transport>(body: &mut BodyReader<'_, T>) -> Option<u32> {
    let mut b = [0u8; 4];
    body.read_exact(&mut b).then(|| u32::from_be_bytes(b))
}

/// Reads `len` bytes into a fresh buffer.
fn read_vec<T: Transport>(body: &mut BodyReader<'_, T>, len: usize) -> Option<Vec<u8>> {
    let mut value = vec![0u8; len];
    body.read_exact(&mut value).then_some(value)
}

fn skip_bytes<T: Transport>(body: &mut BodyReader<'_, T>, mut len: usize) -> bool {
    let mut scratch = [0u8; 64];
    while len > 0 {
        let chunk = len.min(scratch.len());
        if !body.read_exact(&mut scratch[..chunk]) {
            return false;
        }
        len -= chunk;
    }
    true
}

/// RFC 8010 name grammar after the first byte: LALPHA / DIGIT / "-" / "_" / ".".
fn is_name_tail(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.' || c == b'-'
}

/// Printable US-ASCII, as mimeMediaType, keyword and uri values must be here.
fn is_printable(bytes: &[u8]) -> bool {
    bytes.iter().all(|c| (0x20..=0x7E).contains(c))
}

/// Reads the name of an attribute into `name`, cut to `NAME_CAP - 1` bytes; every declared
/// byte must follow the RFC 8010 grammar. A NUL inside a name would alias an attribute.
fn read_name<T: Transport>(body: &mut BodyReader<'_, T>, name_len: usize, name: &mut Vec<u8>) -> bool {
    let keep = name_len.min(NAME_CAP - 1);
    name.clear();
    name.resize(keep, 0);
    if !body.read_exact(name) {
        return false;
    }
    for (i, c) in name.iter().enumerate() {
        let ok = if i == 0 { c.is_ascii_lowercase() } else { is_name_tail(*c) };
        if !ok {
            return false;
        }
    }
    // The name exceeds the buffer: check the skipped bytes too, so the aliasing rule holds
    // for every declared byte.
    let mut left = name_len - keep;
    let mut scratch = [0u8; 64];
    while left > 0 {
        let chunk = left.min(scratch.len());
        let Some(part) = scratch.get_mut(..chunk) else { return false };
        if !body.read_exact(part) || !part.iter().all(|c| is_name_tail(*c)) {
            return false;
        }
        left -= chunk;
    }
    true
}

/// `IppParser::parse`: false for a malformed stream or a transport error. On success `out`
/// holds the request and `body` points at the document data. As in C++, a failed parse can
/// leave `out` partly filled.
pub fn parse<T: Transport>(body: &mut BodyReader<'_, T>, out: &mut Request) -> bool {
    let mut hdr = [0u8; 8];
    if !body.read_exact(&mut hdr) {
        return false;
    }
    let [ver_major, ver_minor, op_hi, op_lo, id0, id1, id2, id3] = hdr;
    out.ver_major = ver_major;
    out.ver_minor = ver_minor;
    out.operation_id = u16::from_be_bytes([op_hi, op_lo]);
    out.request_id = u32::from_be_bytes([id0, id1, id2, id3]);

    // Attribute groups: delimiter tags 0x00-0x0F, value tags 0x10+. The current attribute
    // name identifies the few we care about; additional values (empty name) belong to the
    // previous attribute.
    let mut cur_name: Vec<u8> = Vec::with_capacity(NAME_CAP);
    let mut in_group = false;
    let mut saw_charset = false;
    let mut saw_language = false;

    loop {
        let mut tag = [0u8; 1];
        if !body.read_exact(&mut tag) {
            return false;
        }
        let [tag] = tag;
        if tag == proto::TAG_END_OF_ATTRS {
            // RFC 8011: charset and natural language open every request.
            if !saw_charset || !saw_language {
                return false;
            }
            break;
        }
        // RFC 8010 reserves delimiter 0x00.
        if tag == 0 {
            return false;
        }
        if tag <= 0x0F {
            // RFC 8010: the operation-attributes group comes first.
            if !in_group && tag != proto::TAG_OPERATION_ATTRS {
                return false;
            }
            // RFC 8011: charset and natural language open the request inside that group. No
            // group switch may interrupt the mandatory prefix.
            if in_group && (!saw_charset || !saw_language) {
                return false;
            }
            in_group = true;
            // Additional values belong to the same group only.
            cur_name.clear();
            continue;
        }
        // A value outside any group.
        if !in_group {
            return false;
        }

        // attribute-with-one-value: name-length name value-length value
        let Some(name_len) = read_u16(body) else { return false };
        if name_len > 0 {
            if !read_name(body, usize::from(name_len), &mut cur_name) {
                return false;
            }
        } else if cur_name.is_empty() {
            // An additional value must follow a named attribute within its group.
            return false;
        }

        let Some(val_len) = read_u16(body) else { return false };
        let name = cur_name.as_slice();
        if !saw_charset && name != b"attributes-charset" {
            return false;
        }
        if saw_charset && !saw_language && name != b"attributes-natural-language" {
            return false;
        }
        let ok = match name {
            b"attributes-charset" => {
                // We advertise utf-8 only.
                let ok = tag == proto::VTAG_CHARSET
                    && val_len == 5
                    && read_vec(body, 5).is_some_and(|charset| charset.eq_ignore_ascii_case(b"utf-8"));
                saw_charset |= ok;
                ok
            }
            b"attributes-natural-language" => {
                // RFC 8010 naturalLanguage: nonempty lowercase ASCII, at most 63 bytes.
                let ok = tag == proto::VTAG_NATURAL_LANG
                    && (1..=63).contains(&val_len)
                    && read_vec(body, usize::from(val_len))
                        .is_some_and(|lang| lang.iter().all(|c| c.is_ascii_lowercase() || *c == b'-'));
                saw_language |= ok;
                ok
            }
            b"document-format" => {
                // A supplied format must carry the MIME type tag, be storable, and be
                // printable. Anything else must not fall back to the omitted default.
                tag == proto::VTAG_MIME_TYPE
                    && store(body, val_len, DOCUMENT_FORMAT_CAP, &mut out.document_format, is_printable)
            }
            b"job-name" => parse_job_name(body, tag, val_len, &mut out.job_name),
            b"which-jobs" => {
                // An unstorable value must not alias the omitted default.
                tag == proto::VTAG_KEYWORD && store(body, val_len, WHICH_JOBS_CAP, &mut out.which_jobs, is_printable)
            }
            b"ipp-attribute-fidelity" => {
                let mut v = [0u8; 1];
                // RFC 8010 boolean octets are 0x00 or 0x01.
                let ok = tag == proto::VTAG_BOOLEAN && val_len == 1 && body.read_exact(&mut v) && v[0] <= 1;
                if ok {
                    out.attribute_fidelity = v[0] != 0;
                }
                ok
            }
            b"copies" => {
                // copies is integer(1:MAX); -1 stays the omitted sentinel.
                match read_positive_integer(body, tag, val_len) {
                    Some(v) => {
                        out.copies = v;
                        true
                    }
                    None => false,
                }
            }
            b"job-uri" => {
                // An unstorable or unprintable uri must not alias the omitted case.
                tag == proto::VTAG_URI && store(body, val_len, JOB_URI_CAP, &mut out.job_uri, is_printable)
            }
            b"job-id" => {
                // job-id is integer(1:MAX).
                match read_positive_integer(body, tag, val_len) {
                    Some(v) => {
                        out.job_id = v;
                        true
                    }
                    None => false,
                }
            }
            _ => skip_bytes(body, usize::from(val_len)),
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Reads a string value of 1 to `cap - 1` bytes into `field`, then checks it with `valid`.
/// As in C++, the value is stored before the check.
fn store<T: Transport>(
    body: &mut BodyReader<'_, T>,
    val_len: u16,
    cap: usize,
    field: &mut Vec<u8>,
    valid: fn(&[u8]) -> bool,
) -> bool {
    let len = usize::from(val_len);
    if len == 0 || len >= cap {
        return false;
    }
    let Some(value) = read_vec(body, len) else { return false };
    *field = value;
    valid(field)
}

/// An `integer` value in 1..=0x7FFFFFFF: RFC 8010 integers are exactly four octets.
fn read_positive_integer<T: Transport>(body: &mut BodyReader<'_, T>, tag: u8, val_len: u16) -> Option<i32> {
    if tag != proto::VTAG_INTEGER || val_len != 4 {
        return None;
    }
    let v = read_u32(body)?;
    if v == 0 {
        return None;
    }
    i32::try_from(v).ok()
}

/// RFC 8011 name(MAX) for `job-name`: nameWithoutLanguage, or nameWithLanguage of which only
/// the name part is stored.
fn parse_job_name<T: Transport>(body: &mut BodyReader<'_, T>, tag: u8, val_len: u16, job_name: &mut Vec<u8>) -> bool {
    if tag == proto::VTAG_NAME_WITH_LANG {
        // Compound: language length, language, name length, name. Validate both parts.
        if val_len < 4 {
            return false;
        }
        let Some(lang_len) = read_u16(body) else { return false };
        if lang_len > 63 || 2 + lang_len + 2 > val_len {
            return false;
        }
        if !skip_bytes(body, usize::from(lang_len)) {
            return false;
        }
        let Some(name_len) = read_u16(body) else { return false };
        // The C++ sum is cut to 16 bits before the compare.
        if val_len != 4u16.wrapping_add(lang_len).wrapping_add(name_len) {
            return false;
        }
        if name_len == 0 || name_len > 62 {
            return false;
        }
        let Some(name) = read_vec(body, usize::from(name_len)) else { return false };
        *job_name = name;
        return !job_name.contains(&0);
    }
    if tag != proto::VTAG_NAME {
        return false;
    }
    store(body, val_len, JOB_NAME_CAP, job_name, |name| name.iter().all(|c| *c >= 0x20 && *c != 0x7F))
}
