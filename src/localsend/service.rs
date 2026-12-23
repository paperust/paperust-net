//! `LocalsendService`: the device identity, the discovery JSON documents and the upload
//! session state. It does no I/O: the app parses HTTP and JSON and hands it plain values.
//!
//! Filename safety is the trust boundary (CVE-2025-27142 class): every sender-supplied name
//! goes through [`sanitize_file_name`] before it touches the filesystem.

use super::until_nul;

/// Files kept per session (`MAX_FILES`).
pub const MAX_FILES: usize = 16;
/// Idle time after which a session expires (`SESSION_IDLE_TIMEOUT_MS`).
pub const SESSION_IDLE_TIMEOUT_MS: u32 = 60000;
/// `SESSION_ID_LEN`.
pub const SESSION_ID_LEN: usize = 16;
/// `TOKEN_LEN`.
pub const TOKEN_LEN: usize = 16;
/// Largest declared file (`MAX_FILE_BYTES`, 256 MB).
pub const MAX_FILE_BYTES: u64 = 268_435_456;
/// Longest file id, in bytes.
pub const MAX_ID_LEN: usize = 64;
/// `LocalsendFileEntry::fileName`: a sanitized name holds at most 128 bytes.
const FILE_NAME_CAP: usize = 129;
/// `senderIp_` (`INET6_ADDRSTRLEN`): a longer address is cut to 45 bytes, as `strncpy` does.
const SENDER_IP_CAP: usize = 46;
/// Longest sanitized name, whatever the cap.
const MAX_NAME_LEN: usize = 128;
/// The working copy of a name (`tmp`) holds one byte less than this.
const NAME_COPY_CAP: usize = 160;
/// The extension buffer (`ext`) holds one byte less than this.
const EXT_CAP: usize = 32;

/// `LocalsendIncomingFile`: one entry of a prepare-upload request, unsanitized. An absent
/// field is passed as empty, which C++ treats like a null pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncomingFile<'a> {
    /// The sender-supplied file id, at most [`MAX_ID_LEN`] bytes.
    pub id: &'a [u8],
    pub file_name: &'a [u8],
    pub size: u64,
}

/// `LocalsendFileEntry`: an accepted file of the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub id: Vec<u8>,
    pub token: String,
    /// Sanitized, at most 128 bytes.
    pub file_name: Vec<u8>,
    pub size: u64,
    pub received: bool,
}

/// `LocalsendPrepareStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrepareStatus {
    /// Session started; [`Service::build_prepare_response`] carries the tokens.
    Ok,
    /// Files list empty or absent: HTTP 204.
    NoFiles,
    /// Every entry was unusable: HTTP 400.
    Invalid,
    /// Another session is active: HTTP 409.
    Busy,
}

/// `LocalsendService`. `rng` supplies the randomness of the session id and the per-file
/// tokens.
pub struct Service<R> {
    alias: String,
    fingerprint: String,
    port: u16,
    protocol: &'static str,
    rng: R,
    active: bool,
    last_activity_ms: u32,
    session_id: String,
    sender_ip: Vec<u8>,
    entries: Vec<FileEntry>,
}

/// Returns `text` when it fits a C++ buffer of `cap` bytes (`snprintf` without truncation).
fn fitting(text: String, cap: usize) -> Option<Vec<u8>> {
    (!text.is_empty() && text.len() < cap).then(|| text.into_bytes())
}

impl<R: FnMut() -> u32> Service<R> {
    /// `LocalsendService::begin`.
    pub fn new(alias: &str, fingerprint: &str, port: u16, rng: R) -> Self {
        Self {
            alias: alias.to_string(),
            fingerprint: fingerprint.to_string(),
            port,
            protocol: "http",
            rng,
            active: false,
            last_activity_ms: 0,
            session_id: String::new(),
            sender_ip: Vec::new(),
            entries: Vec::new(),
        }
    }

    /// Announces `https`: the server takes TLS, and the fingerprint is that of its certificate.
    pub fn with_https(mut self) -> Self {
        self.protocol = "https";
        self
    }

    /// `expired`: the idle time, wrapping with the 32-bit millisecond clock.
    fn expired(&self, now_ms: u32) -> bool {
        now_ms.wrapping_sub(self.last_activity_ms) > SESSION_IDLE_TIMEOUT_MS
    }

    /// `makeHex`: one random call per digit, each reading a different byte of the value.
    fn make_hex(&mut self, len: usize) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        (0..len)
            .map(|i| {
                let v = (self.rng)() >> ((i % 4) * 8);
                // The mask keeps the index below 16.
                char::from(HEX[(v & 0xF) as usize])
            })
            .collect()
    }

    /// `buildAnnounce`: the multicast discovery document. All values are device-controlled,
    /// so they are not escaped. `None` when it does not fit `cap`.
    pub fn build_announce(&self, announce: bool, cap: usize) -> Option<Vec<u8>> {
        let text = format!(
            "{{\"alias\":\"{}\",\"version\":\"2.0\",\"deviceModel\":\"PapyriX\",\"deviceType\":\"headless\",\
             \"fingerprint\":\"{}\",\"port\":{},\"protocol\":\"{}\",\"download\":false,\"announce\":{}}}",
            self.alias, self.fingerprint, self.port, self.protocol, announce
        );
        fitting(text, cap)
    }

    /// `buildInfo`: the `/info` and `/register` document. `None` when it does not fit `cap`.
    pub fn build_info(&self, cap: usize) -> Option<Vec<u8>> {
        let text = format!(
            "{{\"alias\":\"{}\",\"version\":\"2.0\",\"deviceModel\":\"PapyriX\",\"deviceType\":\"headless\",\
             \"fingerprint\":\"{}\",\"download\":false}}",
            self.alias, self.fingerprint
        );
        fitting(text, cap)
    }

    /// `prepareUpload`: starts a session bound to `sender_ip` with the usable files, at most
    /// [`MAX_FILES`].
    pub fn prepare_upload(&mut self, files: &[IncomingFile<'_>], now_ms: u32, sender_ip: &str) -> PrepareStatus {
        if files.is_empty() {
            return PrepareStatus::NoFiles;
        }
        let sender_ip = until_nul(sender_ip.as_bytes());
        // An empty address cannot bind a session: two empty strings compare equal.
        if sender_ip.is_empty() {
            return PrepareStatus::Invalid;
        }
        if self.active && !self.expired(now_ms) {
            return PrepareStatus::Busy;
        }

        self.end_session();
        let mut accepted: Vec<FileEntry> = Vec::new();
        for file in files {
            if accepted.len() >= MAX_FILES {
                break;
            }
            let id = until_nul(file.id);
            if id.is_empty() || id.len() > MAX_ID_LEN {
                continue;
            }
            // The response escapes ids; control bytes break the 16-file worst case against the
            // app's response buffer. Reject them.
            if id.iter().any(|byte| *byte < 0x20 || *byte == 0x7F) {
                continue;
            }
            if file.size > MAX_FILE_BYTES {
                continue;
            }
            // The app prefers the inner id over the unique map key, so two entries can share
            // an id. mark_received matches both.
            if accepted.iter().any(|entry| entry.id == id) {
                continue;
            }
            let Some(file_name) = sanitize_file_name(file.file_name, FILE_NAME_CAP) else { continue };
            let token = self.make_hex(TOKEN_LEN);
            accepted.push(FileEntry { id: id.to_vec(), token, file_name, size: file.size, received: false });
        }
        if accepted.is_empty() {
            return PrepareStatus::Invalid;
        }

        self.entries = accepted;
        self.session_id = self.make_hex(SESSION_ID_LEN);
        self.active = true;
        self.last_activity_ms = now_ms;
        self.sender_ip = sender_ip.iter().copied().take(SENDER_IP_CAP - 1).collect();
        PrepareStatus::Ok
    }

    /// `buildPrepareResponse`: the session id and a token per file id. Escapes the
    /// sender-supplied ids. `None` without a session or when it does not fit `cap`.
    pub fn build_prepare_response(&self, cap: usize) -> Option<Vec<u8>> {
        if !self.active {
            return None;
        }
        let mut out = format!("{{\"sessionId\":\"{}\",\"files\":{{", self.session_id).into_bytes();
        for (i, entry) in self.entries.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.push(b'"');
            // Ids can carry quotes or backslashes; prepare_upload rejects control bytes.
            for &byte in &entry.id {
                if byte == b'"' || byte == b'\\' {
                    out.push(b'\\');
                }
                out.push(byte);
            }
            out.extend_from_slice(b"\":\"");
            out.extend_from_slice(entry.token.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"}}");
        // The C++ checks each piece against the remaining room; the total length is the same
        // test, since every piece only adds to it.
        (out.len() < cap).then_some(out)
    }

    /// `validateUpload`: the pending entry for this session, id and token from the session's
    /// sender. Refreshes the idle timer.
    pub fn validate_upload(
        &mut self,
        session_id: &[u8],
        file_id: &[u8],
        token: &[u8],
        now_ms: u32,
        client_ip: &str,
    ) -> Option<&FileEntry> {
        let client_ip = until_nul(client_ip.as_bytes());
        if !self.active || self.expired(now_ms) || client_ip.is_empty() {
            return None;
        }
        if client_ip != self.sender_ip.as_slice() || until_nul(session_id) != self.session_id.as_bytes() {
            return None;
        }
        let (file_id, token) = (until_nul(file_id), until_nul(token));
        let entry = self
            .entries
            .iter()
            .position(|entry| !entry.received && entry.id == file_id && entry.token.as_bytes() == token)?;
        self.last_activity_ms = now_ms;
        self.entries.get(entry)
    }

    /// `markReceived`: marks every entry with this id. `now_ms` refreshes the idle timer, so
    /// a long upload does not expire the session for the files that follow it.
    pub fn mark_received(&mut self, file_id: &[u8], now_ms: u32) {
        let file_id = until_nul(file_id);
        self.last_activity_ms = now_ms;
        for entry in &mut self.entries {
            if entry.id == file_id {
                entry.received = true;
            }
        }
        // The protocol has no completion call: the session ends when every accepted file
        // arrives, so the next prepare does not hit 409.
        if self.active && !self.entries.is_empty() && self.entries.iter().all(|entry| entry.received) {
            self.end_session();
        }
    }

    /// `cancel`: ends the session when the id and the sender match.
    pub fn cancel(&mut self, session_id: &[u8], client_ip: &str) -> bool {
        let client_ip = until_nul(client_ip.as_bytes());
        if !self.active
            || client_ip.is_empty()
            || client_ip != self.sender_ip.as_slice()
            || until_nul(session_id) != self.session_id.as_bytes()
        {
            return false;
        }
        self.end_session();
        true
    }

    /// `sessionActive`.
    pub fn session_active(&self, now_ms: u32) -> bool {
        self.active && !self.expired(now_ms)
    }

    /// `endSession`.
    pub fn end_session(&mut self) {
        self.active = false;
        self.entries.clear();
        self.session_id.clear();
        self.sender_ip.clear();
    }
}

/// `isUnsafeNameChar`: control bytes and the characters FAT refuses.
fn is_unsafe_name_byte(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7F || matches!(byte, b'"' | b'*' | b'/' | b':' | b'<' | b'>' | b'?' | b'\\' | b'|')
}

/// `utf8Boundary`: moves `cut` back off UTF-8 continuation bytes.
fn utf8_boundary(text: &[u8], mut cut: usize) -> usize {
    while cut > 0 && text.get(cut).is_some_and(|byte| byte & 0xC0 == 0x80) {
        cut -= 1;
    }
    cut
}

/// `LocalsendService::sanitizeFileName`: the base name without FAT-unsafe and control bytes,
/// leading and trailing dots and spaces, truncated to 128 bytes (and `cap - 1`) while it keeps
/// the extension. `None` when nothing usable remains.
pub fn sanitize_file_name(input: &[u8], cap: usize) -> Option<Vec<u8>> {
    let input = until_nul(input);
    if cap < 2 {
        return None;
    }
    let base = match input.iter().rposition(|byte| *byte == b'/' || *byte == b'\\') {
        Some(slash) => input.get(slash + 1..).unwrap_or(&[]),
        None => input,
    };
    // `"...And` would be a hidden name without its quote.
    let leading = base.iter().take_while(|byte| matches!(**byte, b'.' | b' ') || is_unsafe_name_byte(**byte)).count();
    let base = base.get(leading..).unwrap_or(&[]);

    let mut name: Vec<u8> =
        base.iter().copied().filter(|byte| !is_unsafe_name_byte(*byte)).take(NAME_COPY_CAP - 1).collect();
    while name.last().is_some_and(|byte| *byte == b' ' || *byte == b'.') {
        name.pop();
    }
    if name.is_empty() {
        return None;
    }

    let max_len = (cap - 1).min(MAX_NAME_LEN);
    if name.len() > max_len {
        // The final extension can lie past the copy limit: read it from the full name, without
        // unsafe bytes and trailing dots or spaces, as the copy was made.
        let end = base.len()
            - base
                .iter()
                .rev()
                .take_while(|byte| **byte == b' ' || **byte == b'.' || is_unsafe_name_byte(**byte))
                .count();
        let full = base.get(..end).unwrap_or(&[]);
        // A dot at index 0 is no extension.
        let dot = (1..full.len()).rev().find(|&i| full.get(i) == Some(&b'.'));
        let mut ext: Vec<u8> = match dot {
            Some(dot) => full
                .get(dot..)
                .unwrap_or(&[])
                .iter()
                .copied()
                .filter(|byte| !is_unsafe_name_byte(*byte))
                .take(EXT_CAP - 1)
                .collect(),
            None => Vec::new(),
        };
        if ext.len() < 2 || ext.len() > 16 {
            ext.clear();
        }
        if !ext.is_empty() && ext.len() < max_len {
            name.truncate(utf8_boundary(&name, max_len - ext.len()));
            name.extend_from_slice(&ext);
        } else {
            name.truncate(utf8_boundary(&name, max_len));
        }
    }
    // A name of only continuation bytes can become empty after truncation.
    (!name.is_empty()).then_some(name)
}

/// `LocalsendService::makeCollisionName`: index 0 copies the name, index N builds
/// `base (N).ext`. `None` when the result does not fit `cap`.
pub fn make_collision_name(sanitized: &[u8], cap: usize, index: i32) -> Option<Vec<u8>> {
    let sanitized = until_nul(sanitized);
    if cap == 0 {
        return None;
    }
    if index == 0 {
        return (sanitized.len() < cap).then(|| sanitized.to_vec());
    }
    // A leading dot marks a hidden name, not an extension.
    let (base, ext) = match sanitized.iter().rposition(|byte| *byte == b'.') {
        Some(dot) if dot > 0 => sanitized.split_at(dot),
        _ => (sanitized, &[][..]),
    };
    let mut out = base.to_vec();
    out.extend_from_slice(format!(" ({index})").as_bytes());
    out.extend_from_slice(ext);
    (out.len() < cap).then_some(out)
}
