//! The routes of the file web server (`PapyrixWebServer.cpp`) over the card mounted at a
//! directory, and the upload into a temporary file renamed into place (`UploadState.h`).

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::http::{Body, BodyStream, Handler, Method, Request, Response, UploadSink};
use crate::names::{append_path_component, is_safe_web_path, prepare_file_name, prepare_web_path};
use crate::page;

/// The folder of the reader's own files, relative to the card (`PAPYRIX_DIR`).
pub const DATA_DIR: &str = ".config/paperust";
/// Where an uploaded translation goes (`LOCALE_PATH`).
pub const LOCALE_PATH: &str = "/.config/paperust/locale.txt";
/// Where an uploaded firmware image goes (`PAPYRIX_FIRMWARE_FILE`).
pub const FIRMWARE_PATH: &str = "/firmware.bin";

/// Names the server neither lists nor touches (`HIDDEN_FS_ITEMS`), besides names starting
/// with a dot.
const HIDDEN_FS_ITEMS: [&str; 8] = [
    "System Volume Information",
    "LOST.DIR",
    "$RECYCLE.BIN",
    "config",
    "XTCache",
    "sleep",
    "firmware.bin",
    "force_update.bin",
];

/// What the device tells about itself for `/api/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub version: String,
    pub ip: String,
    pub access_point: bool,
    pub rssi: i32,
    pub free_heap: u32,
    pub uptime_seconds: u64,
}

/// The device side of the server.
pub trait Host {
    fn status(&self) -> Status;
}

/// `FsHelpers::isHiddenFsItem`, with the dot rule of the routes.
pub fn is_hidden_name(name: &str) -> bool {
    name.starts_with('.') || HIDDEN_FS_ITEMS.contains(&name)
}

/// `FsHelpers::hasExtension`: the text after the last dot, ignoring ASCII case.
fn has_extension(name: &str, extension: &str) -> bool {
    name.rfind('.').is_some_and(|dot| name[dot..].eq_ignore_ascii_case(extension))
}

fn is_image_file(name: &str) -> bool {
    [".jpg", ".jpeg", ".png", ".bmp"].iter().any(|extension| has_extension(name, extension))
}

/// `FsHelpers::isSupportedBookFile`, with the archives the reader opens.
fn is_supported_book_file(name: &str) -> bool {
    [".epub", ".xtc", ".xtch", ".xtg", ".xth", ".txt", ".text", ".md", ".markdown", ".fb2", ".html", ".htm", ".xhtml"]
        .iter()
        .any(|extension| has_extension(name, extension))
        || paperust_formats::FileKind::of_name(name).is_some()
}

/// The files an upload may create: books, images, fonts, firmware and themes.
fn is_uploadable(name: &str) -> bool {
    is_supported_book_file(name)
        || is_image_file(name)
        || [".epdfont", ".bin", ".theme"].iter().any(|extension| has_extension(name, extension))
}

/// `isImageCacheName`: `.photo.jpg.bmp`, the converted copy the image viewer keeps.
fn is_image_cache_name(name: &str) -> bool {
    name.len() >= 6
        && name.starts_with('.')
        && has_extension(name, ".bmp")
        && name.get(1..name.len() - 4).is_some_and(is_image_file)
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

/// `UploadState`: the file being received, written beside the reader's data and renamed over
/// the destination when complete, keeping the old file until then.
#[derive(Debug, Default)]
struct Upload {
    file_name: String,
    size: u64,
    success: bool,
    error: String,
    destination: PathBuf,
    temporary: Option<PathBuf>,
    backup: PathBuf,
    file: Option<File>,
}

static NEXT_UPLOAD_ID: AtomicU32 = AtomicU32::new(0);

impl Upload {
    fn reset(&mut self) {
        self.abort();
        *self = Self::default();
    }

    fn begin(&mut self, data_dir: &Path, destination: PathBuf) -> bool {
        self.abort();
        self.size = 0;
        self.success = false;
        self.error.clear();
        if destination.exists() && !destination.is_file() {
            self.error = "Cannot replace destination".into();
            return false;
        }
        self.destination = destination;
        if fs::create_dir_all(data_dir).is_err() {
            self.error = "Failed to create upload directory".into();
            return false;
        }
        // Sixteen names, as in C++.
        for _ in 0..16 {
            let id = NEXT_UPLOAD_ID.fetch_add(1, Ordering::Relaxed);
            let temporary = data_dir.join(format!(".upload-{id:08x}.tmp"));
            let backup = data_dir.join(format!(".upload-{id:08x}.bak"));
            if temporary.exists() || backup.exists() {
                continue;
            }
            if let Ok(file) = File::options().write(true).create_new(true).open(&temporary) {
                self.file = Some(file);
                self.temporary = Some(temporary);
                self.backup = backup;
                return true;
            }
            break;
        }
        self.error = "Failed to create upload file".into();
        false
    }

    fn write(&mut self, data: &[u8]) {
        if !self.error.is_empty() {
            return;
        }
        let Some(file) = self.file.as_mut() else { return };
        if file.write_all(data).is_err() {
            self.error = "Write failed - disk full?".into();
            self.abort();
            return;
        }
        self.size += data.len() as u64;
    }

    fn finish(&mut self) {
        if !self.error.is_empty() {
            return;
        }
        let Some(file) = self.file.take() else { return };
        if file.sync_all().is_err() {
            self.error = "Write failed - disk full?".into();
            self.abort();
            return;
        }
        drop(file);
        let Some(temporary) = self.temporary.clone() else { return };
        let had_file = self.destination.exists();
        // Where the backup goes back, for `card::sweep` after a power loss. A note that cannot
        // be written (a nearly full card) does not fail the upload: it goes on as before notes.
        if had_file && !self.note_backup() {
            crate::card::forget_place(&self.backup);
        }
        if had_file && fs::rename(&self.destination, &self.backup).is_err() {
            self.error = "Failed to preserve original file".into();
            if !self.destination.exists() && self.backup.exists() {
                self.error = if fs::rename(&self.backup, &self.destination).is_ok() || self.destination.exists() {
                    "Upload failed - original restored".into()
                } else {
                    format!("Original file retained at {}", self.backup_name())
                };
            }
            // A backup left in the data folder keeps its note.
            if !self.backup.exists() {
                crate::card::forget_place(&self.backup);
            }
            self.abort();
            return;
        }
        if fs::rename(&temporary, &self.destination).is_err() {
            self.error = "Failed to replace file".into();
            if had_file && fs::rename(&self.backup, &self.destination).is_err() && self.backup.exists() {
                self.error = format!("Original file retained at {}", self.backup_name());
            } else {
                crate::card::forget_place(&self.backup);
            }
            self.abort();
            return;
        }
        self.temporary = None;
        if had_file {
            let _ = fs::remove_file(&self.backup);
            crate::card::forget_place(&self.backup);
        }
        self.success = true;
    }

    /// Writes down where the backup goes back; the card's root is above the data folder.
    fn note_backup(&self) -> bool {
        let root = self.backup.parent().and_then(Path::parent).and_then(Path::parent);
        root.is_some_and(|root| crate::card::note_place(root, &self.backup, &self.destination).is_ok())
    }

    /// The backup as a path on the card, as C++ names it.
    fn backup_name(&self) -> String {
        let name = self.backup.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        format!("/{DATA_DIR}/{name}")
    }

    fn abort(&mut self) {
        self.file = None;
        if let Some(temporary) = self.temporary.take() {
            let _ = fs::remove_file(temporary);
        }
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        self.abort();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadKind {
    File,
    Locale,
    Firmware,
}

fn upload_kind(request: &Request) -> Option<UploadKind> {
    if request.method != Method::Post {
        return None;
    }
    match request.path.as_str() {
        "/upload" => Some(UploadKind::File),
        "/api/locale" => Some(UploadKind::Locale),
        "/api/firmware" => Some(UploadKind::Firmware),
        _ => None,
    }
}

/// The server over a card: routes requests and receives uploads.
pub struct Server<H: Host> {
    card: PathBuf,
    host: H,
    upload: Upload,
    deleted: Vec<String>,
    allowed_origins: Option<Vec<String>>,
    allowed_hosts: Option<Vec<String>>,
    access: Option<Access>,
}

/// The cookie the page keeps the access code in.
const ACCESS_COOKIE: &str = "paperust_code";
/// Wrong access codes a server takes before it refuses every request: with a random code of a
/// few symbols, a guess within them is hopeless.
pub const MAX_WRONG_CODES: u8 = 10;

/// The access code of [`Server::require_code`] and the wrong codes heard so far.
struct Access {
    code: String,
    wrong: u8,
}

/// Whether a request carries the access code, a wrong one, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Credential {
    Right,
    Wrong,
    Missing,
}

/// Compares in a time that does not depend on where the first difference is.
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// The value of the cookie `name` in a `Cookie` header.
fn cookie_value<'a>(header: &'a [u8], name: &str) -> Option<&'a [u8]> {
    header.split(|byte| *byte == b';').find_map(|pair| {
        let pair = pair.trim_ascii();
        let (key, value) = pair.split_at(pair.iter().position(|byte| *byte == b'=')?);
        (key == name.as_bytes()).then(|| &value[1..])
    })
}

/// The last component of a web path.
fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn json_string(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    for c in text.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            c if u32::from(c) < 0x20 => out.extend_from_slice(format!("\\u{:04x}", u32::from(c)).as_bytes()),
            c => {
                let mut buf = [0; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// The JSON array of a directory, made entry by entry.
#[derive(Debug)]
struct Listing {
    entries: fs::ReadDir,
    first: bool,
    opened: bool,
}

impl BodyStream for Listing {
    fn length(&self) -> Option<u64> {
        None
    }

    fn next(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        if !self.opened {
            self.opened = true;
            out.push(b'[');
        }
        for entry in self.entries.by_ref() {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_hidden_name(&name) {
                continue;
            }
            let metadata = entry.metadata()?;
            let directory = metadata.is_dir();
            if !self.first {
                out.push(b',');
            }
            self.first = false;
            out.extend_from_slice(b"{\"name\":");
            json_string(out, &name);
            let size = if directory { 0 } else { metadata.len() };
            let epub = !directory && has_extension(&name, ".epub");
            out.extend_from_slice(
                format!(",\"isDirectory\":{directory},\"size\":{size},\"isEpub\":{epub}}}").as_bytes(),
            );
            return Ok(true);
        }
        out.push(b']');
        Ok(false)
    }
}

/// A file sent in pieces.
#[derive(Debug)]
struct Download {
    file: File,
    length: u64,
}

impl BodyStream for Download {
    fn length(&self) -> Option<u64> {
        Some(self.length)
    }

    fn next(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        let mut buf = [0u8; 4096];
        let read = self.file.read(&mut buf)?;
        out.extend_from_slice(&buf[..read]);
        Ok(read > 0)
    }
}

impl<H: Host> Server<H> {
    /// A server of the card mounted at `card`.
    pub fn new(card: impl Into<PathBuf>, host: H) -> Self {
        Self {
            card: card.into(),
            host,
            upload: Upload::default(),
            deleted: Vec::new(),
            allowed_origins: None,
            allowed_hosts: None,
            access: None,
        }
    }

    /// Answers only requests that carry `code`: in the cookie the page sets, in the
    /// `X-Paperust-Code` header, or as `/?code=` (which sets the cookie). The page itself is
    /// served without it and asks for the code. After [`MAX_WRONG_CODES`] wrong codes every
    /// request is refused until a new server starts.
    pub fn require_code(&mut self, code: &str) {
        self.access = Some(Access { code: code.to_string(), wrong: 0 });
    }

    fn credential(&self, request: &Request) -> Credential {
        let Some(access) = &self.access else { return Credential::Right };
        if access.wrong >= MAX_WRONG_CODES {
            return Credential::Wrong;
        }
        let from_page = request.cookie.as_deref().and_then(|cookie| cookie_value(cookie, ACCESS_COOKIE));
        let presented = request.access_code.as_deref().or(from_page).map(<[u8]>::trim_ascii);
        match presented {
            None => Credential::Missing,
            // Codes are shown in upper case; typed ones may not be.
            Some(code) if same_secret(&code.to_ascii_uppercase(), access.code.as_bytes()) => Credential::Right,
            Some(_) => Credential::Wrong,
        }
    }

    /// Counts a wrong code; the answer for a request without the right one. It also drops the
    /// page's cookie, so that a code of an earlier visit left in the browser counts once, not
    /// on every request.
    fn refuse(&mut self, credential: Credential) -> Response {
        let Some(access) = &mut self.access else { return Response::text(403, "Forbidden") };
        if credential == Credential::Wrong && access.wrong < MAX_WRONG_CODES {
            access.wrong += 1;
        }
        let mut response = if access.wrong >= MAX_WRONG_CODES {
            Response::text(403, "Too many wrong access codes: start the file transfer on the reader again")
        } else if credential == Credential::Wrong {
            Response::text(401, "Wrong access code")
        } else {
            Response::text(401, "Access code required")
        };
        response.headers.push(("Set-Cookie", format!("{ACCESS_COOKIE}=; Path=/; Max-Age=0")));
        response
    }

    /// `/?code=`: checks the code typed on the page, keeps it in a cookie and goes back to the
    /// page; a wrong one goes back to the page without it, which then asks again or, once the
    /// server refuses everything, says so.
    fn sign_in(&mut self, code: &[u8]) -> Response {
        let mut request = Request::new(Method::Get, "/");
        request.access_code = Some(code.to_vec());
        let credential = self.credential(&request);
        let mut headers = vec![("Location", "/".to_string())];
        if credential == Credential::Right {
            let code = self.access.as_ref().map_or("", |access| access.code.as_str());
            headers.push(("Set-Cookie", format!("{ACCESS_COOKIE}={code}; Path=/; HttpOnly; SameSite=Strict")));
        } else {
            let refused = self.refuse(credential);
            if refused.status != 403 {
                headers[0].1 = "/?wrong".to_string();
            }
            headers.extend(refused.headers);
        }
        Response { status: 303, content_type: "text/plain", headers, body: Body::Bytes(Vec::new()) }
    }

    /// Refuses requests a browser sends from pages of other origins (an `Origin` header not in
    /// `origins`): on a PC, so that a web page open in the browser cannot change the card.
    /// Requests without `Origin` (scripts, curl, same-origin reads) are answered.
    pub fn restrict_origins(&mut self, origins: Vec<String>) {
        self.allowed_origins = Some(origins);
    }

    /// Refuses requests whose `Host` header is not one of `hosts`: a page that rebinds its own
    /// name to 127.0.0.1 still sends that name. Requests without `Host` are answered.
    pub fn restrict_hosts(&mut self, hosts: Vec<String>) {
        self.allowed_hosts = Some(hosts);
    }

    fn host_allowed(&self, request: &Request) -> bool {
        let listed = |list: &Option<Vec<String>>, value: Option<&[u8]>| match (list, value) {
            (Some(list), Some(value)) => list.iter().any(|allowed| allowed.as_bytes().eq_ignore_ascii_case(value)),
            _ => true,
        };
        listed(&self.allowed_origins, request.origin.as_deref()) && listed(&self.allowed_hosts, request.host.as_deref())
    }

    /// Paths deleted through the server since the last call, for the recent list
    /// (`RecentBooksStore::remove` in C++).
    pub fn take_deleted(&mut self) -> Vec<String> {
        std::mem::take(&mut self.deleted)
    }

    /// The file of a checked web path. A second guard behind the checks of `names`: a path
    /// with anything but plain names in it (`..`, a root, a drive) maps to a path with a NUL
    /// byte, on which every `std::fs` call fails.
    fn local(&self, web_path: &str) -> PathBuf {
        let relative = Path::new(web_path.trim_start_matches('/'));
        if relative.components().all(|component| matches!(component, std::path::Component::Normal(_))) {
            self.card.join(relative)
        } else {
            self.card.join("\0")
        }
    }

    fn data_dir(&self) -> PathBuf {
        self.card.join(DATA_DIR)
    }

    fn route(&mut self, request: &Request) -> Response {
        match (request.method, request.path.as_str()) {
            (Method::Get, "/") => self.root(request),
            (Method::Get, "/api/status") => self.status(),
            (Method::Get, "/api/files") => self.file_list(request),
            (Method::Get, "/download") => self.download(request),
            (Method::Post, "/upload") => self.upload_result(|upload| format!("File uploaded: {}", upload.file_name)),
            (Method::Post, "/mkdir") => self.create_folder(request),
            (Method::Post, "/delete") => self.delete(request),
            (Method::Post, "/rename") => self.rename(request),
            (Method::Get, "/api/locale") => self.locale_status(),
            (Method::Post, "/api/locale") => self.upload_result(|_| "Locale file uploaded".into()),
            (Method::Post, "/api/locale-delete") => self.delete_fixed(LOCALE_PATH, "locale"),
            (Method::Get, "/api/firmware") => self.firmware_status(),
            (Method::Post, "/api/firmware") => self.upload_result(|_| "Firmware file uploaded".into()),
            (Method::Post, "/api/firmware-delete") => self.delete_fixed(FIRMWARE_PATH, "firmware"),
            _ => Response::text(404, "404 Not Found"),
        }
    }

    /// `handleRoot` and `sendGzipHtml`.
    fn root(&self, request: &Request) -> Response {
        let etag = page::etag();
        let headers =
            vec![("ETag", etag.clone()), ("Cache-Control", "no-cache".into()), ("Content-Encoding", "gzip".into())];
        let page = page::gzip();
        if request.if_none_match.as_deref().is_some_and(|value| matches_etag(value, etag.as_bytes())) {
            return Response { status: 304, content_type: "text/html", headers, body: Body::Length(page.len()) };
        }
        Response { status: 200, content_type: "text/html", headers, body: Body::Bytes(page.to_vec()) }
    }

    fn status(&self) -> Response {
        let status = self.host.status();
        let mut json = b"{\"version\":".to_vec();
        json_string(&mut json, &status.version);
        json.extend_from_slice(b",\"ip\":");
        json_string(&mut json, &status.ip);
        json.extend_from_slice(
            format!(
                ",\"mode\":\"{}\",\"rssi\":{},\"freeHeap\":{},\"uptime\":{}}}",
                if status.access_point { "AP" } else { "STA" },
                if status.access_point { 0 } else { status.rssi },
                status.free_heap,
                status.uptime_seconds
            )
            .as_bytes(),
        );
        Response::new(200, "application/json", json)
    }

    fn file_list(&self, request: &Request) -> Response {
        let path = match request.arg("path") {
            None => "/".to_string(),
            Some(value) => match std::str::from_utf8(value).ok().and_then(prepare_web_path) {
                Some(path) => path,
                None => return Response::new(400, "application/json", "[]"),
            },
        };
        let local = self.local(&path);
        match fs::read_dir(&local) {
            Ok(entries) if local.is_dir() => Response {
                status: 200,
                content_type: "application/json",
                headers: Vec::new(),
                body: Body::Stream(Box::new(Listing { entries, first: true, opened: false })),
            },
            _ => Response::new(404, "application/json", "[]"),
        }
    }

    fn download(&self, request: &Request) -> Response {
        let Some(path) = request.arg("path") else { return Response::text(400, "Missing path") };
        let path = match std::str::from_utf8(path) {
            Ok(path) if path.starts_with('/') && is_safe_web_path(path.as_bytes()) => path,
            _ => return Response::text(400, "Invalid path"),
        };
        let name = base_name(path);
        if is_hidden_name(name) {
            return Response::text(403, "Access denied");
        }
        let local = self.local(path);
        let file = match File::open(&local) {
            Ok(file) if !local.is_dir() => file,
            _ => return Response::text(404, "File not found"),
        };
        let length = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
        Response {
            status: 200,
            content_type: "application/octet-stream",
            headers: vec![("Content-Disposition", format!("attachment; filename=\"{name}\""))],
            body: Body::Stream(Box::new(Download { file, length })),
        }
    }

    fn upload_result(&mut self, message: impl FnOnce(&Upload) -> String) -> Response {
        let response = if self.upload.success {
            Response::text(200, message(&self.upload))
        } else if self.upload.error.is_empty() {
            Response::text(400, "Unknown error")
        } else {
            Response::text(400, self.upload.error.clone())
        };
        self.upload.reset();
        response
    }

    fn create_folder(&self, request: &Request) -> Response {
        let Some(name) = request.arg("name") else { return Response::text(400, "Missing folder name") };
        let name = match prepare_file_name(name) {
            Ok(name) => name,
            Err(error) => return Response::text(400, error.message()),
        };
        let parent = match request.arg("path") {
            None => "/".to_string(),
            Some(value) => match std::str::from_utf8(value).ok().and_then(prepare_web_path) {
                Some(path) => path,
                None => return Response::text(400, "Invalid path"),
            },
        };
        let Some(folder) = append_path_component(&parent, &name) else {
            return Response::text(400, "Path is too long");
        };
        let local = self.local(&folder);
        if local.exists() {
            return Response::text(400, "Folder already exists");
        }
        match fs::create_dir(&local) {
            Ok(()) => Response::text(200, "Folder created"),
            Err(_) => Response::text(500, "Failed to create folder"),
        }
    }

    fn delete(&mut self, request: &Request) -> Response {
        let Some(path) = request.arg("path") else { return Response::text(400, "Missing path") };
        let folder = request.arg("type") == Some(b"folder");
        if path.is_empty() || path == b"/" {
            return Response::text(400, "Cannot delete root");
        }
        let Some(path) = std::str::from_utf8(path).ok().and_then(prepare_web_path) else {
            return Response::text(400, "Invalid path");
        };
        if path == "/" {
            return Response::text(400, "Cannot delete root");
        }
        if is_hidden_name(base_name(&path)) {
            return Response::text(403, "Cannot delete system files");
        }
        let local = self.local(&path);
        if fs::symlink_metadata(&local).is_err() {
            return Response::text(404, "Item not found");
        }
        let removed = if folder {
            remove_image_caches_in_dir(&local);
            if fs::read_dir(&local).is_ok_and(|mut entries| entries.next().is_some()) {
                return Response::text(400, "Folder not empty");
            }
            fs::remove_dir(&local).is_ok()
        } else {
            fs::remove_file(&local).is_ok()
        };
        if !removed {
            return Response::text(500, "Failed to delete");
        }
        if !folder && is_image_file(&path) {
            let _ = fs::remove_file(self.local(&image_cache_path(&path)));
        }
        self.deleted.push(path);
        Response::text(200, "Deleted")
    }

    fn rename(&self, request: &Request) -> Response {
        let (Some(path), Some(new_name)) = (request.arg("path"), request.arg("newName")) else {
            return Response::text(400, "Missing path or newName");
        };
        let path = match std::str::from_utf8(path)
            .ok()
            .filter(|path| !path.is_empty() && *path != "/")
            .and_then(prepare_web_path)
        {
            Some(path) => path,
            None => return Response::text(400, "Invalid parameters"),
        };
        let new_name = match prepare_file_name(new_name) {
            Ok(name) => name,
            Err(error) => return Response::text(400, error.message()),
        };
        if is_hidden_name(base_name(&path)) {
            return Response::text(403, "Cannot rename system files");
        }
        let local = self.local(&path);
        if fs::symlink_metadata(&local).is_err() {
            return Response::text(404, "Item not found");
        }
        let parent = match path.rfind('/') {
            Some(slash) if slash > 0 => &path[..slash],
            _ => "/",
        };
        let Some(new_path) = append_path_component(parent, &new_name) else {
            return Response::text(400, "Path is too long");
        };
        let new_local = self.local(&new_path);
        if fs::symlink_metadata(&new_local).is_ok() {
            return Response::text(400, "An item with that name already exists");
        }
        match fs::rename(&local, &new_local) {
            Ok(()) => {
                if is_image_file(&path) {
                    let _ = fs::remove_file(self.local(&image_cache_path(&path)));
                }
                Response::text(200, "Renamed")
            }
            Err(_) => Response::text(500, "Failed to rename"),
        }
    }

    fn locale_status(&self) -> Response {
        let local = self.local(LOCALE_PATH);
        let mut json = b"{\"exists\":".to_vec();
        match fs::metadata(&local) {
            Ok(metadata) => {
                json.extend_from_slice(format!("true,\"size\":{}", metadata.len()).as_bytes());
                if let Some(language) = language_name(&local) {
                    json.extend_from_slice(b",\"language\":");
                    json_string(&mut json, &language);
                }
            }
            Err(_) => json.extend_from_slice(b"false"),
        }
        json.push(b'}');
        Response::new(200, "application/json", json)
    }

    fn firmware_status(&self) -> Response {
        let json = match fs::metadata(self.local(FIRMWARE_PATH)) {
            Ok(metadata) => format!("{{\"exists\":true,\"size\":{}}}", metadata.len()),
            Err(_) => "{\"exists\":false}".to_string(),
        };
        Response::new(200, "application/json", json)
    }

    fn delete_fixed(&self, path: &str, what: &str) -> Response {
        let local = self.local(path);
        if !local.exists() {
            return Response::text(404, format!("No {what} file found"));
        }
        match fs::remove_file(&local) {
            Ok(()) => Response::text(200, format!("{}{} file deleted", what[..1].to_uppercase(), &what[1..])),
            Err(_) => Response::text(500, format!("Failed to delete {what} file")),
        }
    }

    fn start_upload(&mut self, kind: UploadKind, request: &Request, file_name: &[u8]) {
        self.upload.reset();
        let data_dir = self.data_dir();
        match kind {
            UploadKind::File => {
                let name = match prepare_file_name(file_name) {
                    Ok(name) => name,
                    Err(error) => {
                        self.upload.error = error.message().into();
                        return;
                    }
                };
                self.upload.file_name = name.clone();
                let parent = match request.arg("path") {
                    None => "/".to_string(),
                    Some(value) => match std::str::from_utf8(value).ok().and_then(prepare_web_path) {
                        Some(path) => path,
                        None => {
                            self.upload.error = "Invalid path".into();
                            return;
                        }
                    },
                };
                let Some(path) = append_path_component(&parent, &name) else {
                    self.upload.error = "Path is too long".into();
                    return;
                };
                if !is_uploadable(&name) {
                    self.upload.error = "Unsupported file type".into();
                    return;
                }
                let destination = self.local(&path);
                self.upload.begin(&data_dir, destination);
            }
            UploadKind::Locale | UploadKind::Firmware => {
                let (extension, error, name, path) = match kind {
                    UploadKind::Locale => (".txt", "Only .txt files accepted", "locale.txt", LOCALE_PATH),
                    _ => (".bin", "Only .bin files accepted", "firmware.bin", FIRMWARE_PATH),
                };
                self.upload.file_name = name.into();
                if !has_extension(&String::from_utf8_lossy(file_name), extension) {
                    self.upload.error = error.into();
                    return;
                }
                let destination = self.local(path);
                self.upload.begin(&data_dir, destination);
            }
        }
    }
}

/// `removeImageCachesInDir`: the converted copies of images in a folder, so that a folder
/// holding only them can be deleted.
fn remove_image_caches_in_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if is_image_cache_name(name) && entry.file_type().is_ok_and(|kind| kind.is_file()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// The `_language_name` of a translation file, as `IniParser` reads it: lines of at most 255
/// bytes, `key = value`, comments with `#` or `;`; the value is cut to 63 bytes. Only the
/// first 256 KiB are looked at.
fn language_name(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file.take(256 * 1024));
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader.read_until(b'\n', &mut line).ok()?;
        if read == 0 {
            return None;
        }
        line.retain(|byte| *byte != b'\r' && *byte != b'\n');
        line.truncate(255);
        let text = String::from_utf8_lossy(&line);
        let text = text.trim();
        if text.starts_with('[') || text.starts_with('#') || text.starts_with(';') {
            continue;
        }
        let Some((key, value)) = text.split_once('=') else { continue };
        if key.trim() == "_language_name" {
            let value = value.trim();
            let mut end = value.len().min(63);
            while !value.is_char_boundary(end) {
                end -= 1;
            }
            return (!value.is_empty()).then(|| value[..end].to_string());
        }
    }
}

/// `matchesEtag`: `If-None-Match` holds `*` or a list of (weak) tags with ours among them.
pub fn matches_etag(value: &[u8], etag: &[u8]) -> bool {
    let is_space = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let Some(first) = value.iter().position(|byte| !is_space(byte)) else { return false };
    let mut value = &value[first..];
    if value[0] == b'*' {
        return value[1..].iter().all(is_space);
    }
    let mut matched = false;
    while let Some(start) = value.iter().position(|byte| !is_space(byte) && *byte != b',') {
        value = &value[start..];
        if value.starts_with(b"W/") {
            value = &value[2..];
        }
        if value.first() != Some(&b'"') {
            return false;
        }
        let Some(end) = value[1..].iter().position(|byte| *byte == b'"').map(|end| end + 1) else { return false };
        matched = matched || &value[..=end] == etag;
        value = &value[end + 1..];
        let Some(next) = value.iter().position(|byte| !is_space(byte)) else { break };
        if value[next] != b',' {
            return false;
        }
        value = &value[next + 1..];
    }
    matched
}

impl<H: Host> UploadSink for Server<H> {
    fn start(&mut self, request: &Request, file_name: &[u8]) {
        if let Some(kind) = upload_kind(request) {
            self.start_upload(kind, request, file_name);
        }
    }

    fn write(&mut self, data: &[u8]) {
        self.upload.write(data);
    }

    fn end(&mut self) {
        self.upload.finish();
    }

    fn abort(&mut self) {
        if self.upload.success {
            return;
        }
        self.upload.abort();
        if self.upload.error.is_empty() {
            self.upload.error = "Upload aborted".into();
        }
    }
}

impl<H: Host> Handler for Server<H> {
    fn takes_upload(&self, request: &Request) -> bool {
        self.host_allowed(request) && self.credential(request) == Credential::Right && upload_kind(request).is_some()
    }

    fn handle(&mut self, request: &Request) -> Response {
        if !self.host_allowed(request) {
            return Response::text(403, "Forbidden");
        }
        // The page asks for the code itself; everything else needs it.
        if request.method == Method::Get && request.path == "/" {
            if self.access.is_some()
                && let Some(code) = request.arg("code")
            {
                return self.sign_in(code);
            }
            return self.route(request);
        }
        match self.credential(request) {
            Credential::Right => self.route(request),
            refused => self.refuse(refused),
        }
    }
}
