//! Feeds and books of a catalog over the network, for the firmware and the simulator alike: one
//! request at a time on a thread, stepped by the main loop through a [`Driver`].
//!
//! A feed goes to a temporary file on the card and is read from there, so its size does not
//! count against the memory. A book goes to a temporary file too and takes its place in the books
//! folder only when all of it arrived ([`crate::card`]).

use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::feed::{self, Format, Page, Search};
use crate::card::{Card, FreeSpace, Incoming, Staged};
use crate::fetch::{self, Basic, Connect, FetchError, Request, Sink, Start, Url};
use crate::localsend::service::{make_collision_name, sanitize_file_name};
use crate::names::append_path_component;
use crate::worker::{self, Updates, Worker};

/// The largest feed read; a catalog splits a longer list into parts.
pub const MAX_FEED: u64 = 4 * 1024 * 1024;
/// The largest search description read.
const MAX_DESCRIPTION: u64 = 64 * 1024;
/// The largest book taken.
pub const MAX_BOOK: u64 = 100 * 1024 * 1024;
/// The longest name of a book, in bytes.
const MAX_NAME: usize = 129;
/// Copies of one name kept beside each other.
const MAX_COPIES: i32 = 99;
/// The free space of the card is looked at again after so many bytes of a book.
const CHECK_EVERY: u64 = 1024 * 1024;
/// News of the progress at most this often.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);
/// The kind of the temporary files.
const KIND: &str = "opds";

/// What a request needs beside its links.
#[derive(Clone)]
pub struct Options {
    /// The mount point of the card.
    pub card: PathBuf,
    /// The books folder as a path from the card's root (`/books`), made when it is not there.
    pub books_dir: String,
    /// How to measure the free space of the card.
    pub free_space: Option<FreeSpace>,
    pub connect: Arc<dyn Connect + Send + Sync>,
    /// The name of the program.
    pub agent: String,
    /// The user and the password of the catalog, sent to its own server alone.
    pub credentials: Option<Basic>,
    pub stack_size: usize,
    /// Called on the thread as it ends, such as to log its stack.
    pub at_end: Option<fn()>,
}

/// One request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    /// `count` entries of the feed at `url` after the first `skip`.
    Page { url: String, skip: usize, count: usize },
    /// The feed of what `search`, found in the feed at `base`, finds for `words`.
    Search { base: String, search: Search, words: String, count: usize },
    /// The book at `url`, stored under the name made of `author` and `title`.
    Book { url: String, format: Format, author: String, title: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    Page(Box<Page>),
    /// Bytes of a book received so far, and in all if the server tells.
    Progress {
        received: u64,
        total: Option<u64>,
    },
    /// The book is at this path from the card's root.
    Saved {
        path: String,
    },
    Failed(Failure),
}

/// Why a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The address is not one of `http` or `https`.
    Address,
    /// An `https` address on a device without TLS.
    Tls,
    /// No connection, or it broke.
    Network,
    /// The server wants a user and a password, or others (401, 403).
    Password,
    /// Another answer than the document, such as 404.
    Status(u16),
    /// The answer is no feed of a catalog.
    NotACatalog,
    /// The answer is not the book, such as a page of HTML in its place.
    NotTheBook,
    TooLarge,
    /// The card has no room for the book.
    Full,
    /// The card cannot be written.
    Card,
}

fn failure(error: FetchError) -> Failure {
    match error {
        FetchError::Connection(error) if error.kind() == io::ErrorKind::Unsupported => Failure::Tls,
        FetchError::Stopped | FetchError::Connection(_) | FetchError::Protocol => Failure::Network,
        FetchError::Status(401 | 403) => Failure::Password,
        FetchError::Status(status) => Failure::Status(status),
        FetchError::TooLarge => Failure::TooLarge,
        FetchError::Sink(error) => match error.kind() {
            io::ErrorKind::StorageFull => Failure::Full,
            io::ErrorKind::InvalidData => Failure::NotTheBook,
            _ => Failure::Card,
        },
    }
}

struct Task {
    options: Options,
    card: Card,
    stop: Arc<AtomicBool>,
    updates: Updates<Update>,
}

impl Task {
    fn run(&self, job: Job) {
        let result = match job {
            Job::Page { url, skip, count } => self.page(&url, skip, count),
            Job::Search { base, search, words, count } => self.search(&base, search, &words, count),
            Job::Book { url, format, author, title } => self.book(&url, format, &author, &title),
        };
        self.updates.send(result.unwrap_or_else(Update::Failed));
    }

    fn page(&self, url: &str, skip: usize, count: usize) -> Result<Update, Failure> {
        let url = Url::parse(url).ok_or(Failure::Address)?;
        let (url, file, _staged) = self.document(&url, MAX_FEED)?;
        let page = feed::parse(BufReader::new(file), &url, skip, count).map_err(|_| Failure::NotACatalog)?;
        Ok(Update::Page(Box::new(page)))
    }

    fn search(&self, base: &str, search: Search, words: &str, count: usize) -> Result<Update, Failure> {
        let base = Url::parse(base).ok_or(Failure::Address)?;
        let (base, template) = match search {
            Search::Template(template) => (base, template),
            Search::Description(url) => {
                let url = Url::parse(&url).ok_or(Failure::Address)?;
                let (url, file, _staged) = self.document(&url, MAX_DESCRIPTION)?;
                (url, feed::parse_search(BufReader::new(file)).ok_or(Failure::NotACatalog)?)
            }
        };
        let url = feed::search_url(&base, &template, words).ok_or(Failure::NotACatalog)?;
        self.page(&url.to_string(), 0, count)
    }

    /// Downloads the document at `url` to a temporary file: where it came from, the file open for
    /// reading, and what removes it (after the file closed: fields drop in this order).
    fn document(&self, url: &Url, max: u64) -> Result<(Url, File, Staged), Failure> {
        struct Document {
            url: Option<Url>,
            file: File,
        }
        impl Sink for Document {
            fn start(&mut self, start: &Start) -> io::Result<()> {
                self.url = Some(start.url.clone());
                Ok(())
            }
            fn write(&mut self, data: &[u8]) -> io::Result<()> {
                self.file.write_all(data)
            }
        }
        if !self.card.fits(max) {
            return Err(Failure::Full);
        }
        let (staged, file) = self.card.temporary_file(KIND).map_err(|_| Failure::Card)?;
        let mut document = Document { url: None, file };
        let accept = "application/atom+xml, application/xml;q=0.9, */*;q=0.5";
        self.fetch(url, accept, max, &mut document)?;
        // Closed before it is opened again: the card's file system refuses otherwise.
        drop(document.file);
        let file = File::open(staged.path()).map_err(|_| Failure::Card)?;
        Ok((document.url.unwrap_or_else(|| url.clone()), file, staged))
    }

    fn fetch(&self, url: &Url, accept: &str, max: u64, sink: &mut dyn Sink) -> Result<u64, Failure> {
        let credentials = self.options.credentials.as_ref();
        let request = Request { url, agent: &self.options.agent, accept, credentials, max };
        fetch::fetch(&*self.options.connect, &request, &self.stop, sink).map_err(failure)
    }

    fn book(&self, url: &str, format: Format, author: &str, title: &str) -> Result<Update, Failure> {
        let url = Url::parse(url).ok_or(Failure::Address)?;
        let mut book = Book {
            task: self,
            format,
            author,
            title,
            head: Vec::new(),
            incoming: None,
            received: 0,
            total: None,
            told: None,
            checked: 0,
        };
        self.fetch(&url, "*/*", MAX_BOOK, &mut book)?;
        let (mut incoming, mut place) = book.finish().map_err(|error| failure(FetchError::Sink(error)))?;
        // Dropped without a commit, the file goes.
        if self.stop.load(Ordering::Relaxed) {
            return Err(Failure::Network);
        }
        // Another file may have come to its place meanwhile.
        place.find(&self.card).map_err(|_| Failure::Card)?;
        incoming.redirect(&self.card, &place.path).map_err(|_| Failure::Card)?;
        incoming.commit().map_err(|_| Failure::Card)?;
        Ok(Update::Saved { path: place.path })
    }
}

/// Where a book goes.
struct Place {
    folder: String,
    /// Without the ending of the format.
    name: String,
    format: Format,
    /// The card path, numbered if the card has another file of this name.
    path: String,
}

impl Place {
    /// Finds the first free path.
    fn find(&mut self, card: &Card) -> io::Result<()> {
        for copy in 0..=MAX_COPIES {
            let Some(name) = copy_name(&self.name, self.format, copy) else { continue };
            let Some(path) = append_path_component(&self.folder, &name) else { continue };
            if !card.resolve(path.as_bytes())?.exists() {
                self.path = path;
                return Ok(());
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
}

/// The first bytes of a book looked at before it gets a name.
const HEAD: usize = 256;

/// A book on its way to the card.
struct Book<'a> {
    task: &'a Task,
    format: Format,
    author: &'a str,
    title: &'a str,
    /// The start of the book, until it tells the format.
    head: Vec<u8>,
    incoming: Option<(Incoming, Place)>,
    received: u64,
    total: Option<u64>,
    told: Option<Instant>,
    checked: u64,
}

impl Book<'_> {
    /// Opens the file once the start of the book is there, and writes it.
    fn open(&mut self) -> io::Result<()> {
        let format = real_format(self.format, &self.head).ok_or(io::ErrorKind::InvalidData)?;
        let options = &self.task.options;
        let folder = options.books_dir.trim_matches('/');
        let folder = if folder.is_empty() { "/".to_string() } else { format!("/{folder}") };
        if folder != "/" {
            std::fs::create_dir_all(self.task.card.resolve(folder.as_bytes())?)?;
        }
        let name = file_name(self.author, self.title, format);
        let mut place = Place { folder, name, format, path: String::new() };
        place.find(&self.task.card)?;
        let mut incoming = self.task.card.incoming(place.path.as_bytes(), KIND)?;
        incoming.write_all(&std::mem::take(&mut self.head))?;
        self.incoming = Some((incoming, place));
        Ok(())
    }

    fn finish(mut self) -> io::Result<(Incoming, Place)> {
        if self.incoming.is_none() {
            self.open()?;
        }
        self.incoming.ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    fn tell(&mut self) {
        let due = self.told.is_none_or(|told| told.elapsed() >= PROGRESS_EVERY);
        if due && !self.task.stop.load(Ordering::Relaxed) {
            self.told = Some(Instant::now());
            self.task.updates.offer(Update::Progress { received: self.received, total: self.total });
        }
    }
}

impl Sink for Book<'_> {
    fn start(&mut self, start: &Start) -> io::Result<()> {
        self.total = start.length;
        if !self.task.card.fits(start.length.unwrap_or(CHECK_EVERY)) {
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.tell();
        Ok(())
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.received += data.len() as u64;
        if self.total.is_none() && self.received - self.checked >= CHECK_EVERY {
            self.checked = self.received;
            if !self.task.card.fits(CHECK_EVERY) {
                return Err(io::ErrorKind::StorageFull.into());
            }
        }
        match &mut self.incoming {
            Some((incoming, _)) => incoming.write_all(data)?,
            None => {
                self.head.extend_from_slice(data);
                if self.head.len() >= HEAD {
                    self.open()?;
                }
            }
        }
        self.tell();
        Ok(())
    }
}

/// The format of a book that starts with `head`, given the one the catalog told: whether it is in a
/// ZIP archive is often told wrong. `None` when it is not that book.
fn real_format(told: Format, head: &[u8]) -> Option<Format> {
    let zipped = head.starts_with(b"PK\x03\x04");
    let start: Vec<u8> = head
        .iter()
        .skip(if head.starts_with(b"\xEF\xBB\xBF") { 3 } else { 0 })
        .skip_while(|byte| byte.is_ascii_whitespace())
        .take(14)
        .map(u8::to_ascii_lowercase)
        .collect();
    let page = start.starts_with(b"<!doctype html") || start.starts_with(b"<html");
    match told {
        _ if head.is_empty() => None,
        Format::Epub => zipped.then_some(Format::Epub),
        Format::Fb2 | Format::Fb2Zip if zipped => Some(Format::Fb2Zip),
        Format::Fb2 | Format::Fb2Zip => (!page).then_some(Format::Fb2),
        Format::Html | Format::HtmlZip => Some(if zipped { Format::HtmlZip } else { Format::Html }),
        Format::Txt | Format::TxtZip if zipped => Some(Format::TxtZip),
        Format::Txt | Format::TxtZip => (!page).then_some(Format::Txt),
        Format::Markdown => (!zipped && !page).then_some(Format::Markdown),
    }
}

/// `Author - Title` as a name the card takes, without its ending.
fn file_name(author: &str, title: &str, format: Format) -> String {
    let whole =
        if author.is_empty() || title.is_empty() { format!("{author}{title}") } else { format!("{author} - {title}") };
    // A slash is part of the text here, not of a path.
    let whole = whole.replace(['/', '\\'], " ");
    // Room for the ending and for ` (99)`; the name has no ending here, whatever its dots say.
    let room = MAX_NAME - format.extension().len() - 1 - 5;
    let mut end = whole.len().min(room - 1);
    while !whole.is_char_boundary(end) {
        end -= 1;
    }
    sanitize_file_name(&whole.as_bytes()[..end], room)
        .and_then(|name| String::from_utf8(name).ok())
        .unwrap_or_else(|| "book".to_string())
}

/// The name of copy number `copy`, with its ending.
fn copy_name(name: &str, format: Format, copy: i32) -> Option<String> {
    // The ending goes on after the number: `book (1).fb2.zip`.
    let numbered = if copy == 0 { name.to_string() } else { format!("{name} ({copy})") };
    let whole = format!("{numbered}.{}", format.extension());
    make_collision_name(whole.as_bytes(), MAX_NAME, 0).and_then(|name| String::from_utf8(name).ok())
}

/// A request on its thread.
struct Link {
    id: u32,
    /// No longer wanted: it ends, and is not the request `id` any more if that is asked again.
    stopped: bool,
    /// A book stored before the stop, to be told yet.
    saved: Option<Update>,
    updates: Receiver<Update>,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl Link {
    fn start(id: u32, options: Options, job: Job) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let (sender, updates) = worker::queue(&stop);
        let card = Card::new(&options.card).with_free_space(options.free_space.clone());
        let (stack_size, at_end) = (options.stack_size, options.at_end);
        let task = Task { options, card, stop: Arc::clone(&stop), updates: sender };
        let thread = std::thread::Builder::new().name("opds".into()).stack_size(stack_size).spawn({
            let worker = Worker::enter();
            move || {
                let _worker = worker;
                task.run(job);
                if let Some(at_end) = at_end {
                    at_end();
                }
            }
        })?;
        Ok(Self { id, stopped: false, saved: None, updates, stop, thread })
    }
}

/// Runs the request the screen waits for: the platform calls [`Driver::step`] from its main loop.
#[derive(Default)]
pub struct Driver {
    running: Option<Link>,
    /// The request answered last: not started again while it is still wanted.
    answered: Option<u32>,
}

impl Driver {
    /// Starts the request `wanted`, a number the caller gives each request, when nothing else runs,
    /// and gives its news with that number. A request no longer wanted is stopped; it may still end
    /// later (a name being looked up cannot be stopped), and the next one starts only then: two
    /// never share the memory. A book stored just before the stop is still told. A request wanted
    /// again after a stop, as when a lost link is back, starts anew.
    pub fn step(
        &mut self,
        wanted: Option<u32>,
        start: impl FnOnce() -> Option<(Options, Job)>,
    ) -> Option<(u32, Update)> {
        if self.running.as_ref().is_some_and(|link| wanted != Some(link.id)) {
            self.stop();
        }
        if let Some(link) = &mut self.running {
            let id = link.id;
            if let Some(saved) = link.saved.take() {
                self.answered = Some(id);
                return Some((id, saved));
            }
            loop {
                let update = match link.updates.try_recv() {
                    Ok(update) => update,
                    Err(TryRecvError::Empty) => return None,
                    Err(TryRecvError::Disconnected) if self.answered == Some(id) || link.stopped => break,
                    // The thread went away without a word.
                    Err(TryRecvError::Disconnected) => Update::Failed(Failure::Network),
                };
                let saved = matches!(update, Update::Saved { .. });
                if saved || !link.stopped && !matches!(update, Update::Progress { .. }) {
                    self.answered = Some(id);
                }
                if saved || !link.stopped {
                    return Some((id, update));
                }
            }
            // The stack of the thread is free before another one starts.
            if !link.thread.is_finished() {
                return None;
            }
            self.running = None;
        }
        let id = wanted.filter(|id| self.answered != Some(*id))?;
        let (options, job) = start()?;
        match Link::start(id, options, job) {
            Ok(link) => {
                self.running = Some(link);
                None
            }
            Err(_) => {
                self.answered = Some(id);
                Some((id, Update::Failed(Failure::Network)))
            }
        }
    }

    /// Stops the request, if one runs, without waiting for it to end: [`crate::workers_running`]
    /// tells when it did. A book it stored is still told by [`Driver::step`].
    pub fn stop(&mut self) {
        if let Some(link) = &mut self.running {
            link.stopped = true;
            link.stop.store(true, Ordering::Relaxed);
            // Room for the last word of the thread, which waits for it.
            while let Ok(update) = link.updates.try_recv() {
                if matches!(update, Update::Saved { .. }) {
                    link.saved = Some(update);
                }
            }
        }
    }

    /// Whether a thread still runs, wanted or not.
    pub fn running(&self) -> bool {
        self.running.is_some()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(link) = self.running.take() {
            worker::stop_and_drain(&link.stop, Some(link.thread), &link.updates, JOIN_WAIT);
        }
    }
}

/// Dropping a [`Driver`] waits this long for its thread.
const JOIN_WAIT: Duration = Duration::from_secs(2);
