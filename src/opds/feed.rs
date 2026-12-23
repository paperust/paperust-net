//! The feed of a catalog: its title, its entries as folders and books, the links to the next
//! part and to the search.

use std::io::{self, BufRead, Read};

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use super::clean::Clean;
use crate::fetch::{Url, encode_query};

/// The longest texts kept, in bytes; longer ones are cut.
const MAX_TITLE: usize = 200;
const MAX_AUTHOR: usize = 120;
const MAX_LABEL: usize = 60;
/// The longest link followed; an entry whose link is longer has none.
pub const MAX_LINK: usize = 1024;
/// Formats of one book kept.
pub const MAX_DOWNLOADS: usize = 6;
/// Bytes of texts and links kept for one page, whatever the number of entries asked for.
pub const MAX_PAGE_BYTES: usize = 24 * 1024;
/// Markup read for one event: a tag with more attributes ends the feed there. The smallest device
/// holds it in memory whole; [`Clean`] cuts long texts and values before.
const MAX_EVENT: usize = 8 * 1024;
const MAX_DEPTH: usize = 64;

/// A window of a feed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    /// The URL of the feed, after redirects.
    pub url: String,
    pub title: String,
    /// The entries before the first one here.
    pub skipped: usize,
    pub entries: Vec<Entry>,
    /// The entries of the feed after the last one here.
    pub left: usize,
    /// The next part of the feed.
    pub next: Option<String>,
    pub search: Option<Search>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub title: String,
    pub author: String,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Another feed of the catalog, or the full entry of a book.
    Feed(String),
    /// A book in the formats the reader opens.
    Book(Vec<Download>),
    /// Nothing the reader can open: another format, a book for sale.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    pub url: String,
    pub format: Format,
    /// What the catalog calls this link; may be empty.
    pub label: String,
    /// The size in bytes, if the catalog tells.
    pub size: Option<u64>,
}

/// How a catalog is searched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Search {
    /// A link with `{searchTerms}` in it, as it is in the feed.
    Template(String),
    /// The URL of an OpenSearch description, which holds the template.
    Description(String),
}

/// The formats of books the reader opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Epub,
    Fb2,
    Fb2Zip,
    Html,
    HtmlZip,
    Txt,
    TxtZip,
    Markdown,
}

impl Format {
    /// The end of a file's name, without its first dot.
    pub fn extension(self) -> &'static str {
        match self {
            Format::Epub => "epub",
            Format::Fb2 => "fb2",
            Format::Fb2Zip => "fb2.zip",
            Format::Html => "html",
            Format::HtmlZip => "html.zip",
            Format::Txt => "txt",
            Format::TxtZip => "txt.zip",
            Format::Markdown => "md",
        }
    }

    /// The format of a link by its media type, or by the end of its path when the type says
    /// nothing (`application/zip`, `application/octet-stream`).
    pub fn of(media_type: &str, url: &str) -> Option<Self> {
        let media_type = media_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
        Some(match media_type.as_str() {
            "application/epub+zip" | "application/epub" => Format::Epub,
            "application/fb2+zip"
            | "application/x-fb2+zip"
            | "application/fb2.zip"
            | "application/fb-ebook+zip"
            | "application/x-zip-compressed-fb2"
            | "application/x-fictionbook+zip" => Format::Fb2Zip,
            "application/fb2"
            | "application/x-fb2"
            | "application/fb2+xml"
            | "application/x-fictionbook"
            | "application/x-fictionbook+xml"
            | "text/fb2+xml" => Format::Fb2,
            "text/html" | "application/html" => Format::Html,
            "application/html+zip" | "application/html.zip" => Format::HtmlZip,
            "text/plain" => Format::Txt,
            "application/txt+zip" | "application/txt.zip" => Format::TxtZip,
            "text/markdown" | "text/x-markdown" => Format::Markdown,
            ""
            | "application/octet-stream"
            | "application/zip"
            | "application/x-zip"
            | "application/x-zip-compressed" => Self::of_path(url)?,
            _ => return None,
        })
    }

    fn of_path(url: &str) -> Option<Self> {
        let path = url.split(['?', '#']).next().unwrap_or_default().to_ascii_lowercase();
        let ends = |ending: &str| path.ends_with(ending);
        Some(match () {
            () if ends(".epub") => Format::Epub,
            () if ends(".fb2.zip") || ends(".fbz") => Format::Fb2Zip,
            () if ends(".fb2") => Format::Fb2,
            () if ends(".html.zip") => Format::HtmlZip,
            () if ends(".html") || ends(".htm") => Format::Html,
            () if ends(".txt.zip") => Format::TxtZip,
            () if ends(".txt") => Format::Txt,
            () if ends(".md") => Format::Markdown,
            () => return None,
        })
    }
}

/// Not a feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAFeed;

/// Reads the feed at `url` from `source`: `count` of its entries after the first `skip`. A feed that
/// breaks off, or that is not XML from some place on, gives what stood before; what follows it is
/// not looked at.
pub fn parse(source: impl BufRead, url: &Url, skip: usize, count: usize) -> Result<Page, NotAFeed> {
    let mut reader = xml_reader(source);
    let mut buffer = Vec::new();
    let mut page = Page { url: url.to_string(), skipped: skip, ..Page::default() };
    let mut draft: Option<Draft> = None;
    // The names of the open elements that matter are told by their depth.
    let (mut depth, mut seen, mut bytes) = (0usize, 0usize, 0usize);
    let mut root = Root::None;
    let mut text = Text::None;
    let mut author_depth = None;
    // Links are relative to `xml:base`, if the feed has one.
    let mut base = url.clone();
    while let Some(event) = next_event(&mut reader, &mut buffer) {
        match &event {
            Event::Start(element) => {
                depth += 1;
                if depth > MAX_DEPTH {
                    break;
                }
                let name = element.name();
                let name = local_name(name.as_ref().as_bytes());
                if depth == 1 {
                    root = match name {
                        b"feed" => Root::Feed,
                        b"entry" => Root::Entry,
                        _ => return Err(NotAFeed),
                    };
                    if let Some(own) = attribute(element, b"xml:base").and_then(|own| url.join(&own)) {
                        base = own;
                    }
                    if root == Root::Entry {
                        draft = Some(Draft::default());
                    }
                }
                // The depth of what stands right in an entry.
                let inside = if root == Root::Entry { 2 } else { 3 };
                match (name, &mut draft) {
                    (b"entry", None) if depth == 2 && root == Root::Feed => draft = Some(Draft::default()),
                    (b"title", Some(_)) if depth == inside => text = Text::Title(depth),
                    (b"author", Some(_)) if depth == inside => author_depth = Some(depth),
                    (b"name", Some(draft)) if author_depth == Some(depth - 1) => {
                        if !draft.author.is_empty() {
                            append(&mut draft.author, ", ", MAX_AUTHOR);
                        }
                        text = Text::Author(depth);
                    }
                    (b"link", Some(draft)) if depth == inside => draft.link(element, &base),
                    (b"title", None) if depth == 2 => text = Text::Feed(depth),
                    (b"link", None) if depth == 2 => feed_link(&mut page, element, &base),
                    _ => {}
                }
            }
            Event::End(_) => {
                if text.depth() == Some(depth) {
                    text = Text::None;
                }
                if author_depth == Some(depth) {
                    author_depth = None;
                }
                let entry_depth = if root == Root::Entry { 1 } else { 2 };
                if depth == entry_depth
                    && let Some(draft) = draft.take()
                {
                    seen += 1;
                    if seen > skip {
                        let entry = draft.entry();
                        let size = entry.bytes();
                        // At least one, so that the windows get to the end.
                        let fits = page.entries.is_empty() || bytes + size <= MAX_PAGE_BYTES;
                        if page.left == 0 && page.entries.len() < count.max(1) && fits {
                            bytes += size;
                            page.entries.push(entry);
                        } else {
                            page.left += 1;
                        }
                    }
                }
                depth = depth.saturating_sub(1);
                if depth == 0 && root != Root::None {
                    break;
                }
            }
            event => {
                if let Some(more) = event_text(event) {
                    match (text, &mut draft) {
                        (Text::Title(_), Some(draft)) => append(&mut draft.title, &more, MAX_TITLE),
                        (Text::Author(_), Some(draft)) => append(&mut draft.author, &more, MAX_AUTHOR),
                        (Text::Feed(_), _) => append(&mut page.title, &more, MAX_TITLE),
                        _ => {}
                    }
                }
            }
        }
    }
    if root == Root::None {
        return Err(NotAFeed);
    }
    page.title = one_line(&page.title);
    if page.title.is_empty() && root == Root::Entry {
        page.title = page.entries.first().map(|entry| entry.title.clone()).unwrap_or_default();
    }
    page.entries.shrink_to_fit();
    Ok(page)
}

/// The template of the search for a feed of books in an OpenSearch description.
pub fn parse_search(source: impl BufRead) -> Option<String> {
    let mut reader = xml_reader(source);
    let mut buffer = Vec::new();
    let mut found = None;
    let mut depth = 0usize;
    while let Some(event) = next_event(&mut reader, &mut buffer) {
        if matches!(event, Event::End(_)) {
            depth = depth.saturating_sub(1);
        }
        let Event::Start(element) = &event else { continue };
        depth += 1;
        if depth > MAX_DEPTH {
            break;
        }
        if local_name(element.name().as_ref().as_bytes()) != b"Url" {
            continue;
        }
        let Some(template) = attribute(element, b"template").filter(|template| template.contains(TERMS)) else {
            continue;
        };
        let media_type = attribute(element, b"type").unwrap_or_default().to_ascii_lowercase();
        if media_type.starts_with("application/atom+xml") {
            return Some(template);
        }
        // A server that calls its feed plain XML; a page of HTML is no feed.
        if media_type.is_empty() || media_type.contains("xml") && !media_type.contains("html") {
            found = found.or(Some(template));
        }
    }
    found
}

/// The parameter of the words searched for.
const TERMS: &str = "{searchTerms}";

/// The URL of a search for `words` by `template`, a link in the document at `base`: the other
/// parameters of OpenSearch get their defaults, the unknown ones nothing.
pub fn search_url(base: &Url, template: &str, words: &str) -> Option<Url> {
    let mut link = String::new();
    let mut rest = template;
    while let Some((before, after)) = rest.split_once('{') {
        let (parameter, after) = after.split_once('}')?;
        link.push_str(before);
        match parameter.trim_end_matches('?') {
            "searchTerms" => link.push_str(&encode_query(words)),
            "startPage" | "startIndex" if !parameter.ends_with('?') => link.push('1'),
            "count" if !parameter.ends_with('?') => link.push_str("20"),
            "language" if !parameter.ends_with('?') => link.push('*'),
            "inputEncoding" | "outputEncoding" => link.push_str("UTF-8"),
            _ => {}
        }
        rest = after;
    }
    link.push_str(rest);
    base.join(&link)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Root {
    None,
    Feed,
    /// The full entry of one book, as a document of its own.
    Entry,
}

/// The text being read, with the depth of its element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Text {
    None,
    Feed(usize),
    Title(usize),
    Author(usize),
}

impl Text {
    fn depth(self) -> Option<usize> {
        match self {
            Text::None => None,
            Text::Feed(depth) | Text::Title(depth) | Text::Author(depth) => Some(depth),
        }
    }
}

/// An entry while it is read.
#[derive(Default)]
struct Draft {
    title: String,
    author: String,
    downloads: Vec<Download>,
    /// A link to a book, though to none the reader opens.
    acquisition: bool,
    /// The best link to a feed so far.
    feed: Option<(u8, String)>,
}

/// The link relation of a book, and with an ending those of its sale, loan and sample.
const ACQUISITION: &str = "http://opds-spec.org/acquisition";

impl Draft {
    fn link(&mut self, element: &BytesStart, base: &Url) {
        let rel = attribute(element, b"rel").unwrap_or_default();
        let media_type = attribute(element, b"type").unwrap_or_default();
        let Some(url) = attribute(element, b"href").and_then(|href| joined(base, &href)) else { return };
        if let Some(kind) = rel.strip_prefix(ACQUISITION) {
            self.acquisition = true;
            if matches!(kind, "" | "/" | "/open-access")
                && self.downloads.len() < MAX_DOWNLOADS
                && let Some(format) = Format::of(&media_type, &url)
            {
                let label = attribute(element, b"title").map(|title| cut(&one_line(&title), MAX_LABEL));
                let size = attribute(element, b"length").and_then(|length| length.trim().parse().ok());
                self.downloads.push(Download { url, format, label: label.unwrap_or_default(), size });
            }
            return;
        }
        if !media_type.trim_start().to_ascii_lowercase().starts_with("application/atom+xml") {
            return;
        }
        let rank = match rel.as_str() {
            "self" => return,
            "subsection" => 4,
            "" | "collection" => 3,
            rel if rel.starts_with("http://opds-spec.org/") => 3,
            "alternate" => 2,
            _ => 1,
        };
        if self.feed.as_ref().is_none_or(|(best, _)| rank > *best) {
            self.feed = Some((rank, url));
        }
    }

    fn entry(self) -> Entry {
        let kind = match (self.downloads.is_empty(), self.acquisition, self.feed) {
            (false, _, _) => Kind::Book(self.downloads),
            // The full entry may have the links this one left out.
            (true, false, Some((_, url))) => Kind::Feed(url),
            _ => Kind::Other,
        };
        Entry { title: one_line(&self.title), author: one_line(&self.author), kind }
    }
}

impl Page {
    /// About how much memory it takes.
    pub fn bytes(&self) -> usize {
        let links = self.url.len() + self.title.len() + self.next.as_ref().map_or(0, String::len);
        size_of::<Self>() + links + self.entries.iter().map(Entry::bytes).sum::<usize>()
    }
}

impl Entry {
    /// The bytes of its texts and links.
    fn bytes(&self) -> usize {
        let links = match &self.kind {
            Kind::Feed(url) => url.len(),
            Kind::Book(downloads) => {
                downloads.iter().map(|download| download.url.len() + download.label.len() + size_of::<Download>()).sum()
            }
            Kind::Other => 0,
        };
        size_of::<Self>() + self.title.len() + self.author.len() + links
    }
}

/// Where `href` leads; none if that is longer than [`MAX_LINK`] once percent-encoded.
fn joined(base: &Url, href: &str) -> Option<String> {
    base.join(href).map(|url| url.to_string()).filter(|url| url.len() <= MAX_LINK)
}

/// A link of the feed itself.
fn feed_link(page: &mut Page, element: &BytesStart, base: &Url) {
    let rel = attribute(element, b"rel").unwrap_or_default();
    let Some(href) = attribute(element, b"href") else { return };
    match rel.as_str() {
        "next" => page.next = joined(base, &href),
        "search" => {
            let media_type = attribute(element, b"type").unwrap_or_default().to_ascii_lowercase();
            if media_type.starts_with("text/html") {
                // The search of the site, which gives a page and no feed.
            } else if href.contains(TERMS) {
                // A template says at once what a description says in another document.
                page.search = Some(Search::Template(href));
            } else if media_type.starts_with("application/opensearchdescription+xml") && page.search.is_none() {
                page.search = joined(base, &href).map(Search::Description);
            }
        }
        _ => {}
    }
}

/// `source` as far as one event may read; [`Budget::renew`] before each.
struct Budget<R> {
    source: R,
    left: usize,
}

impl<R: BufRead> Read for Budget<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let got = self.fill_buf()?;
        let count = got.len().min(out.len());
        out[..count].copy_from_slice(&got[..count]);
        self.consume(count);
        Ok(count)
    }
}

impl<R: BufRead> BufRead for Budget<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        let got = self.source.fill_buf()?;
        if self.left == 0 && !got.is_empty() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        Ok(&got[..got.len().min(self.left)])
    }

    fn consume(&mut self, count: usize) {
        self.left = self.left.saturating_sub(count);
        self.source.consume(count);
    }
}

fn xml_reader<R: BufRead>(source: R) -> Reader<Budget<Clean<R>>> {
    let mut reader = Reader::from_reader(Budget { source: Clean::new(source), left: MAX_EVENT });
    let config = reader.config_mut();
    config.expand_empty_elements = true;
    config.check_end_names = false;
    config.allow_unmatched_ends = true;
    // `Tom & Jerry`.
    config.allow_dangling_amp = true;
    reader
}

/// The next event; `None` at the end, and where the document cannot be read on.
fn next_event<'a, R: BufRead>(reader: &mut Reader<Budget<R>>, buffer: &'a mut Vec<u8>) -> Option<Event<'a>> {
    buffer.clear();
    reader.get_mut().left = MAX_EVENT;
    match reader.read_event_into(buffer) {
        Ok(Event::Eof) | Err(_) => None,
        Ok(event) => Some(event),
    }
}

fn local_name(name: &[u8]) -> &[u8] {
    name.rsplit(|byte| *byte == b':').next().unwrap_or(name)
}

/// The value of an attribute with its references expanded; none if it is longer than
/// [`MAX_LINK`].
fn attribute(element: &BytesStart, key: &[u8]) -> Option<String> {
    let found =
        element.attributes().with_checks(false).flatten().find(|attribute| attribute.key.as_ref().as_bytes() == key)?;
    let value = found.value.as_bytes();
    if value.len() > MAX_LINK {
        return None;
    }
    let value = String::from_utf8_lossy(value);
    let mut out = String::with_capacity(value.len());
    let mut rest = value.as_ref();
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        match after.split_once(';').and_then(|(name, after)| Some((reference(name)?, after))) {
            Some((character, after)) => {
                out.push(character);
                rest = after;
            }
            // A bare `&` between the parameters of a query.
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Some(out)
}

/// The character of a reference, given without `&` and `;`.
fn reference(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code)
        }
    }
}

fn event_text(event: &Event) -> Option<String> {
    match event {
        Event::Text(text) => Some(String::from_utf8_lossy(text.as_bytes()).into_owned()),
        Event::CData(text) => Some(String::from_utf8_lossy(text.as_bytes()).into_owned()),
        Event::GeneralRef(name) => reference(&String::from_utf8_lossy(name.as_bytes())).map(String::from),
        _ => None,
    }
}

/// Appends `more` to `text` up to `limit` bytes, not cutting a character.
fn append(text: &mut String, more: &str, limit: usize) {
    for character in more.chars() {
        // White space at the start and runs of it are left out, so that they take no room.
        if character.is_whitespace() && (text.is_empty() || text.ends_with(' ')) {
            continue;
        }
        if text.len() + character.len_utf8() > limit {
            return;
        }
        text.push(if character.is_whitespace() { ' ' } else { character });
    }
}

/// `text` as a line for the screen: no control characters, no space at its ends.
fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    append(&mut out, text, usize::MAX);
    out.retain(|character| !character.is_control());
    out.truncate(out.trim_end().len());
    out
}

fn cut(text: &str, limit: usize) -> String {
    let mut out = String::new();
    append(&mut out, text, limit);
    out
}
