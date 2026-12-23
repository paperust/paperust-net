# paperust-net

Network services: HTTP server core, Calibre wireless device, LocalSend receiver, IPP printer, OPDS catalogs, mDNS and SNTP.

The network layer of [Paperust](https://github.com/paperust/paperust), an independent firmware
for Xteink e-paper readers. The protocol cores do no I/O of their own: bytes come and go through
a transport trait, the clock and the randomness are inputs, and files go to the card through
checked paths, so the same code runs on the device (Rust `std` on ESP-IDF), in the PC simulator
and in tests with scripted peers. `std::net` runners put each service on a thread of its own.
The firmware (`firmware/paperust-fw`) and the simulator (`bins/paperust-sim`) of the paperust
repository run these services when
[paperust-app](https://github.com/paperust/paperust/tree/main/crates/paperust-app) asks for one (`Shell::service`); the reader's
web file manager on top of the HTTP core is
[paperust-web](https://github.com/paperust/paperust/tree/main/crates/paperust-web).

## Features

- **HTTP core** (`http_core`): the one HTTP/1.1 layer under the web server, LocalSend, IPP and
  the Calibre session. `Transport` is the byte stream of one peer with bounded waits
  (implemented for `TcpStream`, and for `Socket`, which sees a service's stop flag within
  `STOP_CHECK`); `Conn` buffers it, with a stall limit per read, a wait per write, an optional
  deadline budget that grows with the bytes moved (`with_budget`) and a cap on the bytes read
  (`with_read_cap`). `Conn::read_head` reads and checks the request line and header fields as a
  whole (`parse_head`, framing by RFC 9112: one `Content-Length`, or `Transfer-Encoding:
  chunked` alone, anything ambiguous refused) and `Body` reads an identity or chunked body
  (`ChunkDecoder`, decoded in place in the connection's buffer) as slices of that buffer.
- **Web server** (`http`): on the HTTP core, one request per connection, with query and form
  arguments and multipart uploads handed to an `UploadSink` in whole slices (the boundary is
  found with `memchr::memmem`, also across reads); the application implements `http::Handler`.
  `http::read_request` reads a request without answering it, for a server that keeps the
  connection and answers later with `http::write_response` (a long poll). `Handler::accepts`
  sees the headers before the body and may refuse the request then, so that no body is read
  for a client without credentials; `Expect: 100-continue` is answered once it is accepted.
  `http::server::Link` runs a `Site` (a handler with news for the main loop, such as the files
  it deleted) on a thread of its own, one connection at a time; the main loop polls its news
  and a note of each connection served (`Event::Served`, the peer and the time, for a log).
  After each answer the thread closes its side and reads what the client still sends for up
  to 200 ms, so that the answer is not lost to a reset; a stopping service writes nothing
  more of an upload (`Transport::is_stopped`); a hook (`Options::at_end`) runs on the thread
  as it ends. A connection on which the peer sent nothing is closed without an answer.
- **Names and the card** (`names`, `card`): the checks of the names and paths a browser or a
  sender gives, and `card::Card`, which receives a file into a temporary file in the reader's
  data folder (`card::DATA_DIR`) and renames it into place when complete. `card::note_place` and
  `card::forget_place` record a replacement in progress, and `card::sweep` clears temporary files
  and puts back a file moved aside by a power loss (a card path, or a file of the data folder
  such as an uploaded font).
- **JSON** (`json`): `json::Scanner`, a validating scanner with a depth limit that keeps only
  what its caller asks for (LocalSend reads with it), and `json::lenient`, the key search of the
  Calibre C client, which finds `"key":` anywhere and never fails; both decode escapes alike.
- **Calibre** wireless device client (`calibre`): UDP discovery, the length-prefixed JSON
  session of Calibre's smart device driver with the SHA-1 password answer, books streamed to
  storage below the books folder and deleted on request, and a device uuid kept on the card.
- **LocalSend** protocol v2 receiver (`localsend`): multicast announces, the HTTP API on
  port 53317, prepare-upload, sessions and tokens bound to the sender, file name sanitization
  and collision names (` (1)` to ` (99)`). Over HTTPS too when the platform brings its TLS
  (`localsend::net::Tls`): the announce then names `https` and the fingerprint of the certificate,
  and the port takes both, told apart by the first byte.
- **IPP** printer (`ipp`): the HTTP loop with identity and chunked bodies, the IPP request parser
  and response writer, the printer object, streaming Apple (URF) and PWG raster decoding, and
  page scaling with Floyd-Steinberg dithering into 1-bit pages. Each complete page of a job
  waits in a closed temporary file; when the job is accepted the pages take the next free names
  `print-NNNNNN.bmp` in order, and one `Printed` update lists them. A page that cannot be
  staged (no room) makes the job print nothing; a page that cannot take its place keeps the
  pages before it and drops the rest, and the update lists the pages kept (`PrintFailed` if
  none).
- **mDNS / DNS-SD** responder (`mdns`, RFC 6762 and 6763): one responder on port 5353 for the
  host name (`paperust.local`: an A record and an NSEC that says there is no other address) and
  a registry of services, each one instance of a type with subtypes and TXT entries (the web
  server as `_http._tcp`, the printer as `_ipp._tcp` with the `_universal` subtype, from
  `ipp::net::advertisement`). `mdns::wire` is the packet codec; `mdns::Responder` is the
  protocol without sockets (packets and the time in, packets to send out): it probes its names
  three times, 250 ms apart, renames a name another device has (`paperust-2.local`,
  `Paperust (2)`), settles simultaneous probes by the tiebreak of RFC 6762, 8.2, announces
  twice, a second apart, probes again on a conflicting record seen later, answers with
  known-answer suppression (at once for unique records and unicast questions, after 20 to
  120 ms when a shared record is in the answer; legacy resolvers get their id and questions
  back), multicasts a record at most once a second (`MULTICAST_GAP`; a probe of our name is
  answered at once, unicast questions are not limited), and says goodbye (TTL 0) for a removed
  service and when it stops: answers still waiting that hold the removed service's records are
  dropped, the others go, and a goodbye never waits behind the 8 queued answers. `mdns::Advertiser`
  runs it on a non-blocking `std::net` socket stepped by the owner's loop. Not done: holding an
  answer back for known answers that span several packets (TC), duplicate answer suppression,
  IPv6.
- **SNTP** client (`sntp`) for the clock.
- **Downloads** (`fetch`): a `GET` that follows up to 5 redirects (never from `https` to `http`) and
  hands the body out in slices up to a size the caller sets; a body without a size is refused. TLS
  is the platform's, through the `Connect` trait; `Plain` speaks `http` alone. `fetch::fetch` takes
  a `Request` with an `Accept` header and a password (`Basic`, sent to its own scheme, host and port
  alone, also across redirects), and `Url::join` resolves the links of a document (RFC 3986).
- **OPDS catalogs** (`opds`): `opds::feed` reads an OPDS 1.x feed or a single entry event by event,
  at most 24 KiB of markup at a time, and gives a window of its entries (folders, books with the
  formats the reader opens, or neither), the next part and the search (a template in the feed or
  an OpenSearch description). A feed that breaks off gives what stood before. `opds::net::Driver`
  runs one request at a time on a thread: a feed (up to 4 MiB) goes through a temporary file, a
  book (up to 100 MiB) into the books folder as `Author - Title.epub`, a new name for each copy; its
  first bytes must be those of its format. Not supported: OPDS 2.0 (JSON), facets, borrowing and
  buying, Digest passwords.
- **Runners** (`http::server`, `calibre::net`, `localsend::net`, `ipp::net`, `opds::net`, `sntp`): each service over
  `std::net` sockets on a thread with a stop flag; the main loop polls a `Link` (or steps a
  `Driver`) for updates from a bounded queue of 32, and `workers_running` tells when the card
  can be unmounted. `card::sweep` clears temporary files left by a power loss.

## Limits and security

Everything from the network is hostile. Every buffer has a fixed bound, most of them those of
the matching code of PapyriX, and file data streams to the card instead of being held whole.

- HTTP core (`http_core`), the same for every service:

  | Limit | Value | Over it |
  | --- | --- | --- |
  | Head (request line, fields, blank line), `MAX_HEAD` | 8 KiB | 431 |
  | Request target, `MAX_TARGET` | 4096 bytes | 414 |
  | Method, `MAX_METHOD` | 16 bytes | 400 |
  | Header fields, `MAX_HEADERS` | 64 | 431 |
  | Whole head, `HEAD_WAIT` | 5 s | 408 |
  | One read (a stalled peer), `STALL` | 5 s | 408 in the head, else connection closed |
  | One write, `WRITE_WAIT` | 10 s | connection closed |
  | Chunk size line, `MAX_CHUNK_LINE` | 127 bytes | 400 |
  | Trailer fields, `MAX_TRAILERS` | 32 | 400 |
  | Connection buffer, `BUFFER` | 4 KiB, growing to 8 KiB for a head | |

  Only `HTTP/1.1` and `HTTP/1.0`; a bare CR, a control byte in a field, a field name that is
  not a token, two `Content-Length`s, a `Transfer-Encoding` other than a lone `chunked`, or
  both framings are refused with 400.
- Per service: body size, connection budget and keep-alive.

  | Service | Body | Connection | Keep-alive |
  | --- | --- | --- | --- |
  | Web (`http`) | form fields 16 KiB (`MAX_POST_ARG_LEN`), url-encoded body 16 KiB, files streamed | budget of the caller (the reader: 30 s plus 1 s per 4 KiB) | no: one request |
  | LocalSend | JSON 16 KiB; a file of exactly its announced size, at most 256 MiB | 120 s | no: one request |
  | IPP | `max_job_bytes` (8 MiB by default) plus `ATTRIBUTE_HEADROOM` (64 KiB) of attributes | 120 s | yes: 64 requests (`MAX_REQUESTS`) |
  | Calibre | messages 1 MiB, books 100 MiB | idle 5 min | (not HTTP) |

- Web server (`http`): `MAX_QUERY_ARGS` (256) query arguments, `MAX_POST_ARGS` (32) form fields
  (later ones are read past and ignored), the `boundary` parameter found by its name,
  multipart boundaries of `MAX_BOUNDARY_LEN` (70), part header lines of `MAX_LINE_LEN`
  (4 KiB), and `MAX_PART_WAIT` (5 s) for the headers of a part and the value of a field.
- Names and paths (`names`): names of at most `MAX_FILE_NAME_BYTES` (255), paths of at most
  `MAX_FILE_PATH_BYTES` (1023), valid UTF-8, no hidden, `.` or `..` components, backslashes or
  control bytes; `is_safe_web_path` guards every write of every receiver.
- Calibre: messages of at most `MAX_MSG_LEN` (1 MiB), books of at most `MAX_BOOK_SIZE`
  (100 MiB) in `FILE_CHUNK_SIZE` (4 KiB) pieces, 20 discovery broadcasts 500 ms apart, a session
  ended after 5 minutes without a message (`calibre::net::IDLE_LIMIT`).
- LocalSend: `MAX_FILES` (16) per session, files of at most `MAX_FILE_BYTES` (256 MiB), a
  session idle for 60 s expires; the first byte of a connection within 5 s, its TLS handshake
  bounded by the platform; request targets of `MAX_TARGET_LEN` (the longest the API has,
  else 414), JSON bodies read to a nesting depth of `MAX_DEPTH` (10).
- IPP: pages of at most `MAX_WIDTH_PX` × `MAX_HEIGHT_PX` (2560 × 4096), one row buffer, so
  memory does not depend on page or job size; `ipp::net::MAX_PAGES` (64, as many printouts as
  the reader's printer screen pages through) pages printed per job, the rest drained; responses
  of `RESPONSE_CAP` (4 KiB).
- Given a `card::FreeSpace` measure, LocalSend and the printer refuse a file that would leave
  less than `card::FREE_RESERVE` (16 MiB) free on the card.
- mDNS: packets read of at most `MAX_PACKET` (1500 bytes), names of at most 255 bytes through
  at most 16 compression pointers, each pointing strictly back; at most 16 questions and 48
  records of a packet kept; replies of at most `wire::MAX_PACKET_OUT` (1400 bytes), 512 to a
  legacy resolver; at most 8 answers waiting and 4 services; packets from outside the device's
  subnet are ignored, so the responder cannot be made to send to a third party.
- SNTP: at most two addresses per server, 3 s per address, `TOTAL_WAIT` (10 s) in all; an answer
  counts only with our own transmit timestamp echoed, a stratum of 1 to 15 and a time from 2025
  to 2100.
- Passwords (Calibre) stay out of `Debug` output and logs.
- Tokens, ids and nonces (LocalSend sessions and tokens, the Calibre and printer uuids, the
  SNTP nonce, the names of backups) come from `fill_random`: the system's generator through
  `getrandom`, which is `esp_fill_random` under ESP-IDF, truly random on the ESP32 family while
  the radio is on, which is when the services run. A failing generator panics rather than give
  guessable tokens; no supported system has one that can fail.
- `unsafe_code = "forbid"` for the whole workspace; there is no `unwrap` or `expect` outside the
  tests. Every parser of bytes from the network is fuzzed (see [Fuzzing](#fuzzing)).

## Usage

The HTTP core with a handler of one route, on a plain `TcpListener`:

```rust
use std::net::TcpListener;
use std::time::Duration;

use paperust_net::http::{Handler, Request, Response, UploadSink, serve};
use paperust_net::http_core::Conn;

struct Hello;

impl UploadSink for Hello {
    fn start(&mut self, _request: &Request, _file_name: &[u8]) {}
    fn write(&mut self, _data: &[u8]) {}
    fn end(&mut self) {}
    fn abort(&mut self) {}
}

impl Handler for Hello {
    fn takes_upload(&self, _request: &Request) -> bool {
        false
    }

    fn handle(&mut self, request: &Request) -> Response {
        Response::text(200, format!("hello from {}", request.path))
    }
}

fn main() -> std::io::Result<()> {
    let listener = TcpListener::bind("0.0.0.0:8080")?;
    for stream in listener.incoming() {
        // 30 s per connection, plus a second for each 4 KiB moved.
        let mut conn = Conn::new(stream?).with_budget(Duration::from_secs(30), 4096);
        serve(&mut conn, &mut Hello);
    }
    Ok(())
}
```

## Building and testing

All tools come from the Nix dev shell (`flake.nix`).

```sh
nix develop -c just check     # cargo fmt --check, clippy -D warnings, tests
nix develop -c just test      # tests only
nix develop -c just fuzz-all 60  # fuzz every target for 60 s (see below)
```

The other Paperust libraries are git dependencies on `github.com/paperust/*`. To build this
crate, check out every library repository next to this one (Cargo loads every patch, so all of
them must be present) and run `nix develop -c just siblings` once in the
[paperust](https://github.com/paperust/paperust) checkout. It installs the shared Cargo
configuration as `.cargo/config.toml` in the parent directory, which patches the git
dependencies to the sibling checkouts and sets the test-data directories that tests read from
other repositories. See [Development setup](https://github.com/paperust/paperust#development-setup)
and [Library repositories](https://paperust-site.paperust.workers.dev/developers/building/#library-repositories).

The tests of this crate read none of the test-data directories (`PAPERUST_FORMATS_DIR`,
`PAPERUST_IMAGE_DIR`).

CI (`.github/workflows/check.yaml`) checks out every library repository and the `tools/siblings`
folder of the paperust repository next to this one, installs the shared
configuration and runs `nix develop -c just check`.

## Test data

The crate has no goldens. Its tests follow the C++ unit tests of
PapyriX, one Rust test per C++ block, with the C++ expectation messages:

| C++ tests | Rust tests |
| --- | --- |
| `IppTest.cpp` | `tests/ipp.rs` |
| `LocalsendTest.cpp` | `tests/localsend.rs` |
| `WebFileNameValidationTest.cpp` | `tests/names.rs` |

The Calibre client has no C++ tests: `tests/calibre.rs` replays scripted sessions through an
in-memory transport and compares the replies byte for byte with what the format strings of the C
client produce. The `*_net.rs` tests run the Calibre, LocalSend, IPP and SNTP runners
over real sockets on localhost against fake peers (the IPP test reads the printouts back with
paperust-image). `tests/mdns.rs` runs the responder on a clock it moves: probes, renames after
a conflict while probing and after one later, the tiebreak, announcements, answers (browsing,
subtypes, the type list, unicast and legacy questions, NSEC for AAAA, known answers),
goodbyes, and the queries of macOS, Windows, Android and Avahi as their resolvers form them,
then over a socket on loopback. `tests/http_core.rs` holds the
conformance cases of the HTTP core: request lines and fields, framing, pipelined requests split
at every byte, oversized and slow heads, chunked bodies however they are split (and their edge
cases: extensions, trailers, overflowing sizes, truncation). `tests/http.rs` finds a multipart
boundary split at every offset, aborts a truncated upload, cuts off a trickled form, finds the
boundary by its name, ignores form fields past the limit, writes nothing more of an upload once
its service stops, reads requests without answering them, answers them later, refuses one before its body, runs out a connection budget (also
against a slow client and one that does not read, over real sockets), and stops the server
thread while a client hangs.

## Fuzzing

`fuzz/` is a separate Cargo workspace for `cargo fuzz`, with a target for every parser of bytes
from the network. Most read their input in pieces of a size its first byte picks, and check that
the pieces change nothing.

- `head`: arbitrary bytes as a head, to `http_core::parse_head` and through `Conn::read_head`;
  both must agree.
- `chunked`: arbitrary bytes as a chunked body, decoded whole, in pieces, and in place through
  `http_core::Body` over a small buffer; all three must agree.
- `http`: arbitrary bytes as a request to `http::serve` in small reads, with a handler that
  takes every upload and answers every request: the request line, the headers, the query and
  the multipart forms. The routes of the reader's web file manager are fuzzed in
  [paperust-web](https://github.com/paperust/paperust/tree/main/crates/paperust-web).
- `mdns`: arbitrary bytes as an mDNS packet, parsed, then given to a responder that owns its
  names as a query or a response, from the group's port and from a legacy resolver; whatever
  it sends must parse and stay within its limit.
- `ipp`: arbitrary bytes as HTTP requests to the printer (`ipp::http::HttpConnection`): the
  attributes, then URF or PWG raster through the scaler. Every row must land in the letterbox
  of the page, every page must end, and every IPP response must parse again.
- `ipp_attributes`: arbitrary bytes to `ipp::parser::parse`: the fields stay within their
  buffers and the document is left unread; a request the response writer encodes from the input
  must parse back to its fields.
- `raster`: arbitrary bytes to `ipp::raster::RasterDecoder`: every page begins and ends once,
  rows have its width and no page gets more rows than its height; a gray page from the input,
  encoded as URF by the target, must decode to its rows.
- `localsend_json`: arbitrary bytes to `localsend::json::parse_prepare`: a cap keeps a prefix of
  the entries, and the entries written back as JSON (escaped in several ways) read the same.
- `localsend_query`: arbitrary bytes as a request target to `localsend::http`: values fit their
  buffers, and a value percent-encoded into a target reads back the same.
- `calibre`: arbitrary bytes as what Calibre sends to a `calibre::session::Session` over an
  in-memory card: every reply is a well-formed message, every file opened is closed and lies in
  the books folder, and a book told arrived whole.
- `calibre_json`: arbitrary bytes to the key search of `json::lenient`, the `lpaths` of a
  deletion, the escape of an error text, the book metadata and the discovery answer.
- `sntp`: arbitrary bytes as an SNTP answer: a time taken is in range; an answer built with every
  check met gives the time it carries, and only for its nonce.
- `names`: arbitrary bytes as a name and a path from a browser: a name prepared prepares to
  itself, a path prepared is safe, and a valid name appended to it makes a safe path.

```sh
nix develop -c just fuzz-all 120 # every target for 120 s
nix develop -c just fuzz         # every target for 300 s
nix develop -c just fuzz 60 http # named targets for 60 s
```

The recipe runs the targets in parallel on the stable `rustc` of the dev shell
(`RUSTC_BOOTSTRAP=1`) without a sanitizer (`-s none`): the crate has no `unsafe` code, so the
fuzzer looks for panics, hangs and memory growth, with `-rss_limit_mb=256` and `-timeout=10` per
input. `fuzz/seeds.py` writes seeds made from the test vectors to `fuzz/seeds/<target>`; the
corpus grows in `fuzz/corpus/<target>` (neither is committed), findings land in
`fuzz/artifacts/<target>` and logs in `fuzz/logs`. Once CI runs, it is to run `just fuzz-all`
with a short budget.

## Paperust dependencies

Normal dependencies: [paperust-text](https://github.com/paperust/paperust-text) (NFC of file
names) and [paperust-image](https://github.com/paperust/paperust-image) (the BMP header of the
printouts, which the tests read back with it). Outside Paperust: `memchr` (the multipart boundary
search; the firmware already has it through `quick-xml` and `serde_json`).

Used by [paperust](https://github.com/paperust/paperust): paperust-web, the firmware
(`firmware/paperust-fw`) and the simulator (`bins/paperust-sim`).

## Documentation

- [Architecture: repositories](https://paperust-site.paperust.workers.dev/developers/architecture/#repositories)
- [Architecture: the application](https://paperust-site.paperust.workers.dev/developers/architecture/#the-application)
- [Features: network](https://paperust-site.paperust.workers.dev/features/#network)
- [Wi-Fi and file transfer](https://paperust-site.paperust.workers.dev/guides/wifi-file-transfer/)
- [Calibre](https://paperust-site.paperust.workers.dev/guides/calibre/)
- [LocalSend](https://paperust-site.paperust.workers.dev/guides/localsend/)
- [Printing](https://paperust-site.paperust.workers.dev/guides/printing/)
- [Clock: time sync](https://paperust-site.paperust.workers.dev/guides/clock/#time-sync)
- [Simulator: network in the simulator](https://paperust-site.paperust.workers.dev/developers/simulator/#network-in-the-simulator)
- [Verification: fuzzing](https://paperust-site.paperust.workers.dev/developers/verification/#fuzzing)

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. It contains code derived from PapyriX
(https://github.com/bigbag/papyrix-reader, MIT, Copyright (c) 2026 Pavel Liashkov); see
[NOTICE](NOTICE).
