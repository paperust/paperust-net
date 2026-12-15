# paperust-net

Network services: web server, Calibre wireless device, LocalSend receiver, IPP printer, mDNS and SNTP.

The network layer of [Paperust](https://github.com/paperust/paperust), an independent firmware
for Xteink e-paper readers. The protocol cores do no I/O of their own: bytes come and go through
a transport trait, the clock and the randomness are inputs, and files go to the card through
checked paths, so the same code runs on the device (Rust `std` on ESP-IDF), in the PC simulator
and in tests with scripted peers. `std::net` runners put each service on a thread of its own.
The firmware (`firmware/paperust-fw`) and the simulator (`bins/paperust-sim`) of the paperust
repository run these services when
[paperust-app](https://github.com/paperust/paperust/tree/main/crates/paperust-app) asks for one (`Shell::service`).

## Features

- **File web server** (`http`, `server`, `names`, `card`): an HTTP/1.1 server over any byte
  stream (`http::Connection`, implemented for `TcpStream`), one request per connection, and the
  routes of the reader's web page as `server::Server`: the page itself, `/api/status`,
  `/api/files`, `/download`, `/upload`, `/mkdir`, `/delete`, `/rename`, and the upload and
  removal of a translation file and of `/firmware.bin`. The page (`assets/app.html`) is gzipped
  into the binary at build time (`build.rs`) and served with an `ETag`. Uploads go to a temporary
  file in the data folder and are renamed into place when complete; deleted paths are reported
  by `Server::take_deleted`. `Server::restrict_origins` and `Server::restrict_hosts` refuse
  requests from pages of other origins and DNS rebinding. `Server::require_code` answers only
  requests that carry an access code (the `paperust_code` cookie the page sets after
  `/?code=`, or the `X-Paperust-Code` header); the page itself loads without it and asks for
  the code.
- **Calibre** wireless device client (`calibre`): UDP discovery, the length-prefixed JSON
  session of Calibre's smart device driver with the SHA-1 password answer, books streamed to
  storage below the books folder and deleted on request, and a device uuid kept on the card.
- **LocalSend** protocol v2 receiver (`localsend`): multicast announces, the plain HTTP API on
  port 53317, prepare-upload, sessions and tokens bound to the sender, file name sanitization
  and collision names (` (1)` to ` (99)`).
- **IPP** printer (`ipp`): the HTTP loop with identity and chunked bodies, the IPP request parser
  and response writer, the printer object, streaming Apple (URF) and PWG raster decoding, and
  page scaling with Floyd-Steinberg dithering into 1-bit pages, saved as BMP printouts.
- **mDNS / DNS-SD** responder for one service instance (`mdns`), used to advertise the printer
  as `_ipp._tcp` with the `_universal` subtype.
- **SNTP** client (`sntp`) for the clock.
- **Runners** (`calibre::net`, `localsend::net`, `ipp::net`, `sntp`): each service over
  `std::net` sockets on a thread with a stop flag; the main loop polls a `Link` (or steps a
  `Driver`) for updates from a bounded queue of 32, and `workers_running` tells when the card
  can be unmounted. `card::sweep` clears temporary files left by a power loss.

## Limits and security

Everything from the network is hostile. Every buffer has a fixed bound, most of them those of
the matching code of PapyriX, and file data streams to the card instead of being held whole.

- Web server (`http`): lines and request targets of at most `MAX_LINE_LEN` and `MAX_URI_LEN`
  (4 KiB), `MAX_QUERY_ARGS` (256) query arguments, `MAX_POST_ARGS` (32) form fields of at most
  `MAX_POST_ARG_LEN` (16 KiB), multipart boundaries of `MAX_BOUNDARY_LEN` (70), `MAX_LINE_WAIT`
  (5 s) per line and `MAX_HEADER_WAIT` (10 s) for the request line and all headers together.
- Access code: compared in constant time; after `server::MAX_WRONG_CODES` (10) wrong codes a
  server refuses every request until a new one starts. Requests without a code do not count.
- Names and paths (`names`): names of at most `MAX_FILE_NAME_BYTES` (255), paths of at most
  `MAX_FILE_PATH_BYTES` (1023), valid UTF-8, no hidden, `.` or `..` components, backslashes or
  control bytes; `is_safe_web_path` guards every write of every receiver, and `Server` maps any
  path that is not plain names to one on which every `std::fs` call fails.
- Calibre: messages of at most `MAX_MSG_LEN` (1 MiB), books of at most `MAX_BOOK_SIZE`
  (100 MiB) in `FILE_CHUNK_SIZE` (4 KiB) pieces, 20 discovery broadcasts 500 ms apart, a session
  ended after 5 minutes without a message (`calibre::net::IDLE_LIMIT`).
- LocalSend: `MAX_FILES` (16) per session, files of at most `MAX_FILE_BYTES` (256 MiB), a
  session idle for 60 s expires; request lines and headers of 320 bytes, `HeaderParser::MAX_LINES`
  (32) headers, chunk lines of 127 bytes, JSON bodies of 16 KiB read to a nesting depth of
  `MAX_DEPTH` (10); a read that stalls for 2.5 s or a connection longer than 120 s ends.
- IPP: pages of at most `MAX_WIDTH_PX` × `MAX_HEIGHT_PX` (2560 × 4096), one row buffer, so
  memory does not depend on page or job size; at most 64 headers and 64 requests per connection,
  responses of `RESPONSE_CAP` (4 KiB), a read stall of 2.5 s and 120 s per connection.
- Given a `card::FreeSpace` measure, LocalSend and the printer refuse a file that would leave
  less than `card::FREE_RESERVE` (16 MiB) free on the card.
- mDNS: packets of at most `MAX_PACKET` (1500 bytes), replies of at most `MAX_REPLY` (512), at
  most 16 compression pointers and 16 questions; packets from outside the device's subnet are
  ignored.
- SNTP: at most two addresses per server, 3 s per address, `TOTAL_WAIT` (10 s) in all; an answer
  counts only with our own transmit timestamp echoed, a stratum of 1 to 15 and a time from 2025
  to 2100.
- Passwords (Calibre) stay out of `Debug` output and logs.
- `unsafe_code = "forbid"` for the whole workspace; there is no `unwrap` or `expect` outside the
  tests. The HTTP server is fuzzed (see [Fuzzing](#fuzzing)).

## Usage

The web server over a card mounted at `/sdcard`, on a plain `TcpListener`:

```rust
use std::net::TcpListener;

use paperust_net::http::serve;
use paperust_net::server::{Host, Server, Status};

struct Device;

impl Host for Device {
    fn status(&self) -> Status {
        Status { version: "0.1.0".into(), ip: "192.168.1.20".into(), ..Status::default() }
    }
}

fn main() -> std::io::Result<()> {
    let mut server = Server::new("/sdcard", Device);
    let listener = TcpListener::bind("0.0.0.0:8080")?;
    for stream in listener.incoming() {
        serve(&mut stream?, &mut server);
    }
    Ok(())
}
```

## Building and testing

All tools come from the Nix dev shell (`flake.nix`).

```sh
nix develop -c just check     # cargo fmt --check, clippy -D warnings, tests
nix develop -c just test      # tests only
nix develop -c just fuzz 60   # fuzz the HTTP server for 60 s (see below)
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
`PAPERUST_FONTS_DIR`, `PAPERUST_IMAGE_DIR`).

CI (`.github/workflows/check.yaml`) checks out every library repository and the `tools/siblings`
folder of the paperust repository next to this one (with `SIBLINGS_TOKEN`), installs the shared
configuration and runs `nix develop -c just check`.

## Test data and oracles

The crate has no goldens and no C++ oracle of its own. Its tests follow the C++ unit tests of
PapyriX, one Rust test per C++ block, with the C++ expectation messages:

| C++ tests | Rust tests |
| --- | --- |
| `IppTest.cpp` | `tests/ipp.rs` |
| `LocalsendTest.cpp` | `tests/localsend.rs` |
| `WebFileNameValidationTest.cpp` | `tests/names.rs` |
| `UploadStateTest.cpp` (the cases that need no failing card) | `tests/server.rs` |

The Calibre client has no C++ tests: `tests/calibre.rs` replays scripted sessions through an
in-memory transport and compares the replies byte for byte with what the format strings of the C
client produce. `tests/server.rs` also drives the routes and limits over scripted connections and
tries to leave the card. The `*_net.rs` tests run the Calibre, LocalSend, IPP and SNTP runners
over real sockets on localhost against fake peers (the IPP test also queries the mDNS
responder, and reads the printouts back with paperust-image).

## Fuzzing

`fuzz/` is a separate Cargo workspace for `cargo fuzz`, with one target:

- `http`: arbitrary bytes as a request to `http::serve` with a `server::Server` over a scratch
  card in the temporary folder.

```sh
nix develop -c just fuzz         # every target for 300 s
nix develop -c just fuzz 60 http # named targets for 60 s
```

The recipe runs the targets in parallel on the stable `rustc` of the dev shell
(`RUSTC_BOOTSTRAP=1`) without a sanitizer (`-s none`): the crate has no `unsafe` code, so the
fuzzer looks for panics, hangs and memory growth, with `-rss_limit_mb=256` and `-timeout=10` per
input. The corpus grows in `fuzz/corpus/<target>` (not committed), findings land in
`fuzz/artifacts/<target>` and logs in `fuzz/logs`.

## Paperust dependencies

Normal dependencies:
[paperust-formats](https://github.com/paperust/paperust-formats) (which files count as books for
the web server) and [paperust-text](https://github.com/paperust/paperust-text) (NFC of file
names). Dev dependency: [paperust-image](https://github.com/paperust/paperust-image) (reading
printouts back in tests).

Used by [paperust](https://github.com/paperust/paperust): the firmware (`firmware/paperust-fw`)
and the simulator (`bins/paperust-sim`).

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
