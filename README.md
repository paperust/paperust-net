# paperust-net

The network services of an e-reader as cores without transport, part of the [Paperust] firmware
(on ESP-IDF) and its PC simulator. The protocols and limits follow the C++ code of the [PapyriX]
firmware.
The protocol logic does no I/O of its own: bytes come and go through a transport trait, the
clock and the randomness are inputs, and files go to a storage trait, so the same code runs on
the device, in the simulator and in tests with scripted peers.

## Features

- **File web server** (`server`, `http`, `names`, `card`): an HTTP/1.1 server over any byte
  stream with the limits of the patched Arduino `WebServer` of the C++ firmware, the routes of
  the reader's web page (listing, upload, download, folders, rename, delete, locale and firmware
  files), uploads into a temporary
  file renamed into place, and the checks of the names and paths a browser sends. The page itself
  (`assets/app.html`) is gzipped into the binary at build time.
- **Calibre** wireless device client (`calibre`): UDP discovery, the length-prefixed JSON
  session of Calibre's smart device driver, books streamed to storage.
- **LocalSend** protocol v2 receiver (`localsend`): discovery, prepare-upload, sessions and
  tokens, file name sanitization.
- **IPP** printer (`ipp`): the IPP parser and writer, the printer object, URF and PWG raster
  decoding and page scaling into 1-bit pages.
- **mDNS / DNS-SD** responder for one service (`mdns`) and an **SNTP** client (`sntp`).
- `std::net` runners for Calibre, LocalSend, IPP and SNTP on threads of their own, with a bounded
  queue of updates to the main loop.

## `std` and memory

The crate builds on `std` (ESP-IDF provides it on the device) and has no `unsafe` code
(`unsafe_code = "forbid"`). Every buffer has the bound of the matching C++ code of PapyriX:

- Web server: lines and URIs of at most 4 KiB, at most 256 query and 32 form arguments, a 5 s
  wait per line and a 10 s deadline shared by the request line and headers; file data streams to
  the sink and is never held whole.
- LocalSend HTTP: at most 32 header lines, chunk lines of 127 bytes.
- Names of at most 255 bytes, paths of at most 1023 bytes.
- Calibre: messages of at most 1 MiB, books of at most 100 MiB streamed in 4 KiB chunks.
- LocalSend: at most 16 files per session, files of at most 256 MiB.
- mDNS: packets of at most 1500 bytes, replies of at most 512.
- The JSON readers stop at a nesting depth of 10.

## Checked against the PapyriX tests

The tests follow the C++ unit tests of PapyriX, one Rust test per C++ block, with the C++ expectation
messages: `IppTest.cpp` (`tests/ipp.rs`), `LocalsendTest.cpp` (`tests/localsend.rs`),
`WebFileNameValidationTest.cpp` (`tests/names.rs`) and `UploadStateTest.cpp`
(`tests/server.rs`). The Calibre client has no C++ tests; `tests/calibre.rs` replays scripted
sessions and compares the replies byte for byte with what the format strings of the C library
produce. The `*_net.rs` tests run every service over real sockets on localhost against fake
peers. `just fuzz` feeds the HTTP server generated requests.

## Development

The crate depends on [paperust-formats] and [paperust-text] and, for tests, on
[paperust-image] by git (a tag is pinned at publication). To work against local checkouts, place
the repositories side by side and put the shared Cargo configuration in their parent directory:

```text
<root>/.cargo/config.toml   [patch."https://github.com/paperust/<repo>"] -> <root>/<repo>
<root>/paperust-net/        this repository
<root>/paperust-formats/    <root>/paperust-text/    <root>/paperust-image/
<root>/paperust-*/          every other library repository (Cargo loads every patch)
```

The firmware repository keeps that file in `tools/siblings/config.toml` and installs it with
`just siblings`; CI copies it from a checkout of the firmware repository. Until the repositories are published, `Cargo.lock` must hold the patched
packages; without it Cargo first tries to fetch the GitHub URLs.

```sh
nix develop -c just check    # fmt, clippy -D warnings, tests
nix develop -c just fuzz 60  # fuzz the HTTP server for 60 s
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option. It contains code derived from the PapyriX firmware (MIT, Copyright (c) 2026 Pavel
Liashkov); see [NOTICE](NOTICE).

[PapyriX]: https://github.com/bigbag/papyrix-reader
[Paperust]: https://github.com/paperust/paperust
[paperust-formats]: https://github.com/paperust/paperust-formats
[paperust-text]: https://github.com/paperust/paperust-text
[paperust-image]: https://github.com/paperust/paperust-image
