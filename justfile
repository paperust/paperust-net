# paperust-net. Recipes run inside `nix develop`.

default:
    @just --list

# Format, lint and test.
check:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace

test:
    cargo test --workspace

fuzz_targets := "http head chunked mdns ipp ipp_attributes raster localsend_json localsend_query calibre calibre_json sntp names opds"

# cargo-fuzz wants nightly; RUSTC_BOOTSTRAP lets the stable rustc of the dev shell take its flags.
# Without a sanitizer: the crate has no unsafe code, the fuzzer looks for panics, hangs and
# memory growth (rss_limit_mb; libFuzzer checks single allocations only under a sanitizer).
# Every parser of bytes from the network has a target: the HTTP server (request line, headers,
# query, multipart forms), its head parser and chunk decoder, the mDNS responder, the IPP printer
# (end to end, its attribute parser and its raster decoder), the LocalSend prepare-upload JSON and
# request target, the Calibre session and its JSON scanner and discovery answer, the SNTP answer,
# the feeds, search descriptions and links of a catalog, and the names and paths a browser or a sender gives. The seeds (fuzz/seeds.py, written to
# fuzz/seeds/) come from the test vectors; new inputs go to fuzz/corpus/<target>.
# Findings land in fuzz/artifacts/<target>, logs in fuzz/logs.
# Fuzz the targets in parallel for SECONDS (`just fuzz 60`, or only the named ones:
# `just fuzz 60 mdns`).
fuzz seconds="300" *targets=fuzz_targets:
    #!/usr/bin/env sh
    set -e
    cd fuzz
    python3 seeds.py
    mkdir -p logs
    for target in {{targets}}; do
      mkdir -p corpus/$target seeds/$target
      RUSTC_BOOTSTRAP=1 cargo fuzz run -s none $target corpus/$target seeds/$target -- \
        -max_total_time={{seconds}} -rss_limit_mb=256 -timeout=10 > logs/$target.log 2>&1 &
    done
    status=0
    for job in $(jobs -p); do wait $job || status=1; done
    for target in {{targets}}; do printf '%-16s %s\n' $target "$(grep -E '^Done|^SUMMARY|panicked' logs/$target.log | head -1)"; done
    exit $status

# Every fuzz target for SECONDS, as the CI runs them with a short budget (`just fuzz-all 60`).
fuzz-all seconds="120": (fuzz seconds fuzz_targets)
