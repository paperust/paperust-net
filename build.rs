//! Gzips the page of the server and names it by a hash, as `scripts/build_html.py` of the C++
//! firmware does.

use std::path::PathBuf;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn main() {
    let source = "assets/app.html";
    println!("cargo:rerun-if-changed={source}");
    let html = std::fs::read(source).expect("the page of the server");
    let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 0xff];
    gzip.extend(miniz_oxide::deflate::compress_to_vec(&html, 10));
    gzip.extend(crc32(&html).to_le_bytes());
    gzip.extend((html.len() as u32).to_le_bytes());
    let hash = gzip
        .iter()
        .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3));
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(out.join("app.html.gz"), gzip).expect("write the gzipped page");
    std::fs::write(out.join("app.html.etag"), format!("{hash:016x}")).expect("write the tag");
}
