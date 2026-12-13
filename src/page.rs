//! The page of the server (`src/network/html/AppPage.html`), gzipped at build time.

const PAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.html.gz"));
const ETAG: &str = include_str!(concat!(env!("OUT_DIR"), "/app.html.etag"));

/// The gzipped page.
pub fn gzip() -> &'static [u8] {
    PAGE
}

/// Its entity tag, quoted.
pub fn etag() -> String {
    format!("\"{ETAG}\"")
}
