#![no_main]

use libfuzzer_sys::fuzz_target;
use paperust_net::fetch::Url;
use paperust_net::opds::feed::{MAX_DOWNLOADS, MAX_LINK, parse, parse_search, search_url};
use paperust_net::opds::{Kind, Search};

// A feed of a catalog and a search description: arbitrary bytes. Every link given is one the client
// takes, the texts are bounded, and the windows of a feed make up the whole of it.
fuzz_target!(|data: &[u8]| {
    let Some((mode, data)) = data.split_first() else { return };
    let base = Url::parse("https://host:8443/opds/index.xml?a=b").unwrap();
    let link = |link: &str| {
        let url = Url::parse(link).unwrap();
        assert_eq!(Url::parse(&url.to_string()), Some(url));
    };
    if mode & 1 == 1 {
        if let Some(template) = parse_search(data) {
            assert!(template.len() <= MAX_LINK);
            if let Some(url) = search_url(&base, &template, "a b&c") {
                link(&url.to_string());
            }
        }
        if let Ok(text) = std::str::from_utf8(data)
            && let Some(url) = base.join(text)
        {
            link(&url.to_string());
        }
        return;
    }
    let count = usize::from(mode >> 1) + 1;
    let Ok(page) = parse(data, &base, 0, count) else { return };
    page.next.iter().for_each(|url| link(url));
    if let Some(Search::Description(url)) = &page.search {
        link(url);
    }
    for entry in &page.entries {
        assert!(entry.title.len() <= 200 && entry.author.len() <= 120);
        match &entry.kind {
            Kind::Feed(url) => link(url),
            Kind::Book(downloads) => {
                assert!(!downloads.is_empty() && downloads.len() <= MAX_DOWNLOADS);
                downloads.iter().for_each(|download| link(&download.url));
            }
            Kind::Other => {}
        }
    }
    assert!(page.entries.len() <= count);
    if page.left > 0 {
        let rest = parse(data, &base, page.entries.len(), count).unwrap();
        assert_eq!(rest.entries.len() + rest.left, page.left);
        assert!(!rest.entries.is_empty());
    }
});
