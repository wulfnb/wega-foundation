//! Cookie strings from responses and from page script.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::{cell::Cell, sync::LazyLock};
use url::Url;
use wega_cookies::{Cookies, SiteContext};

static URLS: LazyLock<[Url; 3]> = LazyLock::new(|| {
    [
        "https://www.shop.test/cart/list",
        "http://www.shop.test/cart/",
        "https://a.github.io/",
    ]
    .map(|url| Url::parse(url).unwrap())
});
// Creating a store parses the public suffix list, so one store serves many inputs.
static STORE: LazyLock<Cookies> = LazyLock::new(Cookies::default);
thread_local!(static RUNS: Cell<u32> = const { Cell::new(0) });

fuzz_target!(|data: &[u8]| {
    let Some((flags, value)) = data.split_first() else {
        return;
    };
    let Ok(value) = std::str::from_utf8(value) else {
        return;
    };
    if RUNS.replace(RUNS.get() + 1) % 512 == 511 {
        STORE.clear();
    }
    let url = &URLS[usize::from(flags & 3) % 3];
    let script = flags & 4 != 0;
    let context = match flags >> 3 & 3 {
        0 => SiteContext::CrossSite,
        1 => SiteContext::CrossSiteTopLevel,
        _ => SiteContext::SameSite,
    };
    let http_only = || {
        let mut kept: Vec<_> = STORE.inventory(url);
        kept.retain(|cookie| cookie.http_only);
        kept.into_iter().map(|c| (c.name, c.value, c.domain, c.path)).collect::<Vec<_>>()
    };
    let before = script.then(http_only);
    STORE.set(url, value, script, context);
    if let Some(mut before) = before {
        let mut after = http_only();
        before.sort();
        after.sort();
        assert_eq!(before, after, "script changed an HttpOnly cookie");
    }
    for url in URLS.iter() {
        let header = STORE.get(url, false, context);
        assert!(!header.bytes().any(|b| b.is_ascii_control() && b != b'\t'), "{header:?}");
        STORE.netscape(url);
    }
});
