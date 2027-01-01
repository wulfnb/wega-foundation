//! Content-Security-Policy and X-Frame-Options values. Lines: two policies, a URL, a nonce.
#![no_main]
use libfuzzer_sys::fuzz_target;
use url::Url;
use wega_security::csp::{Csp, x_frame_options_allows};

const DIRECTIVES: [&str; 6] = [
    "script-src-elem",
    "script-src",
    "style-src-elem",
    "img-src",
    "connect-src",
    "frame-src",
];

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.splitn(4, '\n');
    let mut line = || lines.next().unwrap_or_default();
    let (first, second, address, nonce) = (line(), line(), line(), line());
    let document = Url::parse("https://page.test/dir/").unwrap();
    let url = document.join(address).unwrap_or_else(|_| document.clone());
    let nonce = Some(nonce);
    let mut one = Csp::default();
    one.add(first);
    let mut both = Csp::default();
    both.add(first);
    both.add(second);
    // Every policy must allow a request, so a second one can only forbid more.
    for directive in DIRECTIVES {
        for nonce in [None, nonce] {
            assert!(
                one.allows_url(directive, &url, &document, nonce)
                    || !both.allows_url(directive, &url, &document, nonce),
                "{directive}: a second policy allowed {url}"
            );
        }
        assert!(
            one.allows_inline(directive, nonce, address)
                || !both.allows_inline(directive, nonce, address)
        );
    }
    assert!(one.allows_eval() || !both.allows_eval());
    both.allows_ancestors(&[&url, &document], &document);
    both.allows_dynamic_script(&url, &document);
    both.allows_subresource(&url, &document);
    both.build_violation_report(document.as_str(), "", "script-src", url.as_str());
    x_frame_options_allows(&[first, second], &[&url], &document);
});
