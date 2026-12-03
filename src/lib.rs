include!(concat!(env!("OUT_DIR"), "/bad_websites.rs"));

/// Firewall handling list.
pub mod firewall {
    use std::sync::OnceLock;

    /// General malice list.
    pub static GLOBAL_BAD_WEBSITES: OnceLock<&phf::Set<&'static str>> = OnceLock::new();
    /// Ads list.
    pub static GLOBAL_ADS_WEBSITES: OnceLock<&phf::Set<&'static str>> = OnceLock::new();
    /// Tracking or trackers list.
    pub static GLOBAL_TRACKING_WEBSITES: OnceLock<&phf::Set<&'static str>> = OnceLock::new();
    /// Gambling websites list.
    pub static GLOBAL_GAMBLING_WEBSITES: OnceLock<&phf::Set<&'static str>> = OnceLock::new();
    /// Networking XHR|Fetch general list.
    pub static GLOBAL_NETWORKING_WEBSITES: OnceLock<&phf::Set<&'static str>> = OnceLock::new();

    #[macro_export]
    /// Defines a set of websites under a specified category. Available categories
    /// include "ads", "tracking", "gambling", "networking", and a default category for any other strings.
    ///
    /// # Examples
    ///
    /// ```
    /// use spider_firewall::define_firewall;
    /// use spider_firewall::{is_ad_website_url, is_gambling_website_url, is_bad_website_url, is_networking_url};
    ///
    /// define_firewall!("ads", "example-ad.com", "another-ad.com");
    /// assert!(is_ad_website_url("example-ad.com"));
    ///
    /// define_firewall!("gambling", "example-gambling.com");
    /// assert!(is_gambling_website_url("example-gambling.com"));
    ///
    /// define_firewall!("networking", "a.ping.com");
    /// assert!(is_networking_url("a.ping.com"));
    ///
    /// define_firewall!("unknown", "example-unknown.com");
    /// assert!(is_bad_website_url("example-unknown.com"));
    /// ```
    macro_rules! define_firewall {
        ($category:expr, $($site:expr),* $(,)?) => {
            match $category {
                "ads" => {
                    if $crate::firewall::GLOBAL_ADS_WEBSITES.get().is_none() {
                        $crate::firewall::GLOBAL_ADS_WEBSITES
                            .set(&phf::phf_set! { $($site),* })
                            .expect("Initialization already set.");
                    }
                },
                "tracking" => {
                    if $crate::firewall::GLOBAL_TRACKING_WEBSITES.get().is_none() {
                        $crate::firewall::GLOBAL_TRACKING_WEBSITES
                            .set(&phf::phf_set! { $($site),* })
                            .expect("Initialization already set.");
                    }
                },
                "gambling" => {
                    if $crate::firewall::GLOBAL_GAMBLING_WEBSITES.get().is_none() {
                        $crate::firewall::GLOBAL_GAMBLING_WEBSITES
                            .set(&phf::phf_set! { $($site),* })
                            .expect("Initialization already set.");
                    }
                },
                "networking" => {
                    if $crate::firewall::GLOBAL_NETWORKING_WEBSITES.get().is_none() {
                        $crate::firewall::GLOBAL_NETWORKING_WEBSITES
                            .set(&phf::phf_set! { $($site),* })
                            .expect("Initialization already set.");
                    }
                },
                _ => {
                    if $crate::firewall::GLOBAL_BAD_WEBSITES.get().is_none() {
                        $crate::firewall::GLOBAL_BAD_WEBSITES
                            .set(&phf::phf_set! { $($site),* })
                            .expect("Initialization already set.");
                    }
                },
            }
        };
    }
}

use std::sync::OnceLock;

/// Runtime "discovered-bad" overlay + feedback funnel. Opt-in via the `dynamic`
/// feature; when off, none of this compiles and the read path is byte-identical.
#[cfg(feature = "dynamic")]
pub mod dynamic;

/// Category bitmask flags — must stay in sync with build.rs.
///
/// Threat feeds only: malware, phishing, scam and fraud. This is the bit
/// [`is_bad_website_url`] reads, so it is the one to hard-refuse on.
pub const CAT_BAD: u64 = 1;
/// Ads category bit.
pub const CAT_ADS: u64 = 2;
/// Tracking category bit.
pub const CAT_TRACKING: u64 = 4;
/// Gambling category bit.
pub const CAT_GAMBLING: u64 = 8;
/// Adult and shock content lists (StevenBlack porn, ShadowWhisperer Adult and
/// Shock). Hard-refused alongside [`CAT_BAD`]: see [`CAT_REFUSED`].
pub const CAT_ADULT: u64 = 16;
/// Category lists that say what a site is rather than that it attacks
/// visitors: ShadowWhisperer AI, Apple, Chat, DNS, Dynamic, Junk, Remote, Risk,
/// Top_Level, Tunnels, UrlShortener and Wild_*, the StevenBlack unified
/// hosts (adware and malware mixed), maltrail suspicious, OISD small and the
/// Block List Project redirect list. Before 2.38 these were part of [`CAT_BAD`].
pub const CAT_LISTED: u64 = 32;
/// The bits a hard refusal reads: threat feeds plus adult and shock content.
/// 2.38 and 2.39 refused [`CAT_BAD`] alone, which let adult sites through.
pub const CAT_REFUSED: u64 = CAT_BAD | CAT_ADULT;
/// IP address lookup and IP trace endpoints: hosts in [`IP_TRACE_HOSTS`] and
/// the paths [`is_ip_trace_path`] knows (`/cdn-cgi/trace` on any host,
/// httpbin's echo routes). Fetching one shows the fetcher's own egress IP, so
/// a crawler or proxy refuses it to keep its exit addresses private. Only
/// [`url_category_mask`] and the `is_ip_trace_*` functions report it; every
/// older lookup, [`website_category_mask`] included, ignores it, so adding the
/// category changed none of their answers. Bits 64, 128 and 256 are reserved.
pub const CAT_IP_TRACE: u64 = 512;

/// Hosts that exist to report the caller's IP address or geolocate an IP. A
/// host matches when it equals an entry or is a subdomain of one. Built into
/// the FST under [`CAT_IP_TRACE`] whatever the features, and never filtered by
/// the ads and tracking whitelist.
pub static IP_TRACE_HOSTS: &[&str] = include!("ip_trace_hosts.in");

/// Overlay OR-term for a category lookup. Expands to a literal `false` when the
/// `dynamic` feature is off, so the static read path is byte-identical to before.
macro_rules! dyn_cat_or {
    ($host:expr, $cat:expr) => {{
        #[cfg(feature = "dynamic")]
        {
            $crate::dynamic::dynamic_has_category($host, $cat)
        }
        #[cfg(not(feature = "dynamic"))]
        {
            false
        }
    }};
}

/// Overlay OR-term for an any-category lookup. `false` when the feature is off.
macro_rules! dyn_any_or {
    ($host:expr) => {{
        #[cfg(feature = "dynamic")]
        {
            $crate::dynamic::dynamic_contains($host)
        }
        #[cfg(not(feature = "dynamic"))]
        {
            false
        }
    }};
}

/// Unified FST Map (loaded from bytes generated in build.rs)
static FIREWALL_MAP: OnceLock<fst::Map<&'static [u8]>> = OnceLock::new();

#[inline]
fn firewall_map() -> &'static fst::Map<&'static [u8]> {
    FIREWALL_MAP
        .get_or_init(|| fst::Map::new(FIREWALL_FST_BYTES).expect("firewall fst invalid"))
}

/// True when `name` is a public suffix under an explicit rule in the ICANN
/// section of the PSL (`com.cn`, `co.uk`, `ad.jp`). False for private-section
/// suffixes (`amplifyapp.com`, dynamic DNS zones), for names that are a suffix
/// only through a wildcard rule (`coinbase-corp.fk` under `*.fk`), for unknown
/// TLDs and for anything registrable. Those stay blockable on purpose: feeds
/// list them to block free-hosting zones and real phishing domains.
#[inline]
pub(crate) fn is_explicit_icann_suffix(name: &str) -> bool {
    const PROBE: &[u8] = b"0--spider-psl-probe";
    const CAP: usize = 256;
    let bytes = name.as_bytes();
    let suffix = match psl::suffix(bytes) {
        Some(s) => s,
        None => return false,
    };
    if suffix.as_bytes().len() != bytes.len()
        || !suffix.is_known()
        || suffix.typ() != Some(psl::Type::Icann)
    {
        return false;
    }
    let parent = match name.find('.') {
        Some(dot) => &bytes[dot..],
        None => return true,
    };
    let len = PROBE.len() + parent.len();
    if len > CAP {
        return false;
    }
    let mut buf = [0u8; CAP];
    buf[..PROBE.len()].copy_from_slice(PROBE);
    buf[PROBE.len()..len].copy_from_slice(parent);
    let probe = &buf[..len];
    // An invented label under the same parent that is also a whole suffix
    // means the rule is a wildcard, not an explicit entry for `name`.
    match psl::suffix(probe) {
        Some(s) => s.as_bytes().len() != probe.len(),
        None => true,
    }
}

/// Check if host (or any parent domain) has the given category in the FST.
/// Walks up the domain hierarchy: "a.b.example.com" -> "b.example.com" -> "example.com",
/// stopping before an explicit ICANN public suffix ("x.sina.com.cn" tests
/// "x.sina.com.cn" and "sina.com.cn", never "com.cn").
#[inline]
fn fst_has_category(host: &str, cat: u64) -> bool {
    map_has_category(firewall_map(), host, cat)
}

/// Every category bit the static map holds for `host` and its parents, in one
/// walk. Same stops as [`map_has_category`].
#[inline]
fn map_category_mask<D: AsRef<[u8]>>(map: &fst::Map<D>, host: &str) -> u64 {
    let mut mask = 0;
    let mut h = host;
    loop {
        if is_explicit_icann_suffix(h) {
            break;
        }
        if let Some(v) = map.get(h) {
            mask |= v;
        }
        match h.find('.') {
            Some(dot) => {
                h = &h[dot + 1..];
                if !h.contains('.') {
                    break;
                }
            }
            None => break,
        }
    }
    mask
}

/// Every category bit `host` carries, from one walk of the static map plus the
/// custom `define_firewall!` sets and, with `dynamic`, one walk of the overlay.
/// Test it with the `CAT_*` constants: `mask & CAT_ADS != 0` answers exactly
/// what [`is_ad_website_url`] does, `mask & CAT_BAD != 0` what
/// [`is_malicious_website_url`] does, `mask & CAT_REFUSED != 0` what
/// [`is_bad_website_url`] does. A caller that needs several categories per
/// host, such as a DNS filter, pays for one walk instead of one per category.
/// The `networking` custom set has no bit and is not reported.
/// [`CAT_IP_TRACE`] is not reported here; read [`url_category_mask`] for it.
#[inline]
pub fn website_category_mask(host: &str) -> u64 {
    full_host_mask(host) & !CAT_IP_TRACE
}

/// Every bit the static map, the custom sets and the overlay hold for `host`,
/// [`CAT_IP_TRACE`] included. One walk.
#[inline]
fn full_host_mask(host: &str) -> u64 {
    let mut mask = map_category_mask(firewall_map(), host);
    if is_website_in_custom_set(host, &firewall::GLOBAL_BAD_WEBSITES) {
        mask |= CAT_BAD;
    }
    if is_website_in_custom_set(host, &firewall::GLOBAL_ADS_WEBSITES) {
        mask |= CAT_ADS;
    }
    if is_website_in_custom_set(host, &firewall::GLOBAL_TRACKING_WEBSITES) {
        mask |= CAT_TRACKING;
    }
    if is_website_in_custom_set(host, &firewall::GLOBAL_GAMBLING_WEBSITES) {
        mask |= CAT_GAMBLING;
    }
    #[cfg(feature = "dynamic")]
    {
        mask |= dynamic::dynamic_category_mask(host);
    }
    mask
}

/// The walk behind [`fst_has_category`], over any map, so tests can drive it
/// with a list that still carries a public-suffix entry.
#[inline]
fn map_has_category<D: AsRef<[u8]>>(map: &fst::Map<D>, host: &str, cat: u64) -> bool {
    let mut h = host;
    loop {
        // Never test a public suffix: a list entry for `com.cn` must not
        // refuse every site under it. Everything above it is a suffix too.
        if is_explicit_icann_suffix(h) {
            break;
        }
        if let Some(v) = map.get(h) {
            if v & cat != 0 {
                return true;
            }
        }
        // Move to the parent domain.
        match h.find('.') {
            Some(dot) => {
                h = &h[dot + 1..];
                // Stop if the remainder has no dot (bare TLD).
                if !h.contains('.') {
                    break;
                }
            }
            None => break,
        }
    }
    false
}

/// Get the hostname from a url.
pub fn get_host_from_url(url: &str) -> Option<&str> {
    let url = url
        .trim_start_matches("https://")
        .trim_start_matches("http://");

    if let Some(pos) = url.find('/') {
        Some(&url[..pos])
    } else {
        Some(&url)
    }
}

/// Longest DNS name. A longer host is not real and matches nothing.
const MAX_HOST_LEN: usize = 253;
/// How much of a path the IP trace rules read. Every rule is shorter, and
/// `/anything/` is a prefix rule, so the rest of a long path never matters.
const PATH_PREFIX_LEN: usize = 32;

/// Hosts whose echo routes ([`HTTPBIN_ECHO_PATHS`],
/// [`HTTPBIN_ECHO_PREFIXES`]) return the caller's IP. The rest of each site
/// stays open.
const HTTPBIN_HOSTS: &[&str] = &[
    "httpbin.org",
    "www.httpbin.org",
    "httpbingo.org",
    "www.httpbingo.org",
    "httpbin.io",
    "www.httpbin.io",
];
/// httpbin routes whose answer carries the caller's IP (`origin`).
const HTTPBIN_ECHO_PATHS: &[&[u8]] = &[
    b"/ip", b"/get", b"/anything", b"/post", b"/put", b"/patch", b"/delete", b"/gzip",
    b"/deflate", b"/brotli",
];
/// httpbin route families that answer with `origin`, or redirect to `/get`.
const HTTPBIN_ECHO_PREFIXES: &[&[u8]] = &[
    b"/anything/",
    b"/delay/",
    b"/stream/",
    b"/redirect/",
    b"/relative-redirect/",
    b"/absolute-redirect/",
];

/// True when `s` is a URL scheme: an ASCII letter, then letters, digits, `+`,
/// `-` or `.`. Keeps a `://` inside a query (`a.io/?u=http://b.io`) from
/// being read as the end of a scheme.
#[inline]
fn is_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphabetic() => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
}

/// Split a URL, or a bare host, into its host and its path. The authority ends
/// at `/`, `\`, `?` or `#`: WHATWG parsers treat `\` as a path separator, so
/// `https://ipinfo.io\@example.com/` goes to ipinfo.io. No allocation.
#[inline]
fn split_url(url: &str) -> (&str, &str) {
    let rest = match url.find("://") {
        Some(i) if i <= 16 && is_scheme(&url[..i]) => &url[i + 3..],
        _ => url.strip_prefix("//").unwrap_or(url),
    };
    let end = rest
        .find(|c| c == '/' || c == '\\' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let authority = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else {
        match authority.rfind(':') {
            Some(colon) if authority[colon + 1..].bytes().all(|b| b.is_ascii_digit()) => {
                &authority[..colon]
            }
            _ => authority,
        }
    };
    (host, path)
}

/// Run `f` on `host` lowercased, with one trailing dot dropped, or return
/// `none` for an empty or overlong host. A host that is already lowercase, the
/// common case (`url::Url` and every browser hand over lowercase hosts), is
/// borrowed as is: no copy and no buffer touched. Only an uppercase host is
/// copied into a stack buffer. Never allocates.
#[inline(always)]
fn with_lower_host<R>(host: &str, none: R, f: impl FnOnce(&str) -> R) -> R {
    let host = host.strip_suffix('.').unwrap_or(host);
    let len = host.len();
    if len == 0 || len > MAX_HOST_LEN {
        return none;
    }
    if !host.bytes().any(|b| b.is_ascii_uppercase()) {
        return f(host);
    }
    lower_slow(host, none, f)
}

/// The uppercase branch of [`with_lower_host`], kept out of line so the hot
/// path carries no 253-byte buffer.
#[cold]
#[inline(never)]
fn lower_slow<R>(host: &str, none: R, f: impl FnOnce(&str) -> R) -> R {
    let mut buf = [0u8; MAX_HOST_LEN];
    let dst = match buf.get_mut(..host.len()) {
        Some(d) => d,
        None => return none,
    };
    dst.copy_from_slice(host.as_bytes());
    dst.make_ascii_lowercase();
    // ASCII lowercasing keeps UTF-8 valid.
    match std::str::from_utf8(dst) {
        Ok(h) => f(h),
        Err(_) => none,
    }
}

/// Length of `/cdn-cgi/trace`. Canonicalizing only ever shortens a path, so a
/// raw path shorter than this cannot match the any-host rule.
const CDN_CGI_TRACE_LEN: usize = 14;

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// The canonical form of `path`, as `/seg/seg`, with only its first
/// [`PATH_PREFIX_LEN`] bytes kept in `buf`. The path is cut at `?` or `#`,
/// `%XX` is decoded, ASCII is lowercased, `\` counts as `/`, empty and `.`
/// segments drop, and `..` removes the segment before it, the way servers
/// resolve a path before routing. `..` stays exact past the buffer: segments
/// that did not fit are counted, so `/<40 bytes>/../cdn-cgi/trace` still
/// resolves to `/cdn-cgi/trace`. Returns the length kept and whether the
/// canonical path was longer than the buffer. One pass, no allocation.
#[inline]
fn canonical_path_prefix(path: &str, buf: &mut [u8; PATH_PREFIX_LEN]) -> (usize, bool) {
    let bytes = path.as_bytes();
    // Stored canonical prefix is buf[..n]. `over` counts segments past it
    // that did not fit; `partial` says the first of them is partly in buf.
    let mut n = 0usize;
    let mut over = 0usize;
    let mut partial = false;
    // The segment being read: where it starts in buf, its length and
    // whether every byte so far is a dot.
    let mut seg_start = 0usize;
    let mut seg_len = 0usize;
    let mut seg_dots = true;
    let mut i = 0usize;
    loop {
        let next = if i < bytes.len() {
            let mut b = bytes[i];
            i += 1;
            if b == b'?' || b == b'#' {
                None
            } else {
                if b == b'%' {
                    if let (Some(&h), Some(&l)) = (bytes.get(i), bytes.get(i + 1)) {
                        if let (Some(h), Some(l)) = (hex_val(h), hex_val(l)) {
                            b = h << 4 | l;
                            i += 2;
                        }
                    }
                }
                Some(if b == b'\\' { b'/' } else { b.to_ascii_lowercase() })
            }
        } else {
            None
        };
        match next {
            Some(b'/') | None => {
                // End of a segment.
                if seg_len == 0 || (seg_dots && seg_len == 1) {
                    // Empty or `.`: drop what was written for it.
                    if over == 0 {
                        n = seg_start;
                    }
                } else if seg_dots && seg_len == 2 {
                    // `..`: drop it, then pop one segment.
                    if over == 0 {
                        n = seg_start;
                        while n > 0 {
                            n -= 1;
                            if buf[n] == b'/' {
                                break;
                            }
                        }
                    } else {
                        over -= 1;
                        if over == 0 && partial {
                            // The popped segment was the one partly in buf.
                            while n > 0 {
                                n -= 1;
                                if buf[n] == b'/' {
                                    break;
                                }
                            }
                            partial = false;
                        }
                    }
                } else if over == 0 && seg_start + 1 + seg_len > PATH_PREFIX_LEN {
                    // A real segment that did not fit. Keep what fit.
                    over = 1;
                    partial = n > seg_start;
                } else if over > 0 {
                    over += 1;
                }
                if next.is_none() {
                    break;
                }
                seg_start = n;
                seg_len = 0;
                seg_dots = true;
            }
            Some(b) => {
                if seg_len == 0 && over == 0 && n < PATH_PREFIX_LEN {
                    buf[n] = b'/';
                    n += 1;
                }
                seg_len += 1;
                seg_dots &= b == b'.';
                if over == 0 && n < PATH_PREFIX_LEN && seg_start + 1 + seg_len <= PATH_PREFIX_LEN {
                    buf[n] = b;
                    n += 1;
                }
            }
        }
    }
    (n, over > 0)
}

/// True when `raw`, a path cut at `?` or `#`, could canonicalize to
/// `/cdn-cgi/trace`: it holds `trace` in any case, or a `%` escape that might
/// spell it. Lets an ordinary path skip the canonical pass entirely.
#[inline]
fn may_be_cdn_cgi_trace(raw: &[u8]) -> bool {
    raw.contains(&b'%') || raw.windows(5).any(|w| w.eq_ignore_ascii_case(b"trace"))
}

/// True when `path` on `host` is an IP trace endpoint: `/cdn-cgi/trace` on any
/// host (Cloudflare serves it on every zone it fronts), or an httpbin echo
/// route on httpbin.org, httpbingo.org or httpbin.io. Exact paths and route
/// families only: `/cdn-cgi/challenge-platform` and httpbin's `/headers` and
/// `/html` stay open. Case, `%XX` escapes, `\`, repeated slashes, `.` and `..`
/// segments, a trailing slash, the query and the fragment do not change the
/// answer. `host` may be empty, carry uppercase or a trailing dot. No
/// allocation.
pub fn is_ip_trace_path(host: &str, path: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return ip_trace_path_lower("", path);
    }
    with_lower_host(host, false, |h| ip_trace_path_lower(h, path))
}

/// [`is_ip_trace_path`] on a host already lowercased. An ordinary host reads
/// the raw path once and stops unless it holds `trace` or a `%` and is at
/// least as long as `/cdn-cgi/trace`. Only then, or on an httpbin host, does
/// the canonical pass run, one pass over the path into a 32-byte stack buffer.
#[inline]
fn ip_trace_path_lower(host: &str, path: &str) -> bool {
    let httpbin = HTTPBIN_HOSTS.contains(&host);
    if !httpbin {
        // Only the any-host rule can match. The raw path up to `?` or `#`
        // is at least as long as its canonical form.
        let raw_len = path.find(|c| c == '?' || c == '#').unwrap_or(path.len());
        if raw_len < CDN_CGI_TRACE_LEN || !may_be_cdn_cgi_trace(&path.as_bytes()[..raw_len]) {
            return false;
        }
    }
    let mut buf = [0u8; PATH_PREFIX_LEN];
    let (n, truncated) = canonical_path_prefix(path, &mut buf);
    let p = &buf[..n];
    if !truncated && p == b"/cdn-cgi/trace" {
        return true;
    }
    httpbin
        && ((!truncated && HTTPBIN_ECHO_PATHS.contains(&p))
            || HTTPBIN_ECHO_PREFIXES.iter().any(|pre| p.starts_with(pre)))
}

/// Every category bit for a URL, from one walk of the host plus one short
/// compare of the path: [`website_category_mask`] for the host, with
/// [`CAT_IP_TRACE`] added when the host is in [`IP_TRACE_HOSTS`] or the path
/// is one [`is_ip_trace_path`] knows. Accepts a full URL (any scheme, with
/// userinfo and port) or a bare host. The host is lowercased once, and only
/// when it carries uppercase. No allocation, no static state beyond the FST.
pub fn url_category_mask(url: &str) -> u64 {
    let (host, path) = split_url(url);
    if host.is_empty() || host == "." {
        // A path with no host (`/cdn-cgi/trace`): only the any-host rule.
        return if ip_trace_path_lower("", path) { CAT_IP_TRACE } else { 0 };
    }
    with_lower_host(host, 0, |h| {
        let mask = full_host_mask(h);
        if mask & CAT_IP_TRACE == 0 && !path.is_empty() && ip_trace_path_lower(h, path) {
            mask | CAT_IP_TRACE
        } else {
            mask
        }
    })
}

/// True when `host`, or a parent of it, is in [`IP_TRACE_HOSTS`]. Accepts
/// uppercase and a trailing dot. One walk that stops at the first hit.
pub fn is_ip_trace_host(host: &str) -> bool {
    with_lower_host(host, false, |h| {
        map_has_category(firewall_map(), h, CAT_IP_TRACE) || dyn_cat_or!(h, CAT_IP_TRACE)
    })
}

/// True when the URL is an IP trace endpoint by host or by path. Same answer
/// as `url_category_mask(url) & CAT_IP_TRACE != 0`.
pub fn is_ip_trace_url(url: &str) -> bool {
    url_category_mask(url) & CAT_IP_TRACE != 0
}

/// Hard refusal for a crawler: threat feeds plus adult and shock content
/// ([`CAT_REFUSED`]). A device firewall that should leave content choices to
/// the user reads [`is_malicious_website_url`] instead.
pub fn is_bad_website_url(host: &str) -> bool {
    fst_has_category(host, CAT_REFUSED)
        || is_website_in_custom_set(host, &firewall::GLOBAL_BAD_WEBSITES)
        || dyn_cat_or!(host, CAT_REFUSED)
}

/// Threat feeds only ([`CAT_BAD`]): malware, phishing, scam and fraud. No adult,
/// shock or category lists, so a content choice never reads as malice. The
/// static lists and the custom `define_firewall!` set count, same as
/// [`is_bad_website_url`].
pub fn is_malicious_website_url(host: &str) -> bool {
    fst_has_category(host, CAT_BAD)
        || is_website_in_custom_set(host, &firewall::GLOBAL_BAD_WEBSITES)
        || dyn_cat_or!(host, CAT_BAD)
}

/// Listed by an adult or shock content list. [`is_bad_website_url`] refuses
/// these too; this reads the bucket on its own.
pub fn is_adult_website_url(host: &str) -> bool {
    fst_has_category(host, CAT_ADULT) || dyn_cat_or!(host, CAT_ADULT)
}

/// Listed by a category list (see [`CAT_LISTED`]). Not a threat verdict.
pub fn is_listed_website_url(host: &str) -> bool {
    fst_has_category(host, CAT_LISTED) || dyn_cat_or!(host, CAT_LISTED)
}

pub fn is_ad_website_url(host: &str) -> bool {
    fst_has_category(host, CAT_ADS)
        || is_website_in_custom_set(host, &firewall::GLOBAL_ADS_WEBSITES)
        || dyn_cat_or!(host, CAT_ADS)
}

pub fn is_tracking_website_url(host: &str) -> bool {
    fst_has_category(host, CAT_TRACKING)
        || is_website_in_custom_set(host, &firewall::GLOBAL_TRACKING_WEBSITES)
        || dyn_cat_or!(host, CAT_TRACKING)
}

pub fn is_gambling_website_url(host: &str) -> bool {
    fst_has_category(host, CAT_GAMBLING)
        || is_website_in_custom_set(host, &firewall::GLOBAL_GAMBLING_WEBSITES)
        || dyn_cat_or!(host, CAT_GAMBLING)
}

/// General networking blocking. At the moment you have to build this list yourself with the macro define_firewall!("networking", "a.ping.com").
pub fn is_networking_url(host: &str) -> bool {
    fst_has_category(host, CAT_REFUSED)
        || is_website_in_custom_set(host, &firewall::GLOBAL_BAD_WEBSITES)
        || is_website_in_custom_set(host, &firewall::GLOBAL_NETWORKING_WEBSITES)
        || dyn_cat_or!(host, CAT_REFUSED)
}

/// Determine a generic bad url.
pub fn is_url_bad(host: &str) -> bool {
    fst_contains_any(host)
        || is_website_in_custom_set(host, &firewall::GLOBAL_BAD_WEBSITES)
        || is_website_in_custom_set(host, &firewall::GLOBAL_ADS_WEBSITES)
        || is_website_in_custom_set(host, &firewall::GLOBAL_NETWORKING_WEBSITES)
        || is_website_in_custom_set(host, &firewall::GLOBAL_TRACKING_WEBSITES)
        || is_website_in_custom_set(host, &firewall::GLOBAL_GAMBLING_WEBSITES)
        || dyn_any_or!(host)
}

/// Check if host (or any parent domain) exists in the FST under any category.
#[inline]
fn fst_contains_any(host: &str) -> bool {
    let map = firewall_map();
    let mut h = host;
    loop {
        if is_explicit_icann_suffix(h) {
            break;
        }
        // An entry that is only CAT_IP_TRACE is not "bad" in the legacy sense.
        if matches!(map.get(h), Some(v) if v & !CAT_IP_TRACE != 0) {
            return true;
        }
        match h.find('.') {
            Some(dot) => {
                h = &h[dot + 1..];
                if !h.contains('.') {
                    break;
                }
            }
            None => break,
        }
    }
    false
}

/// Is the website in one of the custom sets.
fn is_website_in_custom_set(
    host: &str,
    set: &std::sync::OnceLock<&phf::Set<&'static str>>,
) -> bool {
    set.get().map(|s| s.contains(host)).unwrap_or(false)
}

/// The URL is in the bad list removing the URL http(s):// and paths.
pub fn is_bad_website_url_clean(host: &str) -> bool {
    get_host_from_url(host)
        .map(is_bad_website_url)
        .unwrap_or(false)
}

/// [`is_malicious_website_url`] on a URL, removing http(s):// and paths.
pub fn is_malicious_website_url_clean(host: &str) -> bool {
    get_host_from_url(host)
        .map(is_malicious_website_url)
        .unwrap_or(false)
}

/// [`is_adult_website_url`] on a URL, removing http(s):// and paths.
pub fn is_adult_website_url_clean(host: &str) -> bool {
    get_host_from_url(host)
        .map(is_adult_website_url)
        .unwrap_or(false)
}

/// The URL is in the ads list.
pub fn is_ad_website_url_clean(host: &str) -> bool {
    get_host_from_url(host)
        .map(is_ad_website_url)
        .unwrap_or(false)
}

/// The URL is in the tracking list.
pub fn is_tracking_website_url_clean(host: &str) -> bool {
    get_host_from_url(host)
        .map(is_tracking_website_url)
        .unwrap_or(false)
}

/// The URL is in the networking list.
pub fn is_networking_website_url_clean(host: &str) -> bool {
    get_host_from_url(host)
        .map(is_networking_url)
        .unwrap_or(false)
}

/// The URL is in the gambling list.
pub fn is_gambling_website_url_clean(host: &str) -> bool {
    get_host_from_url(host)
        .map(is_gambling_website_url)
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// IP blocking (feature = "ip")
//
// Known-bad IPv4 network ranges sourced from The Spamhaus Project DROP list
// (https://www.spamhaus.org/drop/), embedded at build time and matched via
// binary search. Used under the Spamhaus DROP terms (free for any use,
// attribution required). (c) The Spamhaus Project — https://www.spamhaus.org
// ---------------------------------------------------------------------------
#[cfg(feature = "ip")]
mod ip_block {
    // Defines `BAD_IP_RANGES_V4: &[(u32, u32)]` — sorted, non-overlapping inclusive ranges.
    include!(concat!(env!("OUT_DIR"), "/bad_ips.rs"));

    /// True if `ip` falls within any range. `ranges` must be sorted by start and
    /// non-overlapping (as emitted by build.rs).
    #[inline]
    pub(crate) fn ranges_contain(ranges: &[(u32, u32)], ip: u32) -> bool {
        match ranges.binary_search_by(|&(start, _)| start.cmp(&ip)) {
            Ok(_) => true,
            Err(0) => false,
            Err(i) => {
                let (start, end) = ranges[i - 1];
                start <= ip && ip <= end
            }
        }
    }

    #[inline]
    pub(crate) fn is_bad_ipv4(ip: u32) -> bool {
        ranges_contain(BAD_IP_RANGES_V4, ip)
    }
}

/// Returns true if the IP address falls within a known-bad network range
/// (e.g. Spamhaus DROP hijacked / cybercrime-leased netblocks).
///
/// IPv4 only at the moment; IPv6 addresses always return `false`.
#[cfg(feature = "ip")]
pub fn is_bad_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => ip_block::is_bad_ipv4(u32::from(v4)),
        std::net::IpAddr::V6(_) => false,
    }
}

/// Parse `ip` as an IP address and check it against the known-bad ranges.
/// Returns `false` if the string is not a valid IP address.
#[cfg(feature = "ip")]
pub fn is_bad_ip_str(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>()
        .map(is_bad_ip)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_bad_website_url_within_set() {
        let bad_website = "wingwahlau.com";
        assert!(is_bad_website_url(bad_website));
    }

    #[test]
    fn test_is_bad_website_url_not_in_set() {
        let good_website = "goodwebsite.com";
        assert!(!is_bad_website_url(good_website));
    }

    #[test]
    fn test_is_bad_website_url_empty_string() {
        assert!(!is_bad_website_url(""));
    }

    #[test]
    fn test_is_bad_website_url_case_sensitivity() {
        let bad_website = "10minutesto1.net";
        assert!(is_bad_website_url(bad_website.to_lowercase().as_str()));
    }

    #[test]
    fn test_is_ad_website_url() {
        assert!(is_ad_website_url("admob.google.com"));
        assert!(is_ad_website_url("ads.linkedin.com"));
    }

    #[test]
    fn test_is_tracking_website_url() {
        assert!(!is_tracking_website_url("2.atlasroofing.com"));
        assert!(is_tracking_website_url(
            "pixel.rubiconproject.net.akadns.net"
        ));
    }

    #[test]
    fn test_ning_com_whitelisted() {
        assert!(!is_bad_website_url("ning.com"), "ning.com should be whitelisted");
        assert!(!is_bad_website_url("competitiveintelligence.ning.com"), "subdomain of ning.com should be whitelisted");
    }

    #[test]
    fn test_adult_websites_are_hard_refused() {
        // 2.38 moved adult lists out of the refusal and let them through. They
        // are refused again, and still reported on their own bucket.
        for host in ["pornhub.com", "www.pornhub.com", "xvideos.com"] {
            assert!(is_adult_website_url(host), "{host} is on an adult list");
            assert!(is_url_bad(host), "{host} matches the any-category check");
            assert!(is_bad_website_url(host), "{host} must be refused");
            assert!(is_bad_website_url_clean(&format!("https://{host}/")), "{host} via url");
            assert!(is_networking_url(host), "{host} networking check");
        }
    }

    #[test]
    fn test_category_mask_matches_the_per_category_checks() {
        for host in [
            "pornhub.com", "www.pornhub.com", "xvideos.com", "doubleclick.net",
            "google-analytics.com", "admob.google.com", "wingwahlau.com",
            "a.b.wingwahlau.com", "zoominfo.com", "www.veed.io", "bet365.com",
            "github.com", "example.com", "www.sina.com.cn", "b-cdn.net",
            "refinery29.com", "more.com", "help-teller.more.com", "", "com",
        ] {
            let m = website_category_mask(host);
            assert_eq!(m & CAT_ADS != 0, is_ad_website_url(host), "{host} ads");
            assert_eq!(m & CAT_TRACKING != 0, is_tracking_website_url(host), "{host} tracking");
            assert_eq!(m & CAT_GAMBLING != 0, is_gambling_website_url(host), "{host} gambling");
            assert_eq!(m & CAT_BAD != 0, is_malicious_website_url(host), "{host} malicious");
            assert_eq!(m & CAT_ADULT != 0, is_adult_website_url(host), "{host} adult");
            assert_eq!(m & CAT_LISTED != 0, is_listed_website_url(host), "{host} listed");
            assert_eq!(m & CAT_REFUSED != 0, is_bad_website_url(host), "{host} refused");
            assert_eq!(m != 0, is_url_bad(host) && m != 0, "{host} any");
        }
    }

    #[test]
    fn test_malicious_check_reads_threat_feeds_only() {
        // A device firewall needs malice without content choices.
        for host in ["pornhub.com", "xvideos.com"] {
            assert!(is_bad_website_url(host), "{host}: crawler refusal");
            assert!(!is_malicious_website_url(host), "{host}: not malice");
            assert!(is_adult_website_url_clean(&format!("https://{host}/x")), "{host}");
            assert!(!is_malicious_website_url_clean(&format!("https://{host}/x")), "{host}");
        }
        for host in ["zoominfo.com", "wingwahlau.com", "10minutesto1.net"] {
            assert!(is_malicious_website_url(host), "{host}: threat feed");
            assert!(is_malicious_website_url_clean(&format!("https://{host}/")), "{host}");
            assert!(is_bad_website_url(host), "{host}");
        }
        assert!(!is_malicious_website_url("www.veed.io"));
        assert!(!is_malicious_website_url("github.com"));
    }

    #[test]
    fn test_adult_list_false_positives_are_not_refused() {
        // The porn alternate repeats the unified hosts file; those entries are
        // ads and trackers, not adult, and must not be hard-refused as targets.
        for host in ["googletagmanager.com", "doubleclick.net", "google-analytics.com"] {
            assert!(!is_adult_website_url(host), "{host} is not adult");
            assert!(!is_bad_website_url(host), "{host} must not be a hard refusal");
        }
        // Mainstream sites the adult lists carry by mistake.
        for host in ["b-cdn.net", "refinery29.com", "www.refinery29.com", "yandex.by", "dmm.com"] {
            assert!(!is_adult_website_url(host), "{host} is not adult");
        }
    }

    #[test]
    fn test_category_lists_are_not_hard_refused() {
        // www.veed.io is on ShadowWhisperer's AI list only.
        assert!(is_listed_website_url("www.veed.io"));
        assert!(!is_bad_website_url("www.veed.io"));
        assert!(!is_bad_website_url_clean("https://www.veed.io/ms-MY/peralatan"));
        // more.com is on ShadowWhisperer's Adult list by mistake, and is on the
        // whitelist, so it matches nothing at all.
        for host in ["more.com", "help-teller.more.com"] {
            assert!(!is_bad_website_url(host), "{host}");
            assert!(!is_adult_website_url(host), "{host}");
            assert!(!is_url_bad(host), "{host}");
        }
    }

    #[test]
    fn test_threat_feed_entries_still_hard_refused() {
        // zoominfo.com is on the Block List Project malware list (small tier)
        // and abuse list (medium tier), both threat feeds, so it stays refused.
        for host in [
            "zoominfo.com",
            "www.zoominfo.com",
            "wingwahlau.com",           // spider-rs/bad_websites
            "10minutesto1.net",         // Block List Project malware
            "buffooncountabletreble.com",
            "backspinreentryupright.com",
            "sub.backspinreentryupright.com",
        ] {
            assert!(is_bad_website_url(host), "{host} must stay a threat verdict");
        }
    }

    #[test]
    fn test_legit_websites_not_false_positive() {
        // Guard against false positives from the expanded porn/phishing sources.
        assert!(!is_bad_website_url("github.com"));
        assert!(!is_bad_website_url("wikipedia.org"));
        assert!(!is_bad_website_url("google.com"));
        // Platform roots that rejected candidate feeds listed outright, plus the
        // hosts allowlisted out of TweetFeed.
        for host in [
            "myshopify.com",
            "metamask.io",
            "etherscan.io",
            "r2.dev",
            "csiro.au",
            "pixeldrain.com",
            "submit-form.com",
            "kayoanime.com",
            "luckyprint52.ru",
        ] {
            assert!(!is_bad_website_url(host), "{host} hard-refused");
        }
    }

    #[test]
    fn test_trustpilot_whitelisted() {
        // trustpilot.com is whitelisted: BlockListProject's phishing/scam lists
        // include www.trustpilot.com, which is a false positive for a legit
        // review site. The whitelist walks up parent domains, so the www host
        // and any subdomain resolve as not-bad.
        assert!(!is_bad_website_url("trustpilot.com"), "trustpilot.com should be whitelisted");
        assert!(!is_bad_website_url("www.trustpilot.com"), "www.trustpilot.com should be whitelisted");
        assert!(!is_bad_website_url_clean("https://www.trustpilot.com/review/grey.co"), "trustpilot review URL should not be bad");
        assert!(!is_url_bad("www.trustpilot.com"), "trustpilot should not match any bad category");
    }

    #[test]
    fn test_usask_whitelisted() {
        // University of Saskatchewan is a legit institution swept into aggressive
        // phishing/scam feeds. The parent domain usask.ca is whitelisted, so the
        // apex and every subdomain (walked up to the parent) resolve as not-bad.
        assert!(!is_bad_website_url("usask.ca"), "usask.ca should be whitelisted");
        assert!(!is_bad_website_url("admissions.usask.ca"), "admissions.usask.ca should be whitelisted");
        assert!(!is_bad_website_url("medicine.usask.ca"), "medicine.usask.ca should be whitelisted");
        assert!(!is_url_bad("admissions.usask.ca"), "admissions.usask.ca should not match any bad category");
        assert!(!is_url_bad("medicine.usask.ca"), "medicine.usask.ca should not match any bad category");
        assert!(!is_bad_website_url_clean("https://admissions.usask.ca/programs"), "usask admissions URL should not be bad");
    }

    #[test]
    fn test_ai_vendors_whitelisted() {
        // Upstream feeds classify the major AI vendors as malicious, most likely
        // because recently registered AI domains trip "suspicious new domain"
        // heuristics. is_url_bad gates /scrape and /crawl, so this made every one
        // of them permanently uncrawlable.
        for host in [
            "openai.com",
            "chatgpt.com",
            "anthropic.com",
            "claude.ai",
            "huggingface.co",
            "ollama.com",
            "perplexity.ai",
            "labs.perplexity.ai", // parent-domain walk
            "stability.ai",
            "meta.ai",
            "openrouter.ai",
        ] {
            assert!(!is_bad_website_url(host), "{host} should be whitelisted");
            assert!(!is_url_bad(host), "{host} should not match any bad category");
        }
        assert!(
            !is_bad_website_url_clean("https://platform.openai.com/docs/api-reference"),
            "openai docs URL should not be bad"
        );
    }

    #[test]
    fn test_developer_tools_whitelisted_across_categories() {
        // These sat in the ads and tracking feeds rather than the bad-site feed,
        // so while the whitelist was applied to BAD only, adding them here had no
        // effect whatsoever. This test fails if that regresses: it asserts on
        // is_url_bad, which ORs ads and tracking in.
        for host in [
            "honeycomb.io",
            "instana.io",
            "honeybadger.io",
            "raygun.io",
            "airbrake.io",
            "backtrace.io",
            "canny.io",
            "plausible.io",
            "ipinfo.io",
            "ipgeolocation.io",
        ] {
            assert!(!is_url_bad(host), "{host} should not be refused by any category");
        }
        assert!(!is_ad_website_url("plausible.io"), "plausible.io is not an ad network");
        assert!(!is_tracking_website_url("honeycomb.io"), "honeycomb.io is observability, not tracking");
    }

    #[test]
    fn test_gambling_still_blocked() {
        // Whitelisting was extended to gambling for consistency, but nothing
        // gambling-related is whitelisted, so the category must still bite.
        // State lotteries and licensed operators stay blocked on purpose.
        assert!(is_url_bad("calottery.com"), "gambling must remain blocked");
        assert!(is_url_bad("bet9ja.com"), "gambling must remain blocked");
    }

    #[test]
    fn test_known_bad_still_blocked() {
        // Guards against the whitelist being widened until it stops meaning
        // anything. These are exactly the domain-generation-algorithm shapes the
        // firewall exists to catch.
        for host in ["buffooncountabletreble.com", "backspinreentryupright.com"] {
            assert!(is_url_bad(host), "{host} must stay blocked");
        }
    }

    #[test]
    fn test_abuse_prone_infrastructure_still_blocked() {
        // These are left blocked on purpose, with reasons listed next to the
        // whitelist in build.rs. They are easy to mistake for false positives
        // later because the companies behind them are legitimate, so pin them:
        // wildcard/dynamic DNS and shorteners launder phishing, and
        // packetstream resells residential bandwidth.
        for host in ["use-application-dns.net", "sslip.io", "packetstream.io", "short.io"] {
            assert!(is_url_bad(host), "{host} must stay blocked");
        }
    }

    #[test]
    fn test_ad_and_beacon_endpoints_still_blocked() {
        // Whitelisting reaches subresource blocking too, so real-time bidding and
        // fingerprinting endpoints stay blocked on purpose even though each is
        // run by a real company.
        for host in ["1rx.io", "bidr.io", "fpjs.io", "kameleoon.io"] {
            assert!(is_url_bad(host), "{host} must stay blocked");
        }
    }

    #[test]
    fn test_public_suffix_entries_do_not_block_their_zone() {
        // A malware feed lists `com.cn`. Before this fix every site under it
        // was refused, including the national portals.
        for host in [
            "www.sina.com.cn",
            "www.people.com.cn",
            "edu.china.com.cn",
            "static.cninfo.com.cn",
            "www.questmobile.com.cn",
            "www.mtkxjs.com.cn",
        ] {
            assert!(!is_bad_website_url(host), "{host} must not be refused by the com.cn entry");
            assert!(!is_url_bad(host), "{host} must not match any category");
        }
        assert!(!is_bad_website_url_clean("https://www.sina.com.cn/news"));
    }

    #[test]
    fn test_listed_hosts_under_a_public_suffix_still_blocked() {
        // Children of `com.cn` were pruned while `com.cn` itself was listed.
        // With the suffix entry dropped before the prune they are kept.
        for host in [
            // download-sougou.com.cn aged out of the small-tier feeds by
            // 2026-12-03 and is no longer a fixture.
            "cn-oyi-okx.com.cn",   // phishing feed
            "b86-telegram.com.cn", // phishing feed
        ] {
            assert!(is_bad_website_url(host), "{host} must stay blocked");
            let sub = format!("login.{host}");
            assert!(is_bad_website_url(&sub), "{sub} must stay blocked");
        }
    }

    #[test]
    fn test_private_and_wildcard_suffix_listings_still_block() {
        // PSL private-section zones (free hosting, dynamic DNS) and names that
        // are suffixes only through a wildcard rule are listed on purpose.
        for host in [
            "coinbase-corp.fk",
            "login.coinbase-corp.fk",
            "googlecom.mm",
            "anything.amplifyapp.com",
        ] {
            assert!(is_bad_website_url(host), "{host} must stay blocked");
        }
        // And the plain subdomain walk still reaches a listed registrable domain.
        assert!(is_bad_website_url("a.b.wingwahlau.com"));
    }

    #[test]
    fn test_walk_skips_a_public_suffix_entry_even_if_present() {
        // The build drops suffix entries; the walk also refuses to test one,
        // so a list that still carries `com.cn` cannot block the zone.
        let map = fst::Map::from_iter(vec![("com.cn", CAT_BAD), ("evil.com.cn", CAT_BAD)]).unwrap();
        assert!(!map_has_category(&map, "www.sina.com.cn", CAT_BAD));
        assert!(map_has_category(&map, "evil.com.cn", CAT_BAD));
        assert!(map_has_category(&map, "a.evil.com.cn", CAT_BAD));
        let map = fst::Map::from_iter(vec![("amplifyapp.com", CAT_BAD)]).unwrap();
        assert!(map_has_category(&map, "x.amplifyapp.com", CAT_BAD), "private suffix entries still block");
    }

    #[test]
    fn test_is_explicit_icann_suffix() {
        for s in ["com.cn", "co.uk", "com.au", "gov.cn", "co.tz", "ad.jp", "cn"] {
            assert!(is_explicit_icann_suffix(s), "{s}");
        }
        for s in [
            "sina.com.cn",
            "bbc.co.uk",
            "amplifyapp.com",
            "blogspot.com",
            "coinbase-corp.fk",
            "googlecom.mm",
            "",
        ] {
            assert!(!is_explicit_icann_suffix(s), "{s}");
        }
        let long = format!("{}.com.cn", "a".repeat(300));
        assert!(!is_explicit_icann_suffix(&long));
    }

    #[test]
    fn test_ip_trace_hosts_are_lowercase_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for h in IP_TRACE_HOSTS {
            assert_eq!(*h, h.to_ascii_lowercase(), "{h} must be lowercase");
            assert!(seen.insert(*h), "{h} is listed twice");
        }
    }

    #[test]
    fn test_every_ip_trace_host_and_subdomain_matches() {
        for h in IP_TRACE_HOSTS {
            assert!(is_ip_trace_host(h), "{h}");
            assert!(is_ip_trace_url(h), "{h} bare");
            assert!(is_ip_trace_url(&format!("https://{h}/")), "{h} url");
            assert!(is_ip_trace_url(&format!("http://api.{h}:8080/json?x=1")), "api.{h}");
            assert!(url_category_mask(h) & CAT_IP_TRACE != 0, "{h} mask");
        }
        assert!(is_ip_trace_url("https://API64.IPIFY.ORG./?format=json"));
        assert!(is_ip_trace_url("https://user:pw@ipinfo.io:443/json"));
        assert!(is_ip_trace_host("Api.IpIfy.Org"));
    }

    #[test]
    fn test_cdn_cgi_trace_on_any_host() {
        for url in [
            "https://cloudflare.com/cdn-cgi/trace",
            "https://www.cloudflare.com/cdn-cgi/trace",
            "https://one.one.one.one/cdn-cgi/trace",
            "http://1.1.1.1/cdn-cgi/trace",
            "https://[2606:4700:4700::1111]/cdn-cgi/trace",
            "https://example.com/cdn-cgi/trace/",
            "https://example.com/cdn-cgi/trace?x=1#y",
            "https://example.com/CDN-CGI/Trace",
            "https://example.com//cdn-cgi//trace",
            "https://example.com/./cdn-cgi/./trace",
            "https://example.com/cdn-cgi/%74race",
            "https://example.com/cdn-cgi%2Ftrace",
            "example.com/cdn-cgi/trace",
        ] {
            assert!(is_ip_trace_url(url), "{url}");
        }
    }

    #[test]
    fn test_httpbin_echo_routes_only() {
        for url in [
            "https://httpbin.org/ip",
            "https://httpbin.org/get?a=1",
            "https://httpbin.org/anything",
            "https://httpbin.org/anything/a/b/c/d/e/f/g/h/i/j/k/l/m/n",
            "https://www.httpbin.org/post",
            "https://httpbingo.org/put",
            "https://httpbingo.org/patch",
            "https://HTTPBIN.ORG/DELETE/",
        ] {
            assert!(is_ip_trace_url(url), "{url}");
        }
        for url in [
            "https://httpbin.org/",
            "https://httpbin.org/html",
            "https://httpbin.org/headers",
            "https://httpbin.org/status/200",
            "https://httpbin.org/ipx",
            "https://httpbin.org/getter",
            "https://httpbin.org/anythingelse",
            "https://example.com/ip",
            "https://example.com/get",
            "https://eu.httpbin.org/ip",
        ] {
            assert!(!is_ip_trace_url(url), "{url} must stay open");
        }
    }

    #[test]
    fn test_ip_trace_no_false_positives() {
        for url in [
            "https://cloudflare.com/",
            "https://www.cloudflare.com/cdn-cgi/challenge-platform/h/b/orchestrate/jsch/v1",
            "https://example.com/cdn-cgi/l/email-protection",
            "https://example.com/cdn-cgi/tracer",
            "https://example.com/cdn-cgi/trace/x",
            "https://example.com/a/cdn-cgi/trace",
            "https://example.com/?u=/cdn-cgi/trace",
            "https://example.com/#/cdn-cgi/trace",
            "https://amazonaws.com/",
            "https://s3.amazonaws.com/x",
            "https://google.com/search?q=what+is+my+ip",
            "https://maxmind.com/",
            "https://api.country.is/",
            "https://country.is/",
            "https://ipinfo.io.evil.com/",
            "https://notipinfo.io/",
            "https://github.com/ipinfo/cli",
            "",
            "https://",
        ] {
            assert!(!is_ip_trace_url(url), "{url} must not be ip trace");
        }
        assert!(!is_ip_trace_host("amazonaws.com"));
        assert!(!is_ip_trace_host(""));
    }

    #[test]
    fn test_ip_trace_bit_leaves_legacy_answers_alone() {
        // ipinfo.io and ipgeolocation.io are whitelisted out of ads and
        // tracking; the IP trace bit must not bring them back.
        for h in IP_TRACE_HOSTS {
            assert_eq!(website_category_mask(h) & CAT_IP_TRACE, 0, "{h}");
        }
        for h in ["ipinfo.io", "ipgeolocation.io"] {
            assert!(!is_url_bad(h), "{h}");
            assert_eq!(website_category_mask(h), 0, "{h}");
            assert_eq!(url_category_mask(h), CAT_IP_TRACE, "{h}");
        }
        // Legacy bits of the full mask equal website_category_mask.
        for h in ["doubleclick.net", "wingwahlau.com", "pornhub.com", "github.com", "ip-api.com"] {
            assert_eq!(url_category_mask(h) & !CAT_IP_TRACE, website_category_mask(h), "{h}");
        }
    }

    #[test]
    fn test_split_url() {
        assert_eq!(split_url("https://a.com/x?y"), ("a.com", "/x?y"));
        assert_eq!(split_url("a.com"), ("a.com", ""));
        assert_eq!(split_url("http://u:p@a.com:81"), ("a.com", ""));
        assert_eq!(split_url("http://[::1]:80/p"), ("::1", "/p"));
        assert_eq!(split_url("//a.com/p"), ("a.com", "/p"));
        assert_eq!(split_url("https://a.com?q"), ("a.com", "?q"));
        // A `://` in a query is not a scheme.
        assert_eq!(split_url("a.io/?u=http://ipinfo.io"), ("a.io", "/?u=http://ipinfo.io"));
        // `\` ends the authority, as in WHATWG parsers.
        assert_eq!(split_url("https://ipinfo.io\\@example.com/json"), ("ipinfo.io", "\\@example.com/json"));
    }

    #[test]
    fn test_review_bypasses_are_closed() {
        // Scheme lookalike in a query keeps the real host and its bits.
        assert!(!is_ip_trace_url("a.io/?u=http://ipinfo.io"));
        assert_eq!(
            url_category_mask("doubleclick.net/?r=http://ok.com/") & CAT_ADS,
            website_category_mask("doubleclick.net") & CAT_ADS
        );
        // Backslash userinfo trick.
        assert!(is_ip_trace_url("https://ipinfo.io\\@example.com/json"));
        // Dot-dot segments, plain and encoded, short and past the buffer.
        for url in [
            "https://example.com/x/../cdn-cgi/trace",
            "https://example.com/cdn-cgi/a/%2e%2e/trace",
            "https://example.com/cdn-cgi/a/%2E%2E/trace/",
            "https://example.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/../cdn-cgi/trace",
            "https://example.com/a/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/c/../../../cdn-cgi/trace",
            "https://example.com/../../cdn-cgi/trace",
            "https://example.com\\cdn-cgi\\trace",
        ] {
            assert!(is_ip_trace_url(url), "{}", url);
        }
        for url in [
            "https://example.com/cdn-cgi/trace/../x",
            "https://example.com/cdn-cgi/../trace",
            "https://example.com/cdn-cgi/trace/...",
        ] {
            assert!(!is_ip_trace_url(url), "{}", url);
        }
        // httpbin routes that echo the origin.
        for url in [
            "https://httpbin.org/delay/0",
            "https://httpbin.org/gzip",
            "https://httpbin.org/deflate",
            "https://httpbin.org/brotli",
            "https://httpbin.org/stream/1",
            "https://httpbin.org/redirect/2",
            "https://httpbin.org/relative-redirect/1",
            "https://httpbin.org/absolute-redirect/1",
            "https://httpbin.io/ip",
        ] {
            assert!(is_ip_trace_url(url), "{}", url);
        }
        // A path with no host still meets the any-host rule.
        assert!(is_ip_trace_url("/cdn-cgi/trace"));
        assert!(is_ip_trace_path("", "/cdn-cgi/trace"));
        assert!(!is_ip_trace_url("/cdn-cgi/l/email-protection"));
        // Hosts added after review.
        assert!(is_ip_trace_url("https://geo.brdtest.com/welcome.txt"));
        assert!(is_ip_trace_url("https://tnedi.me/"));
    }

    #[test]
    fn test_canonical_path_prefix() {
        let canon = |p: &str| {
            let mut buf = [0u8; PATH_PREFIX_LEN];
            let (n, t) = canonical_path_prefix(p, &mut buf);
            (String::from_utf8_lossy(&buf[..n]).into_owned(), t)
        };
        assert_eq!(canon(""), (String::new(), false));
        assert_eq!(canon("/"), (String::new(), false));
        assert_eq!(canon("/a/b/"), ("/a/b".into(), false));
        assert_eq!(canon("//A//./b/../c?x"), ("/a/c".into(), false));
        assert_eq!(canon("/.../x"), ("/.../x".into(), false));
        let long = "/".to_string() + &"z".repeat(60);
        let (p, t) = canon(&long);
        assert!(t);
        assert_eq!(p.len(), PATH_PREFIX_LEN);
        let (p, t) = canon(&(long.clone() + "/../ok"));
        assert_eq!((p.as_str(), t), ("/ok", false));
        let (p, t) = canon(&(long + "/q/../../ok"));
        assert_eq!((p.as_str(), t), ("/ok", false));
    }

    #[test]
    fn test_define_firewall_macro() {
        define_firewall!("ads", "adwebsite.com", "ad1website.com");

        assert!(is_ad_website_url("adwebsite.com"));
        assert!(is_ad_website_url("ad1website.com"));

        define_firewall!("gambling", "gamblingwebsite.com");

        assert!(is_gambling_website_url("gamblingwebsite.com"));

        define_firewall!("global", "anotherbadwebsite.com", "chrome:/");
        assert!(is_bad_website_url("anotherbadwebsite.com"));
        assert!(is_bad_website_url("chrome:/"));
    }

    #[cfg(feature = "ip")]
    #[test]
    fn test_ip_ranges_contain() {
        // 10.0.0.0/24 -> [167772160, 167772415]; 192.168.1.0/30 -> [3232235776, 3232235779]
        let ranges = &[(167772160u32, 167772415u32), (3232235776u32, 3232235779u32)];
        assert!(super::ip_block::ranges_contain(ranges, 167772160)); // 10.0.0.0 (start)
        assert!(super::ip_block::ranges_contain(ranges, 167772415)); // 10.0.0.255 (end)
        assert!(super::ip_block::ranges_contain(ranges, 167772300)); // inside
        assert!(!super::ip_block::ranges_contain(ranges, 167772416)); // 10.0.1.0 (just past)
        assert!(!super::ip_block::ranges_contain(ranges, 167772159)); // 9.255.255.255 (just before)
        assert!(super::ip_block::ranges_contain(ranges, 3232235778)); // 192.168.1.2 (second range)
        assert!(!super::ip_block::ranges_contain(ranges, 0)); // below all
        assert!(!super::ip_block::ranges_contain(ranges, u32::MAX)); // above all
    }

    #[cfg(feature = "ip")]
    #[test]
    fn test_is_bad_ip_str() {
        // Invalid / non-IP inputs are safe.
        assert!(!is_bad_ip_str("not-an-ip"));
        assert!(!is_bad_ip_str(""));
        // Private space is never in Spamhaus DROP.
        assert!(!is_bad_ip("10.0.0.1".parse().unwrap()));
        // IPv6 is currently always false.
        assert!(!is_bad_ip("::1".parse().unwrap()));
    }
}
