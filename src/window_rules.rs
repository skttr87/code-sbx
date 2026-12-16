//! Pure rules of the code-sbx window (M009 Step 4a): which URLs the window may show, the browser
//! arguments, the H22 external-link validation and the webview-host (S26g) routing. No COM, no windows;
//! everything here is unit-tested without WebView2.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use crate::jsonc::extract_string_field;
use crate::reh_patch::{WEBVIEW_PRE_DIR, WEBVIEW_PRE_FILES, verify_webview_pre_files};

pub const AUMID: &str = "Ihsan.CodeSbx.App";
pub const WINDOW_TITLE: &str = "code-sbx";
/// Request filter of the webview hosts (S26g).
pub const CDN_FILTER: &str = "https://*.vscode-cdn.net/*";
pub const MAX_EXTERNAL_URL: usize = 4096;
/// COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND of a webview-host mapping: DENY_CORS (2). With DENY (0) the mapping
/// also refuses the cross-origin iframe navigation from the IDE page: after a top-page reload the request
/// of an already-mapped host is served by the mapping (not raised to WebResourceRequested) and fails, so the
/// webview shows the browser error page. DENY_CORS keeps fetch/XHR from other origins blocked.
pub const MAP_ACCESS_KIND: i32 = 2;
/// Upper bound of virtual host mappings per session (they are never removed, open item).
pub const MAX_MAPPED_HOSTS: usize = 10_000;
const TEMPLATE_KEY: &str = "webviewContentExternalBaseUrlTemplate";

/// `http://127.0.0.1:<port>/`, the only top-level origin of the window.
pub fn ide_origin(ide_port: u16) -> String {
    format!("http://127.0.0.1:{ide_port}/")
}

// ------------------------------------------------------------------ URL helpers

/// (host, path) of an `https://host/path?query#fragment` URL; query and fragment are cut. None for any
/// other shape (other scheme, user info, port, backslash, empty host).
pub fn split_https(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, tail) = rest.split_at(end);
    if host.is_empty() || host.contains(['@', ':', '\\']) {
        return None;
    }
    let path = &tail[..tail.find(['?', '#']).unwrap_or(tail.len())];
    Some((host, if path.is_empty() { "/" } else { path }))
}

/// `^[a-z0-9-]{8,63}\.vscode-cdn\.net$` (the webview host shape; lower case as the browser normalises hosts).
pub fn cdn_host_ok(host: &str) -> bool {
    match host.strip_suffix(".vscode-cdn.net") {
        Some(h) => (8..=63).contains(&h.len()) && h.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        None => false,
    }
}

/// The webview host of an `https://<uuid>.vscode-cdn.net/...` URL.
pub fn cdn_host(url: &str) -> Option<&str> {
    split_https(url).map(|(h, _)| h).filter(|h| cdn_host_ok(h))
}

/// Host part of an http(s) URL for logs (lower case, no port, no credentials). Never the path or query.
pub fn log_host(url: &str) -> String {
    let l = url.to_ascii_lowercase();
    let Some(rest) = l.strip_prefix("http://").or_else(|| l.strip_prefix("https://")) else {
        return "(not http)".into();
    };
    let authority = &rest[..rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len())];
    let hostport = authority.rsplit('@').next().unwrap_or("");
    let host = match hostport.strip_prefix('[') {
        Some(v6) => format!("[{}]", v6.split(']').next().unwrap_or("")),
        None => hostport.split(':').next().unwrap_or("").trim_end_matches('.').to_string(),
    };
    let host: String = host.chars().filter(|c| c.is_ascii_graphic()).take(100).collect();
    if cdn_host_ok(&host) { "<uuid>.vscode-cdn.net".into() } else { host }
}

/// Host for the "download blocked" log line: the host of an http(s) or `blob:` URL; `(data)` for a `data:`
/// URL; never a path, query or content.
pub fn download_log_host(url: &str) -> String {
    let l = url.trim_start();
    // `get` returns None inside a multi-byte character instead of panicking
    if l.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("data:")) {
        return "(data)".into();
    }
    if l.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("blob:")) {
        return log_host(&l[5..]);
    }
    log_host(l)
}

/// Scheme for the "external protocol cancelled" log line: the text before the first ':' (ASCII graphic, at
/// most 32 chars), `?` when there is none; never the rest of the URI.
pub fn external_scheme_log(uri: &str) -> String {
    let Some((s, _)) = uri.trim_start().split_once(':') else {
        return "?".into();
    };
    let s: String = s.chars().filter(|c| c.is_ascii_graphic()).take(32).collect();
    if s.is_empty() { "?".into() } else { s }
}

// ------------------------------------------------------------------ navigation

/// Top-level navigations the window allows: the IDE bridge origin and our own webview hosts. Everything
/// else is cancelled in NavigationStarting.
pub fn nav_allowed(url: &str, ide_port: u16) -> bool {
    url.starts_with(&ide_origin(ide_port)) || cdn_host(url).is_some()
}

// ------------------------------------------------------------------ browser arguments

/// Additional browser arguments. `<-loopback>` removes the implicit loopback bypass, so every loopback
/// destination goes through the tunnel proxy (which decides); only the IDE bridge is direct. Everything
/// else also goes through the proxy (it connects directly in online mode and refuses vscode-cdn.net).
pub fn browser_args(proxy_port: u16, ide_port: u16) -> Vec<String> {
    let mut v = vec![
        format!("--proxy-server=http://127.0.0.1:{proxy_port}"),
        format!("--proxy-bypass-list=<-loopback>;127.0.0.1:{ide_port}"),
    ];
    v.extend(crate::fsa::BROWSER_SWITCHES.iter().map(|s| s.to_string()));
    v
}

/// The window never opens a debugging port (rules: no remote debugging). Err names the offending argument.
pub fn assert_no_remote_debugging(args: &[String]) -> Result<(), String> {
    for a in args {
        let l = a.to_ascii_lowercase();
        if l.contains("remote-debugging") || l.contains("remote-allow-origins") || l.contains("devtools-port") {
            return Err(format!("browser argument refused (debugging): {}", a.split('=').next().unwrap_or("")));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ H22 external links

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalLink {
    /// lower-case host (what the dialog shows and the log keeps)
    pub host: String,
    pub url: String,
    /// explicit port other than 443 (the dialog shows it)
    pub port: Option<u16>,
}

/// After the host only RFC 3986 characters: unreserved, sub-delims, `:` `@` `/` `?` `#`, and `%` followed by
/// two hex digits. Everything else (`"` `<` `>` `^` `` ` `` `{` `}` `|` `\` `[` `]`, a lone `%`) is refused.
fn url_tail_ok(tail: &str) -> bool {
    let b = tail.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b'%' => {
                if !(i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit()) {
                    return false;
                }
                i += 2;
            }
            c if c.is_ascii_alphanumeric() => {}
            b'-' | b'.' | b'_' | b'~' => {}
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' => {}
            b':' | b'@' | b'/' | b'?' | b'#' => {}
            _ => return false,
        }
        i += 1;
    }
    true
}

/// IPv4 literals that are never a public web site: loopback, unspecified, link-local, broadcast, private
/// (10/8, 172.16/12, 192.168/16), 0/8, CGNAT 100.64/10, multicast and reserved (224/4, 240/4). Host NAMES
/// are not resolved here, so a name that points at a private address is not caught.
pub fn ipv4_not_public(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_loopback()
        || a.is_unspecified()
        || a.is_link_local()
        || a.is_broadcast()
        || a.is_private()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || o[0] >= 224
}

fn host_label_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
        && !h.starts_with(['-', '.'])
        && h.split('.').all(|l| (1..=63).contains(&l.len()))
}

/// RFC 3492 Punycode encoder (the part after `xn--`). `None` on overflow.
fn punycode_encode(input: &[char]) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    fn digit(d: u32) -> char {
        if d < 26 { (b'a' + d as u8) as char } else { (b'0' + (d - 26) as u8) as char }
    }
    fn adapt(delta: u32, points: u32, first: bool) -> u32 {
        let mut d = if first { delta / 700 } else { delta / 2 };
        d += d / points;
        let mut k = 0;
        while d > ((BASE - TMIN) * TMAX) / 2 {
            d /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * d / (d + 38)
    }
    let mut out: String = input.iter().filter(|c| c.is_ascii()).collect();
    let basic = out.len() as u32;
    let mut handled = basic;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
    while (handled as usize) < input.len() {
        let m = input.iter().map(|c| *c as u32).filter(|c| *c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
        n = m;
        for c in input.iter().map(|c| *c as u32) {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let (mut q, mut k) = (delta, BASE);
                loop {
                    let t = if k <= bias { TMIN } else if k >= bias + TMAX { TMAX } else { k - bias };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n += 1;
    }
    Some(out)
}

/// The ASCII form of a host name: ASCII labels are lower-cased, every label with a non-ASCII character
/// becomes `xn--<punycode>` (so look-alike letters are visible). No UTS 46 mapping beyond lower-casing.
fn ascii_host(host: &str) -> Option<String> {
    if host.is_ascii() {
        return Some(host.to_ascii_lowercase());
    }
    let mut labels = Vec::new();
    for label in host.split('.') {
        if label.is_ascii() {
            labels.push(label.to_ascii_lowercase());
        } else {
            let chars: Vec<char> = label.chars().flat_map(char::to_lowercase).collect();
            labels.push(format!("xn--{}", punycode_encode(&chars)?));
        }
    }
    Some(labels.join("."))
}

/// H22: `https://` only; no credentials, control characters, whitespace, backslash, loopback or numeric
/// host forms, no webview host, at most 4 KB, non-ASCII only in the host (shown and opened as punycode).
/// Returns the host for the confirmation dialog.
pub fn validate_external_url(url: &str) -> Result<ExternalLink, &'static str> {
    if url.len() > MAX_EXTERNAL_URL {
        return Err("longer than 4 KB");
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("control character or whitespace");
    }
    if url.contains('\\') {
        return Err("backslash");
    }
    if !url.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://")) {
        return Err("not an https:// URL");
    }
    let rest = &url[8..];
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.contains('@') {
        return Err("credentials in the URL");
    }
    if authority.starts_with('[') {
        return Err("IP literal host");
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) || p.parse::<u16>().map_or(true, |n| n == 0) {
            return Err("bad port");
        }
    }
    if url[8 + authority.len()..].bytes().any(|c| !c.is_ascii()) {
        return Err("non-ASCII character after the host");
    }
    if !url_tail_ok(&url[8 + authority.len()..]) {
        return Err("character not allowed in a URL (RFC 3986)");
    }
    let host_raw = host.trim_end_matches('.');
    let Some(host) = ascii_host(host_raw) else {
        return Err("host form (cannot be shown in ASCII)");
    };
    if !host_label_ok(&host) {
        return Err("host form (empty or not plain ASCII)");
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return Err("loopback host");
    }
    if cdn_host_ok(&host) || host == "vscode-cdn.net" || host.ends_with(".vscode-cdn.net") {
        return Err("webview host");
    }
    // numeric forms: only a plain dotted IPv4 that is not loopback, unspecified or link-local
    let last = host.rsplit('.').next().unwrap_or("");
    if last.bytes().all(|c| c.is_ascii_digit()) || last.starts_with("0x") {
        match host.parse::<Ipv4Addr>() {
            Ok(a) if !ipv4_not_public(a) => {}
            _ => return Err("numeric host form"),
        }
    }
    // an IDN host is opened exactly as it is shown (punycode)
    let url = if host_raw.is_ascii() {
        url.to_string()
    } else {
        let port_part = authority.find(':').map_or("", |i| &authority[i..]);
        format!("{}{host}{port_part}{}", &url[..8], &url[8 + authority.len()..])
    };
    let port = port.and_then(|p| p.parse::<u16>().ok()).filter(|n| *n != 443);
    Ok(ExternalLink { host, url, port })
}

/// Who asked for the link (dialog wording only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkSource {
    /// a page of the IDE window
    Page,
    /// a program inside the sandbox (BROWSER helper, rundll32 shim)
    Program,
}

/// Text of the confirmation dialog: the host name only (never the path or query), on its own line.
pub fn confirm_text_for(source: LinkSource, host: &str, port: Option<u16>) -> String {
    let port = port.map(|p| format!("   (port {p})")).unwrap_or_default();
    let who = match source {
        LinkSource::Page => "A page in code-sbx",
        LinkSource::Program => "A program inside code-sbx",
    };
    format!(
        "{who} asked to open a link in your default browser.\n\n    Host:   {host}{port}\n\n\
         Press OK only if you expected this and trust this site. Cancel does nothing."
    )
}

/// Text for a link requested by a page of the window.
pub fn confirm_text(host: &str) -> String {
    confirm_text_for(LinkSource::Page, host, None)
}

// ------------------------------------------------------------------ S26g webview hosts

/// (file name, Content-Type) in the order of `WEBVIEW_PRE_FILES`.
pub const CDN_CONTENT_TYPES: [&str; 3] = ["text/html; charset=utf-8", "text/html; charset=utf-8", "text/javascript"];

/// `/insider/<40 hex>/out/vs/workbench/contrib/webview/browser/pre/` from the reh `product.json`
/// template `https://{{uuid}}.vscode-cdn.net<path>`; anything else is refused.
pub fn cdn_template_path(product_json: &str) -> Result<String, String> {
    let t = extract_string_field(product_json, TEMPLATE_KEY).ok_or("product.json has no webview URL template")?;
    let path = t
        .strip_prefix("https://{{uuid}}.vscode-cdn.net")
        .ok_or_else(|| "webview URL template is not https://{{uuid}}.vscode-cdn.net/...".to_string())?;
    let mid = path
        .strip_prefix("/insider/")
        .and_then(|r| r.split_once('/'))
        .ok_or("webview URL template path form")?;
    let (commit, rest) = mid;
    if commit.len() != 40 || !commit.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("webview URL template commit is not 40 hex characters".into());
    }
    if rest != format!("{WEBVIEW_PRE_DIR}/") {
        return Err("webview URL template does not point at the pinned pre/ directory".into());
    }
    Ok(path.to_string())
}

/// Index into the pinned files when this request is exactly one of them: GET or HEAD, a webview host,
/// path exactly `prefix` + name (no extra segment).
pub fn cdn_route(method: &str, url: &str, prefix: &str) -> Option<usize> {
    if method != "GET" && method != "HEAD" {
        return None;
    }
    let (host, path) = split_https(url)?;
    if !cdn_host_ok(host) {
        return None;
    }
    let name = path.strip_prefix(prefix)?;
    WEBVIEW_PRE_FILES.iter().position(|(n, _)| *n == name)
}

/// The pre files, hash-verified.
pub struct CdnFiles {
    /// folder to map (`<data>\webview-cdn`), containing `insider\<commit>\...\pre\`
    pub root: PathBuf,
    /// URL path prefix of the pinned directory (ends with `/`)
    pub prefix: String,
    /// bodies in `WEBVIEW_PRE_FILES` order
    pub bodies: Vec<Vec<u8>>,
}

/// Verify the pre files of the reh tree against their pins (refuse on mismatch), copy them to
/// `<data_dir>\webview-cdn\<template path>\`, verify the copies again and read them.
pub fn prepare_cdn_files(reh_root: &Path, data_dir: &Path) -> Result<CdnFiles, String> {
    verify_webview_pre_files(reh_root)?;
    let product = std::fs::read_to_string(reh_root.join("product.json")).map_err(|e| format!("read product.json: {e}"))?;
    let prefix = cdn_template_path(&product)?;
    let root = data_dir.join("webview-cdn");
    let mut dst = root.clone();
    for seg in prefix.split('/').filter(|s| !s.is_empty()) {
        dst.push(seg);
    }
    let mut src = reh_root.to_path_buf();
    for seg in WEBVIEW_PRE_DIR.split('/') {
        src.push(seg);
    }
    std::fs::create_dir_all(&dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    let mut bodies = Vec::new();
    for (name, sha) in WEBVIEW_PRE_FILES {
        let to = dst.join(name);
        std::fs::copy(src.join(name), &to).map_err(|e| format!("copy {name}: {e}"))?;
        crate::download::verify_sha256(&to, sha)?;
        bodies.push(std::fs::read(&to).map_err(|e| format!("read {name}: {e}"))?);
    }
    Ok(CdnFiles { root, prefix, bodies })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_scheme_is_clipped_to_the_scheme_only() {
        assert_eq!(external_scheme_log("search-ms:query=x&crumb=location:C:\\"), "search-ms");
        assert_eq!(external_scheme_log("ms-settings:privacy"), "ms-settings");
        assert_eq!(external_scheme_log("no colon here"), "?");
        assert_eq!(external_scheme_log(":x"), "?");
        assert_eq!(external_scheme_log(&format!("{}:x", "a".repeat(100))).len(), 32);
    }

    const U: &str = "abcdef0123456789abcdef0123456789";
    const PREFIX: &str = "/insider/ef65ac1ba57f57f2a3961bfe94aa20481caca4c6/out/vs/workbench/contrib/webview/browser/pre/";

    #[test]
    fn navigation_allows_only_the_ide_origin_and_our_webview_hosts() {
        let ok = [
            "http://127.0.0.1:47613/".to_string(),
            "http://127.0.0.1:47613/?tkn=abc&folder=/x:/".to_string(),
            "http://127.0.0.1:47613/static/a.js".to_string(),
            format!("https://{U}.vscode-cdn.net{PREFIX}index.html?id=1"),
        ];
        for u in &ok {
            assert!(nav_allowed(u, 47613), "{u}");
        }
        let refused = [
            "http://127.0.0.1:47614/",
            "http://127.0.0.1:476130/",
            "http://127.0.0.1:47613",
            "http://127.0.0.1:47613@evil.example/",
            "http://127.0.0.1:47613.evil.example/",
            "http://localhost:47613/",
            "http://127.0.0.2:47613/",
            "http://[::1]:47613/",
            "https://127.0.0.1:47613/",
            "HTTP://127.0.0.1:47613/",
            "https://example.com/",
            "https://vscode-cdn.net/",
            "https://short.vscode-cdn.net/",
            "https://abcdef0123456789.vscode-cdn.net.evil.example/",
            "https://abcdef0123456789.vscode-cdn.net:444/",
            "https://u@abcdef0123456789.vscode-cdn.net/",
            "http://abcdef0123456789.vscode-cdn.net/",
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            "data:text/html,x",
            "about:blank",
            "ms-settings:",
            "vscode-webview://abc/index.html",
            "",
        ];
        for u in refused {
            assert!(!nav_allowed(u, 47613), "{u}");
        }
    }

    #[test]
    fn external_links_are_https_only_and_strict() {
        let l = validate_external_url("https://Example.COM/path?q=1#f").unwrap();
        assert_eq!((l.host.as_str(), l.url.as_str()), ("example.com", "https://Example.COM/path?q=1#f"));
        assert_eq!(validate_external_url("https://accounts.example.org:8443/a").unwrap().host, "accounts.example.org");
        assert_eq!(validate_external_url("https://93.184.216.34/").unwrap().host, "93.184.216.34");
        for bad in [
            "http://example.com/",
            "file:///C:/x",
            "file://server/share/x",
            "ms-settings:network",
            "ms-msdt:/id",
            "javascript:alert(1)",
            "vbscript:x",
            "data:text/html,x",
            "\\\\server\\share\\x",
            "https:example.com",
            "https:///example.com",
            "https://user@example.com/",
            "https://user:pw@example.com/",
            "https://example.com/a b",
            "https://example.com/\u{7}",
            "https://example.com/\r\nHost: x",
            "https://example.com\\@evil.example/",
            "https://[::1]/",
            "https://localhost/",
            "https://a.localhost/",
            "https://127.0.0.1/",
            "https://2130706433/",
            "https://0x7f.0.0.1/",
            "https://0.0.0.0/",
            "https://example.com:0/",
            "https://example.com:99999/",
            "https://example.com:/",
            "https://abcdef0123456789.vscode-cdn.net/",
            "https://example.com/caf\u{e9}",
            "https://example.com/?q=\u{202e}x",
            "https://example.com./x\u{3000}y",
            "https://a..b/",
            "https://.example.com/",
            "https://-a.example.com/",
            "HTTPS:\\\\example.com",
            "https://example.com/%\u{0}",
            "https://exa mple.com/",
            "https://example.com:443:80/",
            "https://example.com@/",
            "https://:@example.com/",
            "https://[::ffff:1.2.3.4]/",
            "ftp://example.com/",
            "https",
            // characters outside RFC 3986 after the host, and a lone or short %
            "https://example.com/a\"b",
            "https://example.com/a<b",
            "https://example.com/a>b",
            "https://example.com/a^b",
            "https://example.com/a`b",
            "https://example.com/a{b",
            "https://example.com/a}b",
            "https://example.com/a|b",
            "https://example.com/a[b",
            "https://example.com/a]b",
            "https://example.com/a%",
            "https://example.com/a%2",
            "https://example.com/a%zz",
            "https://example.com/a%2g",
            "https://example.com/?q=100%",
            // IPv4 literals that are not public
            "https://10.1.2.3/",
            "https://172.16.0.1/",
            "https://172.31.255.255/",
            "https://192.168.1.1/",
            "https://100.64.0.1/",
            "https://100.127.255.255/",
            "https://169.254.169.254/",
            "https://0.1.2.3/",
            "https://224.0.0.1/",
            "https://240.0.0.1/",
            "https://255.255.255.255/",
            "https://[fd00::1]/",
            "https://[fe80::1]/",
            "",
        ] {
            assert!(validate_external_url(bad).is_err(), "{bad:?}");
        }
        // RFC 3986 characters and valid escapes are fine; a public IPv4 literal too
        for ok in [
            "https://example.com/a-b._~!$&'()*+,;=:@/?q=%41%7e#frag",
            "https://example.com/?a=b&c=%E4%BD%A0",
            "https://172.32.0.1/",
            "https://100.63.255.255/",
            "https://100.128.0.1/",
            "https://93.184.216.34/",
        ] {
            assert!(validate_external_url(ok).is_ok(), "{ok}");
        }
        // IDN hosts are shown and opened in ASCII (punycode), so look-alikes are visible
        let l = validate_external_url("https://ex\u{e4}mple.com:8443/p?q=1").unwrap();
        assert_eq!(l.host, "xn--exmple-cua.com");
        assert_eq!(l.url, "https://xn--exmple-cua.com:8443/p?q=1");
        assert_eq!(validate_external_url("https://B\u{fc}cher.example/").unwrap().host, "xn--bcher-kva.example");
        assert_eq!(validate_external_url("https://m\u{fc}nchen.de/").unwrap().host, "xn--mnchen-3ya.de");
        // Cyrillic 'a' looks like Latin 'a' but is not the same host
        let cyr = validate_external_url("https://\u{430}pple.com/").unwrap();
        assert!(cyr.host.starts_with("xn--") && cyr.host != "apple.com", "{}", cyr.host);
        assert_eq!(punycode_encode(&['\u{4ed6}', '\u{4eec}', '\u{4e3a}', '\u{4ec0}', '\u{4e48}', '\u{4e0d}', '\u{8bf4}', '\u{4e2d}', '\u{6587}']).as_deref(), Some("ihqwcrb4cv8a8dqg056pqjye"));
        let long = format!("https://example.com/{}", "a".repeat(MAX_EXTERNAL_URL));
        assert!(validate_external_url(&long).is_err());
        let just = format!("https://example.com/{}", "a".repeat(MAX_EXTERNAL_URL - "https://example.com/".len()));
        assert_eq!(just.len(), MAX_EXTERNAL_URL);
        assert!(validate_external_url(&just).is_ok());
    }

    #[test]
    fn download_log_keeps_the_host_only() {
        assert_eq!(download_log_host("data:text/plain;base64,QUJD"), "(data)");
        assert_eq!(download_log_host("DATA:text/html,x"), "(data)");
        assert_eq!(download_log_host("blob:http://127.0.0.1:47613/1234-abcd"), "127.0.0.1");
        assert_eq!(download_log_host("blob:https://abcdef0123456789.vscode-cdn.net/x"), "<uuid>.vscode-cdn.net");
        assert_eq!(download_log_host("https://example.com/a/b.zip?token=secret"), "example.com");
        assert_eq!(download_log_host("file:///c:/x"), "(not http)");
        // byte 5 inside a multi-byte character: no panic
        let _ = download_log_host("abc\u{e9}\u{e9}x");
    }

    #[test]
    fn dialog_and_log_show_the_host_only() {
        let t = confirm_text("example.com");
        assert!(t.contains("Host:   example.com"));
        let p = confirm_text_for(LinkSource::Program, "example.com", None);
        assert!(p.starts_with("A program inside code-sbx") && p.contains("Host:   example.com"));
        assert!(!p.contains("http"), "no path or query in the dialog");
        let q = confirm_text_for(LinkSource::Program, "example.com", Some(8443));
        assert!(q.contains("Host:   example.com   (port 8443)"));
        // the port is shown only when it is not 443
        assert_eq!(validate_external_url("https://example.com:8443/").unwrap().port, Some(8443));
        assert_eq!(validate_external_url("https://example.com:443/").unwrap().port, None);
        assert_eq!(validate_external_url("https://example.com/").unwrap().port, None);
        assert_eq!(log_host("https://user@Example.com:444/p?secret=1"), "example.com");
        assert_eq!(log_host(&format!("https://{U}.vscode-cdn.net/x")), "<uuid>.vscode-cdn.net");
        assert_eq!(log_host("file:///x"), "(not http)");
    }

    #[test]
    fn browser_args_route_loopback_through_the_proxy_and_open_no_debug_port() {
        let a = browser_args(51000, 47613);
        assert_eq!(a[0], "--proxy-server=http://127.0.0.1:51000");
        assert_eq!(a[1], "--proxy-bypass-list=<-loopback>;127.0.0.1:47613");
        for s in crate::fsa::BROWSER_SWITCHES {
            assert!(a.iter().any(|x| x == s), "{s}");
        }
        assert!(a.iter().all(|x| !x.to_ascii_lowercase().contains("remote-debugging")));
        assert!(assert_no_remote_debugging(&a).is_ok());
        for bad in ["--remote-debugging-port=0", "--Remote-Debugging-Pipe", "--remote-debugging-address=127.0.0.1", "--remote-allow-origins=*"] {
            let mut v = a.clone();
            v.push(bad.into());
            assert!(assert_no_remote_debugging(&v).is_err(), "{bad}");
        }
    }

    #[test]
    fn mapping_allows_the_iframe_navigation_but_not_cors() {
        assert_eq!(MAP_ACCESS_KIND, 2, "DENY_CORS (DENY 0 breaks reloaded webviews, ALLOW 1 opens CORS)");
    }

    #[test]
    fn template_path_must_be_the_pinned_pre_directory() {
        let j = |t: &str| format!("{{\n  \"name\": \"x\",\n  \"webviewContentExternalBaseUrlTemplate\": \"{t}\"\n}}");
        let good = format!("https://{{{{uuid}}}}.vscode-cdn.net{PREFIX}");
        assert_eq!(cdn_template_path(&j(&good)).unwrap(), PREFIX);
        assert!(cdn_template_path("{}").is_err());
        assert!(cdn_template_path(&j(&good.replace("vscode-cdn.net", "evil.example"))).is_err());
        assert!(cdn_template_path(&j(&good.replace("ef65ac1b", "zz"))).is_err());
        assert!(cdn_template_path(&j(&good.replace("/pre/", "/pre2/"))).is_err());
        assert!(cdn_template_path(&j(&good.replace("https://", "http://"))).is_err());
    }

    #[test]
    fn cdn_routing_serves_exactly_the_three_files() {
        let u = |name: &str| format!("https://{U}.vscode-cdn.net{PREFIX}{name}");
        assert_eq!(cdn_route("GET", &u("index.html"), PREFIX), Some(0));
        assert_eq!(cdn_route("GET", &format!("{}?id=1&parentId=2#x", u("fake.html")), PREFIX), Some(1));
        assert_eq!(cdn_route("HEAD", &u("service-worker.js"), PREFIX), Some(2));
        assert_eq!(cdn_route("POST", &u("index.html"), PREFIX), None);
        assert_eq!(cdn_route("GET", &u("other.js"), PREFIX), None);
        assert_eq!(cdn_route("GET", &u("index.html/"), PREFIX), None);
        assert_eq!(cdn_route("GET", &u("INDEX.HTML"), PREFIX), None);
        assert_eq!(cdn_route("GET", &u("x/index.html"), PREFIX), None);
        assert_eq!(cdn_route("GET", &format!("https://{U}.vscode-cdn.net/x{PREFIX}index.html"), PREFIX), None);
        assert_eq!(cdn_route("GET", &format!("https://short.vscode-cdn.net{PREFIX}index.html"), PREFIX), None);
        assert_eq!(cdn_route("GET", &format!("https://{U}.vscode-cdn.net:444{PREFIX}index.html"), PREFIX), None);
        assert_eq!(cdn_route("GET", &format!("http://{U}.vscode-cdn.net{PREFIX}index.html"), PREFIX), None);
        assert_eq!(cdn_route("GET", &format!("https://{U}.example.com{PREFIX}index.html"), PREFIX), None);
    }

    fn tmp(tag: &str) -> PathBuf {
        let p = crate::env_host_tests::project_tmp(tag);
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn fake_reh(root: &Path, tamper: bool) {
        let dir = {
            let mut d = root.to_path_buf();
            for s in WEBVIEW_PRE_DIR.split('/') {
                d.push(s);
            }
            d
        };
        std::fs::create_dir_all(&dir).unwrap();
        for (name, _) in WEBVIEW_PRE_FILES {
            std::fs::write(dir.join(name), if tamper { b"tampered".as_slice() } else { b"x".as_slice() }).unwrap();
        }
    }

    #[test]
    fn pre_files_that_do_not_match_their_pins_refuse_the_start() {
        let d = tmp("m009-window-pins");
        fake_reh(&d.join("reh"), true);
        let err = prepare_cdn_files(&d.join("reh"), &d.join("data")).err().expect("must refuse");
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(!d.join("data").join("webview-cdn").exists(), "nothing is copied before the pins pass");
        // missing files refuse too
        let e2 = prepare_cdn_files(&d.join("nothing"), &d.join("data")).err().expect("must refuse");
        assert!(!e2.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Real reh tree from the offline cache (default test: no network, no sandbox).
    #[test]
    fn pinned_pre_files_of_the_real_reh_tree_are_prepared_and_mapped_from_a_verified_copy() {
        use crate::download::REH_ASSET;
        let cache = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".tmp").join("m005-cache").join(REH_ASSET.filename);
        if !cache.is_file() {
            eprintln!("skipped: offline cache has no reh archive");
            return;
        }
        let d = tmp("m009-window-pre");
        crate::setup::install_reh(&d, &cache).expect("install reh");
        let f = prepare_cdn_files(&d.join("tools").join("reh"), &d.join("data")).expect("prepare");
        assert_eq!(f.bodies.len(), 3);
        assert!(f.prefix.starts_with("/insider/") && f.prefix.ends_with("/webview/browser/pre/"));
        let mut p = f.root.clone();
        for s in f.prefix.split('/').filter(|s| !s.is_empty()) {
            p.push(s);
        }
        for (name, sha) in WEBVIEW_PRE_FILES {
            crate::download::verify_sha256(&p.join(name), sha).unwrap();
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
