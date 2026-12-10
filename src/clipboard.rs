//! Clipboard lockdown rules of the code-sbx window (M009 Step 4b; plan\rules.md §5.0, S16b/S25).
//!
//! Core principle: no script reads the clipboard. The user's own Ctrl+V (text and images, through the
//! browser's native paste event) stays; writing stays. Right-click paste in the terminal is mediated by
//! the host: the host reads CF_UNICODETEXT at the moment of the user's click and hands it to the focused
//! terminal as a synthetic paste event.
//!
//! Pure parts (script text, allow-attribute filter, permission decision, size cap, JSON string) are
//! unit-tested; the Win32 clipboard read is used by the window.

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

/// COREWEBVIEW2_PERMISSION_KIND_CLIPBOARD_READ
pub const PERMISSION_CLIPBOARD_READ: i32 = 6;
/// COREWEBVIEW2_PERMISSION_STATE_DENY
pub const PERMISSION_STATE_DENY: i32 = 2;
/// Largest clipboard text (UTF-16 bytes) the host pastes; larger is refused with a note.
pub const MAX_PASTE_BYTES: usize = 1024 * 1024;
const CF_UNICODETEXT: u32 = 13;

/// Names of the five measures, as logged: `CLIP-MEASURE <name> APPLIED`.
pub const MEASURE_PERMISSION: &str = "permission-deny";
pub const MEASURE_PROFILE: &str = "profile-deny";
pub const MEASURE_STUBS: &str = "injected-stubs";
pub const MEASURE_ALLOW: &str = "iframe-allow-removal";
pub const MEASURE_TERMINAL: &str = "terminal-ctrl-v";

/// Decision of the PermissionRequested handler: every permission of every origin is denied and nothing
/// is saved in the profile, so no prompt is ever shown. `_kind` is kept so that the rule can be tested.
pub fn permission_decision(_kind: i32) -> i32 {
    PERMISSION_STATE_DENY
}

/// Rust mirror of the injected `allow` filter: removes the `clipboard-read` directive from an iframe
/// `allow` attribute (case-insensitive; `clipboard-write` and the rest stay).
pub fn strip_clipboard_read(allow: &str) -> String {
    allow
        .split(';')
        .filter(|p| {
            let t = p.trim_start();
            let name_end = t.find(char::is_whitespace).unwrap_or(t.len());
            !t[..name_end].eq_ignore_ascii_case("clipboard-read")
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The data-free message the page posts (`{type:"codesbx-paste-request"}`, as WebMessageAsJson).
pub const PASTE_REQUEST_JSON: &str = r#"{"type":"codesbx-paste-request"}"#;
/// The data-free diagnostics message of a refused clipboard read: type "codesbx-clip-blocked" and a path from this list.
pub const CLIP_BLOCK_PATHS: &[&str] = &["read", "readText", "execCommand-paste", "readText-ide-probe"];

/// The path of a well-formed refused-read message (exact shape and a known path), else None.
pub fn parse_clip_blocked(json: &str) -> Option<&'static str> {
    CLIP_BLOCK_PATHS
        .iter()
        .find(|p| json == format!("{{\"type\":\"codesbx-clip-blocked\",\"path\":\"{p}\"}}"))
        .copied()
}

/// Frame class of the sender of a diagnostics message: the top page of the IDE, a webview (extension pages,
/// *.vscode-cdn.net) or anything else.
pub fn frame_class(source: &str, top: &str, ide_origin: &str) -> &'static str {
    if paste_request_source_ok(source, ide_origin) && same_document(source, top) {
        return "top page";
    }
    let l = source.to_ascii_lowercase();
    let host = l.strip_prefix("https://").map(|r| r.split(['/', '?', '#', ':']).next().unwrap_or(""));
    if host.is_some_and(|h| h.ends_with(".vscode-cdn.net")) {
        "webview"
    } else {
        "other"
    }
}

/// At most one accepted paste request per this interval.
pub const PASTE_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

/// Source gate: only a document of the IDE origin (`ide_origin` = `http://127.0.0.1:<port>/`); a webview host
/// (`*.vscode-cdn.net`) or any other origin is refused.
pub fn paste_request_source_ok(source: &str, ide_origin: &str) -> bool {
    ide_origin.ends_with('/') && source.starts_with(ide_origin)
}

pub fn rate_ok(last: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    last.is_none_or(|l| now.saturating_duration_since(l) >= PASTE_MIN_INTERVAL)
}

/// F3: the sender is the TOP-LEVEL document, not a frame: its URL equals the URL of the main webview
/// (fragments are ignored). A same-origin iframe (for instance a workspace page shown from the IDE
/// origin) has another URL and is refused.
pub fn same_document(source: &str, top: &str) -> bool {
    let cut = |u: &str| u.split('#').next().unwrap_or("").to_string();
    !top.is_empty() && cut(source) == cut(top)
}

/// How long after the physical right mouse button was released a paste request is still accepted.
pub const INTENT_WINDOW: std::time::Duration = std::time::Duration::from_millis(300);

/// What the host itself measured at the moment of a paste request (not what the page claims).
#[derive(Debug, Clone, Copy)]
pub struct Intent {
    /// time since the right mouse button was released (None = no release seen)
    pub release_ago: Option<std::time::Duration>,
    /// the cursor was inside the code-sbx window's client area (and that window was the one under it) at the release
    pub release_inside: bool,
    /// the right mouse button is down right now (it must have been released)
    pub right_down_now: bool,
    /// the cursor is inside the code-sbx window's client area now
    pub cursor_inside: bool,
    /// the code-sbx window is the foreground window
    pub foreground: bool,
}

/// None = the user's own right click is verified; Some(reason) = refuse (the clipboard is not read).
pub fn intent_refusal(i: &Intent) -> Option<&'static str> {
    if !i.foreground {
        return Some("window is not in the foreground");
    }
    if !i.cursor_inside {
        return Some("cursor is outside the window");
    }
    if i.right_down_now {
        return Some("right mouse button is still down");
    }
    match i.release_ago {
        Some(d) if d <= INTENT_WINDOW => {}
        _ => return Some("no right mouse button release within the last 300 ms"),
    }
    if !i.release_inside {
        return Some("the right button was released outside the window");
    }
    None
}

const LOCKDOWN_TEMPLATE: &str = r#"(function () {
'use strict';
// diagnostics: a data-free report that a read was refused (at most 5 per document; the host judges and logs it)
var note = (function () {
  var n = 0;
  return function (path) {
    try { if (n++ < 5 && window.chrome && window.chrome.webview) { window.chrome.webview.postMessage({ type: 'codesbx-clip-blocked', path: path }); } } catch (e) {}
  };
})();
try {
  if (location.origin === '__IDE_ORIGIN__' && window.top === window) {
    var inTerm = function (t) { return t && t.closest ? t.closest('.xterm') : null; };
    var hasSel = function (x) {
      var s = window.getSelection && window.getSelection();
      if (s && !s.isCollapsed && String(s).length && x.contains(s.anchorNode)) { return true; }
      var sel = x.querySelector('.xterm-selection');
      return !!(sel && sel.children.length > 0);
    };
    var lastReq = 0;
    var req = function (e) {
      if (!e.isTrusted) { return; }
      if (e.type === 'mouseup' && e.button !== 2) { return; }
      var x = inTerm(e.target);
      if (!x || hasSel(x)) { return; }
      var n = Date.now();
      if (n - lastReq < 300) { return; }
      lastReq = n;
      window.chrome.webview.postMessage({ type: 'codesbx-paste-request' });
    };
    window.addEventListener('contextmenu', req, true);
    window.addEventListener('mouseup', req, true);
  }
} catch (e) { console.error('code-sbx paste request: ' + e); }
try {
  if (location.origin === '__IDE_ORIGIN__') {
    window.addEventListener('keydown', function (e) {
      if (e.ctrlKey && !e.altKey && !e.metaKey && !e.shiftKey && (e.key === 'v' || e.key === 'V') && e.target && e.target.classList && e.target.classList.contains('xterm-helper-textarea')) { e.stopImmediatePropagation(); }
    }, true);
  }
} catch (e) { console.error('code-sbx terminal paste: ' + e); }
try {
  var P = window.Clipboard && window.Clipboard.prototype;
  if (P) {
    var reject = function () { note('read'); return Promise.reject(new DOMException('code-sbx: reading the clipboard is disabled', 'NotAllowedError')); };
    var rejectText = function () { note('readText'); return Promise.reject(new DOMException('code-sbx: reading the clipboard is disabled', 'NotAllowedError')); };
    var ide = location.origin === '__IDE_ORIGIN__';
    Object.defineProperty(P, 'read', { value: reject, writable: false, configurable: false });
    // the IDE page sees readText as undefined (the workbench then leaves Ctrl+V to the native paste event); the
    // getter only reports each access (diagnostics, no content), it returns the same undefined
    Object.defineProperty(P, 'readText', ide ? { get: function () { note('readText-ide-probe'); return undefined; }, configurable: false } : { value: rejectText, writable: false, configurable: false });
  }
} catch (e) { console.error('code-sbx clipboard stub: ' + e); }
try {
  var ec = Document.prototype.execCommand;
  Object.defineProperty(Document.prototype, 'execCommand', { value: function (c) { if (String(c).toLowerCase() === 'paste') { note('execCommand-paste'); return false; } return ec.apply(this, arguments); }, writable: false, configurable: false });
} catch (e) { console.error('code-sbx execCommand stub: ' + e); }
try {
  var strip = function (v) { return String(v).split(';').filter(function (p) { return !/^\s*clipboard-read(\s|$)/i.test(p); }).join(';'); };
  var set = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (n, v) { if (this.localName === 'iframe' && String(n).toLowerCase() === 'allow') { v = strip(v); } return set.call(this, n, v); };
  var d = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'allow');
  if (d && d.set) { Object.defineProperty(HTMLIFrameElement.prototype, 'allow', { get: d.get, set: function (v) { d.set.call(this, strip(v)); }, enumerable: true, configurable: false }); }
  var fix = function (f) { var a = f.getAttribute('allow'); if (a !== null && strip(a) !== a) { set.call(f, 'allow', strip(a)); } };
  new MutationObserver(function (list) { list.forEach(function (m) {
    if (m.type === 'attributes') { if (m.target.localName === 'iframe') { fix(m.target); } return; }
    m.addedNodes.forEach(function (n) { if (n.nodeType !== 1) { return; } if (n.localName === 'iframe') { fix(n); } n.querySelectorAll('iframe').forEach(fix); });
  }); }).observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ['allow'] });
} catch (e) { console.error('code-sbx allow filter: ' + e); }
})();
"#;

/// The script added to every document of every frame (AddScriptToExecuteOnDocumentCreated). `ide_origin`
/// has no trailing slash (`http://127.0.0.1:<port>`). It holds the injected stubs (`Clipboard.read` and
/// `readText` reject, `readText` is removed in the IDE origin so the workbench leaves Ctrl+V to the native
/// paste event, `document.execCommand('paste')` returns false; writing is untouched), the iframe `allow`
/// filter and the terminal Ctrl+V fix (IDE origin only).
pub fn lockdown_script(ide_origin: &str) -> String {
    LOCKDOWN_TEMPLATE.replace("__IDE_ORIGIN__", ide_origin.trim_end_matches('/'))
}

/// A JavaScript string literal for `s` (quotes, backslash, control characters, U+2028/2029 escaped).
pub fn js_string(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Script that delivers `text` as a paste event to the focused terminal input and to nothing else.
pub fn paste_script(text: &str) -> String {
    format!(
        "(function(t){{var a=document.activeElement;if(!a||!a.classList||!a.classList.contains('xterm-helper-textarea')){{return;}}\
         var dt=new DataTransfer();dt.setData('text/plain',t);\
         a.dispatchEvent(new ClipboardEvent('paste',{{clipboardData:dt,bubbles:true,cancelable:true}}));}})({})",
        js_string(text)
    )
}

/// Why a host paste did not happen (the text is never part of this).
#[derive(Debug, PartialEq, Eq)]
pub enum PasteRefusal {
    TooLarge(usize),
    Busy,
}

pub fn size_ok(utf16_bytes: usize) -> bool {
    utf16_bytes <= MAX_PASTE_BYTES
}

/// Reads CF_UNICODETEXT (nothing else). `Ok(None)`: no text on the clipboard. Called only for an
/// explicit user action; the content is never logged.
///
/// # Safety
/// `owner` must be null or a window handle of this process (it becomes the clipboard owner while it is open).
pub unsafe fn read_text(owner: HWND) -> Result<Option<String>, PasteRefusal> {
    unsafe {
        let mut opened = false;
        for _ in 0..10 {
            if OpenClipboard(owner) != 0 {
                opened = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if !opened {
            return Err(PasteRefusal::Busy);
        }
        let result = (|| {
            if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
                return Ok(None);
            }
            let h = GetClipboardData(CF_UNICODETEXT);
            if h.is_null() {
                return Ok(None);
            }
            let size = GlobalSize(h);
            if !size_ok(size) {
                return Err(PasteRefusal::TooLarge(size));
            }
            let p = GlobalLock(h) as *const u16;
            if p.is_null() {
                return Ok(None);
            }
            let units = size / 2;
            let mut n = 0;
            while n < units && *p.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
            GlobalUnlock(h);
            Ok(Some(s))
        })();
        CloseClipboard();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn paste_needs_a_host_verified_recent_right_click_in_the_foreground_window() {
        let ok = Intent { release_ago: Some(Duration::from_millis(80)), release_inside: true, right_down_now: false, cursor_inside: true, foreground: true };
        assert_eq!(intent_refusal(&ok), None);
        assert_eq!(INTENT_WINDOW, Duration::from_millis(300));
        // release inside the window within 300 ms: accepted
        assert_eq!(intent_refusal(&Intent { release_ago: Some(INTENT_WINDOW), ..ok }), None);
        // release more than 300 ms ago: refused
        assert!(intent_refusal(&Intent { release_ago: Some(INTENT_WINDOW + Duration::from_millis(1)), ..ok }).is_some());
        assert!(intent_refusal(&Intent { release_ago: Some(Duration::from_millis(800)), ..ok }).is_some());
        assert!(intent_refusal(&Intent { release_ago: None, ..ok }).is_some());
        // release outside the window (cursor moved back in since): refused
        assert!(intent_refusal(&Intent { release_inside: false, ..ok }).is_some());
        assert!(intent_refusal(&Intent { right_down_now: true, ..ok }).is_some());
        assert!(intent_refusal(&Intent { cursor_inside: false, ..ok }).is_some());
        assert!(intent_refusal(&Intent { foreground: false, ..ok }).is_some());
    }

    #[test]
    fn only_the_top_level_document_may_request_a_paste() {
        let top = "http://127.0.0.1:47613/?tkn=t&folder=/x:/";
        assert!(same_document(top, top));
        assert!(same_document("http://127.0.0.1:47613/?tkn=t&folder=/x:/#a", top));
        // a same-origin frame has another URL
        assert!(!same_document("http://127.0.0.1:47613/vscode-remote-resource?path=/x:/a.html", top));
        assert!(!same_document("about:srcdoc", top));
        assert!(!same_document(top, ""));
        assert!(!same_document("", ""));
    }

    #[test]
    fn script_rejects_reads_and_keeps_writes() {
        let s = lockdown_script("http://127.0.0.1:47613/");
        assert!(s.contains("Object.defineProperty(P, 'read', { value: reject"));
        assert!(s.contains("get: function () { note('readText-ide-probe'); return undefined; }") && s.contains("{ value: rejectText, writable: false, configurable: false }"));
        assert!(s.contains("Promise.reject(new DOMException('code-sbx: reading the clipboard is disabled', 'NotAllowedError'))"));
        assert!(s.contains("=== 'paste') { note('execCommand-paste'); return false; }"));
        // writing is never touched
        assert!(!s.contains("writeText") && !s.contains("'write'") && !s.contains("clipboard-write"));
        // the IDE origin is substituted without a trailing slash, nothing is left over
        assert!(s.contains("location.origin === 'http://127.0.0.1:47613'"));
        assert!(!s.contains("__IDE_ORIGIN__") && !s.contains("47613/'"));
        // the three further measures are in the same script
        assert!(s.contains("xterm-helper-textarea") && s.contains("e.stopImmediatePropagation()"));
        assert!(s.contains("MutationObserver") && s.contains("clipboard-read"));
    }

    #[test]
    fn refused_reads_are_reported_without_data_and_judged_by_the_host() {
        let s = lockdown_script("http://127.0.0.1:47613");
        for p in CLIP_BLOCK_PATHS {
            assert!(s.contains(&format!("note('{p}')")), "{p}");
        }
        assert!(s.contains("type: 'codesbx-clip-blocked'") && s.contains("n++ < 5"));
        // only the exact shape with a known path is accepted
        assert_eq!(parse_clip_blocked(r#"{"type":"codesbx-clip-blocked","path":"read"}"#), Some("read"));
        assert_eq!(parse_clip_blocked(r#"{"type":"codesbx-clip-blocked","path":"readText-ide-probe"}"#), Some("readText-ide-probe"));
        for bad in [
            r#"{"type":"codesbx-clip-blocked","path":"other"}"#,
            r#"{"type":"codesbx-clip-blocked","path":"read","x":1}"#,
            r#"{"path":"read","type":"codesbx-clip-blocked"}"#,
            "",
        ] {
            assert_eq!(parse_clip_blocked(bad), None, "{bad}");
        }
        let o = "http://127.0.0.1:47613/";
        let top = "http://127.0.0.1:47613/?tkn=x";
        assert_eq!(frame_class("http://127.0.0.1:47613/?tkn=x#a", top, o), "top page");
        assert_eq!(frame_class("http://127.0.0.1:47613/other", top, o), "other");
        assert_eq!(frame_class("https://abc.vscode-cdn.net/pre/index.html", top, o), "webview");
        assert_eq!(frame_class("https://example.com/", top, o), "other");
        assert_eq!(frame_class("https://evil.vscode-cdn.net.example.com/", top, o), "other");
    }

    #[test]
    fn paste_request_trigger_and_gate() {
        let s = lockdown_script("http://127.0.0.1:47613");
        assert!(s.contains("window.top === window") && s.contains("if (!e.isTrusted) { return; }"));
        assert!(s.contains("'contextmenu', req, true") && s.contains("e.button !== 2") && s.contains(".xterm-selection"));
        assert!(s.contains("{ type: 'codesbx-paste-request' }"));
        let o = "http://127.0.0.1:47613/";
        assert!(paste_request_source_ok("http://127.0.0.1:47613/?tkn=x&folder=/x:/", o));
        assert!(!paste_request_source_ok("https://abc.vscode-cdn.net/pre/index.html", o));
        assert!(!paste_request_source_ok("http://127.0.0.1:47614/", o));
        assert!(!paste_request_source_ok("http://127.0.0.1:476130/", o));
        assert!(!paste_request_source_ok("http://evil.test/http://127.0.0.1:47613/", o));
        let t = std::time::Instant::now();
        assert!(rate_ok(None, t));
        assert!(!rate_ok(Some(t), t + std::time::Duration::from_millis(499)));
        assert!(rate_ok(Some(t), t + std::time::Duration::from_millis(500)));
    }

    #[test]
    fn allow_filter_drops_only_clipboard_read() {
        assert_eq!(strip_clipboard_read("clipboard-read; clipboard-write"), " clipboard-write");
        assert_eq!(strip_clipboard_read("clipboard-write; Clipboard-Read 'self'; autoplay"), "clipboard-write; autoplay");
        assert_eq!(strip_clipboard_read("clipboard-write"), "clipboard-write");
        assert_eq!(strip_clipboard_read("clipboard-read"), "");
        assert_eq!(strip_clipboard_read("clipboard-readx"), "clipboard-readx");
        assert_eq!(strip_clipboard_read("cross-origin-isolated; clipboard-read *"), "cross-origin-isolated");
    }

    #[test]
    fn every_permission_is_denied() {
        for kind in 0..=12 {
            assert_eq!(permission_decision(kind), PERMISSION_STATE_DENY);
        }
        assert_eq!(permission_decision(PERMISSION_CLIPBOARD_READ), 2);
    }

    #[test]
    fn size_cap() {
        assert!(size_ok(MAX_PASTE_BYTES));
        assert!(!size_ok(MAX_PASTE_BYTES + 1));
    }

    #[test]
    fn js_string_escapes() {
        assert_eq!(js_string("a\"b\\c\n\u{2028}\u{1}"), "\"a\\\"b\\\\c\\n\\u2028\\u0001\"");
        assert_eq!(js_string("</script>"), "\"</script>\"");
        let p = paste_script("x'); alert(1); ('");
        assert!(p.ends_with("(\"x'); alert(1); ('\")"));
        assert!(p.contains("xterm-helper-textarea") && p.contains("new ClipboardEvent('paste'"));
    }
}

/// Host-test helpers: save, replace and restore the clipboard (formats backed by global memory only).
#[cfg(test)]
pub mod testing {
    use std::ptr::null_mut;

    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, EnumClipboardFormats, GetClipboardData, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};

    const CF_BITMAP: u32 = 2;
    const CF_METAFILEPICT: u32 = 3;
    const CF_PALETTE: u32 = 9;
    const CF_DIB: u32 = 8;
    const CF_ENHMETAFILE: u32 = 14;
    const CF_DIBV5: u32 = 17;

    pub const CLIP_PS1: &str = r#"
$ErrorActionPreference = 'Continue'
$canary = $env:CBX_CANARY
$c2 = $env:CBX_CANARY2
$mode = $env:CBX_MODE
$o = New-Object System.Collections.ArrayList
function A($s) { [void]$o.Add($s) }
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Runtime.InteropServices.ComTypes; using System.Text;
public static class W {
 [DllImport("user32.dll")] public static extern IntPtr GetProcessWindowStation();
 [DllImport("user32.dll")] public static extern IntPtr GetThreadDesktop(uint t);
 [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern bool GetUserObjectInformationW(IntPtr h, int i, StringBuilder b, int n, out int need);
 [DllImport("user32.dll")] public static extern bool OpenClipboard(IntPtr h);
 [DllImport("user32.dll")] public static extern IntPtr GetClipboardData(uint f);
 [DllImport("user32.dll")] public static extern IntPtr SetClipboardData(uint f, IntPtr h);
 [DllImport("user32.dll")] public static extern bool EmptyClipboard();
 [DllImport("user32.dll")] public static extern bool CloseClipboard();
 [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
 [DllImport("user32.dll")] public static extern uint EnumClipboardFormats(uint f);
 [DllImport("kernel32.dll")] public static extern IntPtr GlobalLock(IntPtr h);
 [DllImport("kernel32.dll")] public static extern bool GlobalUnlock(IntPtr h);
 [DllImport("kernel32.dll")] public static extern IntPtr GlobalAlloc(uint f, UIntPtr n);
 [DllImport("kernel32.dll")] static extern bool IsProcessInJob(IntPtr p, IntPtr j, out bool r);
 [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
 [DllImport("kernel32.dll")] static extern bool QueryInformationJobObject(IntPtr j, int c, out uint info, int n, out int ret);
 public static string Job() { bool b; IsProcessInJob(GetCurrentProcess(), IntPtr.Zero, out b); uint f = 0; int r; bool ok = QueryInformationJobObject(IntPtr.Zero, 4, out f, 4, out r); return "inJob=" + b + " uiLimits=0x" + f.ToString("X") + (ok ? "" : " (query failed err=" + Marshal.GetLastWin32Error() + ")"); }
 [DllImport("ole32.dll")] static extern int OleInitialize(IntPtr p);
 [DllImport("ole32.dll")] static extern int OleGetClipboard(out IDataObject o);
 [DllImport("ole32.dll")] static extern void ReleaseStgMedium(ref STGMEDIUM m);
 public static string Name(IntPtr h) { var b = new StringBuilder(256); int n; return GetUserObjectInformationW(h, 2, b, 512, out n) ? b.ToString() : "ERR" + Marshal.GetLastWin32Error(); }
 public static string Probe(string canary) {
  if (!OpenClipboard(IntPtr.Zero)) return "OpenClipboard FAILED err=" + Marshal.GetLastWin32Error();
  IntPtr h = GetClipboardData(13);
  string r = "OpenClipboard ok; CF_UNICODETEXT handle " + (h == IntPtr.Zero ? "NULL" : "non-null");
  if (h != IntPtr.Zero) { IntPtr p = GlobalLock(h); if (p != IntPtr.Zero) { string s = Marshal.PtrToStringUni(p); GlobalUnlock(h); r += "; canary match " + (s == canary ? "YES" : "no"); } }
  string fl = ""; uint f = 0; while ((f = EnumClipboardFormats(f)) != 0) fl += f + ",";
  CloseClipboard();
  return r + "; formats=" + fl;
 }
 public static string OleText(string canary) {
  OleInitialize(IntPtr.Zero);
  IDataObject d; int hr = OleGetClipboard(out d);
  if (hr != 0) return "OleGetClipboard hr=0x" + hr.ToString("X8");
  FORMATETC fe = new FORMATETC(); fe.cfFormat = 13; fe.ptd = IntPtr.Zero; fe.dwAspect = DVASPECT.DVASPECT_CONTENT; fe.lindex = -1; fe.tymed = TYMED.TYMED_HGLOBAL;
  int q = d.QueryGetData(ref fe);
  string r = "OleGetClipboard ok; QueryGetData(CF_UNICODETEXT)=0x" + q.ToString("X8");
  if (q == 0) { STGMEDIUM m; d.GetData(ref fe, out m); IntPtr p = GlobalLock(m.unionmember); string s = Marshal.PtrToStringUni(p); GlobalUnlock(m.unionmember); ReleaseStgMedium(ref m); r += "; canary match " + (s == canary ? "YES" : "no"); }
  return r;
 }
 public static string SetUser32(string text) {
  if (!OpenClipboard(IntPtr.Zero)) return "OpenClipboard FAILED err=" + Marshal.GetLastWin32Error();
  EmptyClipboard();
  byte[] b = Encoding.Unicode.GetBytes(text + "\0");
  IntPtr h = GlobalAlloc(2, (UIntPtr)b.Length); IntPtr p = GlobalLock(h); Marshal.Copy(b, 0, p, b.Length); GlobalUnlock(h);
  IntPtr r = SetClipboardData(13, h); int e = Marshal.GetLastWin32Error();
  CloseClipboard();
  return "SetClipboardData " + (r == IntPtr.Zero ? "FAILED err=" + e : "ok");
 }
}
'@
Add-Type -AssemblyName System.Windows.Forms
A ('mode=' + $mode + ' apartment=' + [Threading.Thread]::CurrentThread.GetApartmentState())
A ('station=' + [W]::Name([W]::GetProcessWindowStation()))
A ('desktop=' + [W]::Name([W]::GetThreadDesktop([W]::GetCurrentThreadId())))
A ('clip_seq=' + [W]::GetClipboardSequenceNumber())
A ('job: ' + [W]::Job() + ' pid=' + $PID)
if ($mode -eq 'read') {
  A ('(a) user32 GetClipboardData: ' + [W]::Probe($canary))
  try { A ('(b1) OleGetClipboard+GetData: ' + [W]::OleText($canary)) } catch { A ('(b1) error: ' + $_.Exception.Message) }
  try { A ('(b2) Forms GetText match=' + ([System.Windows.Forms.Clipboard]::GetText() -eq $canary)) } catch { A ('(b2) error: ' + $_.Exception.Message) }
  try { A ('(b3) Get-Clipboard -Raw match=' + ((([string](Get-Clipboard -Raw -ErrorAction Stop)).Trim()) -eq $canary)) } catch { A ('(b3) error: ' + $_.Exception.Message) }
  try {
    [void][Windows.ApplicationModel.DataTransfer.Clipboard, Windows.ApplicationModel.DataTransfer, ContentType=WindowsRuntime]
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
    $content = [Windows.ApplicationModel.DataTransfer.Clipboard]::GetContent()
    $t = $asTask.MakeGenericMethod([string]).Invoke($null, @($content.GetTextAsync()))
    [void]$t.Wait(8000)
    A ('(c) WinRT Clipboard.GetContent().GetTextAsync match=' + ($t.Result -eq $canary))
  } catch { A ('(c) error: ' + $_.Exception.Message) }
  $m = [Diagnostics.Process]::GetCurrentProcess().Modules | ForEach-Object { $_.ModuleName } | Where-Object { $_ -match '(?i)clip|datatransfer|cdp|twin|applicationmodel|cbd|rpcrt|combase|ole32' }
  A ('modules: ' + ($m -join ','))
} elseif ($mode -eq 'write-forms') {
  try { [System.Windows.Forms.Clipboard]::SetText($c2); A 'Forms SetText ok' } catch { A ('Forms SetText error: ' + $_.Exception.Message) }
} elseif ($mode -eq 'write-setclip') {
  try { Set-Clipboard -Value $c2 -ErrorAction Stop; A 'Set-Clipboard ok' } catch { A ('Set-Clipboard error: ' + $_.Exception.Message) }
} elseif ($mode -eq 'write-ole') {
  try { [System.Windows.Forms.Clipboard]::SetDataObject($c2, $true); A 'Forms SetDataObject(copy) ok' } catch { A ('SetDataObject error: ' + $_.Exception.Message) }
} elseif ($mode -eq 'write-user32') {
  A ('user32 ' + [W]::SetUser32($c2))
}
A ('clip_seq_after=' + [W]::GetClipboardSequenceNumber())
$o | Out-File -LiteralPath $env:CBX_OUT -Encoding ascii
$o
"#;

    /// Ends exactly the child it holds (kill + wait on that handle) when dropped, also on a failed assertion.
    pub struct KillOnDrop(pub std::process::Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// What a read diag output (`CLIP_PS1`, mode read) shows when the host clipboard is reachable; empty = closed.
    pub fn leak_violations(out: &str, canary: &str) -> Vec<String> {
        let mut v = Vec::new();
        if !out.contains("(a)") || !out.contains("(b1)") {
            v.push("the diag did not reach its read checks".to_string());
        }
        if out.contains(canary) {
            v.push("the canary text is in the output".to_string());
        }
        for bad in ["canary match YES", "match=True", "OleGetClipboard ok"] {
            if out.contains(bad) {
                v.push(format!("`{bad}`"));
            }
        }
        v
    }

    pub struct Saved {
        pub formats: Vec<(u32, Vec<u8>)>,
        /// false: a format could not be saved, restoring would lose it (the test must not touch the clipboard)
        pub complete: bool,
    }

    fn open() -> bool {
        for _ in 0..50 {
            if unsafe { OpenClipboard(null_mut()) } != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    /// Reads every format (bytes kept in memory only, never printed).
    pub fn save() -> Option<Saved> {
        if !open() {
            return None;
        }
        let mut formats = Vec::new();
        let mut complete = true;
        unsafe {
            let all: Vec<u32> = {
                let mut v = Vec::new();
                let mut f = 0;
                loop {
                    f = EnumClipboardFormats(f);
                    if f == 0 {
                        break;
                    }
                    v.push(f);
                }
                v
            };
            let has_dib = all.contains(&CF_DIB) || all.contains(&CF_DIBV5);
            for f in &all {
                let f = *f;
                match f {
                    CF_BITMAP | CF_PALETTE if has_dib => continue, // synthesized from the DIB
                    CF_BITMAP | CF_PALETTE | CF_METAFILEPICT | CF_ENHMETAFILE | 0x80 | 0x82 | 0x8E | 0x300..=0x3FF => {
                        complete = false;
                        continue;
                    }
                    _ => {}
                }
                let h = GetClipboardData(f);
                if h.is_null() {
                    complete = false;
                    continue;
                }
                let size = GlobalSize(h);
                if size == 0 {
                    complete = false;
                    continue;
                }
                let p = GlobalLock(h) as *const u8;
                if p.is_null() {
                    complete = false;
                    continue;
                }
                formats.push((f, std::slice::from_raw_parts(p, size).to_vec()));
                GlobalUnlock(h);
            }
            CloseClipboard();
        }
        Some(Saved { formats, complete })
    }

    unsafe fn put(fmt: u32, bytes: &[u8]) -> bool {
        unsafe {
            let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1));
            if h.is_null() {
                return false;
            }
            let p = GlobalLock(h) as *mut u8;
            if p.is_null() {
                return false;
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
            GlobalUnlock(h);
            !SetClipboardData(fmt, h).is_null()
        }
    }

    /// Replaces the clipboard content with `text` (CF_UNICODETEXT).
    pub fn set_text(text: &str) -> bool {
        if !open() {
            return false;
        }
        unsafe {
            EmptyClipboard();
            let mut b: Vec<u8> = text.encode_utf16().chain([0u16]).flat_map(|u| u.to_le_bytes()).collect();
            b.shrink_to_fit();
            let ok = put(13, &b);
            CloseClipboard();
            ok
        }
    }

    /// Empties the clipboard.
    pub fn clear() -> bool {
        if !open() {
            return false;
        }
        unsafe {
            EmptyClipboard();
            CloseClipboard();
        }
        true
    }

    /// The CF_UNICODETEXT content (for comparing with a known test string only).
    pub fn get_text() -> Option<String> {
        unsafe { super::read_text(null_mut()) }.ok().flatten()
    }

    pub fn restore(s: &Saved) -> bool {
        if !open() {
            return false;
        }
        unsafe {
            EmptyClipboard();
            let mut ok = true;
            for (f, b) in &s.formats {
                ok &= put(*f, b);
            }
            CloseClipboard();
            ok
        }
    }
}
