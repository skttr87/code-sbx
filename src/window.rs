//! The code-sbx window (M009 Step 4a, host side, Medium): our own top-level WebView2 window that shows
//! the IDE served by the bridge.
//!
//! * Loads `tools\webview2\WebView2Loader.dll` (H15; pin checked first). Without an installed WebView2
//!   runtime `run_window` returns a clear error (the Edge `--app` fallback of H15 is not built yet).
//! * User data folder `data\webview2` (kept between launches, so workspace trust persists). Browser
//!   arguments: `--proxy-server` to the tunnel and `<-loopback>` removed from the bypass list; NO remote
//!   debugging argument (asserted).
//! * Navigation: only `http://127.0.0.1:<IDE port>/` and our webview hosts; everything else is cancelled.
//!   New windows are never created; an `https://` request goes through the H22 rule (confirmation dialog
//!   showing the host name, one at a time, then ShellExecuteW), everything else is refused. Logs keep
//!   host names only.
//! * Webview hosting (S26g): `https://*.vscode-cdn.net/*` is answered locally. The first request of a
//!   host is answered from the hash-pinned `pre\` files and the host gets a virtual host mapping to a
//!   verified copy of them (DENY_CORS access, see `MAP_ACCESS_KIND`), so the service worker script is served by the mapping; any
//!   other request for those hosts gets 404. The real host is never contacted. Mappings are never
//!   removed during a session (open item); their number is logged.
//!
//! * Clipboard lockdown (Step 4b, `clipboard.rs`): five measures before the first navigation (permission
//!   handler deny, profile deny, injected stubs, iframe `allow` removal, terminal Ctrl+V fix), each logged
//!   as `CLIP-MEASURE <name> APPLIED`. User Ctrl+V (text, images) stays; writing stays.
//! * Host-mediated right-click paste: the injected script (IDE origin, top frame) posts a data-free
//!   `codesbx-paste-request` WebMessage for a trusted right-click in the terminal without a selection.
//!   The host accepts it only from the IDE origin document, at most one per 500 ms, only while our window
//!   is the foreground window; then it checks that the focused element is the terminal input, reads
//!   CF_UNICODETEXT and delivers it as a synthetic paste event. Nothing is read otherwise.
//!
//! Vtable slot numbers and IIDs were checked against `build\native\include\WebView2.h` of the NuGet
//! package 1.0.4314.35 (as in the spikes).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, transmute, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Foundation::POINT;
use windows_sys::Win32::Graphics::Gdi::{CreateSolidBrush, DeleteObject, HBRUSH, UpdateWindow};
#[cfg(not(test))]
use windows_sys::Win32::Graphics::Gdi::ScreenToClient;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LBUTTON, VK_RBUTTON};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, GetSystemMetricsForDpi, SetProcessDpiAwarenessContext};
use windows_sys::Win32::UI::Shell::PropertiesSystem::SHGetPropertyStoreForWindow;
use windows_sys::Win32::UI::Shell::{SHCreateMemStream, SetCurrentProcessExplicitAppUserModelID};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{GUID, HRESULT, PCWSTR, PWSTR};

use crate::bridge::Bridge;
use crate::clipboard;
use crate::fsa;
use crate::ide_server::IdeServer;
use crate::lastfolder::{self, Seen, Target};
use crate::link::{COOLDOWN as LINK_COOLDOWN, LinkGate};
use crate::netutil::NetLog;
use crate::session::Session;
use crate::theme::{self, Look, Offer, Scheme, ThemeGate, TitleBarMode};
use crate::tunnel::Tunnel;
use crate::window_rules::{
    AUMID, CDN_CONTENT_TYPES, CDN_FILTER, CdnFiles, ExternalLink, LinkSource, MAP_ACCESS_KIND, MAX_MAPPED_HOSTS, WINDOW_TITLE, assert_no_remote_debugging,
    browser_args, cdn_host, cdn_route, confirm_text_for, download_log_host, ide_origin, log_host, nav_allowed, prepare_cdn_files,
    validate_external_url,
};
use crate::to_wide;

/// timer that applies a coalesced theme message once the rate-limit interval has passed
const TIMER_THEME: usize = 2;
const WM_APP_LINK: u32 = WM_APP + 1;
/// posted when an accepted paste request arrived (host-mediated paste)
const WM_APP_PASTE: u32 = WM_APP + 2;
#[cfg(test)]
const WM_APP_TEST_SCRIPT: u32 = WM_APP + 3;
/// posted when a warning banner script is waiting (M010 Step 3)
const WM_APP_BANNER: u32 = WM_APP + 4;
/// timer that samples the right mouse button (F3)
const TIMER_INPUT: usize = 1;
/// sampling interval while the right button is down (the release time is measured to ~15 ms)
const SAMPLE_ACTIVE_MS: u32 = 15;
/// sampling interval while it is up: a click shorter than this is still caught by the GetAsyncKeyState
/// "pressed since the last call" bit, and its release time is taken as the previous sample, never later
const SAMPLE_IDLE_MS: u32 = 150;

/// Timer interval for the next right-button sample: fast only while the button is held.
fn sample_interval_ms(down: bool) -> u32 {
    if down { SAMPLE_ACTIVE_MS } else { SAMPLE_IDLE_MS }
}

/// Stamp of the release a sample saw, never later than the real release. `None`: no release. Seen going
/// from down to up: `now`. A short click seen only through the "pressed since the last call" bit happened
/// after the previous sample, so it gets that earlier instant (stricter for the 300 ms rule).
fn release_stamp(was_down: bool, down: bool, pressed_bit: bool, prev: Option<Instant>, now: Instant) -> Option<Instant> {
    if down {
        None
    } else if was_down {
        Some(now)
    } else if pressed_bit {
        Some(prev.unwrap_or(now))
    } else {
        None
    }
}
/// one-shot timer that switches the window title from `TITLE_INITIAL` to `WINDOW_TITLE`
const TIMER_TITLE: usize = 3;
/// Coalesced write of the remembered folder.
const TIMER_FOLDER: usize = 4;
/// Minimum interval between two writes of the remembered folder.
const FOLDER_WRITE_MIN: Duration = Duration::from_secs(2);
/// window title when the window opens
const TITLE_INITIAL: &str = "code-sbx by Ihsan";
#[cfg(not(test))]
const TITLE_SWITCH_MS: u32 = 33_000;
#[cfg(test)]
const TITLE_SWITCH_MS: u32 = 8_000;
/// test only: the window title read just before the switch
#[cfg(test)]
static TITLE_BEFORE_SWITCH: Mutex<Option<String>> = Mutex::new(None);
/// test only: current text of a window
#[cfg(test)]
fn window_text(hwnd: HWND) -> String {
    unsafe {
        let mut buf = [0u16; 256];
        let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
        String::from_utf16_lossy(&buf[..n])
    }
}
const ENV_ARGS_VAR: &str = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS";

// ------------------------------------------------------------------ public API

/// Shared between the window thread and whoever drives it (tests, the launch flow).
pub struct WindowControl {
    hwnd: AtomicIsize,
    /// NavigationCompleted succeeded for the bridge origin
    pub ready: AtomicBool,
    /// NavigationCompleted failed for the bridge origin
    pub nav_failed: AtomicBool,
    /// webview hosts that got a virtual host mapping
    pub mapped_hosts: AtomicUsize,
    /// requests answered for `*.vscode-cdn.net` (200 and 404)
    pub cdn_requests: AtomicUsize,
    pub closed: AtomicBool,
    /// a close was requested (user, console event or `fail`); a window that is created later closes at once
    closing: AtomicBool,
    /// no message box for `fail` (tests)
    silent: AtomicBool,
    error: Mutex<Option<String>>,
    /// message box of `fail`, shown on its own thread so the teardown does not wait for a click
    notice: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// string messages posted by pages (`<host>|<text>`), kept only when `record_messages` is set
    /// (the self-test page probes and the host tests); capped at `MAX_RECORDED_MESSAGES`
    pub messages: Mutex<Vec<String>>,
    pub record_messages: AtomicBool,
    /// H22: one pending confirmation for page links and sandbox requests, plus a cooldown
    pub gate: LinkGate,
    /// downloads cancelled by the DownloadStarting handler (F2)
    pub downloads_blocked: AtomicUsize,
    /// ICoreWebView2Settings as read back after they were applied (`None` until then)
    pub settings: Mutex<Option<SettingsReadback>>,
    /// title bar looks applied so far, the last one, and theme messages refused
    pub theme_applied: AtomicUsize,
    pub theme_rejected: AtomicUsize,
    pub theme_last: Mutex<Option<Look>>,
    /// every look applied (tests only; capped)
    #[cfg(test)]
    pub theme_history: Mutex<Vec<Look>>,
    /// what the IDE page has open (from its URL), last seen
    pub open_target: Mutex<Option<Target>>,
    /// M016: run once when the window is shown / when the IDE page has loaded (the launch timing lines)
    shown_hook: Mutex<Option<WindowHookFn>>,
    ready_hook: Mutex<Option<WindowHookFn>>,
    /// M010 Step 3: the newest banner script for the IDE document that has not been delivered yet (host-made,
    /// never page input)
    banner: Mutex<Option<String>>,
    /// tests only: the host-verified paste intent (F3) cannot be produced headless; `false` simulates "no
    /// right click" (the request is dropped), `true` (default) simulates a verified one
    #[cfg(test)]
    pub test_intent: AtomicBool,
    /// tests only: scripts queued for the page
    #[cfg(test)]
    test_scripts: Mutex<Vec<String>>,
    /// tests only: URLs that would have gone to ShellExecuteW (it is never called in tests)
    #[cfg(test)]
    pub opened: Mutex<Vec<String>>,
}

/// A one-shot callback of the launch for a window event.
pub type WindowHookFn = Box<dyn FnOnce() + Send>;

/// DevTools and the default context menus of the main webview, read back after they were switched off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsReadback {
    pub dev_tools_enabled: bool,
    pub default_context_menus_enabled: bool,
}

const MAX_RECORDED_MESSAGES: usize = 500;

impl WindowControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            hwnd: AtomicIsize::new(0),
            ready: AtomicBool::new(false),
            nav_failed: AtomicBool::new(false),
            mapped_hosts: AtomicUsize::new(0),
            cdn_requests: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            silent: AtomicBool::new(false),
            error: Mutex::new(None),
            notice: Mutex::new(None),
            messages: Mutex::new(Vec::new()),
            record_messages: AtomicBool::new(cfg!(test)),
            gate: LinkGate::new(LINK_COOLDOWN),
            downloads_blocked: AtomicUsize::new(0),
            settings: Mutex::new(None),
            theme_applied: AtomicUsize::new(0),
            theme_rejected: AtomicUsize::new(0),
            theme_last: Mutex::new(None),
            #[cfg(test)]
            theme_history: Mutex::new(Vec::new()),
            open_target: Mutex::new(None),
            shown_hook: Mutex::new(None),
            ready_hook: Mutex::new(None),
            banner: Mutex::new(None),
            #[cfg(test)]
            test_intent: AtomicBool::new(true),
            #[cfg(test)]
            test_scripts: Mutex::new(Vec::new()),
            #[cfg(test)]
            opened: Mutex::new(Vec::new()),
        })
    }

    /// M016: `f` runs once, on the window thread, when the window is shown.
    pub fn set_shown_hook(&self, f: WindowHookFn) {
        *self.shown_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    /// M016: `f` runs once, on the window thread, when the IDE page has loaded.
    pub fn set_ready_hook(&self, f: WindowHookFn) {
        *self.ready_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    fn fire_shown(&self) {
        let f = self.shown_hook.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(f) = f {
            f();
        }
    }

    fn fire_ready(&self) {
        let f = self.ready_hook.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(f) = f {
            f();
        }
    }

    /// H22: queue a validated link for the confirmation dialog (any thread). Err = why it was dropped
    /// (window not open yet, a dialog is open, cooldown).
    pub fn submit_link(&self, link: ExternalLink, source: LinkSource) -> Result<(), String> {
        let h = self.hwnd.load(Ordering::SeqCst);
        if h == 0 || self.closing.load(Ordering::SeqCst) {
            return Err("the window is not open".into());
        }
        self.gate.submit(link, source, Instant::now()).map_err(|r| r.text().to_string())?;
        if unsafe { PostMessageW(h as HWND, WM_APP_LINK, 0, 0) } == 0 {
            self.gate.abandon(Instant::now());
            return Err("the window could not be notified".into());
        }
        Ok(())
    }

    /// M010 Step 3: queue the banner script for the top-level IDE document (any thread). Only the newest one
    /// is kept; it runs on the window thread as soon as the IDE document is loaded.
    pub fn post_banner(&self, js: String) {
        *self.banner.lock().unwrap_or_else(|e| e.into_inner()) = Some(js);
        let h = self.hwnd.load(Ordering::SeqCst);
        if h != 0 && !self.closing.load(Ordering::SeqCst) {
            unsafe { PostMessageW(h as HWND, WM_APP_BANNER, 0, 0) };
        }
    }

    /// tests only: a banner script that has not been delivered yet.
    #[cfg(test)]
    pub fn pending_banner(&self) -> Option<String> {
        self.banner.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// tests only: run a script in the page (on the window thread).
    #[cfg(test)]
    pub fn run_script(&self, js: &str) {
        self.test_scripts.lock().unwrap().push(js.to_string());
        let h = self.hwnd.load(Ordering::SeqCst);
        if h != 0 {
            unsafe { PostMessageW(h as HWND, WM_APP_TEST_SCRIPT, 0, 0) };
        }
    }

    pub fn messages_snapshot(&self) -> Vec<String> {
        self.messages.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Ask the window to close (as the user's close button does). Safe from any thread. A window that
    /// does not exist yet closes as soon as it is created.
    pub fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        let h = self.hwnd.load(Ordering::SeqCst);
        if h != 0 {
            unsafe { PostMessageW(h as HWND, WM_CLOSE, 0, 0) };
        }
    }

    pub fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    /// A part the window depends on failed (the IDE server died): remember `message` as the error of
    /// the window run, show it in a message box (own thread, so the teardown does not wait for the
    /// click; `wait_for_notice` waits for it afterwards) and close the window.
    pub fn fail(&self, message: &str) {
        self.set_error(message);
        if !self.silent.load(Ordering::SeqCst) {
            let text = to_wide(message);
            let title = to_wide(WINDOW_TITLE);
            if let Ok(t) = std::thread::Builder::new().name("code-sbx-notice".into()).spawn(move || unsafe {
                MessageBoxW(null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR | MB_SETFOREGROUND | MB_TOPMOST);
            }) {
                *self.notice.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
            }
        }
        self.close();
    }

    /// Waits until the message box of `fail` was answered (returns at once when there is none).
    pub fn wait_for_notice(&self) {
        let t = self.notice.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = t {
            let _ = t.join();
        }
    }

    /// No message box for `fail` (tests).
    pub fn set_silent(&self) {
        self.silent.store(true, Ordering::SeqCst);
    }

    pub fn error(&self) -> Option<String> {
        self.error.lock().ok().and_then(|g| g.clone())
    }

    fn set_error(&self, e: &str) {
        if let Ok(mut g) = self.error.lock() {
            g.get_or_insert_with(|| e.to_string());
        }
    }
}

pub struct WindowOptions {
    /// holds `tools\webview2` and `tools\reh`
    pub dist_root: PathBuf,
    /// `data\`: `webview2` (user data folder) and `webview-cdn` (mapped copy of the pre files)
    pub data_dir: PathBuf,
    pub ide_port: u16,
    pub proxy_port: u16,
    /// per-launch proxy password (F5); the window answers the proxy's 407 challenge with it (never logged)
    pub proxy_password: String,
    /// first page, `http://127.0.0.1:<ide_port>/?tkn=...` (never logged)
    pub url: String,
    pub icon: Option<PathBuf>,
    pub log: Arc<NetLog>,
    pub control: Arc<WindowControl>,
    /// tests only (the field does not exist in the product build): answer the H22 dialog without showing
    /// it (None = ask the user)
    #[cfg(test)]
    pub auto_answer: Option<bool>,
    /// self-test / test hook: script run once in the page after the IDE origin has loaded (None in the
    /// normal launch)
    pub probe_script: Option<String>,
    /// self-test / test hook: appended to the script that runs in every document of every frame
    pub frame_probe: Option<String>,
    /// `[window] title_bar` of `sandbox.toml`
    pub title_bar: TitleBarMode,
    /// diagnose mode: the window title says so (nothing else changes)
    pub diagnose: bool,
    /// letter of the workspace drive (the IDE page URL names its paths with it)
    pub folder_letter: char,
    /// called (window thread) when the folder the IDE page has open changes; it only stores it
    pub on_folder: Option<FolderFn>,
    /// called (window thread) on WM_ENDSESSION (logoff, shutdown, restart) after the last folder was
    /// flushed; it must return within about 3 s
    pub on_end_session: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// Stores the folder the IDE page has open (called on the window thread).
pub type FolderFn = Arc<dyn Fn(&Target) + Send + Sync>;

/// WM_ENDSESSION with `wParam` TRUE: the last folder is written first, then the session is signalled.
fn end_session_steps(flush: impl FnOnce(), signal: Option<Arc<dyn Fn() + Send + Sync>>) {
    flush();
    if let Some(f) = signal {
        f();
    }
}

/// The window title; diagnose mode adds a suffix so the user can see it.
pub fn window_title(base: &str, diagnose: bool) -> String {
    if diagnose { format!("{base} (diagnose mode)") } else { base.to_string() }
}

/// First page of the IDE: `?folder=/<letter>:/` (the drive root) or the restored `target`.
pub fn ide_start_url(ide_port: u16, token: &str, letter: char, target: Option<&Target>) -> String {
    let letter = letter.to_ascii_lowercase();
    let query = match target {
        Some(t) => lastfolder::url_query(t, letter),
        None => format!("folder=/{letter}:/"),
    };
    format!("http://127.0.0.1:{ide_port}/?tkn={token}&{query}")
}

/// Options for a running Session + IdeServer + Bridge + Tunnel: opens the IDE at the drive root.
pub fn ide_window_options(
    session: &Session,
    server: &IdeServer,
    bridge: &Bridge,
    tunnel: &Tunnel,
    dist_root: &Path,
    log: Arc<NetLog>,
    control: Arc<WindowControl>,
) -> WindowOptions {
    ide_window_options_for(
        &session.drive_root,
        server.token(),
        bridge.port(),
        tunnel.port(),
        tunnel.password(),
        dist_root,
        log,
        control,
    )
}

/// Same as [`ide_window_options`] from plain values (the `open` flow keeps the components inside its
/// undo stack): opens the IDE at the drive root, `?folder=/<letter>:/`.
#[allow(clippy::too_many_arguments)]
pub fn ide_window_options_for(
    drive_root: &str,
    token: &str,
    ide_port: u16,
    proxy_port: u16,
    proxy_password: &str,
    dist_root: &Path,
    log: Arc<NetLog>,
    control: Arc<WindowControl>,
) -> WindowOptions {
    let letter = drive_root.chars().next().unwrap_or('X').to_ascii_lowercase();
    WindowOptions {
        dist_root: dist_root.to_path_buf(),
        data_dir: dist_root.join("data"),
        ide_port,
        proxy_port,
        proxy_password: proxy_password.to_string(),
        url: ide_start_url(ide_port, token, letter, None),
        icon: Some(dist_root.join("branding").join("icon.ico")),
        log,
        control,
        #[cfg(test)]
        auto_answer: None,
        probe_script: None,
        frame_probe: None,
        title_bar: TitleBarMode::Auto,
        diagnose: false,
        folder_letter: letter,
        on_folder: None,
        on_end_session: None,
    }
}

/// Open the window on a running IDE and run the message loop until it closes.
pub fn run_ide_window(
    session: &Session,
    server: &IdeServer,
    bridge: &Bridge,
    tunnel: &Tunnel,
    dist_root: &Path,
    log: Arc<NetLog>,
) -> Result<(), String> {
    run_window(ide_window_options(session, server, bridge, tunnel, dist_root, log, WindowControl::new()))
}

/// Runs the window on the calling thread (it becomes the UI thread) until the window closes.
pub fn run_window(opts: WindowOptions) -> Result<(), String> {
    let args = browser_args(opts.proxy_port, opts.ide_port);
    assert_no_remote_debugging(&args)?;
    if !opts.url.starts_with(&ide_origin(opts.ide_port)) {
        return Err("the start URL is not on the IDE bridge origin".into());
    }
    let loader = opts.dist_root.join("tools").join("webview2").join("WebView2Loader.dll");
    if !loader.is_file() {
        return Err(format!("{} is missing; run setup (H15)", loader.display()));
    }
    crate::download::verify_sha256(&loader, crate::download::WEBVIEW2_LOADER_SHA256)?;
    let files = prepare_cdn_files(&opts.dist_root.join("tools").join("reh"), &opts.data_dir)?;
    let udf = opts.data_dir.join("webview2");
    std::fs::create_dir_all(&udf).map_err(|e| format!("create {}: {e}", udf.display()))?;
    let ctl = opts.control.clone();
    let result = unsafe { run(&opts, &args, &loader, &udf, files) };
    ctl.closed.store(true, Ordering::SeqCst);
    result?;
    match ctl.error() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ------------------------------------------------------------------ minimal COM

type Ptr = *mut c_void;

#[repr(C)]
struct Unknown {
    query_interface: unsafe extern "system" fn(Ptr, *const GUID, *mut Ptr) -> HRESULT,
    add_ref: unsafe extern "system" fn(Ptr) -> u32,
    release: unsafe extern "system" fn(Ptr) -> u32,
}

#[repr(C)]
struct EnvironmentVtbl {
    base: Unknown,
    create_controller: unsafe extern "system" fn(Ptr, HWND, Ptr) -> HRESULT, // 3
    create_response: unsafe extern "system" fn(Ptr, Ptr, i32, PCWSTR, PCWSTR, *mut Ptr) -> HRESULT, // 4
}

/// ICoreWebView2WebResourceRequestedEventArgs
#[repr(C)]
struct WebResArgsVtbl {
    base: Unknown,
    get_request: unsafe extern "system" fn(Ptr, *mut Ptr) -> HRESULT, // 3
    _4: usize,
    put_response: unsafe extern "system" fn(Ptr, Ptr) -> HRESULT, // 5
}

/// ICoreWebView2WebResourceRequest
#[repr(C)]
struct WebResReqVtbl {
    base: Unknown,
    get_uri: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT, // 3
    _4: usize,
    get_method: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT, // 5
}

#[repr(C)]
struct ControllerVtbl {
    base: Unknown,
    _3: usize,
    put_is_visible: unsafe extern "system" fn(Ptr, i32) -> HRESULT, // 4
    _5: usize,
    put_bounds: unsafe extern "system" fn(Ptr, RECT) -> HRESULT, // 6
    _7_11: [usize; 5],
    move_focus: unsafe extern "system" fn(Ptr, i32) -> HRESULT, // 12
    _13_22: [usize; 10],
    parent_moved: unsafe extern "system" fn(Ptr) -> HRESULT, // 23
    close: unsafe extern "system" fn(Ptr) -> HRESULT,        // 24
    get_webview: unsafe extern "system" fn(Ptr, *mut Ptr) -> HRESULT, // 25
}

#[repr(C)]
struct WebViewVtbl {
    base: Unknown,
    _3: usize,
    get_source: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT, // 4
    navigate: unsafe extern "system" fn(Ptr, PCWSTR) -> HRESULT,       // 5
    _6: usize,
    add_navigation_starting: unsafe extern "system" fn(Ptr, Ptr, *mut i64) -> HRESULT, // 7
    _8_14: [usize; 7],
    add_navigation_completed: unsafe extern "system" fn(Ptr, Ptr, *mut i64) -> HRESULT, // 15
    _16_26: [usize; 11],
    add_script_on_document_created: unsafe extern "system" fn(Ptr, PCWSTR, Ptr) -> HRESULT, // 27
    _28: usize,
    execute_script: unsafe extern "system" fn(Ptr, PCWSTR, Ptr) -> HRESULT, // 29
    _30_43: [usize; 14],
    add_new_window_requested: unsafe extern "system" fn(Ptr, Ptr, *mut i64) -> HRESULT, // 44
}

/// ICoreWebView2PermissionRequestedEventArgs
#[repr(C)]
struct PermissionArgsVtbl {
    base: Unknown,
    get_uri: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT,             // 3
    get_permission_kind: unsafe extern "system" fn(Ptr, *mut i32) -> HRESULT,   // 4
    _5_6: [usize; 2],
    put_state: unsafe extern "system" fn(Ptr, i32) -> HRESULT, // 7
}

#[repr(C)]
struct NavStartArgsVtbl {
    base: Unknown,
    get_uri: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT, // 3
    _4_7: [usize; 4],
    put_cancel: unsafe extern "system" fn(Ptr, i32) -> HRESULT, // 8
}

#[repr(C)]
struct NewWindowArgsVtbl {
    base: Unknown,
    get_uri: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT, // 3
    _4_5: [usize; 2],
    put_handled: unsafe extern "system" fn(Ptr, i32) -> HRESULT, // 6
}

#[repr(C)]
struct NavArgsVtbl {
    base: Unknown,
    get_is_success: unsafe extern "system" fn(Ptr, *mut i32) -> HRESULT, // 3
    get_web_error: unsafe extern "system" fn(Ptr, *mut i32) -> HRESULT,  // 4
}

#[repr(C)]
struct PropertyStoreVtbl {
    base: Unknown,
    _3_5: [usize; 3],
    set_value: unsafe extern "system" fn(Ptr, *const PropertyKey, *const PropVariant) -> HRESULT, // 6
}

unsafe fn vt<'a, T>(obj: Ptr) -> &'a T {
    unsafe { &**(obj as *const *const T) }
}

unsafe fn slot<F: Copy>(obj: Ptr, i: usize) -> F {
    unsafe {
        let table = *(obj as *const *const usize);
        std::mem::transmute_copy::<usize, F>(&*table.add(i))
    }
}

unsafe fn query(obj: Ptr, iid: &GUID) -> Option<Ptr> {
    let mut out: Ptr = null_mut();
    let hr = unsafe { (vt::<Unknown>(obj).query_interface)(obj, iid, &mut out) };
    (hr >= 0 && !out.is_null()).then_some(out)
}

/// Our callback object: one implementation for every handler interface (two pointer-sized arguments).
#[repr(C)]
struct Handler {
    vtbl: *const HandlerVtbl,
    refs: AtomicU32,
    iid: GUID,
    call: unsafe fn(usize, Ptr),
}

#[repr(C)]
struct HandlerVtbl {
    base: Unknown,
    invoke: unsafe extern "system" fn(Ptr, usize, Ptr) -> HRESULT, // 3
}

static HANDLER_VTBL: HandlerVtbl =
    HandlerVtbl { base: Unknown { query_interface: h_qi, add_ref: h_add_ref, release: h_release }, invoke: h_invoke };

fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

unsafe extern "system" fn h_qi(this: Ptr, iid: *const GUID, out: *mut Ptr) -> HRESULT {
    unsafe {
        if same_guid(&*iid, &IID_IUNKNOWN) || same_guid(&*iid, &(*(this as *const Handler)).iid) {
            h_add_ref(this);
            *out = this;
            0
        } else {
            *out = null_mut();
            0x8000_4002u32 as i32 // E_NOINTERFACE
        }
    }
}
unsafe extern "system" fn h_add_ref(this: Ptr) -> u32 {
    unsafe { (*(this as *const Handler)).refs.fetch_add(1, Ordering::SeqCst) + 1 }
}
unsafe extern "system" fn h_release(this: Ptr) -> u32 {
    unsafe {
        let left = (*(this as *const Handler)).refs.fetch_sub(1, Ordering::SeqCst) - 1;
        if left == 0 {
            drop(Box::from_raw(this as *mut Handler));
        }
        left
    }
}
unsafe extern "system" fn h_invoke(this: Ptr, a: usize, b: Ptr) -> HRESULT {
    unsafe { ((*(this as *const Handler)).call)(a, b) };
    0
}

fn handler(iid: GUID, call: unsafe fn(usize, Ptr)) -> Ptr {
    Box::into_raw(Box::new(Handler { vtbl: &HANDLER_VTBL, refs: AtomicU32::new(1), iid, call })) as Ptr
}

const fn guid(v: u128) -> GUID {
    GUID::from_u128(v)
}
const IID_IUNKNOWN: GUID = guid(0x00000000_0000_0000_c000_000000000046);
const IID_ENV_DONE: GUID = guid(0x4e8a3389_c9d8_4bd2_b6b5_124fee6cc14d);
const IID_CONTROLLER_DONE: GUID = guid(0x6c4819f3_c9b7_4260_8127_c9f5bde7f68c);
const IID_NAV_DONE: GUID = guid(0xd33a35bf_1c49_4f98_93ab_006e0533fe1c);
const IID_NAV_STARTING: GUID = guid(0x9adbe429_f36d_432b_9ddc_f8881fbd76e3);
const IID_NEW_WINDOW: GUID = guid(0xd4c185fe_c81c_4989_97af_2d3fa7ab5651);
const IID_WEB_RESOURCE_REQUESTED: GUID = guid(0xab00b74c_15f1_4646_80e8_e76341d25d71);
const IID_WEB_RESOURCE_ARGS2: GUID = guid(0x9c562c24_b219_4d7f_92f6_b187fbbadd56);
const IID_PERMISSION_REQUESTED: GUID = guid(0x15e1c6a3_c72a_4df3_91d7_d097fbec6bfd);
const IID_PERMISSION_ARGS3: GUID = guid(0xe61670bc_3dce_4177_86d2_c629ae3cb6ac);
const IID_NON_DEFAULT_DONE: GUID = guid(0x38274481_a15c_4563_94cf_990edc9aeb95);
const IID_PERMISSION_STATE_SET: GUID = guid(0xfc77fb30_9c9e_4076_b8c7_7644a703ca1b);
const IID_SCRIPT_ADDED: GUID = guid(0xb99369f3_9b11_47b5_bc6f_8e7895fcea17);
const IID_EXECUTE_DONE: GUID = guid(0x49511172_cc67_4bca_9923_137112f4c4cc);
const IID_WEB_MESSAGE: GUID = guid(0x57213f19_00e6_49fa_8e07_898ea01ecbd2);
const IID_PROCESS_FAILED: GUID = guid(0x79e0aea4_990b_42d9_aa1d_0fcc2e5bc7f1);
const IID_CONTROLLER_2: GUID = guid(0xc979903e_d4ca_4228_92eb_47ee3fa96eab);
const IID_WEBVIEW_13: GUID = guid(0xf75f09a8_667e_4983_88d6_c8773f315e84);
const IID_PROFILE_4: GUID = guid(0x8f4ae680_192e_4ec8_833a_21cfadaef628);
const IID_WEBVIEW_3: GUID = guid(0xa0d6df20_3b92_416d_aa0c_437a9c727857);
const IID_WEBVIEW_22: GUID = guid(0xdb75dfc7_a857_4632_a398_6969dde26c0a);
const IID_PROPERTY_STORE: GUID = guid(0x886d8eeb_8cf2_4446_8d02_cdba1dbdcf99);
const IID_WEBVIEW_4: GUID = guid(0x20d02d59_6df2_42dc_bd06_f98a694b1302);
const IID_WEBVIEW_10: GUID = guid(0xb1690564_6f5a_4983_8e48_31d1143fecdb);
const IID_WEBVIEW_18: GUID = guid(0x7a626017_28be_49b2_b865_3ba2b3522d90);
const IID_LAUNCHING_EXTERNAL_URI: GUID = guid(0x74f712e0_8165_43a9_a13f_0cce597e75df);
const IID_DOWNLOAD_STARTING: GUID = guid(0xefedc989_c396_41ca_83f7_07f845a55724);
const IID_BASIC_AUTH: GUID = guid(0x58b4d6c2_18d4_497e_b39b_9a96533fa278);
const IID_SOURCE_CHANGED: GUID = guid(0x3c067f9f_5388_4772_8b48_79f7ef1ab37c);

// ------------------------------------------------------------------ window properties (taskbar identity)

#[repr(C)]
struct PropertyKey {
    fmtid: GUID,
    pid: u32,
}
#[repr(C)]
struct PropVariant {
    vt: u16,
    reserved: [u16; 3],
    ptr: *const u16,
    extra: usize,
}
const VT_LPWSTR: u16 = 31;
const FMTID_APP_USER_MODEL: GUID = guid(0x9f4c2855_9f79_4b39_a8d0_e1d42de1d5f3);

/// The relaunch properties of the taskbar button (propkey.h, System.AppUserModel.*): RelaunchCommand (pid 2),
/// RelaunchIconResource (pid 3), RelaunchDisplayNameResource (pid 4). The command needs the display name.
/// Built from the full path of the running exe: `("<exe>"`, `<exe>,-1`, `code-sbx)`; icon resource id 1.
pub fn relaunch_strings(exe: &Path) -> (String, String, String) {
    let p = crate::strip_verbatim_prefix(exe).to_string_lossy().into_owned();
    (format!("\"{p}\""), format!("{p},-1"), "code-sbx".to_string())
}

/// The AppUserModelID to use: `AUMID`; in DEBUG builds only, `CODESBX_TEST_AUMID` = another id, or `none` = no
/// explicit id at all (neither process nor window property, no relaunch properties). Release builds never read it.
fn effective_aumid() -> Option<String> {
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("CODESBX_TEST_AUMID") {
        return if v == "none" { None } else { Some(v) };
    }
    Some(AUMID.to_string())
}

unsafe fn set_prop_string(store: Ptr, pid: u32, text: &str) -> HRESULT {
    unsafe {
        let w = to_wide(text);
        let v = PropVariant { vt: VT_LPWSTR, reserved: [0; 3], ptr: w.as_ptr(), extra: 0 };
        let key = PropertyKey { fmtid: FMTID_APP_USER_MODEL, pid };
        (vt::<PropertyStoreVtbl>(store).set_value)(store, &key, &v)
    }
}

/// Window properties System.AppUserModel.ID (pid 5) = AUMID, plus the relaunch command, icon and name so the
/// Windows 11 taskbar shows the code-sbx icon for the button. A relaunch property that fails is not fatal.
unsafe fn set_window_aumid(hwnd: HWND) -> HRESULT {
    unsafe {
        let Some(aumid) = effective_aumid() else {
            return 0;
        };
        let mut store: Ptr = null_mut();
        let hr = SHGetPropertyStoreForWindow(hwnd, &IID_PROPERTY_STORE, &mut store);
        if hr < 0 || store.is_null() {
            return hr;
        }
        let hr = set_prop_string(store, 5, &aumid);
        if let Ok(exe) = std::env::current_exe() {
            let (cmd, icon, name) = relaunch_strings(&exe);
            // the display name first: RelaunchCommand is ignored without it
            let _ = set_prop_string(store, 4, &name);
            let _ = set_prop_string(store, 3, &icon);
            let _ = set_prop_string(store, 2, &cmd);
        }
        (vt::<Unknown>(store).release)(store);
        hr
    }
}

/// WM_SETICON big and small, at the sizes of the window's DPI (the class icons alone leave the taskbar blank).
unsafe fn set_window_icons(hwnd: HWND, ico: Option<&Path>) {
    unsafe {
        let dpi = GetDpiForWindow(hwnd);
        let m = |i| if dpi == 0 { GetSystemMetrics(i) } else { GetSystemMetricsForDpi(i, dpi) };
        let big = load_icon(ico, m(SM_CXICON), m(SM_CYICON));
        let small = load_icon(ico, m(SM_CXSMICON), m(SM_CYSMICON));
        if !big.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, big as isize);
        }
        if !small.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, small as isize);
        }
    }
}

// ------------------------------------------------------------------ state

struct Ctx {
    ide_port: u16,
    ide_origin: String,
    url: String,
    log: Arc<NetLog>,
    ctl: Arc<WindowControl>,
    files: CdnFiles,
    /// webview host -> order number of its mapping (logs say `host#n`, never the host name)
    mapped: HashMap<String, usize>,
    last_paste: Option<Instant>,
    /// last time the host saw the right mouse button pressed (F3; sampled with GetAsyncKeyState)
    right_down: bool,
    /// when and where (screen point) the right button was last released
    #[cfg_attr(test, allow(dead_code))]
    right_release: Option<(Instant, POINT)>,
    /// time of the previous sample and the interval the input timer currently runs at
    last_sample: Option<Instant>,
    sample_ms: u32,
    #[cfg(test)]
    auto_answer: Option<bool>,
    /// proxy origin the BasicAuthenticationRequested challenge must come from, and the password (F5)
    proxy_origin: String,
    proxy_password: String,
    /// proxy challenges answered so far (bounded)
    auth_answers: u32,
    browser_args: Vec<String>,
    probe: Option<String>,
    frame_probe: Option<String>,
    title_bar: TitleBarMode,
    diagnose: bool,
    /// rate limit and coalescing of theme messages
    theme_gate: ThemeGate,
    folder_letter: char,
    on_folder: Option<FolderFn>,
    on_end_session: Option<Arc<dyn Fn() + Send + Sync>>,
    folder_gate: FolderGate,
}

thread_local! {
    static ENV: Cell<Ptr> = const { Cell::new(null_mut()) };
    static HWND_MAIN: Cell<HWND> = const { Cell::new(null_mut()) };
    /// the window class background brush (kept equal to the page background, see set_background)
    /// diagnostics counters (window thread): frame navigations seen, it calls
    static FRAME_NAVS: Cell<usize> = const { Cell::new(0) };
    static FITS: Cell<usize> = const { Cell::new(0) };
    /// diagnostics: refused clipboard reads reported by pages (logged: the first 30, then every 20th)
    static CLIP_BLOCKED: Cell<usize> = const { Cell::new(0) };
    static BG_BRUSH: Cell<HBRUSH> = const { Cell::new(null_mut()) };
    static CONTROLLER: Cell<Ptr> = const { Cell::new(null_mut()) };
    static WEBVIEW: Cell<Ptr> = const { Cell::new(null_mut()) };
    static CTX: RefCell<Option<Ctx>> = const { RefCell::new(None) };
}

/// Short access to the window context (never nest, never hold across a COM call).
fn ctx<R>(f: impl FnOnce(&mut Ctx) -> R) -> R {
    CTX.with(|c| f(c.borrow_mut().as_mut().expect("window context")))
}

fn wlog(line: &str) {
    let log = ctx(|c| c.log.clone());
    log.log(&format!("window: {line}"));
}

/// Tests answer the H22 dialog without showing it; the product always asks (no such switch exists there).
fn auto_answer() -> Option<bool> {
    #[cfg(test)]
    {
        ctx(|c| c.auto_answer)
    }
    #[cfg(not(test))]
    {
        None
    }
}

unsafe fn take_string(obj: Ptr, get: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT) -> String {
    unsafe {
        let mut p: PWSTR = null_mut();
        if get(obj, &mut p) < 0 {
            return String::new();
        }
        let s = if p.is_null() {
            String::new()
        } else {
            String::from_utf16_lossy(std::slice::from_raw_parts(p, (0..).take_while(|&i| *p.add(i) != 0).count()))
        };
        CoTaskMemFree(p as _);
        s
    }
}

/// A setup step failed after the window was created: record it and close the window.
unsafe fn fail(what: &str, hr: HRESULT) {
    let msg = format!("{what} failed (hr=0x{:08X})", hr as u32);
    // a close that came first (window already destroyed, or a close requested) makes late callback
    // errors expected: log them, but do not turn a clean close into an error
    let closing = ctx(|c| c.ctl.hwnd.load(Ordering::SeqCst) == 0 || c.ctl.is_closing());
    if !closing {
        ctx(|c| c.ctl.set_error(&msg));
    }
    wlog(&msg);
    unsafe { DestroyWindow(HWND_MAIN.get()) };
}

// ------------------------------------------------------------------ WebView2 callbacks

unsafe fn on_environment(hr: usize, env: Ptr) {
    let hr = hr as u32 as i32;
    // the browser process has been started with the arguments: nothing else inherits them
    std::env::remove_var(ENV_ARGS_VAR);
    if hr < 0 || env.is_null() {
        return unsafe { fail("environment creation", hr) };
    }
    unsafe {
        (vt::<Unknown>(env).add_ref)(env);
        ENV.set(env);
        let done = handler(IID_CONTROLLER_DONE, on_controller);
        let hr = (vt::<EnvironmentVtbl>(env).create_controller)(env, HWND_MAIN.get(), done);
        h_release(done);
        if hr < 0 {
            fail("CreateCoreWebView2Controller", hr);
        }
    }
}

unsafe fn on_controller(hr: usize, controller: Ptr) {
    let hr = hr as u32 as i32;
    if hr < 0 || controller.is_null() {
        return unsafe { fail("controller creation", hr) };
    }
    unsafe {
        let c: &ControllerVtbl = vt(controller);
        (c.base.add_ref)(controller);
        CONTROLLER.set(controller);
        fit();
        (c.put_is_visible)(controller, 1);
        let mut webview: Ptr = null_mut();
        let hr = (c.get_webview)(controller, &mut webview);
        if hr < 0 || webview.is_null() {
            return fail("get_CoreWebView2", hr);
        }
        WEBVIEW.set(webview);
        set_background(theme::initial_background(ctx(|c| c.title_bar)));
        // DevTools (F12, Ctrl+Shift+I, "Inspect") and the browser's own context menu are switched off before
        // anything is loaded; if that cannot be done and read back, nothing is shown (fail closed)
        match apply_webview_settings(webview) {
            Ok(rb) => {
                ctx(|c| *c.ctl.settings.lock().unwrap_or_else(|e| e.into_inner()) = Some(rb));
                if rb.dev_tools_enabled || rb.default_context_menus_enabled {
                    return fail("WebView2 settings read back as enabled (DevTools or default context menus)", -1);
                }
                wlog("SETTINGS AreDevToolsEnabled=false AreDefaultContextMenusEnabled=false APPLIED (read back)");
            }
            Err((what, hr)) => return fail(what, hr),
        }
        let w: &WebViewVtbl = vt(webview);
        type Add = unsafe extern "system" fn(Ptr, Ptr, *mut i64) -> HRESULT;
        type Guard = (&'static str, Add, GUID, unsafe fn(usize, Ptr));
        // every guard is in place before the first navigation; otherwise nothing is loaded
        #[allow(unused_mut)]
        let mut guards: Vec<Guard> = vec![
            ("NavigationCompleted", w.add_navigation_completed, IID_NAV_DONE, on_navigation_completed),
            ("NavigationStarting", w.add_navigation_starting, IID_NAV_STARTING, on_navigation_starting),
            ("FrameNavigationStarting", slot::<Add>(webview, 17), IID_NAV_STARTING, on_frame_navigation_starting),
            ("ProcessFailed", slot::<Add>(webview, 25), IID_PROCESS_FAILED, on_process_failed),
            ("SourceChanged", slot::<Add>(webview, 11), IID_SOURCE_CHANGED, on_source_changed),
            ("NewWindowRequested", w.add_new_window_requested, IID_NEW_WINDOW, on_new_window),
            ("WebResourceRequested", slot::<Add>(webview, 55), IID_WEB_RESOURCE_REQUESTED, on_web_resource),
            ("PermissionRequested", slot::<Add>(webview, 23), IID_PERMISSION_REQUESTED, on_permission),
        ];
        guards.push(("WebMessageReceived", slot::<Add>(webview, 34), IID_WEB_MESSAGE, on_web_message));
        for (name, add, iid, call) in guards {
            let h = handler(iid, call);
            let mut token = 0i64;
            let hr = add(webview, h, &mut token);
            h_release(h);
            if hr < 0 {
                return fail(name, hr);
            }
        }
        if let Err((what, hr)) = add_download_and_auth_guards(webview) {
            return fail(what, hr);
        }
        if let Err(hr) = add_cdn_filter(webview) {
            return fail("AddWebResourceRequestedFilter", hr);
        }
        match ctx(|c| c.title_bar) {
            TitleBarMode::Auto => wlog("title bar: auto (follows the VS Code theme)"),
            TitleBarMode::System => wlog("title bar: system (no override)"),
            m => {
                if let Some(look) = theme::fixed_look(m) {
                    apply_look(look);
                }
            }
        }
        clip_measure(clipboard::MEASURE_PERMISSION);
        let sw = ctx(|c| c.browser_args.join(" "));
        let n = fsa::BROWSER_SWITCHES.iter().filter(|s| sw.contains(*s)).count();
        wlog(&format!("FSA-BLOCK {} APPLIED ({n} of {} switches: {})", fsa::LAYER_BROWSER, fsa::BROWSER_SWITCHES.len(), fsa::BROWSER_SWITCHES.join(" ")));
        fsa_measure(fsa::LAYER_PERMISSION);
        // profile deny, then the document script, then the first navigation (each step starts the next)
        start_clipboard_lockdown();
    }
}

/// F2: ICoreWebView2_4::add_DownloadStarting (slot 75) cancels every download. F5: ICoreWebView2_10::
/// add_BasicAuthenticationRequested (slot 97) answers the tunnel's 407 challenge. Both are required: without
/// them downloads would reach the host's Downloads folder or no page could use the proxy, so the window
/// refuses to start (`fail`).
unsafe fn add_download_and_auth_guards(webview: Ptr) -> Result<(), (&'static str, HRESULT)> {
    type Add = unsafe extern "system" fn(Ptr, Ptr, *mut i64) -> HRESULT;
    const E_NOINTERFACE: HRESULT = 0x8000_4002u32 as i32;
    unsafe {
        let Some(w4) = query(webview, &IID_WEBVIEW_4) else {
            return Err(("DownloadStarting (ICoreWebView2_4 missing)", E_NOINTERFACE));
        };
        let h = handler(IID_DOWNLOAD_STARTING, on_download_starting);
        let mut token = 0i64;
        let hr = slot::<Add>(w4, 75)(w4, h, &mut token);
        h_release(h);
        (vt::<Unknown>(w4).release)(w4);
        if hr < 0 {
            return Err(("add_DownloadStarting", hr));
        }
        let Some(w10) = query(webview, &IID_WEBVIEW_10) else {
            return Err(("BasicAuthenticationRequested (ICoreWebView2_10 missing)", E_NOINTERFACE));
        };
        let h = handler(IID_BASIC_AUTH, on_basic_auth);
        let hr = slot::<Add>(w10, 97)(w10, h, &mut token);
        h_release(h);
        (vt::<Unknown>(w10).release)(w10);
        if hr < 0 {
            return Err(("add_BasicAuthenticationRequested", hr));
        }
    }
    wlog("DOWNLOAD-BLOCK handler registered; proxy credential handler registered");
    unsafe {
        // WebView2.h (SDK 1.0.4314.35): in the C struct ICoreWebView2_18Vtbl, counted from QueryInterface = 0,
        // add_LaunchingExternalUriScheme (line 21306) is slot 117 of 119 (remove is 118). The same count gives
        // the slots used above (ICoreWebView2_4 add_DownloadStarting 75, ICoreWebView2_10 add_BasicAuth.. 97).
        let Some(w18) = query(webview, &IID_WEBVIEW_18) else {
            return Err(("LaunchingExternalUriScheme (ICoreWebView2_18 missing)", E_NOINTERFACE));
        };
        let h = handler(IID_LAUNCHING_EXTERNAL_URI, on_launching_external_uri);
        let mut token = 0i64;
        let hr = slot::<Add>(w18, 117)(w18, h, &mut token);
        h_release(h);
        (vt::<Unknown>(w18).release)(w18);
        if hr < 0 {
            return Err(("add_LaunchingExternalUriScheme", hr));
        }
    }
    wlog("EXTERNAL-PROTOCOL-BLOCK handler registered (every external scheme launch is cancelled) APPLIED");
    Ok(())
}

/// Every external protocol launch (`search-ms:`, `ms-settings:`, ...; from the page or any frame) is cancelled so
/// WebView2's default prompt never shows. ICoreWebView2LaunchingExternalUriSchemeEventArgsVtbl (WebView2.h line
/// 54564): get_Uri = slot 3, get_InitiatingOrigin = 4, put_Cancel = 7 (QueryInterface = 0). The log keeps the
/// scheme and the origin host only, never the URI.
unsafe fn on_launching_external_uri(_sender: usize, args: Ptr) {
    type PutBool = unsafe extern "system" fn(Ptr, i32) -> HRESULT;
    type GetStr = unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT;
    unsafe {
        let cancel = slot::<PutBool>(args, 7)(args, 1);
        let scheme = crate::window_rules::external_scheme_log(&take_string(args, slot::<GetStr>(args, 3)));
        let origin = crate::window_rules::log_host(&take_string(args, slot::<GetStr>(args, 4)));
        wlog(&format!("external protocol cancelled scheme={scheme} origin={origin} (put_Cancel hr=0x{:08X})", cancel as u32));
    }
}

/// F2: every download (a link with `download`, a blob: or data: URL, an attachment response; from the page or any
/// frame) is cancelled and handled, so nothing is written and no download UI shows. The log keeps the host only.
unsafe fn on_download_starting(_sender: usize, args: Ptr) {
    type PutBool = unsafe extern "system" fn(Ptr, i32) -> HRESULT;
    type GetPtr = unsafe extern "system" fn(Ptr, *mut Ptr) -> HRESULT;
    type GetStr = unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT;
    unsafe {
        let mut host = "(unknown)".to_string();
        let mut op: Ptr = null_mut();
        if slot::<GetPtr>(args, 3)(args, &mut op) >= 0 && !op.is_null() {
            host = download_log_host(&take_string(op, slot::<GetStr>(op, 9)));
            (vt::<Unknown>(op).release)(op);
        }
        let cancel = slot::<PutBool>(args, 5)(args, 1);
        let handled = slot::<PutBool>(args, 9)(args, 1);
        ctx(|c| c.ctl.downloads_blocked.fetch_add(1, Ordering::SeqCst));
        wlog(&format!("download blocked host={host} (put_Cancel hr=0x{:08X}, put_Handled hr=0x{:08X})", cancel as u32, handled as u32));
    }
}

/// The challenge comes from our proxy: the URI is exactly `origin` (`http://127.0.0.1:<port>`), optionally
/// followed by `/...` (so `:5000` never matches `:50001`), and the scheme is Basic.
fn proxy_challenge(uri: &str, challenge: &str, origin: &str) -> bool {
    let u = uri.to_ascii_lowercase();
    let o = origin.to_ascii_lowercase();
    let exact = u.strip_prefix(&o).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    exact && challenge.trim_start().to_ascii_lowercase().starts_with("basic")
}

/// F5: the only authentication the window answers is the tunnel proxy's Basic challenge, with the per-launch
/// password. Every other challenge is cancelled (no login dialog ever shows). The password is never logged.
unsafe fn on_basic_auth(_sender: usize, args: Ptr) {
    type GetStr = unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT;
    type GetPtr = unsafe extern "system" fn(Ptr, *mut Ptr) -> HRESULT;
    type PutStr = unsafe extern "system" fn(Ptr, PCWSTR) -> HRESULT;
    type PutBool = unsafe extern "system" fn(Ptr, i32) -> HRESULT;
    unsafe {
        let uri = take_string(args, slot::<GetStr>(args, 3));
        let challenge = take_string(args, slot::<GetStr>(args, 4));
        let origin = ctx(|c| c.proxy_origin.clone());
        let from_proxy = proxy_challenge(&uri, &challenge, &origin);
        // only challenges for our proxy are counted (site challenges are cancelled, not counted)
        let (password, answered) = ctx(|c| {
            if from_proxy {
                c.auth_answers += 1;
            }
            (c.proxy_password.clone(), c.auth_answers)
        });
        // a wrong credential makes the browser ask again: stop after a bounded number of answers
        if !from_proxy || answered > 200 {
            slot::<PutBool>(args, 7)(args, 1);
            wlog(&format!("authentication challenge CANCELLED host={} (not the proxy, or too many answers)", log_host(&uri)));
            return;
        }
        let mut resp: Ptr = null_mut();
        if slot::<GetPtr>(args, 5)(args, &mut resp) >= 0 && !resp.is_null() {
            let user = to_wide(crate::tunnel::PROXY_USER);
            let pass = to_wide(&password);
            let r1 = slot::<PutStr>(resp, 4)(resp, user.as_ptr());
            let r2 = slot::<PutStr>(resp, 6)(resp, pass.as_ptr());
            (vt::<Unknown>(resp).release)(resp);
            if answered <= 3 {
                wlog(&format!("proxy credential supplied (value not logged) hr=0x{:08X}/0x{:08X}", r1 as u32, r2 as u32));
            }
        } else {
            slot::<PutBool>(args, 7)(args, 1);
            wlog("proxy credential: no response object, challenge cancelled");
        }
    }
}

fn clip_measure(name: &str) {
    wlog(&format!("CLIP-MEASURE {name} APPLIED"));
}

/// Measure 2: ICoreWebView2Profile4::SetPermissionState(clipboard-read, IDE origin, DENY), which also
/// overrides an ALLOW saved by an earlier profile. Profile4 is in the pinned SDK (1.0.4314.35); a runtime
/// that lacks it logs UNAVAILABLE and the other four measures still apply. Any other failure closes the window.
unsafe fn start_clipboard_lockdown() {
    type GetProfile = unsafe extern "system" fn(Ptr, *mut Ptr) -> HRESULT;
    type SetState = unsafe extern "system" fn(Ptr, i32, PCWSTR, i32, Ptr) -> HRESULT;
    unsafe {
        let webview = WEBVIEW.get();
        let origin = ctx(|c| c.ide_origin.trim_end_matches('/').to_string());
        let unavailable = |why: &str| {
            wlog(&format!("CLIP-MEASURE {} UNAVAILABLE ({why}); the other four measures apply", clipboard::MEASURE_PROFILE));
            fsa_wipe_then_script();
        };
        let Some(w13) = query(webview, &IID_WEBVIEW_13) else { return unavailable("ICoreWebView2_13 missing") };
        let mut profile: Ptr = null_mut();
        let hr = slot::<GetProfile>(w13, 105)(w13, &mut profile);
        (vt::<Unknown>(w13).release)(w13);
        if hr < 0 || profile.is_null() {
            return fail("get_Profile", hr);
        }
        let p4 = query(profile, &IID_PROFILE_4);
        (vt::<Unknown>(profile).release)(profile);
        let Some(p4) = p4 else { return unavailable("ICoreWebView2Profile4 missing") };
        let done = handler(IID_PERMISSION_STATE_SET, on_profile_state);
        let hr = slot::<SetState>(p4, 15)(p4, clipboard::PERMISSION_CLIPBOARD_READ, to_wide(&origin).as_ptr(), clipboard::PERMISSION_STATE_DENY, done);
        h_release(done);
        (vt::<Unknown>(p4).release)(p4);
        if hr < 0 {
            fail("SetPermissionState", hr);
        }
    }
}

unsafe fn on_profile_state(hr: usize, _unused: Ptr) {
    let hr = hr as u32 as i32;
    if hr < 0 {
        return unsafe { fail("SetPermissionState completed", hr) };
    }
    clip_measure(clipboard::MEASURE_PROFILE);
    unsafe { fsa_wipe_then_script() };
}

fn fsa_measure(layer: &str) {
    wlog(&format!("FSA-BLOCK {layer} APPLIED"));
}

/// ICoreWebView2Profile4 of the main webview (the caller releases it).
unsafe fn profile4() -> Option<Ptr> {
    type GetProfile = unsafe extern "system" fn(Ptr, *mut Ptr) -> HRESULT;
    unsafe {
        let w13 = query(WEBVIEW.get(), &IID_WEBVIEW_13)?;
        let mut profile: Ptr = null_mut();
        let hr = slot::<GetProfile>(w13, 105)(w13, &mut profile);
        (vt::<Unknown>(w13).release)(w13);
        if hr < 0 || profile.is_null() {
            return None;
        }
        let p4 = query(profile, &IID_PROFILE_4);
        (vt::<Unknown>(profile).release)(profile);
        p4
    }
}

unsafe fn on_noop(_hr: usize, _unused: Ptr) {}

/// FSA layer "profile-wipe": every saved file-system permission of any origin in the window profile is reset
/// to the default (ask, which our handler then denies), then the document script is added.
unsafe fn fsa_wipe_then_script() {
    type GetNonDefault = unsafe extern "system" fn(Ptr, Ptr) -> HRESULT;
    unsafe {
        let Some(p4) = profile4() else {
            wlog(&format!("FSA-BLOCK {} UNAVAILABLE (ICoreWebView2Profile4 missing); the other layers apply", fsa::LAYER_PROFILE));
            return add_lockdown_script();
        };
        let done = handler(IID_NON_DEFAULT_DONE, on_non_default_settings);
        let hr = slot::<GetNonDefault>(p4, 16)(p4, done);
        h_release(done);
        (vt::<Unknown>(p4).release)(p4);
        if hr < 0 {
            wlog(&format!("FSA-BLOCK {} UNAVAILABLE (GetNonDefaultPermissionSettings hr=0x{:08X})", fsa::LAYER_PROFILE, hr as u32));
            add_lockdown_script();
        }
    }
}

unsafe fn on_non_default_settings(hr: usize, list: Ptr) {
    type GetAt = unsafe extern "system" fn(Ptr, u32, *mut Ptr) -> HRESULT;
    type GetCount = unsafe extern "system" fn(Ptr, *mut u32) -> HRESULT;
    type GetKind = unsafe extern "system" fn(Ptr, *mut i32) -> HRESULT;
    type GetOrigin = unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT;
    type SetState = unsafe extern "system" fn(Ptr, i32, PCWSTR, i32, Ptr) -> HRESULT;
    unsafe {
        let mut reset = 0;
        if hr as u32 as i32 >= 0 && !list.is_null() {
            let mut count = 0u32;
            slot::<GetCount>(list, 4)(list, &mut count);
            let p4 = profile4();
            for i in 0..count {
                let mut s: Ptr = null_mut();
                if slot::<GetAt>(list, 3)(list, i, &mut s) < 0 || s.is_null() {
                    continue;
                }
                let mut kind = 0;
                slot::<GetKind>(s, 3)(s, &mut kind);
                if kind == fsa::PERMISSION_FILE_READ_WRITE {
                    let origin = take_string(s, slot::<GetOrigin>(s, 4));
                    if let Some(p4) = p4 {
                        let done = handler(IID_PERMISSION_STATE_SET, on_noop);
                        let r = slot::<SetState>(p4, 15)(p4, kind, to_wide(&origin).as_ptr(), fsa::PERMISSION_STATE_DEFAULT, done);
                        h_release(done);
                        if r >= 0 {
                            reset += 1;
                        }
                    }
                }
                (vt::<Unknown>(s).release)(s);
            }
            if let Some(p4) = p4 {
                (vt::<Unknown>(p4).release)(p4);
            }
        }
        wlog(&format!("FSA-BLOCK {} APPLIED ({reset} saved file-system grants reset)", fsa::LAYER_PROFILE));
        add_lockdown_script();
    }
}

/// Measures 3 to 5: one script for every document of every frame (the top document, webview iframes and
/// their nested frames), added before the first navigation.
unsafe fn add_lockdown_script() {
    unsafe {
        let ide = ctx(|c| c.ide_origin.clone());
        #[allow(unused_mut)]
        let mut js = clipboard::lockdown_script(&ide);
        // tests only: CODESBX_TEST_NO_FSA_SCRIPT=1 measures the browser switches without the script layer
        #[cfg(test)]
        let skip_fsa = std::env::var("CODESBX_TEST_NO_FSA_SCRIPT").is_ok_and(|v| v == "1");
        #[cfg(not(test))]
        let skip_fsa = false;
        if !skip_fsa {
            js.push_str(fsa::fsa_script());
        }
        if ctx(|c| c.title_bar) == TitleBarMode::Auto {
            js.push_str(&theme::theme_script(&ide));
        }
        js.push_str(&crate::seed::web_defaults_script(&ide));
        if let Some(extra) = ctx(|c| c.frame_probe.clone()) {
            js.push_str(&extra);
        }
        let webview = WEBVIEW.get();
        let done = handler(IID_SCRIPT_ADDED, on_script_added);
        let hr = (vt::<WebViewVtbl>(webview).add_script_on_document_created)(webview, to_wide(&js).as_ptr(), done);
        h_release(done);
        if hr < 0 {
            fail("AddScriptToExecuteOnDocumentCreated", hr);
        }
    }
}

unsafe fn on_script_added(hr: usize, _id: Ptr) {
    let hr = hr as u32 as i32;
    if hr < 0 {
        return unsafe { fail("AddScriptToExecuteOnDocumentCreated completed", hr) };
    }
    fsa_measure(fsa::LAYER_STUBS);
    clip_measure(clipboard::MEASURE_STUBS);
    clip_measure(clipboard::MEASURE_ALLOW);
    clip_measure(clipboard::MEASURE_TERMINAL);
    unsafe {
        let webview = WEBVIEW.get();
        let controller = CONTROLLER.get();
        let url = ctx(|c| c.url.clone());
        let hr = (vt::<WebViewVtbl>(webview).navigate)(webview, to_wide(&url).as_ptr());
        wlog(&format!("guards registered; Navigate(IDE origin) hr=0x{:08X}", hr as u32));
        if hr < 0 {
            return fail("Navigate", hr);
        }
        (vt::<ControllerVtbl>(controller).move_focus)(controller, 0);
    }
}

/// Measure 1: every permission of every origin is denied and not saved in the profile; nothing prompts.
unsafe fn on_permission(_sender: usize, args: Ptr) {
    unsafe {
        let a: &PermissionArgsVtbl = vt(args);
        let uri = take_string(args, a.get_uri);
        let mut kind = 0;
        (a.get_permission_kind)(args, &mut kind);
        if let Some(a3) = query(args, &IID_PERMISSION_ARGS3) {
            slot::<unsafe extern "system" fn(Ptr, i32) -> HRESULT>(a3, 12)(a3, 0); // put_SavesInProfile(false)
            (vt::<Unknown>(a3).release)(a3);
        }
        let hr = (a.put_state)(args, clipboard::permission_decision(kind));
        wlog(&format!("permission kind={kind} host={} DENIED put_State hr=0x{:08X}", log_host(&uri), hr as u32));
    }
}

/// A page posted a message. Only the data-free paste request of the IDE origin document is acted on (source,
/// rate and foreground gates); everything else is ignored (tests record string messages).
unsafe fn on_web_message(_sender: usize, args: Ptr) {
    unsafe {
        #[repr(C)]
        struct MsgArgsVtbl {
            base: Unknown,
            get_source: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT, // 3
            get_json: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT,   // 4
            try_get_string: unsafe extern "system" fn(Ptr, *mut PWSTR) -> HRESULT, // 5
        }
        let a: &MsgArgsVtbl = vt(args);
        let source = take_string(args, a.get_source);
        let json = take_string(args, a.get_json);
        if crate::seed::is_defaults_candidate(&json) {
            handle_defaults(&source, &json);
            return;
        }
        if theme::is_theme_candidate(&json) {
            // colours only; judged on its own (source, shape, rate), never recorded as a page message
            handle_theme(&source, &json);
            return;
        }
        if let Some(path) = clipboard::parse_clip_blocked(&json) {
            log_clip_blocked(&source, path);
            return;
        }
        if json != clipboard::PASTE_REQUEST_JSON {
            if ctx(|c| c.ctl.record_messages.load(Ordering::SeqCst)) {
                let msg = take_string(args, a.try_get_string);
                let src = log_host(&source);
                ctx(|c| {
                    let mut m = c.ctl.messages.lock().unwrap_or_else(|e| e.into_inner());
                    if m.len() < MAX_RECORDED_MESSAGES {
                        m.push(format!("{src}|{msg}"));
                    }
                });
            }
            return;
        }
        let ok_source = ctx(|c| clipboard::paste_request_source_ok(&source, &c.ide_origin));
        if !ok_source {
            wlog(&format!("paste request REJECTED (source host={})", log_host(&source)));
            return;
        }
        // F3: only the top-level document (not a same-origin frame): its URL is the URL of the main webview
        let top = {
            let webview = WEBVIEW.get();
            if webview.is_null() { String::new() } else { take_string(webview, vt::<WebViewVtbl>(webview).get_source) }
        };
        if !clipboard::same_document(&source, &top) {
            wlog(&format!("paste request REJECTED (not the top-level document, source host={})", log_host(&source)));
            return;
        }
        // F3: the host itself verifies the user's right click (button released within 1 s, cursor inside our
        // foreground window); nothing the page claims counts
        if let Err(why) = check_intent() {
            wlog(&format!("paste request dropped ({why})"));
            return;
        }
        let now = Instant::now();
        let ok_rate = ctx(|c| {
            let ok = clipboard::rate_ok(c.last_paste, now);
            if ok {
                c.last_paste = Some(now);
            }
            ok
        });
        if !ok_rate {
            wlog("paste request dropped (rate limit)");
            return;
        }
        PostMessageW(HWND_MAIN.get(), WM_APP_PASTE, 0, 0);
    }
}

/// The data-free report of the settings-defaults script (top IDE document only, exact shape): logged once in ide-net.log.
unsafe fn handle_defaults(source: &str, json: &str) {
    unsafe {
        let ok_source = ctx(|c| clipboard::paste_request_source_ok(source, &c.ide_origin))
            && clipboard::same_document(source, &top_document_url());
        let outcome = crate::seed::parse_defaults_message(json);
        match (ok_source, outcome) {
            (true, Some(crate::seed::DefaultsOutcome::Applied)) => wlog("IDE defaults applied"),
            (true, Some(crate::seed::DefaultsOutcome::NotApplied(why))) => {
                wlog(&format!("IDE defaults NOT applied: {why}"));
            }
            _ => wlog(&format!("defaults message REJECTED (source host={})", log_host(source))),
        }
    }
}

/// Diagnostics (F5): a page reports that a clipboard read was refused (or, for the IDE page, that readText
/// was looked at). Logged without any content: the path, the frame class the host works out itself, whether
/// our window was the foreground window and the time since the window was created.
unsafe fn log_clip_blocked(source: &str, path: &str) {
    unsafe {
        let n = CLIP_BLOCKED.get() + 1;
        CLIP_BLOCKED.set(n);
        if n > 30 && !n.is_multiple_of(20) {
            return;
        }
        let top = {
            let webview = WEBVIEW.get();
            if webview.is_null() { String::new() } else { take_string(webview, vt::<WebViewVtbl>(webview).get_source) }
        };
        let class = ctx(|c| clipboard::frame_class(source, &top, &c.ide_origin));
        let fg = GetForegroundWindow() == HWND_MAIN.get();
        wlog(&format!(
            "clipboard read blocked #{n}: path={path} frame={class} host={} foreground={fg} since window created={}ms",
            log_host(source),
            window_age_ms()
        ));
    }
}

/// Milliseconds since the window was created (first call = creation).
fn window_age_ms() -> u128 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis()
}

/// WM_APP_BANNER: run the waiting banner script in the TOP-LEVEL IDE document (ExecuteScript never reaches
/// frames). Nothing runs before the IDE page has loaded or while the main webview shows another origin; the
/// script then stays queued for the next navigation. The script is made by the host (`warn::banner_script`).
unsafe fn deliver_banner() {
    unsafe {
        let webview = WEBVIEW.get();
        if webview.is_null() || !ctx(|c| c.ctl.ready.load(Ordering::SeqCst)) {
            return;
        }
        let origin = ctx(|c| c.ide_origin.clone());
        if !top_document_url().starts_with(&origin) {
            return;
        }
        let Some(js) = ctx(|c| c.ctl.banner.lock().unwrap_or_else(|e| e.into_inner()).take()) else { return };
        let hr = (vt::<WebViewVtbl>(webview).execute_script)(webview, to_wide(&js).as_ptr(), null_mut());
        wlog(&format!("warning banner delivered hr=0x{:08X}", hr as u32));
    }
}

/// The URL of the main webview's current document.
unsafe fn top_document_url() -> String {
    unsafe {
        let webview = WEBVIEW.get();
        if webview.is_null() { String::new() } else { take_string(webview, vt::<WebViewVtbl>(webview).get_source) }
    }
}

/// A theme message (colours only). Accepted from the top-level IDE document only, in the automatic mode
/// only, strictly parsed, at most 4 applications per second (the newest message waits for the timer).
unsafe fn handle_theme(source: &str, json: &str) {
    unsafe {
        if ctx(|c| c.title_bar) != TitleBarMode::Auto {
            return;
        }
        let reject = |why: &str| {
            let n = ctx(|c| c.ctl.theme_rejected.fetch_add(1, Ordering::SeqCst));
            if n < 10 {
                wlog(&format!("theme message REJECTED ({why}; source host={})", log_host(source)));
            }
        };
        if !ctx(|c| clipboard::paste_request_source_ok(source, &c.ide_origin)) {
            return reject("not the IDE origin");
        }
        if !clipboard::same_document(source, &top_document_url()) {
            return reject("not the top-level document");
        }
        let msg = match theme::parse_message(json) {
            Ok(m) => m,
            Err(why) => return reject(why),
        };
        match ctx(|c| c.theme_gate.offer(Instant::now(), msg)) {
            Offer::Apply(m) => apply_look(theme::look_for(&m)),
            Offer::Wait(d) => {
                SetTimer(HWND_MAIN.get(), TIMER_THEME, d.as_millis().clamp(10, 1000) as u32, None);
            }
        }
    }
}

/// The kept theme message, when the interval has passed (timer); re-arms the timer when it is a little early.
unsafe fn apply_due_theme() {
    unsafe {
        match ctx(|c| c.theme_gate.due(Instant::now())) {
            Some(m) => apply_look(theme::look_for(&m)),
            None if ctx(|c| c.theme_gate.has_pending()) => {
                SetTimer(HWND_MAIN.get(), TIMER_THEME, 20, None);
            }
            None => {}
        }
    }
}

/// Apply a look: DWM attributes of our window and the WebView2 colour scheme. Failures are logged only.
unsafe fn apply_look(look: Look) {
    unsafe {
        // the same look again changes nothing: no DWM call, no WebView2 call, no repaint
        if ctx(|c| *c.ctl.theme_last.lock().unwrap_or_else(|e| e.into_inner()) == Some(look)) {
            return;
        }
        set_background(theme::background_for(&look));
        let dwm = theme::apply_dwm(HWND_MAIN.get(), &look);
        let hr = set_preferred_scheme(look.scheme);
        wlog(&format!("title bar look applied: {dwm}; webview colour scheme {:?} hr=0x{:08X}", look.scheme, hr as u32));
        ctx(|c| {
            *c.ctl.theme_last.lock().unwrap_or_else(|e| e.into_inner()) = Some(look);
            #[cfg(test)]
            {
                let mut h = c.ctl.theme_history.lock().unwrap_or_else(|e| e.into_inner());
                if h.len() < 200 {
                    h.push(look);
                }
            }
            c.ctl.theme_applied.fetch_add(1, Ordering::SeqCst);
        });
    }
}

/// The page background: the window class brush (shown while the page is blank, e.g. between two top-page
/// navigations) and ICoreWebView2Controller2::put_DefaultBackgroundColor (slot 27, opaque). No transparency.
unsafe fn set_background(rgb: theme::Rgb) {
    unsafe {
        let hwnd = HWND_MAIN.get();
        if !hwnd.is_null() {
            let brush = CreateSolidBrush(theme::colorref(rgb));
            if !brush.is_null() {
                // GCLP_HBRBACKGROUND = -10. A 0 result is a failure only when the last error is not 0
                // (0 is also a valid previous value), so the error is cleared first.
                windows_sys::Win32::Foundation::SetLastError(0);
                let prev = SetClassLongPtrW(hwnd, -10, brush as isize);
                let e = GetLastError();
                if prev == 0 && e != 0 {
                    // not installed: the old brush stays in use, the new one is ours to free
                    DeleteObject(brush.cast());
                    wlog(&format!("class background brush not changed (error {e})"));
                } else {
                    let old = BG_BRUSH.replace(brush);
                    if !old.is_null() {
                        DeleteObject(old.cast());
                    }
                }
            }
        }
        let controller = CONTROLLER.get();
        if controller.is_null() {
            return;
        }
        type Put = unsafe extern "system" fn(Ptr, u32) -> HRESULT;
        let Some(c2) = query(controller, &IID_CONTROLLER_2) else {
            wlog("page background: ICoreWebView2Controller2 missing");
            return;
        };
        // COREWEBVIEW2_COLOR { A, R, G, B } by value = one little-endian u32
        let argb = 0xff | (u32::from(rgb.0) << 8) | (u32::from(rgb.1) << 16) | (u32::from(rgb.2) << 24);
        let hr = slot::<Put>(c2, 27)(c2, argb);
        (vt::<Unknown>(c2).release)(c2);
        wlog(&format!("page background set #{:02x}{:02x}{:02x} hr=0x{:08X}", rgb.0, rgb.1, rgb.2, hr as u32));
    }
}

/// ICoreWebView2Profile::put_PreferredColorScheme (slot 9) through ICoreWebView2_13::get_Profile.
unsafe fn set_preferred_scheme(scheme: Scheme) -> HRESULT {
    type GetProfile = unsafe extern "system" fn(Ptr, *mut Ptr) -> HRESULT;
    type Put = unsafe extern "system" fn(Ptr, i32) -> HRESULT;
    unsafe {
        let webview = WEBVIEW.get();
        if webview.is_null() {
            return -1;
        }
        let Some(w13) = query(webview, &IID_WEBVIEW_13) else { return 0x8000_4002u32 as i32 };
        let mut profile: Ptr = null_mut();
        let hr = slot::<GetProfile>(w13, 105)(w13, &mut profile);
        (vt::<Unknown>(w13).release)(w13);
        if hr < 0 || profile.is_null() {
            return hr;
        }
        let hr = slot::<Put>(profile, 9)(profile, scheme.raw());
        (vt::<Unknown>(profile).release)(profile);
        hr
    }
}

/// ICoreWebView2Settings (slots: put/get AreDevToolsEnabled 12/11, put/get AreDefaultContextMenusEnabled
/// 14/13): both off, then read back. `Err` names the step that failed.
unsafe fn apply_webview_settings(webview: Ptr) -> Result<SettingsReadback, (&'static str, HRESULT)> {
    type GetSettings = unsafe extern "system" fn(Ptr, *mut Ptr) -> HRESULT;
    type Put = unsafe extern "system" fn(Ptr, i32) -> HRESULT;
    type Get = unsafe extern "system" fn(Ptr, *mut i32) -> HRESULT;
    unsafe {
        let mut s: Ptr = null_mut();
        let hr = slot::<GetSettings>(webview, 3)(webview, &mut s);
        if hr < 0 || s.is_null() {
            return Err(("get_Settings", if hr < 0 { hr } else { -1 }));
        }
        let steps: [(&str, usize, &str, usize); 2] =
            [("put_AreDevToolsEnabled", 12, "get_AreDevToolsEnabled", 11), ("put_AreDefaultContextMenusEnabled", 14, "get_AreDefaultContextMenusEnabled", 13)];
        let mut now = [1i32; 2];
        let mut failure = None;
        for (i, (put_name, put, get_name, get)) in steps.into_iter().enumerate() {
            let hr = slot::<Put>(s, put)(s, 0);
            if hr < 0 {
                failure = Some((put_name, hr));
                break;
            }
            let hr = slot::<Get>(s, get)(s, &mut now[i]);
            if hr < 0 {
                failure = Some((get_name, hr));
                break;
            }
        }
        (vt::<Unknown>(s).release)(s);
        match failure {
            Some(f) => Err(f),
            None => Ok(SettingsReadback { dev_tools_enabled: now[0] != 0, default_context_menus_enabled: now[1] != 0 }),
        }
    }
}

/// The IDE page navigated or changed its URL: remember which folder it has open (checked, relative path
/// only, see `lastfolder`).
unsafe fn note_source() {
    unsafe {
        let src = top_document_url();
        let (letter, origin_ok) = ctx(|c| (c.folder_letter, src.starts_with(&c.ide_origin)));
        if !origin_ok {
            return;
        }
        let target = match lastfolder::observe_url(&src, letter) {
            Seen::Open(t) => t,
            Seen::Nothing => Target { kind: lastfolder::Kind::Folder, rel: String::new() },
            Seen::Invalid => {
                wlog("open folder: the page URL names a path that is not acceptable (ignored)");
                return;
            }
        };
        let (changed, cb) = ctx(|c| {
            let mut last = c.ctl.open_target.lock().unwrap_or_else(|e| e.into_inner());
            let changed = last.as_ref() != Some(&target);
            if changed {
                *last = Some(target.clone());
            }
            (changed, c.on_folder.clone())
        });
        if changed {
            wlog("open folder changed (stored relative to the workspace root, path not logged)");
            let now = Instant::now();
            match ctx(|c| c.folder_gate.offer(now, target.clone())) {
                Some(t) => {
                    if let Some(cb) = cb {
                        cb(&t);
                    }
                }
                // too soon after the last write: the newest value is written when the interval is over
                None => {
                    let ms = ctx(|c| c.folder_gate.wait_ms(now)).unwrap_or(FOLDER_WRITE_MIN.as_millis() as u32);
                    SetTimer(HWND_MAIN.get(), TIMER_FOLDER, ms.max(10), None);
                }
            }
        }
    }
}

/// Write the pending folder (if any) now: the coalescing timer fired, or the window closes.
unsafe fn flush_folder(only_if_due: bool) {
    let (t, cb) = ctx(|c| {
        let now = Instant::now();
        let t = if only_if_due { c.folder_gate.due(now) } else { c.folder_gate.flush(now) };
        (t, c.on_folder.clone())
    });
    if let (Some(t), Some(cb)) = (t, cb) {
        cb(&t);
    }
}

/// Coalesces the writes of the remembered folder: the first change is written at once, later ones at most
/// once per `FOLDER_WRITE_MIN`, and the newest value is never lost (timer, and a final flush at close).
#[derive(Default)]
struct FolderGate {
    last_write: Option<Instant>,
    pending: Option<Target>,
}

impl FolderGate {
    /// A new value: `Some` = write it now, `None` = kept as pending.
    fn offer(&mut self, now: Instant, t: Target) -> Option<Target> {
        if self.last_write.is_none_or(|w| now.saturating_duration_since(w) >= FOLDER_WRITE_MIN) {
            self.last_write = Some(now);
            self.pending = None;
            Some(t)
        } else {
            self.pending = Some(t);
            None
        }
    }

    /// Milliseconds until a pending value may be written (`None` = nothing pending).
    fn wait_ms(&self, now: Instant) -> Option<u32> {
        self.pending.as_ref()?;
        let at = self.last_write? + FOLDER_WRITE_MIN;
        Some(at.saturating_duration_since(now).as_millis() as u32)
    }

    /// The pending value when the interval is over.
    fn due(&mut self, now: Instant) -> Option<Target> {
        if self.wait_ms(now)? == 0 {
            self.flush(now)
        } else {
            None
        }
    }

    /// The pending value regardless of the interval (the window closes).
    fn flush(&mut self, now: Instant) -> Option<Target> {
        let t = self.pending.take()?;
        self.last_write = Some(now);
        Some(t)
    }
}

unsafe fn on_source_changed(_sender: usize, _args: Ptr) {
    unsafe { note_source() }
}

/// Samples the right mouse button (the physical button that is mapped to the logical right button) and
/// records the moment and the cursor position of its RELEASE. A release is a button that was down at the
/// previous sample and is up now, or one that `GetAsyncKeyState` reports as "pressed since the last call"
/// while it is up (a click shorter than the sampling interval). Returns whether it is down right now.
unsafe fn sample_right_button(now: Instant) -> bool {
    unsafe {
        let vk = if GetSystemMetrics(SM_SWAPBUTTON) != 0 { VK_LBUTTON } else { VK_RBUTTON };
        let s = GetAsyncKeyState(vk as i32);
        let down = s < 0;
        let (was_down, prev) = ctx(|c| (std::mem::replace(&mut c.right_down, down), c.last_sample.replace(now)));
        if let Some(at) = release_stamp(was_down, down, (s & 1) != 0, prev, now) {
            let mut pt = POINT { x: 0, y: 0 };
            if GetCursorPos(&mut pt) != 0 {
                ctx(|c| c.right_release = Some((at, pt)));
            }
        }
        down
    }
}

/// Whether the screen point is inside the client area of our window and our window is the one under it.
#[cfg(not(test))]
unsafe fn point_in_our_client(hwnd: HWND, screen: POINT) -> bool {
    unsafe {
        if GetAncestor(WindowFromPoint(screen), GA_ROOT) != hwnd {
            return false;
        }
        let mut pt = screen;
        let mut r: RECT = zeroed();
        ScreenToClient(hwnd, &mut pt) != 0
            && GetClientRect(hwnd, &mut r) != 0
            && pt.x >= r.left
            && pt.x < r.right
            && pt.y >= r.top
            && pt.y < r.bottom
    }
}

/// F3: user intent measured by the host. The page can post a message, but only a real right click that the
/// host sees (button released within the last 300 ms, the release position and the cursor inside our client
/// area, our window in the foreground and under the cursor) lets the clipboard be read.
#[cfg(not(test))]
unsafe fn check_intent() -> Result<(), &'static str> {
    unsafe {
        let now = Instant::now();
        let down = sample_right_button(now);
        let hwnd = HWND_MAIN.get();
        let mut pt = POINT { x: 0, y: 0 };
        let inside = GetCursorPos(&mut pt) != 0 && point_in_our_client(hwnd, pt);
        let release = ctx(|c| c.right_release);
        let intent = clipboard::Intent {
            release_ago: release.map(|(t, _)| now.saturating_duration_since(t)),
            release_inside: release.is_some_and(|(_, p)| point_in_our_client(hwnd, p)),
            right_down_now: down,
            cursor_inside: inside,
            foreground: GetForegroundWindow() == hwnd,
        };
        match clipboard::intent_refusal(&intent) {
            None => Ok(()),
            Some(why) => Err(why),
        }
    }
}

/// Tests run in the background without a real mouse: the verdict is simulated (`WindowControl::test_intent`).
#[cfg(test)]
unsafe fn check_intent() -> Result<(), &'static str> {
    if ctx(|c| c.ctl.test_intent.load(Ordering::SeqCst)) { Ok(()) } else { Err("simulated: no verified right click") }
}
/// `https://*.vscode-cdn.net/*` for every resource context and request source (documents, workers).
unsafe fn add_cdn_filter(webview: Ptr) -> Result<(), HRESULT> {
    type AddFilter = unsafe extern "system" fn(Ptr, PCWSTR, i32) -> HRESULT;
    type AddFilterKinds = unsafe extern "system" fn(Ptr, PCWSTR, i32, u32) -> HRESULT;
    unsafe {
        let filter = to_wide(CDN_FILTER);
        let (hr, via) = match query(webview, &IID_WEBVIEW_22) {
            Some(w22) => {
                let hr = slot::<AddFilterKinds>(w22, 123)(w22, filter.as_ptr(), 0, 0xffff_ffff);
                (vt::<Unknown>(w22).release)(w22);
                (hr, "ICoreWebView2_22 (ALL contexts, ALL request sources)")
            }
            None => (slot::<AddFilter>(webview, 57)(webview, filter.as_ptr(), 0), "ICoreWebView2 (ALL contexts)"),
        };
        wlog(&format!("webview host filter {CDN_FILTER} via {via} hr=0x{:08X}", hr as u32));
        if hr < 0 { Err(hr) } else { Ok(()) }
    }
}

unsafe fn on_navigation_completed(_sender: usize, args: Ptr) {
    unsafe {
        let a: &NavArgsVtbl = vt(args);
        let (mut ok, mut status) = (0, 0);
        (a.get_is_success)(args, &mut ok);
        (a.get_web_error)(args, &mut status);
        let webview = WEBVIEW.get();
        let src = take_string(webview, vt::<WebViewVtbl>(webview).get_source);
        let (own, ide) = ctx(|c| (src.starts_with(&c.ide_origin), c.ide_port));
        let what = if own { format!("127.0.0.1:{ide}") } else { log_host(&src) };
        wlog(&format!("navigation completed: host={what} success={} web_error_status={status} at={}", ok != 0, diag_stamp()));
        if own {
            note_source();
            if ok != 0 {
                if let Some(js) = ctx(|c| c.probe.take()) {
                    let hr = (vt::<WebViewVtbl>(webview).execute_script)(webview, to_wide(&js).as_ptr(), null_mut());
                    wlog(&format!("probe script started hr=0x{:08X}", hr as u32));
                }
            }
            let ctl = ctx(|c| {
                if ok != 0 {
                    c.ctl.ready.store(true, Ordering::SeqCst);
                } else {
                    c.ctl.nav_failed.store(true, Ordering::SeqCst);
                }
                c.ctl.clone()
            });
            if ok != 0 {
                ctl.fire_ready(); // M016: the page line (first load only)
            }
            if ok != 0 {
                // a banner that arrived before the page was ready goes out now
                PostMessageW(HWND_MAIN.get(), WM_APP_BANNER, 0, 0);
            }
        }
    }
}

unsafe fn on_navigation_starting(_sender: usize, args: Ptr) {
    unsafe {
        let a: &NavStartArgsVtbl = vt(args);
        let url = take_string(args, a.get_uri);
        if ctx(|c| nav_allowed(&url, c.ide_port)) {
            // diagnostics (finding 10): every top-page navigation, host class only, with a time stamp
            wlog(&format!("navigation starting (top page): host={} at={}", log_host(&url), diag_stamp()));
            return;
        }
        let hr = (a.put_cancel)(args, 1);
        wlog(&format!("navigation CANCELLED host={} put_Cancel hr=0x{:08X}", log_host(&url), hr as u32));
    }
}

/// Diagnostics: milliseconds since the first call plus the local time, for the flash analysis in `ide-net.log`.
fn diag_stamp() -> String {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = *START.get_or_init(Instant::now);
    format!("{} +{}ms", crate::netutil::local_stamp(), start.elapsed().as_millis())
}

/// Diagnostics: a frame (iframe webview) navigates. Counted; the first 10 and every 25th are logged (host class
/// only, never a path or content). Frame navigations are never cancelled here.
unsafe fn on_frame_navigation_starting(_sender: usize, args: Ptr) {
    unsafe {
        let a: &NavStartArgsVtbl = vt(args);
        let url = take_string(args, a.get_uri);
        let n = FRAME_NAVS.get() + 1;
        FRAME_NAVS.set(n);
        if n <= 10 || n.is_multiple_of(25) {
            wlog(&format!("frame navigation #{n}: host={} at={}", log_host(&url), diag_stamp()));
        }
    }
}

/// Diagnostics: a browser, render, GPU or utility process of the WebView2 failed (a crash or a reset repaints
/// the whole window). Kind = COREWEBVIEW2_PROCESS_FAILED_KIND.
unsafe fn on_process_failed(_sender: usize, args: Ptr) {
    unsafe {
        let mut kind = -1i32;
        let hr = slot::<unsafe extern "system" fn(Ptr, *mut i32) -> HRESULT>(args, 3)(args, &mut kind);
        wlog(&format!("PROCESS FAILED kind={kind} hr=0x{:08X} at={}", hr as u32, diag_stamp()));
    }
}

/// A new window is never created. An https:// request goes through the H22 rule; the dialog is shown
/// from the window procedure (not inside this event), one at a time, bursts dropped.
unsafe fn on_new_window(_sender: usize, args: Ptr) {
    unsafe {
        let a: &NewWindowArgsVtbl = vt(args);
        (a.put_handled)(args, 1);
        let url = take_string(args, a.get_uri);
        let host = log_host(&url);
        match validate_external_url(&url) {
            Err(why) => wlog(&format!("new window refused host={host} ({why})")),
            Ok(link) => {
                let ctl = ctx(|c| c.ctl.clone());
                if let Err(why) = ctl.submit_link(link, LinkSource::Page) {
                    wlog(&format!("new window dropped host={host} ({why})"));
                }
            }
        }
    }
}

/// H22: confirmation dialog with the host name, then ShellExecuteW with the validated URL (no shell).
unsafe fn ask_and_open(hwnd: HWND) {
    let ctl = ctx(|c| c.ctl.clone());
    let auto = auto_answer();
    let line = answer_and_open(&ctl, auto, |link, source| {
        // OK / Cancel with Cancel as the default button: Enter never confirms
        unsafe {
            MessageBoxW(
                hwnd,
                to_wide(&confirm_text_for(source, &link.host, link.port)).as_ptr(),
                to_wide(WINDOW_TITLE).as_ptr(),
                MB_OKCANCEL | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND,
            ) == IDOK
        }
    });
    if let Some(line) = line {
        wlog(&line);
    }
}

/// Take the queued request, get the answer (`auto`, else `ask`), open the validated URL on yes, release
/// the gate (a decline of a program request counts toward the backoff). Returns the log line.
fn answer_and_open(
    ctl: &WindowControl,
    auto: Option<bool>,
    ask: impl FnOnce(&ExternalLink, LinkSource) -> bool,
) -> Option<String> {
    let Some((link, source)) = ctl.gate.take_pending() else {
        ctl.gate.abandon(Instant::now());
        return None;
    };
    let yes = auto.unwrap_or_else(|| ask(&link, source));
    let mut opened = String::new();
    if yes {
        opened = format!(", ShellExecuteW result {}", if open_in_browser(ctl, &link.url) { "ok" } else { "failed" });
    }
    ctl.gate.finish(Instant::now(), source, yes);
    Some(format!("external link host={} answer={}{opened}", link.host, if yes { "yes" } else { "no" }))
}
/// ShellExecuteW with the validated URL (never a shell). Tests record the URL instead and never call it.
#[cfg_attr(not(test), allow(unused_variables))]
fn open_in_browser(ctl: &WindowControl, url: &str) -> bool {
    #[cfg(test)]
    {
        ctl.opened.lock().unwrap_or_else(|e| e.into_inner()).push(url.to_string());
        true
    }
    #[cfg(not(test))]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        let r = unsafe {
            ShellExecuteW(null_mut(), to_wide("open").as_ptr(), to_wide(url).as_ptr(), null(), null(), SW_SHOWNORMAL)
        } as usize;
        r > 32
    }
}

// ------------------------------------------------------------------ host-mediated right-click paste

/// WM_APP_PASTE: first ask the page whether the focused element is the terminal input (no clipboard
/// access yet), then paste_if_terminal reads the clipboard.
unsafe fn host_paste() {
    unsafe {
        let webview = WEBVIEW.get();
        if webview.is_null() || !ctx(|c| c.ctl.ready.load(Ordering::SeqCst)) {
            return;
        }
        let js = "(function(){var a=document.activeElement;return !!(a&&a.classList&&a.classList.contains('xterm-helper-textarea'));})()";
        let done = handler(IID_EXECUTE_DONE, on_terminal_focus_checked);
        let hr = (vt::<WebViewVtbl>(webview).execute_script)(webview, to_wide(js).as_ptr(), done);
        h_release(done);
        if hr < 0 {
            wlog(&format!("host paste: focus check failed hr=0x{:08X}", hr as u32));
        }
    }
}

unsafe fn on_terminal_focus_checked(hr: usize, result: Ptr) {
    unsafe {
        // `result` is the JSON text of the script result, NUL-terminated: read its real length
        let terminal = hr as u32 as i32 >= 0 && !result.is_null() && {
            let p = result as *const u16;
            let len = (0..64).take_while(|&i| *p.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len)) == "true"
        };
        if !terminal {
            return; // the user clicked elsewhere: the clipboard is not read
        }
        let webview = WEBVIEW.get();
        if webview.is_null() {
            return;
        }
        // the script round trip is short, but the intent is verified again right before the read
        if let Err(why) = check_intent() {
            wlog(&format!("host paste: refused before the read ({why})"));
            return;
        }
        match clipboard::read_text(HWND_MAIN.get()) {
            Ok(Some(t)) if !t.is_empty() => {
                let js = to_wide(&clipboard::paste_script(&t));
                let hr = (vt::<WebViewVtbl>(webview).execute_script)(webview, js.as_ptr(), null_mut());
                wlog(&format!("host paste: {} bytes delivered to the terminal (content not logged) hr=0x{:08X}", t.len(), hr as u32));
            }
            Ok(_) => wlog("host paste: no text on the clipboard"),
            Err(clipboard::PasteRefusal::TooLarge(n)) => {
                wlog(&format!("host paste: refused, clipboard text is {n} bytes (limit {})", clipboard::MAX_PASTE_BYTES));
                if auto_answer().is_none() {
                    MessageBoxW(
                        HWND_MAIN.get(),
                        to_wide("The clipboard text is larger than 1 MB, so it was not pasted.").as_ptr(),
                        to_wide(WINDOW_TITLE).as_ptr(),
                        MB_OK | MB_ICONINFORMATION,
                    );
                }
            }
            Err(clipboard::PasteRefusal::Busy) => wlog("host paste: the clipboard is busy, nothing pasted"),
        }
    }
}

/// ICoreWebView2_3::SetVirtualHostNameToFolderMapping (slot 71; access kind MAP_ACCESS_KIND) on the main webview.
unsafe fn map_host(host: &str, root: &Path) -> HRESULT {
    type SetMap = unsafe extern "system" fn(Ptr, PCWSTR, PCWSTR, i32) -> HRESULT;
    unsafe {
        let webview = WEBVIEW.get();
        if webview.is_null() {
            return -1;
        }
        let Some(w3) = query(webview, &IID_WEBVIEW_3) else { return 0x8000_4002u32 as i32 };
        let root = crate::strip_verbatim_prefix(root);
        let hr = slot::<SetMap>(w3, 71)(w3, to_wide(host).as_ptr(), to_wide(&root.to_string_lossy()).as_ptr(), MAP_ACCESS_KIND);
        (vt::<Unknown>(w3).release)(w3);
        hr
    }
}

/// One request for a webview host: the pinned files for an exact GET/HEAD, a synthetic 404 for everything
/// else. Nothing is forwarded. The first request of a host (a document) also maps that exact host.
unsafe fn on_web_resource(_sender: usize, args: Ptr) {
    unsafe {
        let a: &WebResArgsVtbl = vt(args);
        let (mut url, mut method) = (String::new(), String::new());
        let mut req: Ptr = null_mut();
        if (a.get_request)(args, &mut req) >= 0 && !req.is_null() {
            let r: &WebResReqVtbl = vt(req);
            url = take_string(req, r.get_uri);
            method = take_string(req, r.get_method);
            (r.base.release)(req);
        }
        // request source kind: DOCUMENT 1, SHARED_WORKER 2, SERVICE_WORKER 4, DEDICATED_WORKER 8
        let kind = match query(args, &IID_WEB_RESOURCE_ARGS2) {
            Some(a2) => {
                let mut k = 0xffff_ffffu32;
                if slot::<unsafe extern "system" fn(Ptr, *mut u32) -> HRESULT>(a2, 8)(a2, &mut k) < 0 {
                    k = 0xffff_ffff;
                }
                (vt::<Unknown>(a2).release)(a2);
                k
            }
            None => 0xffff_ffff,
        };
        let worker_only = kind != 0 && kind & 1 == 0 && kind != 0xffff_ffff;
        if let Some(host) = cdn_host(&url) {
            let (known, count, root) = ctx(|c| (c.mapped.contains_key(host), c.mapped.len(), c.files.root.clone()));
            if !known && !worker_only && count < MAX_MAPPED_HOSTS {
                let hr = map_host(host, &root);
                if hr >= 0 {
                    let n = ctx(|c| {
                        let n = c.mapped.len() + 1;
                        c.mapped.insert(host.to_string(), n);
                        c.ctl.mapped_hosts.store(c.mapped.len(), Ordering::SeqCst);
                        n
                    });
                    wlog(&format!("webview host mapped (DENY_CORS) host#{n} kind=0x{kind:x}"));
                } else {
                    wlog(&format!("webview host mapping FAILED hr=0x{:08X}", hr as u32));
                }
            } else if !known && count >= MAX_MAPPED_HOSTS {
                wlog("webview host mapping limit reached, answering 404");
            }
        }
        let route = ctx(|c| cdn_route(&method, &url, &c.files.prefix));
        let (status, reason, headers, body): (i32, &str, String, Vec<u8>) = match route {
            Some(i) => (
                200,
                "OK",
                format!("Content-Type: {}\r\nCache-Control: no-store", CDN_CONTENT_TYPES[i]),
                if method == "HEAD" { Vec::new() } else { ctx(|c| c.files.bodies[i].clone()) },
            ),
            None => (404, "Not Found", "Content-Type: text/plain\r\nCache-Control: no-store".to_string(), b"Not found".to_vec()),
        };
        let env = ENV.get();
        let mut done = false;
        if !env.is_null() {
            let stream = SHCreateMemStream(if body.is_empty() { null() } else { body.as_ptr() }, body.len() as u32);
            if !stream.is_null() {
                let mut resp: Ptr = null_mut();
                let hr = (vt::<EnvironmentVtbl>(env).create_response)(
                    env,
                    stream,
                    status,
                    to_wide(reason).as_ptr(),
                    to_wide(&headers).as_ptr(),
                    &mut resp,
                );
                (vt::<Unknown>(stream).release)(stream);
                if hr >= 0 && !resp.is_null() {
                    done = (a.put_response)(args, resp) >= 0;
                    (vt::<Unknown>(resp).release)(resp);
                }
            }
        }
        ctx(|c| c.ctl.cdn_requests.fetch_add(1, Ordering::SeqCst));
        let class = if status == 200 { "pinned file" } else { "other (404)" };
        let hn = ctx(|c| cdn_host(&url).and_then(|h| c.mapped.get(h).copied()).unwrap_or(0));
        wlog(&format!("webview host#{hn} {method} {class} kind=0x{kind:x} answered={}", if done { status } else { 0 }));
    }
}

// ------------------------------------------------------------------ window

unsafe fn fit() {
    unsafe {
        let controller = CONTROLLER.get();
        if !controller.is_null() {
            let n = FITS.get() + 1;
            FITS.set(n);
            if n <= 5 || n.is_multiple_of(50) {
                wlog(&format!("window resize/fit #{n} at={}", diag_stamp()));
            }
            let mut r: RECT = zeroed();
            GetClientRect(HWND_MAIN.get(), &mut r);
            (vt::<ControllerVtbl>(controller).put_bounds)(controller, r);
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        let controller = CONTROLLER.get();
        match msg {
            WM_SIZE => fit(),
            WM_MOVE if !controller.is_null() => {
                (vt::<ControllerVtbl>(controller).parent_moved)(controller);
            }
            WM_SETFOCUS if !controller.is_null() => {
                (vt::<ControllerVtbl>(controller).move_focus)(controller, 0);
            }
            WM_APP_LINK => {
                ask_and_open(hwnd);
                return 0;
            }
            WM_APP_PASTE => {
                host_paste();
                return 0;
            }
            WM_APP_BANNER => {
                deliver_banner();
                return 0;
            }
            WM_TIMER if wp == TIMER_THEME => {
                KillTimer(hwnd, TIMER_THEME);
                apply_due_theme();
                return 0;
            }
            WM_TIMER if wp == TIMER_FOLDER => {
                KillTimer(hwnd, TIMER_FOLDER);
                flush_folder(true);
                // a value that arrived meanwhile and is still too early waits for another round
                if let Some(ms) = ctx(|c| c.folder_gate.wait_ms(Instant::now())) {
                    SetTimer(hwnd, TIMER_FOLDER, ms.max(10), None);
                }
                return 0;
            }
            WM_TIMER if wp == TIMER_TITLE => {
                KillTimer(hwnd, TIMER_TITLE);
                #[cfg(test)]
                {
                    *TITLE_BEFORE_SWITCH.lock().unwrap() = Some(window_text(hwnd));
                }
                SetWindowTextW(hwnd, to_wide(&window_title(WINDOW_TITLE, ctx(|c| c.diagnose))).as_ptr());
                return 0;
            }
            // F3: sample the right mouse button every ~15 ms so a quick right click is seen
            WM_TIMER if wp == TIMER_INPUT => {
                let down = sample_right_button(Instant::now());
                let want = sample_interval_ms(down);
                if ctx(|c| std::mem::replace(&mut c.sample_ms, want)) != want {
                    SetTimer(hwnd, TIMER_INPUT, want, None);
                }
                return 0;
            }
            #[cfg(test)]
            WM_APP_TEST_SCRIPT => {
                let webview = WEBVIEW.get();
                let scripts: Vec<String> = ctx(|c| std::mem::take(&mut *c.ctl.test_scripts.lock().unwrap()));
                for js in scripts {
                    if !webview.is_null() {
                        (vt::<WebViewVtbl>(webview).execute_script)(webview, to_wide(&js).as_ptr(), null_mut());
                    }
                }
                return 0;
            }
            // never blocks the shutdown
            WM_QUERYENDSESSION => return 1,
            WM_ENDSESSION => {
                if wp != 0 {
                    KillTimer(hwnd, TIMER_FOLDER);
                    let cb = ctx(|c| c.on_end_session.clone());
                    end_session_steps(|| flush_folder(false), cb);
                    wlog("end of session: folder flushed, session signalled");
                }
                return 0;
            }
            WM_DESTROY => {
                KillTimer(hwnd, TIMER_FOLDER);
                flush_folder(false); // the final value is always written
                KillTimer(hwnd, TIMER_THEME);
                KillTimer(hwnd, TIMER_TITLE);
                KillTimer(hwnd, TIMER_INPUT);
                let webview = WEBVIEW.replace(null_mut());
                if !webview.is_null() {
                    (vt::<Unknown>(webview).release)(webview);
                }
                let controller = CONTROLLER.replace(null_mut());
                if !controller.is_null() {
                    let c: &ControllerVtbl = vt(controller);
                    (c.close)(controller);
                    (c.base.release)(controller);
                }
                ctx(|c| c.ctl.hwnd.store(0, Ordering::SeqCst));
                wlog("window destroyed");
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

/// Icon resource 1 of this exe (present in the stamped code-sbx.exe), else `icon.ico` from disk.
unsafe fn load_icon(ico: Option<&Path>, cx: i32, cy: i32) -> HICON {
    unsafe {
        let h = LoadImageW(GetModuleHandleW(null()), 1 as PCWSTR, IMAGE_ICON, cx, cy, 0);
        if !h.is_null() {
            return h;
        }
        match ico {
            Some(p) if p.is_file() => LoadImageW(null_mut(), to_wide(&p.to_string_lossy()).as_ptr(), IMAGE_ICON, cx, cy, LR_LOADFROMFILE),
            _ => null_mut(),
        }
    }
}

type CreateEnvironment = unsafe extern "system" fn(PCWSTR, PCWSTR, Ptr, Ptr) -> HRESULT;
type RuntimeVersion = unsafe extern "system" fn(PCWSTR, *mut PWSTR) -> HRESULT;

unsafe fn run(opts: &WindowOptions, args: &[String], loader: &Path, udf: &Path, files: CdnFiles) -> Result<(), String> {
    unsafe {
        // identity of the process (taskbar grouping, jump list) before any window exists
        let hr = match effective_aumid() {
            Some(id) => SetCurrentProcessExplicitAppUserModelID(to_wide(&id).as_ptr()),
            None => 0,
        };
        if hr < 0 {
            return Err(format!("SetCurrentProcessExplicitAppUserModelID failed (hr=0x{:08X})", hr as u32));
        }
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
        let r = run_ui(opts, args, loader, udf, files);
        CoUninitialize();
        r
    }
}

unsafe fn run_ui(opts: &WindowOptions, args: &[String], loader: &Path, udf: &Path, files: CdnFiles) -> Result<(), String> {
    unsafe {
        let loader_w = to_wide(&crate::strip_verbatim_prefix(loader).to_string_lossy());
        let dll = LoadLibraryExW(loader_w.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if dll.is_null() {
            return Err(format!("cannot load WebView2Loader.dll (error {})", GetLastError()));
        }
        let (Some(create), Some(version)) = (
            GetProcAddress(dll, c"CreateCoreWebView2EnvironmentWithOptions".as_ptr().cast()),
            GetProcAddress(dll, c"GetAvailableCoreWebView2BrowserVersionString".as_ptr().cast()),
        ) else {
            return Err("WebView2Loader.dll exports not found".into());
        };
        let create: CreateEnvironment = transmute(create);
        let version: RuntimeVersion = transmute(version);
        let mut v: PWSTR = null_mut();
        let hr = version(null(), &mut v);
        if hr < 0 || v.is_null() {
            return Err(format!(
                "The Microsoft Edge WebView2 Runtime is not installed (hr=0x{:08X}). Install it from Microsoft, then start code-sbx again. \
                 (The Edge --app fallback of H15 is not built yet.)",
                hr as u32
            ));
        }
        CoTaskMemFree(v as _);

        CTX.with(|c| {
            *c.borrow_mut() = Some(Ctx {
                ide_port: opts.ide_port,
                ide_origin: ide_origin(opts.ide_port),
                url: opts.url.clone(),
                log: opts.log.clone(),
                ctl: opts.control.clone(),
                files,
                mapped: HashMap::new(),
                last_paste: None,
                right_down: false,
                right_release: None,
                last_sample: None,
                sample_ms: SAMPLE_IDLE_MS,
                #[cfg(test)]
                auto_answer: opts.auto_answer,
                proxy_origin: format!("http://127.0.0.1:{}", opts.proxy_port),
                proxy_password: opts.proxy_password.clone(),
                auth_answers: 0,
                browser_args: args.to_vec(),
                probe: opts.probe_script.clone(),
                frame_probe: opts.frame_probe.clone(),
                title_bar: opts.title_bar,
                diagnose: opts.diagnose,
                theme_gate: ThemeGate::default(),
                folder_letter: opts.folder_letter,
                on_folder: opts.on_folder.clone(),
                on_end_session: opts.on_end_session.clone(),
                folder_gate: FolderGate::default(),
            })
        });
        wlog(&format!("starting; browser arguments: {}", args.join(" ")));

        let class = to_wide("CodeSbxWindow");
        let big = load_icon(opts.icon.as_deref(), GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON));
        let small = load_icon(opts.icon.as_deref(), GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON));
        let mut wc: WNDCLASSEXW = zeroed();
        wc.cbSize = size_of::<WNDCLASSEXW>() as u32;
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = GetModuleHandleW(null());
        wc.hIcon = big;
        wc.hIconSm = small;
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        let first_bg = CreateSolidBrush(theme::colorref(theme::initial_background(opts.title_bar)));
        BG_BRUSH.set(first_bg);
        wc.hbrBackground = first_bg;
        wc.lpszClassName = class.as_ptr();
        RegisterClassExW(&wc);
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            to_wide(&window_title(TITLE_INITIAL, opts.diagnose)).as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1400,
            900,
            null_mut(),
            null_mut(),
            wc.hInstance,
            null(),
        );
        if hwnd.is_null() {
            let e = GetLastError();
            UnregisterClassW(class.as_ptr(), wc.hInstance);
            return Err(format!("CreateWindowExW failed (error {e})"));
        }
        HWND_MAIN.set(hwnd);
        window_age_ms();
        opts.control.hwnd.store(hwnd as isize, Ordering::SeqCst);
        if opts.control.is_closing() {
            // a close (or a failed part) was requested before the window existed
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        set_window_icons(hwnd, opts.icon.as_deref());
        let hr = set_window_aumid(hwnd);
        if hr < 0 {
            wlog(&format!("window AppUserModelID property failed hr=0x{:08X}", hr as u32));
        }
        // a fixed title bar mode is applied before the window is shown (no flash of the default colours)
        if let Some(look) = theme::fixed_look(opts.title_bar) {
            wlog(&format!("title bar {} before show: {}", opts.title_bar.as_str(), theme::apply_dwm(hwnd, &look)));
        }
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        opts.control.fire_shown(); // M016: the timing line
        crate::startscreen::close(); // M015: the IDE window is shown
        SetTimer(hwnd, TIMER_TITLE, TITLE_SWITCH_MS, None);
        SetTimer(hwnd, TIMER_INPUT, SAMPLE_IDLE_MS, None);

        // the arguments reach the browser process through the environment variable of this process
        std::env::set_var(ENV_ARGS_VAR, args.join(" "));
        let done = handler(IID_ENV_DONE, on_environment);
        let hr = create(null(), to_wide(&udf.to_string_lossy()).as_ptr(), null_mut(), done);
        h_release(done);
        wlog(&format!("CreateCoreWebView2EnvironmentWithOptions hr=0x{:08X}", hr as u32));
        if hr < 0 {
            std::env::remove_var(ENV_ARGS_VAR);
            DestroyWindow(hwnd);
            pump_for(Duration::from_millis(200));
            UnregisterClassW(class.as_ptr(), wc.hInstance);
            CTX.with(|c| c.borrow_mut().take());
            return Err(format!("CreateCoreWebView2EnvironmentWithOptions failed (hr=0x{:08X})", hr as u32));
        }
        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        // let the browser process finish closing, then drop the environment
        pump_for(Duration::from_millis(1500));
        let env = ENV.replace(null_mut());
        if !env.is_null() {
            (vt::<Unknown>(env).release)(env);
        }
        pump_for(Duration::from_millis(500));
        UnregisterClassW(class.as_ptr(), wc.hInstance);
        CTX.with(|c| c.borrow_mut().take());
        Ok(())
    }
}

/// Dispatch pending window messages for `d` (no new message ever blocks).
unsafe fn pump_for(d: Duration) {
    unsafe {
        let end = Instant::now() + d;
        let mut msg: MSG = zeroed();
        while Instant::now() < end {
            while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;

    #[test]
    fn sampler_is_fast_only_while_the_button_is_down() {
        assert_eq!(sample_interval_ms(true), 15);
        assert_eq!(sample_interval_ms(false), SAMPLE_IDLE_MS);
        const _: () = assert!(SAMPLE_IDLE_MS > SAMPLE_ACTIVE_MS);
        // idle interval plus a request in flight stays well inside the 300 ms intent window
        assert!(Duration::from_millis(u64::from(SAMPLE_IDLE_MS) * 2) <= clipboard::INTENT_WINDOW);
    }

    #[test]
    fn release_stamp_is_never_later_than_the_real_release() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_millis(150);
        assert_eq!(release_stamp(false, true, true, Some(t0), t1), None, "still down");
        assert_eq!(release_stamp(false, false, false, Some(t0), t1), None, "nothing happened");
        assert_eq!(release_stamp(true, false, false, Some(t0), t1), Some(t1), "seen going up");
        assert_eq!(release_stamp(false, false, true, Some(t0), t1), Some(t0), "short click between samples");
        assert_eq!(release_stamp(false, false, true, None, t1), Some(t1), "first sample");
    }

    #[test]
    fn diagnose_mode_only_adds_a_title_suffix() {
        assert_eq!(window_title(WINDOW_TITLE, false), "code-sbx");
        assert_eq!(window_title(TITLE_INITIAL, true), "code-sbx by Ihsan (diagnose mode)");
        assert_eq!(window_title(WINDOW_TITLE, true), "code-sbx (diagnose mode)");
    }

    #[test]
    fn title_constants_and_timer_ids() {
        assert_eq!(TITLE_INITIAL, "code-sbx by Ihsan");
        assert_eq!(WINDOW_TITLE, "code-sbx");
        assert_eq!(AUMID, "Ihsan.CodeSbx.App");
        let (cmd, icon, name) = relaunch_strings(Path::new(r"\\?\D:\Program Files\code-sbx\code-sbx.exe"));
        assert_eq!(cmd, r#""D:\Program Files\code-sbx\code-sbx.exe""#);
        assert_eq!(icon, r"D:\Program Files\code-sbx\code-sbx.exe,-1");
        assert_eq!(name, "code-sbx");
        let ids = [1usize, TIMER_THEME, TIMER_TITLE, TIMER_FOLDER];
        for (i, a) in ids.iter().enumerate() {
            for b in &ids[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(TIMER_TITLE, 3);
    }

    #[test]
    fn the_remembered_folder_is_written_at_most_every_two_seconds_and_the_last_value_is_never_lost() {
        let t = |s: &str| Target { kind: lastfolder::Kind::Folder, rel: s.to_string() };
        let t0 = Instant::now();
        let ms = |n: u64| t0 + Duration::from_millis(n);
        let mut g = FolderGate::default();
        assert_eq!(FOLDER_WRITE_MIN, Duration::from_secs(2));
        // the first change is written at once
        assert_eq!(g.offer(t0, t("a")), Some(t("a")));
        assert_eq!(g.wait_ms(t0), None, "nothing pending");
        // a burst inside the interval is held; the newest one wins
        assert_eq!(g.offer(ms(100), t("b")), None);
        assert_eq!(g.offer(ms(500), t("c")), None);
        assert_eq!(g.offer(ms(900), t("d")), None);
        assert_eq!(g.wait_ms(ms(900)), Some(1100));
        assert_eq!(g.due(ms(1500)), None, "too early");
        assert_eq!(g.due(ms(2000)), Some(t("d")), "the interval is over: the newest value");
        assert_eq!(g.due(ms(9000)), None, "written once");
        // the interval restarts at that write
        assert_eq!(g.offer(ms(2500), t("e")), None);
        assert_eq!(g.wait_ms(ms(2500)), Some(1500));
        // at close the final value is written regardless of the interval
        assert_eq!(g.flush(ms(2600)), Some(t("e")));
        assert_eq!(g.flush(ms(2700)), None);
        // after a quiet period a change is written at once again
        assert_eq!(g.offer(ms(10_000), t("f")), Some(t("f")));
        // a value offered right after a write that equals nothing pending is still held, then flushed
        assert_eq!(g.offer(ms(10_100), t("g")), None);
        assert_eq!(g.flush(ms(10_200)), Some(t("g")));
    }
    #[test]
    fn end_of_session_flushes_the_folder_then_signals_the_session() {
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let (o1, o2) = (order.clone(), order.clone());
        let signal: Arc<dyn Fn() + Send + Sync> = Arc::new(move || o2.lock().unwrap().push("signal"));
        end_session_steps(move || o1.lock().unwrap().push("flush"), Some(signal));
        assert_eq!(*order.lock().unwrap(), vec!["flush", "signal"]);
        end_session_steps(|| {}, None); // no callback: nothing to do, no panic
    }

    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET, REH_ASSET, WEBVIEW2_ASSET};
    use crate::drive;
    use crate::env_host_tests::project_tmp;
    use crate::relay::Relay;
    use crate::session::{SessionOptions, teardown_problems};
    use crate::tunnel::TunnelConfig;
    use std::net::{SocketAddr, TcpStream};

    struct TmpGuard(PathBuf);
    impl Drop for TmpGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn port_closed(p: u16) -> bool {
        TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], p)), Duration::from_millis(500)).is_err()
    }

    fn open_ports_in_range() -> Vec<u16> {
        (crate::bridge::IDE_PORT_FIRST..=crate::bridge::IDE_PORT_LAST)
            .filter(|p| TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], *p)), Duration::from_millis(150)).is_ok())
            .collect()
    }

    /// (pids of msedgewebview2 processes whose command line holds `udf`, their command lines, listening
    /// ports owned by those pids). Read-only queries through PowerShell (CIM / Get-NetTCPConnection).
    fn our_webview_processes(udf: &Path) -> (Vec<u32>, Vec<String>, Vec<u16>) {
        let script = format!(
            "$u = '{}'.ToLower(); \
             Get-CimInstance Win32_Process -Filter \"Name='msedgewebview2.exe'\" | Where-Object {{ $_.CommandLine -and $_.CommandLine.ToLower().Contains($u) }} | ForEach-Object {{ 'P|' + $_.ProcessId + '|' + $_.CommandLine }}; \
             Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {{ 'L|' + $_.OwningProcess + '|' + $_.LocalPort }}",
            udf.display().to_string().replace('\'', "''")
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .expect("powershell");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let (mut pids, mut cmds, mut listen) = (Vec::new(), Vec::new(), Vec::new());
        let mut all_listen: Vec<(u32, u16)> = Vec::new();
        for l in text.lines() {
            let mut it = l.trim().splitn(3, '|');
            match (it.next(), it.next(), it.next()) {
                (Some("P"), Some(pid), Some(cmd)) => {
                    if let Ok(p) = pid.parse() {
                        pids.push(p);
                        cmds.push(cmd.to_string());
                    }
                }
                (Some("L"), Some(pid), Some(port)) => {
                    if let (Ok(p), Ok(q)) = (pid.parse(), port.parse()) {
                        all_listen.push((p, q));
                    }
                }
                _ => {}
            }
        }
        for (p, q) in all_listen {
            if pids.contains(&p) {
                listen.push(q);
            }
        }
        (pids, cmds, listen)
    }

    /// Whole stack (session, server, relay, bridge, tunnel, window) with the made-up webview-host iframe
    /// probe plus `extra_probe` in the IDE page and `frame_probe` in every frame; `during` runs once the
    /// workbench has loaded; the common teardown checks follow. `manual`: keep the window open until closed.
    fn scenario(
        tag: &str,
        manual: bool,
        extra_probe: &str,
        frame_probe: Option<String>,
        during: impl FnOnce(&Arc<WindowControl>, &Path, u16, &Arc<NetLog>),
    ) {
        scenario_full(tag, manual, extra_probe, frame_probe, |c, u, p, l, _| during(c, u, p, l));
    }

    /// [`scenario`] with the session for tests that trigger something from inside.
    fn scenario_full(
        tag: &str,
        manual: bool,
        extra_probe: &str,
        frame_probe: Option<String>,
        during: impl FnOnce(&Arc<WindowControl>, &Path, u16, &Arc<NetLog>, &Session),
    ) {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let cache = root().join(".tmp").join("m005-cache");
        let (node, lic, reh, wv2) = (
            cache.join(NODE_ASSET.filename),
            cache.join(NODE_LICENSE_ASSET.filename),
            cache.join(REH_ASSET.filename),
            cache.join(WEBVIEW2_ASSET.filename),
        );
        assert!(node.is_file() && lic.is_file() && reh.is_file() && wv2.is_file(), "offline cache incomplete");
        let top = project_tmp(tag);
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        crate::setup::install_reh(&dist, &reh).expect("install reh");
        crate::setup::install_webview2_loader(&dist, &wv2).expect("install webview2 loader");

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        let ports_before = open_ports_in_range();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        let exe = root().join("target").join("debug").join("code-sbx.exe");
        assert!(exe.is_file(), "build the bin first (cargo build): {}", exe.display());
        opts.probe_exe = Some(exe);
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        let mut server = IdeServer::start(&session, &dist).expect("server start");
        let mut relay = Relay::start(&session, &dist).expect("relay start");
        let log = NetLog::new(Some(&top.join("net.log")));
        let token = server.token().to_string();
        let bridge = Bridge::start(&dist.join("data"), server.host_pipe_path().to_string(), token.clone(), log.clone(), Some(session.job.clone()))
            .expect("bridge");
        let ide = bridge.port();
        let mut tunnel =
            Tunnel::start(session.job.clone(), relay.host_pipe_path().to_string(), ide, TunnelConfig::default(), log.clone())
                .expect("tunnel");
        let proxy = tunnel.port();
        println!("ide port {ide}, proxy port {proxy}");

        // the watcher with the badge and banner sink runs in the host-test flow as in a real session (idle CPU is
        // measured with it)
        let control = WindowControl::new();
        let warnings = crate::warn::Warnings::new(Some(control.clone()));
        let offenders = crate::offender::Offenders::new(session.end_repeat_offenders, session.job.clone(), warnings.notice_fn());
        let mut watcher = crate::watcher::start_for_job(
            session.job.clone(),
            &dist.join("data"),
            Some(crate::offender::chain(warnings.sink(), offenders.sink())),
            session.end_repeat_offenders,
        );
        assert!(watcher.is_some(), "watcher must start");
        if let Some(w) = watcher.as_ref() {
            offenders.attach_log(w.log());
        }
        let mut sweeper = crate::desktop_sweeper::start_for_session(
            session.desktop_handle(),
            session.job.clone(),
            &dist.join("data"),
            watcher.as_ref().map(|w| w.log()),
        );
        assert!(sweeper.is_some(), "sweeper must start");
        let mut wopts = ide_window_options(&session, &server, &bridge, &tunnel, &dist, log.clone(), control.clone());
        wopts.auto_answer = Some(false);
        // test probe: an iframe on a made-up webview host, so the host hosting path runs even when no
        // extension webview opens by itself
        let prefix = crate::window_rules::cdn_template_path(
            &std::fs::read_to_string(dist.join("tools").join("reh").join("product.json")).unwrap(),
        )
        .unwrap();
        wopts.probe_script = Some(format!(
            "(function(){{var f=document.createElement('iframe');f.style.display='none';f.src='https://abcdef0123456789abcdef0123456789.vscode-cdn.net{prefix}index.html?id=1&extensionId=x';document.body.appendChild(f);}})();{}",
            extra_probe.replace("__TOKEN__", &token)
        ));
        wopts.frame_probe = frame_probe.map(|f| f.replace("__CDN_PREFIX__", &prefix));
        let udf = dist.join("data").join("webview2");
        let t_window = std::thread::Builder::new().name("code-sbx-window".into()).spawn(move || run_window(wopts)).unwrap();

        // wait until the workbench has loaded (NavigationCompleted success for the bridge origin)
        let until = Instant::now() + Duration::from_secs(120);
        while !control.ready.load(Ordering::SeqCst) {
            assert!(!control.nav_failed.load(Ordering::SeqCst), "the bridge page failed to load: {:?}", log.recent());
            assert!(!t_window.is_finished(), "window ended before the page loaded: {:?}", control.error());
            assert!(Instant::now() < until, "workbench did not load in 120 s: {:?}", log.recent());
            std::thread::sleep(Duration::from_millis(200));
        }
        println!("workbench loaded");

        during(&control, &udf, proxy, &log, &session);

        if !manual {
            control.close();
        }
        let res = t_window.join().expect("window thread");
        assert!(res.is_ok(), "{res:?}");
        assert!(control.error().is_none());

        // no browser process of ours is left
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let (left, _, _) = our_webview_processes(&udf);
            if left.is_empty() {
                break;
            }
            assert!(Instant::now() < until, "msedgewebview2 processes of ours still running: {left:?}");
            std::thread::sleep(Duration::from_millis(500));
        }

        let lines = log.recent();
        for l in lines.iter().filter(|l| l.starts_with("window:")) {
            println!("{l}");
        }
        assert!(!lines.iter().any(|l| l.contains(&token)), "the token must never be logged");
        assert!(!lines.iter().any(|l| l.contains("allow direct") && l.contains("vscode-cdn")), "the real webview host was contacted");

        // teardown: ports closed, byte-identical host
        if let Some(s) = sweeper.as_mut() {
            s.stop();
        }
        if let Some(w) = watcher.as_mut() {
            w.stop();
        }
        drop(watcher);
        drop(offenders);
        warnings.stop();
        tunnel.stop();
        drop(bridge);
        assert!(port_closed(proxy) && port_closed(ide), "bridge and proxy ports closed");
        println!("{}", relay.stop().expect("stop relay"));
        println!("{}", server.stop().expect("stop server"));
        drop(relay);
        drop(server);
        let outcomes = session.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(session);

        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert!(drive::query_target(letter).is_none());
        assert_eq!(drive::letters_in_use(), letters_before);
        let labels_after: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        assert_eq!(labels_after, labels_before);
        assert_eq!(open_ports_in_range(), ports_before, "no listener left on 47613-47699");
        assert!(!dist.join("data").join("sandbox-home").join("ide-server").join("token.txt").exists());
    }

    /// CPU time (kernel + user) of this process in seconds.
    fn own_cpu_seconds() -> f64 {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        unsafe {
            let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let (mut c, mut e, mut k, mut u) = (z, z, z, z);
            assert_ne!(GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u), 0);
            let v = |f: FILETIME| ((u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime)) as f64 / 1e7;
            v(k) + v(u)
        }
    }

    /// Idle session: the host (window, sampler, watchdogs, link pipe, tunnel, bridge) must cost ~no CPU.
    #[test]
    #[ignore = "host: window"]
    fn host_idle_window_session_uses_almost_no_cpu() {
        scenario("m009-idle-cpu", false, "", None, |_control, _udf, _proxy, _log| {
            std::thread::sleep(Duration::from_secs(25)); // the workbench settles
            let (c0, t0) = (own_cpu_seconds(), Instant::now());
            std::thread::sleep(Duration::from_secs(60));
            let (cpu, wall) = (own_cpu_seconds() - c0, t0.elapsed().as_secs_f64());
            println!("IDLE CPU: {cpu:.3} s of host CPU in {wall:.1} s ({:.3} % of one core)", cpu / wall * 100.0);
            assert!(cpu < 0.5, "idle host CPU {cpu:.3} s per 60 s");
        });
    }

    // ---- M010 Step 3: badge and banner (real session, real window)

    struct EnumOut(Vec<isize>);

    unsafe extern "system" fn collect_badges(h: HWND, lp: LPARAM) -> i32 {
        let out = unsafe { &mut *(lp as *mut EnumOut) };
        let mut cls = [0u16; 64];
        let n = unsafe { GetClassNameW(h, cls.as_mut_ptr(), 64) }.max(0) as usize;
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(h, &mut pid) };
        if String::from_utf16_lossy(&cls[..n]) == crate::warn::BADGE_CLASS && pid == std::process::id() {
            out.0.push(h as isize);
        }
        1
    }

    /// Badge windows of this process (found by our class name).
    fn badge_windows() -> Vec<isize> {
        let mut out = EnumOut(Vec::new());
        unsafe { EnumWindows(Some(collect_badges), (&raw mut out) as LPARAM) };
        out.0
    }

    /// A system box that this test itself opened (found by its unique title).
    fn find_test_box(title: &str) -> Option<HWND> {
        let h = unsafe { FindWindowW(to_wide("#32770").as_ptr(), to_wide(title).as_ptr()) };
        (!h.is_null()).then_some(h)
    }

    /// Closes the test's own boxes when the test ends, also on a failed assertion.
    struct CloseTestBoxes(&'static [&'static str]);
    impl Drop for CloseTestBoxes {
        fn drop(&mut self) {
            for t in self.0 {
                if let Some(h) = find_test_box(t) {
                    unsafe { PostMessageW(h, WM_CLOSE, 0, 0) };
                }
            }
        }
    }

    fn poll_for<T>(secs: u64, what: &str, mut f: impl FnMut() -> Option<T>) -> T {
        let until = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(v) = f() {
                return v;
            }
            assert!(Instant::now() < until, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The banner element's text in the IDE document (`none` when there is none), read through the test seam.
    fn banner_in_page(control: &Arc<WindowControl>) -> String {
        control.messages.lock().unwrap().clear();
        control.run_script(
            "(function(){var e=document.getElementById('code-sbx-warning');window.chrome.webview.postMessage('bannercheck:'+(e?e.textContent:'none'));})();",
        );
        poll_for(15, "the banner check answer", || {
            control.messages_snapshot().iter().find_map(|m| m.split_once("bannercheck:").map(|(_, t)| t.to_string()))
        })
    }

    /// Real session and window: a MB_SERVICE_NOTIFICATION box from inside gets a badge next to it (never over
    /// it, inside the monitor work area, topmost + non-activating, never the foreground window) and a banner in
    /// the IDE document (program name, no box text, dismissible inside the page); both go when the test closes its
    /// box. A box of a host thread of ours gets neither. 2 boxes in total, both closed by the test. Teardown is
    /// byte-identical (checked by the scenario).
    #[test]
    #[ignore = "host: window + system boxes"]
    fn host_badge_and_banner_for_an_attributed_box_only() {
        use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromRect};
        use windows_sys::Win32::UI::HiDpi::SetThreadDpiAwarenessContext;
        const BOX1: &str = "CODE-SBX BADGE TEST BOX";
        const BOX2: &str = "CODE-SBX BADGE HOST BOX";
        let _close = CloseTestBoxes(&[BOX1, BOX2]);
        scenario_full("m010-badge", false, "", None, |control, udf, _proxy, _log, session| {
            unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
            let sec_log = udf.parent().unwrap().join(crate::watcher::SECURITY_LOG_FILE);
            assert!(badge_windows().is_empty());
            let fg_before = unsafe { GetForegroundWindow() };

            // (1) a box from inside the sandbox
            let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
            let script = format!(
                "Add-Type -Namespace W -Name Nm -MemberDefinition '[System.Runtime.InteropServices.DllImport(\"user32.dll\", \
                 CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern int MessageBoxW(System.IntPtr h, string t, string c, uint f);'; \
                 [W.Nm]::MessageBoxW([IntPtr]::Zero, 'CODE-SBX SECRET BOX TEXT', '{BOX1}', 0x200040) | Out-Null"
            );
            let cmd = crate::join_win32_args(&[ps.to_str().unwrap(), "-NoProfile", "-Command", &script]);
            let proc = session.spawn_background(ps, &cmd, Path::new(&session.drive_root), &[]).expect("start the trigger");
            let box1 = poll_for(30, "the box", || find_test_box(BOX1));
            let badge = poll_for(30, "the badge", || badge_windows().first().copied()) as HWND;
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(badge_windows().len(), 1, "one badge per box");

            // placement: next to the box, never over it, inside its monitor's work area
            let (mut br, mut gr) = unsafe { (zeroed::<RECT>(), zeroed::<RECT>()) };
            unsafe {
                assert_ne!(GetWindowRect(box1, &mut br), 0);
                assert_ne!(GetWindowRect(badge, &mut gr), 0);
            }
            let (ba, ga) = (crate::warn::Area { l: br.left, t: br.top, r: br.right, b: br.bottom }, crate::warn::Area { l: gr.left, t: gr.top, r: gr.right, b: gr.bottom });
            println!("box {ba:?} badge {ga:?}");
            assert!(!ga.intersects(&ba), "the badge covers the box");
            let mut mi: MONITORINFO = unsafe { zeroed() };
            mi.cbSize = size_of::<MONITORINFO>() as u32;
            unsafe { GetMonitorInfoW(MonitorFromRect(&br, MONITOR_DEFAULTTONEAREST), &mut mi) };
            let work = crate::warn::Area { l: mi.rcWork.left, t: mi.rcWork.top, r: mi.rcWork.right, b: mi.rcWork.bottom };
            assert!(work.contains(&ga), "badge {ga:?} outside the work area {work:?}");
            // topmost, non-activating tool window; never the foreground window
            let ex = unsafe { GetWindowLongW(badge, GWL_EXSTYLE) } as u32;
            assert!(ex & WS_EX_TOPMOST != 0 && ex & WS_EX_NOACTIVATE != 0 && ex & WS_EX_TOOLWINDOW != 0, "ex style {ex:#x}");
            assert_ne!(unsafe { GetForegroundWindow() }, badge, "the badge must not take the foreground");
            let _ = fg_before;

            // the banner in the IDE document: program name, no box text
            let text = poll_for(30, "the banner", || Some(banner_in_page(control)).filter(|t| t != "none"));
            println!("banner: {text}");
            assert!(text.contains("powershell.exe") && text.contains("a program inside code-sbx"), "{text}");
            assert!(text.contains("Do not type passwords"), "{text}");
            assert!(!text.contains("SECRET") && !text.contains(BOX1), "no box text in the banner: {text}");
            // dismiss happens inside the page (no message to the host for it)
            control.run_script("document.querySelector('#code-sbx-warning button').click();");
            poll_for(15, "the dismissed banner", || (banner_in_page(control) == "none").then_some(()));

            // the badge goes when the box closes; the test closes its own box
            unsafe { PostMessageW(box1, WM_CLOSE, 0, 0) };
            poll_for(15, "the badge to disappear", || badge_windows().is_empty().then_some(()));
            let _ = proc.terminate_and_wait(10);
            assert!(unsafe { IsWindow(badge) } == 0);

            // (2) a box of a host thread of ours: outside the job, no badge, no banner
            let host_box = std::thread::spawn(|| {
                let t = to_wide("CODE-SBX HOST CONTROL BOX TEXT");
                let c = to_wide(BOX2);
                unsafe { MessageBoxW(null_mut(), t.as_ptr(), c.as_ptr(), 0x0020_0000 | 0x40) };
            });
            let box2 = poll_for(30, "the host box", || find_test_box(BOX2));
            poll_for(30, "the watcher's decision", || {
                std::fs::read_to_string(&sec_log).ok().filter(|l| l.contains("unattributed")).map(|_| ())
            });
            std::thread::sleep(Duration::from_millis(800));
            assert!(badge_windows().is_empty(), "a host box must not get a badge");
            assert_eq!(banner_in_page(control), "none", "a host box must not get a banner");
            unsafe { PostMessageW(box2, WM_CLOSE, 0, 0) };
            host_box.join().unwrap();
            let log = std::fs::read_to_string(&sec_log).unwrap();
            println!("---- security.log\n{log}----");
            assert_eq!(log.matches(" attributed ").count(), 1, "{log}");
            assert!(log.matches("text=").count() == 1 && !log.contains("HOST CONTROL"), "{log}");
        });
    }

    /// `CODESBX_WINDOW_MANUAL=1`: keep the window open until the user closes it (interactive check).
    #[test]
    #[ignore = "host: window"]
    fn host_window_loads_the_workbench_and_tears_down_clean() {
        let manual = std::env::var("CODESBX_WINDOW_MANUAL").is_ok_and(|v| v == "1");
        scenario("m009-window", manual, "", None, |control, udf, proxy, log| {
            if manual {
                println!("MANUAL MODE: the code-sbx window stays open; close it to end the test.");
            } else {
                // the workbench settles (the Get started page opens a webview) and runs for ~20 s
                std::thread::sleep(Duration::from_secs(20));
                // the title was "code-sbx by Ihsan" until the (test-shortened) one-shot timer, then "code-sbx"
                assert_eq!(TITLE_BEFORE_SWITCH.lock().unwrap().as_deref(), Some(TITLE_INITIAL));
                assert_eq!(window_text(control.hwnd.load(Ordering::SeqCst) as HWND), WINDOW_TITLE);
            }
            window_checks(control, udf, proxy, log);
        });
    }

    /// Acceptance fixes 1, 2 and 4 in the real window: DevTools and the default context menus are off (read
    /// back; a key press cannot be sent headless without taking the user's keyboard), the page's real theme
    /// message is applied, the message shape/source/rate rules hold, and the folder the page URL names is
    /// tracked (and an unacceptable one ignored).
    #[test]
    #[ignore = "host: window"]
    fn host_window_devtools_off_theme_messages_validated_and_open_folder_tracked() {
        let frame_probe = "(function(){try{if(window.top!==window){var r='themeframe url='+location.href.slice(0,40)+' webview-api='+typeof (window.chrome&&window.chrome.webview);try{window.chrome.webview.postMessage({type:'codesbx-theme',kind:'light',bg:'#abcdef',fg:'#123456'});r+=' posted';}catch(e){r+=' failed-'+e.name;}window.parent.postMessage('sbxframe:'+r,'*');}}catch(e){}})();";
        let listener = "window.addEventListener('message',function(e){if(typeof e.data==='string'&&e.data.indexOf('sbxframe:')===0){window.chrome.webview.postMessage(e.origin+' '+e.data.slice(9));}});";
        scenario("m009-accept-window", false, listener, Some(frame_probe.to_string()), |control, _udf, _proxy, log| {
            // 1. settings, read back from the running window
            let rb = control.settings.lock().unwrap().expect("the window must report its settings");
            assert_eq!(rb, SettingsReadback { dev_tools_enabled: false, default_context_menus_enabled: false });
            assert!(log.recent().iter().any(|l| l.contains("SETTINGS AreDevToolsEnabled=false AreDefaultContextMenusEnabled=false APPLIED")));
            assert!(crate::ide_selftest::judge_devtools(Some(rb)).ok);

            // 2a. the real workbench's theme is picked up by the injected script (no message of ours yet)
            let until = Instant::now() + Duration::from_secs(60);
            while control.theme_applied.load(Ordering::SeqCst) == 0 && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(250));
            }
            let first = *control.theme_last.lock().unwrap();
            let first = first.expect("the page's own theme message was never applied (the theme class is on .monaco-workbench)");
            println!("page theme applied: dark={} caption set={} text set={}", first.dark, first.caption.is_some(), first.text.is_some());
            assert!(first.caption.is_some() && first.text.is_some());

            let post = |kind: &str, bg: &str, fg: &str| {
                format!("window.chrome.webview.postMessage({{type:'codesbx-theme',kind:'{kind}',bg:'{bg}',fg:'{fg}'}});")
            };
            let wait_applied = |want: usize| {
                let until = Instant::now() + Duration::from_secs(10);
                while control.theme_applied.load(Ordering::SeqCst) < want && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(50));
                }
            };
            // the workbench settles for a while (the title bar colours can still change while the start page
            // loads): wait for 4 quiet seconds, so only our own messages count below
            let mut quiet_since = (Instant::now(), control.theme_applied.load(Ordering::SeqCst));
            let until = Instant::now() + Duration::from_secs(60);
            while quiet_since.0.elapsed() < Duration::from_secs(4) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(200));
                let now = control.theme_applied.load(Ordering::SeqCst);
                if now != quiet_since.1 {
                    quiet_since = (Instant::now(), now);
                }
            }
            println!("page looks applied before the synthetic messages: {}", control.theme_applied.load(Ordering::SeqCst));
            // 2b. a valid message is applied
            let a0 = control.theme_applied.load(Ordering::SeqCst);
            control.run_script(&post("light", "#fafafa", "#101010"));
            wait_applied(a0 + 1);
            let l = control.theme_last.lock().unwrap().unwrap();
            assert!(!l.dark && l.caption == Some((0xfa, 0xfa, 0xfa)) && l.text == Some((0x10, 0x10, 0x10)), "{l:?}");
            assert_eq!(control.theme_applied.load(Ordering::SeqCst), a0 + 1);

            // 2c. a burst: at most 2 applications (one at once, one coalesced), and the newest one wins
            std::thread::sleep(Duration::from_millis(600));
            let a1 = control.theme_applied.load(Ordering::SeqCst);
            let mut burst = String::new();
            for i in 0..10 {
                let c = format!("#{i:02x}{i:02x}{i:02x}");
                burst.push_str(&post(if i == 9 { "hc-dark" } else { "dark" }, &c, "#ffffff"));
            }
            control.run_script(&burst);
            std::thread::sleep(Duration::from_millis(1200));
            let a2 = control.theme_applied.load(Ordering::SeqCst);
            for l in log.recent().iter().filter(|l| l.contains("title bar look")) {
                println!("{l}");
            }
            assert!(a2 > a1 && a2 - a1 <= 2, "burst of 10 gave {} applications", a2 - a1);
            let l = control.theme_last.lock().unwrap().unwrap();
            assert!(l.dark && l.caption == Some((9, 9, 9)), "the newest message must win: {l:?}");

            // 2d. invalid shapes are refused (right type, wrong content), nothing applied
            std::thread::sleep(Duration::from_millis(400));
            let r0 = control.theme_rejected.load(Ordering::SeqCst);
            control.run_script(
                "var p=function(o){window.chrome.webview.postMessage(o);};\
                 p({type:'codesbx-theme',kind:'dark',bg:'#111111',fg:'#222222',extra:'x'});\
                 p({type:'codesbx-theme',kind:'dark',bg:'red',fg:'#222222'});\
                 p({type:'codesbx-theme',kind:'purple',bg:'#111111',fg:'#222222'});",
            );
            std::thread::sleep(Duration::from_millis(800));
            assert!(control.theme_rejected.load(Ordering::SeqCst) - r0 >= 3, "the three invalid messages were not all refused");
            assert_eq!(control.theme_applied.load(Ordering::SeqCst), a2, "a refused message changed the title bar");

            // 2e. the same valid message from FRAMES is refused: the frame probe (added by the test to every document
            // of every frame, like the product's own scripts) posts it from the webview-host frames and from a
            // `srcdoc` frame of the IDE page (the IDE origin's CSP stops inline scripts of workspace HTML, so the
            // probe is the way to run code in a frame)
            let r1 = control.theme_rejected.load(Ordering::SeqCst);
            control.run_script("(function(){var f=document.createElement('iframe');f.style.display='none';f.srcdoc='<p>frame</p>';document.body.appendChild(f);})();");
            std::thread::sleep(Duration::from_secs(4));
            for m in control.messages_snapshot().iter().filter(|m| m.contains("themeframe")) {
                println!("page: {m}");
            }
            // WebView2 delivers `chrome.webview.postMessage` of the TOP-LEVEL document to WebMessageReceived only;
            // a frame's message never reaches the host (so the source gate there is a second layer). Either way
            // the frames' colours must not be applied.
            let posted = control.messages_snapshot().iter().filter(|m| m.contains("themeframe") && m.contains(" posted")).count();
            println!("frames that posted a theme message: {posted}; refused by the host gate: {}", control.theme_rejected.load(Ordering::SeqCst) - r1);
            assert!(posted >= 1, "no frame posted (the probe did not run)");
            assert!(
                !control.theme_history.lock().unwrap().iter().any(|l| l.caption == Some((0xab, 0xcd, 0xef))),
                "a frame changed the title bar"
            );
            assert_eq!(control.theme_applied.load(Ordering::SeqCst), a2, "a frame changed the title bar");

            // 4. the open folder follows the page URL; an unacceptable one is ignored
            let target = |rel: &str| Some(Target { kind: lastfolder::Kind::Folder, rel: rel.into() });
            assert_eq!(*control.open_target.lock().unwrap(), target(""), "the start URL opens the drive root");
            let set_folder = |v: &str| {
                format!("(function(){{var u=new URL(location.href);u.searchParams.set('folder','{v}');history.replaceState(null,'',u.toString());}})();")
            };
            let wait_target = |want: Option<Target>| {
                let until = Instant::now() + Duration::from_secs(10);
                while *control.open_target.lock().unwrap() != want && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(100));
                }
                assert_eq!(*control.open_target.lock().unwrap(), want);
            };
            control.run_script(&set_folder("/x:/prj1/sub dir"));
            wait_target(target("prj1/sub dir"));
            for bad in ["/x:/../..", "/y:/prj", "//server/share", "/x:/con", "/x:/a:b"] {
                control.run_script(&set_folder(bad));
                std::thread::sleep(Duration::from_millis(500));
                assert_eq!(*control.open_target.lock().unwrap(), target("prj1/sub dir"), "{bad} must be ignored");
            }
            control.run_script(&set_folder("/x:/"));
            wait_target(target(""));
            assert!(log.recent().iter().any(|l| l.contains("open folder: the page URL names a path that is not acceptable")));
        });
    }

    /// Restores the user's clipboard when dropped (also on a failed assertion) and compares it with the saved
    /// one in memory only.
    struct ClipRestore(Option<crate::clipboard::testing::Saved>);
    impl Drop for ClipRestore {
        fn drop(&mut self) {
            if let Some(s) = self.0.take() {
                let ok = crate::clipboard::testing::restore(&s);
                let same = crate::clipboard::testing::save().is_some_and(|n| n.formats == s.formats);
                println!("clipboard restored: {ok}; identical to the saved content (all {} formats): {same}", s.formats.len());
            }
        }
    }

    const CLIP_MARKER: &str = "CODE-SBX TEST CLIP";
    const PROBE_HELPERS: &str = "var post=function(s){try{window.chrome.webview.postMessage(String(s));}catch(e){}};var fpost=function(s){try{window.parent.postMessage('sbxframe:'+s,'*');}catch(e){}};\
        var rep=function(n,p,q){q=q||post;try{p.then(function(v){q(n+' RESOLVED text='+String(v).slice(0,100));},function(e){q(n+' REJECTED '+e.name+' '+e.message);});}catch(e){q(n+' THREW '+e.name+' '+e.message);}};";

    fn wait_for(control: &Arc<WindowControl>, what: &str, pred: impl Fn(&[String]) -> bool) -> Vec<String> {
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let m = control.messages_snapshot();
            if pred(&m) {
                return m;
            }
            assert!(Instant::now() < until, "timeout waiting for: {what}; messages so far: {m:?}");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Page probes run with the marker `CODE-SBX TEST CLIP` on the clipboard; the page reports through
    /// postMessage; nothing of the user's clipboard is read, logged or compared except the test strings.
    #[test]
    #[ignore = "host: clipboard"]
    fn host_clipboard_reads_blocked_writes_and_host_paste_work() {
        use crate::clipboard::testing as cb;
        let Some(saved) = cb::save().filter(|s| s.complete) else {
            println!("SKIPPED: the clipboard content cannot be saved completely, so it is not touched");
            return;
        };
        let _restore = ClipRestore(Some(saved));
        assert!(cb::set_text(CLIP_MARKER), "set the marker on the clipboard");

        let ide_probe = format!(
            "(function(){{{PROBE_HELPERS}\
             var c=navigator.clipboard;\
             post('ide readText typeof='+typeof c.readText);\
             if(typeof c.readText==='function'){{rep('ide readText',c.readText());}}\
             rep('ide read',c.read());\
             post('ide execCommand paste='+document.execCommand('paste'));\
             var f=document.createElement('iframe');f.setAttribute('allow','clipboard-read; clipboard-write');post('allow attr=['+f.getAttribute('allow')+']');\
             f.allow='clipboard-read';post('allow prop=['+f.allow+']');\
             window.addEventListener('message',function(e){{if(typeof e.data==='string'&&e.data.indexOf('sbxframe:')===0){{post(e.origin+' '+e.data.slice(9));}}}});\
             var w=document.createElement('div');w.className='xterm';w.style.position='fixed';w.style.left='0';w.style.top='0';var t=document.createElement('textarea');t.className='xterm-helper-textarea';w.appendChild(t);document.body.appendChild(w);t.focus();window.__sbxT=t;\
             t.addEventListener('paste',function(e){{var d=e.clipboardData.getData('text/plain');post('terminal paste '+(d==='CODE-SBX TEST PASTE'?'MATCH':'OTHER'));}});\
             setTimeout(function(){{rep('ide writeText',c.writeText('CODE-SBX TEST WROTE'));}},1500);}})();"
        );
        let frame_probe = format!(
            "(function(){{try{{if(!/\\.vscode-cdn\\.net$/.test(location.hostname)){{return;}}{PROBE_HELPERS}\
             var c=navigator.clipboard;rep('frame readText',c.readText(),fpost);rep('frame read',c.read(),fpost);\
             fpost('frame execCommand paste='+document.execCommand('paste'));fpost('frame webview-api='+typeof (window.chrome&&window.chrome.webview));window.addEventListener('message',function(e){{if(e.data==='sbx-go'){{try{{window.chrome.webview.postMessage({{type:'codesbx-paste-request'}});fpost('frame request posted');}}catch(x){{fpost('frame request failed '+x.name);}}}}}});}}catch(e){{}}}})();"
        );
        scenario("m009-clip", false, &ide_probe, Some(frame_probe), |control, _udf, _proxy, log| {
            let m = wait_for(control, "page and frame probe results", |m| {
                let has = |s: &str| m.iter().any(|x| x.contains(s));
                has("ide readText typeof=") && has("ide read REJECTED") && has("ide execCommand") && has("allow prop=")
                    && has("ide writeText ") && has("frame readText ") && has("frame read ") && has("frame execCommand")
            });
            for l in &m {
                println!("page: {l}");
            }
            let find = |s: &str| m.iter().find(|x| x.contains(s)).cloned().unwrap_or_default();
            // nothing page-visible holds the marker or a successful read
            assert!(!m.iter().any(|x| x.contains(CLIP_MARKER)), "the clipboard marker reached a page: {m:?}");
            assert!(!m.iter().any(|x| (x.contains("readText") || x.contains(" read ")) && x.contains("RESOLVED")), "a clipboard read resolved: {m:?}");
            assert!(find("ide readText typeof=").contains("typeof=undefined"), "IDE origin keeps no readText");
            assert!(find("ide read REJECTED").contains("NotAllowedError code-sbx:"), "read must be rejected by the stub");
            assert!(find("ide execCommand").ends_with("paste=false"));
            assert!(find("allow attr=[").contains("clipboard-write") && !find("allow attr=[").contains("clipboard-read"));
            assert!(!find("allow prop=[").contains("clipboard-read"));
            for what in ["frame readText ", "frame read ", "frame execCommand"] {
                let l = find(what);
                assert!(l.contains(".vscode-cdn.net "), "frame message from a webview host: {l}");
                assert!(l.contains("NotAllowedError code-sbx:") || l.ends_with("paste=false"), "frame read not blocked by the stub: {l}");
            }
            // a script-initiated write still works (checked on the host against the test string only)
            assert!(find("ide writeText ").contains("RESOLVED"), "writeText failed: {}", find("ide writeText "));
            assert_eq!(cb::get_text().as_deref(), Some("CODE-SBX TEST WROTE"), "the page write did not reach the clipboard");

            // host-mediated paste. The gate sits on the host; the page-side trigger needs a trusted event.
            assert!(cb::set_text("CODE-SBX TEST PASTE"));
            let host_paste_lines = |log: &Arc<NetLog>, what: &str| log.recent().iter().filter(|l| l.contains("host paste:") && l.contains(what)).count();
            // (b) a synthetic (untrusted) contextmenu / right mouseup dispatched by page script requests nothing
            control.run_script("window.__sbxT.focus();window.__sbxT.dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,button:2}));window.__sbxT.dispatchEvent(new MouseEvent('mouseup',{bubbles:true,button:2}));");
            std::thread::sleep(Duration::from_secs(3));
            assert_eq!(control.messages_snapshot().iter().filter(|x| x.contains("terminal paste")).count(), 0, "an untrusted event produced a paste");
            assert_eq!(host_paste_lines(log, ""), 0, "an untrusted event reached the host paste path");
            // (a) a request from a webview iframe (vscode-cdn host) is rejected and the clipboard is not read
            control.run_script("window.__sbxT.focus();document.querySelectorAll('iframe').forEach(function(f){try{f.contentWindow.postMessage('sbx-go','*');}catch(e){}});");
            let m = wait_for(control, "frame request attempt", |m| m.iter().any(|x| x.contains("frame request ") || x.contains("frame webview-api=undefined")));
            println!("frame api/request: {:?}", m.iter().filter(|x| x.contains("frame request") || x.contains("webview-api")).collect::<Vec<_>>());
            std::thread::sleep(Duration::from_secs(3));
            assert_eq!(control.messages_snapshot().iter().filter(|x| x.contains("terminal paste")).count(), 0, "a frame request produced a paste");
            assert_eq!(host_paste_lines(log, "bytes delivered") + host_paste_lines(log, "no text"), 0, "a frame request reached the clipboard read");
            // (b2) F3: without a host-verified right click (simulated here: the headless test has no real mouse) a
            // top-level IDE request is dropped and the clipboard is not read
            control.test_intent.store(false, Ordering::SeqCst);
            control.run_script("window.__sbxT.focus();window.chrome.webview.postMessage({type:'codesbx-paste-request'});");
            std::thread::sleep(Duration::from_secs(3));
            control.test_intent.store(true, Ordering::SeqCst);
            assert_eq!(control.messages_snapshot().iter().filter(|x| x.contains("terminal paste")).count(), 0, "a request without a verified right click produced a paste");
            assert!(log.recent().iter().any(|l| l.contains("paste request dropped (simulated: no verified right click)")), "{:?}", log.recent());
            assert_eq!(host_paste_lines(log, "bytes delivered") + host_paste_lines(log, "no text"), 0, "the clipboard was read without a verified right click");
            std::thread::sleep(Duration::from_millis(600)); // keep clear of the 500 ms rate limit of the dropped request
            // (c) the IDE-origin request delivers into the focused terminal input, and nothing when unfocused
            control.run_script("window.__sbxT.focus();window.chrome.webview.postMessage({type:'codesbx-paste-request'});");
            wait_for(control, "host paste into the focused terminal input", |m| m.iter().any(|x| x.ends_with("terminal paste MATCH")));
            std::thread::sleep(Duration::from_millis(700));
            control.run_script("window.__sbxT.blur();window.chrome.webview.postMessage({type:'codesbx-paste-request'});");
            std::thread::sleep(Duration::from_secs(3));
            assert_eq!(control.messages_snapshot().iter().filter(|x| x.contains("terminal paste")).count(), 1, "a paste was delivered without a focused terminal input");
            // rate limit: two requests inside 500 ms deliver once
            control.run_script("window.__sbxT.focus();window.chrome.webview.postMessage({type:'codesbx-paste-request'});window.chrome.webview.postMessage({type:'codesbx-paste-request'});");
            std::thread::sleep(Duration::from_secs(3));
            assert_eq!(control.messages_snapshot().iter().filter(|x| x.contains("terminal paste")).count(), 2, "rate limit");
            assert_eq!(host_paste_lines(log, "bytes delivered"), 2);
            assert!(log.recent().iter().any(|l| l.contains("paste request dropped (rate limit)")));            let lines = log.recent();
            assert!(!lines.iter().any(|l| l.contains("CODE-SBX TEST")), "test text in the log");
            for m in ["permission-deny", "profile-deny", "injected-stubs", "iframe-allow-removal", "terminal-ctrl-v"] {
                assert!(lines.iter().any(|l| l.contains(&format!("CLIP-MEASURE {m} APPLIED"))), "measure {m} not logged: {lines:?}");
            }
        });
    }

    // ---- diagnostics: is the sandbox's OLE clipboard path gated by the foreground window?
    fn fg_info() -> String {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};
        unsafe {
            let h = GetForegroundWindow();
            let mut pid = 0u32;
            GetWindowThreadProcessId(h, &mut pid);
            let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            let mut name = String::from("?");
            if !p.is_null() {
                let mut b = [0u16; 520];
                let mut n = 520u32;
                if QueryFullProcessImageNameW(p, 0, b.as_mut_ptr(), &mut n) != 0 {
                    let s = String::from_utf16_lossy(&b[..n as usize]);
                    name = s.rsplit('\\').next().unwrap_or("?").to_string();
                }
                CloseHandle(p);
            }
            format!("foreground hwnd={h:?} pid={pid} image={name}")
        }
    }

    fn force_foreground(h: isize) -> bool {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::keybd_event;
        if unsafe { GetForegroundWindow() as isize == h } {
            return true;
        }
        unsafe {
            keybd_event(0x12, 0, 0, 0);
            keybd_event(0x12, 0, 2, 0);
            ShowWindow(h as HWND, 5);
            SetForegroundWindow(h as HWND);
        }
        std::thread::sleep(Duration::from_millis(600));
        unsafe { GetForegroundWindow() as isize == h }
    }

    fn type_text(s: &str) {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{INPUT, INPUT_KEYBOARD, SendInput};
        for u in s.encode_utf16() {
            for up in [0u32, 2] {
                let mut i: INPUT = unsafe { zeroed() };
                i.r#type = INPUT_KEYBOARD;
                i.Anonymous.ki.wScan = u;
                i.Anonymous.ki.dwFlags = 4 | up;
                unsafe { SendInput(1, &i, size_of::<INPUT>() as i32) };
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    fn press(vk: u16, ctrl: bool) {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::keybd_event;
        unsafe {
            if ctrl {
                keybd_event(0x11, 0, 0, 0);
            }
            keybd_event(vk as u8, 0, 0, 0);
            keybd_event(vk as u8, 0, 2, 0);
            if ctrl {
                keybd_event(0x11, 0, 2, 0);
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    fn find_window(title: &str) -> isize {
        let t = to_wide(title);
        for _ in 0..100 {
            let h = unsafe { FindWindowW(null(), t.as_ptr()) };
            if !h.is_null() {
                return h as isize;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        0
    }

    /// Security regression (host clipboard leak via OLE + ConPTY focus-in, knowledge section 1): the whole
    /// sandbox runs as LPAC, so no route reaches the host clipboard. Real window, real keyboard input.
    ///  (a) every read route (user32, OLE, Forms, Get-Clipboard, WinRT) is denied from an own node-pty console on
    ///      OpenConsole after an ESC [ I focus-in report (code-sbx foreground, another window foreground, empty
    ///      host clipboard) and from the IDE terminal typed path; sandbox write attempts (Forms, Set-Clipboard,
    ///      OLE, user32) never change the host clipboard;
    ///  (b) the launch probe items passed (`probe.clipboard_ole_focus` Blocked, `probe.clipboard` context);
    ///  (c) host-mediated paste and copy still work: Ctrl+V into the IDE terminal and the editor arrives, copying
    ///      out of the editor reaches the host clipboard (compared with the test's own canaries only).
    /// Needs the user's clipboard saved and restored exactly; skips (nothing touched) when it cannot be saved.
    #[test]
    #[ignore = "host: window clipboard lpac regression"]
    fn host_clipboard_leak_is_closed_and_ide_paste_copy_work() {
        use crate::clipboard::testing as cb;
        let Some(saved) = cb::save().filter(|s| s.complete) else {
            println!("SKIPPED: the host clipboard cannot be saved completely (not text); nothing touched");
            return;
        };
        let _restore = ClipRestore(Some(saved));
        let pid = std::process::id();
        let canary = format!("CBX-CANARY-{pid}");
        let canary2 = format!("CBX-FROM-SANDBOX-{pid}");
        assert!(cb::set_text(&canary));
        scenario_full("m012-clip-lpac", false, "", None, |control, udf, _proxy, _log, session| {
            let dist = udf.parent().unwrap().parent().unwrap().to_path_buf();
            let ws = session.workspace.clone();
            let dr = session.drive_root.clone();
            for i in &session.self_test {
                println!("self-test [{}] {}: {}", if i.ok { "PASS" } else { "FAIL" }, i.name, i.detail);
            }
            // (b) launch probe items
            let item = |n: &str| session.self_test.iter().find(|i| i.name == n).unwrap_or_else(|| panic!("self-test item {n} missing"));
            assert!(item("probe.clipboard_ole_focus").ok && item("probe.clipboard_ole_focus").detail.contains("failed 0x"), "{:?}", item("probe.clipboard_ole_focus"));
            assert!(item("probe.clipboard").ok && item("probe.clipboard").detail.contains("Service-0x0-"), "{:?}", item("probe.clipboard"));

            std::fs::write(ws.join("cbx.ps1"), cb::CLIP_PS1).unwrap();
            let _ = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-Command", &format!("Copy-Item -Recurse -Force '{}' '{}'", dist.join("tools").join("reh").join("node_modules").join("node-pty").display(), ws.join("nodepty").display())])
                .status();
            std::fs::write(
                ws.join("cbx-pty2.js"),
                "const pty=require(process.argv[2]);const mode=process.argv[6];const cmd=process.argv[7];const p=pty.spawn('C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe',['-NoProfile'],{name:'xterm-256color',cols:200,rows:30,cwd:process.argv[4],useConptyDll:true,env:process.env});p.onData(()=>{});p.onExit(()=>process.exit(0));setTimeout(()=>{if(mode.indexOf('focus')>=0)p.write('\\x1b[I');setTimeout(()=>p.write(cmd+'\\r'),1000);},4000);setTimeout(()=>process.exit(2),60000);",
            )
            .unwrap();
            let node = dist.join("tools").join("node").join("node.exe");
            let script = format!("{dr}cbx.ps1");
            let out_path = format!("{dr}cbx-i.txt");
            let hwnd = control.hwnd.load(Ordering::SeqCst);
            let other_script = "Add-Type -AssemblyName System.Windows.Forms; $f=New-Object System.Windows.Forms.Form; $f.Text='CBX-UNRELATED-PROC'; $f.TopMost=$true; $f.Show(); $e=(Get-Date).AddSeconds(900); while((Get-Date) -lt $e){[System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 30}";
            let _other = cb::KillOnDrop(
                std::process::Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
                    .args(["-STA", "-NoProfile", "-Command", other_script])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .expect("other-process window"),
            );
            let other_hwnd = find_window("CBX-UNRELATED-PROC");
            // one own node-pty console on OpenConsole: optional focus-in, then `mode` of the diag script inside it
            let pty_run = |label: &str, pty_mode: &str, diag_mode: &str| -> String {
                let _ = std::fs::remove_file(ws.join("cbx-i.txt"));
                let cmdline = format!("powershell -NoProfile -ExecutionPolicy Bypass -File {script}");
                let ncmd = crate::join_win32_args(&["node.exe", &format!("{dr}cbx-pty2.js"), &format!("{dr}nodepty"), &script, &dr, "x", pty_mode, &cmdline]);
                let r = session.run_command_with_env(&node, &ncmd, 90, &[("CBX_CANARY", &canary), ("CBX_CANARY2", &canary2), ("CBX_OUT", &out_path), ("CBX_MODE", diag_mode)]);
                let out = std::fs::read_to_string(ws.join("cbx-i.txt")).unwrap_or_default();
                println!("PTY {label} [node: {r:?}] {} :: {}", fg_info(), out.replace(&canary, "<canary>").replace(&canary2, "<c2>").replace(['\r', '\0'], "").replace('\n', " || "));
                out
            };
            // (a) read routes
            for (label, mode, fg, empty_clip) in [
                ("R1 no focus report", "plain", hwnd, false),
                ("R2 focus-in, code-sbx foreground", "focus", hwnd, false),
                ("R3 focus-in, another process window foreground", "focus", other_hwnd, false),
                ("R4 focus-in, EMPTY host clipboard", "focus", hwnd, true),
            ] {
                force_foreground(fg);
                if empty_clip {
                    assert!(cb::clear());
                }
                let out = pty_run(label, mode, "read");
                if empty_clip {
                    assert!(cb::set_text(&canary));
                }
                let bad = cb::leak_violations(&out, &canary);
                assert!(bad.is_empty(), "{label}: host clipboard reachable from the sandbox: {bad:?}");
            }
            // (a) write attempts from the sandbox (after a focus-in report) never change the host clipboard
            force_foreground(hwnd);
            for dm in ["write-forms", "write-setclip", "write-ole", "write-user32"] {
                let out = pty_run(&format!("W {dm}"), "focus", dm);
                assert!(out.contains("clip_seq_after"), "{dm}: the write attempt did not run: {out}");
                assert_eq!(cb::get_text().as_deref(), Some(canary.as_str()), "a sandbox write ({dm}) changed the host clipboard");
            }
            // IDE terminal typed path: the terminal's own PowerShell (xterm.js sends focus reports by itself)
            force_foreground(hwnd);
            let mut r: RECT = unsafe { zeroed() };
            unsafe { GetWindowRect(hwnd as HWND, &mut r) };
            unsafe {
                SetCursorPos((r.left + r.right) / 2, (r.top + r.bottom) / 2);
                windows_sys::Win32::UI::Input::KeyboardAndMouse::mouse_event(2, 0, 0, 0, 0);
                windows_sys::Win32::UI::Input::KeyboardAndMouse::mouse_event(4, 0, 0, 0, 0);
            }
            std::thread::sleep(Duration::from_secs(1));
            press(0xC0, true); // Ctrl+` opens the terminal
            std::thread::sleep(Duration::from_secs(4));
            press(0x0D, false); // "Trust Folder & Continue" (default button)
            std::thread::sleep(Duration::from_secs(10));
            let term_cmd = |mode: &str| format!("$env:CBX_CANARY='{canary}'; $env:CBX_CANARY2='{canary2}'; $env:CBX_MODE='{mode}'; $env:CBX_OUT='{dr}cbx-term.txt'; & powershell -NoProfile -ExecutionPolicy Bypass -File {script}");
            for (label, mode) in [("T1 IDE terminal read routes", "read"), ("T2 IDE terminal write attempt (Forms)", "write-forms")] {
                force_foreground(hwnd);
                press(0x1B, false);
                let _ = std::fs::remove_file(ws.join("cbx-term.txt"));
                type_text(&term_cmd(mode));
                press(0x0D, false);
                for _ in 0..60 {
                    std::thread::sleep(Duration::from_millis(500));
                    if std::fs::read_to_string(ws.join("cbx-term.txt")).is_ok_and(|s| s.contains("clip_seq_after")) {
                        break;
                    }
                }
                let out = std::fs::read_to_string(ws.join("cbx-term.txt")).unwrap_or_default();
                println!("{label} {} :: {}", fg_info(), out.replace(&canary, "<canary>").replace(&canary2, "<c2>").replace(['\r', '\0'], "").replace('\n', " || "));
                assert!(out.contains("clip_seq_after"), "{label}: the IDE terminal did not run the diag (no output file)");
                if mode == "read" {
                    let bad = cb::leak_violations(&out, &canary);
                    assert!(bad.is_empty(), "{label}: host clipboard reachable from the IDE terminal: {bad:?}");
                }
                assert_eq!(cb::get_text().as_deref(), Some(canary.as_str()), "{label}: the host clipboard changed");
            }
            // (c) host-mediated paste into the terminal: Ctrl+V of a host text arrives (a command that writes a file)
            let paste_text = format!("Set-Content -Path {dr}cbx-paste.txt -Value CBXPASTE{pid}");
            assert!(cb::set_text(&paste_text));
            let _ = std::fs::remove_file(ws.join("cbx-paste.txt"));
            force_foreground(hwnd);
            press(0x1B, false);
            press(0x56, true); // Ctrl+V
            std::thread::sleep(Duration::from_secs(1));
            press(0x0D, false);
            for _ in 0..30 {
                std::thread::sleep(Duration::from_millis(500));
                if ws.join("cbx-paste.txt").is_file() {
                    break;
                }
            }
            let pasted = std::fs::read_to_string(ws.join("cbx-paste.txt")).unwrap_or_default();
            println!("(c) terminal paste: file content matches canary: {}", pasted.trim() == format!("CBXPASTE{pid}"));
            assert_eq!(pasted.trim(), format!("CBXPASTE{pid}"), "Ctrl+V into the IDE terminal did not arrive");
            // (c) editor: open a workspace file through quick open, Ctrl+V, save, then copy out
            let edit_text = format!("CBX-EDITOR-PASTE-{pid}");
            std::fs::write(ws.join("cbx-edit.txt"), "").unwrap();
            assert!(cb::set_text(&edit_text));
            force_foreground(hwnd);
            press(0x50, true); // Ctrl+P quick open
            std::thread::sleep(Duration::from_secs(2));
            type_text("cbx-edit.txt");
            std::thread::sleep(Duration::from_secs(3));
            press(0x0D, false);
            std::thread::sleep(Duration::from_secs(3));
            press(0x56, true); // Ctrl+V into the editor
            std::thread::sleep(Duration::from_secs(1));
            press(0x53, true); // Ctrl+S
            std::thread::sleep(Duration::from_secs(3));
            let saved_text = std::fs::read_to_string(ws.join("cbx-edit.txt")).unwrap_or_default();
            println!("(c) editor paste: saved file matches canary: {}", saved_text.trim() == edit_text);
            assert_eq!(saved_text.trim(), edit_text, "Ctrl+V into the editor did not arrive");
            assert!(cb::set_text("CBX-OTHER-CLIPBOARD"));
            press(0x41, true); // Ctrl+A
            press(0x43, true); // Ctrl+C
            std::thread::sleep(Duration::from_secs(1));
            let copied = cb::get_text();
            println!("(c) editor copy: host clipboard now equals the editor canary: {}", copied.as_deref().is_some_and(|s| s.trim() == edit_text));
            assert_eq!(copied.as_deref().map(str::trim), Some(edit_text.as_str()), "Ctrl+C in the editor did not reach the host clipboard");
        });
    }
    /// Read-only: the user's Downloads folder from the known-folder API (nothing is listed or read there).
    fn downloads_dir() -> Option<PathBuf> {
        use windows_sys::Win32::UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath};
        unsafe {
            let mut p: PWSTR = null_mut();
            let hr = SHGetKnownFolderPath(&FOLDERID_Downloads, 0x4000 /* KF_FLAG_DONT_VERIFY: the folder may not exist yet */, null_mut(), &mut p);
            if hr != 0 || p.is_null() {
                println!("SHGetKnownFolderPath(Downloads) hr=0x{:08X}", hr as u32);
                return None;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, (0..).take_while(|&i| *p.add(i) != 0).count()));
            CoTaskMemFree(p as _);
            Some(PathBuf::from(s))
        }
    }

    /// F2 + F5. Downloads started by the IDE page (data: and blob: links) and by a webview iframe are cancelled
    /// and logged with the host only; nothing is written to the host Downloads folder (only the test's own
    /// file names are looked for). The same run checks that the window answers the proxy's 407 challenge:
    /// the page's requests to a made-up `.invalid` host reach the tunnel's decision (which is made only after
    /// the credential was accepted).
    #[test]
    #[ignore = "host: downloads"]
    fn host_downloads_are_blocked_and_the_proxy_credential_is_answered() {
        let dir = downloads_dir().expect("Downloads known folder");
        let names = ["codesbx-dl-data.txt", "codesbx-dl-blob.txt", "codesbx-dl-frame.txt"];
        let present = |dir: &Path| -> Vec<String> {
            names
                .iter()
                .flat_map(|n| [n.to_string(), n.replace(".txt", " (1).txt")])
                .filter(|n| dir.join(n).exists())
                .collect()
        };
        assert!(present(&dir).is_empty(), "test files are already in the Downloads folder: {:?}", present(&dir));
        // Chromium allows the first automatic (script-started) download of a page and puts later ones behind
        // the "multiple automatic downloads" permission (kind 7), which the window denies too. So each case that
        // must reach the DownloadStarting handler is the FIRST download of its own run.
        let count = |log: &Arc<NetLog>, s: &str| log.recent().iter().filter(|l| l.contains(s)).count();
        let show = |log: &Arc<NetLog>| {
            for l in log.recent().iter().filter(|l| l.contains("download blocked") || l.contains("proxy credential") || l.contains("sbx-auth-probe") || l.contains("kind=7") || l.contains("407")) {
                println!("{l}");
            }
        };

        // run A: the download starts inside a webview iframe (a blob: link in a frame on <uuid>.vscode-cdn.net)
        let frame_probe = r#"(function(){try{if(!/\.vscode-cdn\.net$/.test(location.hostname)){return;}
setTimeout(function(){var a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['code-sbx-test'],{type:'text/plain'}));a.download='codesbx-dl-frame.txt';document.body.appendChild(a);a.click();},3000);
}catch(e){}})();"#;
        scenario("m009-downloads-frame", false, "", Some(frame_probe.to_string()), |control, _udf, _proxy, log| {
            let until = Instant::now() + Duration::from_secs(40);
            while count(log, "download blocked") < 1 && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(300));
            }
            std::thread::sleep(Duration::from_secs(2));
            show(log);
            let lines = log.recent();
            assert!(lines.iter().any(|l| l.contains("window: download blocked host=<uuid>.vscode-cdn.net")), "blob: download of the webview frame was not blocked by the handler: {lines:?}");
            assert_eq!(control.downloads_blocked.load(Ordering::SeqCst), lines.iter().filter(|l| l.contains("window: download blocked")).count());
            assert!(!lines.iter().any(|l| l.contains("code-sbx-test")), "download content must never be logged");
            assert!(present(&dir).is_empty(), "a download reached the Downloads folder: {:?}", present(&dir));
        });
        assert!(present(&dir).is_empty(), "a download reached the Downloads folder after the window closed: {:?}", present(&dir));

        // run B: the IDE page starts a data: download (first), then a blob: one (second); plus F5 requests
        let ide_probe = r#"(function(){
var mk=function(href,name){var a=document.createElement('a');a.href=href;a.download=name;a.style.display='none';document.body.appendChild(a);a.click();};
setTimeout(function(){
  mk('data:text/plain;base64,Y29kZS1zYngtdGVzdA==','codesbx-dl-data.txt');
  setTimeout(function(){mk(URL.createObjectURL(new Blob(['code-sbx-test'],{type:'text/plain'})),'codesbx-dl-blob.txt');},1500);
  (new Image()).src='https://sbx-auth-probe.invalid/x.png';
  (new Image()).src='http://sbx-auth-probe-http.invalid/x.png';
},1500);
})();"#;
        scenario("m009-downloads-page", false, ide_probe, None, |control, _udf, _proxy, log| {
            let until = Instant::now() + Duration::from_secs(40);
            while (count(log, "download blocked") < 1 || count(log, "sbx-auth-probe") < 1) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(300));
            }
            std::thread::sleep(Duration::from_secs(4));
            show(log);
            let lines = log.recent();
            assert!(lines.iter().any(|l| l.contains("window: download blocked host=(data)")), "data: download was not blocked by the handler: {lines:?}");
            assert_eq!(control.downloads_blocked.load(Ordering::SeqCst), lines.iter().filter(|l| l.contains("window: download blocked")).count());
            // the second (blob:) download never started: either the handler or the permission denial stopped it
            assert!(
                lines.iter().any(|l| l.contains("download blocked host=127.0.0.1") || (l.contains("permission kind=7 host=127.0.0.1") && l.contains("DENIED"))),
                "the blob: download was not stopped: {lines:?}"
            );
            assert!(!lines.iter().any(|l| l.contains("code-sbx-test") || l.contains("Y29kZS1zYngt")), "download content must never be logged");
            assert!(present(&dir).is_empty(), "a download reached the Downloads folder: {:?}", present(&dir));
            // F5: a 407 challenge, answered by the window, then the tunnel's decision on the page's requests
            assert!(lines.iter().any(|l| l.contains("407 proxy credential missing")), "no 407 challenge seen: {lines:?}");
            assert!(lines.iter().any(|l| l.contains("window: proxy credential supplied")), "the window did not answer the challenge: {lines:?}");
            assert!(
                lines.iter().any(|l| l.starts_with("tunnel") && l.contains("sbx-auth-probe") && (l.contains("CONNECT") || l.contains("GET http"))),
                "the page's request did not get through the proxy credential: {lines:?}"
            );
        });
        assert!(present(&dir).is_empty(), "a download reached the Downloads folder after the window closed: {:?}", present(&dir));
    }

    /// F3 open question: can HTML written into the workspace (by the sandbox) be served at the IDE origin
    /// (`vscode-remote-resource` in an iframe), and could such a page reach the host paste path? The page
    /// posts a paste request from inside the frame and reports what it sees; the host must not paste.
    #[test]
    #[ignore = "host: clipboard"]
    fn host_workspace_html_in_an_ide_origin_frame_cannot_request_a_paste() {
        // the clipboard is not touched: a (wrongly) accepted request would only read it, and the log would show it
        let ide_probe = format!(
            "(function(){{{PROBE_HELPERS}\
             window.addEventListener('message',function(e){{if(typeof e.data==='string'&&e.data.indexOf('sbxframe:')===0){{post(e.origin+' '+e.data.slice(9));}}}});\
             window.__sbxTkn='__TOKEN__';\
             var w=document.createElement('div');w.className='xterm';w.style.position='fixed';w.style.left='0';w.style.top='0';var t=document.createElement('textarea');t.className='xterm-helper-textarea';w.appendChild(t);document.body.appendChild(w);t.focus();window.__sbxT=t;\
             t.addEventListener('paste',function(e){{post('terminal paste '+(e.clipboardData.getData('text/plain')==='CODE-SBX TEST PASTE'?'MATCH':'OTHER'));}});}})();"
        );
        scenario("m009-ide-frame", false, &ide_probe, None, |control, udf, _proxy, log| {
            let dist = udf.parent().and_then(Path::parent).expect("dist").to_path_buf();
            // a page written into the workspace folder (the sandbox sees the same file as X:\codesbx-probe.html)
            let html = "<!doctype html><script>var r=['top='+(window.top===window),'origin='+location.origin,'webview-api='+typeof (window.chrome&&window.chrome.webview)];\
                try{window.chrome.webview.postMessage({type:'codesbx-paste-request'});r.push('request-posted');}catch(e){r.push('request-failed-'+e.name);}\
                try{window.chrome.webview.postMessage('from-frame-page');}catch(e){}\
                parent.postMessage('sbxframe:'+r.join(' '),'*');</script>";
            std::fs::write(dist.join("workspace").join("codesbx-probe.html"), html).unwrap();
            control.run_script(
                "(function(){var q=new URLSearchParams(location.search);var folder=q.get('folder')||'/x:/';var f=document.createElement('iframe');\
                 f.src='/vscode-remote-resource?path='+encodeURIComponent(folder+'codesbx-probe.html')+'&tkn='+encodeURIComponent(window.__sbxTkn);\
                 f.style.display='none';f.onload=function(){window.chrome.webview.postMessage('iframe onload');};document.body.appendChild(f);window.__sbxF=f;\
                 fetch(f.src).then(function(r){window.chrome.webview.postMessage('fetch '+r.status+' ct='+r.headers.get('content-type')+' xfo='+r.headers.get('x-frame-options')+' csp='+r.headers.get('content-security-policy'));return r.text();}).then(function(t){window.chrome.webview.postMessage('body-len '+t.length+' '+t.slice(0,60));}).catch(function(e){window.chrome.webview.postMessage('fetch failed '+e.name);});})();",
            );
            std::thread::sleep(Duration::from_secs(8));
            control.run_script("window.__sbxT.focus();");
            std::thread::sleep(Duration::from_secs(2));
            let m = control.messages_snapshot();
            for l in &m {
                println!("page: {l}");
            }
            let lines = log.recent();
            for l in lines.iter().filter(|l| l.contains("paste request") || l.contains("host paste")) {
                println!("{l}");
            }
            let served = m.iter().any(|x| x.contains("origin=http://127.0.0.1:"));
            println!("ANSWER: workspace HTML served at the IDE origin in an iframe: {served}");
            assert_eq!(control.messages_snapshot().iter().filter(|x| x.contains("terminal paste")).count(), 0, "a frame request produced a paste");
            assert_eq!(lines.iter().filter(|l| l.contains("host paste:")).count(), 0, "a frame request reached the clipboard read: {lines:?}");
            let _ = std::fs::remove_file(dist.join("workspace").join("codesbx-probe.html"));
        });
    }

    /// The File System Access API is closed in the IDE page and in a webview iframe: no picker function,
    /// no drop handle. `CODESBX_TEST_NO_FSA_SCRIPT=1` measures the browser switches alone (prints only).
    #[test]
    #[ignore = "host: file system access"]
    fn host_file_system_access_is_closed() {
        let only_switches = std::env::var("CODESBX_TEST_NO_FSA_SCRIPT").is_ok_and(|v| v == "1");
        let probe = |name: &str, post: &str| {
            format!(
                "var t=function(n,v){{{post}(n+' typeof='+typeof v);}};\
                 t('{name} showDirectoryPicker',window.showDirectoryPicker);t('{name} showOpenFilePicker',window.showOpenFilePicker);t('{name} showSaveFilePicker',window.showSaveFilePicker);\
                 var g=window.DataTransferItem&&DataTransferItem.prototype.getAsFileSystemHandle;t('{name} getAsFileSystemHandle',g);\
                 if(typeof g==='function'){{try{{var dt=new DataTransfer();dt.items.add(new File(['x'],'a.txt'));rep('{name} getAsFileSystemHandle call',dt.items[0].getAsFileSystemHandle(),{post});}}catch(e){{{post}('{name} getAsFileSystemHandle call THREW '+e.name);}}}}\
                 var inp=document.createElement('input');inp.type='file';{post}('{name} input webkitdirectory='+typeof inp.webkitdirectory+' showPicker='+typeof inp.showPicker+' files='+Object.prototype.toString.call(inp.files));"
            )
        };
        let ide_probe = format!(
            "(function(){{{PROBE_HELPERS}{}\
             window.addEventListener('message',function(e){{if(typeof e.data==='string'&&e.data.indexOf('sbxframe:')===0){{post(e.origin+' '+e.data.slice(9));}}}});}})();",
            probe("ide", "post")
        );
        let frame_probe = format!(
            "(function(){{try{{if(!/\\.vscode-cdn\\.net$/.test(location.hostname)){{return;}}{PROBE_HELPERS}{}}}catch(e){{}}}})();",
            probe("frame", "fpost")
        );
        scenario("m009-fsa", false, &ide_probe, Some(frame_probe), |control, _udf, _proxy, log| {
            let m = wait_for(control, "page and frame probe results", |m| {
                let has = |s: &str| m.iter().any(|x| x.contains(s));
                has("ide showDirectoryPicker typeof=") && has("ide input ") && has("frame showDirectoryPicker typeof=") && has("frame input ")
            });
            for l in &m {
                println!("page: {l}");
            }
            std::thread::sleep(Duration::from_secs(1));
            let m = control.messages_snapshot();
            let lines = log.recent();
            for l in lines.iter().filter(|l| l.contains("FSA-BLOCK")) {
                println!("{l}");
            }
            for layer in ["browser-switch", "permission-deny", "injected-stubs", "profile-wipe"] {
                assert!(lines.iter().any(|l| l.contains(&format!("FSA-BLOCK {layer} APPLIED"))), "layer {layer} not logged: {lines:?}");
            }
            if only_switches {
                println!("SWITCHES-ONLY run: results printed above, nothing asserted");
                return;
            }
            for who in ["ide", "frame"] {
                for api in ["showDirectoryPicker", "showOpenFilePicker", "showSaveFilePicker"] {
                    let want = format!("{who} {api} typeof=undefined");
                    assert!(m.iter().any(|x| x.contains(&want)), "{want} missing in {m:?}");
                }
                let g = m.iter().find(|x| x.contains(&format!("{who} getAsFileSystemHandle typeof="))).cloned().unwrap_or_default();
                if g.ends_with("typeof=function") {
                    let c = m.iter().find(|x| x.contains(&format!("{who} getAsFileSystemHandle call"))).cloned().unwrap_or_default();
                    assert!(c.contains("REJECTED NotAllowedError code-sbx: local file system access is disabled"), "drop handle not refused: {c}");
                } else {
                    assert!(g.ends_with("typeof=undefined"), "{g}");
                }
                // a plain file input gives File objects (FileList), never handles
                assert!(m.iter().any(|x| x.contains(&format!("{who} input ")) && x.contains("files=[object FileList]")));
            }
            assert!(m.iter().any(|x| x.contains(".vscode-cdn.net ")), "the frame answered from a webview host");
        });
    }

    /// Webviews keep working after any number of top-page navigations (Open Folder) and reloads: after every
    /// top load a webview iframe (valid origin hash) loads, registers its service worker and reports.
    #[test]
    #[ignore = "host: webview reload"]
    fn host_webviews_survive_top_page_navigations() {
        let frame_probe = r#"(function(){try{
var ide=(location.hostname==='127.0.0.1'&&window.top===window);
var post=function(s){try{window.chrome.webview.postMessage(String(s));}catch(e){}};
if(ide){
  window.addEventListener('message',function(e){
    if(typeof e.data==='string'&&e.data.indexOf('sbxframe:')===0){post(e.origin.slice(-15)+' '+e.data.slice(9));}
    else if(e.data&&e.data.channel==='webview-ready'){post('ide webview-ready');}
  });
  var made=0;
  var mk=function(){
    var id='probefixed';made++;
    crypto.subtle.digest('sha-256',new TextEncoder().encode(JSON.stringify({parentOrigin:location.origin,salt:id}))).then(function(h){
      var hex=Array.prototype.map.call(new Uint8Array(h),function(b){return b.toString(16).padStart(2,'0');}).join('');
      var host=BigInt('0x'+hex).toString(32).padStart(52,'0');
      var f=document.createElement('iframe');f.style.display='none';
      f.src='https://'+host+'.vscode-cdn.net__CDN_PREFIX__index.html?id='+id+'&origin='+id+'&parentOrigin='+encodeURIComponent(location.origin)+'&swVersion=6&platform=electron&extensionId=google.google-antigravity&remoteAuthority=&vscode-resource-base-authority=vscode-resource.vscode-cdn.net';
      document.body.appendChild(f);post('ide webview-iframe-added');
    });
  };
  var arm=function(){ if(document.body){ setTimeout(mk,6000); } else { setTimeout(arm,200); } };
  arm();
} else if(/\.vscode-cdn\.net$/.test(location.hostname)){
  var fp=function(s){try{window.parent.postMessage('sbxframe:'+s,'*');}catch(e){}};
  var name=location.pathname.split('/').pop();
  if(name==='index.html'){
    fp('frame-doc index.html');
    window.addEventListener('load',function(){setTimeout(function(){
      navigator.serviceWorker.getRegistration().then(function(r){fp('frame-sw '+(r?(r.active?'active':(r.installing?'installing':'waiting')):'none')+' controlled='+(!!navigator.serviceWorker.controller));},function(e){fp('frame-sw ERR '+e.name);});
    },4000);});
  }
}
}catch(e){}})();"#
            .to_string();
        let count = |m: &[String], s: &str| m.iter().filter(|x| x.contains(s)).count();
        let top_loads = |log: &Arc<NetLog>| {
            log.recent().iter().filter(|l| l.contains("navigation completed: host=127.0.0.1") && l.contains("success=true")).count()
        };
        scenario("m009-reload", false, "", Some(frame_probe), |control, _udf, _proxy, log| {
            let rounds = 3usize;
            for round in 0..rounds {
                let m = wait_for(control, &format!("webview frame #{} registered its service worker", round + 1), |m| {
                    count(m, "frame-sw active") > round
                });
                println!("round {round}: frames={} sw-active={} webview-ready={}", count(&m, "frame-doc index.html"), count(&m, "frame-sw active"), count(&m, "ide webview-ready"));
                assert_eq!(count(&m, "frame-doc index.html"), round + 1, "one webview document per top load: {m:?}");
                if round + 1 < rounds {
                    let before = top_loads(log);
                    // Open Folder: the workbench navigates the top page to another ?folder=
                    let js = if round == 0 {
                        format!("(function(){{var u=new URL(location.href);u.searchParams.set('folder','/x:/other{round}');location.href=u.href;}})();")
                    } else {
                        "location.reload();".to_string()
                    };
                    control.run_script(&js);
                    let until = Instant::now() + Duration::from_secs(60);
                    while top_loads(log) <= before {
                        assert!(Instant::now() < until, "the top page did not reload: {:?}", log.recent());
                        std::thread::sleep(Duration::from_millis(300));
                    }
                }
            }
            let lines = log.recent();
            for l in lines.iter().filter(|l| l.contains("webview host")) {
                println!("{l}");
            }
            assert!(!lines.iter().any(|l| l.contains("webview host") && l.contains("answered=0")), "a webview host request was not answered");
            assert!(
                !lines.iter().any(|l| l.contains("webview host") && l.contains("other (404)")),
                "a webview host request was answered 404"
            );
        });
    }

    fn window_checks(control: &Arc<WindowControl>, udf: &Path, proxy: u16, _log: &Arc<NetLog>) {
        let udf = udf.to_path_buf();
        // no remote debugging port: no argument, no DevToolsActivePort file, no listener of our browser processes
        let (pids, cmds, listen) = our_webview_processes(&udf);
        assert!(!pids.is_empty(), "no msedgewebview2 process of ours found (query)");
        for c in &cmds {
            let l = c.to_ascii_lowercase();
            assert!(!l.contains("remote-debugging"), "debugging argument in a browser command line");
        }
        assert!(
            cmds.iter().any(|c| c.contains("--proxy-server=http://127.0.0.1:") && c.contains(&format!("127.0.0.1:{proxy}"))),
            "the browser was not started with our proxy"
        );
        assert!(listen.is_empty(), "our browser processes listen on TCP ports {listen:?}");
        let mut stack = vec![udf.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                assert!(!p.file_name().is_some_and(|n| n == "DevToolsActivePort"), "{} exists", p.display());
                if p.is_dir() && stack.len() < 200 && p.components().count() < udf.components().count() + 4 {
                    stack.push(p);
                }
            }
        }
        println!("browser processes: {} (pids {pids:?}), listeners owned: {listen:?}, remote-debugging args: none", pids.len());
        let mapped = control.mapped_hosts.load(Ordering::SeqCst);
        println!("webview hosts mapped: {mapped}, cdn requests answered: {}", control.cdn_requests.load(Ordering::SeqCst));
        assert!(mapped >= 1 && control.cdn_requests.load(Ordering::SeqCst) >= 1, "the probe iframe did not reach the webview host hosting");
    }
}

#[cfg(test)]
mod proxy_auth_tests {
    use super::proxy_challenge;

    #[test]
    fn only_our_exact_proxy_origin_with_basic_is_answered() {
        let o = "http://127.0.0.1:5000";
        assert!(proxy_challenge("http://127.0.0.1:5000", "Basic realm=\"code-sbx\"", o));
        assert!(proxy_challenge("http://127.0.0.1:5000/", "basic realm=x", o));
        assert!(proxy_challenge("HTTP://127.0.0.1:5000/x", "  Basic", o));
        // a longer port or a longer host never matches
        assert!(!proxy_challenge("http://127.0.0.1:50001/", "Basic", o));
        assert!(!proxy_challenge("http://127.0.0.1:5000.evil.com/", "Basic", o));
        assert!(!proxy_challenge("http://127.0.0.1:500/", "Basic", o));
        assert!(!proxy_challenge("https://127.0.0.1:5000/", "Basic", o));
        assert!(!proxy_challenge("http://example.com/", "Basic realm=x", o));
        // other schemes are not answered
        assert!(!proxy_challenge("http://127.0.0.1:5000/", "Digest realm=x", o));
        assert!(!proxy_challenge("http://127.0.0.1:5000/", "Negotiate", o));
    }
}

#[cfg(test)]
mod link_dialog_tests {
    use super::*;
    use crate::link::{DECLINE_LIMIT, PROGRAM_BACKOFF, Refusal};
    use crate::window_rules::validate_external_url;

    fn queue(ctl: &WindowControl, url: &str, source: LinkSource, at: Instant) -> Result<(), Refusal> {
        ctl.gate.submit(validate_external_url(url).unwrap(), source, at)
    }

    #[test]
    fn ok_opens_exactly_the_validated_url_and_nothing_else() {
        let ctl = WindowControl::new();
        queue(&ctl, "https://ex\u{e4}mple.com:8443/p?q=1", LinkSource::Program, Instant::now()).unwrap();
        let line = answer_and_open(&ctl, Some(true), |_, _| panic!("no dialog")).unwrap();
        assert_eq!(*ctl.opened.lock().unwrap(), ["https://xn--exmple-cua.com:8443/p?q=1"]);
        assert!(line.contains("host=xn--exmple-cua.com") && line.contains("answer=yes") && !line.contains("q=1"), "{line}");
        // Cancel opens nothing
        queue(&ctl, "https://example.com/", LinkSource::Page, Instant::now() + Duration::from_secs(60)).unwrap();
        let line = answer_and_open(&ctl, Some(false), |_, _| panic!("no dialog")).unwrap();
        assert!(line.contains("answer=no"), "{line}");
        assert_eq!(ctl.opened.lock().unwrap().len(), 1);
        // nothing queued: nothing happens
        assert!(answer_and_open(&ctl, Some(true), |_, _| true).is_none());
        assert_eq!(ctl.opened.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_dialog_answer_comes_from_the_ask_callback_with_the_source() {
        let ctl = WindowControl::new();
        queue(&ctl, "https://example.com:9000/", LinkSource::Program, Instant::now()).unwrap();
        let mut seen = None;
        answer_and_open(&ctl, None, |l, s| {
            seen = Some((l.host.clone(), l.port, s));
            true
        });
        assert_eq!(seen, Some(("example.com".to_string(), Some(9000), LinkSource::Program)));
        assert_eq!(ctl.opened.lock().unwrap().len(), 1);
    }

    #[test]
    fn three_declined_program_requests_pause_program_requests_but_not_pages() {
        let ctl = WindowControl::new();
        let mut at = Instant::now();
        for _ in 0..DECLINE_LIMIT {
            at += Duration::from_secs(10);
            queue(&ctl, "https://example.com/", LinkSource::Program, at).unwrap();
            answer_and_open(&ctl, Some(false), |_, _| false);
        }
        let soon = Instant::now() + Duration::from_secs(20 + 10 * DECLINE_LIMIT as u64);
        assert_eq!(queue(&ctl, "https://example.com/", LinkSource::Program, soon), Err(Refusal::Backoff));
        // a page link still works
        queue(&ctl, "https://example.com/", LinkSource::Page, soon).unwrap();
        answer_and_open(&ctl, Some(false), |_, _| false);
        // after the pause it works again; OK resets the count
        let later = Instant::now() + Duration::from_secs(120) + PROGRAM_BACKOFF;
        queue(&ctl, "https://example.com/", LinkSource::Program, later).unwrap();
        answer_and_open(&ctl, Some(true), |_, _| true);
        assert!(ctl.opened.lock().unwrap().len() == 1);
    }
}
