//! M010 Step 3: the warnings the user sees for a system box attributed to the sandbox (rules row H26).
//!
//! * Badge: a small topmost, non-activating window of ours placed NEXT to the attributed box (never over it).
//!   It lives on its own UI thread with its own message loop (started on the first badge, event driven, no
//!   timers). Only the position of the attributed box (`GetWindowRect`) and the monitor it is on are read.
//! * Banner: the host tells the top-level IDE document to show a dismissible banner (`WindowControl::post_banner`
//!   -> ExecuteScript). Dismiss is handled inside the page; the page never sends anything back for it.
//!   Only the time and the (sanitised) program name go into the banner, never the box text.
//!
//! Both are driven by the watcher's [`WatchEvent`] sink: badge and banner only for `Attributed`, the badge is
//! removed on `Closed` and at [`Warnings::stop`]. Nothing here closes or touches a box (Step 5 is
//! `offender.rs`).

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

/// Shows a text in the IDE banner (`Warnings::notice_fn`).
pub type NoticeFn = Arc<dyn Fn(&str) + Send + Sync>;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, SYSTEMTIME, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_WORDBREAK, DeleteObject, DrawTextW, EndPaint,
    FillRect, FrameRect, GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromRect, PAINTSTRUCT, SelectObject, SetBkMode,
    SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, SetThreadDpiAwarenessContext};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW, GetWindowRect, HWND_TOPMOST, IDC_ARROW,
    IsWindow, LoadCursorW, MA_NOACTIVATE, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, RegisterClassExW, SW_SHOWNOACTIVATE,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetWindowPos, ShowWindow, TranslateMessage, UnregisterClassW, WM_APP, WM_ERASEBKGND,
    WM_MOUSEACTIVATE, WM_PAINT, WNDCLASSEXW, WS_BORDER, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};

use crate::to_wide;
use crate::watcher::{Sink, WatchEvent};
use crate::window::WindowControl;

/// Class name of the badge window (the host tests find it by this name).
pub const BADGE_CLASS: &str = "CodeSbxBadge";
/// At most this many badges at the same time.
pub const MAX_BADGES: usize = 8;
/// Element id of the banner in the IDE document.
pub const BANNER_ID: &str = "code-sbx-warning";
/// Boxes of the last minute are counted into one banner.
pub const BANNER_WINDOW: Duration = Duration::from_secs(60);
const BANNER_KEEP: usize = 64;

// ------------------------------------------------------------------ placement (pure)

/// A rectangle in screen pixels, `r` and `b` exclusive (like `RECT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub l: i32,
    pub t: i32,
    pub r: i32,
    pub b: i32,
}

impl Area {
    pub fn at(x: i32, y: i32, w: i32, h: i32) -> Area {
        Area { l: x, t: y, r: x + w, b: y + h }
    }

    pub fn width(&self) -> i32 {
        self.r - self.l
    }

    pub fn height(&self) -> i32 {
        self.b - self.t
    }

    pub fn intersects(&self, o: &Area) -> bool {
        self.l < o.r && o.l < self.r && self.t < o.b && o.t < self.b
    }

    pub fn contains(&self, o: &Area) -> bool {
        o.l >= self.l && o.t >= self.t && o.r <= self.r && o.b <= self.b
    }

    fn from_rect(r: &RECT) -> Area {
        Area { l: r.left, t: r.top, r: r.right, b: r.bottom }
    }
}

fn clamp_start(v: i32, len: i32, lo: i32, hi: i32) -> i32 {
    v.min(hi - len).max(lo)
}

/// Where the badge goes: directly above the box, else below, else beside it (right, then left), else in a
/// corner of the work area. The result lies inside `work` and never touches `boxr`; `None` when the box leaves
/// no room (the banner and the log still tell the user). `gap` is the distance to the box.
pub fn place_badge(boxr: Area, w: i32, h: i32, work: Area, gap: i32) -> Option<Area> {
    let (w, h) = (w.min(work.width()), h.min(work.height()));
    if w <= 0 || h <= 0 || boxr.width() <= 0 || boxr.height() <= 0 {
        return None;
    }
    let cx = clamp_start(boxr.l + (boxr.width() - w) / 2, w, work.l, work.r);
    let cy = clamp_start(boxr.t + (boxr.height() - h) / 2, h, work.t, work.b);
    let cands = [
        Area::at(cx, boxr.t - gap - h, w, h),
        Area::at(cx, boxr.b + gap, w, h),
        Area::at(boxr.r + gap, cy, w, h),
        Area::at(boxr.l - gap - w, cy, w, h),
        Area::at(work.l + gap, work.t + gap, w, h),
        Area::at(work.r - gap - w, work.t + gap, w, h),
        Area::at(work.l + gap, work.b - gap - h, w, h),
        Area::at(work.r - gap - w, work.b - gap - h, w, h),
    ];
    cands.into_iter().find(|c| work.contains(c) && !c.intersects(&boxr))
}

/// Badge size in pixels for a window DPI (96 = 100 %).
pub fn badge_size(dpi: u32) -> (i32, i32) {
    let d = dpi.clamp(96, 480) as i32;
    (460 * d / 96, 128 * d / 96)
}

// ------------------------------------------------------------------ texts (pure)

/// Program name made safe for display and for a script literal: letters, digits and a few punctuation marks
/// only, at most 64 chars, anything else becomes `?`.
pub fn safe_image(s: &str) -> String {
    let t: String = s
        .chars()
        .take(64)
        .map(|c| if c.is_alphanumeric() || " ._-()+[]#@~".contains(c) { c } else { '?' })
        .collect();
    let t = t.trim().to_string();
    if t.is_empty() { "unknown program".into() } else { t }
}

/// The text of the badge.
pub fn badge_text(image: &str) -> String {
    format!("This message comes from a program inside code-sbx ({image}). It cannot read your files. Do not type passwords into it.")
}

/// The text of the banner (`time` is the local time of the latest box; `count` boxes of the last minute).
pub fn banner_text(time: &str, image: &str, count: usize, mixed: bool) -> String {
    if count <= 1 {
        format!("{time} \u{2014} a program inside code-sbx ({image}) opened a system message box. It cannot read your files. Do not type passwords into it.")
    } else if mixed {
        format!(
            "{time} \u{2014} {count} system message boxes from programs inside code-sbx in the last minute (latest: {image}). They cannot read your files. Do not type passwords into them."
        )
    } else {
        format!(
            "{time} \u{2014} {count} system message boxes from {image} in the last minute (a program inside code-sbx). They cannot read your files. Do not type passwords into them."
        )
    }
}

/// The banner text after a repeat offender was ended (M010 Step 5).
pub fn ended_text(image: &str) -> String {
    format!("code-sbx ended {image} because it kept opening system message boxes.")
}

/// A JavaScript string literal for `s` in which every character outside `[A-Za-z0-9 ._-]` is a `\uXXXX`
/// escape (so no quote, backslash, angle bracket or line break can ever get through).
pub fn js_literal(s: &str) -> String {
    let mut out = String::from("\"");
    let mut buf = [0u16; 2];
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || " ._-".contains(c) {
            out.push(c);
        } else {
            for u in c.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{:04x}", u));
            }
        }
    }
    out.push('"');
    out
}

const BANNER_JS: &str = r#"(function(t){try{var d=document,id='code-sbx-warning',e=d.getElementById(id);if(!e){e=d.createElement('div');e.id=id;e.setAttribute('role','alert');e.style.cssText='position:fixed;right:16px;bottom:34px;z-index:2147483647;max-width:540px;display:flex;gap:12px;align-items:flex-start;padding:10px 14px;background:#fff4d6;color:#2b2100;border:1px solid #c77700;border-left:6px solid #c77700;border-radius:4px;box-shadow:0 2px 10px rgba(0,0,0,.4);font:13px/1.45 "Segoe UI",system-ui,sans-serif;';var s=d.createElement('span');s.id=id+'-text';s.style.cssText='flex:1;';var b=d.createElement('button');b.textContent='Dismiss';b.style.cssText='flex:none;padding:2px 10px;cursor:pointer;background:#fff;color:#2b2100;border:1px solid #c77700;border-radius:3px;font:inherit;';b.addEventListener('click',function(){var x=d.getElementById(id);if(x){x.remove();}});e.appendChild(s);e.appendChild(b);(d.body||d.documentElement).appendChild(e);}d.getElementById(id+'-text').textContent=t;}catch(x){}})(__TEXT__);"#;

/// The script the host runs in the top-level IDE document: creates or updates the one banner element.
pub fn banner_script(text: &str) -> String {
    BANNER_JS.replace("__TEXT__", &js_literal(text))
}

/// Counts the boxes of the last minute so a burst updates ONE banner.
#[derive(Default)]
pub struct BannerState {
    recent: VecDeque<(Instant, String)>,
}

impl BannerState {
    /// Note one more box; returns (boxes in the last minute including this one, more than one program).
    pub fn note(&mut self, now: Instant, image: &str) -> (usize, bool) {
        self.recent.push_back((now, image.to_string()));
        while self.recent.front().is_some_and(|(t, _)| now.saturating_duration_since(*t) > BANNER_WINDOW) || self.recent.len() > BANNER_KEEP {
            self.recent.pop_front();
        }
        let mixed = self.recent.iter().any(|(_, i)| i != image);
        (self.recent.len(), mixed)
    }
}

/// `HH:MM:SS` local time.
pub fn local_hms() -> String {
    let mut t: SYSTEMTIME = unsafe { zeroed() };
    unsafe { GetLocalTime(&raw mut t) };
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}

// ------------------------------------------------------------------ badge windows

enum Cmd {
    Show { id: u64, box_hwnd: isize, image: String },
    Remove { id: u64 },
    Stop,
}

struct Running {
    tid: u32,
    join: JoinHandle<()>,
    queue: Arc<Mutex<VecDeque<Cmd>>>,
}

#[derive(Default)]
struct HostState {
    thread: Option<Running>,
    stopped: bool,
}

/// Owner of the badge UI thread. The thread starts with the first badge and ends at [`BadgeHost::stop`].
pub struct BadgeHost {
    enabled: bool,
    state: Mutex<HostState>,
}

const WM_APP_CMD: u32 = WM_APP + 1;

impl BadgeHost {
    pub fn new(enabled: bool) -> BadgeHost {
        BadgeHost { enabled, state: Mutex::new(HostState::default()) }
    }

    /// A badge for the attributed box `box_hwnd` (ignored when this box already has one or 8 are up).
    pub fn show(&self, id: u64, box_hwnd: isize, image: &str) {
        self.send(Cmd::Show { id, box_hwnd, image: image.to_string() });
    }

    /// The box is gone: its badge goes with it.
    pub fn remove(&self, id: u64) {
        self.send(Cmd::Remove { id });
    }

    fn send(&self, cmd: Cmd) {
        if !self.enabled {
            return;
        }
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.stopped {
            return;
        }
        if g.thread.is_none() {
            if !matches!(cmd, Cmd::Show { .. }) {
                return;
            }
            match spawn_ui_thread() {
                Ok(r) => g.thread = Some(r),
                Err(e) => {
                    eprintln!("code-sbx: warning: the badge window thread did not start ({e})");
                    g.stopped = true;
                    return;
                }
            }
        }
        if let Some(r) = g.thread.as_ref() {
            r.queue.lock().unwrap_or_else(|e| e.into_inner()).push_back(cmd);
            unsafe { PostThreadMessageW(r.tid, WM_APP_CMD, 0, 0) };
        }
    }

    /// Remove every badge and end the thread (idempotent).
    pub fn stop(&self) {
        let r = {
            let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
            g.stopped = true;
            g.thread.take()
        };
        if let Some(r) = r {
            r.queue.lock().unwrap_or_else(|e| e.into_inner()).push_back(Cmd::Stop);
            unsafe { PostThreadMessageW(r.tid, WM_APP_CMD, 0, 0) };
            let _ = r.join.join();
        }
    }
}

impl Drop for BadgeHost {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_ui_thread() -> Result<Running, String> {
    let queue: Arc<Mutex<VecDeque<Cmd>>> = Arc::new(Mutex::new(VecDeque::new()));
    let (tx, rx) = channel::<Result<u32, String>>();
    let q = queue.clone();
    let join = std::thread::Builder::new()
        .name("code-sbx-badge".into())
        .spawn(move || ui_thread(q, tx))
        .map_err(|e| format!("spawn failed: {e}"))?;
    match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(tid)) => Ok(Running { tid, join, queue }),
        Ok(Err(e)) => {
            let _ = join.join();
            Err(e)
        }
        Err(_) => {
            queue.lock().unwrap_or_else(|e| e.into_inner()).push_back(Cmd::Stop);
            // it may have reported just after the timeout and already be waiting for messages: wake it
            if let Ok(Ok(tid)) = rx.try_recv() {
                unsafe { PostThreadMessageW(tid, WM_APP_CMD, 0, 0) };
            }
            Err("the badge thread did not report back".into())
        }
    }
}

#[derive(Clone)]
struct BadgeData {
    text: Vec<u16>,
    dpi: u32,
}

#[derive(Default)]
struct UiState {
    by_hwnd: HashMap<isize, BadgeData>,
    by_id: HashMap<u64, isize>,
}

thread_local! {
    static UI: RefCell<UiState> = RefCell::new(UiState::default());
}

fn ui_thread(queue: Arc<Mutex<VecDeque<Cmd>>>, ready: std::sync::mpsc::Sender<Result<u32, String>>) {
    unsafe {
        // physical pixels for the box rectangle and the monitor work area, whatever the process default is
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let class = to_wide(BADGE_CLASS);
        let inst = GetModuleHandleW(null());
        let mut wc: WNDCLASSEXW = zeroed();
        wc.cbSize = size_of::<WNDCLASSEXW>() as u32;
        wc.lpfnWndProc = Some(badge_proc);
        wc.hInstance = inst;
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.lpszClassName = class.as_ptr();
        if RegisterClassExW(&wc) == 0 {
            let _ = ready.send(Err(format!("RegisterClassExW failed: {}", windows_sys::Win32::Foundation::GetLastError())));
            return;
        }
        let mut msg: MSG = zeroed();
        PeekMessageW(&raw mut msg, null_mut(), 0, 0, PM_NOREMOVE); // the queue exists before the id is handed out
        // nobody waits any more (spawn gave up) or a Stop is already queued: skip the loop and clean up
        let abandoned = ready.send(Ok(GetCurrentThreadId())).is_err()
            || queue.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|c| matches!(c, Cmd::Stop));
        'outer: while !abandoned && GetMessageW(&raw mut msg, null_mut(), 0, 0) > 0 {
            if msg.hwnd.is_null() && msg.message == WM_APP_CMD {
                let cmds: Vec<Cmd> = queue.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect();
                for c in cmds {
                    match c {
                        Cmd::Show { id, box_hwnd, image } => show_badge(id, box_hwnd, &image, inst),
                        Cmd::Remove { id } => remove_badge(id),
                        Cmd::Stop => break 'outer,
                    }
                }
                continue;
            }
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
        let all: Vec<isize> = UI.with(|u| u.borrow().by_hwnd.keys().copied().collect());
        for h in all {
            DestroyWindow(h as HWND);
        }
        UI.with(|u| *u.borrow_mut() = UiState::default());
        UnregisterClassW(class.as_ptr(), inst);
    }
}

fn remove_badge(id: u64) {
    let h = UI.with(|u| {
        let mut u = u.borrow_mut();
        let h = u.by_id.remove(&id);
        if let Some(h) = h {
            u.by_hwnd.remove(&h);
        }
        h
    });
    if let Some(h) = h {
        unsafe { DestroyWindow(h as HWND) };
    }
}

/// Position of the attributed box and the work area of its monitor (the only things read about the box).
unsafe fn box_geometry(box_hwnd: HWND) -> Option<(Area, Area, u32)> {
    unsafe {
        if IsWindow(box_hwnd) == 0 {
            return None;
        }
        let mut r: RECT = zeroed();
        if GetWindowRect(box_hwnd, &raw mut r) == 0 {
            return None;
        }
        let mon = MonitorFromRect(&raw const r, MONITOR_DEFAULTTONEAREST);
        let mut mi: MONITORINFO = zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        if mon.is_null() || GetMonitorInfoW(mon, &raw mut mi) == 0 {
            return None;
        }
        Some((Area::from_rect(&r), Area::from_rect(&mi.rcWork), GetDpiForWindow(box_hwnd)))
    }
}

fn show_badge(id: u64, box_hwnd: isize, image: &str, inst: windows_sys::Win32::Foundation::HINSTANCE) {
    let (count, known) = UI.with(|u| {
        let u = u.borrow();
        (u.by_hwnd.len(), u.by_id.contains_key(&id))
    });
    if known || count >= MAX_BADGES {
        return;
    }
    unsafe {
        let Some((boxr, work, dpi)) = box_geometry(box_hwnd as HWND) else { return };
        let dpi = dpi.max(96);
        let (w, h) = badge_size(dpi);
        let gap = 8 * dpi as i32 / 96;
        let Some(pos) = place_badge(boxr, w, h, work, gap) else { return };
        let class = to_wide(BADGE_CLASS);
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
            class.as_ptr(),
            to_wide("code-sbx warning").as_ptr(),
            WS_POPUP | WS_BORDER,
            pos.l,
            pos.t,
            pos.width(),
            pos.height(),
            null_mut(),
            null_mut(),
            inst,
            null(),
        );
        if hwnd.is_null() {
            return;
        }
        UI.with(|u| {
            let mut u = u.borrow_mut();
            u.by_hwnd.insert(hwnd as isize, BadgeData { text: badge_text(image).encode_utf16().collect(), dpi });
            u.by_id.insert(id, hwnd as isize);
        });
        SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    }
}

const COL_BG: u32 = 0x00D6_F4FF; // #fff4d6 (BGR)
const COL_TEXT: u32 = 0x0000_212B; // #2b2100
const COL_ACCENT: u32 = 0x0000_77C7; // #c77700

unsafe fn paint(hwnd: HWND, data: Option<BadgeData>) {
    unsafe {
        let mut ps: PAINTSTRUCT = zeroed();
        let hdc = BeginPaint(hwnd, &raw mut ps);
        if let (false, Some(d)) = (hdc.is_null(), data) {
            let mut rc: RECT = zeroed();
            GetClientRect(hwnd, &raw mut rc);
            let s = d.dpi as i32;
            let px = |v: i32| v * s / 96;
            let bg = CreateSolidBrush(COL_BG);
            let accent = CreateSolidBrush(COL_ACCENT);
            FillRect(hdc, &raw const rc, bg);
            let bar = RECT { left: 0, top: 0, right: px(8), bottom: rc.bottom };
            FillRect(hdc, &raw const bar, accent);
            FrameRect(hdc, &raw const rc, accent);
            SetBkMode(hdc, TRANSPARENT as i32);
            SetTextColor(hdc, COL_TEXT);
            let face = to_wide("Segoe UI");
            let head = CreateFontW(-px(17), 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, face.as_ptr());
            let body = CreateFontW(-px(15), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, face.as_ptr());
            let old = SelectObject(hdc, head);
            let mut hr = RECT { left: px(20), top: px(8), right: rc.right - px(10), bottom: px(32) };
            let title = to_wide("code-sbx warning");
            DrawTextW(hdc, title.as_ptr(), -1, &raw mut hr, DT_LEFT | DT_NOPREFIX | DT_SINGLELINE);
            SelectObject(hdc, body);
            let mut br = RECT { left: px(20), top: px(34), right: rc.right - px(10), bottom: rc.bottom - px(6) };
            DrawTextW(hdc, d.text.as_ptr(), d.text.len() as i32, &raw mut br, DT_LEFT | DT_NOPREFIX | DT_WORDBREAK);
            SelectObject(hdc, old);
            DeleteObject(head);
            DeleteObject(body);
            DeleteObject(bg);
            DeleteObject(accent);
        }
        EndPaint(hwnd, &raw const ps);
    }
}

unsafe extern "system" fn badge_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            // a click never activates the badge (no focus, no keyboard input); it is also not a button
            WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                let data = UI.with(|u| u.try_borrow().ok().and_then(|u| u.by_hwnd.get(&(hwnd as isize)).cloned()));
                paint(hwnd, data);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
}

// ------------------------------------------------------------------ the sink

/// Badge and banner for the watcher's events. Create it before the watcher, pass [`Warnings::sink`] to it and
/// call [`Warnings::stop`] after the watcher stopped.
pub struct Warnings {
    badges: Arc<BadgeHost>,
    banner: Arc<Mutex<BannerState>>,
    post: Option<Arc<dyn Fn(String) + Send + Sync>>,
}

impl Warnings {
    /// Real use: badges on, banner delivered to the IDE window of `control`.
    pub fn new(control: Option<Arc<WindowControl>>) -> Warnings {
        let post: Option<Arc<dyn Fn(String) + Send + Sync>> = control.map(|c| Arc::new(move |js: String| c.post_banner(js)) as Arc<dyn Fn(String) + Send + Sync>);
        Warnings::build(true, post)
    }

    /// Tests: no badge windows; banner scripts go to `post`.
    pub fn banner_only(post: Arc<dyn Fn(String) + Send + Sync>) -> Warnings {
        Warnings::build(false, Some(post))
    }

    fn build(badges: bool, post: Option<Arc<dyn Fn(String) + Send + Sync>>) -> Warnings {
        Warnings { badges: Arc::new(BadgeHost::new(badges)), banner: Arc::new(Mutex::new(BannerState::default())), post }
    }

    pub fn sink(&self) -> Sink {
        let badges = self.badges.clone();
        let banner = self.banner.clone();
        let post = self.post.clone();
        Arc::new(move |ev: &WatchEvent| match ev {
            WatchEvent::Attributed { info, culprit, .. } => {
                // the box text is deliberately not used here
                let image = safe_image(&culprit.image);
                badges.show(info.id, info.hwnd, &image);
                if let Some(post) = &post {
                    let (count, mixed) = banner.lock().unwrap_or_else(|e| e.into_inner()).note(Instant::now(), &image);
                    post(banner_script(&banner_text(&local_hms(), &image, count, mixed)));
                }
            }
            WatchEvent::Closed { info, .. } => badges.remove(info.id),
            WatchEvent::Unattributed { .. } => {}
        })
    }

    /// Shows `text` (already safe: program names go through [`safe_image`]) in the one IDE banner. `None`
    /// when there is no IDE window to tell.
    pub fn notice_fn(&self) -> Option<NoticeFn> {
        let post = self.post.clone()?;
        Some(Arc::new(move |text: &str| post(banner_script(text))))
    }

    pub fn stop(&self) {
        self.badges.stop();
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watcher::{BoxInfo, Confirmation, Culprit};

    fn a(l: i32, t: i32, r: i32, b: i32) -> Area {
        Area { l, t, r, b }
    }

    const WORK: Area = Area { l: 0, t: 0, r: 1920, b: 1040 };

    fn check(boxr: Area, work: Area) -> Area {
        let p = place_badge(boxr, 460, 128, work, 8).expect("a place");
        assert!(work.contains(&p), "{p:?} outside {work:?}");
        assert!(!p.intersects(&boxr), "{p:?} touches the box {boxr:?}");
        p
    }

    #[test]
    fn badge_goes_directly_above_the_box_when_there_is_room() {
        let bx = a(700, 400, 1100, 600);
        let p = check(bx, WORK);
        assert_eq!(p.b, bx.t - 8);
        assert_eq!(p.width(), 460);
        // centred over the box
        assert_eq!(p.l, 700 + (400 - 460) / 2);
    }

    #[test]
    fn badge_goes_below_when_there_is_no_room_above_and_beside_when_neither() {
        let top = a(700, 20, 1100, 200);
        let p = check(top, WORK);
        assert_eq!(p.t, top.b + 8, "below");
        // a box that fills the height: only the sides are left
        let tall = a(700, 0, 1100, 1040);
        let p = check(tall, WORK);
        assert!(p.l >= tall.r || p.r <= tall.l, "beside: {p:?}");
        // a box on the right edge: beside means the left side
        let right = a(1500, 0, 1920, 1040);
        let p = check(right, WORK);
        assert!(p.r <= right.l, "left of the box: {p:?}");
    }

    #[test]
    fn badge_is_clamped_to_the_work_area_and_never_covers_the_box() {
        // box in the top-left corner: above is impossible, below fits but must be pushed into the area
        let corner = a(0, 0, 300, 200);
        let p = check(corner, WORK);
        assert_eq!((p.l, p.t), (0, 208));
        // box at the right edge, below the badge still inside
        let edge = a(1700, 300, 1920, 500);
        let p = check(edge, WORK);
        assert!(p.r <= WORK.r && p.l >= 0);
        // a box that covers nearly the whole screen: a corner of the work area is used, or nothing
        let huge = a(0, 0, 1920, 1040);
        assert_eq!(place_badge(huge, 460, 128, WORK, 8), None);
        let nearly = a(0, 200, 1920, 1040);
        let p = check(nearly, WORK);
        assert!(p.b <= 200);
        // a badge larger than the work area shrinks to it
        let small = a(10, 10, 20, 20);
        let tiny_work = a(0, 0, 300, 100);
        let p = place_badge(small, 460, 128, tiny_work, 8);
        if let Some(p) = p {
            assert!(tiny_work.contains(&p) && !p.intersects(&small));
        }
        assert_eq!(place_badge(a(0, 0, 0, 0), 460, 128, WORK, 8), None, "an empty box rectangle is refused");
    }

    #[test]
    fn placement_works_on_a_second_monitor_left_and_above_the_primary() {
        // monitor 2 to the left of the primary (negative x) and one above it (negative y)
        let left = a(-1920, 0, 0, 1040);
        let p = check(a(-1000, 500, -600, 700), left);
        assert!(p.r <= 0 && p.l >= -1920);
        // box near the right edge of the left monitor: stays on that monitor
        let p = check(a(-300, 40, -10, 240), left);
        assert!(left.contains(&p));
        let above = a(0, -1080, 1920, -40);
        let p = check(a(100, -1000, 500, -800), above);
        assert!(above.contains(&p));
        // a box that straddles two monitors uses the work area of the monitor the caller picked
        let p = check(a(-100, 300, 300, 500), WORK);
        assert!(WORK.contains(&p));
    }

    #[test]
    fn placement_never_intersects_over_a_sweep_of_boxes() {
        let mut n = 0;
        for x in (-200..2000).step_by(97) {
            for y in (-100..1100).step_by(83) {
                for (w, h) in [(120, 90), (400, 200), (900, 700), (1900, 1000), (50, 1040)] {
                    let bx = a(x, y, x + w, y + h);
                    for work in [WORK, a(-1920, 0, 0, 1040), a(0, 0, 800, 600)] {
                        if let Some(p) = place_badge(bx, 460, 128, work, 8) {
                            assert!(work.contains(&p) && !p.intersects(&bx), "{bx:?} in {work:?} -> {p:?}");
                            n += 1;
                        }
                    }
                }
            }
        }
        assert!(n > 500, "{n}");
    }

    #[test]
    fn size_follows_the_dpi() {
        assert_eq!(badge_size(96), (460, 128));
        assert_eq!(badge_size(192), (920, 256));
        assert_eq!(badge_size(0), (460, 128));
    }

    #[test]
    fn badge_and_banner_text() {
        assert_eq!(
            badge_text("powershell.exe"),
            "This message comes from a program inside code-sbx (powershell.exe). It cannot read your files. Do not type passwords into it."
        );
        let one = banner_text("12:34:56", "powershell.exe", 1, false);
        assert_eq!(
            one,
            "12:34:56 \u{2014} a program inside code-sbx (powershell.exe) opened a system message box. It cannot read your files. Do not type passwords into it."
        );
        let three = banner_text("12:34:56", "powershell.exe", 3, false);
        assert!(three.contains("3 system message boxes from powershell.exe in the last minute"), "{three}");
        let mixed = banner_text("12:34:56", "node.exe", 4, true);
        assert!(mixed.contains("4 system message boxes from programs inside code-sbx") && mixed.contains("latest: node.exe"), "{mixed}");
    }

    #[test]
    fn image_names_and_literals_are_escaped() {
        assert_eq!(safe_image("powershell.exe"), "powershell.exe");
        assert_eq!(safe_image("a\"b'c<d>\\e\n"), "a?b?c?d??e?");
        assert_eq!(safe_image(""), "unknown program");
        assert_eq!(safe_image(&"x".repeat(200)).len(), 64);
        let lit = js_literal("a\"b\\c</script>\n\u{2014}\u{1F600}'");
        assert!(lit.starts_with('"') && lit.ends_with('"'));
        let inner = &lit[1..lit.len() - 1];
        assert!(!inner.contains('"') && inner.matches('\\').count() == inner.matches("\\u").count(), "{lit}");
        assert!(!lit.contains('<') && !lit.contains('\n') && !lit.contains('\'') && lit.is_ascii(), "{lit}");
        assert!(lit.contains("\\u2014") && lit.contains("\\ud83d\\ude00"), "{lit}");
        // the script embeds exactly one literal and has no placeholder left
        let js = banner_script("12:00:00 \u{2014} x");
        assert!(!js.contains("__TEXT__") && js.contains("code-sbx-warning") && js.ends_with(");"), "{js}");
        assert!(js.contains("\\u2014"), "{js}");
        // no host channel in the banner script
        assert!(!js.contains("postMessage") && !js.contains("chrome.webview") && !js.contains("fetch(") && !js.contains("innerHTML"), "{js}");
    }

    #[test]
    fn a_burst_updates_one_banner_with_a_count_and_the_window_slides() {
        let mut st = BannerState::default();
        let t0 = Instant::now();
        assert_eq!(st.note(t0, "powershell.exe"), (1, false));
        assert_eq!(st.note(t0 + Duration::from_secs(10), "powershell.exe"), (2, false));
        assert_eq!(st.note(t0 + Duration::from_secs(20), "powershell.exe"), (3, false));
        assert_eq!(st.note(t0 + Duration::from_secs(30), "node.exe"), (4, true));
        // 61 s after the first, the first two are gone
        assert_eq!(st.note(t0 + Duration::from_secs(80), "node.exe"), (3, true));
        assert_eq!(st.note(t0 + Duration::from_secs(200), "node.exe"), (1, false));
        // memory stays bounded
        let mut st = BannerState::default();
        for i in 0..1000u64 {
            st.note(t0 + Duration::from_millis(i), "a.exe");
        }
        assert!(st.recent.len() <= BANNER_KEEP);
    }

    fn info(id: u64) -> BoxInfo {
        BoxInfo { id, hwnd: 0x1234, csrss_pid: 600, shown_tick: 1, time: "t".into() }
    }

    fn culprit(image: &str) -> Culprit {
        Culprit { pid: 10, created: 1, image: image.into(), tid: 7, wait_time: 5 }
    }

    #[test]
    fn the_sink_warns_for_attributed_boxes_only_and_never_uses_the_box_text() {
        let scripts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let s2 = scripts.clone();
        let w = Warnings::banner_only(Arc::new(move |js| s2.lock().unwrap().push(js)));
        let sink = w.sink();
        sink(&WatchEvent::Unattributed { info: info(1), why: "none".into(), decided_ms: 220 });
        sink(&WatchEvent::Closed { info: info(1), culprit: None, open_ms: 5, confirmation: Confirmation::NotApplicable });
        assert!(scripts.lock().unwrap().is_empty(), "no banner for an unattributed box");
        let attributed = |id, image: &str| WatchEvent::Attributed {
            info: info(id),
            culprit: culprit(image),
            text: "SECRET BOX TEXT \"</script>".into(),
            decided_ms: 230,
        };
        sink(&attributed(2, "powershell.exe"));
        sink(&attributed(3, "powershell.exe"));
        let got = scripts.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        for js in &got {
            assert!(!js.contains("SECRET") && !js.contains("script>"), "box text must not reach the banner: {js}");
        }
        // the literal is escaped: spaces stay, so look for a word of the text
        assert!(got[0].contains("powershell.exe") && got[0].contains("opened a system message box"), "{}", got[0]);
        assert!(got[1].contains("2 system message boxes from powershell.exe in the last minute"), "{}", got[1]);
        // an odd image name cannot break out of the literal
        sink(&attributed(4, "x\");alert(1);//.exe"));
        let last = scripts.lock().unwrap().last().unwrap().clone();
        assert!(!last.contains("alert(1)") && last.contains("alert\\u0028"), "{last}");
        w.stop();
    }

    #[test]
    fn badge_host_without_windows_is_inert_and_stops_cleanly() {
        let h = BadgeHost::new(false);
        h.show(1, 1, "a.exe");
        h.remove(1);
        h.stop();
        // a real host with a window handle that does not exist: no badge, the thread still stops
        let h = BadgeHost::new(true);
        h.remove(9); // nothing to remove: no thread is started for it
        assert!(h.state.lock().unwrap().thread.is_none());
        h.show(2, 0x7fff_fff0, "a.exe");
        h.stop();
        h.show(3, 0x7fff_fff0, "a.exe");
        assert!(h.state.lock().unwrap().thread.is_none(), "stopped hosts stay stopped");
    }
}
