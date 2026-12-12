//! M015 Step 2: the calm start-failure dialog (own window, not `MessageBox` / `TaskDialogIndirect`).
//!
//! Why an own dialog: it renders the same everywhere and can be captured for screenshots. `code-sbx.exe`
//! carries the Common-Controls v6 manifest dependency, so the standard controls are themed; test binaries
//! carry none (the screenshot helper activates the same manifest through an activation context).
//!
//! * Runs on its own thread with per-monitor DPI v2; the layout is computed from the DPI (and again on
//!   `WM_DPICHANGED`), the font is the Windows message font (`startscreen::ui_font`).
//! * Plain system look (system colours, standard BUTTON / STATIC / EDIT controls), centred on the monitor of
//!   the cursor, topmost, closes with Esc (cancel), Enter = the default button, Tab moves between buttons.
//! * [`show`] returns the id of the pressed button.

use std::cell::RefCell;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DT_CALCRECT, DT_LEFT, DT_NOPREFIX, DT_WORDBREAK, DeleteObject, DrawTextW, GetDC, GetMonitorInfoW, HFONT,
    MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint, ReleaseDC, SelectObject,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::UI::Controls::{ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx};
use windows_sys::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, SetThreadDpiAwarenessContext};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::to_wide;

pub const ID_TRY_AGAIN: i32 = 201;
pub const ID_DETAILS: i32 = 202;
pub const ID_CLOSE: i32 = 203;
pub const ID_REPORT: i32 = 204;
pub const ID_BACK: i32 = 205;

const CLASS: &str = "CodeSbxCalmDialog";
/// `COLOR_BTNFACE`
const COLOR_BTNFACE_INDEX: i32 = 15;
/// `SS_LEFT | SS_NOPREFIX` (a plain left-aligned label that keeps `&`)
const SS_NOPREFIX_STYLE: u32 = 0x80;
/// `DM_GETDEFID` answer flag
const DC_HASDEFID: isize = 0x534B;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Button {
    pub id: i32,
    pub label: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogSpec {
    pub title: String,
    pub text: String,
    /// left to right, right-aligned as a group
    pub buttons: Vec<Button>,
    /// Enter
    pub default_id: i32,
    /// Esc and the window's close button
    pub cancel_id: i32,
    /// the text goes into a read-only scrolling box (details) instead of a plain wrapped label
    pub scroll_text: bool,
}

/// Logical (96 dpi) sizes.
const MARGIN: i32 = 20;
const LABEL_W: i32 = 400;
const BOX_W: i32 = 520;
const BOX_H: i32 = 240;
const BTN_W: i32 = 104;
const BTN_H: i32 = 28;
const BTN_GAP: i32 = 8;
const BOTTOM: i32 = 16;

/// `v` logical pixels at `dpi`.
pub fn scaled(v: i32, dpi: u32) -> i32 {
    (v as f32 * dpi as f32 / 96.0).round() as i32
}

/// Client size at `dpi` for a label of `text_h` pixels height (the box uses a fixed height).
pub fn client_size(dpi: u32, scroll: bool, text_h: i32) -> (i32, i32) {
    let w = scaled(2 * MARGIN + if scroll { BOX_W } else { LABEL_W }, dpi);
    let th = if scroll { scaled(BOX_H, dpi) } else { text_h };
    (w, scaled(MARGIN, dpi) + th + scaled(MARGIN, dpi) + scaled(BTN_H, dpi) + scaled(BOTTOM, dpi))
}

#[derive(Default)]
struct Opts {
    #[cfg(test)]
    force_dpi: Option<u32>,
    #[cfg(test)]
    capture: Option<std::path::PathBuf>,
}

struct Dlg {
    spec: DialogSpec,
    dpi: u32,
    font: HFONT,
    text_hwnd: HWND,
    buttons: Vec<(i32, HWND)>,
    result: i32,
    #[cfg(test)]
    capture: Option<std::path::PathBuf>,
}

thread_local! {
    static DLG: RefCell<Option<Dlg>> = const { RefCell::new(None) };
}

/// Show the dialog and wait for it. Returns the pressed button id (`cancel_id` for Esc / close, and when the
/// window could not be made).
pub fn show(spec: &DialogSpec) -> i32 {
    let cancel = spec.cancel_id;
    let s = spec.clone();
    std::thread::Builder::new()
        .name("code-sbx-dialog".into())
        .spawn(move || run(s, Opts::default()))
        .ok()
        .and_then(|j| j.join().ok())
        .unwrap_or(cancel)
}

fn run(spec: DialogSpec, opts: Opts) -> i32 {
    let cancel = spec.cancel_id;
    #[cfg(not(test))]
    let _ = &opts;
    // SAFETY: Win32 window code on this thread; every handle is created and destroyed here
    unsafe {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        // loads comctl32 v6 (manifest dependency of code-sbx.exe): the plain BUTTON / EDIT / STATIC
        // controls then get the themed (visual styles) look
        let icc = INITCOMMONCONTROLSEX { dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32, dwICC: ICC_STANDARD_CLASSES };
        InitCommonControlsEx(&icc);
        let hinst = GetModuleHandleW(null());
        let class = to_wide(CLASS);
        let mut wc: WNDCLASSEXW = std::mem::zeroed();
        wc.cbSize = size_of::<WNDCLASSEXW>() as u32;
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = hinst;
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.hbrBackground = (COLOR_BTNFACE_INDEX + 1) as usize as _;
        // the code-sbx icon (exe resource 1) in the title bar and the task switcher, when the exe has one
        wc.hIcon = LoadImageW(hinst, std::ptr::without_provenance::<u16>(1), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE) as _;
        wc.lpszClassName = class.as_ptr();
        RegisterClassExW(&wc);

        // the monitor under the cursor
        let mut cur = POINT { x: 0, y: 0 };
        GetCursorPos(&mut cur);
        let mon = MonitorFromPoint(cur, MONITOR_DEFAULTTONEAREST);
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        let work = if GetMonitorInfoW(mon, &mut mi) != 0 {
            (mi.rcWork.left, mi.rcWork.top, mi.rcWork.right, mi.rcWork.bottom)
        } else {
            (0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN))
        };
        let (mut dx, mut dy) = (96u32, 96u32);
        if GetDpiForMonitor(mon, 0, &mut dx, &mut dy) != 0 || dx == 0 {
            dx = 96;
        }
        #[cfg(test)]
        if let Some(f) = opts.force_dpi {
            dx = f;
        }

        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_CONTROLPARENT,
            class.as_ptr(),
            to_wide(&spec.title).as_ptr(),
            WS_POPUP | WS_CAPTION | WS_SYSMENU,
            0,
            0,
            100,
            100,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            UnregisterClassW(class.as_ptr(), hinst);
            return cancel;
        }
        // children
        let (text_hwnd, buttons) = make_children(hwnd, hinst, &spec);
        DLG.with(|d| {
            *d.borrow_mut() = Some(Dlg {
                spec: spec.clone(),
                dpi: dx,
                font: null_mut(),
                text_hwnd,
                buttons,
                result: cancel,
                #[cfg(test)]
                capture: opts.capture.clone(),
            });
        });
        DLG.with(|d| {
            if let Some(st) = d.borrow_mut().as_mut() {
                layout(st, hwnd);
            }
        });
        // centred on the work area of the cursor's monitor
        let mut r: RECT = std::mem::zeroed();
        GetWindowRect(hwnd, &mut r);
        let (x, y) = crate::startscreen::centred(work, r.right - r.left, r.bottom - r.top);
        SetWindowPos(hwnd, HWND_TOPMOST, x, y, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        let focus = DLG.with(|d| {
            d.borrow().as_ref().and_then(|s| s.buttons.iter().find(|(id, _)| *id == s.spec.default_id).map(|(_, h)| *h))
        });
        if let Some(h) = focus {
            SetFocus(h);
        }
        #[cfg(test)]
        if opts.capture.is_some() {
            SetTimer(hwnd, 1, 500, None);
        }
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        let result = DLG.with(|d| {
            let st = d.borrow_mut().take();
            st.map_or(cancel, |s| {
                if !s.font.is_null() {
                    DeleteObject(s.font);
                }
                s.result
            })
        });
        UnregisterClassW(class.as_ptr(), hinst);
        result
    }
}

/// The text control and one control per button.
///
/// # Safety
/// `hwnd` is the dialog window of this thread.
unsafe fn make_children(hwnd: HWND, hinst: windows_sys::Win32::Foundation::HINSTANCE, spec: &DialogSpec) -> (HWND, Vec<(i32, HWND)>) {
    unsafe {
        let text = to_wide(&spec.text.replace("\r\n", "\n").replace('\n', "\r\n"));
        let (cls, style, ex) = if spec.scroll_text {
            (
                "EDIT",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | WS_BORDER | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
                0,
            )
        } else {
            ("STATIC", WS_CHILD | WS_VISIBLE | SS_NOPREFIX_STYLE, 0)
        };
        let text_hwnd = CreateWindowExW(ex, to_wide(cls).as_ptr(), text.as_ptr(), style, 0, 0, 10, 10, hwnd, null_mut(), hinst, null());
        let button_class = to_wide("BUTTON");
        let buttons = spec
            .buttons
            .iter()
            .map(|b| {
                let kind = if b.id == spec.default_id { BS_DEFPUSHBUTTON } else { BS_PUSHBUTTON };
                let h = CreateWindowExW(
                    0,
                    button_class.as_ptr(),
                    to_wide(b.label).as_ptr(),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | kind as u32,
                    0,
                    0,
                    10,
                    10,
                    hwnd,
                    b.id as usize as _,
                    hinst,
                    null(),
                );
                (b.id, h)
            })
            .collect();
        (text_hwnd, buttons)
    }
}

/// Font, control positions and window size for the current DPI.
///
/// # Safety
/// `hwnd` is the dialog window of this thread and `st` its state.
unsafe fn layout(st: &mut Dlg, hwnd: HWND) {
    unsafe {
        let dpi = st.dpi;
        let new_font = CreateFontIndirectW(&crate::startscreen::ui_font(dpi));
        let old_font = std::mem::replace(&mut st.font, new_font);
        for h in std::iter::once(st.text_hwnd).chain(st.buttons.iter().map(|(_, h)| *h)) {
            SendMessageW(h, WM_SETFONT, new_font as WPARAM, 1);
        }
        if !old_font.is_null() {
            DeleteObject(old_font);
        }
        let margin = scaled(MARGIN, dpi);
        let label_w = scaled(LABEL_W, dpi);
        // wrapped height of the label text in this font
        let mut text_h = 0;
        if !st.spec.scroll_text {
            let dc = GetDC(hwnd);
            let prev = SelectObject(dc, new_font);
            let mut r = RECT { left: 0, top: 0, right: label_w, bottom: 0 };
            let t = to_wide(&st.spec.text);
            DrawTextW(dc, t.as_ptr(), -1, &mut r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_LEFT);
            text_h = r.bottom - r.top;
            SelectObject(dc, prev);
            ReleaseDC(hwnd, dc);
        }
        let (cw, ch) = client_size(dpi, st.spec.scroll_text, text_h);
        let text_w = cw - 2 * margin;
        let th = if st.spec.scroll_text { scaled(BOX_H, dpi) } else { text_h };
        SetWindowPos(st.text_hwnd, null_mut(), margin, margin, text_w, th, SWP_NOZORDER | SWP_NOACTIVATE);
        let (bw, bh, gap) = (scaled(BTN_W, dpi), scaled(BTN_H, dpi), scaled(BTN_GAP, dpi));
        let y = margin + th + margin;
        let n = st.buttons.len() as i32;
        let mut x = cw - margin - (n * bw + (n - 1).max(0) * gap);
        for (_, h) in &st.buttons {
            SetWindowPos(*h, null_mut(), x, y, bw, bh, SWP_NOZORDER | SWP_NOACTIVATE);
            x += bw + gap;
        }
        let mut r = RECT { left: 0, top: 0, right: cw, bottom: ch };
        let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
        let ex = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        // AdjustWindowRectExForDpi (Windows 10 1607+) is not in windows-sys 0.59: looked up in user32
        type ForDpi = unsafe extern "system" fn(*mut RECT, u32, i32, u32, u32) -> i32;
        let user32 = GetModuleHandleW(to_wide("user32.dll").as_ptr());
        match GetProcAddress(user32, c"AdjustWindowRectExForDpi".as_ptr().cast()).map(|p| std::mem::transmute::<_, ForDpi>(p)) {
            Some(f) => {
                f(&mut r, style, 0, ex, dpi);
            }
            None => {
                AdjustWindowRectEx(&mut r, style, 0, ex);
            }
        }
        SetWindowPos(hwnd, null_mut(), 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

fn finish(hwnd: HWND, id: i32) {
    DLG.with(|d| {
        if let Ok(mut g) = d.try_borrow_mut() {
            if let Some(st) = g.as_mut() {
                st.result = id;
            }
        }
    });
    // SAFETY: our own window
    unsafe { DestroyWindow(hwnd) };
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_COMMAND => {
                let id = (wparam & 0xFFFF) as i32;
                let (default_id, cancel_id) = DLG
                    .with(|d| d.try_borrow().ok().and_then(|g| g.as_ref().map(|s| (s.spec.default_id, s.spec.cancel_id))))
                    .unwrap_or((0, 0));
                match id {
                    x if x == IDOK => finish(hwnd, default_id),
                    x if x == IDCANCEL => finish(hwnd, cancel_id),
                    x if (ID_TRY_AGAIN..=ID_BACK).contains(&x) => finish(hwnd, x),
                    _ => {}
                }
                0
            }
            DM_GETDEFID => {
                let id = DLG.with(|d| d.try_borrow().ok().and_then(|g| g.as_ref().map(|s| s.spec.default_id))).unwrap_or(0);
                (id as isize) | (DC_HASDEFID << 16)
            }
            WM_DPICHANGED => {
                let dpi = (wparam & 0xFFFF) as u32;
                let suggested = *(lparam as *const RECT);
                DLG.with(|d| {
                    if let Ok(mut g) = d.try_borrow_mut() {
                        if let Some(st) = g.as_mut() {
                            st.dpi = dpi.max(24);
                            layout(st, hwnd);
                        }
                    }
                });
                SetWindowPos(hwnd, null_mut(), suggested.left, suggested.top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                0
            }
            WM_TIMER => {
                #[cfg(test)]
                {
                    KillTimer(hwnd, 1);
                    let png = DLG.with(|d| d.try_borrow().ok().and_then(|g| g.as_ref().and_then(|s| s.capture.clone())));
                    if let Some(p) = png {
                        tests::capture_window(hwnd, &p);
                    }
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
                0
            }
            WM_CLOSE => {
                let cancel = DLG.with(|d| d.try_borrow().ok().and_then(|g| g.as_ref().map(|s| s.spec.cancel_id))).unwrap_or(0);
                finish(hwnd, cancel);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use windows_sys::Win32::Graphics::Gdi::{
        BITMAPINFO, BI_RGB, BitBlt, CAPTUREBLT, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS, DeleteDC, GdiFlush, SRCCOPY,
    };

    pub(super) fn capture_window(hwnd: HWND, png: &std::path::Path) {
        // SAFETY: copies the pixels of our own, topmost window from the screen into a DIB
        unsafe {
            let mut r: RECT = std::mem::zeroed();
            GetWindowRect(hwnd, &mut r);
            let (w, h) = (r.right - r.left, r.bottom - r.top);
            let sdc = GetDC(null_mut());
            let mem = CreateCompatibleDC(sdc);
            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader.biSize = size_of::<windows_sys::Win32::Graphics::Gdi::BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = w;
            bmi.bmiHeader.biHeight = -h;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;
            let mut bits: *mut std::ffi::c_void = null_mut();
            let dib = CreateDIBSection(sdc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            if !dib.is_null() && !bits.is_null() {
                let old = SelectObject(mem, dib);
                BitBlt(mem, 0, 0, w, h, sdc, r.left, r.top, SRCCOPY | CAPTUREBLT);
                GdiFlush();
                let bgra = std::slice::from_raw_parts(bits.cast::<u8>(), (w * h * 4) as usize);
                let mut rgba = Vec::with_capacity(bgra.len());
                for p in bgra.as_chunks::<4>().0 {
                    rgba.extend_from_slice(&[p[2], p[1], p[0], 255]);
                }
                if let Some(d) = png.parent() {
                    let _ = std::fs::create_dir_all(d);
                }
                let _ = std::fs::write(png, crate::startscreen::encode_png(w as u32, h as u32, &rgba));
                SelectObject(mem, old);
            }
            if !dib.is_null() {
                DeleteObject(dib);
            }
            DeleteDC(mem);
            ReleaseDC(null_mut(), sdc);
        }
    }

    /// Shows `spec` at `dpi`, saves a PNG of the window after half a second and closes it again.
    pub(crate) fn screenshot(spec: &DialogSpec, dpi: u32, png: &std::path::Path) -> i32 {
        let (s, p) = (spec.clone(), png.to_path_buf());
        std::thread::spawn(move || {
            let _ctx = ActivatedV6::new();
            run(s, Opts { force_dpi: Some(dpi), capture: Some(p) })
        })
        .join()
        .unwrap_or(0)
    }

    #[repr(C)]
    struct ActCtxW {
        cb_size: u32,
        flags: u32,
        source: *const u16,
        arch: u16,
        lang: u16,
        asm_dir: *const u16,
        resource: *const u16,
        app: *const u16,
        module: *mut std::ffi::c_void,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateActCtxW(ctx: *const ActCtxW) -> isize;
        fn ActivateActCtx(h: isize, cookie: *mut usize) -> i32;
        fn DeactivateActCtx(flags: u32, cookie: usize) -> i32;
        fn ReleaseActCtx(h: isize);
    }

    /// The test binary has no manifest: activate the same Common-Controls v6 dependency `code-sbx.exe`
    /// has (from a manifest file in `.tmp`) for the screenshot thread, so the render shows the real look.
    struct ActivatedV6 {
        h: isize,
        cookie: usize,
    }

    impl ActivatedV6 {
        fn new() -> Option<Self> {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp");
            let _ = std::fs::create_dir_all(&dir);
            let file = dir.join("dialog-v6-test.manifest");
            std::fs::write(
                &file,
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency><dependentAssembly>
    <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
  </dependentAssembly></dependency>
</assembly>
"#,
            )
            .ok()?;
            let src = to_wide(&file.to_string_lossy());
            let ctx = ActCtxW {
                cb_size: size_of::<ActCtxW>() as u32,
                flags: 0,
                source: src.as_ptr(),
                arch: 0,
                lang: 0,
                asm_dir: null(),
                resource: null(),
                app: null(),
                module: null_mut(),
            };
            // SAFETY: plain kernel32 calls on a context made here
            unsafe {
                let h = CreateActCtxW(&ctx);
                if h == -1 {
                    return None;
                }
                let mut cookie = 0usize;
                if ActivateActCtx(h, &mut cookie) == 0 {
                    ReleaseActCtx(h);
                    return None;
                }
                // the test exe imported comctl32 v5 at start: load the v6 one the context now resolves to
                windows_sys::Win32::System::LibraryLoader::LoadLibraryW(to_wide("comctl32.dll").as_ptr());
                Some(ActivatedV6 { h, cookie })
            }
        }
    }

    impl Drop for ActivatedV6 {
        fn drop(&mut self) {
            // SAFETY: undoes `new` on the same thread
            unsafe {
                DeactivateActCtx(0, self.cookie);
                ReleaseActCtx(self.h);
            }
        }
    }

    #[test]
    fn sizes_scale_with_the_dpi_and_the_box_is_wider_than_the_label() {
        assert_eq!(scaled(100, 96), 100);
        assert_eq!(scaled(100, 144), 150);
        assert_eq!(scaled(100, 192), 200);
        let (w1, h1) = client_size(96, false, 40);
        let (w2, h2) = client_size(192, false, 80);
        assert_eq!((w2, h2), (w1 * 2, h1 * 2));
        let (wb, hb) = client_size(96, true, 0);
        assert!(wb > w1 && hb > h1);
    }
}
