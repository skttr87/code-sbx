//! M015 Step 1: the start screen.
//!
//! A borderless layered window (per-pixel alpha, `UpdateLayeredWindow`, premultiplied BGRA) that appears as
//! the first thing in the process that owns an open / diagnose / double-click launch and closes when the IDE
//! window is shown (or the launch fails). Two panels side by side: a square one with the code-sbx icon and a
//! wider one with status lines fed from the real launch steps. The panel borders are hand-drawn looking
//! wobbly lines from a fixed seed (the same shape every launch); everything outside them is transparent.
//!
//! * Own UI thread, per-monitor DPI v2 on that thread; `WM_DPICHANGED` re-renders. The frame is drawn at
//!   runtime at the current DPI as an anti-aliased vector path (GDI+ flat API), never a fixed-size bitmap.
//! * Placed centred on the work area of the monitor under the cursor; `WS_EX_NOACTIVATE | TOOLWINDOW |
//!   TOPMOST` and `MA_NOACTIVATE`: it never takes the focus and has no taskbar button.
//! * Colours: the dark/light decision of `theme::initial_background` (`[window] title_bar`), with the same
//!   dark and light backgrounds as the IDE window.
//! * Font: the Windows message font (NONCLIENTMETRICS, for the monitor DPI).
//! * Console commands never start it; the global functions below do nothing when it is not running.

use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    AC_SRC_ALPHA, AC_SRC_OVER, ANTIALIASED_QUALITY, BITMAPINFO, BI_RGB, BLENDFUNCTION, CLEARTYPE_QUALITY, CreateCompatibleDC, CreateDIBSection,
    CreateFontIndirectW, DEFAULT_CHARSET, DEFAULT_QUALITY, DIB_RGB_COLORS, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_TOP, DeleteDC,
    DeleteObject, DrawTextW, GdiFlush, GetDC, GetMonitorInfoW, GetTextMetricsW, LOGFONTW, MONITOR_DEFAULTTONEAREST, MONITORINFO,
    MonitorFromPoint, ReleaseDC, SelectObject, SetBkMode, SetTextColor, TEXTMETRICW, TRANSPARENT,
};
use windows_sys::Win32::Graphics::GdiPlus::{
    FillModeWinding, GdipAddPathLine2, GdipClosePathFigure, GdipCreateBitmapFromHICON, GdipCreateBitmapFromScan0, GdipCreatePath,
    GdipCreatePen1, GdipCreateSolidFill, GdipDeleteBrush, GdipDeleteGraphics, GdipDeletePath, GdipDeletePen, GdipDisposeImage,
    GdipDrawImageRectI, GdipDrawPath, GdipFillPath, GdipGetImageGraphicsContext, GdipGraphicsClear, GdipSetInterpolationMode,
    GdipSetPenLineJoin, GdipSetSmoothingMode, GdiplusStartup, GdiplusStartupInput, GpBitmap, GpBrush, GpGraphics, GpImage, GpPath, GpPen,
    GpSolidFill, InterpolationModeHighQualityBicubic, LineJoinRound, PointF, SmoothingModeAntiAlias, UnitPixel,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, SetThreadDpiAwarenessContext};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::theme::{self, Rgb, TitleBarMode};
use crate::to_wide;

/// Fixed seed of the hand-drawn shape: the same shape on every launch.
pub const SEED: u64 = 0x5BD1_E995_C0DE_5B8D;
/// Window size in logical (96 dpi) pixels.
pub const LOGICAL_W: f32 = 520.0;
pub const LOGICAL_H: f32 = 176.0;
/// Panels as `[x, y, w, h]` in logical pixels: the square icon panel and the wider status panel.
pub const LEFT_PANEL: [f32; 4] = [10.0, 10.0, 156.0, 156.0];
pub const RIGHT_PANEL: [f32; 4] = [180.0, 10.0, 330.0, 156.0];
/// Distance of the sampled points along an edge (logical pixels).
pub const STEP: f32 = 5.0;
/// Largest offset of the wobble (logical pixels): the sum of the three wave amplitudes.
pub const MAX_WOBBLE: f32 = 2.7;
/// Pen width of the main stroke (logical pixels).
const PEN_WIDTH: f32 = 1.8;
/// Free space around the logo inside the icon panel and around the text inside the status panel.
const LOGO_PAD: f32 = 16.0;
const TEXT_PAD: f32 = 16.0;

/// Pixel size of the window at a DPI.
pub fn size_px(dpi: u32) -> (i32, i32) {
    let s = scale(dpi);
    ((LOGICAL_W * s).round() as i32, (LOGICAL_H * s).round() as i32)
}

pub fn scale(dpi: u32) -> f32 {
    dpi as f32 / 96.0
}

/// Side of the logo in pixels at a DPI: the largest square that fits the icon panel.
pub fn logo_px(dpi: u32) -> i32 {
    ((LEFT_PANEL[2] - 2.0 * LOGO_PAD) * scale(dpi)).floor() as i32
}

// ------------------------------------------------------------------ the wobbly shape

/// SplitMix64: a tiny deterministic generator (the shape must not change between launches or builds).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn unit(&mut self) -> f32 {
        (self.next() >> 40) as f32 / (1u64 << 24) as f32
    }
}

/// One edge of a rectangle: start, direction, outward normal, length.
type Edge = ((f32, f32), (f32, f32), (f32, f32), f32);

/// The closed outline of a hand-drawn rectangle `[x, y, w, h]` (logical pixels) as a ring of points
/// (the last point is not repeated), multiplied by `scale`. Three waves with whole numbers of periods around
/// the perimeter move every sampled point along its edge normal, so the line is continuous where it closes.
/// The corners are sampled exactly. Deterministic for a seed.
pub fn wobbly_rect(rect: [f32; 4], seed: u64, scale: f32) -> Vec<(f32, f32)> {
    let [x, y, w, h] = rect;
    let perimeter = 2.0 * (w + h);
    let mut rng = Rng(seed);
    const FREQS: [f32; 3] = [3.0, 7.0, 13.0];
    const AMPS: [f32; 3] = [1.5, 0.8, 0.4];
    let waves: Vec<(f32, f32, f32)> = FREQS
        .iter()
        .zip(AMPS)
        .map(|(f, a)| (f + (rng.next() % 2) as f32, a, rng.unit() * std::f32::consts::TAU))
        .collect();
    let offset = |t: f32| -> f32 {
        waves.iter().map(|(f, a, p)| a * (std::f32::consts::TAU * f * t / perimeter + p).sin()).sum()
    };
    // edges clockwise from the top-left corner: (start, direction, outward normal, length)
    let edges: [Edge; 4] = [
        ((x, y), (1.0, 0.0), (0.0, -1.0), w),
        ((x + w, y), (0.0, 1.0), (1.0, 0.0), h),
        ((x + w, y + h), (-1.0, 0.0), (0.0, 1.0), w),
        ((x, y + h), (0.0, -1.0), (-1.0, 0.0), h),
    ];
    let mut pts = Vec::new();
    let mut t0 = 0.0;
    for (start, dir, normal, len) in edges {
        let n = (len / STEP).ceil().max(1.0) as usize;
        for i in 0..n {
            let along = len * i as f32 / n as f32;
            let o = offset(t0 + along);
            pts.push(((start.0 + dir.0 * along + normal.0 * o) * scale, (start.1 + dir.1 * along + normal.1 * o) * scale));
        }
        t0 += len;
    }
    pts
}

/// The outlines of the two panels at a DPI scale (icon panel first).
pub fn panel_paths(scale: f32) -> [Vec<(f32, f32)>; 2] {
    [wobbly_rect(LEFT_PANEL, SEED, scale), wobbly_rect(RIGHT_PANEL, SEED ^ 0x1234_5678_9ABC_DEF1, scale)]
}

// ------------------------------------------------------------------ status model

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineState {
    Running,
    Done,
    /// finished, and something was found and fixed on the way (the silent repair)
    Repaired,
}

/// The status lines: plain short words. Starting a step finishes the one before it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusModel {
    lines: Vec<(String, LineState)>,
    /// Lines before this index belong to the start itself (kept across retries); the later ones belong to the
    /// current launch attempt.
    base: usize,
}

impl StatusModel {
    pub fn new() -> Self {
        Self::default()
    }

    /// The first launch attempt starts: what is on screen now stays across retries.
    pub fn mark_attempt(&mut self) {
        self.base = self.lines.len();
    }

    /// An attempt failed and the launch waits: the failed attempt's lines (and an earlier wait line) are replaced
    /// by this ONE line. The next step finishes it ("... done"), so a retry never adds repeated lines.
    pub fn wait(&mut self, text: &str) {
        self.lines.truncate(self.base);
        self.lines.push((text.trim().to_string(), LineState::Running));
    }

    /// A new step starts: every running one is done (steps that ran side by side end together here).
    pub fn step(&mut self, text: &str) {
        for l in &mut self.lines {
            if l.1 == LineState::Running {
                l.1 = LineState::Done;
            }
        }
        self.lines.push((text.trim().to_string(), LineState::Running));
    }

    /// M016: a step starts while others keep running (the launch checks and the IDE server start side by
    /// side); nothing is finished.
    pub fn begin(&mut self, text: &str) {
        self.lines.push((text.trim().to_string(), LineState::Running));
    }

    /// M016: the running step `text` is done (the others keep their state). Unknown text: nothing.
    pub fn end(&mut self, text: &str) {
        self.end_as(text, LineState::Done);
    }

    /// The running step `text` is done and shows `state` (`Repaired` = it found and fixed something).
    pub fn end_as(&mut self, text: &str, state: LineState) {
        if let Some(l) = self.lines.iter_mut().find(|l| l.1 == LineState::Running && l.0 == text.trim()) {
            l.1 = state;
        }
    }

    /// The running step is done.
    pub fn finish(&mut self) {
        if let Some(last) = self.lines.last_mut() {
            last.1 = LineState::Done;
        }
    }

    pub fn lines(&self) -> &[(String, LineState)] {
        &self.lines
    }

    /// The lines as shown ("checking isolation ... done", "starting IDE server ..."), the newest `max`.
    pub fn display(&self, max: usize) -> Vec<String> {
        let skip = self.lines.len().saturating_sub(max);
        self.lines
            .iter()
            .skip(skip)
            .map(|(t, s)| match s {
                LineState::Running => format!("{t} ..."),
                LineState::Done => format!("{t} ... done"),
            LineState::Repaired => format!("{t} ... repaired"),
            })
            .collect()
    }
}

// ------------------------------------------------------------------ colours

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub fill: Rgb,
    pub line: Rgb,
    pub text: Rgb,
}

/// Colours for a `[window] title_bar` mode: the dark or light decision of the IDE window (`initial_background`),
/// its background as the fill, the opposite background colour (dark text on light) or the VS Code dark
/// foreground as line and text.
pub fn palette_for(mode: TitleBarMode) -> Palette {
    if theme::initial_background(mode) == theme::DARK_BACKGROUND {
        Palette { fill: theme::DARK_BACKGROUND, line: (0xa0, 0xa0, 0xa0), text: (0xd4, 0xd4, 0xd4) }
    } else {
        Palette { fill: theme::LIGHT_BACKGROUND, line: theme::DARK_BACKGROUND, text: theme::DARK_BACKGROUND }
    }
}

fn argb((r, g, b): Rgb, a: u8) -> u32 {
    (u32::from(a) << 24) | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)
}

/// Top-left of a `w` x `h` window centred in a work area `(left, top, right, bottom)`.
pub fn centred(work: (i32, i32, i32, i32), w: i32, h: i32) -> (i32, i32) {
    (work.0 + (work.2 - work.0 - w) / 2, work.1 + (work.3 - work.1 - h) / 2)
}

// ------------------------------------------------------------------ PNG (review screenshots)

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// An RGBA image as an (uncompressed) PNG.
pub fn encode_png(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(rgba.len() + h as usize);
    for row in rgba.chunks(w as usize * 4) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut z = vec![0x78, 0x01];
    let mut blocks = raw.chunks(65535).peekable();
    while let Some(b) = blocks.next() {
        z.push(u8::from(blocks.peek().is_none()));
        z.extend_from_slice(&(b.len() as u16).to_le_bytes());
        z.extend_from_slice(&(!(b.len() as u16)).to_le_bytes());
        z.extend_from_slice(b);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut chunk = |kind: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut body = kind.to_vec();
        body.extend_from_slice(data);
        out.extend_from_slice(&body);
        out.extend_from_slice(&crc32(&body).to_be_bytes());
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(b"IHDR", &ihdr);
    chunk(b"IDAT", &z);
    chunk(b"IEND", &[]);
    out
}

/// A 1:1 crop of an RGBA image ((x, y, w, h) in pixels).
pub fn crop_rgba(rgba: &[u8], width: i32, (x, y, w, h): (i32, i32, i32, i32)) -> Vec<u8> {
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for row in y..y + h {
        let start = ((row * width + x) * 4) as usize;
        out.extend_from_slice(&rgba[start..start + (w * 4) as usize]);
    }
    out
}

/// Premultiplied BGRA (what `UpdateLayeredWindow` gets) to straight RGBA.
pub fn bgra_premultiplied_to_rgba(bgra: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bgra.len());
    for px in bgra.as_chunks::<4>().0 {
        let a = u32::from(px[3]);
        let un = |c: u8| -> u8 { (u32::from(c) * 255 + a / 2).checked_div(a).map_or(0, |v| v.min(255) as u8) };
        out.extend_from_slice(&[un(px[2]), un(px[1]), un(px[0]), px[3]]);
    }
    out
}

// ------------------------------------------------------------------ rendering (GDI+ flat API)

/// FE_FONTSMOOTHINGCLEARTYPE
const FE_FONTSMOOTHINGCLEARTYPE: u32 = 2;
const PIXEL_FORMAT_32BPP_PARGB: i32 = 0x000E_200B;

fn ensure_gdiplus() -> Result<(), String> {
    static TOKEN: OnceLock<Result<usize, String>> = OnceLock::new();
    TOKEN
        .get_or_init(|| {
            let input = GdiplusStartupInput { GdiplusVersion: 1, DebugEventCallback: 0, SuppressBackgroundThread: 0, SuppressExternalCodecs: 0 };
            let mut token = 0usize;
            // SAFETY: valid in/out pointers; the token is kept for the life of the process (no shutdown)
            let st = unsafe { GdiplusStartup(&mut token, &input, null_mut()) };
            if st == 0 { Ok(token) } else { Err(format!("GdiplusStartup failed (status {st})")) }
        })
        .as_ref()
        .map(|_| ())
        .map_err(Clone::clone)
}

/// Runs the closures in reverse order when dropped (GDI+ objects).
#[derive(Default)]
struct Cleanup(Vec<Box<dyn FnOnce()>>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        while let Some(f) = self.0.pop() {
            f();
        }
    }
}

fn check(what: &str, status: i32) -> Result<(), String> {
    if status == 0 { Ok(()) } else { Err(format!("{what} failed (GDI+ status {status})")) }
}

/// What one frame shows.
pub struct Frame<'a> {
    pub dpi: u32,
    pub palette: Palette,
    /// all lines as displayed; the newest ones that fit are drawn
    pub lines: &'a [String],
    /// the message font for `dpi`
    pub font: LOGFONTW,
    /// icon for the left panel (`logo_px(dpi)` square); null = none
    pub icon: HICON,
}

/// Draw one frame into `buf` (`w * h * 4` bytes, premultiplied BGRA, top-down; every pixel is overwritten).
///
/// # Safety
/// `buf` must be valid for `w * h * 4` bytes for the call and `frame.icon` null or a valid icon handle.
pub unsafe fn render(buf: *mut u8, w: i32, h: i32, frame: &Frame<'_>) -> Result<(), String> {
    unsafe {
        ensure_gdiplus()?;
        let mut keep = Cleanup::default();
        let s = scale(frame.dpi);
        let mut bmp: *mut GpBitmap = null_mut();
        check("GdipCreateBitmapFromScan0", GdipCreateBitmapFromScan0(w, h, w * 4, PIXEL_FORMAT_32BPP_PARGB, buf, &mut bmp))?;
        let bmp_addr = bmp as usize;
        keep.0.push(Box::new(move || {
            GdipDisposeImage(bmp_addr as *mut GpImage);
        }));
        let mut g: *mut GpGraphics = null_mut();
        check("GdipGetImageGraphicsContext", GdipGetImageGraphicsContext(bmp.cast(), &mut g))?;
        let g_addr = g as usize;
        keep.0.push(Box::new(move || {
            GdipDeleteGraphics(g_addr as *mut GpGraphics);
        }));
        GdipSetSmoothingMode(g, SmoothingModeAntiAlias);
        GdipSetInterpolationMode(g, InterpolationModeHighQualityBicubic);
        check("GdipGraphicsClear", GdipGraphicsClear(g, 0))?;

        let mut fill: *mut GpSolidFill = null_mut();
        check("GdipCreateSolidFill", GdipCreateSolidFill(argb(frame.palette.fill, 255), &mut fill))?;
        let fill_addr = fill as usize;
        keep.0.push(Box::new(move || {
            GdipDeleteBrush(fill_addr as *mut GpBrush);
        }));

        // the frames: fill, a main stroke and a second, thinner and fainter stroke from another seed, like a
        // pen going over the line twice
        for (i, panel) in [LEFT_PANEL, RIGHT_PANEL].into_iter().enumerate() {
            let seed = if i == 0 { SEED } else { SEED ^ 0x1234_5678_9ABC_DEF1 };
            for (pass, (seed, width, alpha)) in [(seed, PEN_WIDTH, 255u8), (seed.rotate_left(17), PEN_WIDTH * 0.5, 150u8)].into_iter().enumerate() {
                let pts: Vec<PointF> = wobbly_rect(panel, seed, s).into_iter().map(|(x, y)| PointF { X: x, Y: y }).collect();
                let mut path: *mut GpPath = null_mut();
                check("GdipCreatePath", GdipCreatePath(FillModeWinding, &mut path))?;
                let path_addr = path as usize;
                keep.0.push(Box::new(move || {
                    GdipDeletePath(path_addr as *mut GpPath);
                }));
                check("GdipAddPathLine2", GdipAddPathLine2(path, pts.as_ptr(), pts.len() as i32))?;
                check("GdipClosePathFigure", GdipClosePathFigure(path))?;
                if pass == 0 {
                    check("GdipFillPath", GdipFillPath(g, fill.cast(), path))?;
                }
                let mut pen: *mut GpPen = null_mut();
                check("GdipCreatePen1", GdipCreatePen1(argb(frame.palette.line, alpha), width * s, UnitPixel, &mut pen))?;
                let pen_addr = pen as usize;
                keep.0.push(Box::new(move || {
                    GdipDeletePen(pen_addr as *mut GpPen);
                }));
                GdipSetPenLineJoin(pen, LineJoinRound);
                check("GdipDrawPath", GdipDrawPath(g, pen, path))?;
            }
        }

        // the logo, centred in the icon panel
        if !frame.icon.is_null() {
            let mut ib: *mut GpBitmap = null_mut();
            if GdipCreateBitmapFromHICON(frame.icon, &mut ib) == 0 {
                let ib_addr = ib as usize;
                keep.0.push(Box::new(move || {
                    GdipDisposeImage(ib_addr as *mut GpImage);
                }));
                let side = logo_px(frame.dpi);
                let x = ((LEFT_PANEL[0] + LEFT_PANEL[2] / 2.0) * s).round() as i32 - side / 2;
                let y = ((LEFT_PANEL[1] + LEFT_PANEL[3] / 2.0) * s).round() as i32 - side / 2;
                GdipDrawImageRectI(g, ib.cast(), x, y, side, side);
            }
        }

        // the status lines: plain GDI text (below), drawn after the frame
        draw_status(buf, w, frame)
    }
}

/// The status text area in pixels `(x, y, w, h)` at a DPI: the inner area of the status panel, on whole pixels.
/// It lies inside the opaque fill of the wobbly panel (the pad is larger than wobble plus pen).
pub fn text_area_px(dpi: u32) -> (i32, i32, i32, i32) {
    let s = scale(dpi);
    (
        ((RIGHT_PANEL[0] + TEXT_PAD) * s).round() as i32,
        ((RIGHT_PANEL[1] + TEXT_PAD) * s).round() as i32,
        ((RIGHT_PANEL[2] - 2.0 * TEXT_PAD) * s).round() as i32,
        ((RIGHT_PANEL[3] - 2.0 * TEXT_PAD) * s).round() as i32,
    )
}

/// Whether Windows font smoothing is ClearType (SPI_GETFONTSMOOTHING and SPI_GETFONTSMOOTHINGTYPE).
pub fn cleartype_active() -> bool {
    // SAFETY: plain value out-parameters
    unsafe {
        let mut on: i32 = 0;
        let mut kind: u32 = 0;
        SystemParametersInfoW(SPI_GETFONTSMOOTHING, 0, (&raw mut on).cast(), 0) != 0
            && on != 0
            && SystemParametersInfoW(SPI_GETFONTSMOOTHINGTYPE, 0, (&raw mut kind).cast(), 0) != 0
            && kind == FE_FONTSMOOTHINGCLEARTYPE
    }
}

/// `lfQuality` as Windows would pick it for the user's font smoothing setting.
fn font_quality() -> u8 {
    // SAFETY: plain value out-parameter
    unsafe {
        let mut on: i32 = 0;
        if SystemParametersInfoW(SPI_GETFONTSMOOTHING, 0, (&raw mut on).cast(), 0) == 0 || on == 0 {
            return DEFAULT_QUALITY;
        }
        if cleartype_active() { CLEARTYPE_QUALITY } else { ANTIALIASED_QUALITY }
    }
}

/// Draw the status lines with GDI `DrawTextW` (the engine of Windows dialogs) onto an opaque DIB of the text
/// area, filled with the panel colour first so ClearType and hinting work; GDI leaves the alpha bytes
/// undefined, so they are set to 255 and the pixels are copied into the layered bitmap (opaque pixels need no
/// premultiply). Origin and line pitch are whole pixels.
unsafe fn draw_status(buf: *mut u8, bw: i32, frame: &Frame<'_>) -> Result<(), String> {
    unsafe {
        let (x0, y0, w, h) = text_area_px(frame.dpi);
        let screen = GetDC(null_mut());
        let mem = CreateCompatibleDC(screen);
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = size_of::<windows_sys::Win32::Graphics::Gdi::BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        let mut bits: *mut std::ffi::c_void = null_mut();
        let dib = CreateDIBSection(screen, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        let font = CreateFontIndirectW(&frame.font);
        let result = if dib.is_null() || bits.is_null() || font.is_null() {
            Err("status text: CreateDIBSection or CreateFontIndirectW failed".to_string())
        } else {
            let old_bmp = SelectObject(mem, dib);
            let old_font = SelectObject(mem, font);
            let px = std::slice::from_raw_parts_mut(bits.cast::<u32>(), (w * h) as usize);
            let (fr, fg, fb) = frame.palette.fill;
            px.fill((u32::from(fr) << 16) | (u32::from(fg) << 8) | u32::from(fb));
            SetBkMode(mem, TRANSPARENT as i32);
            SetTextColor(mem, theme::colorref(frame.palette.text));
            let mut tm: TEXTMETRICW = std::mem::zeroed();
            GetTextMetricsW(mem, &mut tm);
            let pitch = (tm.tmHeight + tm.tmExternalLeading + (2.0 * scale(frame.dpi)).round() as i32).max(1);
            let fit = (h / pitch).max(1) as usize;
            let skip = frame.lines.len().saturating_sub(fit);
            for (i, line) in frame.lines.iter().skip(skip).enumerate() {
                let wide: Vec<u16> = line.encode_utf16().collect();
                let mut r = RECT { left: 0, top: i as i32 * pitch, right: w, bottom: i as i32 * pitch + pitch };
                DrawTextW(mem, wide.as_ptr(), wide.len() as i32, &mut r, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
            }
            GdiFlush();
            // opaque: alpha 255 everywhere, then copy row by row into the layered bitmap
            for p in px.iter_mut() {
                *p |= 0xFF00_0000;
            }
            for row in 0..h {
                let src = px.as_ptr().add((row * w) as usize);
                let dst = buf.cast::<u32>().add(((y0 + row) * bw + x0) as usize);
                std::ptr::copy_nonoverlapping(src, dst, w as usize);
            }
            SelectObject(mem, old_font);
            SelectObject(mem, old_bmp);
            Ok(())
        };
        if !font.is_null() {
            DeleteObject(font);
        }
        if !dib.is_null() {
            DeleteObject(dib);
        }
        DeleteDC(mem);
        ReleaseDC(null_mut(), screen);
        result
    }
}

/// The Windows message font (NONCLIENTMETRICS) for a DPI as a LOGFONT with whole-pixel height and the user's
/// font smoothing quality. Falls back to Segoe UI 9 pt when the system call fails.
pub fn ui_font(dpi: u32) -> LOGFONTW {
    // SAFETY: zeroed NONCLIENTMETRICSW with its size set; the call fills it
    unsafe {
        let mut ncm: NONCLIENTMETRICSW = std::mem::zeroed();
        ncm.cbSize = size_of::<NONCLIENTMETRICSW>() as u32;
        // SystemParametersInfoForDpi (Windows 10 1607+) is not in windows-sys 0.59: looked up in user32
        type ForDpi = unsafe extern "system" fn(u32, u32, *mut std::ffi::c_void, u32, u32) -> i32;
        let user32 = GetModuleHandleW(to_wide("user32.dll").as_ptr());
        let for_dpi = GetProcAddress(user32, c"SystemParametersInfoForDpi".as_ptr().cast()).map(|p| std::mem::transmute::<_, ForDpi>(p));
        let mut lf: LOGFONTW = std::mem::zeroed();
        if for_dpi.is_some_and(|f| f(SPI_GETNONCLIENTMETRICS, ncm.cbSize, (&raw mut ncm).cast(), 0, dpi) != 0) && ncm.lfMessageFont.lfHeight != 0 {
            lf = ncm.lfMessageFont;
        } else {
            lf.lfHeight = -((12.0 * scale(dpi)).round() as i32);
            lf.lfWeight = 400;
            lf.lfCharSet = DEFAULT_CHARSET;
            for (d, c) in lf.lfFaceName.iter_mut().zip("Segoe UI".encode_utf16()) {
                *d = c;
            }
        }
        lf.lfQuality = font_quality();
        lf
    }
}

/// Face name of a LOGFONT.
pub fn face_name(lf: &LOGFONTW) -> String {
    String::from_utf16_lossy(&lf.lfFaceName.iter().copied().take_while(|&c| c != 0).collect::<Vec<u16>>())
}

fn load_logo(px: i32, icon_file: Option<&Path>) -> HICON {
    // SAFETY: LoadImageW with the exe's icon resource 1, else the file; null when neither exists
    unsafe {
        let h = LoadImageW(GetModuleHandleW(null()), std::ptr::without_provenance::<u16>(1), IMAGE_ICON, px, px, 0);
        if !h.is_null() {
            return h;
        }
        match icon_file {
            Some(p) if p.is_file() => LoadImageW(null_mut(), to_wide(&p.to_string_lossy()).as_ptr(), IMAGE_ICON, px, px, LR_LOADFROMFILE),
            _ => null_mut(),
        }
    }
}

/// Render a whole frame into a new buffer (premultiplied BGRA) without a window: the offscreen path used for
/// review screenshots at any DPI.
pub fn render_offscreen(dpi: u32, mode: TitleBarMode, status: &StatusModel, icon_file: Option<&Path>) -> Result<(i32, i32, Vec<u8>), String> {
    let (w, h) = size_px(dpi);
    let lines = status.display(usize::MAX);
    let icon = load_logo(logo_px(dpi), icon_file);
    let mut buf = vec![0u8; (w * h * 4) as usize];
    let frame = Frame { dpi, palette: palette_for(mode), lines: &lines, font: ui_font(dpi), icon };
    // SAFETY: `buf` has w*h*4 bytes; the icon is ours
    let r = unsafe { render(buf.as_mut_ptr(), w, h, &frame) };
    if !icon.is_null() {
        // SAFETY: icon loaded above
        unsafe { DestroyIcon(icon) };
    }
    r.map(|()| (w, h, buf))
}

// ------------------------------------------------------------------ the window

const WM_APP_STATUS: u32 = WM_APP + 21;
const CLASS: &str = "CodeSbxStartScreen";

struct Shared {
    model: Mutex<StatusModel>,
    hwnd: AtomicIsize,
    shown: AtomicBool,
    done: AtomicBool,
}

struct Running {
    shared: Arc<Shared>,
    join: Option<JoinHandle<()>>,
}

static SCREEN: Mutex<Option<Running>> = Mutex::new(None);

fn screen() -> std::sync::MutexGuard<'static, Option<Running>> {
    SCREEN.lock().unwrap_or_else(|e| e.into_inner())
}

/// Options of [`start_with`].
#[derive(Default, Clone)]
pub struct StartOptions {
    /// `None`: read `[window] title_bar` from `sandbox.toml` in `dist_root` (default auto)
    pub mode: Option<TitleBarMode>,
    pub dist_root: PathBuf,
    /// write a PNG of every presented bitmap (`splash-<dpi>.png`) here (review screenshots)
    pub dump_dir: Option<PathBuf>,
    /// icon file used when the exe has no icon resource (test binaries)
    pub icon_file: Option<PathBuf>,
}

/// Start the start screen for a launch (open / diagnose / double-click). Returns at once; the window comes up
/// on its own thread. A second call while one runs does nothing.
pub fn start(dist_root: &Path) {
    start_with(StartOptions { dist_root: dist_root.to_path_buf(), ..Default::default() });
}

pub fn start_with(opts: StartOptions) {
    let mut slot = screen();
    if slot.is_some() {
        return;
    }
    let shared = Arc::new(Shared {
        model: Mutex::new(StatusModel::new()),
        hwnd: AtomicIsize::new(0),
        shown: AtomicBool::new(false),
        done: AtomicBool::new(false),
    });
    let sh = shared.clone();
    let join = std::thread::Builder::new().name("code-sbx-start-screen".into()).spawn(move || run_thread(&sh, &opts)).ok();
    if join.is_some() {
        *slot = Some(Running { shared, join });
    }
}

/// A launch step starts (the ones before are done). No-op when the start screen is not running.
pub fn status(text: &str) {
    update(|m| m.step(text));
}

/// The first launch attempt starts (lines on screen now stay across retries).
pub fn mark_attempt() {
    update(|m| m.mark_attempt());
}

/// A launch attempt failed and the launch waits: one line in place (see [`StatusModel::wait`]).
pub fn wait(text: &str) {
    update(|m| m.wait(text));
}

/// M016: a step starts and the running ones keep running (checks and IDE server side by side).
pub fn begin(text: &str) {
    update(|m| m.begin(text));
}

/// M016: the step `text` (started with [`begin`]) is done.
pub fn end(text: &str) {
    update(|m| m.end(text));
}

/// The step `text` is done; `repaired` = it found and fixed something ("... repaired" instead of "... done").
pub fn end_repaired(text: &str, repaired: bool) {
    update(|m| m.end_as(text, if repaired { LineState::Repaired } else { LineState::Done }));
}

fn update(f: impl FnOnce(&mut StatusModel)) {
    if let Some(r) = screen().as_ref() {
        f(&mut r.shared.model.lock().unwrap_or_else(|e| e.into_inner()));
        let h = r.shared.hwnd.load(Ordering::SeqCst);
        if h != 0 {
            // SAFETY: posting to a window handle is safe even when the window is gone
            unsafe { PostMessageW(h as HWND, WM_APP_STATUS, 0, 0) };
        }
    }
}

/// The IDE window is shown, or the launch failed: close the start screen and wait until it is gone.
pub fn close() {
    let running = screen().take();
    if let Some(mut r) = running {
        r.shared.done.store(true, Ordering::SeqCst);
        let h = r.shared.hwnd.load(Ordering::SeqCst);
        if h != 0 {
            // SAFETY: as above
            unsafe { PostMessageW(h as HWND, WM_CLOSE, 0, 0) };
        }
        if let Some(j) = r.join.take() {
            let _ = j.join();
        }
    }
}

/// The window handle while the start screen is up (tests).
pub fn window_handle() -> Option<isize> {
    screen().as_ref().map(|r| r.shared.hwnd.load(Ordering::SeqCst)).filter(|&h| h != 0)
}

/// Wait until the first frame is on screen (tests).
pub fn wait_shown(timeout: Duration) -> bool {
    let shared = screen().as_ref().map(|r| r.shared.clone());
    let Some(shared) = shared else { return false };
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        if shared.shown.load(Ordering::SeqCst) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    shared.shown.load(Ordering::SeqCst)
}

struct State {
    shared: Arc<Shared>,
    dpi: u32,
    palette: Palette,
    dump_dir: Option<PathBuf>,
    icon_file: Option<PathBuf>,
}

thread_local! {
    static STATE: std::cell::RefCell<Option<State>> = const { std::cell::RefCell::new(None) };
}

fn read_mode(dist_root: &Path) -> TitleBarMode {
    let base = dist_root.join("sandbox.toml");
    if !base.is_file() {
        return TitleBarMode::Auto;
    }
    crate::config::SandboxConfig::load_with_local_override(&base, Some(&dist_root.join("sandbox.local.toml")))
        .map_or(TitleBarMode::Auto, |c| c.title_bar)
}

fn run_thread(shared: &Arc<Shared>, opts: &StartOptions) {
    // SAFETY: Win32 window code on its own thread; every handle is created and destroyed here
    unsafe {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        if shared.done.load(Ordering::SeqCst) {
            return;
        }
        let mode = opts.mode.unwrap_or_else(|| read_mode(&opts.dist_root));
        let hinst = GetModuleHandleW(null());
        let class = to_wide(CLASS);
        let mut wc: WNDCLASSEXW = std::mem::zeroed();
        wc.cbSize = size_of::<WNDCLASSEXW>() as u32;
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = hinst;
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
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
        let (w, h) = size_px(dx);
        let (x, y) = centred(work, w, h);
        let hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            class.as_ptr(),
            to_wide("code-sbx").as_ptr(),
            WS_POPUP,
            x,
            y,
            w,
            h,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            UnregisterClassW(class.as_ptr(), hinst);
            return;
        }
        STATE.with(|s| {
            *s.borrow_mut() = Some(State {
                shared: shared.clone(),
                dpi: dx,
                palette: palette_for(mode),
                dump_dir: opts.dump_dir.clone(),
                icon_file: opts.icon_file.clone(),
            });
        });
        shared.hwnd.store(hwnd as isize, Ordering::SeqCst);
        if shared.done.load(Ordering::SeqCst) {
            // closed while the window was being made
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        } else {
            STATE.with(|s| {
                if let Some(st) = s.borrow().as_ref() {
                    let _ = present(st, hwnd, Some((x, y)));
                }
            });
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            shared.shown.store(true, Ordering::SeqCst);
        }
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        STATE.with(|s| s.borrow_mut().take());
        shared.hwnd.store(0, Ordering::SeqCst);
        UnregisterClassW(class.as_ptr(), hinst);
    }
}

/// Render the current model at the state's DPI and hand the bitmap to `UpdateLayeredWindow`.
///
/// # Safety
/// `hwnd` is the start screen window of this thread.
unsafe fn present(st: &State, hwnd: HWND, pos: Option<(i32, i32)>) -> Result<(), String> {
    unsafe {
        let (w, h) = size_px(st.dpi);
        let lines = st.shared.model.lock().unwrap_or_else(|e| e.into_inner()).display(usize::MAX);
        let screen_dc = GetDC(null_mut());
        let mem = CreateCompatibleDC(screen_dc);
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader.biSize = size_of::<windows_sys::Win32::Graphics::Gdi::BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h; // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        let mut bits: *mut std::ffi::c_void = null_mut();
        let dib = CreateDIBSection(screen_dc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        let result = if dib.is_null() || bits.is_null() {
            Err("CreateDIBSection failed".to_string())
        } else {
            let old = SelectObject(mem, dib);
            let icon = load_logo(logo_px(st.dpi), st.icon_file.as_deref());
            let frame = Frame { dpi: st.dpi, palette: st.palette, lines: &lines, font: ui_font(st.dpi), icon };
            let drawn = render(bits.cast(), w, h, &frame);
            if !icon.is_null() {
                DestroyIcon(icon);
            }
            let r = drawn.and_then(|()| {
                if let Some(dir) = &st.dump_dir {
                    let rgba = bgra_premultiplied_to_rgba(std::slice::from_raw_parts(bits.cast::<u8>(), (w * h * 4) as usize));
                    let _ = std::fs::create_dir_all(dir);
                    let _ = std::fs::write(dir.join(format!("splash-{}.png", st.dpi)), encode_png(w as u32, h as u32, &rgba));
                    let t = text_area_px(st.dpi);
                    let _ = std::fs::write(dir.join(format!("splash-{}-text.png", st.dpi)), encode_png(t.2 as u32, t.3 as u32, &crop_rgba(&rgba, w, t)));
                }
                let size = SIZE { cx: w, cy: h };
                let src = POINT { x: 0, y: 0 };
                let dst = pos.map(|(x, y)| POINT { x, y });
                let blend = BLENDFUNCTION { BlendOp: AC_SRC_OVER as u8, BlendFlags: 0, SourceConstantAlpha: 255, AlphaFormat: AC_SRC_ALPHA as u8 };
                let ok = UpdateLayeredWindow(
                    hwnd,
                    screen_dc,
                    dst.as_ref().map_or(null(), std::ptr::from_ref),
                    &size,
                    mem,
                    &src,
                    0,
                    &blend,
                    ULW_ALPHA,
                );
                if ok == 0 { Err("UpdateLayeredWindow failed".to_string()) } else { Ok(()) }
            });
            SelectObject(mem, old);
            r
        };
        if !dib.is_null() {
            DeleteObject(dib);
        }
        DeleteDC(mem);
        ReleaseDC(null_mut(), screen_dc);
        result
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
            WM_APP_STATUS => {
                STATE.with(|s| {
                    if let Ok(g) = s.try_borrow() {
                        if let Some(st) = g.as_ref() {
                            let _ = present(st, hwnd, None);
                        }
                    }
                });
                0
            }
            WM_DPICHANGED => {
                let dpi = (wparam & 0xFFFF) as u32;
                let suggested = *(lparam as *const RECT);
                STATE.with(|s| {
                    if let Ok(mut g) = s.try_borrow_mut() {
                        if let Some(st) = g.as_mut() {
                            st.dpi = dpi.max(96 / 4);
                            let _ = present(st, hwnd, Some((suggested.left, suggested.top)));
                        }
                    }
                });
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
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

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn bounds(p: &[(f32, f32)]) -> (f32, f32, f32, f32) {
        let f = |g: fn(&(f32, f32)) -> f32, init: f32, pick: fn(f32, f32) -> f32| p.iter().map(g).fold(init, pick);
        (f(|p| p.0, f32::MAX, f32::min), f(|p| p.1, f32::MAX, f32::min), f(|p| p.0, f32::MIN, f32::max), f(|p| p.1, f32::MIN, f32::max))
    }

    #[test]
    fn the_shape_is_the_same_every_time_and_differs_per_seed() {
        assert_eq!(wobbly_rect(LEFT_PANEL, SEED, 1.0), wobbly_rect(LEFT_PANEL, SEED, 1.0));
        assert_ne!(wobbly_rect(LEFT_PANEL, SEED, 1.0), wobbly_rect(LEFT_PANEL, SEED + 1, 1.0));
        assert_eq!(panel_paths(1.5), panel_paths(1.5));
    }

    #[test]
    fn the_outline_is_wobbly_not_straight() {
        let p = wobbly_rect(RIGHT_PANEL, SEED, 1.0);
        // the top edge is not at one height
        let top: Vec<f32> = p.iter().take_while(|q| q.0 < RIGHT_PANEL[0] + RIGHT_PANEL[2] - 1.0).map(|q| q.1).collect();
        let spread = top.iter().cloned().fold(f32::MIN, f32::max) - top.iter().cloned().fold(f32::MAX, f32::min);
        assert!(spread > 0.5, "spread {spread}");
        assert!(p.len() > 100);
    }

    #[test]
    fn the_outline_is_closed_and_gap_free() {
        for path in panel_paths(1.0) {
            let n = path.len();
            let d = |a: (f32, f32), b: (f32, f32)| ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt();
            // every neighbour pair, including last -> first, is close: no gap in the ring
            for i in 0..n {
                let gap = d(path[i], path[(i + 1) % n]);
                assert!(gap <= STEP + 2.0 * MAX_WOBBLE + 0.1, "gap {gap} at {i}");
            }
        }
    }

    #[test]
    fn the_outline_scales_linearly_with_dpi() {
        let base = wobbly_rect(RIGHT_PANEL, SEED, 1.0);
        for dpi in [96u32, 120, 144, 192, 288] {
            let s = scale(dpi);
            let scaled = wobbly_rect(RIGHT_PANEL, SEED, s);
            assert_eq!(base.len(), scaled.len());
            for (a, b) in base.iter().zip(&scaled) {
                assert!((a.0 * s - b.0).abs() < 1e-3 * s && (a.1 * s - b.1).abs() < 1e-3 * s);
            }
        }
        assert_eq!(size_px(96), (520, 176));
        assert_eq!(size_px(192), (1040, 352));
        assert_eq!(size_px(144), (780, 264));
        assert!(logo_px(192) == 2 * logo_px(96) && logo_px(96) == 124);
    }

    #[test]
    fn the_outline_stays_inside_the_window_with_room_for_the_pen() {
        for dpi in [96u32, 120, 144, 192, 288, 384] {
            let s = scale(dpi);
            let (w, h) = size_px(dpi);
            let pen = PEN_WIDTH * s;
            for path in panel_paths(s) {
                let (x0, y0, x1, y1) = bounds(&path);
                assert!(x0 - pen >= 0.0 && y0 - pen >= 0.0, "dpi {dpi}: {x0},{y0}");
                assert!(x1 + pen <= w as f32 && y1 + pen <= h as f32, "dpi {dpi}: {x1},{y1} in {w}x{h}");
            }
        }
        // the panels do not touch each other or overlap
        let [l, r] = panel_paths(1.0);
        assert!(bounds(&l).2 < bounds(&r).0);
    }

    #[test]
    fn steps_that_run_side_by_side_are_shown_together_and_end_one_by_one() {
        let mut m = StatusModel::new();
        m.step("checking previous session");
        m.step("checking isolation");
        m.begin("starting IDE server");
        assert_eq!(m.display(9), ["checking previous session ... done", "checking isolation ...", "starting IDE server ..."]);
        m.end("starting IDE server");
        m.end("no such step");
        assert_eq!(m.display(9), ["checking previous session ... done", "checking isolation ...", "starting IDE server ... done"]);
        m.end("checking isolation");
        m.begin("again");
        // a plain step ends everything still running
        m.step("opening window");
        assert_eq!(m.display(9).iter().filter(|l| l.ends_with("...")).count(), 1);
        assert_eq!(m.display(1), ["opening window ..."]);
    }

    #[test]
    fn the_status_model_finishes_the_step_before_and_shows_the_newest_lines() {
        let mut m = StatusModel::new();
        assert!(m.display(5).is_empty());
        m.step("checking previous session");
        assert_eq!(m.display(5), ["checking previous session ..."]);
        m.step("  checking isolation ");
        m.step("starting IDE server");
        assert_eq!(m.display(5), ["checking previous session ... done", "checking isolation ... done", "starting IDE server ..."]);
        assert_eq!(m.display(2), ["checking isolation ... done", "starting IDE server ..."]);
        assert_eq!(m.lines()[2].1, LineState::Running);
        m.finish();
        assert_eq!(m.lines()[2].1, LineState::Done);
        assert!(m.display(0).is_empty());
    }

    #[test]
    fn retries_and_waits_share_one_line_in_place() {
        let mut m = StatusModel::new();
        m.step("checking previous session");
        m.mark_attempt();
        m.step("checking isolation");
        m.begin("starting IDE server");
        m.wait("waiting for Windows, trying again (2)");
        assert_eq!(m.display(9), ["checking previous session ... done", "waiting for Windows, trying again (2) ..."]);
        // the next attempt finishes the wait line, its steps follow
        m.step("checking isolation");
        m.begin("starting IDE server");
        assert_eq!(
            m.display(9),
            ["checking previous session ... done", "waiting for Windows, trying again (2) ... done", "checking isolation ...", "starting IDE server ..."]
        );
        // a late end of a dropped step does nothing; the second wait replaces the first wait line
        m.wait("waiting for Windows, trying again (3)");
        m.end("starting IDE server");
        assert_eq!(m.display(9), ["checking previous session ... done", "waiting for Windows, trying again (3) ..."]);
    }

    #[test]
    fn the_calls_do_nothing_when_the_screen_is_not_running() {
        // not started: no panic, no window, nothing to wait for
        if window_handle().is_none() {
            status("x");
            close();
        }
        assert!(!wait_shown(Duration::from_millis(1)) || window_handle().is_some());
    }

    #[test]
    fn colours_follow_the_title_bar_logic() {
        let dark = palette_for(TitleBarMode::Auto);
        assert_eq!(dark, palette_for(TitleBarMode::Dark));
        assert_eq!(dark.fill, theme::DARK_BACKGROUND);
        let light = palette_for(TitleBarMode::Light);
        assert_eq!(light, palette_for(TitleBarMode::System));
        assert_eq!(light.fill, theme::LIGHT_BACKGROUND);
        assert_ne!(dark.text, light.text);
        assert_eq!(argb((1, 2, 3), 0x80), 0x8001_0203);
    }

    #[test]
    fn centring_and_png_helpers() {
        assert_eq!(centred((0, 0, 1920, 1040), 520, 176), (700, 432));
        assert_eq!(centred((-1920, 0, 0, 1080), 520, 176), (-1220, 452));
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        let png = encode_png(2, 1, &[1, 2, 3, 255, 4, 5, 6, 0]);
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        assert_eq!(bgra_premultiplied_to_rgba(&[0, 0, 128, 128]), [255, 0, 0, 128]);
    }

    #[test]
    fn a_frame_renders_opaque_panels_and_a_transparent_outside() {
        let mut m = StatusModel::new();
        m.step("checking isolation");
        m.step("starting IDE server");
        let ico = Path::new(env!("CARGO_MANIFEST_DIR")).join("branding").join("icon.ico");
        let (w, h, buf) = render_offscreen(96, TitleBarMode::Auto, &m, Some(&ico)).unwrap();
        let px = |x: i32, y: i32| &buf[((y * w + x) * 4) as usize..][..4];
        // the corner of the window and the gap between the panels are fully transparent
        assert_eq!(px(1, 1)[3], 0);
        assert_eq!(px(173, h / 2)[3], 0);
        // inside each panel the pixel is opaque (right panel: below the last text line)
        assert_eq!(px(30, 150)[3], 255);
        assert_eq!(px(w - 30, h - 24)[3], 255);
    }

    #[test]
    fn the_text_area_is_opaque_and_inside_the_panel_at_every_dpi() {
        let mut m = StatusModel::new();
        m.step("starting IDE server");
        for dpi in [96u32, 120, 144, 192, 288] {
            let (w, _h, buf) = render_offscreen(dpi, TitleBarMode::Auto, &m, None).unwrap();
            let (x, y, tw, th) = text_area_px(dpi);
            for row in y..y + th {
                for col in x..x + tw {
                    assert_eq!(buf[((row * w + col) * 4 + 3) as usize], 255, "dpi {dpi} alpha at {col},{row}");
                }
            }
            // the area is inside the wobbly right panel with room for the pen
            let s = scale(dpi);
            let [_, r] = panel_paths(s);
            let (px0, py0, px1, py1) = bounds(&r);
            assert!((x as f32) > px0 + PEN_WIDTH * s && (y as f32) > py0 + PEN_WIDTH * s, "dpi {dpi}");
            assert!(((x + tw) as f32) < px1 - PEN_WIDTH * s && ((y + th) as f32) < py1 - PEN_WIDTH * s, "dpi {dpi}");
        }
    }

    /// Review screenshots without launching the IDE: shows only the start screen with sample status lines for a
    /// few seconds at the current DPI (the very bitmap given to UpdateLayeredWindow is saved as
    /// `.tmp\m015-splash\splash-<dpi>.png`) and renders offscreen at 96, 144 and 192 DPI
    /// (`splash-<dpi>-offscreen.png`). Run with `cargo test --lib host_m015_splash -- --ignored`.
    #[test]
    #[ignore = "opens a window for a few seconds"]
    fn host_m015_splash_screenshots() {
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp").join("m015-splash");
        let ico = Path::new(env!("CARGO_MANIFEST_DIR")).join("branding").join("icon.ico");
        let mut m = StatusModel::new();
        for l in ["checking isolation", "checking previous session", "preparing the sandbox", "starting IDE server"] {
            m.step(l);
        }
        std::fs::create_dir_all(&out).unwrap();
        for dpi in [96u32, 120, 144, 192] {
            let lf = ui_font(dpi);
            eprintln!("dpi {dpi}: font {} height {} quality {} cleartype {}", face_name(&lf), lf.lfHeight, lf.lfQuality, cleartype_active());
            let (w, h, buf) = render_offscreen(dpi, TitleBarMode::Auto, &m, Some(&ico)).unwrap();
            let rgba = bgra_premultiplied_to_rgba(&buf);
            std::fs::write(out.join(format!("splash-{dpi}-offscreen.png")), encode_png(w as u32, h as u32, &rgba)).unwrap();
            let t = text_area_px(dpi);
            std::fs::write(out.join(format!("splash-{dpi}-text.png")), encode_png(t.2 as u32, t.3 as u32, &crop_rgba(&rgba, w, t))).unwrap();
        }
        start_with(StartOptions {
            mode: Some(TitleBarMode::Auto),
            dist_root: PathBuf::new(),
            dump_dir: Some(out.clone()),
            icon_file: Some(ico),
        });
        assert!(wait_shown(Duration::from_secs(5)));
        for l in ["checking isolation", "checking previous session", "preparing the sandbox", "starting IDE server"] {
            status(l);
            std::thread::sleep(Duration::from_millis(600));
        }
        std::thread::sleep(Duration::from_secs(2));
        close();
    }

    /// The window appears layered and per-monitor DPI v2 aware, and is gone after the "IDE window shown" signal.
    #[test]
    #[ignore = "opens a window"]
    fn host_m015_start_screen_appears_and_closes_on_the_ide_signal() {
        use windows_sys::Win32::UI::HiDpi::{AreDpiAwarenessContextsEqual, GetWindowDpiAwarenessContext};
        let ico = Path::new(env!("CARGO_MANIFEST_DIR")).join("branding").join("icon.ico");
        start_with(StartOptions { mode: Some(TitleBarMode::Light), dist_root: PathBuf::new(), dump_dir: None, icon_file: Some(ico) });
        assert!(wait_shown(Duration::from_secs(5)), "the start screen did not appear");
        status("checking isolation");
        status("starting IDE server");
        let hwnd = window_handle().expect("window handle") as HWND;
        // SAFETY: queries on a window of this process
        unsafe {
            assert_ne!(IsWindow(hwnd), 0);
            assert_ne!(GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_LAYERED, 0, "WS_EX_LAYERED");
            assert_ne!(GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_NOACTIVATE, 0, "WS_EX_NOACTIVATE");
            assert_eq!(GetWindowLongW(hwnd, GWL_STYLE) as u32 & WS_CAPTION, 0, "borderless");
            assert_ne!(
                AreDpiAwarenessContextsEqual(GetWindowDpiAwarenessContext(hwnd), DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2),
                0,
                "per-monitor v2"
            );
        }
        // the simulated "IDE window shown" signal
        close();
        // SAFETY: as above
        assert_eq!(unsafe { IsWindow(hwnd) }, 0, "the window is gone");
        assert!(window_handle().is_none());
    }
}
