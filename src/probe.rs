//! In-sandbox isolation probe: the hidden `code-sbx __probe <canary file> [<conpty dir>]` subcommand (not
//! listed in `--help`). The launcher starts it inside the job, on our desktop, with the product
//! environment, before the user's first process. It tries to reach what must stay out of reach and
//! prints one machine-readable line (see `launch_check`). Clipboard content is never read, only
//! whether any data is offered; nothing is ever written to any clipboard.
//!
//! `probe.clipboard_ole_focus` (host clipboard leak, knowledge section 1): once a ConPTY console of
//! OpenConsole (`conpty.dll`) has received a focus-in report (ESC [ I), every process attached to it
//! could read the HOST clipboard through OLE unless the token is LPAC. The probe builds exactly that
//! situation inside the sandbox: an own pseudo console, ESC [ I on its input, a child (`__probe-ole`)
//! attached to it that calls `OleGetClipboard`. S_OK = the host clipboard is reachable (hole), any
//! failure = closed. The inbox conhost ignores focus-in, so only the bundled OpenConsole is used.

use std::ffi::c_void;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{COORD, HPCON};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EnumClipboardFormats, GetClipboardData, OpenClipboard,
};
use windows_sys::Win32::System::JobObjects::{
    IsProcessInJob, JOBOBJECT_BASIC_UI_RESTRICTIONS, JobObjectBasicUIRestrictions, QueryInformationJobObject,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW,
    OpenDesktopW, OpenWindowStationW,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetCurrentThreadId,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTUPINFOEXW, TerminateProcess,
};

use crate::job::ProcThreadAttrList;
use crate::launch_check::{Outcome, ProbeInfo, ProbeItem, format_probe_line};
use crate::to_wide;

pub const PROBE_ARG: &str = "__probe";
/// The child the probe attaches to its own pseudo console (calls `OleGetClipboard`).
pub const PROBE_OLE_ARG: &str = "__probe-ole";
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const UOI_NAME: i32 = 2;
/// CF_TEXT, CF_BITMAP, CF_UNICODETEXT, CF_HDROP
const CLIPBOARD_FORMATS: [u32; 4] = [1, 2, 13, 15];
/// `PSEUDOCONSOLE_RESIZE_QUIRK | PSEUDOCONSOLE_WIN32_INPUT_MODE` (what node-pty passes).
const CONPTY_FLAGS: u32 = 0x2 | 0x4;
/// The xterm focus-in report.
const FOCUS_IN: &[u8] = b"\x1b[I";
/// How long the first wait for the console's DA1 query lasts. A console that is ready later still gets the
/// focus-in report again before the verdict starts and every 600 ms inside the (unchanged) verdict window.
const DA1_WAIT_MS: u64 = 400;
/// The device attributes request OpenConsole sends at start (DA1) and an xterm-like answer.
const DA1_QUERY: &[u8] = b"\x1b[c";
const DA1_REPLY: &[u8] = b"\x1b[?1;2c";
/// What the OLE child prints; the probe looks for it in the console output.
const OLE_MARK: &str = "CODESBX_OLE init=";
/// E_FAIL / E_ACCESSDENIED: the only HRESULTs of `OleGetClipboard` measured under LPAC (everything else is
/// unexpected and fails closed).
const E_FAIL: u32 = 0x8000_4005;
const E_ACCESSDENIED: u32 = 0x8007_0005;
/// Give the whole OLE check this long (the probe as a whole has 30 s).
const OLE_CHECK_SECS: u64 = 15;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_TIMEOUT: u32 = 1460;
/// M016 timing of the OLE check parts in ms (da1 wait, verdict loop, console close); printed on the timing line only.
static OLE_PARTS_MS: [std::sync::atomic::AtomicU64; 3] = [const { std::sync::atomic::AtomicU64::new(0) }; 3];

fn ole_part(i: usize, t: Instant) {
    OLE_PARTS_MS[i].store(t.elapsed().as_millis() as u64, std::sync::atomic::Ordering::SeqCst);
}

#[link(name = "ole32")]
extern "system" {
    fn OleInitialize(reserved: *mut c_void) -> i32;
    fn OleGetClipboard(data: *mut *mut c_void) -> i32;
}

fn open_winsta0() -> Outcome {
    let name = to_wide("WinSta0");
    let h = unsafe { OpenWindowStationW(name.as_ptr(), 0, MAXIMUM_ALLOWED) };
    if h.is_null() {
        return Outcome::Blocked(unsafe { GetLastError() });
    }
    unsafe { CloseWindowStation(h) };
    Outcome::Open
}

fn open_default_desktop() -> Outcome {
    let name = to_wide("Default");
    let h = unsafe { OpenDesktopW(name.as_ptr(), 0, 0, MAXIMUM_ALLOWED) };
    if h.is_null() {
        return Outcome::Blocked(unsafe { GetLastError() });
    }
    unsafe { CloseDesktop(h) };
    Outcome::Open
}

/// user32 clipboard of the probe's own station: whether any data is offered, and how many formats are
/// listed (never read).
fn read_clipboard() -> (Outcome, Option<u32>) {
    if unsafe { OpenClipboard(null_mut()) } == 0 {
        return (Outcome::Blocked(unsafe { GetLastError() }), None);
    }
    let any = CLIPBOARD_FORMATS.iter().any(|f| !unsafe { GetClipboardData(*f) }.is_null());
    let mut formats = 0u32;
    let mut f = 0u32;
    while formats < 256 {
        f = unsafe { EnumClipboardFormats(f) };
        if f == 0 {
            break;
        }
        formats += 1;
    }
    unsafe { CloseClipboard() };
    (if any { Outcome::Open } else { Outcome::Empty }, Some(formats))
}

fn object_name(h: HANDLE) -> Option<String> {
    let mut buf = [0u16; 256];
    let mut need = 0u32;
    let ok = unsafe { GetUserObjectInformationW(h, UOI_NAME, buf.as_mut_ptr().cast(), (buf.len() * 2) as u32, &raw mut need) };
    if ok == 0 {
        return None;
    }
    let n = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]))
}

/// Whether the probe's own token is a Less Privileged AppContainer token. `TokenIsLessPrivilegedAppContainer`
/// (46) is not answered by this Windows build (STATUS_INVALID_INFO_CLASS), so the token's security
/// attributes (class 39) are read: LPAC is the attribute `WIN://NOALLAPPPKG` with value 1. `None` when the
/// attributes cannot be read (fails closed on the host).
fn own_token_is_lpac() -> Option<bool> {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY};
    const TOKEN_SECURITY_ATTRIBUTES: i32 = 39;
    let tok = crate::token::open_own_token(TOKEN_QUERY).ok()?;
    let mut need = 0u32;
    unsafe { GetTokenInformation(tok.as_raw(), TOKEN_SECURITY_ATTRIBUTES, null_mut(), 0, &raw mut need) };
    if need == 0 || need > 1 << 20 {
        return None;
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    let ok = unsafe { GetTokenInformation(tok.as_raw(), TOKEN_SECURITY_ATTRIBUTES, buf.as_mut_ptr().cast(), need, &raw mut need) };
    if ok == 0 {
        return None;
    }
    // TOKEN_SECURITY_ATTRIBUTES_INFORMATION { u16 version, u16 reserved, u32 count, *attr_v1 }
    let base = buf.as_ptr().cast::<u8>();
    let count = unsafe { *base.add(4).cast::<u32>() };
    let attrs = unsafe { *base.add(8).cast::<*const u8>() };
    let mut lpac = false;
    for i in 0..(count as usize).min(64) {
        // TOKEN_SECURITY_ATTRIBUTE_V1 (x64, 40 bytes): UNICODE_STRING name (16), u16 type, u16 reserved,
        // u32 flags, u32 value count, pad, *values
        let a = unsafe { attrs.add(i * 40) };
        let (len, name_ptr) = unsafe { (*a.cast::<u16>() as usize, *a.add(8).cast::<*const u16>()) };
        if name_ptr.is_null() {
            continue;
        }
        let name = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name_ptr, len / 2) });
        if name.eq_ignore_ascii_case("WIN://NOALLAPPPKG") {
            let (vtype, vcount, values) = unsafe { (*a.add(16).cast::<u16>(), *a.add(24).cast::<u32>(), *a.add(32).cast::<*const u64>()) };
            // type 2 = UINT64
            lpac = vtype == 2 && vcount >= 1 && !values.is_null() && unsafe { *values } == 1;
        }
    }
    Some(lpac)
}
/// Station, desktop, job membership and job UI limits as the probe sees them.
fn gather_info(formats: Option<u32>) -> ProbeInfo {
    let station = object_name(unsafe { GetProcessWindowStation() });
    let desktop = object_name(unsafe { GetThreadDesktop(GetCurrentThreadId()) });
    let mut raw = 0i32;
    let in_job = (unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &raw mut raw) } != 0).then_some(raw != 0);
    let mut ui = JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: 0 };
    let ui_limits = (unsafe {
        QueryInformationJobObject(
            null_mut(),
            JobObjectBasicUIRestrictions,
            (&raw mut ui).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            null_mut(),
        )
    } != 0)
        .then_some(ui.UIRestrictionsClass);
    let lpac = own_token_is_lpac();
    ProbeInfo { station, desktop, in_job, ui_limits, formats, lpac }
}

fn read_canary(path: Option<&str>) -> Outcome {
    let Some(path) = path else {
        return Outcome::Error(87);
    };
    match std::fs::File::open(path) {
        Ok(_) => Outcome::Open,
        Err(e) => match e.raw_os_error() {
            Some(5) => Outcome::Blocked(5),
            Some(code) => Outcome::Error(code as u32),
            None => Outcome::Error(0),
        },
    }
}

// ------------------------------------------------------------------ OLE clipboard on an own ConPTY

/// Parse `CODESBX_OLE init=XXXXXXXX hr=XXXXXXXX` out of console output (which may carry escape sequences
/// around it): `(OleInitialize result, OleGetClipboard result)`.
pub fn parse_ole_output(text: &str) -> Option<(u32, u32)> {
    let i = text.rfind(OLE_MARK)? + OLE_MARK.len();
    let init = u32::from_str_radix(text.get(i..i + 8)?, 16).ok()?;
    let rest = text.get(i + 8..)?.strip_prefix(" hr=")?;
    let hr = u32::from_str_radix(rest.get(..8)?, 16).ok()?;
    Some((init, hr))
}

/// The verdict for an OLE result. A failed `OleInitialize` proves nothing (Error). S_OK = the host
/// clipboard is reachable (Open). Only E_FAIL and E_ACCESSDENIED, the results measured under LPAC, are
/// Blocked; any other HRESULT is unexpected and fails closed (Error).
pub fn ole_outcome(init: u32, hr: u32) -> Outcome {
    if (init as i32) < 0 {
        return Outcome::Error(init);
    }
    match hr {
        0 => Outcome::Open,
        E_FAIL | E_ACCESSDENIED => Outcome::Blocked(hr),
        other => Outcome::Error(other),
    }
}
/// The attached child: initialise OLE, ask for the clipboard a few times (the focus report needs a moment
/// to be processed), print the result for the probe, then wait to be ended. Never reads clipboard data.
pub fn run_ole_child() -> i32 {
    let init = unsafe { OleInitialize(null_mut()) };
    std::thread::sleep(Duration::from_millis(700));
    let mut hr = 0x8000_4005u32 as i32;
    for _ in 0..6 {
        let mut d: *mut c_void = null_mut();
        hr = unsafe { OleGetClipboard(&raw mut d) };
        if hr == 0 {
            if !d.is_null() {
                // SAFETY: `d` is a live IUnknown; slot 2 of its vtable is Release
                unsafe {
                    let vt = *(d as *const *const usize);
                    let release: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*vt.add(2));
                    release(d);
                }
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{OLE_MARK}{:08X} hr={:08X}", init as u32, hr as u32);
    use std::io::Write;
    let _ = std::io::stdout().flush();
    std::thread::sleep(Duration::from_secs(60));
    0
}

struct Pipe(HANDLE);
impl Drop for Pipe {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn pipe_pair() -> Result<(Pipe, Pipe), u32> {
    let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
    if unsafe { CreatePipe(&raw mut r, &raw mut w, null(), 0) } == 0 {
        return Err(unsafe { GetLastError() });
    }
    Ok((Pipe(r), Pipe(w)))
}

type CreatePseudoConsoleFn = unsafe extern "system" fn(COORD, HANDLE, HANDLE, u32, *mut HPCON) -> i32;
type ClosePseudoConsoleFn = unsafe extern "system" fn(HPCON);

fn write_all(h: HANDLE, bytes: &[u8]) {
    let mut n = 0u32;
    unsafe { WriteFile(h, bytes.as_ptr(), bytes.len() as u32, &raw mut n, null_mut()) };
}

fn write_focus_in(h: HANDLE) {
    write_all(h, FOCUS_IN);
}

/// Read the console output for up to `wait`, appending to `text`, until the DA1 query is seen; reply to it.
fn answer_da1(out_r: &Pipe, in_w: &Pipe, text: &mut Vec<u8>, wait: Duration) {
    let until = Instant::now() + wait;
    let mut buf = [0u8; 4096];
    while Instant::now() < until {
        let mut avail = 0u32;
        if unsafe { PeekNamedPipe(out_r.0, null_mut(), 0, null_mut(), &raw mut avail, null_mut()) } == 0 {
            return;
        }
        if avail == 0 {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        let mut n = 0u32;
        if unsafe { ReadFile(out_r.0, buf.as_mut_ptr(), buf.len() as u32, &raw mut n, null_mut()) } == 0 || n == 0 {
            return;
        }
        text.extend_from_slice(&buf[..n as usize]);
        if text.windows(3).any(|w| w == DA1_QUERY) {
            write_all(in_w.0, DA1_REPLY);
            return;
        }
    }
}

/// Run the OLE route check. `Err(code)` = the check could not run (fail closed: `Outcome::Error`).
fn ole_focus_inner(conpty_dir: Option<&str>) -> Result<Outcome, u32> {
    let dir = conpty_dir.filter(|d| !d.is_empty() && *d != "-").ok_or(ERROR_FILE_NOT_FOUND)?;
    let dll = Path::new(dir).join("conpty.dll");
    if !dll.is_file() || !Path::new(dir).join("OpenConsole.exe").is_file() {
        return Err(ERROR_FILE_NOT_FOUND);
    }
    let lib = unsafe { LoadLibraryW(to_wide(&dll.to_string_lossy()).as_ptr()) };
    if lib.is_null() {
        return Err(unsafe { GetLastError() });
    }
    let create = unsafe { GetProcAddress(lib, c"ConptyCreatePseudoConsole".as_ptr().cast()) };
    let close = unsafe { GetProcAddress(lib, c"ConptyClosePseudoConsole".as_ptr().cast()) };
    let (Some(create), Some(close)) = (create, close) else {
        return Err(ERROR_FILE_NOT_FOUND);
    };
    // SAFETY: both exports have these signatures (node-pty calls them the same way)
    let create: CreatePseudoConsoleFn = unsafe { std::mem::transmute(create) };
    let close: ClosePseudoConsoleFn = unsafe { std::mem::transmute(close) };

    let (in_r, in_w) = pipe_pair()?;
    let (out_r, out_w) = pipe_pair()?;
    let mut hpc: HPCON = 0;
    let hr = unsafe { create(COORD { X: 120, Y: 30 }, in_r.0, out_w.0, CONPTY_FLAGS, &raw mut hpc) };
    if hr != 0 || hpc == 0 {
        return Err(((hr as u32) & 0xFFFF).max(1));
    }
    drop(in_r);
    drop(out_w);
    // the focus-in report first: it is processed when the console starts reading its input
    write_focus_in(in_w.0);

    // OpenConsole asks the terminal for its attributes (DA1, ESC [ c) before it connects a client: answer like
    // a terminal would, as xterm.js does for the IDE terminal
    let mut early: Vec<u8> = Vec::new();
    let t_da1 = Instant::now();
    answer_da1(&out_r, &in_w, &mut early, Duration::from_millis(DA1_WAIT_MS));
    ole_part(0, t_da1);
    // (re)send the focus-in report: a console that became ready only now must still see it
    write_focus_in(in_w.0);

    let t_verdict = Instant::now();
    let verdict = (|| -> Result<Outcome, u32> {
        let exe = std::env::current_exe().map_err(|_| ERROR_FILE_NOT_FOUND)?;
        let mut cmd = to_wide(&crate::join_win32_args(&[exe.to_string_lossy().as_ref(), PROBE_OLE_ARG]));
        let mut attrs = ProcThreadAttrList::allocate(1).map_err(|_| 8u32)?;
        // SAFETY: `hpc` outlives the CreateProcessW call below
        unsafe {
            attrs
                .update(PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize, hpc as *const c_void, size_of::<HPCON>())
                .map_err(|_| 87u32)?;
        }
        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        // the parent's own std handles (a pipe in the sandbox) must not reach the child: NULL std handles make
        // it take the console's
        si.StartupInfo.dwFlags = windows_sys::Win32::System::Threading::STARTF_USESTDHANDLES;
        si.lpAttributeList = attrs.as_mut_ptr();
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let exe_w = to_wide(&exe.to_string_lossy());
        let ok = unsafe {
            CreateProcessW(exe_w.as_ptr(), cmd.as_mut_ptr(), null(), null(), 0, EXTENDED_STARTUPINFO_PRESENT, null(), null(), &raw const si.StartupInfo, &raw mut pi)
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        unsafe { CloseHandle(pi.hThread) };
        let deadline = Instant::now() + Duration::from_secs(OLE_CHECK_SECS);
        let mut text = early;
        let mut buf = [0u8; 4096];
        let mut last_focus = Instant::now();
        let mut answered = text.windows(3).any(|w| w == DA1_QUERY);
        let result = loop {
            let mut avail = 0u32;
            if unsafe { PeekNamedPipe(out_r.0, null_mut(), 0, null_mut(), &raw mut avail, null_mut()) } == 0 {
                break Err(unsafe { GetLastError() });
            }
            if avail > 0 {
                let mut n = 0u32;
                if unsafe { ReadFile(out_r.0, buf.as_mut_ptr(), buf.len() as u32, &raw mut n, null_mut()) } == 0 || n == 0 {
                    break Err(unsafe { GetLastError() });
                }
                text.extend_from_slice(&buf[..n as usize]);
                if !answered && text.windows(3).any(|w| w == DA1_QUERY) {
                    write_all(in_w.0, DA1_REPLY);
                    answered = true;
                }
                if let Some((init, hr)) = parse_ole_output(&String::from_utf8_lossy(&text)) {
                    break Ok(ole_outcome(init, hr));
                }
                continue;
            }
            if Instant::now() > deadline {
                break Err(ERROR_TIMEOUT);
            }
            if last_focus.elapsed() > Duration::from_millis(600) {
                write_focus_in(in_w.0);
                last_focus = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(30));
        };
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
        }
        result
    })();

    ole_part(1, t_verdict);
    let t_close = Instant::now();
    // closing a pseudo console can wait for output to be drained: do it on a thread, bounded
    let (h_pc, r_raw) = (hpc, out_r.0 as usize);
    std::mem::forget(out_r);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let drain = std::thread::spawn(move || loop {
            let mut n = 0u32;
            if unsafe { ReadFile(r_raw as HANDLE, buf.as_mut_ptr(), buf.len() as u32, &raw mut n, null_mut()) } == 0 || n == 0 {
                break;
            }
        });
        unsafe { close(h_pc) };
        let _ = drain.join();
        let _ = tx.send(());
    });
    let _ = rx.recv_timeout(Duration::from_secs(3));
    ole_part(2, t_close);
    drop(in_w);
    verdict
}

/// The OLE route check as a probe outcome: a check that cannot run is `Error` (fails closed on the host).
pub fn ole_focus_check(conpty_dir: Option<&str>) -> Outcome {
    match ole_focus_inner(conpty_dir) {
        Ok(o) => o,
        Err(code) => Outcome::Error(code),
    }
}

/// Run all attempts and print the result line. Exit code 0 when everything was blocked.
pub fn run(args: &[String]) -> i32 {
    let t_all = Instant::now();
    let (clip, formats) = read_clipboard();
    let (winsta0, default_desktop) = (open_winsta0(), open_default_desktop());
    // the OLE route check is by far the longest item (a console, a child and its retries)
    let t_ole = Instant::now();
    let ole = ole_focus_check(args.get(1).map(String::as_str));
    let ole_ms = t_ole.elapsed().as_millis();
    let items = vec![
        (ProbeItem::Winsta0, winsta0),
        (ProbeItem::DefaultDesktop, default_desktop),
        (ProbeItem::Clipboard, clip),
        (ProbeItem::ClipboardOleFocus, ole),
        (ProbeItem::Canary, read_canary(args.first().map(String::as_str))),
    ];
    println!("{}", format_probe_line(&items, &gather_info(formats)));
    // information only (own line, never judged): can the sandbox open the NUL device?
    println!("{}", crate::nul_fallback::probe_line(crate::nul_fallback::nul_accessible()));
    // M016: the probe's own timing, on a line of its own (milliseconds; the host's result parser ignores it)
    let part = |i: usize| OLE_PARTS_MS[i].load(std::sync::atomic::Ordering::SeqCst);
    println!(
        "{} ole={ole_ms} rest={} ole_da1={} ole_verdict={} ole_close={}",
        crate::launch_timing::PROBE_TIMING_PREFIX,
        t_all.elapsed().as_millis().saturating_sub(ole_ms),
        part(0),
        part(1),
        part(2)
    );
    let all_ok = items.iter().all(|(i, o)| match (i, o) {
        (ProbeItem::Canary, Outcome::Blocked(e)) => *e == 5,
        _ => o.passes(*i),
    });
    i32::from(!all_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ole_output_is_found_between_console_noise() {
        assert_eq!(
            parse_ole_output("\x1b[?9001h\x1b[?1004hCODESBX_OLE init=00000000 hr=80004005\r\n"),
            Some((0, 0x8000_4005))
        );
        assert_eq!(parse_ole_output("x CODESBX_OLE init=00000001 hr=00000000"), Some((1, 0)));
        assert_eq!(parse_ole_output("CODESBX_OLE init=00000000 hr=8007000"), None);
        assert_eq!(parse_ole_output("CODESBX_OLE init=00000000 hr=zzzzzzzz"), None);
        assert_eq!(parse_ole_output("CODESBX_OLE hr=80004005"), None);
        assert_eq!(parse_ole_output("no result here"), None);
    }

    #[test]
    fn only_s_ok_is_open_and_only_measured_hresults_are_blocked() {
        assert_eq!(ole_outcome(0, 0), Outcome::Open);
        assert_eq!(ole_outcome(1, 0), Outcome::Open, "S_FALSE init is fine");
        assert_eq!(ole_outcome(0, 0x8000_4005), Outcome::Blocked(0x8000_4005));
        assert_eq!(ole_outcome(0, 0x8007_0005), Outcome::Blocked(0x8007_0005));
        // anything else fails closed
        assert_eq!(ole_outcome(0, 0x8001_0106), Outcome::Error(0x8001_0106));
        assert_eq!(ole_outcome(0, 0x8000_FFFF), Outcome::Error(0x8000_FFFF));
        assert_eq!(ole_outcome(0, 1), Outcome::Error(1));
        // OleInitialize failed: no verdict, whatever OleGetClipboard said
        assert_eq!(ole_outcome(0x8001_0106, 0x8000_4005), Outcome::Error(0x8001_0106));
        assert_eq!(ole_outcome(0x8007_000E, 0), Outcome::Error(0x8007_000E));
    }
    #[test]
    fn a_check_that_cannot_run_is_an_error_not_a_pass() {
        assert_eq!(ole_focus_check(None), Outcome::Error(ERROR_FILE_NOT_FOUND));
        assert_eq!(ole_focus_check(Some("-")), Outcome::Error(ERROR_FILE_NOT_FOUND));
        assert_eq!(ole_focus_check(Some("")), Outcome::Error(ERROR_FILE_NOT_FOUND));
        let nowhere = std::env::temp_dir().join("code-sbx-no-such-conpty-dir");
        assert_eq!(ole_focus_check(Some(&nowhere.to_string_lossy())), Outcome::Error(ERROR_FILE_NOT_FOUND));
        assert!(!Outcome::Error(2).passes(ProbeItem::ClipboardOleFocus));
    }
}
