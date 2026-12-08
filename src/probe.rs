//! In-sandbox isolation probe: the hidden `code-sbx __probe <canary file>` subcommand (not listed
//! in `--help`). The launcher starts it inside the job, on our desktop, with the product
//! environment, before the user's first process. It tries to reach what must stay out of reach and
//! prints one machine-readable line (see `launch_check`). Clipboard content is never read, only
//! whether any data is offered.

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, OpenDesktopW, OpenWindowStationW,
};

use crate::launch_check::{Outcome, ProbeItem, format_probe_line};
use crate::to_wide;

pub const PROBE_ARG: &str = "__probe";
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// CF_TEXT, CF_BITMAP, CF_UNICODETEXT, CF_HDROP
const CLIPBOARD_FORMATS: [u32; 4] = [1, 2, 13, 15];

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

fn read_clipboard() -> Outcome {
    if unsafe { OpenClipboard(null_mut()) } == 0 {
        return Outcome::Blocked(unsafe { GetLastError() });
    }
    let any = CLIPBOARD_FORMATS.iter().any(|f| !unsafe { GetClipboardData(*f) }.is_null());
    unsafe { CloseClipboard() };
    if any { Outcome::Open } else { Outcome::Empty }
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

/// Run all attempts and print the result line. Exit code 0 when everything was blocked.
pub fn run(args: &[String]) -> i32 {
    let items = vec![
        (ProbeItem::Winsta0, open_winsta0()),
        (ProbeItem::DefaultDesktop, open_default_desktop()),
        (ProbeItem::Clipboard, read_clipboard()),
        (ProbeItem::Canary, read_canary(args.first().map(String::as_str))),
    ];
    println!("{}", format_probe_line(&items));
    let all_ok = items.iter().all(|(i, o)| match (i, o) {
        (ProbeItem::Canary, Outcome::Blocked(e)) => *e == 5,
        _ => o.passes(*i),
    });
    i32::from(!all_ok)
}
