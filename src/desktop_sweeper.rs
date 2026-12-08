//! M010 Step 4 (rules row H26): close stray GUI windows of sandbox programs on OUR hidden code-sbx desktop.
//!
//! A GUI program started inside (`cmd /c notepad`, a `MessageBox` of some tool) creates its window on the
//! sandbox desktop, where nobody can see it, and the caller that waits for it hangs. This sweeper finds
//! such windows and posts ONE `WM_CLOSE` after a grace period; the program ends normally, the caller
//! returns. Nothing is killed: a window that ignores the close is logged once and left (the job ends it
//! at session close).
//!
//! Scope, all of it checked for every window:
//! - only top-level windows enumerated on the session's OWN desktop handle (`EnumDesktopWindows`); a window
//!   of any other desktop is never looked at (the user's desktop, `WinSta0`, the watcher's csrss boxes);
//! - only windows whose owner process (`GetWindowThreadProcessId`) is a live process of the session job,
//!   proved twice (the PID is in `live_pids` AND `IsProcessInJob` on a handle opened by that PID), with the
//!   creation time recorded at first sight and compared again before the close (PID reuse);
//! - only windows with `WS_VISIBLE`; console / pseudo-console / IME helper classes are ignored (see
//!   [`IGNORED_CLASSES`]); message-only windows are not top-level and `EnumDesktopWindows` never returns them.
//!   No other infrastructure window is known: a legitimate program has no use for a VISIBLE window on a
//!   desktop nobody can see, and invisible helper windows (Electron, node-pty, agy) never match.
//!
//! The loop polls (idle: every 2 s; while a window is waiting for its deadline: every 0.5 s) and costs
//! microseconds per poll. An event-driven hook (`SetWinEventHook` on this desktop) would need a thread
//! switched to the sandbox desktop with `SetThreadDesktop` plus its own message loop and timers for the
//! deadlines; for a deliberately slow, best-effort cleanup that was not worth the extra moving parts.
//!
//! Log (`data\security.log`, never a title or window text):
//! `<time> closed hidden window: <image>/<pid> class=<class>` and, ~10 s after the close, once
//! `<time> hidden window still open: <image>/<pid> class=<class> (not touched)`.
//! Fail-safe: a start failure is a warning, the session runs anyway. This is not a security boundary.

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{BOOL, FILETIME, HWND, LPARAM};
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
use windows_sys::Win32::System::StationsAndDesktops::{EnumDesktopWindows, HDESK};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GWL_STYLE, GetClassNameW, GetWindowLongW, GetWindowThreadProcessId, IsWindow, PostMessageW, WM_CLOSE, WS_VISIBLE,
};

use crate::OwnedHandle;
use crate::job::SandboxJob;
use crate::netutil::{NetLog, local_stamp};
use crate::watcher::SECURITY_LOG_FILE;

/// A window must stay visible this long before it gets its one `WM_CLOSE`.
pub const GRACE_MS: u64 = 3_000;
/// After the `WM_CLOSE`, a window still there this long is logged once as "still open" and left alone.
pub const STILL_OPEN_MS: u64 = 10_000;
/// Poll interval while nothing is waiting for a deadline.
pub const IDLE_POLL: Duration = Duration::from_millis(2_000);
/// Poll interval while at least one window waits for its deadline.
pub const BUSY_POLL: Duration = Duration::from_millis(500);

/// Window classes that are never closed (compared case-insensitively): the console window and the
/// pseudo-console window of ConPTY (terminals, node-pty) and the IME helper windows every GUI thread gets.
pub const IGNORED_CLASSES: [&str; 5] = ["ConsoleWindowClass", "PseudoConsoleWindow", "IME", "MSCTFIME UI", "Default IME"];

/// One top-level window with everything the filter needs (recorded data, no Win32 calls).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinRec {
    pub hwnd: isize,
    pub pid: u32,
    /// Creation time (FILETIME) of the owner process; with `pid` it identifies the process for good.
    pub created: i64,
    pub image: String,
    pub class: String,
    pub visible: bool,
    /// The owner is a live process of our job (verified by the caller).
    pub in_job: bool,
}

/// Whether the filter considers a window at all (the grace period comes on top, see [`Tracker`]).
pub fn is_candidate(w: &WinRec) -> bool {
    w.visible && w.in_job && !IGNORED_CLASSES.iter().any(|c| c.eq_ignore_ascii_case(&w.class))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Post one `WM_CLOSE` and log it.
    Close(WinRec),
    /// The window survived its close for [`STILL_OPEN_MS`]: log once, do nothing.
    StillOpen(WinRec),
}

struct Entry {
    first_seen: u64,
    closed_at: Option<u64>,
    still_logged: bool,
}

/// The grace-period state machine. `now` is any monotonic millisecond clock.
#[derive(Default)]
pub struct Tracker {
    entries: HashMap<(isize, u32, i64), Entry>,
}

impl Tracker {
    /// Feed one enumeration. A window that disappears or turns invisible is forgotten (its timer resets).
    pub fn observe(&mut self, now: u64, wins: &[WinRec]) -> Vec<Action> {
        let live: Vec<&WinRec> = wins.iter().filter(|w| is_candidate(w)).collect();
        self.entries.retain(|k, _| live.iter().any(|w| (w.hwnd, w.pid, w.created) == *k));
        let mut out = Vec::new();
        for w in live {
            let e = self
                .entries
                .entry((w.hwnd, w.pid, w.created))
                .or_insert(Entry { first_seen: now, closed_at: None, still_logged: false });
            match e.closed_at {
                None if now.saturating_sub(e.first_seen) >= GRACE_MS => {
                    e.closed_at = Some(now);
                    out.push(Action::Close(w.clone()));
                }
                Some(t) if !e.still_logged && now.saturating_sub(t) >= STILL_OPEN_MS => {
                    e.still_logged = true;
                    out.push(Action::StillOpen(w.clone()));
                }
                _ => {}
            }
        }
        out
    }

    /// A window is waiting for a deadline (poll faster).
    pub fn pending(&self) -> bool {
        self.entries.values().any(|e| e.closed_at.is_none() || !e.still_logged)
    }
}

// ------------------------------------------------------------------ Win32 side

struct ProcInfo {
    created: i64,
    image: String,
    in_job: bool,
}

fn proc_info(pid: u32, job: &SandboxJob, job_pids: &[u32]) -> Option<ProcInfo> {
    if !job_pids.contains(&pid) {
        return None;
    }
    let h = OwnedHandle::from_raw(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
    let mut inside: BOOL = 0;
    if unsafe { IsProcessInJob(h.as_raw(), job.handle(), &raw mut inside) } == 0 || inside == 0 {
        return None;
    }
    let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    if unsafe { GetProcessTimes(h.as_raw(), &raw mut c, &raw mut e, &raw mut k, &raw mut u) } == 0 {
        return None;
    }
    let created = ((c.dwHighDateTime as i64) << 32) | c.dwLowDateTime as i64;
    let mut buf = [0u16; 520];
    let mut n = buf.len() as u32;
    let image = if unsafe { QueryFullProcessImageNameW(h.as_raw(), 0, buf.as_mut_ptr(), &raw mut n) } != 0 {
        let full = String::from_utf16_lossy(&buf[..n as usize]);
        full.rsplit('\\').next().unwrap_or("").to_string()
    } else {
        String::new()
    };
    Some(ProcInfo { created, image: clean(&image, 64), in_job: true })
}

/// Printable ASCII only, cut to `max` chars (log fields are never raw program data).
fn clean(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_ascii_graphic() { c } else { '?' }).take(max).collect()
}

struct RawWin {
    hwnd: HWND,
    pid: u32,
    class: String,
    visible: bool,
}

unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let v = unsafe { &mut *(lparam as *mut Vec<RawWin>) };
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, &raw mut pid) };
    let style = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32;
    let mut cls = [0u16; 128];
    let n = unsafe { GetClassNameW(hwnd, cls.as_mut_ptr(), cls.len() as i32) }.max(0) as usize;
    let class = String::from_utf16_lossy(&cls[..n.min(cls.len())]);
    v.push(RawWin { hwnd, pid, class, visible: style & WS_VISIBLE != 0 });
    1
}

/// Every top-level window of the desktop that passes the cheap filters, with its owner process resolved.
fn snapshot(desktop: HDESK, job: &SandboxJob) -> Vec<WinRec> {
    let mut raw: Vec<RawWin> = Vec::new();
    unsafe { EnumDesktopWindows(desktop, Some(enum_cb), (&raw mut raw) as LPARAM) };
    let job_pids = job.live_pids().unwrap_or_default();
    let mut cache: HashMap<u32, Option<ProcInfo>> = HashMap::new();
    let mut out = Vec::new();
    for w in raw {
        // only a visible, non-ignored window ever makes us look at its process
        if !w.visible || IGNORED_CLASSES.iter().any(|c| c.eq_ignore_ascii_case(&w.class)) {
            continue;
        }
        let info = cache.entry(w.pid).or_insert_with(|| proc_info(w.pid, job, &job_pids));
        if let Some(i) = info {
            out.push(WinRec {
                hwnd: w.hwnd as isize,
                pid: w.pid,
                created: i.created,
                image: i.image.clone(),
                class: clean(&w.class, 64),
                visible: true,
                in_job: i.in_job,
            });
        }
    }
    out
}

/// A running sweeper. Dropping it stops the thread (a window still open is left alone).
pub struct DesktopSweeper {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl DesktopSweeper {
    /// `desktop` is the session's own desktop handle (`SandboxDesktop`), valid until the session is torn
    /// down: stop the sweeper before that.
    pub fn start(desktop: usize, job: Arc<SandboxJob>, log: Arc<NetLog>) -> Result<Self, String> {
        let (tx, rx) = channel::<()>();
        let thread = std::thread::Builder::new()
            .name("code-sbx-desktop-sweeper".into())
            .spawn(move || {
                let desktop = desktop as *mut c_void;
                let t0 = Instant::now();
                let mut tracker = Tracker::default();
                let mut wait = IDLE_POLL;
                loop {
                    match rx.recv_timeout(wait) {
                        Err(RecvTimeoutError::Timeout) => {}
                        _ => break,
                    }
                    let now = t0.elapsed().as_millis() as u64;
                    let wins = snapshot(desktop, &job);
                    for a in tracker.observe(now, &wins) {
                        act(&a, &job, &log);
                    }
                    wait = if tracker.pending() { BUSY_POLL } else { IDLE_POLL };
                }
            })
            .map_err(|e| format!("sweeper thread spawn failed: {e}"))?;
        Ok(Self { stop: Some(tx), thread: Some(thread) })
    }

    pub fn stop(&mut self) {
        self.stop = None; // the closed channel ends the loop at once
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for DesktopSweeper {
    fn drop(&mut self) {
        self.stop();
    }
}

fn act(a: &Action, job: &SandboxJob, log: &NetLog) {
    match a {
        Action::Close(w) => {
            // the process must still be the same one (PID reuse) and still ours
            let pids = job.live_pids().unwrap_or_default();
            if !proc_info(w.pid, job, &pids).is_some_and(|i| i.created == w.created) {
                return;
            }
            // the window must still exist and still belong to that process (HWND reuse)
            let hwnd = w.hwnd as HWND;
            let mut owner = 0u32;
            if unsafe { IsWindow(hwnd) } == 0 || unsafe { GetWindowThreadProcessId(hwnd, &raw mut owner) } == 0 || owner != w.pid {
                return;
            }
            // PostMessage, never SendMessage: a hung window must not hang us
            unsafe { PostMessageW(w.hwnd as HWND, WM_CLOSE, 0, 0) };
            log.log(&format!("{} closed hidden window: {}/{} class={}", local_stamp(), w.image, w.pid, w.class));
        }
        Action::StillOpen(w) => {
            log.log(&format!("{} hidden window still open: {}/{} class={} (not touched)", local_stamp(), w.image, w.pid, w.class));
        }
    }
}

/// Fail-safe start for a session (see [`DesktopSweeper::start`]). `log` is the watcher's security log when it
/// runs (one writer for the file), else `data\security.log` is opened here.
pub fn start_for_session(desktop: usize, job: Arc<SandboxJob>, data_dir: &Path, log: Option<Arc<NetLog>>) -> Option<DesktopSweeper> {
    let log = log.unwrap_or_else(|| NetLog::with_cap(Some(&data_dir.join(SECURITY_LOG_FILE)), crate::netutil::SECURITY_LOG_CAP));
    match DesktopSweeper::start(desktop, job, log.clone()) {
        Ok(s) => Some(s),
        Err(e) => {
            log.log(&format!("{} WARNING desktop sweeper not started: {e}", local_stamp()));
            eprintln!("code-sbx: warning: the hidden-window sweeper did not start ({e}); the session runs without it");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn win(hwnd: isize, class: &str) -> WinRec {
        WinRec { hwnd, pid: 100, created: 5, image: "notepad.exe".into(), class: class.into(), visible: true, in_job: true }
    }

    #[test]
    fn filter_keeps_only_visible_job_windows_of_other_classes() {
        assert!(is_candidate(&win(1, "Notepad")));
        for c in ["ConsoleWindowClass", "consolewindowclass", "PseudoConsoleWindow", "IME", "MSCTFIME UI", "Default IME"] {
            assert!(!is_candidate(&win(1, c)), "{c}");
        }
        let mut w = win(1, "Notepad");
        w.visible = false;
        assert!(!is_candidate(&w));
        let mut w = win(1, "Notepad");
        w.in_job = false;
        assert!(!is_candidate(&w));
    }

    #[test]
    fn close_comes_once_after_the_grace_period_and_still_open_once_after_ten_seconds() {
        let mut t = Tracker::default();
        let w = [win(1, "Notepad")];
        assert!(t.observe(0, &w).is_empty());
        assert!(t.pending());
        assert!(t.observe(GRACE_MS - 1, &w).is_empty());
        assert_eq!(t.observe(GRACE_MS, &w), vec![Action::Close(w[0].clone())]);
        assert!(t.observe(GRACE_MS + 500, &w).is_empty(), "never a second close");
        assert!(t.observe(GRACE_MS + STILL_OPEN_MS - 1, &w).is_empty());
        assert_eq!(t.observe(GRACE_MS + STILL_OPEN_MS, &w), vec![Action::StillOpen(w[0].clone())]);
        assert!(t.observe(GRACE_MS + STILL_OPEN_MS + 5_000, &w).is_empty(), "logged once");
        assert!(!t.pending(), "nothing left to wait for");
    }

    #[test]
    fn a_window_that_closes_or_hides_in_time_is_not_touched_and_its_timer_resets() {
        let mut t = Tracker::default();
        let w = [win(1, "Notepad")];
        t.observe(0, &w);
        assert!(t.observe(2_000, &[]).is_empty());
        assert!(!t.pending());
        // back (same handle value): the timer starts again
        assert!(t.observe(2_500, &w).is_empty());
        assert!(t.observe(2_500 + GRACE_MS - 1, &w).is_empty());
        // hidden for one poll, then visible again: reset as well
        let mut h = w.clone();
        h[0].visible = false;
        assert!(t.observe(2_500 + GRACE_MS, &h).is_empty());
        assert!(t.observe(2_500 + GRACE_MS + 100, &w).is_empty());
        assert_eq!(t.observe(2_500 + GRACE_MS + 100 + GRACE_MS, &w).len(), 1);
    }

    #[test]
    fn ignored_and_foreign_windows_never_get_an_action() {
        let mut t = Tracker::default();
        let mut foreign = win(2, "Notepad");
        foreign.in_job = false;
        let ws = [win(1, "ConsoleWindowClass"), win(3, "PseudoConsoleWindow"), foreign];
        for now in [0, GRACE_MS, GRACE_MS * 5, GRACE_MS * 20] {
            assert!(t.observe(now, &ws).is_empty());
        }
        assert!(!t.pending());
    }

    #[test]
    fn a_reused_handle_value_of_another_process_is_a_new_window() {
        let mut t = Tracker::default();
        t.observe(0, &[win(1, "Notepad")]);
        let mut other = win(1, "Notepad");
        other.pid = 200;
        // same hwnd, other process: starts its own grace period
        assert!(t.observe(GRACE_MS, &[other.clone()]).is_empty());
        assert_eq!(t.observe(GRACE_MS * 2, &[other.clone()]), vec![Action::Close(other)]);
    }

    #[test]
    fn log_fields_are_printable_ascii_and_short() {
        assert_eq!(clean("not epad\u{e4}.exe", 64), "not?epad?.exe");
        assert_eq!(clean(&"a".repeat(100), 64).len(), 64);
    }

    // ------------------------------------------------------------------ host test (real session)

    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::drive;
    use crate::env_host_tests::TmpGuard;
    use crate::session::{Session, SessionOptions, teardown_problems};
    use std::path::PathBuf;


    /// Real session: `cmd /c winver.exe` (a caller that waits for a GUI program) returns after the sweeper
    /// closed its window (the Store notepad of Windows 11 crashes with 0xC0000005 when it is the FIRST
    /// packaged program started in a fresh session, also at the Step 4 commit on this machine, so a classic
    /// program is used; knowledge section 1) (3 s grace, one WM_CLOSE, logged); a windowless console child (PowerShell
    /// sleep) is untouched and keeps running; teardown is byte-identical.
    #[test]
    #[ignore = "host: hidden GUI window sweeper"]
    fn host_sweeper_closes_a_gui_window_so_the_caller_returns_and_leaves_console_programs() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let bin = root.join("target").join("debug").join("code-sbx.exe");
        assert!(bin.is_file(), "build the bin first (cargo build): {}", bin.display());
        let top = crate::env_host_tests::project_tmp("m010-sweeper");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(dist.join("data")).unwrap();

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin);
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        let mut sweeper = start_for_session(session.desktop_handle(), session.job.clone(), &dist.join("data"), None)
            .expect("sweeper must start");

        // a console child that must stay untouched while the GUI program is handled
        let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let cmd_ps = crate::join_win32_args(&[ps.to_str().unwrap(), "-NoProfile", "-Command", "Start-Sleep -Seconds 40"]);
        let sleeper = session.spawn_background(ps, &cmd_ps, Path::new(&session.drive_root), &[]).expect("sleeper");

        // the caller that waits for a GUI program
        let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        let line = crate::join_win32_args(&[cmd.to_str().unwrap(), "/c", "winver.exe"]);
        let t0 = Instant::now();
        let (code, out) = session.run_command(cmd, &line, 30).expect("cmd /c winver must return");
        let took = t0.elapsed();
        println!("cmd /c winver returned exit {code} after {took:?}; output {out:?}");
        assert!(took >= Duration::from_millis(2_000), "closed before the grace period: {took:?}");
        assert!(took <= Duration::from_secs(10), "the sweeper was too slow: {took:?}");
        assert_eq!(sleeper.exit_code(), None, "the windowless console child must keep running");

        sweeper.stop();
        drop(sweeper);
        let log = std::fs::read_to_string(dist.join("data").join(SECURITY_LOG_FILE)).unwrap();
        println!("---- security.log\n{log}----");
        let low = log.to_ascii_lowercase();
        assert_eq!(low.matches("closed hidden window: winver.exe/").count(), 1, "{log}");
        assert!(!low.contains("powershell.exe/") && !low.contains("cmd.exe/") && !low.contains("still open"), "{log}");
        assert!(!low.contains("title") && !low.contains("untitled"), "no window text in the log: {log}");
        assert_eq!(sleeper.exit_code(), None);
        let _ = sleeper.terminate_and_wait(10);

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
    }
}
