//! M010 Step 2 (rules row H26): the watcher, LOG-ONLY.
//!
//! Code inside the sandbox can make Windows show a system box (MB_SERVICE_NOTIFICATION, NtRaiseHardError,
//! fail-fast, the PowerShell `Start-Process -Wait` crash) on the user's real desktop. The watcher notices
//! such boxes and says which sandbox program raised them. It never touches a box (no WM_CLOSE, no kill),
//! never shows anything, and is not a security boundary: if it cannot start, the session runs anyway.
//! (Only the Step 5 sink in `offender.rs` acts, and only on an attributed box.)
//!
//! Threads (both block, nothing polls while idle):
//! - hook thread: out-of-context `SetWinEventHook` (EVENT_OBJECT_DESTROY..HIDE, no DLL injection) with its
//!   own message loop. For a SHOW event it checks FIRST that the window's owner process is the session's
//!   `csrss.exe` (`GetWindowThreadProcessId`) and only then reads the class name (`#32770`). Windows of other
//!   programs are never looked at. Accepted boxes go to the worker as plain messages.
//! - worker thread: `recv()` on a channel; with a decision pending it waits only until the deadline.
//!
//! Attribution (S31 rule v2, measured 93/93 correct, 0 of 22 host boxes attributed): a candidate is a job
//! thread in state Waiting with wait reason WrLpcReply (17) whose wait started at most 50 ms before the show
//! event (`WaitTime` counts 15.625 ms kernel ticks); the candidate must still be in the SAME wait ~220 ms
//! later; exactly one survivor = "attributed", else "unattributed". When the box closes, the wait of an
//! attributed candidate must have ended within 50 ms of the close = "confirmed".
//!
//! Step 3 (badge, banner) and Step 5 (end repeat offenders) use [`WatchEvent`] through the [`Sink`] callback
//! of [`WatcherConfig`]. The sink runs on the worker thread: keep it short. The log only records.

use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::c_void;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, EnumChildWindows, GetClassNameW, GetMessageW, GetWindowTextW, GetWindowThreadProcessId,
    IsWindow, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, TranslateMessage, WM_QUIT,
};

use crate::netutil::{NetLog, local_stamp};

/// `security.log` in the host-only `data\` folder (capped like `ide-net.log`: 256 KiB, rolled once to `.1`).
pub const SECURITY_LOG_FILE: &str = "security.log";

/// Wait start at most this long before the show event (ms).
pub const WINDOW_MS: i32 = 50;
/// The same wait must still be there this long after the show event.
pub const PERSIST_DELAY: Duration = Duration::from_millis(220);
/// The candidate's wait must end within this long after the box closes (ms).
pub const CONFIRM_MS: i32 = 50;
/// One tick of slack for the 15.625 ms kernel tick granularity before a close.
const TICK_SLACK_MS: i32 = 16;
/// After a close, look for the wake at most this long.
const CONFIRM_LOOK: Duration = Duration::from_millis(80);
const CONFIRM_STEP: Duration = Duration::from_millis(4);
/// At most this many boxes waiting for their decision / tracked as open (bursts are logged, not checked).
const MAX_PENDING: usize = 16;
const MAX_OPEN: usize = 64;
/// Longest box text kept (H26).
pub const MAX_TEXT_CHARS: usize = 200;

const WAIT_STATE: u32 = 5;
const WR_LPC_REPLY: u32 = 17;

const EVENT_OBJECT_DESTROY: u32 = 0x8001;
const EVENT_OBJECT_SHOW: u32 = 0x8002;
const EVENT_OBJECT_HIDE: u32 = 0x8003;
const WINEVENT_OUTOFCONTEXT: u32 = 0;
const WINEVENT_SKIPOWNPROCESS: u32 = 2;
const BOX_CLASS: &str = "#32770";

// ------------------------------------------------------------------ public API (Steps 3 and 5)

/// The sandbox program a box was blamed on. `created` (process creation time, FILETIME) is the guard
/// against PID reuse: whoever acts on `pid` must compare it first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Culprit {
    pub pid: u32,
    pub created: i64,
    pub image: String,
    pub tid: u32,
    /// `WaitTime` (kernel ticks) of the raising wait.
    pub wait_time: u32,
}

/// One box on the user's desktop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoxInfo {
    pub id: u64,
    pub hwnd: isize,
    pub csrss_pid: u32,
    /// The hook's event time (GetTickCount domain, ms).
    pub shown_tick: u32,
    /// UTC time of the show event (as seen by the worker) (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
    pub time: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Confirmation {
    /// The box was not attributed, so there is nothing to confirm.
    NotApplicable,
    /// The candidate's wait ended within 50 ms of the close.
    Confirmed,
    NotConfirmed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchEvent {
    /// ~220 ms after the show: one persistent candidate. `text` (at most 200 chars) is read only here.
    Attributed { info: BoxInfo, culprit: Culprit, text: String, decided_ms: u64 },
    /// ~220 ms after the show: no unique persistent candidate (says nothing about blame).
    Unattributed { info: BoxInfo, why: String, decided_ms: u64 },
    /// The box was closed (by the user). `culprit` is set for an attributed box.
    Closed { info: BoxInfo, culprit: Option<Culprit>, open_ms: u64, confirmation: Confirmation },
}

/// Called on the worker thread for every event. Must not block for long and must not panic.
pub type Sink = Arc<dyn Fn(&WatchEvent) + Send + Sync>;

pub struct WatcherConfig {
    /// PIDs of the sandbox job right now (only these processes are ever looked at).
    pub job_pids: Arc<dyn Fn() -> Vec<u32> + Send + Sync>,
    /// `data\security.log`.
    pub log: Arc<NetLog>,
    pub sink: Option<Sink>,
    /// [watcher] end_repeat_offenders: only the start line of the log states it (the ending itself is the
    /// offender module's job).
    pub end_repeat_offenders: bool,
}

/// The mode word of the watcher started log line.
pub(crate) fn mode_text(end_repeat_offenders: bool) -> &'static str {
    if end_repeat_offenders { "warn + end repeat offenders" } else { "warn-only" }
}

/// A running watcher. Dropping it stops both threads; boxes still open are logged and not touched.
pub struct Watcher {
    hook_tid: u32,
    hook: Option<JoinHandle<()>>,
    worker: Option<JoinHandle<()>>,
    tx: Sender<Raw>,
    log: Arc<NetLog>,
}

impl Watcher {
    /// The security log this watcher writes (shared with the hidden-window sweeper: one writer per file).
    pub fn log(&self) -> Arc<NetLog> {
        self.log.clone()
    }

    pub fn start(cfg: WatcherConfig) -> Result<Watcher, String> {
        let mut buf = SnapBuf::default();
        let csrss = find_session_csrss(&mut buf)?;
        let (tx, rx) = channel::<Raw>();
        let (ready_tx, ready_rx) = channel::<Result<u32, String>>();
        let hook_tx = tx.clone();
        let abort = Arc::new(AtomicBool::new(false));
        let hook_abort = abort.clone();
        let hook = std::thread::Builder::new()
            .name("code-sbx-watcher-hook".into())
            .spawn(move || hook_thread(csrss, hook_tx, ready_tx, hook_abort))
            .map_err(|e| format!("hook thread spawn failed: {e}"))?;
        let hook_tid = match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                let _ = hook.join();
                return Err(e);
            }
            Err(_) => {
                reap_hook(hook, &abort, &ready_rx, |t| unsafe { PostThreadMessageW(t, WM_QUIT, 0, 0) } != 0, Duration::from_secs(2));
                return Err("hook thread did not report back".into());
            }
        };
        let (log, mode) = (cfg.log.clone(), mode_text(cfg.end_repeat_offenders));
        let core = Core::new(RealEnv { buf, pids: cfg.job_pids }, cfg.log, cfg.sink, csrss);
        let worker = std::thread::Builder::new().name("code-sbx-watcher".into()).spawn(move || worker_loop(core, rx));
        let worker = match worker {
            Ok(w) => w,
            Err(e) => {
                let mut w = Watcher { hook_tid, hook: Some(hook), worker: None, tx, log: log.clone() };
                w.stop();
                return Err(format!("worker thread spawn failed: {e}"));
            }
        };
        log.log(&format!("{} watcher started (session csrss.exe pid {csrss}, {mode})", local_stamp()));
        Ok(Watcher { hook_tid, hook: Some(hook), worker: Some(worker), tx, log })
    }

    /// Stop both threads (idempotent). Open boxes are logged as "still open at stop" and left alone.
    pub fn stop(&mut self) {
        if let Some(h) = self.hook.take() {
            if unsafe { PostThreadMessageW(self.hook_tid, WM_QUIT, 0, 0) } != 0 {
                let _ = h.join();
            }
        }
        let _ = self.tx.send(Raw::Stop);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Fail-safe start for a session: `data\security.log`, the job's live PIDs. A watcher that cannot start
/// is a warning in the log and on stderr; the session goes on.
pub fn start_for_job(
    job: Arc<crate::job::SandboxJob>,
    data_dir: &Path,
    sink: Option<Sink>,
    end_repeat_offenders: bool,
) -> Option<Watcher> {
    let log = NetLog::with_cap(Some(&data_dir.join(SECURITY_LOG_FILE)), crate::netutil::SECURITY_LOG_CAP);
    let cfg = WatcherConfig {
        job_pids: Arc::new(move || job.live_pids().unwrap_or_default()),
        log: log.clone(),
        sink,
        end_repeat_offenders,
    };
    match Watcher::start(cfg) {
        Ok(w) => Some(w),
        Err(e) => {
            log.log(&format!("{} WARNING watcher not started: {e}", local_stamp()));
            eprintln!("code-sbx: warning: the system-box watcher did not start ({e}); the session runs without it");
            None
        }
    }
}

// ------------------------------------------------------------------ thread snapshots

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadRec {
    pub tid: u32,
    pub state: u32,
    pub wait_reason: u32,
    pub wait_time: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcRec {
    pub pid: u32,
    pub created: i64,
    pub session_id: u32,
    pub image: String,
    pub threads: Vec<ThreadRec>,
}

const PROC_REC_SIZE: usize = 256; // x64 SYSTEM_PROCESS_INFORMATION; the thread records follow
const THREAD_REC_SIZE: usize = 80; // x64 SYSTEM_THREAD_INFORMATION

fn u32_at(b: &[u8], o: usize) -> u32 {
    o.checked_add(4)
        .and_then(|e| b.get(o..e))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_le_bytes)
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    o.checked_add(8)
        .and_then(|e| b.get(o..e))
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map_or(0, u64::from_le_bytes)
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    o.checked_add(2)
        .and_then(|e| b.get(o..e))
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(0, u16::from_le_bytes)
}

/// Parse a `SystemProcessInformation` buffer that was read at address `base`. Only processes for which
/// `keep(pid, image)` is true get their threads read. Malformed data ends the walk, never panics.
pub fn parse_snapshot(buf: &[u8], base: u64, keep: &dyn Fn(u32, &str) -> bool) -> Vec<ProcRec> {
    let mut out = Vec::new();
    let mut off = 0usize;
    for _ in 0..100_000 {
        if off.checked_add(PROC_REC_SIZE).is_none_or(|e| e > buf.len()) {
            break;
        }
        let next = u32_at(buf, off) as usize;
        let nthreads = u32_at(buf, off + 4) as usize;
        let created = u64_at(buf, off + 32) as i64;
        let (name_len, name_ptr) = (u16_at(buf, off + 56) as usize, u64_at(buf, off + 64));
        let pid = u64_at(buf, off + 80) as u32;
        let session_id = u32_at(buf, off + 100);
        let image = name_ptr
            .checked_sub(base)
            .and_then(|o| usize::try_from(o).ok())
            .and_then(|o| o.checked_add(name_len).and_then(|e| buf.get(o..e)))
            .map(|s| {
                let w: Vec<u16> = s.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
                String::from_utf16_lossy(&w)
            })
            .unwrap_or_default();
        if keep(pid, &image) {
            let mut threads = Vec::new();
            for i in 0..nthreads.min(100_000) {
                let t = off + PROC_REC_SIZE + i * THREAD_REC_SIZE;
                if t.checked_add(THREAD_REC_SIZE).is_none_or(|e| e > buf.len()) {
                    break;
                }
                threads.push(ThreadRec {
                    tid: u64_at(buf, t + 48) as u32,
                    state: u32_at(buf, t + 68),
                    wait_reason: u32_at(buf, t + 72),
                    wait_time: u32_at(buf, t + 24),
                });
            }
            out.push(ProcRec { pid, created, session_id, image, threads });
        }
        if next == 0 {
            break;
        }
        off = match off.checked_add(next) {
            Some(o) => o,
            None => break,
        };
    }
    out
}

/// Reusable 8-byte-aligned buffer for `NtQuerySystemInformation(SystemProcessInformation)`.
#[derive(Default)]
struct SnapBuf {
    words: Vec<u64>,
}

type NtQuerySystemInformationFn = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;

impl SnapBuf {
    fn read(&mut self, keep: &dyn Fn(u32, &str) -> bool) -> Result<Vec<ProcRec>, String> {
        let addr = crate::job::ntdll_proc(c"NtQuerySystemInformation").ok_or("NtQuerySystemInformation not found")?;
        let f = unsafe { std::mem::transmute::<usize, NtQuerySystemInformationFn>(addr) };
        if self.words.len() < (1 << 17) {
            self.words.resize(1 << 17, 0); // 1 MiB
        }
        for _ in 0..8 {
            let mut ret = 0u32;
            let st = unsafe { f(5, self.words.as_mut_ptr().cast(), (self.words.len() * 8) as u32, &raw mut ret) };
            if st >= 0 {
                let bytes = unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.words.len() * 8) };
                return Ok(parse_snapshot(bytes, self.words.as_ptr() as u64, keep));
            }
            if st as u32 == 0xC000_0004 {
                // STATUS_INFO_LENGTH_MISMATCH: the process list grew
                let want = (ret as usize / 8 + 4096).max(self.words.len() * 2);
                if want > (64 << 20) / 8 {
                    return Err("process list larger than 64 MiB".into());
                }
                self.words.resize(want, 0);
                continue;
            }
            return Err(format!("NtQuerySystemInformation failed: 0x{:08x}", st as u32));
        }
        Err("NtQuerySystemInformation: the process list kept growing".into())
    }
}

/// The `csrss.exe` of this process's own session (the owner of the session's system boxes).
fn find_session_csrss(buf: &mut SnapBuf) -> Result<u32, String> {
    let me = std::process::id();
    let all = buf.read(&|pid, image| pid == me || image.eq_ignore_ascii_case("csrss.exe"))?;
    pick_csrss(&all, me)
}

/// Pure part of [`find_session_csrss`]: the csrss.exe whose session is the one of process `me`.
pub fn pick_csrss(all: &[ProcRec], me: u32) -> Result<u32, String> {
    let session = all.iter().find(|p| p.pid == me).map(|p| p.session_id).ok_or("own process not in the list")?;
    let mut it = all.iter().filter(|p| p.session_id == session && p.image.eq_ignore_ascii_case("csrss.exe"));
    match (it.next(), it.next()) {
        (Some(p), None) => Ok(p.pid),
        (None, _) => Err(format!("no csrss.exe in session {session}")),
        _ => Err(format!("several csrss.exe in session {session}")),
    }
}

// ------------------------------------------------------------------ the blame rule (pure)

/// `WaitTime` kernel ticks (15.625 ms) as milliseconds in the GetTickCount domain (wraps like it).
pub fn wait_start_ms(wait_time: u32) -> u32 {
    (u64::from(wait_time) * 15_625 / 1000) as u32
}

fn in_lpc_wait(t: &ThreadRec) -> bool {
    t.state == WAIT_STATE && t.wait_reason == WR_LPC_REPLY
}

/// Job threads in WrLpcReply whose wait started 0..=50 ms before the show event.
pub fn candidates(snap: &[ProcRec], show_tick: u32) -> Vec<Culprit> {
    let mut v = Vec::new();
    for p in snap {
        for t in p.threads.iter().filter(|t| in_lpc_wait(t)) {
            let delta = show_tick.wrapping_sub(wait_start_ms(t.wait_time)) as i32;
            if (0..=WINDOW_MS).contains(&delta) {
                v.push(Culprit { pid: p.pid, created: p.created, image: p.image.clone(), tid: t.tid, wait_time: t.wait_time });
            }
        }
    }
    v
}

/// Candidates that are still in the SAME wait (same pid + creation time, thread, wait time).
pub fn survivors(first: &[Culprit], later: &[ProcRec]) -> Vec<Culprit> {
    first
        .iter()
        .filter(|c| {
            later
                .iter()
                .find(|p| p.pid == c.pid && p.created == c.created)
                .and_then(|p| p.threads.iter().find(|t| t.tid == c.tid))
                .is_some_and(|t| in_lpc_wait(t) && t.wait_time == c.wait_time)
        })
        .cloned()
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Attributed(Culprit),
    Unattributed(String),
}

/// A unique persistent candidate = attributed; none or several = unattributed.
pub fn decide(first: &[Culprit], later: &[ProcRec]) -> Verdict {
    let s = survivors(first, later);
    match s.as_slice() {
        [one] => Verdict::Attributed(one.clone()),
        _ => Verdict::Unattributed(format!("{} candidate(s), {} persistent", first.len(), s.len())),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wake {
    /// Still in the raising wait.
    Still,
    /// Left the wait; the value is the wake time minus the close time (ms).
    Woke(i32),
    /// Thread or process gone.
    Gone,
}

/// Did the candidate's wait end? A changed `WaitTime` tells when the thread was made ready; otherwise the
/// observation time (`elapsed_ms` after the close) is used.
pub fn wake_state(c: &Culprit, snap: &[ProcRec], close_tick: u32, elapsed_ms: u32) -> Wake {
    let Some(t) = snap
        .iter()
        .find(|p| p.pid == c.pid && p.created == c.created)
        .and_then(|p| p.threads.iter().find(|t| t.tid == c.tid))
    else {
        return Wake::Gone;
    };
    if in_lpc_wait(t) && t.wait_time == c.wait_time {
        return Wake::Still;
    }
    let at = if t.wait_time != c.wait_time { wait_start_ms(t.wait_time) } else { close_tick.wrapping_add(elapsed_ms) };
    Wake::Woke(at.wrapping_sub(close_tick) as i32)
}

pub fn judge_confirmation(w: Wake) -> Confirmation {
    match w {
        Wake::Woke(d) if (-TICK_SLACK_MS..=CONFIRM_MS).contains(&d) => Confirmation::Confirmed,
        Wake::Woke(d) if d < 0 => Confirmation::NotConfirmed(format!("wait ended {} ms before the box closed", -d)),
        Wake::Woke(d) => Confirmation::NotConfirmed(format!("wait ended {d} ms after the box closed")),
        Wake::Still => Confirmation::NotConfirmed("still waiting after the box closed".into()),
        Wake::Gone => Confirmation::NotConfirmed("program or thread already gone".into()),
    }
}

// ------------------------------------------------------------------ hook side (filter order)

/// What the hook may ask about a window. The owner is always asked first.
pub trait WindowProbe {
    fn owner_pid(&self, hwnd: isize) -> Option<u32>;
    fn class_name(&self, hwnd: isize) -> Option<String>;
}

/// True only for a dialog (`#32770`) owned by the session's csrss.exe. The class name of a window that
/// another process owns is never read.
pub fn is_session_box(p: &dyn WindowProbe, hwnd: isize, csrss_pid: u32) -> bool {
    p.owner_pid(hwnd) == Some(csrss_pid) && p.class_name(hwnd).as_deref() == Some(BOX_CLASS)
}

struct RealProbe;

/// The window is still a dialog owned by the session's csrss.exe (a reused handle value is not enough).
/// Step 5 asks this right before it closes an attributed box.
pub(crate) fn is_live_session_box(hwnd: isize, csrss_pid: u32) -> bool {
    (unsafe { IsWindow(hwnd as HWND) }) != 0 && is_session_box(&RealProbe, hwnd, csrss_pid)
}

impl WindowProbe for RealProbe {
    fn owner_pid(&self, hwnd: isize) -> Option<u32> {
        let mut pid = 0u32;
        let tid = unsafe { GetWindowThreadProcessId(hwnd as HWND, &raw mut pid) };
        (tid != 0 && pid != 0).then_some(pid)
    }

    fn class_name(&self, hwnd: isize) -> Option<String> {
        let mut b = [0u16; 64];
        let n = unsafe { GetClassNameW(hwnd as HWND, b.as_mut_ptr(), b.len() as i32) };
        (n > 0).then(|| String::from_utf16_lossy(&b[..n as usize]))
    }
}

enum Raw {
    Shown { hwnd: isize, tick: u32, at: Instant },
    Closed { hwnd: isize, tick: u32, at: Instant },
    /// A box was seen but too many are open: logged, not checked.
    Skipped { hwnd: isize },
    Stop,
}

/// State of the hook callback (lives in a thread-local of the hook thread).
struct HookCtx {
    csrss_pid: u32,
    tx: Sender<Raw>,
    open: HashSet<isize>,
}

impl HookCtx {
    fn on_event(&mut self, probe: &dyn WindowProbe, event: u32, hwnd: isize, tick: u32) {
        let at = Instant::now();
        match event {
            EVENT_OBJECT_SHOW => {
                if self.open.contains(&hwnd) || !is_session_box(probe, hwnd, self.csrss_pid) {
                    return;
                }
                if self.open.len() >= MAX_OPEN {
                    let _ = self.tx.send(Raw::Skipped { hwnd });
                    return;
                }
                self.open.insert(hwnd);
                let _ = self.tx.send(Raw::Shown { hwnd, tick, at });
            }
            EVENT_OBJECT_HIDE | EVENT_OBJECT_DESTROY => {
                // only a handle value is compared; the window itself is not touched
                if self.open.remove(&hwnd) {
                    let _ = self.tx.send(Raw::Closed { hwnd, tick, at });
                }
            }
            _ => {}
        }
    }
}

thread_local! {
    static HOOK_CTX: RefCell<Option<HookCtx>> = const { RefCell::new(None) };
}

unsafe extern "system" fn hook_proc(
    _hook: *mut c_void,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    id_child: i32,
    _thread: u32,
    tick: u32,
) {
    // OBJID_WINDOW / CHILDID_SELF: the window itself, not one of its parts
    if hwnd.is_null() || id_object != 0 || id_child != 0 {
        return;
    }
    HOOK_CTX.with(|c| {
        if let Ok(mut g) = c.try_borrow_mut() {
            if let Some(ctx) = g.as_mut() {
                ctx.on_event(&RealProbe, event, hwnd as isize, tick);
            }
        }
    });
}

/// The hook thread did not report ready in time: tell it to give up (`abort`), quit its loop if it did get
/// ready meanwhile, and join it within `bound`; a thread still stuck after that is detached (it exits by
/// itself once it sees `abort`).
fn reap_hook(
    hook: JoinHandle<()>,
    abort: &AtomicBool,
    ready_rx: &Receiver<Result<u32, String>>,
    quit: impl Fn(u32) -> bool,
    bound: Duration,
) {
    abort.store(true, Ordering::SeqCst);
    let end = Instant::now() + bound;
    let mut quit_sent = false;
    while !hook.is_finished() && Instant::now() < end {
        if !quit_sent {
            if let Ok(Ok(tid)) = ready_rx.try_recv() {
                quit_sent = quit(tid);
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if hook.is_finished() {
        let _ = hook.join();
    }
}

fn hook_thread(csrss_pid: u32, tx: Sender<Raw>, ready: Sender<Result<u32, String>>, abort: Arc<AtomicBool>) {
    HOOK_CTX.with(|c| *c.borrow_mut() = Some(HookCtx { csrss_pid, tx, open: HashSet::new() }));
    let hook = unsafe {
        SetWinEventHook(
            EVENT_OBJECT_DESTROY,
            EVENT_OBJECT_HIDE,
            null_mut(),
            Some(hook_proc),
            0,
            0,
            WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
        )
    };
    if hook.is_null() {
        let _ = ready.send(Err(format!("SetWinEventHook failed: {}", unsafe {
            windows_sys::Win32::Foundation::GetLastError()
        })));
        return;
    }
    // create the thread's message queue before the thread id is handed out (PostThreadMessage needs it)
    let mut msg: MSG = unsafe { std::mem::zeroed() };
    unsafe { PeekMessageW(&raw mut msg, null_mut(), 0, 0, PM_NOREMOVE) };
    if abort.load(Ordering::SeqCst)
        || ready.send(Ok(unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() })).is_err()
    {
        // the starter gave up: no one will stop this thread, so end it here
        unsafe { UnhookWinEvent(hook) };
        HOOK_CTX.with(|c| *c.borrow_mut() = None);
        return;
    }
    while unsafe { GetMessageW(&raw mut msg, null_mut(), 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }
    unsafe { UnhookWinEvent(hook) };
    HOOK_CTX.with(|c| *c.borrow_mut() = None);
}

// ------------------------------------------------------------------ worker

/// What the worker needs from the system (a fake in the unit tests).
trait Env {
    fn snapshot(&mut self) -> Result<Vec<ProcRec>, String>;
    /// Text of an attributed box (at most 200 chars).
    fn box_text(&mut self, hwnd: isize) -> String;
    fn now(&self) -> Instant;
    fn sleep(&mut self, d: Duration);
}

struct RealEnv {
    buf: SnapBuf,
    pids: Arc<dyn Fn() -> Vec<u32> + Send + Sync>,
}

impl Env for RealEnv {
    fn snapshot(&mut self) -> Result<Vec<ProcRec>, String> {
        let pids = (self.pids)();
        self.buf.read(&|pid, _| pids.contains(&pid))
    }

    fn box_text(&mut self, hwnd: isize) -> String {
        read_box_text(hwnd)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

struct Pending {
    info: BoxInfo,
    at: Instant,
    due: Instant,
    first: Vec<Culprit>,
}

struct OpenBox {
    info: BoxInfo,
    at: Instant,
    culprit: Option<Culprit>,
}

struct Core<E: Env> {
    env: E,
    log: Arc<NetLog>,
    sink: Option<Sink>,
    csrss_pid: u32,
    next_id: u64,
    pending: Vec<Pending>,
    open: Vec<OpenBox>,
}

fn ms(d: Duration) -> u64 {
    d.as_millis().min(u128::from(u64::MAX)) as u64
}

impl<E: Env> Core<E> {
    fn new(env: E, log: Arc<NetLog>, sink: Option<Sink>, csrss_pid: u32) -> Self {
        Self { env, log, sink, csrss_pid, next_id: 1, pending: Vec::new(), open: Vec::new() }
    }

    fn emit(&self, ev: &WatchEvent) {
        if let Some(s) = &self.sink {
            s(ev);
        }
    }

    fn line(&self, info: &BoxInfo, rest: &str) {
        self.log.log(&format!("{} box hwnd=0x{:x} csrss={} {rest}", local_stamp(), info.hwnd, info.csrss_pid));
    }

    fn new_info(&mut self, hwnd: isize, tick: u32) -> BoxInfo {
        let id = self.next_id;
        self.next_id += 1;
        BoxInfo { id, hwnd, csrss_pid: self.csrss_pid, shown_tick: tick, time: local_stamp() }
    }

    fn on_shown(&mut self, hwnd: isize, tick: u32, at: Instant) {
        let info = self.new_info(hwnd, tick);
        if self.pending.len() >= MAX_PENDING {
            self.line(&info, "unattributed (burst: too many boxes at once, not checked)");
            self.emit(&WatchEvent::Unattributed { info: info.clone(), why: "burst".into(), decided_ms: 0 });
            self.open.push(OpenBox { info, at, culprit: None });
            return;
        }
        let first = match self.env.snapshot() {
            Ok(s) => candidates(&s, tick),
            Err(e) => {
                self.line(&info, &format!("thread snapshot failed: {e}"));
                Vec::new()
            }
        };
        self.pending.push(Pending { info, at, due: at + PERSIST_DELAY, first });
    }

    fn on_skipped(&mut self, hwnd: isize) {
        let info = self.new_info(hwnd, 0);
        self.line(&info, "not checked (too many open boxes)");
    }

    /// Earliest decision still waiting.
    fn deadline(&self) -> Option<Instant> {
        self.pending.iter().map(|p| p.due).min()
    }

    fn run_due(&mut self, now: Instant) {
        if !self.pending.iter().any(|p| p.due <= now) {
            return;
        }
        let snap = match self.env.snapshot() {
            Ok(s) => s,
            Err(e) => {
                self.log.log(&format!("{} thread snapshot failed: {e}", local_stamp()));
                Vec::new()
            }
        };
        let (due, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending).into_iter().partition(|p| p.due <= now);
        self.pending = rest;
        for p in due {
            let decided_ms = ms(self.env.now().saturating_duration_since(p.at));
            match decide(&p.first, &snap) {
                Verdict::Attributed(c) => {
                    // the box text is read only now, only for an attributed box
                    let text = sanitize_text(&self.env.box_text(p.info.hwnd));
                    self.line(
                        &p.info,
                        &format!("decided={decided_ms}ms attributed {}/{} tid={} text=\"{text}\" shown={}", c.image, c.pid, c.tid, p.info.time),
                    );
                    self.emit(&WatchEvent::Attributed { info: p.info.clone(), culprit: c.clone(), text, decided_ms });
                    self.open.push(OpenBox { info: p.info, at: p.at, culprit: Some(c) });
                }
                Verdict::Unattributed(why) => {
                    self.line(&p.info, &format!("decided={decided_ms}ms unattributed ({why}) shown={}", p.info.time));
                    self.emit(&WatchEvent::Unattributed { info: p.info.clone(), why, decided_ms });
                    self.open.push(OpenBox { info: p.info, at: p.at, culprit: None });
                }
            }
        }
    }

    fn on_closed(&mut self, hwnd: isize, tick: u32, at: Instant) {
        if let Some(i) = self.pending.iter().position(|p| p.info.hwnd == hwnd) {
            let p = self.pending.remove(i);
            let open_ms = ms(at.saturating_duration_since(p.at));
            self.line(&p.info, &format!("closed open={open_ms}ms before the decision, unattributed"));
            self.emit(&WatchEvent::Unattributed { info: p.info.clone(), why: "closed before the decision".into(), decided_ms: open_ms });
            self.emit(&WatchEvent::Closed { info: p.info, culprit: None, open_ms, confirmation: Confirmation::NotApplicable });
            return;
        }
        let Some(i) = self.open.iter().position(|b| b.info.hwnd == hwnd) else { return };
        let b = self.open.remove(i);
        let open_ms = ms(at.saturating_duration_since(b.at));
        let confirmation = match &b.culprit {
            None => Confirmation::NotApplicable,
            Some(c) => {
                let mut wake = Wake::Gone;
                loop {
                    let elapsed = ms(self.env.now().saturating_duration_since(at)) as u32;
                    wake = match self.env.snapshot() {
                        Ok(s) => wake_state(c, &s, tick, elapsed),
                        Err(_) => wake,
                    };
                    if wake != Wake::Still || self.env.now().saturating_duration_since(at) >= CONFIRM_LOOK {
                        break;
                    }
                    self.env.sleep(CONFIRM_STEP);
                }
                judge_confirmation(wake)
            }
        };
        match &confirmation {
            Confirmation::NotApplicable => self.line(&b.info, &format!("closed open={open_ms}ms")),
            Confirmation::Confirmed => self.line(&b.info, &format!("closed open={open_ms}ms confirmed")),
            Confirmation::NotConfirmed(why) => {
                self.line(&b.info, &format!("closed open={open_ms}ms not confirmed ({why})"));
            }
        }
        self.emit(&WatchEvent::Closed { info: b.info, culprit: b.culprit, open_ms, confirmation });
    }

    /// At stop: boxes still up are logged and left alone.
    fn finish(&mut self, now: Instant) {
        for p in std::mem::take(&mut self.pending) {
            self.line(&p.info, &format!("still open at stop open={}ms, undecided (not touched)", ms(now.saturating_duration_since(p.at))));
        }
        for b in std::mem::take(&mut self.open) {
            let who = b.culprit.as_ref().map_or("unattributed".to_string(), |c| format!("attributed {}/{}", c.image, c.pid));
            self.line(&b.info, &format!("still open at stop open={}ms {who} (not touched)", ms(now.saturating_duration_since(b.at))));
        }
        self.log.log(&format!("{} watcher stopped", local_stamp()));
    }

    fn handle(&mut self, m: Raw) -> bool {
        match m {
            Raw::Shown { hwnd, tick, at } => self.on_shown(hwnd, tick, at),
            Raw::Closed { hwnd, tick, at } => self.on_closed(hwnd, tick, at),
            Raw::Skipped { hwnd } => self.on_skipped(hwnd),
            Raw::Stop => return false,
        }
        true
    }
}

fn worker_loop(mut core: Core<RealEnv>, rx: Receiver<Raw>) {
    loop {
        let msg = match core.deadline() {
            // nothing pending: block until the next event (no polling)
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(d) => rx.recv_timeout(d.saturating_duration_since(Instant::now())),
        };
        match msg {
            Ok(m) => {
                if !core.handle(m) {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        core.run_due(Instant::now());
    }
    core.finish(Instant::now());
}

// ------------------------------------------------------------------ text and time

/// Control characters become spaces, quotes become `'`, at most 200 chars.
pub fn sanitize_text(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_control() { ' ' } else if c == '"' { '\'' } else { c }).collect();
    t.trim().chars().take(MAX_TEXT_CHARS).collect()
}

unsafe extern "system" fn collect_statics(child: HWND, lparam: LPARAM) -> i32 {
    // SAFETY: lparam is the `&mut Vec<String>` passed by `read_box_text` for the duration of the call
    let out = unsafe { &mut *(lparam as *mut Vec<String>) };
    if RealProbe.class_name(child as isize).is_some_and(|c| c.eq_ignore_ascii_case("Static")) {
        let t = window_text(child);
        if !t.trim().is_empty() && out.len() < 8 {
            out.push(t);
        }
    }
    1
}

fn window_text(h: HWND) -> String {
    let mut b = [0u16; 256];
    let n = unsafe { GetWindowTextW(h, b.as_mut_ptr(), b.len() as i32) };
    if n > 0 { String::from_utf16_lossy(&b[..(n as usize).min(b.len())]) } else { String::new() }
}

/// Title and static texts of ONE box that has already been attributed (H26). Nothing else is read.
fn read_box_text(hwnd: isize) -> String {
    let h = hwnd as HWND;
    if unsafe { IsWindow(h) } == 0 {
        return String::new();
    }
    let mut parts = vec![window_text(h)];
    let mut kids: Vec<String> = Vec::new();
    unsafe { EnumChildWindows(h, Some(collect_statics), (&raw mut kids) as LPARAM) };
    parts.extend(kids);
    parts.retain(|p| !p.trim().is_empty());
    parts.join(" | ")
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reap_hook_stops_a_thread_that_never_reported_ready() {
        let abort = Arc::new(AtomicBool::new(false));
        let a = abort.clone();
        let (_ready_tx, ready_rx) = channel::<Result<u32, String>>();
        let h = std::thread::spawn(move || {
            while !a.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        reap_hook(h, &abort, &ready_rx, |_| true, Duration::from_secs(2));
        assert!(abort.load(Ordering::SeqCst));
    }

    #[test]
    fn reap_hook_quits_a_thread_that_got_ready_late() {
        let abort = Arc::new(AtomicBool::new(false));
        let quit = Arc::new(AtomicBool::new(false));
        let (q, a) = (quit.clone(), abort.clone());
        let (ready_tx, ready_rx) = channel::<Result<u32, String>>();
        let h = std::thread::spawn(move || {
            ready_tx.send(Ok(7)).unwrap();
            while !q.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = a;
        });
        let q2 = quit.clone();
        reap_hook(h, &abort, &ready_rx, move |t| {
            assert_eq!(t, 7);
            q2.store(true, Ordering::SeqCst);
            true
        }, Duration::from_secs(2));
        assert!(quit.load(Ordering::SeqCst));
    }
    use std::cell::{Cell, RefCell};
    use std::sync::Mutex;

    const T: u32 = 100_000; // a show event time (ms)

    /// Wait-time ticks that start `ago_ms` before `T` (rounded down to a tick).
    fn ticks_ago(ago_ms: u32) -> u32 {
        ((u64::from(T - ago_ms)) * 1000 / 15_625) as u32
    }

    fn th(tid: u32, state: u32, reason: u32, wait_time: u32) -> ThreadRec {
        ThreadRec { tid, state, wait_reason: reason, wait_time }
    }

    fn proc(pid: u32, image: &str, threads: Vec<ThreadRec>) -> ProcRec {
        ProcRec { pid, created: 1000 + i64::from(pid), session_id: 1, image: image.into(), threads }
    }

    #[test]
    fn wait_time_is_in_15_625_ms_ticks() {
        assert_eq!(wait_start_ms(0), 0);
        assert_eq!(wait_start_ms(64), 1000);
        assert_eq!(wait_start_ms(1), 15);
        assert_eq!(wait_start_ms(6400), 100_000);
        // wraps like GetTickCount instead of overflowing
        assert_eq!(wait_start_ms(u32::MAX), ((u64::from(u32::MAX) * 15_625 / 1000) as u32));
    }

    #[test]
    fn candidate_window_is_zero_to_fifty_ms_before_the_show_event() {
        let w = |ago: u32| vec![proc(10, "a.exe", vec![th(1, 5, 17, ticks_ago(ago))])];
        // a wait starting right at the event or a tick before is in; 50 ms before is in
        assert_eq!(candidates(&w(0), T).len(), 1);
        assert_eq!(candidates(&w(16), T).len(), 1);
        assert_eq!(candidates(&w(40), T).len(), 1);
        // a wait that started long before (an ordinary RPC wait) is out
        assert!(candidates(&w(200), T).is_empty());
        assert!(candidates(&w(5000), T).is_empty());
        // a wait that starts AFTER the event cannot have caused it
        assert!(candidates(&[proc(10, "a.exe", vec![th(1, 5, 17, ticks_ago(0) + 3)])], T).is_empty());
        // only state 5 + wait reason 17 counts
        assert!(candidates(&[proc(10, "a.exe", vec![th(1, 5, 6, ticks_ago(5))])], T).is_empty());
        assert!(candidates(&[proc(10, "a.exe", vec![th(1, 2, 17, ticks_ago(5))])], T).is_empty());
    }

    #[test]
    fn a_unique_persistent_candidate_is_attributed() {
        let wt = ticks_ago(5);
        let first = candidates(&[proc(10, "powershell.exe", vec![th(7, 5, 17, wt)]), proc(11, "node.exe", vec![th(2, 5, 17, 5)])], T);
        assert_eq!(first.len(), 1);
        // 220 ms later: same wait still there
        let later = vec![proc(10, "powershell.exe", vec![th(7, 5, 17, wt)]), proc(11, "node.exe", vec![th(2, 5, 17, 5)])];
        match decide(&first, &later) {
            Verdict::Attributed(c) => assert_eq!((c.pid, c.tid, c.image.as_str()), (10, 7, "powershell.exe")),
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn several_none_or_a_changed_wait_are_not_attributed() {
        let wt = ticks_ago(5);
        // two persistent candidates (a burst of two boxes, or an unlucky RPC wait): nobody is blamed
        let snap = vec![proc(10, "a.exe", vec![th(7, 5, 17, wt)]), proc(11, "b.exe", vec![th(8, 5, 17, wt)])];
        let first = candidates(&snap, T);
        assert_eq!(first.len(), 2);
        assert!(matches!(decide(&first, &snap), Verdict::Unattributed(_)));
        // two candidates, one of them an RPC wait that ended: the survivor is unique
        let later = vec![proc(10, "a.exe", vec![th(7, 5, 17, wt)]), proc(11, "b.exe", vec![th(8, 2, 0, wt + 9)])];
        assert!(matches!(decide(&first, &later), Verdict::Attributed(c) if c.pid == 10));
        // no candidate at all
        assert_eq!(decide(&[], &snap), Verdict::Unattributed("0 candidate(s), 0 persistent".into()));
        // the wait ended and a new one started (different WaitTime): not persistent
        let first1 = candidates(&snap[..1], T);
        let renewed = vec![proc(10, "a.exe", vec![th(7, 5, 17, wt + 20)])];
        assert!(matches!(decide(&first1, &renewed), Verdict::Unattributed(_)));
        // the process is gone before the re-check
        assert!(matches!(decide(&first1, &[]), Verdict::Unattributed(_)));
    }

    #[test]
    fn a_reused_pid_is_not_the_same_process() {
        let wt = ticks_ago(5);
        let first = candidates(&[proc(10, "a.exe", vec![th(7, 5, 17, wt)])], T);
        let mut other = proc(10, "other.exe", vec![th(7, 5, 17, wt)]);
        other.created += 777;
        assert!(survivors(&first, &[other.clone()]).is_empty());
        assert_eq!(wake_state(&first[0], &[other], T, 0), Wake::Gone);
    }

    #[test]
    fn confirmation_needs_the_wait_to_end_within_fifty_ms_of_the_close() {
        let wt = ticks_ago(5);
        let c = candidates(&[proc(10, "a.exe", vec![th(7, 5, 17, wt)])], T).remove(0);
        let still = vec![proc(10, "a.exe", vec![th(7, 5, 17, wt)])];
        assert_eq!(wake_state(&c, &still, T, 3), Wake::Still);
        // woke into another state, WaitTime changed to a moment 10 ms after the close
        let close = T + 5000;
        let woke = |ms_after: u32| vec![proc(10, "a.exe", vec![th(7, 2, 0, ((u64::from(close + ms_after)) * 1000 / 15_625) as u32)])];
        for (after, ok) in [(0, true), (10, true), (40, true), (49, true), (80, false), (400, false)] {
            let w = wake_state(&c, &woke(after), close, 5);
            let got = judge_confirmation(w) == Confirmation::Confirmed;
            // tick rounding makes the edge ~16 ms fuzzy; the clear cases must be exact
            if after != 49 {
                assert_eq!(got, ok, "wake {after} ms after the close: {w:?}");
            }
        }
        // woke well before the close (the box was left open after the program moved on): not confirmed
        assert!(matches!(judge_confirmation(wake_state(&c, &woke(0), close + 3000, 5)), Confirmation::NotConfirmed(_)));
        // same WaitTime but the state changed: the observation time counts
        let running = vec![proc(10, "a.exe", vec![th(7, 2, 0, wt)])];
        assert_eq!(wake_state(&c, &running, close, 7), Wake::Woke(7));
        assert_eq!(judge_confirmation(Wake::Woke(7)), Confirmation::Confirmed);
        assert!(matches!(judge_confirmation(Wake::Woke(51)), Confirmation::NotConfirmed(_)));
        assert!(matches!(judge_confirmation(Wake::Still), Confirmation::NotConfirmed(_)));
        assert!(matches!(judge_confirmation(Wake::Gone), Confirmation::NotConfirmed(_)));
        // thread gone
        assert_eq!(wake_state(&c, &[proc(10, "a.exe", vec![])], close, 0), Wake::Gone);
    }

    // ---- snapshot parsing

    fn put(b: &mut [u8], o: usize, v: &[u8]) {
        b[o..o + v.len()].copy_from_slice(v);
    }

    /// Two process records (pid 10 "powershell.exe" with 2 threads, pid 20 "other.exe" with 1) and the names.
    fn synthetic(base: u64) -> Vec<u8> {
        let mut b = vec![0u8; 4096];
        let rec = |b: &mut Vec<u8>, off: usize, next: u32, nthreads: u32, pid: u64, created: i64, session: u32, name: &str, name_off: usize| {
            put(b, off, &next.to_le_bytes());
            put(b, off + 4, &nthreads.to_le_bytes());
            put(b, off + 32, &created.to_le_bytes());
            let w: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            put(b, name_off, &w);
            put(b, off + 56, &(w.len() as u16).to_le_bytes());
            put(b, off + 58, &(w.len() as u16 + 2).to_le_bytes());
            put(b, off + 64, &(base + name_off as u64).to_le_bytes());
            put(b, off + 80, &pid.to_le_bytes());
            put(b, off + 100, &session.to_le_bytes());
        };
        let thread = |b: &mut Vec<u8>, off: usize, tid: u64, state: u32, reason: u32, wt: u32| {
            put(b, off + 24, &wt.to_le_bytes());
            put(b, off + 48, &tid.to_le_bytes());
            put(b, off + 68, &state.to_le_bytes());
            put(b, off + 72, &reason.to_le_bytes());
        };
        // record 1 at 0: 256 + 2*80 = 416 bytes
        rec(&mut b, 0, 416, 2, 10, 5555, 3, "powershell.exe", 3000);
        thread(&mut b, 256, 7, 5, 17, 6400);
        thread(&mut b, 336, 8, 2, 0, 1);
        // record 2 at 416: 256 + 80 = 336 bytes
        rec(&mut b, 416, 0, 1, 20, 6666, 3, "other.exe", 3200);
        thread(&mut b, 416 + 256, 9, 5, 6, 77);
        b
    }

    #[test]
    fn snapshot_parsing_reads_job_processes_only() {
        let base = 0x7000_0000u64;
        let buf = synthetic(base);
        let all = parse_snapshot(&buf, base, &|_, _| true);
        assert_eq!(all.len(), 2);
        assert_eq!((all[0].pid, all[0].created, all[0].session_id, all[0].image.as_str()), (10, 5555, 3, "powershell.exe"));
        assert_eq!(all[0].threads, vec![th(7, 5, 17, 6400), th(8, 2, 0, 1)]);
        assert_eq!(all[1].threads, vec![th(9, 5, 6, 77)]);
        // only pid 10 is in "our job": the other process's threads are not even read
        let job = parse_snapshot(&buf, base, &|pid, _| pid == 10);
        assert_eq!(job.len(), 1);
        assert_eq!(job[0].pid, 10);
    }

    #[test]
    fn odd_snapshot_data_never_panics() {
        let base = 0x7000_0000u64;
        let good = synthetic(base);
        // truncated at every length, a name pointer outside the buffer, absurd counts and offsets
        for n in (0..good.len()).step_by(7) {
            let _ = parse_snapshot(&good[..n], base, &|_, _| true);
        }
        let mut bad = good.clone();
        put(&mut bad, 64, &u64::MAX.to_le_bytes());
        put(&mut bad, 4, &u32::MAX.to_le_bytes());
        put(&mut bad, 0, &u32::MAX.to_le_bytes());
        let r = parse_snapshot(&bad, base, &|_, _| true);
        assert_eq!(r.len(), 1);
        assert!(r[0].image.is_empty());
        let mut looping = good;
        put(&mut looping, 0, &0u32.to_le_bytes());
        assert_eq!(parse_snapshot(&looping, base, &|_, _| true).len(), 1);
        let mut zero_step = synthetic(base);
        put(&mut zero_step, 416, &4096u32.to_le_bytes());
        let _ = parse_snapshot(&zero_step, base, &|_, _| true);
        assert!(parse_snapshot(&[], 0, &|_, _| true).is_empty());
    }

    #[test]
    fn the_session_csrss_is_the_one_of_our_own_session() {
        let mk = |pid, image: &str, session| ProcRec { pid, created: 1, session_id: session, image: image.into(), threads: vec![] };
        let all = vec![mk(500, "csrss.exe", 0), mk(600, "CSRSS.EXE", 1), mk(700, "csrss.exe", 2), mk(42, "code-sbx.exe", 1)];
        assert_eq!(pick_csrss(&all, 42), Ok(600));
        assert!(pick_csrss(&all, 43).is_err());
        let none = vec![mk(42, "code-sbx.exe", 1)];
        assert!(pick_csrss(&none, 42).is_err());
        let two = vec![mk(42, "code-sbx.exe", 1), mk(1, "csrss.exe", 1), mk(2, "csrss.exe", 1)];
        assert!(pick_csrss(&two, 42).is_err());
    }

    // ---- hook filter order

    struct MockProbe {
        owner: u32,
        class: &'static str,
        asked: RefCell<Vec<&'static str>>,
    }

    impl WindowProbe for MockProbe {
        fn owner_pid(&self, _: isize) -> Option<u32> {
            self.asked.borrow_mut().push("owner");
            Some(self.owner)
        }

        fn class_name(&self, _: isize) -> Option<String> {
            self.asked.borrow_mut().push("class");
            Some(self.class.into())
        }
    }

    #[test]
    fn a_window_of_another_process_is_never_inspected() {
        let p = MockProbe { owner: 4242, class: BOX_CLASS, asked: RefCell::new(vec![]) };
        assert!(!is_session_box(&p, 1, 600));
        assert_eq!(*p.asked.borrow(), ["owner"], "the class of a non-csrss window must not be read");
        let p = MockProbe { owner: 600, class: "Notepad", asked: RefCell::new(vec![]) };
        assert!(!is_session_box(&p, 1, 600));
        assert_eq!(*p.asked.borrow(), ["owner", "class"]);
        let p = MockProbe { owner: 600, class: BOX_CLASS, asked: RefCell::new(vec![]) };
        assert!(is_session_box(&p, 1, 600));
    }

    #[test]
    fn hook_context_tracks_only_csrss_boxes_and_bounds_bursts() {
        let (tx, rx) = channel();
        let mut ctx = HookCtx { csrss_pid: 600, tx, open: HashSet::new() };
        let foreign = MockProbe { owner: 4242, class: BOX_CLASS, asked: RefCell::new(vec![]) };
        ctx.on_event(&foreign, EVENT_OBJECT_SHOW, 5, 1);
        assert_eq!(*foreign.asked.borrow(), ["owner"]);
        assert!(rx.try_recv().is_err());
        // a hide of a window we never accepted is ignored (no probe call at all)
        ctx.on_event(&foreign, EVENT_OBJECT_HIDE, 5, 2);
        assert!(rx.try_recv().is_err());
        assert_eq!(foreign.asked.borrow().len(), 1);

        let ours = MockProbe { owner: 600, class: BOX_CLASS, asked: RefCell::new(vec![]) };
        ctx.on_event(&ours, EVENT_OBJECT_SHOW, 9, 10);
        assert!(matches!(rx.try_recv(), Ok(Raw::Shown { hwnd: 9, tick: 10, .. })));
        ctx.on_event(&ours, EVENT_OBJECT_SHOW, 9, 11); // shown again: one box
        assert!(rx.try_recv().is_err());
        ctx.on_event(&ours, EVENT_OBJECT_HIDE, 9, 12);
        assert!(matches!(rx.try_recv(), Ok(Raw::Closed { hwnd: 9, tick: 12, .. })));
        ctx.on_event(&ours, EVENT_OBJECT_DESTROY, 9, 13); // hide + destroy = one close
        assert!(rx.try_recv().is_err());
        // burst: past MAX_OPEN open boxes the rest are "skipped", memory stays bounded
        for h in 0..(MAX_OPEN as isize + 5) {
            ctx.on_event(&ours, EVENT_OBJECT_SHOW, 100 + h, 1);
        }
        assert_eq!(ctx.open.len(), MAX_OPEN);
        let (mut shown, mut skipped) = (0, 0);
        while let Ok(m) = rx.try_recv() {
            match m {
                Raw::Shown { .. } => shown += 1,
                Raw::Skipped { .. } => skipped += 1,
                _ => {}
            }
        }
        assert_eq!((shown, skipped), (MAX_OPEN, 5));
    }

    // ---- worker core on a fake system

    struct FakeEnv {
        now: Cell<Instant>,
        snaps: RefCell<Vec<Vec<ProcRec>>>,
        text_reads: Rc<Cell<u32>>,
    }

    use std::rc::Rc;

    impl Env for FakeEnv {
        fn snapshot(&mut self) -> Result<Vec<ProcRec>, String> {
            let mut s = self.snaps.borrow_mut();
            Ok(if s.len() > 1 { s.remove(0) } else { s.first().cloned().unwrap_or_default() })
        }

        fn box_text(&mut self, _: isize) -> String {
            self.text_reads.set(self.text_reads.get() + 1);
            "Title \"x\"\u{7}\n| message".into()
        }

        fn now(&self) -> Instant {
            self.now.get()
        }

        fn sleep(&mut self, d: Duration) {
            self.now.set(self.now.get() + d);
        }
    }

    fn core_with(snaps: Vec<Vec<ProcRec>>, events: &Arc<Mutex<Vec<WatchEvent>>>, dir: &Path) -> (Core<FakeEnv>, Rc<Cell<u32>>, Instant) {
        let base = Instant::now();
        let reads = Rc::new(Cell::new(0));
        let ev = events.clone();
        let sink: Sink = Arc::new(move |e| ev.lock().unwrap().push(e.clone()));
        let env = FakeEnv { now: Cell::new(base), snaps: RefCell::new(snaps), text_reads: reads.clone() };
        let log = NetLog::new(Some(&dir.join(SECURITY_LOG_FILE)));
        (Core::new(env, log, Some(sink), 600), reads, base)
    }

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = crate::env_host_tests::project_tmp(tag);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn core_attributes_logs_confirms_and_reads_text_only_when_attributed() {
        let d = tmp("m010-watcher-core");
        let wt = ticks_ago(5);
        let raiser = vec![proc(10, "powershell.exe", vec![th(7, 5, 17, wt)])];
        let close = T + 4000;
        let woke_wt = ((u64::from(close + 6)) * 1000 / 15_625) as u32;
        // snapshots in order: at show, at the re-check, then at the close (already awake)
        let snaps = vec![raiser.clone(), raiser.clone(), vec![proc(10, "powershell.exe", vec![th(7, 2, 0, woke_wt)])]];
        let events = Arc::new(Mutex::new(Vec::new()));
        let (mut core, reads, base) = core_with(snaps, &events, &d);
        core.on_shown(0x1234, T, base);
        assert_eq!(core.deadline(), Some(base + PERSIST_DELAY));
        core.run_due(base + Duration::from_millis(100));
        assert!(events.lock().unwrap().is_empty(), "not due yet");
        core.env.now.set(base + PERSIST_DELAY + Duration::from_millis(2));
        core.run_due(base + PERSIST_DELAY);
        assert_eq!(reads.get(), 1);
        {
            let ev = events.lock().unwrap();
            let WatchEvent::Attributed { culprit, text, decided_ms, .. } = &ev[0] else { panic!("{ev:?}") };
            assert_eq!((culprit.pid, culprit.image.as_str(), culprit.tid), (10, "powershell.exe", 7));
            assert_eq!(text, "Title 'x'  | message", "quotes and control characters are cleaned");
            assert_eq!(*decided_ms, 222);
        }
        let at = base + Duration::from_secs(4);
        core.env.now.set(at + Duration::from_millis(9));
        core.on_closed(0x1234, close, at);
        {
            let ev = events.lock().unwrap();
            assert!(matches!(&ev[1], WatchEvent::Closed { confirmation: Confirmation::Confirmed, culprit: Some(_), open_ms: 4000, .. }), "{ev:?}");
        }
        let log = std::fs::read_to_string(d.join(SECURITY_LOG_FILE)).unwrap();
        assert!(log.contains("box hwnd=0x1234 csrss=600 decided=222ms attributed powershell.exe/10 tid=7 text=\"Title 'x'  | message\""), "{log}");
        assert!(log.contains("closed open=4000ms confirmed"), "{log}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn core_unattributed_box_reads_no_text_and_never_confirms() {
        let d = tmp("m010-watcher-core2");
        let events = Arc::new(Mutex::new(Vec::new()));
        // no candidate at all (a host program's box)
        let (mut core, reads, base) = core_with(vec![vec![proc(11, "node.exe", vec![th(2, 5, 17, 5)])]], &events, &d);
        core.on_shown(0x77, T, base);
        core.env.now.set(base + PERSIST_DELAY);
        core.run_due(base + PERSIST_DELAY);
        assert_eq!(reads.get(), 0, "the text of an unattributed box is never read");
        core.on_closed(0x77, T + 900, base + Duration::from_millis(900));
        let ev = events.lock().unwrap();
        assert!(matches!(&ev[0], WatchEvent::Unattributed { .. }));
        assert!(matches!(&ev[1], WatchEvent::Closed { culprit: None, confirmation: Confirmation::NotApplicable, .. }));
        let log = std::fs::read_to_string(d.join(SECURITY_LOG_FILE)).unwrap();
        assert!(log.contains("unattributed (0 candidate(s), 0 persistent)") && !log.contains("text="), "{log}");
        assert!(!log.contains("confirmed"), "{log}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn core_box_closed_before_the_decision_and_boxes_open_at_stop() {
        let d = tmp("m010-watcher-core3");
        let events = Arc::new(Mutex::new(Vec::new()));
        let (mut core, reads, base) = core_with(vec![vec![]], &events, &d);
        core.on_shown(1, T, base);
        core.on_closed(1, T + 50, base + Duration::from_millis(50));
        assert!(core.pending.is_empty() && core.deadline().is_none());
        // a second box stays up until the watcher stops (never touched, text never read)
        core.on_shown(2, T, base);
        core.on_shown(3, T, base);
        core.env.now.set(base + PERSIST_DELAY);
        core.run_due(base + PERSIST_DELAY); // 2 and 3 decided (unattributed), open
        core.on_shown(4, T, base + Duration::from_millis(300)); // still pending at stop
        core.finish(base + Duration::from_secs(5));
        assert_eq!(reads.get(), 0);
        let log = std::fs::read_to_string(d.join(SECURITY_LOG_FILE)).unwrap();
        assert!(log.contains("hwnd=0x1 csrss=600 closed open=50ms before the decision"), "{log}");
        assert!(log.contains("hwnd=0x2") && log.contains("still open at stop"), "{log}");
        assert!(log.contains("hwnd=0x4 csrss=600 still open at stop open=4700ms, undecided"), "{log}");
        assert!(log.contains("watcher stopped"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn core_burst_is_bounded() {
        let d = tmp("m010-watcher-core4");
        let events = Arc::new(Mutex::new(Vec::new()));
        let (mut core, _reads, base) = core_with(vec![vec![]], &events, &d);
        for h in 0..(MAX_PENDING as isize + 4) {
            core.on_shown(h + 1, T, base);
        }
        assert_eq!(core.pending.len(), MAX_PENDING);
        assert_eq!(core.open.len(), 4, "the overflow is logged as unattributed, not checked");
        let log = std::fs::read_to_string(d.join(SECURITY_LOG_FILE)).unwrap();
        assert_eq!(log.matches("burst").count(), 4, "{log}");
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---- text, time, log cap

    #[test]
    fn box_text_is_cut_to_200_chars_and_cleaned() {
        let long = "a\u{1}b\"c".repeat(100);
        let t = sanitize_text(&long);
        assert_eq!(t.chars().count(), MAX_TEXT_CHARS);
        assert!(!t.contains('"') && !t.chars().any(char::is_control));
        assert_eq!(sanitize_text("  hi\r\nthere  "), "hi  there");
        assert_eq!(sanitize_text(""), "");
        let multi = "ä".repeat(300);
        assert_eq!(sanitize_text(&multi).chars().count(), 200);
    }

    #[test]
    fn the_start_line_states_the_real_mode() {
        assert_eq!(mode_text(false), "warn-only");
        assert_eq!(mode_text(true), "warn + end repeat offenders");
        assert!(!mode_text(false).contains("log-only") && !mode_text(true).contains("log-only"));
    }

    #[test]
    fn security_log_is_capped_at_8_mib_and_rolled_once() {
        let d = tmp("m010-watcher-logcap");
        let p = d.join(SECURITY_LOG_FILE);
        let log = NetLog::with_cap(Some(&p), crate::netutil::SECURITY_LOG_CAP);
        let line = format!("{} box hwnd=0x1 csrss=1 {}", local_stamp(), "x".repeat(150));
        // the stamp is the local time with its UTC offset, not UTC `Z`
        assert!(!line.contains('Z') && line.as_bytes()[10] == b' ' && line.as_bytes()[24] != b'Z', "{line}");
        let cap = crate::netutil::SECURITY_LOG_CAP;
        for _ in 0..(cap as usize * 3 / 2 / (line.len() + 2)) {
            log.log(&line);
        }
        let size = std::fs::metadata(&p).unwrap().len();
        assert!(size <= cap + 1000 && size > 0, "{size}");
        let mut old = p.clone().into_os_string();
        old.push(".1");
        let old_len = std::fs::metadata(std::path::PathBuf::from(&old)).unwrap().len();
        assert!(old_len > cap - 1000 && old_len <= cap + 1000, "rolled at 8 MiB: {old_len}");
        let mut old2 = p.into_os_string();
        old2.push(".2");
        assert!(!std::path::Path::new(&old2).exists());
        let _ = std::fs::remove_dir_all(&d);
    }
    // ------------------------------------------------------------------ host test (real session)

    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::drive;
    use crate::env_host_tests::TmpGuard;
    use crate::session::{Session, SessionOptions, teardown_problems};
    use std::path::PathBuf;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_SERVICE_NOTIFICATION, MessageBoxW, PostMessageW, WM_CLOSE};

    fn wait_for(events: &Arc<Mutex<Vec<WatchEvent>>>, secs: u64, what: &str, f: impl Fn(&WatchEvent) -> bool) -> WatchEvent {
        let until = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(e) = events.lock().unwrap().iter().find(|e| f(e)).cloned() {
                return e;
            }
            assert!(Instant::now() < until, "timed out waiting for {what}; events: {:?}", events.lock().unwrap());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Real session: a box from inside (PowerShell MessageBoxW with MB_SERVICE_NOTIFICATION) is attributed to
    /// that powershell.exe PID and, closed by this test with WM_CLOSE, confirmed; a box of a host thread of
    /// ours (outside the job) is NOT attributed; no text is read for it; the watcher never touches a box;
    /// teardown is byte-identical. 2 boxes in total, both closed by the test.
    #[test]
    #[ignore = "host: watcher boxes"]
    fn host_watcher_attributes_a_box_from_inside_and_not_a_host_box() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let bin = root.join("target").join("debug").join("code-sbx.exe");
        assert!(bin.is_file(), "build the bin first (cargo build): {}", bin.display());
        let top = crate::env_host_tests::project_tmp("m010-watcher");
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

        let events: Arc<Mutex<Vec<WatchEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        let sink: Sink = Arc::new(move |e| ev.lock().unwrap().push(e.clone()));
        let mut watcher = start_for_job(session.job.clone(), &dist.join("data"), Some(sink), true).expect("watcher must start");

        // (1) a box from inside the sandbox
        let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let script = "Add-Type -Namespace W -Name Nm -MemberDefinition '[System.Runtime.InteropServices.DllImport(\"user32.dll\", \
                      CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern int MessageBoxW(System.IntPtr h, string t, string c, uint f);'; \
                      [W.Nm]::MessageBoxW([IntPtr]::Zero, 'CODE-SBX WATCHER TEST TEXT', 'CODE-SBX WATCHER TEST BOX', 0x200040) | Out-Null";
        let cmd = crate::join_win32_args(&[ps.to_str().unwrap(), "-NoProfile", "-Command", script]);
        let proc = session.spawn_background(ps, &cmd, Path::new(&session.drive_root), &[]).expect("start the trigger");
        let attributed = wait_for(&events, 30, "the attributed box", |e| matches!(e, WatchEvent::Attributed { .. }));
        let WatchEvent::Attributed { info, culprit, text, decided_ms } = attributed else { unreachable!() };
        println!("attributed: {culprit:?} text={text:?} decided {decided_ms} ms");
        assert_eq!(culprit.pid, proc.pid, "blamed pid");
        assert_eq!(culprit.image.to_ascii_lowercase(), "powershell.exe");
        assert!(text.contains("CODE-SBX WATCHER TEST"), "text: {text:?}");
        assert!((200..=700).contains(&decided_ms), "decision time {decided_ms}");
        std::thread::sleep(Duration::from_millis(400)); // the watcher never closes it: the box is still ours to close
        assert!(unsafe { windows_sys::Win32::UI::WindowsAndMessaging::IsWindow(info.hwnd as HWND) } != 0, "the watcher must not touch the box");
        assert_eq!(proc.exit_code(), None, "the raiser still waits");
        // the test closes its own box
        unsafe { PostMessageW(info.hwnd as HWND, WM_CLOSE, 0, 0) };
        let closed = wait_for(&events, 10, "the close of box 1", |e| matches!(e, WatchEvent::Closed { info: i, .. } if i.id == info.id));
        println!("closed: {closed:?}");
        let WatchEvent::Closed { confirmation, culprit: c2, .. } = closed else { unreachable!() };
        assert_eq!(confirmation, Confirmation::Confirmed);
        assert_eq!(c2.map(|c| c.pid), Some(proc.pid));
        let _ = proc.terminate_and_wait(10);

        // (2) a box of a host thread of ours: outside the job, never attributed (the job is otherwise idle)
        let host_box = std::thread::spawn(|| {
            let t: Vec<u16> = "CODE-SBX HOST CONTROL BOX\0".encode_utf16().collect();
            unsafe { MessageBoxW(null_mut(), t.as_ptr(), t.as_ptr(), MB_SERVICE_NOTIFICATION | 0x40) };
        });
        let un = wait_for(&events, 30, "the host box decision", |e| matches!(e, WatchEvent::Unattributed { .. }));
        let WatchEvent::Unattributed { info: i2, why, .. } = un else { unreachable!() };
        println!("host box: {why}");
        assert!(unsafe { windows_sys::Win32::UI::WindowsAndMessaging::IsWindow(i2.hwnd as HWND) } != 0);
        unsafe { PostMessageW(i2.hwnd as HWND, WM_CLOSE, 0, 0) };
        let c2 = wait_for(&events, 10, "the close of box 2", |e| matches!(e, WatchEvent::Closed { info, .. } if info.id == i2.id));
        assert!(matches!(c2, WatchEvent::Closed { culprit: None, confirmation: Confirmation::NotApplicable, .. }), "{c2:?}");
        host_box.join().unwrap();
        assert_eq!(events.lock().unwrap().iter().filter(|e| matches!(e, WatchEvent::Attributed { .. })).count(), 1, "exactly one attributed box");

        // the log
        watcher.stop();
        drop(watcher);
        let log = std::fs::read_to_string(dist.join("data").join(SECURITY_LOG_FILE)).unwrap();
        println!("---- security.log\n{log}----");
        assert!(log.contains(&format!("attributed powershell.exe/{}", proc.pid)) || log.to_ascii_lowercase().contains(&format!("attributed powershell.exe/{}", proc.pid)), "{log}");
        assert!(log.contains("confirmed") && log.contains("unattributed"), "{log}");
        assert!(log.matches("text=").count() == 1, "text only for the attributed box: {log}");
        assert!(!log.contains("HOST CONTROL"), "no text of the host box: {log}");

        // teardown: byte-identical host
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
