use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use std::sync::{Arc, Condvar, Mutex};

use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED, PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::JobObjects::{
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicAccountingInformation, JOBOBJECT_LIMIT_VIOLATION_INFORMATION,
    JobObjectLimitViolationInformation,
};
use windows_sys::Win32::System::JobObjects::{
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY, JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION,
    JobObjectNotificationLimitInformation,
};
use windows_sys::Win32::System::SystemServices::{
    JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT, JOB_OBJECT_MSG_EXIT_PROCESS,
    JOB_OBJECT_MSG_JOB_MEMORY_LIMIT, JOB_OBJECT_MSG_NEW_PROCESS, JOB_OBJECT_MSG_NOTIFICATION_LIMIT,
};
use windows_sys::Win32::System::Threading::{
    PROCESS_SET_INFORMATION, ResumeThread, TerminateProcess,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
    JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JobObjectBasicProcessIdList, JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation,
    IsProcessInJob, QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    INFINITE, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::{OwnedHandle, last_win32_error};

/// UI restrictions of the sandbox job: HANDLES | READCLIPBOARD | WRITECLIPBOARD | SYSTEMPARAMETERS |
/// DISPLAYSETTINGS | GLOBALATOMS | DESKTOP | EXITWINDOWS (exactly 0xFF). WRITECLIPBOARD also keeps
/// sandbox-written text off the shared private station clipboard (it outlives sessions).
pub const SANDBOX_UI_LIMITS: u32 = JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS;
const _: () = assert!(SANDBOX_UI_LIMITS == 0xFF);

/// Limit flags of the sandbox job: no breakaway of any kind.
pub const SANDBOX_LIMIT_FLAGS: u32 =
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

/// Raw value written with `NtSetInformationProcess(ProcessDefaultHardErrorMode)`. The
/// SEM_FAILCRITICALERRORS bit is stored inverted, so raw 0x8002 reads back as 0x8003.
pub const HARD_ERROR_MODE_RAW: u32 = 0x8002;
const PROCESS_DEFAULT_HARD_ERROR_MODE: u32 = 12;
/// Maximum wait for the port thread to set the mode before a root is resumed.
pub const MODE_WAIT: Duration = Duration::from_secs(3);

const JOB_KEY: usize = 1;
const STOP_KEY: usize = 0xDEAD;
/// Wakes the port thread so it re-reads the usage-log deadline.
const WAKE_KEY: usize = 0xBEEF;
/// Interval of the usage line in `data\security.log` while a session runs (M011 Step 1).
pub const USAGE_LOG_INTERVAL: Duration = Duration::from_secs(300);

/// Job accounting for the usage log: no process names, command lines or paths.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JobUsage {
    /// `PeakJobMemoryUsed` (bytes of committed memory).
    pub peak_memory: u64,
    /// Current committed memory of the job (`JobObjectLimitViolationInformation.JobMemory`).
    pub commit: Option<u64>,
    pub active: u32,
    /// Highest active count observed (at each process start and each query).
    pub peak_active: u32,
    pub total: u32,
    /// Total user + kernel CPU time in 100 ns units.
    pub cpu_100ns: u64,
}

/// `<stamp> usage (<when>): peak memory 1234 MiB, commit 567 MiB, processes 3 active / 41 peak / 812 total, CPU 75.3 s`
pub fn format_usage_line(stamp: &str, when: &str, u: &JobUsage) -> String {
    let commit = u.commit.map_or_else(|| "?".to_string(), |c| (c >> 20).to_string());
    format!(
        "{stamp} usage ({when}): peak memory {} MiB, commit {commit} MiB, processes {} active / {} peak / {} total, CPU {}.{} s",
        u.peak_memory >> 20,
        u.active,
        u.peak_active,
        u.total,
        u.cpu_100ns / 10_000_000,
        u.cpu_100ns / 1_000_000 % 10
    )
}

struct UsageLog {
    log: Arc<crate::netutil::NetLog>,
    next: Instant,
    every: Duration,
}

/// Diagnose mode: process start and exit lines with the image name (file name only) and the exit code.
/// Never a command line or a path.
struct ProcLog {
    log: Arc<crate::netutil::NetLog>,
    images: std::collections::HashMap<u32, String>,
}

/// Most images remembered at once (a process that never reports its exit does not grow the map).
const PROC_IMAGES_MAX: usize = 4096;

/// `<stamp> process start: node.exe (pid 123)` / `<stamp> process exit: node.exe (pid 123) exit code 0`
/// (`code` None: not readable any more).
pub fn format_process_line(stamp: &str, event: &str, pid: u32, image: &str, code: Option<u32>) -> String {
    match (event, code) {
        ("start", _) => format!("{stamp} process start: {image} (pid {pid})"),
        (_, Some(c)) => format!("{stamp} process {event}: {image} (pid {pid}) exit code {c} (0x{c:08X})"),
        (_, None) => format!("{stamp} process {event}: {image} (pid {pid}) exit code unknown"),
    }
}

/// File name of the image of process `pid` (no folders), if it can be opened.
fn image_name_of(pid: u32) -> Option<String> {
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;
    let h = OwnedHandle::from_raw(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
    let mut buf = [0u16; 1024];
    let mut n = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(h.as_raw(), 0, buf.as_mut_ptr(), &raw mut n) } == 0 {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..n as usize]);
    full.rsplit('\\').next().map(str::to_string)
}

fn exit_code_of(pid: u32) -> Option<u32> {
    use windows_sys::Win32::System::Threading::GetExitCodeProcess;
    let h = OwnedHandle::from_raw(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) })?;
    let mut code = 0u32;
    // 259 = STILL_ACTIVE
    (unsafe { GetExitCodeProcess(h.as_raw(), &raw mut code) } != 0 && code != 259).then_some(code)
}

fn log_process_event(shared: &PortShared, event: &str, pid: u32) {
    let mut g = shared.procs.lock().unwrap_or_else(|e| e.into_inner());
    let Some(p) = g.as_mut() else { return };
    // at exit only a PID recorded at start is looked at (a reused PID would name another process): else "?"
    let mut recorded = false;
    let image = if event == "start" {
        let name = image_name_of(pid).unwrap_or_else(|| "?".to_string());
        if p.images.len() < PROC_IMAGES_MAX {
            p.images.insert(pid, name.clone());
        }
        name
    } else {
        let img = p.images.remove(&pid);
        recorded = img.is_some();
        img.unwrap_or_else(|| "?".to_string())
    };
    let code = (event != "start" && recorded).then(|| exit_code_of(pid)).flatten();
    p.log.log(&format_process_line(&crate::netutil::local_stamp(), event, pid, &image, code));
}

// ------------------------------------------------------------------ resource limits (M011 Step 2b, audit M4)

/// Limits of the session job; 0 = off. Memory in bytes of job commit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JobLimits {
    /// Soft: `JobObjectNotificationLimitInformation` (stops nothing, posts message 11).
    pub memory_warn: u64,
    /// Hard: `JOB_OBJECT_LIMIT_JOB_MEMORY` (the allocation fails with 1455, message 10 with the pid).
    pub memory_max: u64,
    /// Soft: checked at each new process from the job accounting.
    pub processes_warn: u32,
    /// Hard: `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (CreateProcess fails with 1816, message 3).
    pub processes_max: u32,
}

/// At most one warning per kind in this time (memory, processes).
pub const LIMIT_WARN_EVERY: Duration = Duration::from_secs(600);
/// At most one line per hard-limit kind in this time.
pub const LIMIT_HARD_EVERY: Duration = Duration::from_secs(60);

/// A limit event of the session job, after rate limiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitEvent {
    MemoryWarn { commit: u64, level: u64 },
    ProcessWarn { active: u32, level: u32 },
    /// `more` = refusals not reported since the last line.
    MemoryMax { pid: u32, limit: u64, more: u32 },
    ProcessMax { limit: u32, more: u32 },
}

fn gb(bytes: u64) -> String {
    let tenths = (bytes * 10 + (1 << 29)) >> 30;
    format!("{}.{} GB", tenths / 10, tenths % 10)
}

impl LimitEvent {
    fn kind(&self) -> usize {
        match self {
            LimitEvent::MemoryWarn { .. } => 0,
            LimitEvent::ProcessWarn { .. } => 1,
            LimitEvent::MemoryMax { .. } => 2,
            LimitEvent::ProcessMax { .. } => 3,
        }
    }

    /// The `data\security.log` text (after the time stamp). No process names.
    pub fn log_text(&self) -> String {
        let more = |n: u32| if n > 0 { format!(" ({n} more since the last line)") } else { String::new() };
        match self {
            LimitEvent::MemoryWarn { commit, level } => {
                format!("limit: memory warning: the sandbox uses {} MiB (warning level {} MiB)", commit >> 20, level >> 20)
            }
            LimitEvent::ProcessWarn { active, level } => {
                format!("limit: process warning: {active} processes in the sandbox (warning level {level})")
            }
            LimitEvent::MemoryMax { pid, limit, more: n } => {
                format!("limit: memory limit {} MiB reached: an allocation of pid {pid} was refused{}", limit >> 20, more(*n))
            }
            LimitEvent::ProcessMax { limit, more: n } => {
                format!("limit: process limit {limit} reached: a new process was refused{}", more(*n))
            }
        }
    }

    /// The plain IDE banner text.
    pub fn banner_text(&self) -> String {
        match self {
            LimitEvent::MemoryWarn { commit, .. } => format!("The sandbox is using a lot of memory ({}).", gb(*commit)),
            LimitEvent::ProcessWarn { active, .. } => format!("The sandbox is running many processes ({active})."),
            LimitEvent::MemoryMax { limit, .. } => format!(
                "The sandbox reached its memory limit ({}). A program inside could not get more memory.",
                gb(*limit)
            ),
            LimitEvent::ProcessMax { limit, .. } => {
                format!("The sandbox reached its process limit ({limit}). A new program inside could not start.")
            }
        }
    }
}

pub type LimitSink = Arc<dyn Fn(&LimitEvent) + Send + Sync>;

/// `true` (and the time stored) when nothing of this kind passed within `every`.
fn rate_gate(last: &mut Option<Instant>, now: Instant, every: Duration) -> bool {
    match last {
        Some(t) if now.saturating_duration_since(*t) < every => false,
        _ => {
            *last = Some(now);
            true
        }
    }
}

struct LimitState {
    limits: JobLimits,
    sink: Option<LimitSink>,
    last: [Option<Instant>; 4],
    suppressed: [u32; 4],
    /// The soft memory limit fires once; it is set again at this time.
    rearm_at: Option<Instant>,
    warn_every: Duration,
    hard_every: Duration,
}

impl Default for LimitState {
    fn default() -> Self {
        LimitState {
            limits: JobLimits::default(),
            sink: None,
            last: [None; 4],
            suppressed: [0; 4],
            rearm_at: None,
            warn_every: LIMIT_WARN_EVERY,
            hard_every: LIMIT_HARD_EVERY,
        }
    }
}

/// The physical memory of the machine in bytes (0 when unknown).
pub fn physical_memory() -> u64 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    if unsafe { GlobalMemoryStatusEx(&raw mut m) } == 0 {
        return 0;
    }
    m.ullTotalPhys
}

fn set_memory_notification(job: HANDLE, level: u64) -> Result<(), String> {
    let mut n: JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    if level > 0 {
        n.LimitFlags = JOB_OBJECT_LIMIT_JOB_MEMORY;
        n.JobMemoryLimit = level;
    }
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectNotificationLimitInformation,
            (&raw const n).cast(),
            size_of::<JOBOBJECT_NOTIFICATION_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(format!("SetInformationJobObject(notification limit) failed: {}", last_win32_error()));
    }
    Ok(())
}

/// The extended limit flags for `limits`: the sandbox flags always, plus the hard limits that are on.
pub fn limit_flags_for(limits: &JobLimits) -> u32 {
    let mut f = SANDBOX_LIMIT_FLAGS;
    if limits.memory_max > 0 {
        f |= JOB_OBJECT_LIMIT_JOB_MEMORY;
    }
    if limits.processes_max > 0 {
        f |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    }
    f
}

fn set_extended_limits(job: HANDLE, limits: &JobLimits) -> Result<(), String> {
    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    ext.BasicLimitInformation.LimitFlags = limit_flags_for(limits);
    ext.BasicLimitInformation.ActiveProcessLimit = limits.processes_max;
    ext.JobMemoryLimit = limits.memory_max as usize;
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const ext).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(format!("SetInformationJobObject(limits) failed: {}", last_win32_error()));
    }
    Ok(())
}

/// The settings line written when the reports start.
pub fn format_limits_line(stamp: &str, l: &JobLimits, physical: u64) -> String {
    let mem = |b: u64| if b == 0 { "off".to_string() } else { format!("{} MiB", b >> 20) };
    let n = |v: u32| if v == 0 { "off".to_string() } else { v.to_string() };
    format!(
        "{stamp} limits: memory warning {}, memory limit {}, process warning {}, process limit {} (physical memory {} MiB)",
        mem(l.memory_warn),
        mem(l.memory_max),
        n(l.processes_warn),
        n(l.processes_max),
        physical >> 20
    )
}

/// Shows a text in the IDE banner (`Warnings::notice_fn`).
pub type NoticeFn = Arc<dyn Fn(&str) + Send + Sync>;

/// The product sink: one `data\security.log` line per event and the IDE banner (when there is a window).
pub fn limit_report_sink(log: Arc<crate::netutil::NetLog>, notice: Option<NoticeFn>) -> LimitSink {
    Arc::new(move |ev: &LimitEvent| {
        log.log(&format!("{} {}", crate::netutil::local_stamp(), ev.log_text()));
        if let Some(n) = &notice {
            n(&format!("{} \u{2014} {}", crate::warn::local_hms(), ev.banner_text()));
        }
    })
}

type NtSetInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut std::ffi::c_void, u32) -> i32;

type NtQueryInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut std::ffi::c_void, u32, *mut u32) -> i32;

pub(crate) fn ntdll_proc(name: &std::ffi::CStr) -> Option<usize> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    unsafe {
        let m = GetModuleHandleW(crate::to_wide("ntdll.dll").as_ptr());
        if m.is_null() {
            return None;
        }
        GetProcAddress(m, name.as_ptr().cast()).map(|f| f as usize)
    }
}

/// Resolve `ntdll!NtSetInformationProcess` once.
fn nt_set_information_process() -> Option<NtSetInformationProcessFn> {
    static FN: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    let addr = (*FN.get_or_init(|| ntdll_proc(c"NtSetInformationProcess")))?;
    Some(unsafe { std::mem::transmute::<usize, NtSetInformationProcessFn>(addr) })
}

/// Diagnostic: read the raw `ProcessDefaultHardErrorMode` of `pid` (effective `GetErrorMode()` is
/// this value XOR 1, because SEM_FAILCRITICALERRORS is stored inverted).
pub fn query_hard_error_mode_raw(pid: u32) -> Result<u32, String> {
    let addr = ntdll_proc(c"NtQueryInformationProcess").ok_or("NtQueryInformationProcess not found")?;
    let nt_query: NtQueryInformationProcessFn = unsafe { std::mem::transmute(addr) };
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let h = OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("OpenProcess({pid}) failed: {}", last_win32_error()))?;
    query_mode_with_handle(nt_query, h.as_raw())
}

fn query_mode_with_handle(nt_query: NtQueryInformationProcessFn, h: HANDLE) -> Result<u32, String> {
    let mut mode = 0u32;
    let mut ret = 0u32;
    let st = unsafe {
        nt_query(
            h,
            PROCESS_DEFAULT_HARD_ERROR_MODE,
            (&raw mut mode).cast(),
            size_of::<u32>() as u32,
            &raw mut ret,
        )
    };
    if st != 0 {
        return Err(format!("NtQueryInformationProcess -> 0x{:08X}", st as u32));
    }
    Ok(mode)
}

/// Outcome of the error-mode write for one process seen by the port thread.
#[derive(Debug, Clone)]
pub struct ModeResult {
    pub pid: u32,
    /// NTSTATUS of the write (0 = success); open failures use 0xC0000001.
    pub status: i32,
    /// Microseconds from receiving the packet to finishing the write.
    pub latency_us: u128,
    pub detail: String,
    /// Raw mode read back right after the write (`None` if the read failed).
    pub readback: Option<u32>,
}

impl ModeResult {
    /// Write succeeded and the read-back equals the raw value written.
    pub fn ok(&self) -> bool {
        self.status == 0 && self.readback == Some(HARD_ERROR_MODE_RAW)
    }
}

struct PortShared {
    results: Mutex<Vec<ModeResult>>,
    cv: Condvar,
    peak_active: std::sync::atomic::AtomicU32,
    usage: Mutex<Option<UsageLog>>,
    limit: Mutex<LimitState>,
    procs: Mutex<Option<ProcLog>>,
    /// The private NUL device map (only on PCs where NUL is closed to the sandbox): set on every new process.
    nul: Mutex<Option<Arc<crate::nulmap::NulMap>>>,
}

/// Pass `ev` to the limit sink unless its kind was reported within the rate window (then it is counted).
fn emit_limit(shared: &PortShared, ev: LimitEvent) {
    emit_limit_at(shared, ev, Instant::now());
}

/// The soft memory limit is set again this long AFTER the warning interval, so the message it fires again
/// under persistent high memory always passes the gate (cadence = the interval, not twice it).
const REARM_SLACK: Duration = Duration::from_millis(50);

fn emit_limit_at(shared: &PortShared, ev: LimitEvent, now: Instant) {
    let k = ev.kind();
    let mut g = shared.limit.lock().unwrap_or_else(|e| e.into_inner());
    let Some(sink) = g.sink.clone() else { return };
    let every = if k < 2 { g.warn_every } else { g.hard_every };
    if !rate_gate(&mut g.last[k], now, every) {
        g.suppressed[k] = g.suppressed[k].saturating_add(1);
        return;
    }
    let more = std::mem::take(&mut g.suppressed[k]);
    drop(g);
    let ev = match ev {
        LimitEvent::MemoryMax { pid, limit, .. } => LimitEvent::MemoryMax { pid, limit, more },
        LimitEvent::ProcessMax { limit, .. } => LimitEvent::ProcessMax { limit, more },
        other => other,
    };
    sink(&ev);
}

/// Current job commit (`JobObjectLimitViolationInformation.JobMemory`, filled without any limit).
fn job_commit(job: HANDLE) -> Option<u64> {
    let mut lv: JOBOBJECT_LIMIT_VIOLATION_INFORMATION = unsafe { std::mem::zeroed() };
    (unsafe {
        QueryInformationJobObject(
            job,
            JobObjectLimitViolationInformation,
            (&raw mut lv).cast(),
            size_of::<JOBOBJECT_LIMIT_VIOLATION_INFORMATION>() as u32,
            null_mut(),
        )
    } != 0)
        .then_some(lv.JobMemory)
}

/// One limit message from the port (or the process-count check after a new process).
fn on_limit_message(job: HANDLE, shared: &PortShared, msg: u32, data: usize, active: Option<u32>) {
    let limits = shared.limit.lock().unwrap_or_else(|e| e.into_inner()).limits;
    match msg {
        JOB_OBJECT_MSG_NOTIFICATION_LIMIT if limits.memory_warn > 0 => {
            // one time stamp for the gate and the re-arm (re-arm slightly after the gate opens again)
            let now = Instant::now();
            {
                let mut g = shared.limit.lock().unwrap_or_else(|e| e.into_inner());
                g.rearm_at = Some(now + g.warn_every + REARM_SLACK);
            }
            let commit = job_commit(job).unwrap_or(0);
            emit_limit_at(shared, LimitEvent::MemoryWarn { commit, level: limits.memory_warn }, now);
        }
        JOB_OBJECT_MSG_JOB_MEMORY_LIMIT => {
            emit_limit(shared, LimitEvent::MemoryMax { pid: data as u32, limit: limits.memory_max, more: 0 });
        }
        JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT => {
            emit_limit(shared, LimitEvent::ProcessMax { limit: limits.processes_max, more: 0 });
        }
        JOB_OBJECT_MSG_NEW_PROCESS => {
            if let Some(active) = active.filter(|a| limits.processes_warn > 0 && *a >= limits.processes_warn) {
                emit_limit(shared, LimitEvent::ProcessWarn { active, level: limits.processes_warn });
            }
        }
        _ => {}
    }
}

/// The result for `pid` among `results[since..]` (earlier entries are from earlier processes).
fn result_since(results: &[ModeResult], since: usize, pid: u32) -> Option<&ModeResult> {
    results.get(since..)?.iter().find(|r| r.pid == pid)
}

fn set_mode_for(job: HANDLE, pid: u32, nul: Option<&crate::nulmap::NulMap>) -> ModeResult {
    let t0 = Instant::now();
    let raw = unsafe {
        OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
    };
    let Some(h) = OwnedHandle::from_raw(raw) else {
        return ModeResult {
            pid,
            status: 0xC000_0001u32 as i32,
            latency_us: t0.elapsed().as_micros(),
            detail: format!("OpenProcess failed: {}", last_win32_error()),
            readback: None,
        };
    };
    let Some(nt_set) = nt_set_information_process() else {
        return ModeResult {
            pid,
            status: 0xC000_0001u32 as i32,
            latency_us: t0.elapsed().as_micros(),
            detail: "ntdll!NtSetInformationProcess not found".into(),
            readback: None,
        };
    };
    // The PID may have been reused by a process outside the job (the original one already exited). Touch
    // nothing of such a process: no device map and no hard-error mode.
    let mut in_job = 0;
    if unsafe { IsProcessInJob(h.as_raw(), job, &raw mut in_job) } == 0 || in_job == 0 {
        static NOTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !NOTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            crate::nulmap::note("job: a new-process message named a process that is not in the job (PID reused); skipped");
        }
        return ModeResult {
            pid,
            status: 0xC000_0001u32 as i32,
            latency_us: t0.elapsed().as_micros(),
            detail: "process is not in the job (PID reused); nothing applied".into(),
            readback: None,
        };
    }
    // The device map is not inherited: every process of the job gets it here, right after it starts. A
    // child that opens NUL very early can still be denied once (functional only, not a security gap).
    if let Some(m) = nul {
        m.apply(h.as_raw());
    }
    let mut mode = HARD_ERROR_MODE_RAW;
    let status = unsafe {
        nt_set(
            h.as_raw(),
            PROCESS_DEFAULT_HARD_ERROR_MODE,
            (&raw mut mode).cast(),
            size_of::<u32>() as u32,
        )
    };
    let readback = ntdll_proc(c"NtQueryInformationProcess").and_then(|a| {
        let q: NtQueryInformationProcessFn = unsafe { std::mem::transmute(a) };
        query_mode_with_handle(q, h.as_raw()).ok()
    });
    ModeResult {
        pid,
        status,
        latency_us: t0.elapsed().as_micros(),
        detail: format!("NtSetInformationProcess -> 0x{:08X}, readback {readback:X?}", status as u32),
        readback,
    }
}

/// Job accounting (peak-active is raised to the current active count).
fn query_usage(job: HANDLE, shared: &PortShared) -> Result<JobUsage, String> {
    use std::sync::atomic::Ordering;
    let mut acc: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let mut lv: JOBOBJECT_LIMIT_VIOLATION_INFORMATION = unsafe { std::mem::zeroed() };
    let q = |class, p: *mut std::ffi::c_void, n: usize| unsafe {
        QueryInformationJobObject(job, class, p, n as u32, null_mut()) != 0
    };
    if !q(JobObjectBasicAccountingInformation, (&raw mut acc).cast(), size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>())
        || !q(JobObjectExtendedLimitInformation, (&raw mut ext).cast(), size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
    {
        return Err(format!("QueryInformationJobObject(usage) failed: {}", last_win32_error()));
    }
    let commit = q(JobObjectLimitViolationInformation, (&raw mut lv).cast(), size_of::<JOBOBJECT_LIMIT_VIOLATION_INFORMATION>())
        .then_some(lv.JobMemory);
    let peak_active = shared.peak_active.fetch_max(acc.ActiveProcesses, Ordering::Relaxed).max(acc.ActiveProcesses);
    Ok(JobUsage {
        peak_memory: ext.PeakJobMemoryUsed as u64,
        commit,
        active: acc.ActiveProcesses,
        peak_active,
        total: acc.TotalProcesses,
        cpu_100ns: (acc.TotalUserTime + acc.TotalKernelTime).max(0) as u64,
    })
}

fn write_usage(job: HANDLE, shared: &PortShared, log: &crate::netutil::NetLog, when: &str) {
    let stamp = crate::netutil::local_stamp();
    match query_usage(job, shared) {
        Ok(u) => log.log(&format_usage_line(&stamp, when, &u)),
        Err(e) => log.log(&format!("{stamp} usage ({when}): {e}")),
    }
}

fn port_loop(port: usize, job: usize, shared: Arc<PortShared>) {
    loop {
        // the only timed wakes: the next usage line (none while no usage log is attached) and the re-arm of
        // the soft memory limit after it fired
        let wait = {
            let next_usage = shared.usage.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.next);
            let rearm = shared.limit.lock().unwrap_or_else(|e| e.into_inner()).rearm_at;
            [next_usage, rearm].into_iter().flatten().min().map_or(INFINITE, |t| {
                // rounded UP to whole ms: a sub-ms rest must not become a 0 ms wait that spins until the deadline
                t.saturating_duration_since(Instant::now()).as_micros().div_ceil(1000).min(u128::from(INFINITE - 1)) as u32
            })
        };
        let mut bytes = 0u32;
        let mut key = 0usize;
        let mut ov: *mut OVERLAPPED = null_mut();
        let ok = unsafe {
            GetQueuedCompletionStatus(port as HANDLE, &raw mut bytes, &raw mut key, &raw mut ov, wait)
        };
        if ok == 0 && ov.is_null() {
            if unsafe { windows_sys::Win32::Foundation::GetLastError() } != WAIT_TIMEOUT {
                break;
            }
            let mut g = shared.usage.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(u) = g.as_mut() {
                if Instant::now() >= u.next {
                    u.next = Instant::now() + u.every;
                    write_usage(job as HANDLE, &shared, &u.log, &format!("{} min", u.every.as_secs() / 60));
                }
            }
            drop(g);
            let mut l = shared.limit.lock().unwrap_or_else(|e| e.into_inner());
            if l.rearm_at.is_some_and(|t| Instant::now() >= t) {
                l.rearm_at = None;
                let _ = set_memory_notification(job as HANDLE, l.limits.memory_warn);
            }
            continue;
        }
        if key == STOP_KEY {
            break;
        }
        if key == JOB_KEY && bytes == JOB_OBJECT_MSG_NEW_PROCESS {
            let nul = shared.nul.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let res = set_mode_for(job as HANDLE, ov as usize as u32, nul.as_deref());
            let mut g = shared.results.lock().unwrap_or_else(|e| e.into_inner());
            g.push(res);
            shared.cv.notify_all();
            drop(g);
            log_process_event(&shared, "start", ov as usize as u32);
            // records the peak-active count; the soft process warning uses the same reading
            let active = query_usage(job as HANDLE, &shared).ok().map(|u| u.active);
            on_limit_message(job as HANDLE, &shared, bytes, 0, active);
        } else if key == JOB_KEY && (bytes == JOB_OBJECT_MSG_EXIT_PROCESS || bytes == JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS) {
            let event = if bytes == JOB_OBJECT_MSG_EXIT_PROCESS { "exit" } else { "abnormal exit" };
            log_process_event(&shared, event, ov as usize as u32);
        } else if key == JOB_KEY {
            on_limit_message(job as HANDLE, &shared, bytes, ov as usize, None);
        }
    }
}

/// One job per launch: kill on close, no breakaway, die on unhandled exception, UI limits 0xFF,
/// and a completion-port thread that sets the hard-error mode on every new process.
pub struct SandboxJob {
    handle: OwnedHandle,
    port: OwnedHandle,
    thread: Option<std::thread::JoinHandle<()>>,
    shared: Arc<PortShared>,
}

/// Buffer slots (u64) for a process id list of `assigned` processes: header + ids + spare.
pub(crate) fn pid_list_slots(assigned: u32) -> usize {
    1 + assigned as usize + 32
}

impl SandboxJob {
    pub fn create() -> Result<Self, String> {
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        let handle = OwnedHandle::from_raw(raw)
            .ok_or_else(|| format!("CreateJobObjectW(SandboxJob) failed: {}", last_win32_error()))?;

        set_extended_limits(handle.as_raw(), &JobLimits::default())?;

        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: SANDBOX_UI_LIMITS };
        if unsafe {
            SetInformationJobObject(
                handle.as_raw(),
                JobObjectBasicUIRestrictions,
                (&raw const ui).cast(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        } == 0
        {
            return Err(format!("SetInformationJobObject(UI) failed: {}", last_win32_error()));
        }

        let praw = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        let port = OwnedHandle::from_raw(praw)
            .ok_or_else(|| format!("CreateIoCompletionPort failed: {}", last_win32_error()))?;
        let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: JOB_KEY as *mut std::ffi::c_void,
            CompletionPort: port.as_raw(),
        };
        if unsafe {
            SetInformationJobObject(
                handle.as_raw(),
                JobObjectAssociateCompletionPortInformation,
                (&raw const assoc).cast(),
                size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            )
        } == 0
        {
            return Err(format!("SetInformationJobObject(port) failed: {}", last_win32_error()));
        }

        let shared = Arc::new(PortShared {
            results: Mutex::new(Vec::new()),
            cv: Condvar::new(),
            peak_active: std::sync::atomic::AtomicU32::new(0),
            usage: Mutex::new(None),
            limit: Mutex::new(LimitState::default()),
            procs: Mutex::new(None),
            nul: Mutex::new(None),
        });
        let (port_val, job_val, sh) = (port.as_raw() as usize, handle.as_raw() as usize, Arc::clone(&shared));
        let thread = std::thread::Builder::new()
            .name("sandbox-job-port".into())
            .spawn(move || port_loop(port_val, job_val, sh))
            .map_err(|e| format!("port thread spawn failed: {e}"))?;
        Ok(Self { handle, port, thread: Some(thread), shared })
    }

    pub fn handle(&self) -> HANDLE {
        self.handle.as_raw()
    }

    /// From now on the port thread sets this NUL device map on every new process (`None` = stop doing it).
    /// Set before the first root starts, so the root gets it before it runs.
    pub fn set_nul_map(&self, map: Option<Arc<crate::nulmap::NulMap>>) {
        *self.shared.nul.lock().unwrap_or_else(|e| e.into_inner()) = map;
    }

    /// The NUL device map of this job, if any.
    pub fn nul_map(&self) -> Option<Arc<crate::nulmap::NulMap>> {
        self.shared.nul.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Current job accounting (peak-active as observed so far).
    pub fn usage(&self) -> Result<JobUsage, String> {
        query_usage(self.handle.as_raw(), &self.shared)
    }

    /// From now on the port thread writes a usage line to `log` every [`USAGE_LOG_INTERVAL`].
    pub fn start_usage_log(&self, log: Arc<crate::netutil::NetLog>) {
        self.start_usage_log_every(log, USAGE_LOG_INTERVAL);
    }

    /// [`Self::start_usage_log`] with another interval (diagnose mode: one minute).
    pub fn start_usage_log_every(&self, log: Arc<crate::netutil::NetLog>, every: Duration) {
        *self.shared.usage.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(UsageLog { log, next: Instant::now() + every, every });
        unsafe { PostQueuedCompletionStatus(self.port.as_raw(), 0, WAKE_KEY, null()) };
    }

    /// Diagnose mode: from now on the port thread logs the start and exit of every process of the job
    /// (image file name, pid, exit code; never a command line).
    pub fn start_process_log(&self, log: Arc<crate::netutil::NetLog>) {
        *self.shared.procs.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(ProcLog { log, images: std::collections::HashMap::new() });
    }

    /// Writes the session-end usage line and stops the periodic lines (no-op without a usage log).
    pub fn finish_usage_log(&self) {
        let u = self.shared.usage.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(u) = u {
            write_usage(self.handle.as_raw(), &self.shared, &u.log, "session end");
        }
    }

    /// Sets the hard limits (added to the sandbox flags, which stay as they are) and the soft memory limit;
    /// the soft process limit is checked by the port thread. 0 = off. Works on the live job.
    pub fn set_limits(&self, limits: &JobLimits) -> Result<(), String> {
        set_extended_limits(self.handle.as_raw(), limits)?;
        set_memory_notification(self.handle.as_raw(), limits.memory_warn)?;
        let mut g = self.shared.limit.lock().unwrap_or_else(|e| e.into_inner());
        g.limits = *limits;
        g.rearm_at = None;
        Ok(())
    }

    /// The limits set last.
    pub fn limits(&self) -> JobLimits {
        self.shared.limit.lock().unwrap_or_else(|e| e.into_inner()).limits
    }

    /// From now on limit events go to `sink` (rate limited: warnings once per [`LIMIT_WARN_EVERY`] per kind,
    /// hard-limit refusals once per [`LIMIT_HARD_EVERY`] per kind).
    pub fn start_limit_reports(&self, sink: LimitSink) {
        self.shared.limit.lock().unwrap_or_else(|e| e.into_inner()).sink = Some(sink);
    }

    /// No more limit reports (the limits themselves stay).
    pub fn stop_limit_reports(&self) {
        let sink = self.shared.limit.lock().unwrap_or_else(|e| e.into_inner()).sink.take();
        drop(sink);
    }

    #[cfg(test)]
    fn set_limit_intervals(&self, warn: Duration, hard: Duration) {
        let mut g = self.shared.limit.lock().unwrap_or_else(|e| e.into_inner());
        g.warn_every = warn;
        g.hard_every = hard;
    }

    /// Per-pid results of every mode write so far.
    pub fn mode_results(&self) -> Vec<ModeResult> {
        self.shared.results.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// PIDs currently alive in the job. The buffer grows on ERROR_MORE_DATA (no fixed process cap).
    pub fn live_pids(&self) -> Result<Vec<u32>, String> {
        let mut slots = 130usize;
        for _ in 0..6 {
            let mut buf = vec![0u64; slots];
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle.as_raw(),
                    JobObjectBasicProcessIdList,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32,
                    null_mut(),
                )
            };
            let list = unsafe { &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
            if ok == 0 {
                let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
                if code == 234 {
                    // ERROR_MORE_DATA: AssignedProcesses says how many there are now (a few may start meanwhile)
                    slots = pid_list_slots(list.NumberOfAssignedProcesses).max(slots + 1);
                    continue;
                }
                return Err(format!("QueryInformationJobObject(pids) failed: {code}"));
            }
            let base = (&raw const list.ProcessIdList).cast::<usize>();
            return Ok((0..list.NumberOfProcessIdsInList as usize)
                .map(|i| unsafe { *base.add(i) as u32 })
                .collect());
        }
        Err("QueryInformationJobObject(pids): the process list kept growing".into())
    }
    /// Number of processes currently alive in the job.
    pub fn live_processes(&self) -> Result<u32, String> {
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle.as_raw(),
                JobObjectBasicAccountingInformation,
                (&raw mut info).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!("QueryInformationJobObject(accounting) failed: {}", last_win32_error()));
        }
        Ok(info.ActiveProcesses)
    }

    pub fn terminate(&self, exit_code: u32) -> Result<(), String> {
        if unsafe { TerminateJobObject(self.handle.as_raw(), exit_code) } == 0 {
            return Err(format!("TerminateJobObject failed: {}", last_win32_error()));
        }
        Ok(())
    }

    /// Wait for the result of `pid` among the results recorded at index `since` or later, so a
    /// stale result of an earlier process that had the same (reused) PID can never satisfy it.
    fn wait_mode_set(&self, pid: u32, since: usize, max: Duration) -> Result<ModeResult, String> {
        let deadline = Instant::now() + max;
        let mut g = self.shared.results.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(r) = result_since(&g, since, pid) {
                return Ok(r.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!("error mode for pid {pid} not set within {max:?}"));
            }
            g = self
                .shared
                .cv
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Spawn the root suspended inside this job, wait until the port thread has set its error mode
    /// (max 3 s), then resume it. On failure the exact process is terminated.
    pub fn spawn_root(
        &self,
        token: &OwnedHandle,
        ac_sid: &crate::appcontainer::OwnedSid,
        desktop: Option<&str>,
        opts: &crate::appcontainer::RestrictedSpawnOptions<'_>,
    ) -> Result<crate::appcontainer::SpawnedProcess, String> {
        self.spawn_root_checked(token, ac_sid, desktop, opts, |_| Ok(()))
    }

    /// Like `spawn_root`, but `before_resume` sees the suspended root (its real token is readable
    /// and it has run no code) after the error mode is set. If it fails, the process is terminated
    /// and never resumed.
    pub fn spawn_root_checked(
        &self,
        token: &OwnedHandle,
        ac_sid: &crate::appcontainer::OwnedSid,
        desktop: Option<&str>,
        opts: &crate::appcontainer::RestrictedSpawnOptions<'_>,
        before_resume: impl FnOnce(&crate::appcontainer::SpawnedProcess) -> Result<(), String>,
    ) -> Result<crate::appcontainer::SpawnedProcess, String> {
        let o = crate::appcontainer::RestrictedSpawnOptions {
            exe_path: opts.exe_path,
            cmdline: opts.cmdline,
            cwd: opts.cwd,
            job: Some(self.handle.as_raw()),
            stdio: opts.stdio,
            inherit_handles: opts.inherit_handles,
            pseudo_console: opts.pseudo_console,
            env_block: opts.env_block,
            extra_flags: opts.extra_flags,
            no_window: opts.no_window,
        };
        // results already stored belong to earlier processes (a PID may be reused): only results
        // recorded from here on can satisfy the wait for the new root
        let since = self.shared.results.lock().unwrap_or_else(|e| e.into_inner()).len();
        let child = crate::appcontainer::spawn_restricted_in_appcontainer(token, ac_sid, desktop, &o)?;
        let fail = |msg: String| {
            unsafe { TerminateProcess(child.process.as_raw(), 1) };
            Err(msg)
        };
        match self.wait_mode_set(child.pid, since, MODE_WAIT) {
            Err(e) => return fail(e),
            Ok(r) if !r.ok() => {
                return fail(format!("error mode for pid {} failed: {}", r.pid, r.detail));
            }
            Ok(_) => {}
        }
        if let Err(e) = before_resume(&child) {
            return fail(e);
        }
        if unsafe { ResumeThread(child.thread.as_raw()) } == u32::MAX {
            return fail(format!("ResumeThread failed: {}", last_win32_error()));
        }
        Ok(child)
    }
}

impl Drop for SandboxJob {
    fn drop(&mut self) {
        unsafe {
            PostQueuedCompletionStatus(self.port.as_raw(), 0, STOP_KEY, null());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        // fields drop afterwards in declaration order: the job handle first (KILL_ON_JOB_CLOSE),
        // then the port
    }
}

/// RAII wrapper around `LPPROC_THREAD_ATTRIBUTE_LIST`.
pub struct ProcThreadAttrList {
    buf: Vec<u8>,
    initialized: bool,
}

impl ProcThreadAttrList {
    pub fn allocate(attribute_count: u32) -> Result<Self, String> {
        use windows_sys::Win32::System::Threading::InitializeProcThreadAttributeList;

        let mut size = 0usize;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), attribute_count, 0, &raw mut size);
        }
        if size == 0 {
            return Err(format!(
                "InitializeProcThreadAttributeList(size) failed: {}",
                last_win32_error()
            ));
        }

        let mut buf = vec![0u8; size];
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                buf.as_mut_ptr().cast(),
                attribute_count,
                0,
                &raw mut size,
            )
        };
        if ok == 0 {
            return Err(format!(
                "InitializeProcThreadAttributeList(init) failed: {}",
                last_win32_error()
            ));
        }

        Ok(Self {
            buf,
            initialized: true,
        })
    }

    pub fn as_mut_ptr(&mut self) -> *mut std::ffi::c_void {
        self.buf.as_mut_ptr().cast()
    }

    /// # Safety
    /// `value` must point to `size` readable bytes that stay valid (and unchanged) for as long as this list is
    /// used: the list stores the pointer, not a copy.
    pub unsafe fn update(
        &mut self,
        attribute: usize,
        value: *const std::ffi::c_void,
        size: usize,
    ) -> Result<(), String> {
        use windows_sys::Win32::System::Threading::UpdateProcThreadAttribute;

        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.as_mut_ptr(),
                0,
                attribute,
                value,
                size,
                null_mut(),
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "UpdateProcThreadAttribute(0x{attribute:X}) failed: {}",
                last_win32_error()
            ));
        }
        Ok(())
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                windows_sys::Win32::System::Threading::DeleteProcThreadAttributeList(
                    self.as_mut_ptr(),
                );
            }
        }
    }
}

#[cfg(test)]
mod sandbox_job_tests {
    use super::*;

    #[test]
    fn the_pid_list_buffer_grows_with_the_reported_count() {
        assert!(pid_list_slots(0) >= 1);
        assert!(pid_list_slots(129) > 129 + 1, "room for the header and a few new processes");
        assert!(pid_list_slots(5000) >= 5001);
        // an empty job lists no process (the first call of the retry loop succeeds)
        let job = SandboxJob::create().unwrap();
        assert_eq!(job.live_pids().unwrap(), Vec::<u32>::new());
    }

    fn mr(pid: u32, status: i32) -> ModeResult {
        ModeResult { pid, status, latency_us: 0, detail: String::new(), readback: None }
    }

    #[test]
    fn a_stale_result_of_a_reused_pid_never_satisfies_the_wait() {
        let stored = vec![mr(100, 0), mr(200, 0)];
        // a new root with the reused PID 100 starts after both stored results
        assert!(result_since(&stored, stored.len(), 100).is_none());
        // its own result, recorded later, is found (and not the stale one)
        let mut later = stored.clone();
        later.push(mr(100, 5));
        assert_eq!(result_since(&later, 2, 100).map(|r| r.status), Some(5));
        // a start index beyond the list is safe
        assert!(result_since(&stored, 9, 100).is_none());
    }

    #[test]
    fn process_lines_hold_image_pid_and_exit_code_only() {
        let s = "2026-12-09 10:00:00.000 +07:00";
        assert_eq!(format_process_line(s, "start", 12, "node.exe", None), format!("{s} process start: node.exe (pid 12)"));
        assert_eq!(
            format_process_line(s, "exit", 12, "node.exe", Some(1)),
            format!("{s} process exit: node.exe (pid 12) exit code 1 (0x00000001)")
        );
        assert!(format_process_line(s, "abnormal exit", 3, "x.exe", None).ends_with("exit code unknown"));
    }

    #[test]
    fn usage_line_is_short_and_has_no_names() {
        let u = JobUsage {
            peak_memory: 1234 << 20,
            commit: Some((567 << 20) + 12345),
            active: 3,
            peak_active: 41,
            total: 812,
            cpu_100ns: 753_456_789,
        };
        let stamp = "2026-12-08 22:55:01.157 +07:00";
        assert_eq!(
            format_usage_line(stamp, "5 min", &u),
            "2026-12-08 22:55:01.157 +07:00 usage (5 min): peak memory 1234 MiB, commit 567 MiB, \
             processes 3 active / 41 peak / 812 total, CPU 75.3 s"
        );
        let none = JobUsage { commit: None, ..JobUsage::default() };
        let l = format_usage_line(stamp, "session end", &none);
        assert!(l.ends_with("usage (session end): peak memory 0 MiB, commit ? MiB, processes 0 active / 0 peak / 0 total, CPU 0.0 s"), "{l}");
        assert!(l.len() < 200);
        assert_eq!(USAGE_LOG_INTERVAL, Duration::from_secs(300));
    }

    #[test]
    fn usage_of_an_empty_job_and_the_session_end_line() {
        let job = SandboxJob::create().unwrap();
        let u = job.usage().unwrap();
        assert_eq!((u.active, u.peak_active, u.total, u.commit), (0, 0, 0, Some(0)));
        let d = std::env::temp_dir().join(format!("code-sbx-usage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = d.join("security.log");
        let log = crate::netutil::NetLog::with_cap(Some(&p), crate::netutil::SECURITY_LOG_CAP);
        job.finish_usage_log(); // nothing attached: no line
        job.start_usage_log(log.clone());
        job.finish_usage_log();
        job.finish_usage_log(); // detached: no second line
        let text = std::fs::read_to_string(&p).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("usage (session end): peak memory 0 MiB, commit 0 MiB"), "{text}");
    }

    #[test]
    fn limit_flags_keep_the_sandbox_flags_and_add_only_the_limits_that_are_on() {
        let off = JobLimits::default();
        assert_eq!(limit_flags_for(&off), SANDBOX_LIMIT_FLAGS);
        let all = JobLimits { memory_warn: 1, memory_max: 4 << 30, processes_warn: 1, processes_max: 500 };
        assert_eq!(limit_flags_for(&all), SANDBOX_LIMIT_FLAGS | JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS);
        let mem = JobLimits { memory_max: 1, ..off };
        assert_eq!(limit_flags_for(&mem), SANDBOX_LIMIT_FLAGS | JOB_OBJECT_LIMIT_JOB_MEMORY);
        // no breakaway, ever
        use windows_sys::Win32::System::JobObjects::{JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK};
        assert_eq!(limit_flags_for(&all) & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK), 0);
    }

    #[test]
    fn limits_are_set_and_read_back_on_a_live_job() {
        let job = SandboxJob::create().unwrap();
        let l = JobLimits { memory_warn: 2560 << 20, memory_max: 4096 << 20, processes_warn: 150, processes_max: 500 };
        job.set_limits(&l).unwrap();
        assert_eq!(job.limits(), l);
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            QueryInformationJobObject(
                job.handle(),
                JobObjectExtendedLimitInformation,
                (&raw mut ext).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                null_mut(),
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(ext.BasicLimitInformation.LimitFlags, limit_flags_for(&l));
        assert_eq!(ext.BasicLimitInformation.ActiveProcessLimit, 500);
        assert_eq!(ext.JobMemoryLimit, 4096 << 20);
        // switched off again: only the sandbox flags remain
        job.set_limits(&JobLimits::default()).unwrap();
        let ok = unsafe {
            QueryInformationJobObject(
                job.handle(),
                JobObjectExtendedLimitInformation,
                (&raw mut ext).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                null_mut(),
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(ext.BasicLimitInformation.LimitFlags, SANDBOX_LIMIT_FLAGS);
        assert!(physical_memory() > 1 << 30);
    }

    #[test]
    fn limit_reports_are_rate_limited_per_kind() {
        let t0 = Instant::now();
        let mut last = None;
        assert!(rate_gate(&mut last, t0, LIMIT_HARD_EVERY));
        assert!(!rate_gate(&mut last, t0 + Duration::from_secs(59), LIMIT_HARD_EVERY));
        assert!(rate_gate(&mut last, t0 + Duration::from_secs(60), LIMIT_HARD_EVERY));
        assert_eq!((LIMIT_WARN_EVERY, LIMIT_HARD_EVERY), (Duration::from_secs(600), Duration::from_secs(60)));

        let job = SandboxJob::create().unwrap();
        let seen: Arc<Mutex<Vec<LimitEvent>>> = Arc::default();
        let s2 = seen.clone();
        // no sink yet: nothing is counted or reported
        emit_limit(&job.shared, LimitEvent::ProcessMax { limit: 5, more: 0 });
        job.start_limit_reports(Arc::new(move |e: &LimitEvent| s2.lock().unwrap().push(e.clone())));
        for _ in 0..4 {
            emit_limit(&job.shared, LimitEvent::ProcessMax { limit: 5, more: 0 });
            emit_limit(&job.shared, LimitEvent::MemoryMax { pid: 7, limit: 1 << 30, more: 0 });
            emit_limit(&job.shared, LimitEvent::MemoryWarn { commit: 3 << 30, level: 2 << 30 });
        }
        job.set_limit_intervals(Duration::ZERO, Duration::ZERO);
        emit_limit(&job.shared, LimitEvent::ProcessMax { limit: 5, more: 0 });
        job.stop_limit_reports();
        emit_limit(&job.shared, LimitEvent::ProcessMax { limit: 5, more: 0 });
        let got = seen.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![
                LimitEvent::ProcessMax { limit: 5, more: 0 },
                LimitEvent::MemoryMax { pid: 7, limit: 1 << 30, more: 0 },
                LimitEvent::MemoryWarn { commit: 3 << 30, level: 2 << 30 },
                LimitEvent::ProcessMax { limit: 5, more: 3 },
            ]
        );
    }

    #[test]
    fn limit_texts_are_plain_and_have_no_names() {
        let w = LimitEvent::MemoryWarn { commit: 2_800 << 20, level: 2_560 << 20 };
        assert_eq!(w.banner_text(), "The sandbox is using a lot of memory (2.7 GB).");
        assert_eq!(w.log_text(), "limit: memory warning: the sandbox uses 2800 MiB (warning level 2560 MiB)");
        let p = LimitEvent::ProcessWarn { active: 151, level: 150 };
        assert_eq!(p.banner_text(), "The sandbox is running many processes (151).");
        let m = LimitEvent::MemoryMax { pid: 4242, limit: 7 << 30, more: 0 };
        assert!(m.banner_text().starts_with("The sandbox reached its memory limit (7.0 GB)."));
        assert_eq!(m.log_text(), "limit: memory limit 7168 MiB reached: an allocation of pid 4242 was refused");
        let x = LimitEvent::ProcessMax { limit: 500, more: 12 };
        assert_eq!(x.log_text(), "limit: process limit 500 reached: a new process was refused (12 more since the last line)");
        assert!(x.banner_text().contains("process limit (500)"));
        let l = JobLimits { memory_warn: 2560 << 20, memory_max: 0, processes_warn: 150, processes_max: 500 };
        assert_eq!(
            format_limits_line("T", &l, 14_188 << 20),
            "T limits: memory warning 2560 MiB, memory limit off, process warning 150, process limit 500 (physical memory 14188 MiB)"
        );
    }

    /// Start `cmdline` (host token, no sandbox) suspended, put it into `job`, resume it. Test helper for the
    /// limit mechanisms (the limits act on the job, whatever the token).
    fn start_in_job(job: &SandboxJob, exe: &Path, cmdline: &str, stdout: HANDLE) -> OwnedHandle {
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::{
            CREATE_SUSPENDED, CreateProcessW, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
        };
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = stdout;
        si.hStdError = stdout;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let exe_w = crate::to_wide(&exe.to_string_lossy());
        let mut cl = crate::to_wide(cmdline);
        let ok = unsafe {
            CreateProcessW(exe_w.as_ptr(), cl.as_mut_ptr(), null(), null(), TRUE, CREATE_SUSPENDED, null(), null(), &raw const si, &raw mut pi)
        };
        assert_ne!(ok, 0, "CreateProcessW: {}", last_win32_error());
        let (p, t) = (OwnedHandle::from_raw(pi.hProcess).unwrap(), OwnedHandle::from_raw(pi.hThread).unwrap());
        if unsafe { AssignProcessToJobObject(job.handle(), p.as_raw()) } == 0 {
            let e = last_win32_error();
            unsafe { TerminateProcess(p.as_raw(), 1) };
            panic!("AssignProcessToJobObject: {e}");
        }
        unsafe { ResumeThread(t.as_raw()) };
        p
    }

    /// Headless host test (no sandbox, no window, no desktop): low limits on a test job; the project's Python
    /// commits memory past the soft level (message 11 -> warning), then past the hard limit (VirtualAlloc 1455,
    /// message 10 with the pid), then starts children until CreateProcess fails with 1816 (message 3). Safety caps:
    /// the hard limits themselves (256 MiB, 6 processes) and a 60 s deadline after which the job is ended.
    #[test]
    #[ignore = "host: job limits (headless, uses the project .venv Python)"]
    fn host_job_limits_warn_and_refuse_like_s34() {
        let py = Path::new(env!("CARGO_MANIFEST_DIR")).join(r".venv\Scripts\python.exe");
        assert!(py.is_file(), "project venv python missing");
        let job = SandboxJob::create().unwrap();
        let l = JobLimits { memory_warn: 64 << 20, memory_max: 256 << 20, processes_warn: 3, processes_max: 6 };
        job.set_limits(&l).unwrap();
        // re-arm of the soft memory limit after 2 s (product: 10 min); hard lines without a rate window
        job.set_limit_intervals(Duration::from_secs(2), Duration::ZERO);
        let seen: Arc<Mutex<Vec<(f64, LimitEvent)>>> = Arc::default();
        let s2 = seen.clone();
        let t0 = Instant::now();
        job.start_limit_reports(Arc::new(move |e: &LimitEvent| s2.lock().unwrap().push((t0.elapsed().as_secs_f64(), e.clone()))));
        let script = r#"
import ctypes, subprocess, time
k = ctypes.WinDLL('kernel32', use_last_error=True)
k.VirtualAlloc.restype = ctypes.c_void_p
k.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
a = k.VirtualAlloc(None, 96 << 20, 0x3000, 4)
print('warn-alloc', bool(a), ctypes.get_last_error(), flush=True)
time.sleep(5)
b = k.VirtualAlloc(None, 512 << 20, 0x3000, 4)
print('big-alloc', bool(b), ctypes.get_last_error(), flush=True)
kids, err = [], None
for i in range(20):
    try:
        kids.append(subprocess.Popen([r'C:\Windows\System32\cmd.exe', '/d', '/k'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    except OSError as e:
        err = getattr(e, 'winerror', None)
        break
print('spawn', len(kids), err, flush=True)
for c in kids:
    c.stdin.close()
for c in kids:
    c.wait(10)
"#;
        let dir = crate::env_host_tests::project_tmp(&format!("job-limits-{}", std::process::id()));
        let _g = crate::env_host_tests::TmpGuard(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        let sp = dir.join("limits.py");
        std::fs::write(&sp, script).unwrap();
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: null_mut(), bInheritHandle: TRUE };
        let (mut or, mut ow): (HANDLE, HANDLE) = (null_mut(), null_mut());
        assert_ne!(unsafe { CreatePipe(&raw mut or, &raw mut ow, &sa, 0) }, 0);
        let (out_r, out_w) = (OwnedHandle::from_raw(or).unwrap(), OwnedHandle::from_raw(ow).unwrap());
        let p = start_in_job(&job, &py, &format!("\"{}\" -u \"{}\"", py.display(), sp.display()), out_w.as_raw());
        drop(out_w);
        let reader = {
            let r = out_r.as_raw() as usize;
            std::thread::spawn(move || {
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let mut n = 0u32;
                    if unsafe { ReadFile(r as HANDLE, buf.as_mut_ptr(), buf.len() as u32, &raw mut n, null_mut()) } == 0 || n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n as usize]);
                }
                String::from_utf8_lossy(&data).into_owned()
            })
        };
        let finished = unsafe { WaitForSingleObject(p.as_raw(), 60_000) } == 0;
        let _ = job.terminate(1); // safety cap: whatever is left ends with the job
        let out = reader.join().unwrap();
        drop(out_r);
        std::thread::sleep(Duration::from_millis(300));
        let ev = seen.lock().unwrap().clone();
        println!("python output:\n{out}");
        for (t, e) in &ev {
            println!("{t:>6.2} s  {}", e.log_text());
        }
        assert!(finished, "the test script did not finish within 60 s");
        assert!(out.contains("warn-alloc True"), "{out}");
        assert!(out.contains("big-alloc False 1455"), "{out}");
        assert!(out.lines().any(|l| l.starts_with("spawn ") && l.ends_with(" 1816")), "{out}");
        let warns = ev.iter().filter(|(_, e)| matches!(e, LimitEvent::MemoryWarn { .. })).count();
        println!("memory warnings: {warns} (a second one = the re-arm fired again while the memory stayed high)");
        assert!(warns >= 1, "{ev:?}");
        assert!(ev.iter().any(|(_, e)| matches!(e, LimitEvent::MemoryMax { pid, limit, .. } if *pid != 0 && *limit == 256 << 20)), "{ev:?}");
        assert!(ev.iter().any(|(_, e)| matches!(e, LimitEvent::ProcessMax { limit: 6, .. })), "{ev:?}");
        assert!(ev.iter().any(|(_, e)| matches!(e, LimitEvent::ProcessWarn { active, level: 3 } if *active >= 3)), "{ev:?}");
    }
    use crate::appcontainer::{RestrictedSpawnOptions, ensure_appcontainer_profile};
    use crate::desktop::{SandboxDesktop, Station, compare_snapshots, host_test_lock};
    use crate::token::create_restricted_token;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Foundation::TRUE;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

    const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    #[test]
    fn ui_limits_are_0xff() {
        assert_eq!(SANDBOX_UI_LIMITS, 0xFF);
    }

    #[test]
    fn limit_flags_kill_die_no_breakaway() {
        use windows_sys::Win32::System::JobObjects::{
            JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        };
        assert_ne!(SANDBOX_LIMIT_FLAGS & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
        assert_ne!(SANDBOX_LIMIT_FLAGS & JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, 0);
        assert_eq!(SANDBOX_LIMIT_FLAGS & JOB_OBJECT_LIMIT_BREAKAWAY_OK, 0);
        assert_eq!(SANDBOX_LIMIT_FLAGS & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0);
        assert_eq!(HARD_ERROR_MODE_RAW, 0x8002);
    }

    /// Spawn `cmdline` through the job wrapper with piped stdout; returns (exit code, stdout).
    fn run(
        job: &SandboxJob,
        token: &OwnedHandle,
        ac: &crate::appcontainer::OwnedSid,
        desktop: Option<&str>,
        exe: &Path,
        cmdline: &str,
    ) -> Result<(u32, String), String> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: TRUE,
        };
        let (mut or, mut ow, mut ir, mut iw): (HANDLE, HANDLE, HANDLE, HANDLE) =
            (null_mut(), null_mut(), null_mut(), null_mut());
        if unsafe { CreatePipe(&raw mut or, &raw mut ow, &sa, 0) } == 0
            || unsafe { CreatePipe(&raw mut ir, &raw mut iw, &sa, 0) } == 0
        {
            return Err(format!("CreatePipe failed: {}", last_win32_error()));
        }
        let (out_r, out_w) = (OwnedHandle::from_raw(or).unwrap(), OwnedHandle::from_raw(ow).unwrap());
        let (in_r, in_w) = (OwnedHandle::from_raw(ir).unwrap(), OwnedHandle::from_raw(iw).unwrap());
        drop(in_w);
        let env_vec = ENV_OVERRIDE.with(|c| c.borrow().clone());
        let opts = RestrictedSpawnOptions {
            exe_path: exe,
            cmdline,
            cwd: Some(Path::new(r"C:\Windows\System32")),
            job: None,
            stdio: Some((in_r.as_raw(), out_w.as_raw(), out_w.as_raw())),
            inherit_handles: &[in_r.as_raw(), out_w.as_raw()],
            pseudo_console: None,
            env_block: env_vec.as_deref(),
            extra_flags: 0,
            no_window: true,
        };
        let child = job.spawn_root(token, ac, desktop, &opts)?;
        drop(out_w);
        drop(in_r);
        if unsafe { WaitForSingleObject(child.process.as_raw(), 60_000) } != 0 {
            let _ = job.terminate(1);
            return Err("child did not finish within 60 s".into());
        }
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(child.process.as_raw(), &raw mut code) };
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let mut n = 0u32;
            let ok = unsafe {
                ReadFile(out_r.as_raw(), buf.as_mut_ptr(), buf.len() as u32, &raw mut n, null_mut())
            };
            if ok == 0 || n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n as usize]);
        }
        Ok((code, String::from_utf8_lossy(&data).into_owned()))
    }

    fn report_latencies(job: &SandboxJob) {
        for r in job.mode_results() {
            println!(
                "port: pid {} status 0x{:08X} readback {:X?} latency {} us",
                r.pid, r.status as u32, r.readback, r.latency_us
            );
        }
    }

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("code-sbx-job-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    // Sandboxed PowerShell runs in ConstrainedLanguage (no Add-Type / P/Invoke), so GetErrorMode()
    // cannot be called in-process; the host reads the raw mode of each job process instead
    // (effective GetErrorMode() = raw ^ 1, the FAILCRITICAL bit is stored inverted).
    #[test]
    #[ignore = "host: H19"]
    fn host_child_and_grandchild_error_mode_0x8003() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = temp_root("mode");
        let _root_guard = crate::env_host_tests::TmpGuard(root.clone());
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        println!("SDDL hash before: {}", before.sddl_hash());
        let (ac, _) = ensure_appcontainer_profile().unwrap();
        let token = create_restricted_token(&ac).unwrap();
        let desk = SandboxDesktop::create(&root, &ac).unwrap();
        let job = SandboxJob::create().unwrap();

        drop(job);
        let lp = desk.lp_desktop();
        let cwd = Path::new(r"C:\Windows\System32");

        // Phase 1: PowerShell root + descendant. Guarantee = mode set at process START
        // (write status 0 + read-back 0x8002 for every pid); the program may rewrite it later.
        let ps_cmd = format!(
            "powershell.exe -NoProfile -Command \"& '{PS}' -NoProfile -Command 'Start-Sleep 6'; Start-Sleep 6\""
        );
        let (res1, root1, later1) = mode_phase(&token, &ac, &lp, Path::new(PS), &ps_cmd, 2);
        // Phase 2: root that never touches its mode.
        let cmd_cmd = "cmd.exe /c cmd.exe /c ping -n 6 127.0.0.1 >nul";
        let (res2, _root2, later2) =
            mode_phase(&token, &ac, &lp, Path::new(r"C:\Windows\System32\cmd.exe"), cmd_cmd, 2);

        // Phase 3: LanguageMode diagnostic (record only).
        let lang = "powershell.exe -NoProfile -Command \"$ExecutionContext.SessionState.LanguageMode\"";
        let job = SandboxJob::create().unwrap();
        let r_i = run_env(&job, &token, &ac, Some(&lp), Path::new(PS), lang, None);
        println!("LanguageMode (i) current env: {r_i:?}");
        let tmpdir = temp_root("ps-temp");
        let _tmpdir_guard = crate::env_host_tests::TmpGuard(tmpdir.clone());
        let sid = ac.to_string_sid().unwrap();
        let grant = std::process::Command::new(r"C:\Windows\System32\icacls.exe")
            .arg(&tmpdir)
            .arg("/grant")
            .arg(format!("*{sid}:(OI)(CI)M"))
            .output();
        println!("icacls grant: {:?}", grant.as_ref().map(|o| o.status.code()));
        let mut vars: Vec<(String, String)> = std::env::vars()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("TEMP") && !k.eq_ignore_ascii_case("TMP"))
            .collect();
        vars.push(("TEMP".into(), tmpdir.to_string_lossy().into_owned()));
        vars.push(("TMP".into(), tmpdir.to_string_lossy().into_owned()));
        vars.sort_by_key(|(k, _)| k.to_ascii_uppercase());
        let mut block: Vec<u16> = Vec::new();
        for (k, v) in &vars {
            block.extend(format!("{k}={v}").encode_utf16());
            block.push(0);
        }
        block.push(0);
        let r_ii = run_env(&job, &token, &ac, Some(&lp), Path::new(PS), lang, Some(&block));
        println!("LanguageMode (ii) writable TEMP/TMP: {r_ii:?}");
        drop(job);
        let _ = std::fs::remove_dir_all(&tmpdir);
        let _ = cwd;

        let msg = desk.teardown().unwrap();
        println!("{msg}");
        let after = st.snapshot().unwrap();
        compare_snapshots(&before, &after).unwrap();
        println!("SDDL hash after: {}", after.sddl_hash());
        let _ = std::fs::remove_dir_all(&root);
        println!("PowerShell root later raw: {:?}; cmd later raw: {:?}", later1, later2);
        assert!(root1 != 0);
        assert!(res1.len() >= 2 && res1.iter().all(ModeResult::ok), "{res1:?}");
        assert!(res2.len() >= 2 && res2.iter().all(ModeResult::ok), "{res2:?}");
        assert!(
            later2.iter().all(|(_, m)| matches!(m, Ok(0x8002))),
            "cmd pids while running: {later2:?}"
        );
    }

    /// (pid, later raw mode) of one live process.
    type LaterRawMode = (u32, Result<u32, String>);

    /// Spawn `cmdline` in a fresh job, wait until `want` pids were seen, record their later raw
    /// modes, then end the job. Returns (port results, root pid, (pid, later raw) per live pid).
    fn mode_phase(
        token: &OwnedHandle,
        ac: &crate::appcontainer::OwnedSid,
        lp: &str,
        exe: &Path,
        cmdline: &str,
        want: usize,
    ) -> (Vec<ModeResult>, u32, Vec<LaterRawMode>) {
        let job = SandboxJob::create().unwrap();
        let opts = RestrictedSpawnOptions {
            exe_path: exe,
            cmdline,
            cwd: Some(Path::new(r"C:\Windows\System32")),
            job: None,
            stdio: None,
            inherit_handles: &[],
            pseudo_console: None,
            env_block: None,
            extra_flags: 0,
            no_window: true,
        };
        let child = job.spawn_root(token, ac, Some(lp), &opts).unwrap();
        let t0 = Instant::now();
        let mut pids = job.live_pids().unwrap();
        let mut seen = job.mode_results().len();
        while (pids.len() < want || seen < want) && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(100));
            pids = job.live_pids().unwrap();
            seen = job.mode_results().len();
        }
        // let startup settle, then observe the later value
        std::thread::sleep(Duration::from_millis(1500));
        let later: Vec<(u32, Result<u32, String>)> = job
            .live_pids()
            .unwrap()
            .iter()
            .map(|&p| (p, query_hard_error_mode_raw(p)))
            .collect();
        let results = job.mode_results();
        println!("phase `{cmdline}` root pid {}", child.pid);
        for r in &results {
            println!(
                "  pid {}: write 0x{:08X} readback {:X?} latency {} us",
                r.pid, r.status as u32, r.readback, r.latency_us
            );
        }
        for (p, m) in &later {
            println!("  pid {p}: later raw {m:X?}");
        }
        let root = child.pid;
        let _ = job.terminate(1);
        drop(child);
        drop(job);
        (results, root, later)
    }

    /// Like `run` but with an optional environment block.
    fn run_env(
        job: &SandboxJob,
        token: &OwnedHandle,
        ac: &crate::appcontainer::OwnedSid,
        desktop: Option<&str>,
        exe: &Path,
        cmdline: &str,
        env: Option<&[u16]>,
    ) -> Result<(u32, String), String> {
        ENV_OVERRIDE.with(|c| *c.borrow_mut() = env.map(<[u16]>::to_vec));
        let r = run(job, token, ac, desktop, exe, cmdline);
        ENV_OVERRIDE.with(|c| *c.borrow_mut() = None);
        r
    }

    thread_local! {
        static ENV_OVERRIDE: std::cell::RefCell<Option<Vec<u16>>> = const { std::cell::RefCell::new(None) };
    }

    #[test]
    #[ignore = "host: H19"]
    fn host_crash_child_ended_by_job_teardown_identical() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = temp_root("crash");
        let _root_guard = crate::env_host_tests::TmpGuard(root.clone());
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        println!("SDDL hash before: {}", before.sddl_hash());
        let (ac, _) = ensure_appcontainer_profile().unwrap();
        let token = create_restricted_token(&ac).unwrap();
        let desk = SandboxDesktop::create(&root, &ac).unwrap();
        let job = SandboxJob::create().unwrap();
        // real access violation: RtlRaiseException called with rundll32 args (HWND as record pointer)
        let cmdline = "rundll32.exe ntdll.dll,RtlRaiseException";
        let lp = desk.lp_desktop();
        let (code, _) = run(&job, &token, &ac, Some(&lp), Path::new(r"C:\Windows\System32\rundll32.exe"), cmdline).unwrap();
        println!("crash child exit 0x{code:08X}");
        report_latencies(&job);
        let t0 = Instant::now();
        let mut live = job.live_processes().unwrap();
        while live != 0 && t0.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(50));
            live = job.live_processes().unwrap();
        }
        println!("live processes after crash: {live}");
        drop(job);
        let msg = desk.teardown().unwrap();
        println!("{msg}");
        let after = st.snapshot().unwrap();
        compare_snapshots(&before, &after).unwrap();
        println!("SDDL hash after: {}", after.sddl_hash());
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(code >> 28, 0xC, "crash exit code is an NTSTATUS error: 0x{code:08X}");
        assert_eq!(live, 0);
    }
}
