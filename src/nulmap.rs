//! Private NUL device for sandboxes whose NUL is closed to the AppContainer.
//!
//! On some PCs the NUL device has no ACE for AppContainers (knowledge.md, "NUL device"), so inside the sandbox
//! `CreateFileW("nul")` fails with "Access denied" and cmd `>nul`, Python DEVNULL and every git command break.
//! Windows resolves `nul` through the process's own DOS device directory (its "device map"). When (and only when)
//! the host check says NUL is closed to the sandbox token, a session builds:
//!   * a private object directory (no shadow; lookups of anything it does not hold fall through to `\GLOBAL??`)
//!     holding a symbolic link `NUL` -> `\Device\NamedPipe\codesbx-nul-<random>`, plus a link for every drive
//!     letter that lives in the host's logon session (`X:`, `subst`, `net use`), which the private map would hide,
//!   * a host-side pipe sink behind that name: it swallows every write and answers every read with end of file.
//!
//! The map is set on every process of the sandbox job (`SandboxJob`: the root before it runs, children from the
//! job's completion-port thread). The kernel does not hand the map on to children, so each one gets it itself.
//! Any failure falls back to today's behaviour (NUL stays closed; the node preload still covers node).

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::IO::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::*;

use crate::appcontainer::OwnedSid;
use crate::netutil::NetLog;

/// Instances created up front and kept ready (a burst of parallel opens must never find the sink busy).
const POOL: usize = 32;
/// Most simultaneous NUL connections. Each one costs a host thread and a small buffer, and the feeder visits
/// all of them every millisecond. Real programs hold a handful of NUL handles; 1024 leaves plenty of room
/// while keeping the worst case near 1024 threads, 16 MiB of buffers and a short feeder pass.
const MAX_CONNECTIONS: usize = 1024;
/// Read buffer of one drain thread; what it reads is discarded.
const DRAIN_BUF: usize = 16 * 1024;
/// The feeder ticks every 1 ms while something happened lately, then every 4 ms (a long-lived idle NUL handle
/// must not keep the system timer at 1 ms for the whole session).
const BUSY_TICK_100NS: i64 = -10_000;
const IDLE_TICK_100NS: i64 = -40_000;
const BUSY_TICKS: u32 = 200;
/// ALL RESTRICTED APP PACKAGES: the group an LPAC token is checked against besides its own package SID.
const ALL_RESTRICTED_APP_PACKAGES: &str = "S-1-15-2-2";

// ------------------------------------------------------------------ notes (security.log)

struct LogState {
    log: Option<Arc<NetLog>>,
    pending: Vec<String>,
}

static LOG: Mutex<LogState> = Mutex::new(LogState { log: None, pending: Vec::new() });
/// True while a map is built and open (for the "NUL closed but no map" note).
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// One `security.log` line (time stamp added). Kept in memory until [`attach_log`] hands over the log.
pub fn note(line: &str) {
    let log = {
        let mut g = LOG.lock().unwrap_or_else(|e| e.into_inner());
        if g.log.is_none() {
            if g.pending.len() < 64 {
                g.pending.push(line.to_string());
            }
            return;
        }
        g.log.clone()
    };
    if let Some(l) = log {
        l.log(&format!("{} {line}", crate::netutil::local_stamp()));
    }
}

/// From now on notes go to `log`; the ones kept so far are written first.
pub fn attach_log(log: Arc<NetLog>) {
    let pending = {
        let mut g = LOG.lock().unwrap_or_else(|e| e.into_inner());
        g.log = Some(log.clone());
        std::mem::take(&mut g.pending)
    };
    for p in pending {
        log.log(&format!("{} {p}", crate::netutil::local_stamp()));
    }
}

/// The in-sandbox probe's answer: when NUL is closed but no map runs, say so (the host check was wrong).
pub fn probe_seen(nul_accessible: bool) {
    if !nul_accessible && !ACTIVE.load(Ordering::Relaxed) {
        note("NUL device map: not active although the probe found NUL closed (node fallback only)");
    }
}

// ------------------------------------------------------------------ NT plumbing

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateDirectoryObject(h: *mut HANDLE, access: u32, oa: *const ObjectAttributes) -> i32;
    fn NtCreateSymbolicLinkObject(h: *mut HANDLE, access: u32, oa: *const ObjectAttributes, target: *const UnicodeString) -> i32;
    fn NtOpenSymbolicLinkObject(h: *mut HANDLE, access: u32, oa: *const ObjectAttributes) -> i32;
    fn NtQuerySymbolicLinkObject(h: HANDLE, target: *mut UnicodeString, returned: *mut u32) -> i32;
    fn NtSetInformationProcess(p: HANDLE, class: u32, info: *const c_void, len: u32) -> i32;
    fn NtQueryInformationFile(h: HANDLE, iosb: *mut [usize; 2], buf: *mut u8, len: u32, class: u32) -> i32;
}

/// `ProcessDeviceMap`: the information is exactly one directory handle (8 bytes; any other length is refused).
const PROCESS_DEVICE_MAP: u32 = 23;
/// `FilePipeLocalInformation`.
const FILE_PIPE_LOCAL_INFORMATION: u32 = 24;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// A UNICODE_STRING over `buf` (which must stay alive and unmoved while the string is used).
fn ustr(buf: &mut Vec<u16>, s: &str) -> UnicodeString {
    *buf = s.encode_utf16().collect();
    let n = (buf.len() * 2) as u16;
    UnicodeString { length: n, maximum_length: n, buffer: buf.as_mut_ptr() }
}

fn attrs(root: HANDLE, name: *mut UnicodeString, flags: u32, sd: *mut c_void) -> ObjectAttributes {
    ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: root,
        object_name: name,
        attributes: flags,
        security_descriptor: sd,
        security_quality_of_service: null_mut(),
    }
}

/// A security descriptor made from SDDL text (freed on drop).
struct Sd(*mut c_void);

// SAFETY: a self-contained, read-only block of memory.
unsafe impl Send for Sd {}
unsafe impl Sync for Sd {}

impl Sd {
    fn from_sddl(sddl: &str) -> Result<Sd, String> {
        let w = wide(sddl);
        let mut p: *mut c_void = null_mut();
        let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), 1, &raw mut p, null_mut()) };
        if ok == 0 {
            return Err(format!("security descriptor `{sddl}` failed: {}", unsafe { GetLastError() }));
        }
        Ok(Sd(p))
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

// ------------------------------------------------------------------ gate: is NUL closed to the sandbox?

/// One ACE of the NUL device's DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AceInfo {
    pub allow: bool,
    pub mask: u32,
    pub sid: String,
}

/// Generic bits of a stored mask as file rights (NUL's DACL normally holds specific bits already).
fn expand_mask(m: u32) -> u32 {
    let mut r = m & 0x00FF_FFFF;
    if m & 0x1000_0000 != 0 {
        r |= 0x001F_01FF;
    }
    if m & 0x8000_0000 != 0 {
        r |= 0x1;
    }
    if m & 0x4000_0000 != 0 {
        r |= 0x2;
    }
    r
}

/// Can an LPAC AppContainer token read and write the device with this DACL? An AppContainer access check also
/// needs a grant to its own identity: the package SID or ALL RESTRICTED APP PACKAGES; Everyone does not count.
pub fn sandbox_can_open(aces: &[AceInfo], package_sid: &str) -> bool {
    let (mut allowed, mut denied) = (0u32, 0u32);
    for a in aces {
        if a.sid != package_sid && a.sid != ALL_RESTRICTED_APP_PACKAGES {
            continue;
        }
        let m = expand_mask(a.mask);
        if a.allow {
            allowed |= m & !denied;
        } else {
            denied |= m;
        }
    }
    allowed & 0x3 == 0x3
}

/// The NUL device's DACL as ACE records (`None` = a NULL DACL, which grants everyone).
fn read_nul_dacl() -> Result<Option<Vec<AceInfo>>, String> {
    let name = wide(r"\\.\NUL");
    let h = unsafe { CreateFileW(name.as_ptr(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return Err(format!("open NUL for READ_CONTROL failed: {}", unsafe { GetLastError() }));
    }
    let mut dacl: *mut ACL = null_mut();
    let mut sd: *mut c_void = null_mut();
    let rc = unsafe { GetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, null_mut(), null_mut(), &raw mut dacl, null_mut(), &raw mut sd) };
    unsafe { CloseHandle(h) };
    if rc != 0 {
        return Err(format!("GetSecurityInfo(NUL) failed: {rc}"));
    }
    let out = (|| -> Result<Option<Vec<AceInfo>>, String> {
        if dacl.is_null() {
            return Ok(None);
        }
        let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetAclInformation(dacl, (&raw mut info).cast(), size_of::<ACL_SIZE_INFORMATION>() as u32, AclSizeInformation) } == 0 {
            return Err(format!("GetAclInformation failed: {}", unsafe { GetLastError() }));
        }
        let mut aces = Vec::new();
        for i in 0..info.AceCount {
            let mut p: *mut c_void = null_mut();
            if unsafe { GetAce(dacl, i, &raw mut p) } == 0 {
                return Err(format!("GetAce failed: {}", unsafe { GetLastError() }));
            }
            let b = p.cast::<u8>();
            // ACE header: type, flags, size; then the mask and the SID (plain allow / deny ACEs only)
            let (ty, flags) = unsafe { (*b, *b.add(1)) };
            if ty > 1 || flags & 0x08 != 0 {
                continue; // not allow/deny, or inherit-only
            }
            let mask = unsafe { b.add(4).cast::<u32>().read_unaligned() };
            let sid = unsafe { crate::appcontainer::sid_to_string(b.add(8).cast())? };
            aces.push(AceInfo { allow: ty == 0, mask, sid });
        }
        Ok(Some(aces))
    })();
    unsafe { LocalFree(sd) };
    out
}

/// Host-side check made before the first sandbox process: `true` when NUL is closed to the sandbox token.
pub fn closed_for_sandbox(package: &OwnedSid) -> Result<bool, String> {
    let sid = package.to_string_sid()?;
    Ok(match read_nul_dacl()? {
        None => false,
        Some(aces) => !sandbox_can_open(&aces, &sid),
    })
}

// ------------------------------------------------------------------ the pipe sink

struct Slot {
    h: HANDLE,
    ev: HANDLE,
    ov: Box<OVERLAPPED>,
    /// A client was already there when the connect was issued (no I/O is pending).
    connected: bool,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if !self.h.is_null() {
            let mut n = 0u32;
            unsafe {
                CancelIoEx(self.h, &*self.ov);
                GetOverlappedResult(self.h, &*self.ov, &raw mut n, 1);
                CloseHandle(self.h);
            }
        }
        unsafe { CloseHandle(self.ev) };
    }
}

/// The instances a thread waits on. Only handles and a boxed OVERLAPPED: nothing is bound to a thread until its
/// first `ConnectNamedPipe`, so the pool may be built on one thread and run on another.
struct Pool(Vec<Slot>);

// SAFETY: see above.
unsafe impl Send for Pool {}

struct SinkShared {
    name: Vec<u16>,
    sd: Sd,
    stop: AtomicBool,
    stop_ev: usize,
    /// Server ends that have a client. A handle is used (feeder, stop) or closed (drain thread) only under this lock.
    active: Mutex<Vec<usize>>,
    cv: Condvar,
    fresh: AtomicBool,
    conns: AtomicU32,
    drained: AtomicU64,
    feeds: AtomicU64,
    restarts: AtomicU32,
    /// Most simultaneous connections; more are refused.
    max_conns: usize,
    refused: AtomicU32,
    cap_noted: AtomicBool,
}

pub struct Sink {
    sh: Arc<SinkShared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

fn create_instance(name: &[u16], sd: &Sd, first: bool) -> HANDLE {
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: 0 };
    let mut open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            4096,
            0,
            &sa,
        )
    }
}

fn make_pool(sh: &SinkShared, first: bool) -> Result<Pool, String> {
    let mut v = Vec::with_capacity(POOL);
    for i in 0..POOL {
        let h = create_instance(&sh.name, &sh.sd, first && i == 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("CreateNamedPipeW failed: {}", unsafe { GetLastError() }));
        }
        let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        v.push(Slot { h, ev, ov: Box::new(unsafe { std::mem::zeroed() }), connected: false });
    }
    Ok(Pool(v))
}

/// Start waiting for a client on `s`; a client that is already there signals the event at once.
fn issue_connect(s: &mut Slot) {
    unsafe { ResetEvent(s.ev) };
    *s.ov = unsafe { std::mem::zeroed() };
    s.ov.hEvent = s.ev;
    s.connected = false;
    let ok = unsafe { ConnectNamedPipe(s.h, &mut *s.ov) };
    if ok != 0 {
        s.connected = true;
        unsafe { SetEvent(s.ev) };
        return;
    }
    match unsafe { GetLastError() } {
        ERROR_IO_PENDING => {}
        ERROR_PIPE_CONNECTED => {
            s.connected = true;
            unsafe { SetEvent(s.ev) };
        }
        _ => {
            unsafe { CloseHandle(s.h) };
            s.h = null_mut();
        }
    }
}

/// Close one connection's server end (under the lock, so nobody else holds the handle).
fn release(sh: &SinkShared, h: usize) {
    let mut g = sh.active.lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|x| *x != h);
    unsafe {
        DisconnectNamedPipe(h as HANDLE);
        CloseHandle(h as HANDLE);
    }
    drop(g);
    sh.cv.notify_all();
}

/// Read and drop everything one client writes, until it closes its end.
fn drain(sh: &SinkShared, h: usize) {
    let hh = h as HANDLE;
    // a small buffer (the data is thrown away), and an allocation that fails must not abort the host
    let mut buf: Vec<u8> = Vec::new();
    if buf.try_reserve_exact(DRAIN_BUF).is_err() {
        note("NUL device map: out of memory for a drain buffer; one NUL connection was dropped");
        release(sh, h);
        return;
    }
    buf.resize(DRAIN_BUF, 0);
    let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    loop {
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev;
        unsafe { ResetEvent(ev) };
        let mut n = 0u32;
        let ok = unsafe { ReadFile(hh, buf.as_mut_ptr(), buf.len() as u32, &raw mut n, &raw mut ov) };
        if ok == 0 {
            if unsafe { GetLastError() } != ERROR_IO_PENDING {
                break;
            }
            unsafe { WaitForSingleObject(ev, INFINITE) };
            if unsafe { GetOverlappedResult(hh, &raw const ov, &raw mut n, 0) } == 0 {
                break;
            }
        }
        sh.drained.fetch_add(u64::from(n), Ordering::Relaxed);
    }
    release(sh, h);
    unsafe { CloseHandle(ev) };
}

fn new_connection(sh: &Arc<SinkShared>, h: HANDLE) {
    let hv = h as usize;
    let mut g = sh.active.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() >= sh.max_conns {
        // over the cap: hang up at once (the client's I/O fails); one log line per session
        unsafe {
            DisconnectNamedPipe(h);
            CloseHandle(h);
        }
        drop(g);
        sh.refused.fetch_add(1, Ordering::Relaxed);
        if !sh.cap_noted.swap(true, Ordering::Relaxed) {
            note("NUL device map: too many simultaneous NUL connections from the sandbox; extra ones are refused");
        }
        return;
    }
    g.push(hv);
    drop(g);
    sh.conns.fetch_add(1, Ordering::Relaxed);
    sh.fresh.store(true, Ordering::Relaxed);
    sh.cv.notify_all();
    let s2 = sh.clone();
    if std::thread::Builder::new().name("nulmap-drain".into()).stack_size(128 * 1024).spawn(move || drain(&s2, hv)).is_err() {
        note("NUL device map: could not start a drain thread; one NUL connection was dropped");
        release(sh, hv);
    }
}

/// Wait for clients on the pool; every connection is handed on and its slot is refilled at once.
fn acceptor_loop(sh: &Arc<SinkShared>, mut pool: Pool) {
    for s in &mut pool.0 {
        issue_connect(s);
    }
    let mut events: Vec<HANDLE> = Vec::with_capacity(POOL + 1);
    let mut which: Vec<usize> = Vec::with_capacity(POOL);
    while !sh.stop.load(Ordering::Relaxed) {
        let mut retry = false;
        for s in &mut pool.0 {
            if s.h.is_null() {
                let h = create_instance(&sh.name, &sh.sd, false);
                if h == INVALID_HANDLE_VALUE {
                    retry = true;
                } else {
                    s.h = h;
                    issue_connect(s);
                    retry |= s.h.is_null();
                }
            }
        }
        events.clear();
        which.clear();
        events.push(sh.stop_ev as HANDLE);
        for (i, s) in pool.0.iter().enumerate() {
            if !s.h.is_null() {
                events.push(s.ev);
                which.push(i);
            }
        }
        let r = unsafe { WaitForMultipleObjects(events.len() as u32, events.as_ptr(), 0, if retry { 50 } else { INFINITE }) };
        if r == WAIT_TIMEOUT {
            continue;
        }
        if r == WAIT_OBJECT_0 {
            break;
        }
        let Some(&i) = r.checked_sub(WAIT_OBJECT_0 + 1).and_then(|k| which.get(k as usize)) else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        let s = &mut pool.0[i];
        let mut n = 0u32;
        let done = s.connected || unsafe { GetOverlappedResult(s.h, &*s.ov, &raw mut n, 0) } != 0;
        if !done {
            if unsafe { GetLastError() } == ERROR_IO_INCOMPLETE {
                continue;
            }
            unsafe { CloseHandle(s.h) };
            s.h = null_mut();
            continue;
        }
        let h = s.h;
        s.h = null_mut();
        new_connection(sh, h);
    }
}

/// Answer pending reads of NUL with a zero-length message (end of file). A zero-length pipe message only reaches
/// a read that is already waiting, so the feeder looks at every connection about every millisecond: a waiting
/// client read shows as less free write quota than the full quota. It sleeps while no connection exists.
fn feeder_loop(sh: &Arc<SinkShared>) {
    let mut timer = unsafe { CreateWaitableTimerExW(null(), null(), 0x2 /* high resolution */, 0x001F_0003) };
    if timer.is_null() {
        timer = unsafe { CreateWaitableTimerExW(null(), null(), 0, 0x001F_0003) };
        note("NUL device map: no high-resolution timer; reads of NUL answer after about 15 ms");
    }
    if timer.is_null() {
        panic!("no timer for the NUL feeder");
    }
    let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    let mut quiet = 0u32;
    while !sh.stop.load(Ordering::Relaxed) {
        {
            let mut g = sh.active.lock().unwrap_or_else(|e| e.into_inner());
            while g.is_empty() && !sh.stop.load(Ordering::Relaxed) {
                g = sh.cv.wait_timeout(g, Duration::from_millis(500)).unwrap_or_else(|e| e.into_inner()).0;
            }
        }
        if sh.fresh.swap(false, Ordering::Relaxed) {
            quiet = 0;
        }
        let due = if quiet < BUSY_TICKS { BUSY_TICK_100NS } else { IDLE_TICK_100NS };
        unsafe {
            SetWaitableTimer(timer, &due, 0, None, null(), 0);
            WaitForSingleObject(timer, 100);
        }
        let g = sh.active.lock().unwrap_or_else(|e| e.into_inner());
        let mut fed = false;
        for &hv in g.iter() {
            let h = hv as HANDLE;
            let mut b = [0u32; 10];
            let mut io = [0usize; 2];
            let st = unsafe { NtQueryInformationFile(h, &raw mut io, b.as_mut_ptr().cast(), 40, FILE_PIPE_LOCAL_INFORMATION) };
            // [6] outbound quota, [7] write quota still available
            if st >= 0 && b[7] != b[6] {
                let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                ov.hEvent = ev;
                let mut n = 0u32;
                let ok = unsafe { WriteFile(h, [0u8].as_ptr(), 0, &raw mut n, &raw mut ov) };
                if ok == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING {
                    unsafe {
                        CancelIoEx(h, &raw const ov);
                        GetOverlappedResult(h, &raw const ov, &raw mut n, 1);
                    }
                } else if ok != 0 {
                    sh.feeds.fetch_add(1, Ordering::Relaxed);
                    fed = true;
                }
            }
        }
        drop(g);
        quiet = if fed { 0 } else { quiet.saturating_add(1) };
    }
    unsafe {
        CloseHandle(ev);
        CloseHandle(timer);
    }
}

/// Run `body` until the sink stops; when it panics or ends early, log it and run it again.
fn supervise(sh: &Arc<SinkShared>, what: &str, mut body: impl FnMut() -> bool) {
    while !sh.stop.load(Ordering::Relaxed) {
        let ok = catch_unwind(AssertUnwindSafe(&mut body)).unwrap_or(false);
        if sh.stop.load(Ordering::Relaxed) {
            break;
        }
        let n = sh.restarts.fetch_add(1, Ordering::Relaxed) + 1;
        if ok || n <= 5 {
            note(&format!("NUL device map: the sink {what} thread {} and was restarted ({n})", if ok { "ended early" } else { "failed" }));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Sink {
    /// Create the first instance (`FIRST_PIPE_INSTANCE`) and the other pool instances, then start the acceptor
    /// and the feeder. DACL: the host user and SYSTEM full, the package SID read and write.
    pub fn start(leaf: &str, user_sid: &str, package_sid: &str) -> Result<Sink, String> {
        Self::start_with_cap(leaf, user_sid, package_sid, MAX_CONNECTIONS)
    }

    fn start_with_cap(leaf: &str, user_sid: &str, package_sid: &str, max_conns: usize) -> Result<Sink, String> {
        let sd = Sd::from_sddl(&format!("O:{user_sid}D:(A;;GA;;;{user_sid})(A;;GA;;;SY)(A;;0x12019f;;;{package_sid})"))?;
        let stop_ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        if stop_ev.is_null() {
            return Err(format!("CreateEventW failed: {}", unsafe { GetLastError() }));
        }
        let sh = Arc::new(SinkShared {
            name: wide(&format!(r"\\.\pipe\{leaf}")),
            sd,
            stop: AtomicBool::new(false),
            stop_ev: stop_ev as usize,
            active: Mutex::new(Vec::new()),
            cv: Condvar::new(),
            fresh: AtomicBool::new(false),
            conns: AtomicU32::new(0),
            drained: AtomicU64::new(0),
            feeds: AtomicU64::new(0),
            restarts: AtomicU32::new(0),
            max_conns,
            refused: AtomicU32::new(0),
            cap_noted: AtomicBool::new(false),
        });
        let pool = make_pool(&sh, true).inspect_err(|_| unsafe {
            CloseHandle(stop_ev);
        })?;
        let mut threads = Vec::new();
        let s1 = sh.clone();
        let acc = std::thread::Builder::new().name("nulmap-accept".into()).stack_size(256 * 1024).spawn(move || {
            let mut first = Some(pool);
            supervise(&s1, "acceptor", || {
                let p = match first.take() {
                    Some(p) => p,
                    None => match make_pool(&s1, false) {
                        Ok(p) => p,
                        Err(_) => return false,
                    },
                };
                acceptor_loop(&s1, p);
                s1.stop.load(Ordering::Relaxed)
            });
        });
        let s2 = sh.clone();
        let feed = std::thread::Builder::new().name("nulmap-feed".into()).stack_size(256 * 1024).spawn(move || {
            supervise(&s2, "feeder", || {
                feeder_loop(&s2);
                s2.stop.load(Ordering::Relaxed)
            });
        });
        match (acc, feed) {
            (Ok(a), Ok(f)) => threads.extend([a, f]),
            (a, f) => {
                let sink = Sink { sh, threads: Mutex::new(a.into_iter().chain(f).collect()) };
                sink.stop();
                return Err("could not start the sink threads".to_string());
            }
        }
        Ok(Sink { sh, threads: Mutex::new(threads) })
    }

    /// Stop the threads and close every instance and connection (waits up to 3 s for the drain threads).
    pub fn stop(&self) {
        let sh = &self.sh;
        sh.stop.store(true, Ordering::Relaxed);
        unsafe { SetEvent(sh.stop_ev as HANDLE) };
        sh.cv.notify_all();
        for t in self.threads.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            let _ = t.join();
        }
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            {
                let g = sh.active.lock().unwrap_or_else(|e| e.into_inner());
                if g.is_empty() {
                    break;
                }
                for &h in g.iter() {
                    unsafe { DisconnectNamedPipe(h as HANDLE) };
                }
            }
            if Instant::now() >= until {
                note("NUL device map: a connection to the sink was still open at the end of the session");
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The pipe's Win32 path (`\\.\pipe\codesbx-nul-...`).
    pub fn pipe_path(&self) -> String {
        String::from_utf16_lossy(&self.sh.name[..self.sh.name.len() - 1])
    }

    pub fn connections(&self) -> u32 {
        self.sh.conns.load(Ordering::Relaxed)
    }

    pub fn active(&self) -> usize {
        self.sh.active.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn drained(&self) -> u64 {
        self.sh.drained.load(Ordering::Relaxed)
    }

    pub fn feeds(&self) -> u64 {
        self.sh.feeds.load(Ordering::Relaxed)
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.stop();
        unsafe { CloseHandle(self.sh.stop_ev as HANDLE) };
    }
}

// ------------------------------------------------------------------ the device map

struct Dirs {
    dir: HANDLE,
    links: Vec<HANDLE>,
}

// SAFETY: kernel object handles; used only under the mutex.
unsafe impl Send for Dirs {}

/// Everything a session holds for the private NUL: the object directory with its links, and the sink.
pub struct NulMap {
    dirs: Mutex<Option<Dirs>>,
    sink: Sink,
    letters: usize,
    applied: AtomicU32,
    failed: AtomicU32,
    apply_total_us: AtomicU64,
    apply_max_us: AtomicU64,
}

/// Counters of one map (the port thread's work).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyStats {
    pub applied: u32,
    pub failed: u32,
    pub total_us: u64,
    pub max_us: u64,
}

fn create_link(dir: HANDLE, name: &str, target: &str, sd: &Sd) -> Result<HANDLE, String> {
    let (mut nb, mut tb) = (Vec::new(), Vec::new());
    let mut n = ustr(&mut nb, name);
    let t = ustr(&mut tb, target);
    let oa = attrs(dir, &raw mut n, 0, sd.0);
    let mut h: HANDLE = null_mut();
    let st = unsafe { NtCreateSymbolicLinkObject(&raw mut h, 0x000F_0001, &oa, &t) };
    if st < 0 {
        return Err(format!("link {name} failed: 0x{:08X}", st as u32));
    }
    Ok(h)
}

/// Target of the global link `\GLOBAL??\<letter>:` (None when there is none).
fn global_target(letter: char) -> Option<String> {
    let mut nb = Vec::new();
    let mut n = ustr(&mut nb, &format!(r"\GLOBAL??\{letter}:"));
    let oa = attrs(null_mut(), &raw mut n, OBJ_CASE_INSENSITIVE, null_mut());
    let mut h: HANDLE = null_mut();
    if unsafe { NtOpenSymbolicLinkObject(&raw mut h, 1, &oa) } < 0 {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut t = UnicodeString { length: 0, maximum_length: (buf.len() * 2) as u16, buffer: buf.as_mut_ptr() };
    let st = unsafe { NtQuerySymbolicLinkObject(h, &raw mut t, null_mut()) };
    unsafe { CloseHandle(h) };
    (st >= 0).then(|| String::from_utf16_lossy(&buf[..usize::from(t.length) / 2]))
}

/// Drive letters the host sees through its logon session and not through `\GLOBAL??` (workspace letter,
/// `subst`, `net use`), with their targets. The private map would hide them from the sandbox.
fn logon_letters() -> Vec<(char, String)> {
    ('A'..='Z')
        .filter_map(|c| {
            let t = crate::drive::query_target(c)?;
            (global_target(c).as_deref() != Some(t.as_str())).then_some((c, t))
        })
        .collect()
}

impl NulMap {
    /// Build the sink, the directory, the `NUL` link and the drive-letter links. Nothing stays on failure.
    pub fn create(user_sid: &str, package_sid: &str) -> Result<Arc<NulMap>, String> {
        let leaf = format!("codesbx-nul-{}", crate::ide_server::random_hex(8)?);
        let sink = Sink::start(&leaf, user_sid, package_sid)?;
        let dir_sd = Sd::from_sddl(&format!("O:{user_sid}D:(A;;0x1f000f;;;{user_sid})(A;;0x1f000f;;;SY)(A;;0x20003;;;{package_sid})"))?;
        let link_sd = Sd::from_sddl(&format!("O:{user_sid}D:(A;;0xf0001;;;{user_sid})(A;;0xf0001;;;SY)(A;;0x20001;;;{package_sid})"))?;
        // a plain directory: one created with a shadow directory is refused by the process-map call
        let oa = attrs(null_mut(), null_mut(), 0, dir_sd.0);
        let mut dir: HANDLE = null_mut();
        let st = unsafe { NtCreateDirectoryObject(&raw mut dir, 0x001F_000F, &oa) };
        if st < 0 {
            return Err(format!("directory object failed: 0x{:08X}", st as u32));
        }
        let mut dirs = Dirs { dir, links: Vec::new() };
        let mut build = || -> Result<usize, String> {
            dirs.links.push(create_link(dir, "NUL", &format!(r"\Device\NamedPipe\{leaf}"), &link_sd)?);
            let letters = logon_letters();
            for (c, t) in &letters {
                dirs.links.push(create_link(dir, &format!("{c}:"), t, &link_sd)?);
            }
            Ok(letters.len())
        };
        let letters = match build() {
            Ok(n) => n,
            Err(e) => {
                close_dirs(dirs);
                return Err(e);
            }
        };
        ACTIVE.store(true, Ordering::Relaxed);
        Ok(Arc::new(NulMap {
            dirs: Mutex::new(Some(dirs)),
            sink,
            letters,
            applied: AtomicU32::new(0),
            failed: AtomicU32::new(0),
            apply_total_us: AtomicU64::new(0),
            apply_max_us: AtomicU64::new(0),
        }))
    }

    /// Give `process` (a handle with PROCESS_SET_INFORMATION) this map. Returns the NTSTATUS.
    /// The handle is only passed to the kernel, which checks it (a bad one is an error status).
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn apply(&self, process: HANDLE) -> i32 {
        let t0 = Instant::now();
        let st = match self.dirs.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(d) => {
                let buf = (d.dir as usize).to_le_bytes();
                unsafe { NtSetInformationProcess(process, PROCESS_DEVICE_MAP, buf.as_ptr().cast(), 8) }
            }
            None => 0xC000_0008u32 as i32, // STATUS_INVALID_HANDLE: the map is closed
        };
        let us = t0.elapsed().as_micros() as u64;
        self.apply_total_us.fetch_add(us, Ordering::Relaxed);
        self.apply_max_us.fetch_max(us, Ordering::Relaxed);
        if st == 0 {
            self.applied.fetch_add(1, Ordering::Relaxed);
        } else if self.failed.fetch_add(1, Ordering::Relaxed) == 0 {
            note(&format!("NUL device map: could not be set on a process (0x{:08X}); that process keeps today's NUL behaviour", st as u32));
        }
        st
    }

    pub fn stats(&self) -> ApplyStats {
        ApplyStats {
            applied: self.applied.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            total_us: self.apply_total_us.load(Ordering::Relaxed),
            max_us: self.apply_max_us.load(Ordering::Relaxed),
        }
    }

    /// Number of per-logon drive letters copied into the map.
    pub fn letters(&self) -> usize {
        self.letters
    }

    pub fn sink(&self) -> &Sink {
        &self.sink
    }

    /// Close the links, the directory and the sink (idempotent). The summary line goes to the security log.
    pub fn close(&self) {
        let dirs = self.dirs.lock().unwrap_or_else(|e| e.into_inner()).take();
        let Some(d) = dirs else { return };
        ACTIVE.store(false, Ordering::Relaxed);
        close_dirs(d);
        self.sink.stop();
        let s = self.stats();
        note(&format!(
            "NUL device map: closed; set on {} processes ({} failed, average {} us, slowest {} us); sink served {} connections, {} bytes dropped, {} read answers, {} restarts",
            s.applied,
            s.failed,
            s.total_us.checked_div(u64::from(s.applied + s.failed)).unwrap_or(0),
            s.max_us,
            self.sink.connections(),
            self.sink.drained(),
            self.sink.feeds(),
            self.sink.sh.restarts.load(Ordering::Relaxed)
        ));
    }

    /// Host tests: the raw handle values (directory first) to prove they are closed after `close`.
    #[cfg(test)]
    pub(crate) fn raw_handles(&self) -> Vec<usize> {
        self.dirs.lock().unwrap().as_ref().map(|d| std::iter::once(d.dir).chain(d.links.iter().copied()).map(|h| h as usize).collect()).unwrap_or_default()
    }
}

impl Drop for NulMap {
    fn drop(&mut self) {
        self.close();
    }
}

fn close_dirs(d: Dirs) {
    for h in d.links {
        unsafe { CloseHandle(h) };
    }
    unsafe { CloseHandle(d.dir) };
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn ace(allow: bool, mask: u32, sid: &str) -> AceInfo {
        AceInfo { allow, mask, sid: sid.to_string() }
    }

    const PKG: &str = "S-1-15-2-3418102210-2951271011-538925142-3667718699-650755936-40786873-1029919487";

    #[test]
    fn gate_follows_the_two_known_nul_dacls() {
        // the NUL-closed remote: Everyone, SYSTEM, Administrators, restricted code; nothing for an AppContainer
        let remote = [
            ace(true, 0x1201bf, "S-1-1-0"),
            ace(true, 0x1f01ff, "S-1-5-18"),
            ace(true, 0x1f01ff, "S-1-5-32-544"),
            ace(true, 0x1200a9, "S-1-5-12"),
        ];
        assert!(!sandbox_can_open(&remote, PKG));
        // the other PC: the same plus ALL APPLICATION PACKAGES (not valid for LPAC) and ALL RESTRICTED APP PACKAGES
        let mut other = remote.to_vec();
        other.push(ace(true, 0x1201bf, "S-1-15-2-1"));
        assert!(!sandbox_can_open(&other, PKG), "ALL APPLICATION PACKAGES alone does not open NUL to LPAC");
        other.push(ace(true, 0x1201bf, ALL_RESTRICTED_APP_PACKAGES));
        assert!(sandbox_can_open(&other, PKG));
        // the package SID itself, a read-only grant, and a deny in front
        assert!(sandbox_can_open(&[ace(true, 0x1201bf, PKG)], PKG));
        assert!(!sandbox_can_open(&[ace(true, 0x120089, PKG)], PKG));
        assert!(!sandbox_can_open(&[ace(false, 0x2, PKG), ace(true, 0x1201bf, PKG)], PKG));
        assert!(sandbox_can_open(&[ace(true, 0x1000_0000, PKG)], PKG), "generic all");
    }

    /// The real device on this PC can be read; the check must not fail.
    #[test]
    fn the_real_nul_dacl_can_be_read() {
        assert!(read_nul_dacl().is_ok());
    }

    fn test_sink() -> (Sink, String) {
        let user = crate::acl::current_user_sid().unwrap().to_string_sid().unwrap();
        let leaf = format!("codesbx-nul-test-{}", crate::ide_server::random_hex(6).unwrap());
        // the package SID is only a name in the DACL here; this process is the host user and has full access
        (Sink::start(&leaf, &user, PKG).unwrap(), format!(r"\\.\pipe\{leaf}"))
    }

    fn open_rw(path: &str) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new().read(true).write(true).open(path)
    }

    #[test]
    fn sink_swallows_writes_and_answers_every_read_with_end_of_file() {
        let (sink, path) = test_sink();
        let mut f = open_rw(&path).unwrap();
        let big = vec![7u8; 1 << 20];
        for _ in 0..50 {
            f.write_all(&big).unwrap();
        }
        let mut buf = [0u8; 64];
        for _ in 0..5 {
            let t = Instant::now();
            assert_eq!(f.read(&mut buf).unwrap(), 0);
            assert!(t.elapsed() < Duration::from_secs(2), "a read of NUL hung");
        }
        // 24 handles at once (a burst inside the pool)
        let many: Vec<_> = (0..24).map(|_| open_rw(&path).unwrap()).collect();
        for mut m in many {
            m.write_all(b"x").unwrap();
            assert_eq!(m.read(&mut buf).unwrap(), 0);
        }
        drop(f);
        let until = Instant::now() + Duration::from_secs(3);
        while sink.active() > 0 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(sink.active(), 0, "connections released after the clients closed");
        assert!(sink.drained() >= 50 << 20);
        sink.stop();
        assert!(open_rw(&path).is_err(), "the name is gone after stop");
    }

    #[test]
    fn sink_refuses_connections_over_the_cap_and_keeps_working() {
        let cap = 40; // more than the pool, so refilled slots are used too
        let user = crate::acl::current_user_sid().unwrap().to_string_sid().unwrap();
        let leaf = format!("codesbx-nul-test-{}", crate::ide_server::random_hex(6).unwrap());
        let path = format!(r"\\.\pipe\{leaf}");
        let sink = Sink::start_with_cap(&leaf, &user, PKG, cap).unwrap();
        let mut held = Vec::new();
        let mut skipped = 0;
        for _ in 0..cap + 30 {
            // a refilled pool slot can lag (pipe busy) while the acceptor thread is starved on a loaded PC: retry
            // until a generous deadline, not a fixed few hundred ms (a skipped open meant no refusal was ever seen)
            let until = Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(f) = open_rw(&path) {
                    held.push(f);
                    break;
                }
                if Instant::now() >= until {
                    skipped += 1;
                    break;
                }
                std::thread::sleep(Duration::from_millis(4));
            }
            assert!(sink.active() <= cap, "the count went over the cap");
        }
        assert_eq!(skipped, 0, "every client open succeeded (a refused one is still opened, then hung up)");
        // a client's open succeeds as soon as a pool instance listens, before the acceptor thread has counted or
        // refused it: wait for that thread (it can lag under load) instead of reading the counters at once
        let until = Instant::now() + Duration::from_secs(10);
        while (sink.active() < cap || sink.sh.refused.load(Ordering::Relaxed) < 1) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(sink.active(), cap);
        assert!(sink.sh.refused.load(Ordering::Relaxed) >= 1, "extra connections were refused");
        assert!(sink.sh.cap_noted.load(Ordering::Relaxed));
        // after the clients close, the slots are free again and a new client works
        drop(held);
        let until = Instant::now() + Duration::from_secs(3);
        while sink.active() > 0 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(sink.active(), 0);
        let mut f = open_rw(&path).unwrap();
        let mut buf = [0u8; 8];
        f.write_all(b"x").unwrap();
        assert_eq!(f.read(&mut buf).unwrap(), 0);
        assert!(sink.active() <= cap);
        drop(f);
        sink.stop();
    }

    #[test]
    fn sink_stop_closes_open_connections_and_instances() {
        let (sink, path) = test_sink();
        let mut f = open_rw(&path).unwrap();
        f.write_all(b"hi").unwrap();
        sink.stop();
        assert_eq!(sink.active(), 0);
        assert!(open_rw(&path).is_err());
        // the held client end sees a broken pipe (or end of file) instead of hanging
        let mut buf = [0u8; 8];
        let _ = f.read(&mut buf);
    }

    /// The map object end to end on the host: a suspended `cmd` gets the map, `echo x>nul` goes to the sink.
    #[test]
    fn map_redirects_nul_of_a_process_it_was_set_on() {
        use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessW, GetExitCodeProcess, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW};
        let user = crate::acl::current_user_sid().unwrap().to_string_sid().unwrap();
        let map = NulMap::create(&user, PKG).unwrap();
        let exe = wide(r"C:\Windows\System32\cmd.exe");
        let mut cl = wide(r#""C:\Windows\System32\cmd.exe" /d /c "echo hello>nul & type nul & exit 7""#);
        let si: STARTUPINFOW = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..unsafe { std::mem::zeroed() } };
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { CreateProcessW(exe.as_ptr(), cl.as_mut_ptr(), null(), null(), 0, CREATE_SUSPENDED | CREATE_NO_WINDOW, null(), null(), &si, &mut pi) };
        assert_ne!(ok, 0);
        assert_eq!(map.apply(pi.hProcess), 0);
        unsafe { ResumeThread(pi.hThread) };
        unsafe { WaitForSingleObject(pi.hProcess, 20_000) };
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(pi.hProcess, &raw mut code) };
        unsafe {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        assert_eq!(code, 7);
        assert!(map.sink().connections() >= 1, "the sink saw the process's NUL opens");
        // the drain thread may still be reading when cmd has exited
        let until = Instant::now() + Duration::from_secs(5);
        while map.sink().drained() < 5 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(map.sink().drained() >= 5, "`hello` went to the sink");
        let handles = map.raw_handles();
        assert!(handles.len() >= 2);
        map.close();
        assert_ne!(map.apply(null_mut()), 0, "a closed map applies nothing");
        let s = map.stats();
        assert_eq!(s.applied, 1);
    }
}
