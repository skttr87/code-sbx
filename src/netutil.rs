//! Shared helpers of the host bridge, the tunnel proxy and the in-sandbox relay (M009 Step 3):
//! a secret-free log, strict HTTP head parsing, an exclusive loopback listener and the byte pumps.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawSocket, IntoRawHandle, RawSocket};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, INVALID_SOCKET, IPPROTO_TCP, SO_EXCLUSIVEADDRUSE, SOCK_STREAM, SOCKADDR, SOCKADDR_IN,
    SOL_SOCKET, WSADATA, WSAGetLastError, WSAStartup, bind, closesocket, listen, setsockopt, socket,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FlushFileBuffers, ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, ResetEvent, WaitForSingleObject};

pub const MAX_HEAD: usize = 32 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const LOG_KEEP: usize = 2000;

/// Log of method, scheme+host+port+path and the decision. Never gets tokens, cookies, queries or bodies
/// (callers pass only those parts). Lines go to an optional file and to a bounded in-memory tail.
pub struct NetLog {
    file: Mutex<LogFile>,
    recent: Mutex<VecDeque<String>>,
    /// diagnose mode: every line is also written to this log (a copy in the diagnose folder)
    tee: Mutex<Option<Arc<NetLog>>>,
    /// URLs in the lines teed away are cut to scheme, host and port (diagnose copy of ide-net.log)
    tee_reduce: std::sync::atomic::AtomicBool,
}

/// Default size cap of a log file (tests and small logs): above it the file is rolled once to `<name>.1`.
pub const NET_LOG_CAP: u64 = 256 * 1024;
/// `data\security.log`: 8 MiB, then one roll to `.1` (at most 16 MiB in total).
pub const SECURITY_LOG_CAP: u64 = 8 * 1024 * 1024;
/// `data\ide-net.log`: 2 MiB, then one roll to `.1` (at each launch the previous file is kept as .1).
pub const IDE_NET_LOG_CAP: u64 = 2 * 1024 * 1024;

/// The log file lives in `data\` (host-only), so plain writes are fine; only its size is capped.
struct LogFile {
    path: Option<std::path::PathBuf>,
    file: Option<File>,
    size: u64,
    cap: u64,
}

/// Start of a session log: the file of the previous launch becomes `<name>.1` and the older `.1` becomes `.2`
/// (two previous launches are kept, so a quick relaunch does not destroy the log of the launch before; the
/// total stays within three times the size cap), and the log starts empty. When a rename fails the old file
/// is removed instead (the log never grows past the cap).
pub fn rotate_session_log(path: &Path) {
    let suffixed = |n: u32| {
        let mut s = path.to_path_buf().into_os_string();
        s.push(format!(".{n}"));
        std::path::PathBuf::from(s)
    };
    let (one, two) = (suffixed(1), suffixed(2));
    if std::fs::symlink_metadata(path).is_err() {
        return;
    }
    if std::fs::symlink_metadata(&one).is_ok() {
        let _ = std::fs::remove_file(&two);
        if std::fs::rename(&one, &two).is_err() {
            let _ = std::fs::remove_file(&one);
        }
    }
    let _ = std::fs::remove_file(&one);
    if std::fs::rename(path, &one).is_err() {
        let _ = std::fs::remove_file(path);
    }
}
/// `YYYY-MM-DD HH:MM:SS.mmm +HH:MM`: the local time with its UTC offset (DST included, as the OS applies it).
pub fn local_stamp() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};
    let (mut utc, mut loc): (SYSTEMTIME, SYSTEMTIME) = unsafe { std::mem::zeroed() };
    unsafe {
        GetSystemTime(&mut utc);
        GetLocalTime(&mut loc);
    }
    let t = |s: &SYSTEMTIME| (s.wYear, s.wMonth, s.wDay, s.wHour, s.wMinute, s.wSecond, s.wMilliseconds);
    let (l, u) = (t(&loc), t(&utc));
    format_stamp(l, offset_minutes(l, u))
}

type Civil = (u16, u16, u16, u16, u16, u16, u16);

fn civil_millis(t: Civil) -> i64 {
    let (y, m, d, h, mi, s, ms) = (i64::from(t.0), i64::from(t.1), i64::from(t.2), i64::from(t.3), i64::from(t.4), i64::from(t.5), i64::from(t.6));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    ((days * 86_400 + h * 3600 + mi * 60 + s) * 1000) + ms
}

/// The offset of local from UTC in minutes: the two clocks were read back to back, so the difference is
/// rounded to the nearest minute (real offsets are whole minutes).
fn offset_minutes(local: Civil, utc: Civil) -> i32 {
    let diff = civil_millis(local) - civil_millis(utc);
    (diff as f64 / 60_000.0).round() as i32
}

fn format_stamp(t: Civil, offset_min: i32) -> String {
    let sign = if offset_min < 0 { '-' } else { '+' };
    let a = offset_min.abs();
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} {sign}{:02}:{:02}", t.0, t.1, t.2, t.3, t.4, t.5, t.6, a / 60, a % 60)
}

impl LogFile {
    fn open(path: &Path) -> Option<File> {
        OpenOptions::new().create(true).append(true).open(path).ok()
    }

    fn write_line(&mut self, line: &str) {
        let Some(path) = self.path.clone() else { return };
        if self.size > self.cap {
            self.file = None;
            let mut old = path.clone().into_os_string();
            old.push(".1");
            self.size = 0;
            self.file = match std::fs::rename(&path, std::path::PathBuf::from(old)) {
                Ok(()) => Self::open(&path),
                // L1: the roll failed (antivirus, an open `.1`): start the file again in place so the cap holds
                Err(e) => {
                    let mut f = OpenOptions::new().create(true).write(true).truncate(true).open(&path).ok();
                    if let Some(f) = f.as_mut() {
                        let first = format!("{} log truncated after a failed roll ({e})", local_stamp());
                        let first: String = first.chars().filter(|c| !c.is_control()).take(400).collect();
                        if writeln!(f, "{first}").is_ok() {
                            self.size = first.len() as u64 + 1;
                        }
                    }
                    f
                }
            };
        }
        if let Some(f) = self.file.as_mut() {
            if writeln!(f, "{line}").is_ok() {
                self.size += line.len() as u64 + 1; // writeln! adds "\n" only
            }
        }
    }
}

impl NetLog {
    pub fn new(path: Option<&Path>) -> Arc<Self> {
        Self::with_cap(path, NET_LOG_CAP)
    }

    /// A log whose file is rolled once to `<name>.1` when it grows beyond `cap` bytes.
    pub fn with_cap(path: Option<&Path>, cap: u64) -> Arc<Self> {
        let file = path.map(|p| {
            if let Some(d) = p.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            let f = LogFile::open(p);
            let size = std::fs::metadata(p).map_or(0, |m| m.len());
            LogFile { path: Some(p.to_path_buf()), file: f, size, cap }
        });
        let file = file.unwrap_or(LogFile { path: None, file: None, size: 0, cap });
        Arc::new(Self { file: Mutex::new(file), recent: Mutex::new(VecDeque::new()), tee: Mutex::new(None), tee_reduce: Default::default() })
    }

    /// From now on the lines also go to the file `path` (rolled once beyond `cap` bytes); the lines kept in memory
    /// so far are written first. For a log that was created before its folder was ready (M016: the launch builds
    /// the IDE network log before the session start).
    pub fn attach_file(&self, path: &Path, cap: u64) {
        if let Some(d) = path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let f = LogFile::open(path);
        let size = std::fs::metadata(path).map_or(0, |m| m.len());
        let earlier: Vec<String> = self.recent.lock().map(|r| r.iter().cloned().collect()).unwrap_or_default();
        if let Ok(mut g) = self.file.lock() {
            *g = LogFile { path: Some(path.to_path_buf()), file: f, size, cap };
            for l in &earlier {
                g.write_line(l);
            }
        }
    }

    /// From now on every line is also written to `other` (diagnose mode; `other` must not tee back).
    pub fn set_tee(&self, other: Option<Arc<NetLog>>) {
        if let Ok(mut t) = self.tee.lock() {
            *t = other;
        }
    }

    /// Like [`Self::set_tee`], but request paths and queries of URLs are dropped in the copy (host only).
    pub fn set_tee_urls_reduced(&self, other: Option<Arc<NetLog>>) {
        self.tee_reduce.store(true, std::sync::atomic::Ordering::SeqCst);
        self.set_tee(other);
    }

    pub fn log(&self, line: &str) {
        let clean: String = line.chars().filter(|c| !c.is_control()).take(400).collect();
        if let Ok(mut g) = self.file.lock() {
            g.write_line(&clean);
        }
        if let Ok(mut r) = self.recent.lock() {
            if r.len() >= LOG_KEEP {
                r.pop_front();
            }
            r.push_back(clean.clone());
        }
        let tee = self.tee.lock().ok().and_then(|t| t.clone());
        if let Some(t) = tee {
            if self.tee_reduce.load(std::sync::atomic::Ordering::SeqCst) {
                t.log(&crate::report::reduce_urls(&clean));
            } else {
                t.log(&clean);
            }
        }
    }

    pub fn recent(&self) -> Vec<String> {
        self.recent.lock().map(|r| r.iter().cloned().collect()).unwrap_or_default()
    }
}

/// Constant-time equality: walks max(len) bytes with no early exit.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let n = a.len().max(b.len());
    let mut diff = (a.len() ^ b.len()) as u32;
    for i in 0..n {
        diff |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as u32;
    }
    std::hint::black_box(diff) == 0
}

pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && s.is_char_boundary(i + 1) && s.is_char_boundary(i + 3) {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ------------------------------------------------------------------ HTTP head

pub struct Header {
    /// lower-case name
    pub name: String,
    pub value: String,
    pub raw: String,
}

pub struct Head {
    pub method: String,
    pub target: String,
    pub first_line: String,
    pub headers: Vec<Header>,
}

fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// Strict request head: CRLF only, no control bytes, `METHOD target HTTP/1.x`, token header names.
pub fn parse_head(head: &[u8]) -> Result<Head, &'static str> {
    let text = std::str::from_utf8(head).map_err(|_| "not utf-8")?;
    let body = text.strip_suffix("\r\n\r\n").ok_or("no end of head")?;
    let mut lines = body.split("\r\n");
    let first = lines.next().ok_or("empty")?;
    if first.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return Err("control byte in request line");
    }
    let parts: Vec<&str> = first.split(' ').collect();
    if parts.len() != 3 {
        return Err("request line form");
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.is_empty() || method.len() > 20 || !method.bytes().all(is_tchar) {
        return Err("method");
    }
    if target.is_empty() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err("target or version");
    }
    let mut headers = Vec::new();
    for l in lines {
        if l.bytes().any(|c| (c < 0x20 && c != b'\t') || c == 0x7f) {
            return Err("control byte in header");
        }
        let (name, value) = l.split_once(':').ok_or("header without colon")?;
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err("bad header name");
        }
        headers.push(Header { name: name.to_ascii_lowercase(), value: value.trim().to_string(), raw: l.to_string() });
    }
    Ok(Head { method: method.to_string(), target: target.to_string(), first_line: first.to_string(), headers })
}

impl Head {
    pub fn connection_tokens(&self) -> Vec<String> {
        self.headers
            .iter()
            .filter(|h| h.name == "connection")
            .flat_map(|h| h.value.split(',').map(|t| t.trim().to_ascii_lowercase()).collect::<Vec<_>>())
            .collect()
    }

    pub fn is_websocket_upgrade(&self) -> bool {
        self.connection_tokens().iter().any(|t| t == "upgrade")
            && self.headers.iter().any(|h| h.name == "upgrade" && h.value.eq_ignore_ascii_case("websocket"))
    }
}

/// Head (through the blank line) plus the bytes already read after it. One deadline for the head.
pub fn read_head(tcp: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), u16> {
    let end = Instant::now() + HEAD_TIMEOUT;
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos + 4 > MAX_HEAD {
                return Err(431);
            }
            let extra = buf.split_off(pos + 4);
            return Ok((buf, extra));
        }
        if buf.len() > MAX_HEAD {
            return Err(431);
        }
        let left = end.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or(408u16)?;
        let _ = tcp.set_read_timeout(Some(left));
        match tcp.read(&mut tmp) {
            Ok(0) => return Err(400),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return Err(408),
            Err(_) => return Err(400),
        }
    }
}

fn reason(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

/// Short plain-text error, then drain a little so the client reads the answer instead of a reset.
pub fn deny(tcp: &mut TcpStream, code: u16, who: &str) {
    deny_with(tcp, code, who, "");
}

/// [`deny`] with extra header lines (each ending in CRLF), e.g. `Proxy-Authenticate`.
pub fn deny_with(tcp: &mut TcpStream, code: u16, who: &str, extra: &str) {
    let body = format!("code-sbx {who}: {}.", reason(code));
    let resp = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: text/plain\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        reason(code),
        body.len()
    );
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.write_all(resp.as_bytes());
    let _ = tcp.shutdown(Shutdown::Write);
    let _ = tcp.set_read_timeout(Some(Duration::from_millis(200)));
    let end = Instant::now() + Duration::from_secs(1);
    let mut b = [0u8; 8192];
    while Instant::now() < end {
        match tcp.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

/// `path` without query or fragment, printable ASCII only, at most 200 bytes (for logs).
pub fn log_path(target: &str) -> String {
    target.split(['?', '#']).next().unwrap_or("").chars().filter(|c| c.is_ascii_graphic()).take(200).collect()
}

// ------------------------------------------------------------------ listener

/// A loopback listener with SO_EXCLUSIVEADDRUSE. A port in a Windows excluded range or one in use
/// simply fails to bind. Port 0 = chosen by the OS.
pub fn bind_exclusive_loopback(port: u16) -> io::Result<TcpListener> {
    unsafe {
        let mut wsa: WSADATA = std::mem::zeroed();
        let rc = WSAStartup(0x0202, &mut wsa);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let s = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
        if s == INVALID_SOCKET {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        let fail = |s| {
            let e = io::Error::from_raw_os_error(WSAGetLastError());
            closesocket(s);
            Err(e)
        };
        let on: u32 = 1;
        if setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (&raw const on).cast(), 4) != 0 {
            return fail(s);
        }
        let mut sa: SOCKADDR_IN = std::mem::zeroed();
        sa.sin_family = AF_INET;
        sa.sin_port = port.to_be();
        sa.sin_addr.S_un.S_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        if bind(s, (&raw const sa).cast::<SOCKADDR>(), size_of::<SOCKADDR_IN>() as i32) != 0 {
            return fail(s);
        }
        if listen(s, 128) != 0 {
            return fail(s);
        }
        Ok(TcpListener::from_raw_socket(s as RawSocket))
    }
}

/// Accept loop on a loopback listener: one thread per connection (at most 256 at once, only
/// 127.0.0.1 peers). Dropping it stops accepting and closes the listening port.
pub struct Acceptor {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Acceptor {
    pub fn spawn<F>(listener: TcpListener, who: &'static str, handler: F) -> Self
    where
        F: Fn(TcpStream, usize) + Send + Sync + 'static,
    {
        let port = listener.local_addr().map_or(0, |a| a.port());
        let stop = Arc::new(AtomicBool::new(false));
        let (stop2, live, handler) = (stop.clone(), Arc::new(AtomicUsize::new(0)), Arc::new(handler));
        let thread = std::thread::spawn(move || {
            // a persistent accept error (out of handles) must not spin a core: back off 10 ms .. 500 ms,
            // and say so at most once a minute
            let mut backoff = Duration::from_millis(10);
            let mut last_log: Option<Instant> = None;
            for (id, conn) in listener.incoming().enumerate() {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                let mut tcp = match conn {
                    Ok(t) => {
                        backoff = Duration::from_millis(10);
                        t
                    }
                    Err(e) => {
                        if last_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                            last_log = Some(Instant::now());
                            eprintln!("code-sbx {who}: accept failed: {e}");
                        }
                        std::thread::sleep(backoff);
                        backoff = (backoff * 2).min(Duration::from_millis(500));
                        continue;
                    }
                };
                if !matches!(tcp.peer_addr(), Ok(a) if a.ip() == Ipv4Addr::LOCALHOST) {
                    continue;
                }
                if live.load(Ordering::SeqCst) >= 256 {
                    deny(&mut tcp, 503, who);
                    continue;
                }
                live.fetch_add(1, Ordering::SeqCst);
                let (h, n) = (handler.clone(), live.clone());
                // Windows may refuse a thread: answer 503 on a spare handle and undo the counter
                let mut spare = tcp.try_clone().ok();
                let n2 = n.clone();
                let spawned = std::thread::Builder::new().spawn(move || {
                    h(tcp, id);
                    n.fetch_sub(1, Ordering::SeqCst);
                });
                if spawned.is_err() {
                    n2.fetch_sub(1, Ordering::SeqCst);
                    if let Some(s) = spare.as_mut() {
                        deny(s, 503, who);
                    }
                }
            }
        });
        Self { port, stop, thread: Some(thread) }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)), Duration::from_secs(1));
            let _ = t.join();
        }
    }
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        self.stop();
    }
}
// ------------------------------------------------------------------ pipes and pumps

const PUMP_BUF: usize = 128 * 1024;
/// Wake-up interval of a pump that has an idle limit (the only periodic work of a pump).
const PUMP_TICK: Duration = Duration::from_secs(30);

pub enum ReadRes {
    Data(usize),
    Timeout,
    Eof,
}

/// A named-pipe handle opened with FILE_FLAG_OVERLAPPED. Reads and writes block on an event until
/// the I/O completes, so a pump thread sleeps in the kernel instead of polling. One reader thread and
/// one writer thread may use it at the same time (each direction has its own event).
pub struct Pipe {
    h: HANDLE,
    rd_ev: Mutex<usize>,
    wr_ev: Mutex<usize>,
    cancelled: AtomicBool,
}

unsafe impl Send for Pipe {}
unsafe impl Sync for Pipe {}

impl Pipe {
    /// Takes ownership of an overlapped pipe handle (server instance or client).
    ///
    /// # Safety
    /// `h` must be a valid pipe handle opened for overlapped I/O that nothing else owns (it is closed on drop,
    /// and on error).
    pub unsafe fn from_raw(h: HANDLE) -> io::Result<Self> {
        let ev = |_: ()| {
            let e = unsafe { CreateEventW(null(), 1, 0, null()) };
            if e.is_null() { Err(io::Error::last_os_error()) } else { Ok(e as usize) }
        };
        let (r, w) = match (ev(()), ev(())) {
            (Ok(r), Ok(w)) => (r, w),
            (r, w) => {
                for e in [r, w].into_iter().flatten() {
                    unsafe { CloseHandle(e as HANDLE) };
                }
                unsafe { CloseHandle(h) };
                return Err(io::Error::last_os_error());
            }
        };
        Ok(Self { h, rd_ev: Mutex::new(r), wr_ev: Mutex::new(w), cancelled: AtomicBool::new(false) })
    }

    /// Open an existing pipe as an overlapped client; a busy or not-yet-created pipe is retried for 5 s.
    pub fn open(path: &str) -> Result<Self, String> {
        Self::open_access(path, None)
    }

    /// Like [`Pipe::open`] with an exact desired-access mask (the network proxy opens the broker pipe with the
    /// narrow mask its DACL grants the sandbox).
    pub fn open_access(path: &str, access: Option<u32>) -> Result<Self, String> {
        let t0 = Instant::now();
        loop {
            // SQOS identification: the pipe server (a sandbox process) can never impersonate the host
            let mut o = OpenOptions::new();
            o.read(true).write(true).custom_flags(FILE_FLAG_OVERLAPPED);
            if let Some(m) = access {
                o.access_mode(m);
            }
            o.security_qos_flags(windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION);
            match o.open(path) {
                // SAFETY: the handle comes from into_raw_handle (owned, overlapped)
                Ok(f) => return unsafe { Self::from_raw(f.into_raw_handle().cast()) }.map_err(|e| format!("pipe events: {e}")),
                Err(e) => {
                    // 231 = ERROR_PIPE_BUSY, 2 = not found yet
                    let retry = matches!(e.raw_os_error(), Some(231) | Some(2));
                    if !retry || t0.elapsed() > Duration::from_secs(5) {
                        return Err(format!("open pipe os_error={:?}", e.raw_os_error()));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.h
    }

    /// Process id of the pipe server (client handles only).
    pub fn server_pid(&self) -> Option<u32> {
        let mut pid = 0u32;
        (unsafe { GetNamedPipeServerProcessId(self.h, &raw mut pid) } != 0).then_some(pid)
    }

    /// Run one overlapped operation to completion. Err(code) = Win32 error. `Ok(None)` = timed out
    /// (the operation was cancelled and has ended).
    fn run(
        &self,
        ev: &Mutex<usize>,
        timeout: Option<Duration>,
        start: impl FnOnce(*mut OVERLAPPED) -> i32,
    ) -> Result<Option<usize>, u32> {
        let ev = *ev.lock().map_err(|_| 0u32)? as HANDLE;
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev;
        unsafe { ResetEvent(ev) };
        if start(&raw mut ov) == 0 {
            let e = unsafe { GetLastError() };
            if e != ERROR_IO_PENDING {
                return Err(e);
            }
            let ms = timeout.map_or(INFINITE, |d| d.as_millis().min(u128::from(INFINITE - 1)) as u32);
            if unsafe { WaitForSingleObject(ev, ms) } != WAIT_OBJECT_0 {
                // timed out: cancel, then wait until the kernel is done with `ov`
                unsafe { CancelIoEx(self.h, &raw const ov) };
                let mut n = 0u32;
                if unsafe { GetOverlappedResult(self.h, &raw const ov, &raw mut n, 1) } == 0 {
                    let e = unsafe { GetLastError() };
                    return if e == ERROR_OPERATION_ABORTED { Ok(None) } else { Err(e) };
                }
                return Ok(Some(n as usize)); // it finished just before the cancel
            }
        }
        let mut n = 0u32;
        if unsafe { GetOverlappedResult(self.h, &raw const ov, &raw mut n, 0) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        Ok(Some(n as usize))
    }

    /// Wait for a client on a server instance. True when connected.
    pub fn connect(&self) -> bool {
        match self.run(&self.rd_ev, None, |ov| unsafe { ConnectNamedPipe(self.h, ov) }) {
            Ok(_) => true,
            Err(e) => e == ERROR_PIPE_CONNECTED,
        }
    }

    /// Like `connect`, but waits in `slice` steps and returns false as soon as `cancel` was called. A step
    /// that times out is NOT a connection (it is repeated). Other users of `connect` keep their behaviour.
    pub fn connect_cancellable(&self, slice: Duration) -> bool {
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return false;
            }
            match self.run(&self.rd_ev, Some(slice), |ov| unsafe { ConnectNamedPipe(self.h, ov) }) {
                Ok(Some(_)) => return !self.cancelled.load(Ordering::SeqCst),
                Ok(None) => continue,
                Err(e) => return e == ERROR_PIPE_CONNECTED && !self.cancelled.load(Ordering::SeqCst),
            }
        }
    }

    /// Blocks until data arrives, the peer is gone (Eof), `timeout` passes, or `cancel` was called.
    pub fn read(&self, buf: &mut [u8], timeout: Option<Duration>) -> ReadRes {
        if self.cancelled.load(Ordering::SeqCst) {
            return ReadRes::Eof;
        }
        let len = buf.len().min(u32::MAX as usize) as u32;
        let p = buf.as_mut_ptr();
        match self.run(&self.rd_ev, timeout, |ov| unsafe { ReadFile(self.h, p.cast(), len, null_mut(), ov) }) {
            Ok(Some(0)) => ReadRes::Eof,
            Ok(Some(n)) => ReadRes::Data(n),
            Ok(None) => {
                if self.cancelled.load(Ordering::SeqCst) { ReadRes::Eof } else { ReadRes::Timeout }
            }
            Err(_) => ReadRes::Eof, // broken pipe, aborted by cancel, not connected ...
        }
    }

    pub fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            if self.cancelled.load(Ordering::SeqCst) {
                return Err(io::Error::new(ErrorKind::BrokenPipe, "pipe cancelled"));
            }
            let len = buf.len().min(1 << 20) as u32;
            let p = buf.as_ptr();
            match self.run(&self.wr_ev, None, |ov| unsafe { WriteFile(self.h, p.cast(), len, null_mut(), ov) }) {
                Ok(Some(0)) | Ok(None) => return Err(io::Error::new(ErrorKind::WriteZero, "pipe write 0")),
                Ok(Some(n)) => buf = &buf[n..],
                Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
        Ok(())
    }

    /// Wake a blocked `read` (it then returns Eof) and make later reads and writes fail.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        unsafe { CancelIoEx(self.h, null()) };
    }

    /// Wait until the peer has read everything written (server side, before closing an instance).
    pub fn flush(&self) {
        unsafe { FlushFileBuffers(self.h) };
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        for e in [&self.rd_ev, &self.wr_ev] {
            if let Ok(g) = e.lock() {
                unsafe { CloseHandle(*g as HANDLE) };
            }
        }
        unsafe { CloseHandle(self.h) };
    }
}

/// True when the TCP peer has closed (used while waiting for a slow answer).
pub fn client_gone(tcp: &TcpStream) -> bool {
    if tcp.set_nonblocking(true).is_err() {
        return true;
    }
    let mut b = [0u8; 1];
    let gone = match tcp.peek(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => e.kind() != ErrorKind::WouldBlock,
    };
    let _ = tcp.set_nonblocking(false);
    gone
}

/// Copy both ways between a TCP stream and a pipe until either side ends or `idle` passes without
/// traffic. One thread per direction, each blocked in the kernel until data arrives (no polling; with
/// an idle limit each wakes every 30 s to check it). Returns (why, bytes tcp->pipe, bytes pipe->tcp).
pub fn pump_tcp_pipe(tcp: &TcpStream, pipe: &Pipe, idle: Option<Duration>) -> (String, u64, u64) {
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(idle.map(|_| PUMP_TICK));
    let t0 = Instant::now();
    let last = AtomicU64::new(0);
    let touch = || last.store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
    let expired = || {
        idle.is_some_and(|d| t0.elapsed().as_millis() as u64 - last.load(Ordering::Relaxed) > d.as_millis() as u64)
    };
    let why: Mutex<Option<String>> = Mutex::new(None);
    let set_why = |w: String| {
        if let Ok(mut g) = why.lock() {
            g.get_or_insert(w);
        }
    };
    let b_done = AtomicBool::new(false);
    let (up, down) = std::thread::scope(|s| {
        // pipe -> tcp
        let b = s.spawn(|| {
            let mut buf = vec![0u8; PUMP_BUF];
            let mut down = 0u64;
            let w = loop {
                match pipe.read(&mut buf, idle.map(|_| PUMP_TICK)) {
                    ReadRes::Data(n) => {
                        touch();
                        if let Err(e) = (&*tcp).write_all(&buf[..n]) {
                            break format!("tcp write {e}");
                        }
                        down += n as u64;
                    }
                    ReadRes::Timeout => {
                        if expired() {
                            break "idle".to_string();
                        }
                    }
                    ReadRes::Eof => break "pipe eof".to_string(),
                }
            };
            set_why(w);
            let _ = tcp.shutdown(Shutdown::Both);
            b_done.store(true, Ordering::SeqCst);
            down
        });
        // tcp -> pipe (this thread)
        let mut buf = vec![0u8; PUMP_BUF];
        let mut up = 0u64;
        let w = loop {
            match (&*tcp).read(&mut buf) {
                Ok(0) => break "tcp eof".to_string(),
                Ok(n) => {
                    touch();
                    if let Err(e) = pipe.write_all(&buf[..n]) {
                        break format!("pipe write {e}");
                    }
                    up += n as u64;
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if expired() {
                        break "idle".to_string();
                    }
                }
                Err(e) => break format!("tcp read {e}"),
            }
        };
        set_why(w);
        // end the other direction: repeat the wake-ups until it has really stopped (a cancel that
        // arrives before the reader has issued its read is simply repeated)
        while !b_done.load(Ordering::SeqCst) {
            pipe.cancel();
            let _ = tcp.shutdown(Shutdown::Both);
            std::thread::sleep(Duration::from_millis(2));
        }
        (up, b.join().unwrap_or(0))
    });
    let _ = tcp.shutdown(Shutdown::Both);
    let why = why.lock().ok().and_then(|g| g.clone()).unwrap_or_default();
    (why, up, down)
}

/// Copy both ways between two TCP streams until both directions ended. Returns bytes a->b, b->a.
/// With `idle`, both connections are closed once no byte moved in either direction for that long (L2: idle
/// direct connections would otherwise fill the connection cap). Returns (why, bytes a->b, bytes b->a).
pub fn pump_tcp_tcp(a: TcpStream, b: TcpStream, idle: Option<Duration>) -> (String, u64, u64) {
    let tick = idle.map(|d| d.min(PUMP_TICK));
    for s in [&a, &b] {
        let _ = s.set_nonblocking(false);
        let _ = s.set_read_timeout(tick);
    }
    let t0 = Instant::now();
    let last = AtomicU64::new(0);
    let idled = AtomicBool::new(false);
    // one direction: copy until EOF or error (then half-close the writer), or until the shared idle time ran out
    // (then close both connections so the other direction ends too)
    let copy = |mut from: &TcpStream, mut to: &TcpStream| -> (Option<String>, u64) {
        let mut buf = vec![0u8; PUMP_BUF];
        let mut n_total = 0u64;
        let why = loop {
            match from.read(&mut buf) {
                Ok(0) => break None,
                Ok(n) => {
                    last.store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
                    if to.write_all(&buf[..n]).is_err() {
                        break None;
                    }
                    n_total += n as u64;
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if idled.load(Ordering::Relaxed) {
                        break Some("idle".to_string());
                    }
                    let quiet = (t0.elapsed().as_millis() as u64).saturating_sub(last.load(Ordering::Relaxed));
                    if idle.is_some_and(|d| quiet > d.as_millis() as u64) {
                        idled.store(true, Ordering::Relaxed);
                        let _ = from.shutdown(Shutdown::Both);
                        let _ = to.shutdown(Shutdown::Both);
                        break Some("idle".to_string());
                    }
                }
                Err(_) => break None,
            }
        };
        let _ = to.shutdown(Shutdown::Write);
        (why, n_total)
    };
    let ((w1, up), (w2, down)) = std::thread::scope(|s| {
        let h = s.spawn(|| copy(&a, &b));
        let d = copy(&b, &a);
        (h.join().unwrap_or((None, 0)), d)
    });
    (w1.or(w2).unwrap_or_else(|| "closed".to_string()), up, down)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_parser_is_strict() {
        let h = parse_head(b"GET /a?x=1 HTTP/1.1\r\nHost: h\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\r\n")
            .unwrap();
        assert_eq!(h.method, "GET");
        assert_eq!(h.target, "/a?x=1");
        assert!(h.is_websocket_upgrade());
        assert!(parse_head(b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n").is_err());
        assert!(parse_head(b"GET / HTTP/1.1\nHost: h\n\n").is_err());
        assert!(parse_head(b"GET /\x00 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_head(b"GET / HTTP/2\r\n\r\n").is_err());
    }

    #[test]
    fn pct_and_ct_eq() {
        assert_eq!(pct_decode("a%41b%4"), "aAb%4");
        assert_eq!(pct_decode("%41"), "A");
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn log_path_drops_query_and_control() {
        assert_eq!(log_path("/p/q?tkn=secret#x"), "/p/q");
    }

    #[test]
    fn the_log_file_is_capped_and_rolled_once() {
        let d = crate::env_host_tests::project_tmp("m009-netlog-cap");
        let _ = std::fs::remove_dir_all(&d);
        let p = d.join("ide-net.log");
        let log = NetLog::new(Some(&p));
        let line = "x".repeat(300);
        for _ in 0..4000 {
            log.log(&line);
        }
        let size = std::fs::metadata(&p).unwrap().len();
        assert!(size <= NET_LOG_CAP + 1000, "{size}");
        let old = d.join("ide-net.log.1");
        assert!(old.is_file(), "rolled once");
        assert!(std::fs::metadata(&old).unwrap().len() <= NET_LOG_CAP + 1000);
        assert!(!d.join("ide-net.log.2").exists());
        // the in-memory tail still holds the newest lines
        assert_eq!(log.recent().last().map(String::len), Some(300));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn exclusive_bind_refuses_a_second_listener_on_the_same_port() {
        // The refusal while the first listener is open is asserted in every round and never retried. Only
        // the "free again after drop" half can lose a race: parallel tests also bind port 0 and the OS may
        // hand the just-freed port to one of them, so that half retries with a fresh port (a real bug
        // would fail every round).
        let mut freed = false;
        for _ in 0..20 {
            let a = bind_exclusive_loopback(0).unwrap();
            let port = a.local_addr().unwrap().port();
            assert!(bind_exclusive_loopback(port).is_err(), "port {port} must be refused while held");
            drop(a);
            if bind_exclusive_loopback(port).is_ok() {
                freed = true;
                break;
            }
        }
        assert!(freed, "a dropped listener's port could never be bound again in 20 rounds");
    }

    #[test]
    fn the_session_log_keeps_two_previous_generations() {
        let d = std::env::current_dir().unwrap().join(".tmp").join(format!("rotate-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("ide-net.log");
        let old = d.join("ide-net.log.1");
        rotate_session_log(&p); // nothing there: nothing happens
        assert!(!p.exists() && !old.exists());
        std::fs::write(&p, "launch 1\n").unwrap();
        rotate_session_log(&p);
        assert!(!p.exists());
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "launch 1\n");
        std::fs::write(&p, "launch 2\n").unwrap();
        rotate_session_log(&p);
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "launch 2\n");
        assert_eq!(std::fs::read_to_string(d.join("ide-net.log.2")).unwrap(), "launch 1\n");
        std::fs::write(&p, "launch 3\n").unwrap();
        rotate_session_log(&p);
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "launch 3\n");
        assert_eq!(std::fs::read_to_string(d.join("ide-net.log.2")).unwrap(), "launch 2\n", "only two generations");
        assert!(!p.exists() && !d.join("ide-net.log.3").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn local_stamp_has_a_fixed_shape_and_matches_utc() {
        let s = local_stamp();
        let b = s.as_bytes();
        assert_eq!(s.len(), 30, "{s}");
        assert!(b[4] == b'-' && b[7] == b'-' && b[10] == b' ' && b[13] == b':' && b[16] == b':' && b[19] == b'.' && b[23] == b' ' && b[27] == b':', "{s}");
        assert!(b[24] == b'+' || b[24] == b'-', "{s}");
        assert!(!s.ends_with('Z') && !s.contains('T'), "{s}");
        // local - offset is the UTC clock (within a few seconds)
        let num = |r: std::ops::Range<usize>| s[r].parse::<u16>().unwrap();
        let off = i64::from(num(25..27)) * 60 + i64::from(num(28..30));
        let off = if b[23 + 1] == b'-' { -off } else { off };
        let local = civil_millis((num(0..4), num(5..7), num(8..10), num(11..13), num(14..16), num(17..19), num(20..23)));
        let utc_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        assert!((local - off * 60_000 - utc_ms).abs() < 5_000, "{s}");
    }

    #[test]
    fn stamp_format_and_offset_rules() {
        let t = (2026, 12, 8, 4, 49, 43, 123);
        assert_eq!(format_stamp(t, 420), "2026-12-08 04:49:43.123 +07:00");
        assert_eq!(format_stamp(t, 0), "2026-12-08 04:49:43.123 +00:00");
        assert_eq!(format_stamp(t, -210), "2026-12-08 04:49:43.123 -03:30");
        assert_eq!(format_stamp((2026, 1, 2, 3, 4, 5, 6), 345), "2026-01-02 03:04:05.006 +05:45");
        // offset from two clock readings (a few ms apart is rounded away), across midnight, month, year and DST
        assert_eq!(offset_minutes((2026, 12, 8, 4, 49, 43, 123), (2026, 12, 7, 21, 49, 43, 120)), 420);
        assert_eq!(offset_minutes((2027, 1, 1, 0, 30, 0, 5), (2026, 12, 31, 19, 30, 0, 2)), 300);
        assert_eq!(offset_minutes((2026, 3, 1, 0, 0, 0, 0), (2026, 2, 28, 23, 59, 59, 999)), 0);
        assert_eq!(offset_minutes((2026, 7, 1, 10, 0, 0, 0), (2026, 7, 1, 8, 0, 0, 1)), 120); // summer time
        assert_eq!(offset_minutes((2026, 1, 1, 9, 0, 0, 0), (2026, 1, 1, 8, 0, 0, 1)), 60); // winter time
        assert_eq!(offset_minutes((2026, 6, 1, 8, 30, 0, 0), (2026, 6, 1, 12, 0, 0, 1)), -210);
    }

    #[test]
    fn each_log_has_its_own_cap_and_rolls_once() {
        assert_eq!(SECURITY_LOG_CAP, 8 * 1024 * 1024);
        assert_eq!(IDE_NET_LOG_CAP, 2 * 1024 * 1024);
        assert_ne!(SECURITY_LOG_CAP, IDE_NET_LOG_CAP);
        let d = crate::env_host_tests::project_tmp("m010-netlog-caps");
        let _ = std::fs::remove_dir_all(&d);
        // a small cap exercises the same roll logic as the real ones: roll once, newest lines kept
        for (name, cap) in [("security.log", 64 * 1024u64), ("ide-net.log", 16 * 1024)] {
            let p = d.join(name);
            let log = NetLog::with_cap(Some(&p), cap);
            let line = "y".repeat(100);
            let n = (cap as usize / 102) * 3;
            for _ in 0..n {
                log.log(&line);
            }
            let size = std::fs::metadata(&p).unwrap().len();
            assert!(size <= cap + 200, "{name}: {size}");
            let old = d.join(format!("{name}.1"));
            assert!(old.is_file() && std::fs::metadata(&old).unwrap().len() <= cap + 200, "{name} rolled once");
            assert!(!d.join(format!("{name}.2")).exists());
        }
        // not rolled below the cap
        let p = d.join("small.log");
        let log = NetLog::with_cap(Some(&p), 8 * 1024 * 1024);
        for _ in 0..1000 {
            log.log(&"z".repeat(100));
        }
        assert!(!d.join("small.log.1").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Two connected loopback sockets (client, accepted server side).
    fn tcp_pair() -> (TcpStream, TcpStream) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        (c, s)
    }

    #[test]
    fn direct_pumps_copy_both_ways_and_end_when_idle() {
        // (client) x <-> pump(a, b) <-> y (upstream)
        let (mut x, a) = tcp_pair();
        let (b, mut y) = tcp_pair();
        let t0 = Instant::now();
        let pump = std::thread::spawn(move || pump_tcp_tcp(a, b, Some(Duration::from_millis(400))));
        x.write_all(b"hello").unwrap();
        let mut buf = [0u8; 5];
        y.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        y.write_all(b"world!").unwrap();
        let mut buf = [0u8; 6];
        x.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"world!");
        // nothing more: both sides are closed after the idle time
        let (why, up, down) = pump.join().unwrap();
        assert_eq!((why.as_str(), up, down), ("idle", 5, 6));
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        x.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(x.read(&mut buf).unwrap_or(0), 0, "the client sees the connection end");

        // without idle: ends when both sides closed, half-close passed on
        let (x, a) = tcp_pair();
        let (b, mut y) = tcp_pair();
        let pump = std::thread::spawn(move || pump_tcp_tcp(a, b, None));
        drop(x);
        let mut rest = Vec::new();
        y.read_to_end(&mut rest).unwrap();
        drop(y);
        let (why, up, down) = pump.join().unwrap();
        assert_eq!((why.as_str(), up, down), ("closed", 0, 0));
    }

    #[test]
    fn a_failed_roll_truncates_the_log_in_place() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = crate::env_host_tests::project_tmp(&format!("m011-netlog-roll-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("security.log");
        let old = d.join("security.log.1");
        std::fs::write(&old, "previous roll").unwrap();
        // `.1` held open without FILE_SHARE_DELETE (like antivirus or a viewer): the roll's rename cannot replace it
        let _held = std::fs::OpenOptions::new().read(true).share_mode(1).open(&old).unwrap();
        let cap = 16 * 1024u64;
        let log = NetLog::with_cap(Some(&p), cap);
        let line = "w".repeat(100);
        for _ in 0..(cap as usize / 101) * 5 {
            log.log(&line);
        }
        let size = std::fs::metadata(&p).unwrap().len();
        assert!(size <= cap + 200, "the cap holds although the roll failed: {size}");
        assert!(size > 0, "the log keeps working after the failed roll");
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.lines().next().unwrap().contains("log truncated after a failed roll ("), "{}", &text[..200]);
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "previous roll", "the held `.1` is untouched");
        drop(_held);
        drop(log);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// Pipe pump performance and idle cost (M009 Step 4): a test pipe server behind the real bridge.
#[cfg(test)]
mod perf_tests {
    use super::*;
    use crate::bridge::Bridge;
    use crate::env_host_tests::project_tmp;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";
    const MB: usize = 1 << 20;

    fn pat(i: u64) -> u8 {
        (i.wrapping_mul(7) ^ (i >> 16)) as u8
    }

    fn fill(buf: &mut [u8], off: u64) {
        for (k, b) in buf.iter_mut().enumerate() {
            *b = pat(off + k as u64);
        }
    }

    /// Sampled check (every 1021st byte) so the timing stays about the transport.
    fn check(buf: &[u8], off: u64) -> bool {
        (0..buf.len()).step_by(1021).all(|k| buf[k] == pat(off + k as u64))
    }

    fn new_instance(path: &str, first: bool) -> Option<Pipe> {
        let w = crate::to_wide(path);
        let mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { 0x0008_0000 } else { 0 };
        let h = unsafe {
            CreateNamedPipeW(
                w.as_ptr(),
                mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                1 << 20,
                1 << 20,
                0,
                null(),
            )
        };
        if h as isize == -1 { None } else { unsafe { Pipe::from_raw(h) }.ok() }
    }

    fn read_head(p: &Pipe) -> Option<(String, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut tmp = vec![0u8; 8192];
        loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let extra = buf.split_off(i + 4);
                return Some((String::from_utf8_lossy(&buf).into_owned(), extra));
            }
            match p.read(&mut tmp, Some(Duration::from_secs(20))) {
                ReadRes::Data(n) => buf.extend_from_slice(&tmp[..n]),
                _ => return None,
            }
        }
    }

    fn serve(p: Pipe) {
        let Some((head, extra)) = read_head(&p) else { return };
        let first = head.lines().next().unwrap_or("").to_string();
        if head.to_ascii_lowercase().contains("upgrade: websocket") {
            let _ = p.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
            let mut buf = vec![0u8; 64 * 1024];
            let _ = p.write_all(&extra);
            while let ReadRes::Data(n) = p.read(&mut buf, None) {
                if p.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        } else if first.starts_with("POST") {
            let want: u64 = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse().ok()))
                .unwrap_or(0);
            let (mut got, mut ok) = (extra.len() as u64, check(&extra, 0));
            let mut buf = vec![0u8; 128 * 1024];
            while got < want {
                match p.read(&mut buf, Some(Duration::from_secs(30))) {
                    ReadRes::Data(n) => {
                        ok &= check(&buf[..n], got);
                        got += n as u64;
                    }
                    _ => break,
                }
            }
            let body = format!("received {got} ok={ok}");
            let _ = p.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            p.flush();
        } else {
            let n: u64 = first.split("&n=").nth(1).and_then(|r| r.split(' ').next()).and_then(|v| v.parse().ok()).unwrap_or(0);
            let _ = p.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n").as_bytes());
            let mut buf = vec![0u8; 256 * 1024];
            let mut off = 0u64;
            while off < n {
                let len = ((n - off) as usize).min(buf.len());
                fill(&mut buf[..len], off);
                if p.write_all(&buf[..len]).is_err() {
                    return;
                }
                off += len as u64;
            }
            p.flush();
        }
    }

    struct TestServer {
        path: String,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl TestServer {
        fn start() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let path = format!(r"\\.\pipe\codesbx-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
            let mut cur = new_instance(&path, true).expect("create the test pipe");
            let stop = Arc::new(AtomicBool::new(false));
            let (stop2, path2) = (stop.clone(), path.clone());
            let thread = std::thread::spawn(move || loop {
                let connected = cur.connect();
                let next = new_instance(&path2, false);
                let done = match next {
                    Some(n) => std::mem::replace(&mut cur, n),
                    None => return,
                };
                if stop2.load(Ordering::SeqCst) {
                    return;
                }
                if connected {
                    std::thread::spawn(move || serve(done));
                }
            });
            Self { path, stop, thread: Some(thread) }
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = Pipe::open(&self.path); // wakes the accept loop
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    fn cpu_ms() -> u64 {
        let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut e, mut k, mut u) = (z, z, z, z);
        unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) };
        let t = |f: FILETIME| ((u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime)) / 10_000;
        t(k) + t(u)
    }

    fn bridge(tag: &str, srv: &TestServer) -> (Bridge, PathBuf) {
        let d = project_tmp(tag);
        let _ = std::fs::remove_dir_all(&d);
        let b = Bridge::start(&d, srv.path.clone(), TOKEN.into(), NetLog::new(None), None).expect("bridge");
        (b, d)
    }

    use std::path::PathBuf;

    #[test]
    #[ignore = "host: bridge perf"]
    fn host_100_mb_through_the_bridge_both_ways_in_a_few_seconds() {
        let srv = TestServer::start();
        let (b, dir) = bridge("m009-perf-bulk", &srv);
        let port = b.port();
        let total = 100 * MB as u64;

        // download: the pipe server sends 100 MB
        let t0 = Instant::now();
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(format!("GET /down?tkn={TOKEN}&n={total} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; 256 * 1024];
        let (mut body, mut ok, mut seen_head) = (0u64, true, false);
        loop {
            let n = s.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            if !seen_head {
                got.extend_from_slice(&buf[..n]);
                if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    assert!(got.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&got[..i]));
                    let rest = &got[i + 4..];
                    ok &= check(rest, 0);
                    body += rest.len() as u64;
                    seen_head = true;
                }
            } else {
                ok &= check(&buf[..n], body);
                body += n as u64;
            }
        }
        let down = t0.elapsed();
        assert_eq!(body, total);
        assert!(ok, "downloaded bytes differ");

        // upload: 100 MB POST into the pipe server
        let t1 = Instant::now();
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(format!("POST /up?tkn={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {total}\r\n\r\n").as_bytes()).unwrap();
        let mut off = 0u64;
        let mut chunk = vec![0u8; 256 * 1024];
        while off < total {
            let len = ((total - off) as usize).min(chunk.len());
            fill(&mut chunk[..len], off);
            s.write_all(&chunk[..len]).unwrap();
            off += len as u64;
        }
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let up = t1.elapsed();
        assert!(resp.contains(&format!("received {total} ok=true")), "{resp}");
        println!("100 MB download {down:?} ({:.0} MB/s), 100 MB upload {up:?} ({:.0} MB/s)", 100.0 / down.as_secs_f64(), 100.0 / up.as_secs_f64());
        assert!(down < Duration::from_secs(15) && up < Duration::from_secs(15), "down {down:?} up {up:?}");
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "host: bridge perf"]
    fn host_idle_bridge_uses_no_cpu_and_echoes_both_ways() {
        let srv = TestServer::start();
        let (b, dir) = bridge("m009-perf-idle", &srv);
        let port = b.port();
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        s.write_all(
            format!("GET /?tkn={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").as_bytes(),
        )
        .unwrap();
        let mut head = Vec::new();
        let mut b1 = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(s.read(&mut b1).unwrap(), 1);
            head.push(b1[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 101"));
        // 16 MB echoed, both directions at once
        let total = 16 * MB as u64;
        let mut w = s.try_clone().unwrap();
        let writer = std::thread::spawn(move || {
            let mut chunk = vec![0u8; 64 * 1024];
            let mut off = 0u64;
            while off < total {
                let len = ((total - off) as usize).min(chunk.len());
                fill(&mut chunk[..len], off);
                w.write_all(&chunk[..len]).unwrap();
                off += len as u64;
            }
        });
        let (mut got, mut ok) = (0u64, true);
        let mut buf = vec![0u8; 64 * 1024];
        while got < total {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0, "echo ended early at {got}");
            ok &= check(&buf[..n], got);
            got += n as u64;
        }
        writer.join().unwrap();
        assert!(ok, "echoed bytes differ");
        // idle for 10 s with the connection open: the process CPU time must stay near zero
        std::thread::sleep(Duration::from_millis(500));
        let c0 = cpu_ms();
        let t0 = Instant::now();
        std::thread::sleep(Duration::from_secs(10));
        let used = cpu_ms() - c0;
        println!("idle {:?}: process CPU time delta {used} ms", t0.elapsed());
        assert!(used < 100, "idle CPU {used} ms in 10 s");
        drop(s);
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }
}