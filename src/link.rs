//! H22 link opener (M009 Step 7).
//!
//! Sandbox side: `tools\link\code-sbx-open.exe` (the `BROWSER` helper) and `tools\link\rundll32.exe` (a
//! bare-name PATH shim) are copies of this exe that dispatch on their own file name (`dispatch_by_exe_name`).
//! They send ONE URL over a pipe to the host and exit 0 (the user is never waited for).
//!
//! Host side: `LinkServer` owns a pipe `\\.\pipe\codesbx-link-<random>` whose DACL admits the sandbox
//! AppContainer SID and the host user (an AppContainer needs both), nothing else, with a narrow mask that
//! cannot create pipe instances (the name is passed in `CODESBX_LINK_PIPE`). For every connection the client process
//! (GetNamedPipeClientProcessId) must be inside the session job, the message is a fixed frame
//! (`CSBXLK01` + u16 LE length + URL, at most 4 KiB, read timeout 3 s), the URL is validated by
//! `window_rules::validate_external_url` (H22) and only then handed to the window, which shows the
//! confirmation dialog. A one-byte answer (`Q` queued, `D` dropped) goes back so the client knows its
//! frame was read; it is NOT the user's answer. The job-PID check, not the DACL, keeps other processes of
//! the same user out.
//!
//! Not caught (cannot be without code injection): `cmd /c start`, `Start-Process`, a direct
//! ShellExecute/`explorer.exe <url>` call, Node's `open` package (it runs `start`/`explorer` itself) and
//! a program that calls `C:\Windows\System32\rundll32.exe` by its full path.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};

use crate::ide_server::random_hex;
use crate::netutil::{NetLog, Pipe, ReadRes};
use crate::to_wide;
use crate::window_rules::{ExternalLink, LinkSource, MAX_EXTERNAL_URL, validate_external_url};

/// Environment variable of the sandbox that holds the pipe NAME (not a path).
pub const LINK_PIPE_ENV: &str = "CODESBX_LINK_PIPE";
pub const PIPE_NAME_PREFIX: &str = "codesbx-link-";
/// Folder below `tools\` (sandbox RX only, never writable by the sandbox).
pub const LINK_TOOLS_DIR: &str = "link";
pub const BROWSER_EXE_NAME: &str = "code-sbx-open.exe";
pub const SHIM_EXE_NAME: &str = "rundll32.exe";

pub const MAGIC: [u8; 8] = *b"CSBXLK01";
pub const HEADER_LEN: usize = MAGIC.len() + 2;
pub const ACK_QUEUED: u8 = b'Q';
pub const ACK_DROPPED: u8 = b'D';
/// A request must be complete within this time of the connection.
pub const READ_TIMEOUT: Duration = Duration::from_secs(3);
/// After a dialog closed, further requests are dropped for this long.
pub const COOLDOWN: Duration = Duration::from_millis(1500);
/// Connections handled at the same time; more are dropped.
pub const MAX_ACTIVE: usize = 8;
const CLIENT_ACK_TIMEOUT: Duration = Duration::from_secs(5);
/// Sandbox (AppContainer) mask: READ_DATA | WRITE_DATA | READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE. No
/// FILE_CREATE_PIPE_INSTANCE (0x4): the sandbox can never create another instance of the pipe.
/// The access check of an AppContainer is the intersection of the user ACE and its own SID ACE.
const PIPE_CLIENT_MASK: u32 = 0x0012_0083;
/// Host user mask: FILE_GENERIC_READ | FILE_GENERIC_WRITE. The server itself (the same user) needs
/// FILE_CREATE_PIPE_INSTANCE to create the next instance (measured: with a user ACE without it the accept
/// loop never gets past creating the second instance).
const PIPE_USER_MASK: u32 = 0x0012_019F;
/// After this many declines in a row program requests are dropped for `PROGRAM_BACKOFF`.
pub const DECLINE_LIMIT: u32 = 3;
pub const PROGRAM_BACKOFF: Duration = Duration::from_secs(60);

// ------------------------------------------------------------------ framing

/// One request frame: magic, u16 LE length, the URL bytes (1..=4096).
pub fn encode_request(url: &str) -> Result<Vec<u8>, &'static str> {
    let n = url.len();
    if n == 0 {
        return Err("empty URL");
    }
    if n > MAX_EXTERNAL_URL {
        return Err("URL longer than 4 KB");
    }
    let mut v = Vec::with_capacity(HEADER_LEN + n);
    v.extend_from_slice(&MAGIC);
    v.extend_from_slice(&(n as u16).to_le_bytes());
    v.extend_from_slice(url.as_bytes());
    Ok(v)
}

/// Total frame size once the header is complete. `Ok(None)` = more bytes needed. The magic is checked
/// as soon as its bytes are there.
pub fn frame_len(buf: &[u8]) -> Result<Option<usize>, &'static str> {
    let m = buf.len().min(MAGIC.len());
    if buf[..m] != MAGIC[..m] {
        return Err("bad magic");
    }
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    let n = u16::from_le_bytes([buf[MAGIC.len()], buf[MAGIC.len() + 1]]) as usize;
    if n == 0 || n > MAX_EXTERNAL_URL {
        return Err("bad length");
    }
    Ok(Some(HEADER_LEN + n))
}

/// The URL of a complete frame (bytes after the frame are ignored).
pub fn decode_request(buf: &[u8]) -> Result<String, &'static str> {
    let total = frame_len(buf)?.ok_or("short frame")?;
    if buf.len() < total {
        return Err("short frame");
    }
    String::from_utf8(buf[HEADER_LEN..total].to_vec()).map_err(|_| "URL is not UTF-8")
}

// ------------------------------------------------------------------ one pending dialog, cooldown

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// a confirmation dialog is open or queued
    Busy,
    /// a dialog closed a moment ago
    Cooldown,
    /// the user declined several program requests in a row
    Backoff,
}

impl Refusal {
    pub fn text(self) -> &'static str {
        match self {
            Refusal::Busy => "a confirmation is already open",
            Refusal::Cooldown => "cooldown after the last confirmation",
            Refusal::Backoff => "the user declined several requests from programs in a row (paused)",
        }
    }
}

#[derive(Default)]
struct GateState {
    busy: bool,
    pending: Option<(ExternalLink, LinkSource)>,
    cooldown_until: Option<Instant>,
    /// consecutive declined program requests
    declines: u32,
    program_blocked_until: Option<Instant>,
}

/// At most one pending confirmation; requests while one is open, or shortly after, are refused. After
/// `DECLINE_LIMIT` declined program requests in a row, program requests are refused for `PROGRAM_BACKOFF`
/// (an OK resets the count); links from pages of the window only follow the normal rules.
pub struct LinkGate {
    st: Mutex<GateState>,
    cooldown: Duration,
}

impl LinkGate {
    pub fn new(cooldown: Duration) -> Self {
        Self { st: Mutex::new(GateState::default()), cooldown }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue `link` for the dialog.
    pub fn submit(&self, link: ExternalLink, source: LinkSource, now: Instant) -> Result<(), Refusal> {
        let mut g = self.lock();
        if g.busy {
            return Err(Refusal::Busy);
        }
        if g.cooldown_until.is_some_and(|t| now < t) {
            return Err(Refusal::Cooldown);
        }
        if source == LinkSource::Program && g.program_blocked_until.is_some_and(|t| now < t) {
            return Err(Refusal::Backoff);
        }
        g.busy = true;
        g.pending = Some((link, source));
        Ok(())
    }

    /// The window takes the queued request (the dialog is about to open).
    pub fn take_pending(&self) -> Option<(ExternalLink, LinkSource)> {
        self.lock().pending.take()
    }

    /// The dialog closed: `accepted` = the user pressed OK. Allows requests again after the cooldown.
    pub fn finish(&self, now: Instant, source: LinkSource, accepted: bool) {
        let mut g = self.lock();
        g.busy = false;
        g.pending = None;
        g.cooldown_until = Some(now + self.cooldown);
        if accepted {
            g.declines = 0;
            g.program_blocked_until = None;
        } else if source == LinkSource::Program {
            g.declines += 1;
            if g.declines >= DECLINE_LIMIT {
                g.declines = 0;
                g.program_blocked_until = Some(now + PROGRAM_BACKOFF);
            }
        }
    }

    /// The request was abandoned without a dialog (no decline counted).
    pub fn abandon(&self, now: Instant) {
        let mut g = self.lock();
        g.busy = false;
        g.pending = None;
        g.cooldown_until = Some(now + self.cooldown);
    }
}
// ------------------------------------------------------------------ sandbox side

/// What the rundll32 shim does with its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShimAction {
    /// `url.dll,FileProtocolHandler <url>` (or `OpenURL`): send the URL to the host, exit 0
    Send(String),
    /// anything else: run the real rundll32 with the original command line
    Passthrough,
}

/// Decide from the arguments (without argv[0]). Exactly `<dll>,<entry> <one argument>` with the dll
/// `url.dll` (or `url`) and the entry `FileProtocolHandler` or `OpenURL`, case-insensitive.
pub fn decide_rundll32(args: &[String]) -> ShimAction {
    if args.len() != 2 {
        return ShimAction::Passthrough;
    }
    let Some((dll, entry)) = args[0].split_once(',') else {
        return ShimAction::Passthrough;
    };
    let dll_ok = dll.eq_ignore_ascii_case("url.dll") || dll.eq_ignore_ascii_case("url");
    let entry_ok = entry.eq_ignore_ascii_case("FileProtocolHandler") || entry.eq_ignore_ascii_case("OpenURL");
    if dll_ok && entry_ok { ShimAction::Send(args[1].clone()) } else { ShimAction::Passthrough }
}

/// The command line after argv[0] (CommandLineToArgv rules for the first token), exactly as given, so
/// the real rundll32 gets the same arguments byte for byte.
pub fn command_line_tail(cmdline: &str) -> &str {
    let s = cmdline.trim_start_matches([' ', '\t']);
    let end = if let Some(r) = s.strip_prefix('"') {
        r.find('"').map_or(s.len(), |i| i + 2)
    } else {
        s.find([' ', '\t']).unwrap_or(s.len())
    };
    s[end..].trim_start_matches([' ', '\t'])
}

fn valid_pipe_name(n: &str) -> bool {
    n.strip_prefix(PIPE_NAME_PREFIX).is_some_and(|h| {
        !h.is_empty() && h.len() <= 64 && h.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    })
}

/// Open the link pipe as a client with exactly the rights of the server's DACL (no FILE_CREATE_PIPE_INSTANCE,
/// which `FILE_GENERIC_WRITE`, and so the shared `Pipe::open`, would ask for). A busy or not-yet-created pipe
/// is retried for 5 s.
fn open_link_pipe(path: &str) -> Result<Pipe, String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::IntoRawHandle;
    let t0 = Instant::now();
    loop {
        match std::fs::OpenOptions::new().access_mode(PIPE_CLIENT_MASK).custom_flags(FILE_FLAG_OVERLAPPED).open(path) {
            // SAFETY: the handle comes from into_raw_handle (owned, overlapped)
            Ok(f) => return unsafe { Pipe::from_raw(f.into_raw_handle().cast()) }.map_err(|e| format!("pipe events: {e}")),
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

/// Send `url` to the host and wait only for the one-byte "read" answer.
pub fn send_link(pipe_name: &str, url: &str) -> Result<u8, String> {
    if !valid_pipe_name(pipe_name) {
        return Err("the link pipe name is missing or malformed".into());
    }
    let frame = encode_request(url).map_err(String::from)?;
    let pipe = open_link_pipe(&format!(r"\\.\pipe\{pipe_name}"))?;
    pipe.write_all(&frame).map_err(|e| format!("write failed: {e}"))?;
    let mut b = [0u8; 1];
    match pipe.read(&mut b, Some(CLIENT_ACK_TIMEOUT)) {
        ReadRes::Data(1) => Ok(b[0]),
        ReadRes::Data(_) | ReadRes::Eof => Err("the host closed the pipe without an answer".into()),
        ReadRes::Timeout => Err("the host did not answer".into()),
    }
}

fn send_from_env(url: &str) -> Result<u8, String> {
    let name = std::env::var(LINK_PIPE_ENV).map_err(|_| format!("{LINK_PIPE_ENV} is not set"))?;
    send_link(&name, url)
}

/// `code-sbx-open.exe <url>`: the `BROWSER` helper. Exit 0 once the host has read the request.
pub fn run_browser_helper(args: &[String]) -> i32 {
    let [url] = args else {
        eprintln!("code-sbx-open: usage: code-sbx-open <url>");
        return 2;
    };
    match send_from_env(url) {
        Ok(ACK_DROPPED) => {
            eprintln!("code-sbx-open: the host did not accept the link (not allowed, or another request is pending)");
            0
        }
        Ok(_) => 0,
        Err(e) => {
            eprintln!("code-sbx-open: {e}");
            1
        }
    }
}

/// `<System32>\rundll32.exe` from GetSystemDirectoryW (not from the environment).
fn system_rundll32() -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    let dir = if n == 0 || n as usize >= buf.len() {
        PathBuf::from(r"C:\Windows\System32")
    } else {
        PathBuf::from(String::from_utf16_lossy(&buf[..n as usize]))
    };
    dir.join("rundll32.exe")
}
/// `rundll32.exe` shim: the URL forms are sent to the host (exit 0 like the real one); everything else
/// runs `<System32>\rundll32.exe` (exact path, no PATH lookup) with the original command line.
pub fn run_rundll32_shim(args: &[String]) -> i32 {
    match decide_rundll32(args) {
        ShimAction::Send(url) => {
            if let Err(e) = send_from_env(&url) {
                eprintln!("rundll32 (code-sbx): {e}");
            }
            0
        }
        ShimAction::Passthrough => {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Environment::GetCommandLineW;
            let raw = unsafe {
                let p = GetCommandLineW();
                let mut n = 0;
                while *p.add(n) != 0 {
                    n += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
            };
            let tail = command_line_tail(&raw).to_string();
            match std::process::Command::new(system_rundll32()).raw_arg(tail).status() {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("rundll32 (code-sbx): cannot start the system rundll32: {e}");
                    1
                }
            }
        }
    }
}

/// If this process was started under one of the staged link-tool names, run it and return the exit code.
pub fn dispatch_by_exe_name() -> Option<i32> {
    let exe = std::env::current_exe().ok()?;
    let stem = exe.file_stem()?.to_str()?.to_ascii_lowercase();
    if stem == "cmd" {
        // M010 Step 8 `cmd` shim: works on the raw UTF-16 command line (no argv parsing, which could panic)
        return Some(crate::cmdshim::run_cmd_shim());
    }
    if stem == "git" {
        // v0.1.6 git console launcher (tools\gitshim): raw command line, no argv parsing
        return Some(crate::gitshim::run_git_shim());
    }
    if let Some(tool) = crate::npmshim::Tool::from_stem(&stem) {
        // M022 1b `npm`/`npx` launchers (tools\npm-bin): raw command line, no argv parsing
        return Some(crate::npmshim::run_npm_launcher(tool));
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match stem.as_str() {
        "rundll32" => Some(run_rundll32_shim(&args)),
        "code-sbx-open" => Some(run_browser_helper(&args)),
        "py" => Some(crate::pylauncher::run_py()),
        _ => None,
    }
}

/// Copy `src` to `<dist>\tools\link\{code-sbx-open.exe,rundll32.exe}` (skipped when the bytes match, see `stage_copy`).
/// `tools\` carries the sandbox RX grant; the new folder inherits it, the sandbox cannot write there.
pub fn stage_link_tools(dist_root: &Path, src: &Path) -> Result<PathBuf, String> {
    let dir = dist_root.join("tools").join(LINK_TOOLS_DIR);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    for name in [BROWSER_EXE_NAME, SHIM_EXE_NAME, crate::pylauncher::PY_EXE_NAME] {
        let dst = dir.join(name);
        crate::stage_copy(src, &dst)?;
    }
    Ok(dir)
}

/// `BROWSER` value of the sandbox: the helper exe (Python's webbrowser runs it with the URL as the only
/// argument; the value is one program path, no arguments).
pub fn browser_env_value(dist_root: &Path) -> String {
    dist_root.join("tools").join(LINK_TOOLS_DIR).join(BROWSER_EXE_NAME).to_string_lossy().into_owned()
}

/// The `tools\link` folder for the sandbox PATH (first entry).
pub fn link_tools_dir(dist_root: &Path) -> PathBuf {
    dist_root.join("tools").join(LINK_TOOLS_DIR)
}

// ------------------------------------------------------------------ host side

/// Answer of the window to a validated request: Err = why it was dropped.
pub type SubmitFn = Arc<dyn Fn(ExternalLink) -> Result<(), String> + Send + Sync>;
/// True when the process id belongs to the session job.
pub type InJobFn = Arc<dyn Fn(u32) -> bool + Send + Sync>;

pub struct LinkServerOptions {
    /// SID string of the sandbox AppContainer (the only SID the pipe admits)
    pub ac_sid: String,
    pub in_job: InJobFn,
    pub submit: SubmitFn,
    pub log: Arc<NetLog>,
    /// tests only (the field does not exist in the product build): another access mask for the sandbox
    /// SID (a control run)
    #[cfg(test)]
    pub ac_mask: Option<u32>,
}

struct Shared {
    stop: AtomicBool,
    cur: Mutex<Option<Arc<Pipe>>>,
    active: AtomicUsize,
}

pub struct LinkServer {
    name: String,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

/// DACL of the link pipe: the sandbox AppContainer SID (narrow mask) AND the host user (wide mask).
/// Measured (M009 Step 7): an AppContainer client is refused with error 5 when only its package SID is
/// allowed; the access check also needs an allow for the user, and the access it gets is the intersection
/// of the two ACEs. No other SID, no Everyone, no label. Because the user ACE lets same-user host processes
/// open the pipe, every connection is also checked against the session job.
fn pipe_sddl(ac_sid: &str, user_sid: &str, ac_mask: u32) -> String {
    format!("D:P(A;;0x{ac_mask:X};;;{ac_sid})(A;;0x{PIPE_USER_MASK:X};;;{user_sid})")
}
struct SecDesc(*mut c_void);
unsafe impl Send for SecDesc {}
impl Drop for SecDesc {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn make_sd(sddl: &str) -> Result<SecDesc, String> {
    let w = to_wide(sddl);
    let mut sd: *mut c_void = null_mut();
    let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) };
    if ok == 0 {
        return Err(format!("link pipe SDDL conversion error {}", unsafe { GetLastError() }));
    }
    Ok(SecDesc(sd))
}

fn make_instance(path: &[u16], first: bool, sd: &SecDesc) -> Result<Pipe, u32> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    let mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let h = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            (MAX_ACTIVE + 2) as u32,
            512,
            512,
            0,
            &sa,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(unsafe { GetLastError() });
    }
    // SAFETY: a valid overlapped handle just opened here, owned by nobody else
    unsafe { Pipe::from_raw(h) }.map_err(|e| e.raw_os_error().unwrap_or(0) as u32)
}

fn client_pid(pipe: &Pipe) -> Option<u32> {
    let mut pid = 0u32;
    (unsafe { GetNamedPipeClientProcessId(pipe.raw(), &raw mut pid) } != 0).then_some(pid)
}

/// Read one frame within `READ_TIMEOUT` of `start`.
fn read_frame(pipe: &Pipe, start: Instant) -> Result<String, &'static str> {
    let mut buf: Vec<u8> = Vec::with_capacity(HEADER_LEN + 64);
    let mut tmp = [0u8; 512];
    loop {
        match frame_len(&buf)? {
            Some(total) if buf.len() >= total => return decode_request(&buf),
            _ => {}
        }
        let left = (start + READ_TIMEOUT).checked_duration_since(Instant::now()).filter(|d| !d.is_zero());
        let Some(left) = left else { return Err("read timeout") };
        match pipe.read(&mut tmp, Some(left)) {
            ReadRes::Data(n) => {
                if buf.len() + n > HEADER_LEN + MAX_EXTERNAL_URL {
                    return Err("frame too long");
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            ReadRes::Timeout => return Err("read timeout"),
            ReadRes::Eof => return Err("closed before the frame was complete"),
        }
    }
}

/// Handle one admitted connection: read, validate, submit, answer, wait (bounded) for the client to leave.
fn serve(pipe: Pipe, opts: &LinkServerOptions) {
    let start = Instant::now();
    let ack = match read_frame(&pipe, start) {
        Err(why) => {
            opts.log.log(&format!("link request refused: {why}"));
            ACK_DROPPED
        }
        Ok(url) => match validate_external_url(&url) {
            Err(why) => {
                opts.log.log(&format!("link request refused: {why}"));
                ACK_DROPPED
            }
            Ok(link) => {
                let host = link.host.clone();
                match (opts.submit)(link) {
                    Ok(()) => {
                        opts.log.log(&format!("link request from a program inside the sandbox: host={host} (waiting for the user)"));
                        ACK_QUEUED
                    }
                    Err(why) => {
                        opts.log.log(&format!("link request dropped host={host} ({why})"));
                        ACK_DROPPED
                    }
                }
            }
        },
    };
    if pipe.write_all(&[ack]).is_ok() {
        // the client closes after it has read the answer; do not wait longer than a moment
        let mut b = [0u8; 8];
        let _ = pipe.read(&mut b, Some(Duration::from_secs(2)));
    }
}

impl LinkServer {
    /// Create the pipe (first instance, before the sandbox starts) and serve it on a thread.
    pub fn start(opts: LinkServerOptions) -> Result<Self, String> {
        let name = format!("{PIPE_NAME_PREFIX}{}", random_hex(8)?);
        let tok = crate::token::open_own_token(windows_sys::Win32::Security::TOKEN_QUERY)?;
        #[cfg(test)]
        let client_mask = opts.ac_mask.unwrap_or(PIPE_CLIENT_MASK);
        #[cfg(not(test))]
        let client_mask = PIPE_CLIENT_MASK;
        let sddl = pipe_sddl(&opts.ac_sid, &crate::token::token_user_sid(tok.as_raw())?, client_mask);
        let sd = make_sd(&sddl)?;
        let path = to_wide(&format!(r"\\.\pipe\{name}"));
        let first = make_instance(&path, true, &sd).map_err(|e| format!("cannot create the link pipe (error {e})"))?;
        let shared = Arc::new(Shared { stop: AtomicBool::new(false), cur: Mutex::new(None), active: AtomicUsize::new(0) });
        let sh = shared.clone();
        let opts = Arc::new(opts);
        let thread = std::thread::Builder::new()
            .name("code-sbx-link-pipe".into())
            .spawn(move || accept_loop(first, &path, &sd, &sh, &opts))
            .map_err(|e| format!("link thread spawn failed: {e}"))?;
        Ok(Self { name, shared, thread: Some(thread) })
    }

    /// Pipe NAME for `CODESBX_LINK_PIPE` (the sandbox opens `\\.\pipe\<name>`).
    pub fn pipe_name(&self) -> &str {
        &self.name
    }

    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(p) = self.shared.cur.lock().unwrap_or_else(|e| e.into_inner()).take() {
            p.cancel();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for LinkServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(first: Pipe, path: &[u16], sd: &SecDesc, sh: &Arc<Shared>, opts: &Arc<LinkServerOptions>) {
    let mut cur = Arc::new(first);
    loop {
        *sh.cur.lock().unwrap_or_else(|e| e.into_inner()) = Some(cur.clone());
        if sh.stop.load(Ordering::SeqCst) {
            return;
        }
        let connected = cur.connect_cancellable(Duration::from_millis(500));
        // the client is checked at once: it must still be alive and inside the job
        let admitted = connected && {
            match client_pid(&cur) {
                Some(pid) if (opts.in_job)(pid) => true,
                Some(_) => {
                    opts.log.log("link connection refused: the client process is not in the sandbox job");
                    false
                }
                None => {
                    opts.log.log("link connection refused: client process id unknown");
                    false
                }
            }
        };
        if sh.stop.load(Ordering::SeqCst) {
            return;
        }
        let next = loop {
            if sh.stop.load(Ordering::SeqCst) {
                return;
            }
            match make_instance(path, false, sd) {
                Ok(n) => break Arc::new(n),
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
        };
        let done = std::mem::replace(&mut cur, next);
        *sh.cur.lock().unwrap_or_else(|e| e.into_inner()) = Some(cur.clone());
        if !admitted {
            drop(done);
            continue;
        }
        if sh.active.fetch_add(1, Ordering::SeqCst) >= MAX_ACTIVE {
            sh.active.fetch_sub(1, Ordering::SeqCst);
            opts.log.log("link connection dropped: too many at the same time");
            continue;
        }
        let (sh2, o2) = (sh.clone(), opts.clone());
        let spawned = std::thread::Builder::new().name("code-sbx-link-conn".into()).spawn(move || {
            if let Ok(pipe) = Arc::try_unwrap(done) {
                serve(pipe, &o2);
            }
            sh2.active.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            sh.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(h: &str) -> ExternalLink {
        validate_external_url(&format!("https://{h}/")).unwrap()
    }

    #[test]
    fn frames_round_trip_and_reject_bad_input() {
        let f = encode_request("https://example.com/a?b=c").unwrap();
        assert_eq!(&f[..8], b"CSBXLK01");
        assert_eq!(f.len(), HEADER_LEN + "https://example.com/a?b=c".len());
        assert_eq!(decode_request(&f).unwrap(), "https://example.com/a?b=c");
        // bytes after the frame are ignored
        let mut g = f.clone();
        g.extend_from_slice(b"junk");
        assert_eq!(decode_request(&g).unwrap(), "https://example.com/a?b=c");
        // incremental: header incomplete -> None, complete -> total
        assert_eq!(frame_len(&f[..3]).unwrap(), None);
        assert_eq!(frame_len(&f[..HEADER_LEN - 1]).unwrap(), None);
        assert_eq!(frame_len(&f[..HEADER_LEN]).unwrap(), Some(f.len()));
        assert_eq!(frame_len(b""), Ok(None));
        // truncated body
        assert!(decode_request(&f[..f.len() - 1]).is_err());
        // wrong magic (also while it is still partial)
        assert_eq!(frame_len(b"GET /"), Err("bad magic"));
        assert_eq!(frame_len(b"CSBXLK02\x05\x00"), Err("bad magic"));
        // length 0 and over the cap
        assert_eq!(frame_len(b"CSBXLK01\x00\x00"), Err("bad length"));
        let over = (MAX_EXTERNAL_URL as u16 + 1).to_le_bytes();
        let mut h = MAGIC.to_vec();
        h.extend_from_slice(&over);
        assert_eq!(frame_len(&h), Err("bad length"));
        // encoder limits
        assert!(encode_request("").is_err());
        assert!(encode_request(&"a".repeat(MAX_EXTERNAL_URL + 1)).is_err());
        assert!(encode_request(&"a".repeat(MAX_EXTERNAL_URL)).is_ok());
        // not UTF-8
        let mut bad = MAGIC.to_vec();
        bad.extend_from_slice(&2u16.to_le_bytes());
        bad.extend_from_slice(&[0xff, 0xfe]);
        assert_eq!(decode_request(&bad), Err("URL is not UTF-8"));
    }

    #[test]
    fn one_pending_dialog_bursts_dropped_then_cooldown() {
        let gate = LinkGate::new(Duration::from_millis(1500));
        let t0 = Instant::now();
        assert_eq!(gate.submit(link("a.example"), LinkSource::Program, t0), Ok(()));
        // a burst while it is pending is dropped (whether or not the window took it yet)
        for _ in 0..50 {
            assert_eq!(gate.submit(link("b.example"), LinkSource::Program, t0), Err(Refusal::Busy));
        }
        let (l, s) = gate.take_pending().unwrap();
        assert_eq!((l.host.as_str(), s), ("a.example", LinkSource::Program));
        assert!(gate.take_pending().is_none());
        // the dialog is open: still busy
        assert_eq!(gate.submit(link("c.example"), LinkSource::Page, t0), Err(Refusal::Busy));
        // closed: cooldown
        let t1 = t0 + Duration::from_secs(10);
        gate.finish(t1, LinkSource::Program, true);
        assert_eq!(gate.submit(link("d.example"), LinkSource::Page, t1), Err(Refusal::Cooldown));
        assert_eq!(gate.submit(link("d.example"), LinkSource::Page, t1 + Duration::from_millis(1499)), Err(Refusal::Cooldown));
        assert_eq!(gate.submit(link("d.example"), LinkSource::Page, t1 + COOLDOWN), Ok(()));
    }

    #[test]
    fn server_round_trip_with_a_host_client_idle_waits_and_stop() {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let mk = |in_job: bool, seen: &Seen| {
            LinkServer::start(LinkServerOptions {
                ac_sid: "S-1-1-0".into(),
                in_job: Arc::new(move |_| in_job),
                submit: recording_submit(seen),
                log: NetLog::new(None),
                ac_mask: None,
            })
            .unwrap()
        };
        let mut srv = mk(true, &seen);
        // the accept loop passes several 250 ms waits before the client arrives
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(send_link(srv.pipe_name(), "https://one.example/a?b=1"), Ok(ACK_QUEUED));
        assert_eq!(send_link(srv.pipe_name(), "http://two.example/"), Ok(ACK_DROPPED));
        assert_eq!(send_link(srv.pipe_name(), "https://three.example/"), Ok(ACK_QUEUED));
        assert_eq!(hosts(&seen), ["one.example", "three.example"]);
        let t = Instant::now();
        srv.stop();
        assert!(t.elapsed() < Duration::from_secs(2), "stop must not wait for a client: {:?}", t.elapsed());
        assert!(send_link(srv.pipe_name(), "https://after.example/").is_err());
        // a client outside the job gets no answer
        let seen2: Seen = Arc::new(Mutex::new(Vec::new()));
        let mut srv2 = mk(false, &seen2);
        assert!(send_link(srv2.pipe_name(), "https://x.example/").is_err());
        assert!(hosts(&seen2).is_empty());
        srv2.stop();
    }
    #[test]
    fn three_declines_in_a_row_pause_program_requests_for_a_minute() {
        let gate = LinkGate::new(Duration::from_millis(10));
        let mut now = Instant::now();
        let ask = |gate: &LinkGate, src: LinkSource, accept: bool, now: Instant| {
            gate.submit(link("a.example"), src, now).unwrap();
            gate.take_pending().unwrap();
            gate.finish(now, src, accept);
        };
        // two declines, then an OK: the count starts again
        for _ in 0..2 {
            ask(&gate, LinkSource::Program, false, now);
            now += Duration::from_secs(1);
        }
        ask(&gate, LinkSource::Program, true, now);
        now += Duration::from_secs(1);
        for _ in 0..2 {
            ask(&gate, LinkSource::Program, false, now);
            now += Duration::from_secs(1);
        }
        assert_eq!(gate.submit(link("a.example"), LinkSource::Program, now), Ok(()), "only 2 declines since the OK");
        gate.take_pending().unwrap();
        gate.finish(now, LinkSource::Program, false); // the 3rd
        let t = now;
        let soon = t + Duration::from_secs(30);
        assert_eq!(gate.submit(link("b.example"), LinkSource::Program, soon), Err(Refusal::Backoff));
        // pages keep the normal gate; a declined page link does not count
        assert_eq!(gate.submit(link("b.example"), LinkSource::Page, soon), Ok(()));
        gate.take_pending().unwrap();
        gate.finish(soon, LinkSource::Page, false);
        let end = t + PROGRAM_BACKOFF;
        assert_eq!(gate.submit(link("b.example"), LinkSource::Program, end - Duration::from_millis(1)), Err(Refusal::Backoff));
        assert_eq!(gate.submit(link("b.example"), LinkSource::Program, end + Duration::from_secs(1)), Ok(()));
        // an abandoned request counts as no decline
        gate.abandon(end + Duration::from_secs(1));
        assert_eq!(gate.submit(link("b.example"), LinkSource::Program, end + Duration::from_secs(5)), Ok(()));
    }

    #[test]
    fn shim_handles_only_the_url_forms() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let send = |u: &str| ShimAction::Send(u.to_string());
        assert_eq!(decide_rundll32(&a(&["url.dll,FileProtocolHandler", "https://example.com/"])), send("https://example.com/"));
        assert_eq!(decide_rundll32(&a(&["URL.DLL,fileprotocolhandler", "https://example.com/"])), send("https://example.com/"));
        assert_eq!(decide_rundll32(&a(&["url.dll,OpenURL", "https://example.com/"])), send("https://example.com/"));
        assert_eq!(decide_rundll32(&a(&["url,OpenURL", "https://example.com/"])), send("https://example.com/"));
        // not a URL form: unchanged passthrough (the host rejects non-https, the shim does not judge)
        for other in [
            &[][..],
            &["url.dll,FileProtocolHandler"],
            &["url.dll,FileProtocolHandler", "a", "b"],
            &["shell32.dll,Control_RunDLL", "desk.cpl"],
            &["user32.dll,LockWorkStation"],
            &["url.dll,FileProtocolHandlerX", "x"],
            &["url.dll", "x"],
            &["xurl.dll,OpenURL", "x"],
            &["url.dll,OpenURL,", "x"],
            &["C:\\x\\url.dll,OpenURL", "x"],
            &["/e", "url.dll,OpenURL", "x"],
        ] {
            assert_eq!(decide_rundll32(&a(other)), ShimAction::Passthrough, "{other:?}");
        }
    }

    #[test]
    fn passthrough_keeps_the_command_line_tail_exactly() {
        assert_eq!(command_line_tail(r#"rundll32 shell32.dll,Control_RunDLL "a b" c"#), r#"shell32.dll,Control_RunDLL "a b" c"#);
        assert_eq!(command_line_tail(r#""C:\a b\rundll32.exe" x  y"#), "x  y");
        assert_eq!(command_line_tail(r#""C:\a b\rundll32.exe""#), "");
        assert_eq!(command_line_tail("rundll32.exe"), "");
        assert_eq!(command_line_tail("  rundll32.exe\t  /q"), "/q");
        assert_eq!(command_line_tail(r#""unterminated x"#), "");
    }

    #[test]
    fn pipe_name_must_be_ours() {
        assert!(valid_pipe_name("codesbx-link-0123456789abcdef"));
        for bad in ["", "codesbx-link-", "codesbx-link-XYZ", r"codesbx-link-..\x", "codesbx-ide-0123", "LOCAL\\codesbx-link-00", "codesbx-link-0123456789ABCDEF"] {
            assert!(!valid_pipe_name(bad), "{bad}");
        }
        assert!(send_link("evil", "https://example.com/").is_err());
    }

    #[test]
    fn dacl_has_two_entries_with_a_mask_that_cannot_create_instances() {
        let s = pipe_sddl("S-1-15-2-1-2-3-4-5-6-7", "S-1-5-21-1-2-3-1001", PIPE_CLIENT_MASK);
        assert_eq!(s, "D:P(A;;0x120083;;;S-1-15-2-1-2-3-4-5-6-7)(A;;0x12019F;;;S-1-5-21-1-2-3-1001)");
        assert_eq!(PIPE_CLIENT_MASK & 0x4, 0, "FILE_CREATE_PIPE_INSTANCE (0x4) is not granted to the sandbox");
        assert_eq!(PIPE_USER_MASK & 0x4, 0x4, "the host user can create the next instance");
        assert_eq!(s.matches("(A;").count(), 2, "the sandbox SID and the user, nothing else");
        assert!(!s.contains("WD") && !s.contains(";;;BU") && !s.contains(";;;AU") && !s.contains("S:("));
    }

    #[test]
    fn browser_value_is_one_program_path() {
        let v = browser_env_value(Path::new(r"D:\x\dist"));
        assert_eq!(v, r"D:\x\dist\tools\link\code-sbx-open.exe");
        assert!(!v.contains(';'));
    }

    // ------------------------------------------------------------------ host test (real session)

    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::download::PYTHON_ASSET;
    use crate::drive;
    use crate::env_host_tests::{TmpGuard, project_tmp};
    use crate::join_win32_args;
    use crate::session::{Session, SessionOptions, teardown_problems};

    type Seen = Arc<Mutex<Vec<(String, String)>>>;

    fn recording_submit(seen: &Seen) -> SubmitFn {
        let seen = seen.clone();
        Arc::new(move |l: ExternalLink| {
            seen.lock().unwrap().push((l.host.clone(), l.url.clone()));
            Ok(())
        })
    }

    fn hosts(seen: &Seen) -> Vec<String> {
        seen.lock().unwrap().iter().map(|s| s.0.clone()).collect()
    }

    /// Real session: BROWSER helper, rundll32 shim (cmd and PowerShell, bare name) and Python's webbrowser each
    /// produce exactly one request at the host; invalid URLs never reach the submit callback; a process outside
    /// the job is refused (by the DACL, and by the job check when the DACL lets it in); shim passthrough keeps
    /// the arguments. No dialog is shown and ShellExecuteW is never called (the submit callback only records).
    #[test]
    #[ignore = "host: link opener"]
    fn host_link_opener_requests_validation_and_job_check() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let py_tar = root.join(".tmp").join("m005-cache").join(PYTHON_ASSET.filename);
        assert!(py_tar.is_file(), "offline cache incomplete");
        let bin = root.join("target").join("debug").join("code-sbx.exe");
        assert!(bin.is_file(), "build the bin first (cargo build): {}", bin.display());
        let top = project_tmp("m009-link");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_python(&dist, &py_tar).expect("install python");

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin);
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        let tools = dist.join("tools").join(LINK_TOOLS_DIR);
        let helper = tools.join(BROWSER_EXE_NAME);
        let shim = tools.join(SHIM_EXE_NAME);
        assert!(helper.is_file() && shim.is_file(), "link tools staged");

        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let log = NetLog::new(Some(&top.join("net.log")));
        let job = session.job.clone();
        let mut server = LinkServer::start(LinkServerOptions {
            ac_sid: session.ac_sid_string().unwrap(),
            in_job: Arc::new(move |pid| job.live_pids().is_ok_and(|v| v.contains(&pid))),
            submit: recording_submit(&seen),
            log: log.clone(),
            ac_mask: None,
        })
        .expect("link server");
        let name = server.pipe_name().to_string();
        let env = [(LINK_PIPE_ENV, name.as_str())];
        let run = |exe: &Path, args: &[&str]| -> (u32, String) {
            let mut all = vec![exe.to_str().unwrap()];
            all.extend_from_slice(args);
            session
                .run_command_with_env(exe, &join_win32_args(&all), 60, &env)
                .unwrap_or_else(|e| panic!("run {exe:?}: {e}"))
        };

        // (a) BROWSER helper: one request, exit 0, the validated URL
        let (code, out) = run(&helper, &["https://example.com/a?x=1"]);
        println!("helper: exit {code} {out}");
        assert_eq!(code, 0, "{out}");
        assert_eq!(hosts(&seen), ["example.com"]);
        assert_eq!(seen.lock().unwrap()[0].1, "https://example.com/a?x=1");

        // (b) rundll32 shim by bare name: cmd and PowerShell, both forms; the PATH entry comes before System32
        let sys = Path::new(r"C:\Windows\System32");
        let (c1, o1) = run(&sys.join("cmd.exe"), &["/c", "rundll32", "url.dll,FileProtocolHandler", "https://cmd.example/p"]);
        println!("cmd shim: exit {c1} {o1}");
        assert_eq!(c1, 0, "{o1}");
        assert_eq!(hosts(&seen), ["example.com", "cmd.example"]);
        let ps = sys.join(r"WindowsPowerShell\v1.0\powershell.exe");
        let (c2, o2) = run(&ps, &["-NoProfile", "-Command", "rundll32 url.dll,OpenURL https://ps.example/q; exit $LASTEXITCODE"]);
        println!("powershell shim: exit {c2} {o2}");
        assert_eq!(c2, 0, "{o2}");
        assert_eq!(hosts(&seen), ["example.com", "cmd.example", "ps.example"]);
        let (c3, o3) = run(&sys.join("cmd.exe"), &["/c", "where rundll32 2>nul & echo %BROWSER%"]);
        println!("where: exit {c3} {o3}");

        // (c) Python's webbrowser honours BROWSER
        let py = dist.join("tools").join("python").join("python.exe");
        let (c4, o4) = run(&py, &["-c", "import webbrowser; print(webbrowser.open('https://py.example/x?q=1'))"]);
        println!("python: exit {c4} {o4}");
        assert_eq!(c4, 0, "{o4}");
        assert!(o4.trim().ends_with("True"), "{o4}");
        assert_eq!(hosts(&seen), ["example.com", "cmd.example", "ps.example", "py.example"]);

        // (d) invalid URLs never reach the dialog (the helper still exits 0: the host read the request)
        let long = format!("https://example.com/{}", "a".repeat(5000));
        for bad in [
            "http://example.com/",
            "file:///C:/Windows/win.ini",
            "ms-settings:network",
            "javascript:alert(1)",
            "data:text/html,x",
            r"\\server\share\x",
            "https://user:pw@example.com/",
            "https://example.com/a b",
            "https://example.com/\u{7}x",
            "https://localhost/",
            "https://127.0.0.1/",
            "https://example.com/caf\u{e9}",
        ] {
            let (c, o) = run(&helper, &[bad]);
            assert_eq!(c, 0, "{bad:?}: {o}");
            assert!(o.contains("did not accept"), "the helper says the host dropped it: {bad:?}: {o}");
        }
        // over 4 KB: the client refuses to send it
        let (c5, o5) = run(&helper, &[&long]);
        assert_eq!(c5, 1, "{o5}");
        // wrong argument count
        assert_eq!(run(&helper, &[]).0, 2);
        assert_eq!(hosts(&seen).len(), 4, "invalid URLs never reached the dialog: {:?}", hosts(&seen));

        // (e) passthrough: anything but the two URL forms runs the real System32\rundll32.exe (GetSystemDirectoryW)
        assert!(system_rundll32().is_file(), "{:?}", system_rundll32());
        let (c6, o6) = run(&shim, &["kernel32.dll,SetLastError"]);
        println!("passthrough: exit {c6} {o6:?}");
        assert_eq!((c6, o6.trim()), (0, ""), "the real rundll32 ran silently, the shim sent nothing");
        assert_eq!(hosts(&seen).len(), 4, "passthrough sends nothing");
        // (f) a host process of the same user can open the pipe (the AppContainer check needs the user ACE),
        // but the job check drops it before anything is read: no answer, nothing submitted
        let before_n = hosts(&seen).len();
        let r = send_link(&name, "https://outside.example/");
        println!("host process (outside the job): {r:?}");
        assert!(r.is_err(), "a client outside the job must get no answer");
        assert_eq!(hosts(&seen).len(), before_n, "never submitted");
        // (h) the sandbox cannot create another instance of the link pipe (its mask has no
        // FILE_CREATE_PIPE_INSTANCE); a control server whose sandbox mask has it shows the same script can
        // create an instance, so the denial comes from the mask and not from some other mismatch
        let script = |n: &str| {
            format!(
                "try {{ $s = New-Object System.IO.Pipes.NamedPipeServerStream('{n}', [System.IO.Pipes.PipeDirection]::InOut, 10); 'CREATED' }} \
                 catch {{ 'DENIED ' + $_.Exception.GetType().Name + ' ' + $_.Exception.Message }}"
            )
        };
        let (c7, o7) = run(&ps, &["-NoProfile", "-Command", &script(&name)]);
        println!("sandbox second instance: exit {c7} {o7:?}");
        assert!(o7.contains("DENIED") && !o7.contains("CREATED"), "{o7}");
        let seen3: Seen = Arc::new(Mutex::new(Vec::new()));
        let job3 = session.job.clone();
        let mut control = LinkServer::start(LinkServerOptions {
            ac_sid: session.ac_sid_string().unwrap(),
            in_job: Arc::new(move |pid| job3.live_pids().is_ok_and(|v| v.contains(&pid))),
            submit: recording_submit(&seen3),
            log: log.clone(),
            ac_mask: Some(0x0012_019F),
        })
        .expect("control server");
        let (c8, o8) = run(&ps, &["-NoProfile", "-Command", &script(control.pipe_name())]);
        println!("control (mask with create-instance): exit {c8} {o8:?}");
        assert!(o8.contains("CREATED"), "the control must be able to create an instance: {o8}");
        control.stop();        // and the narrow client open still works (the helper calls above used it)
        assert_eq!(run(&helper, &["https://narrow.example/"]).0, 0);
        assert_eq!(hosts(&seen).last().map(String::as_str), Some("narrow.example"));

        // log: host names and answers only
        let lines = log.recent().join("\n");
        assert!(lines.contains("host=example.com") && lines.contains("not in the sandbox job"), "{lines}");
        assert!(!lines.contains("x=1") && !lines.contains("q=1") && !lines.contains("pw@"), "no query values or credentials in the log");

        // (g) teardown: byte-identical host
        server.stop();
        drop(server);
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
        // the pipe is gone with the server
        assert!(Pipe::open(&format!(r"\\.\pipe\{name}")).is_err());
    }
}
