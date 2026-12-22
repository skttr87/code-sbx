//! `sbx-shell`: the hidden `code-sbx __mcp-shell [--drive X:]` subcommand, a stdio
//! MCP server (JSON-RPC 2.0, one message per line) that lets Antigravity's agent run commands
//! inside the sandbox. Antigravity's own runner cannot (it always creates a private desktop), so
//! agy's hub starts this server directly from `sandbox-home\.gemini\config\mcp_config.json`
//! (see `mcp_seed`); it runs with the sandbox token, in our job, on our desktop.
//!
//! * Fail-closed start: AppContainer token, and the process is in a job with KILL_ON_JOB_CLOSE and
//!   DIE_ON_UNHANDLED_EXCEPTION, no breakaway, UI limits 0xFF; otherwise it refuses (exit 3).
//! * Tools `run` (PowerShell 5.1, `-EncodedCommand`, UTF-8 output) and `run_cmd` (`cmd /d /s /c`):
//!   plain CreateProcess (no desktop given, environment inherited, no window, stdin closed),
//!   stdout and stderr capped at 1 MiB each, timeout default 120 s (max 600 s) with a tree kill.
//! * Log `sandbox-home\code-sbx\mcp-shell.log` (size capped): the start check and every call
//!   (tool, command, cwd, exit, duration, bytes, timed_out). Output contents are never logged.

use std::io::{BufRead, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    IsProcessInJob, JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, QueryInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, TerminateProcess,
};

use crate::OwnedHandle;
use crate::job::{SANDBOX_LIMIT_FLAGS, SANDBOX_UI_LIMITS};
use crate::jsonc::format_json_string;
use crate::mcp_seed::{RULE_TEXT, TOOL_NOTE};
use crate::minijson::Json;

pub const MCP_SHELL_ARG: &str = "__mcp-shell";
pub const DEFAULT_TIMEOUT_S: u64 = 120;
pub const MAX_TIMEOUT_S: u64 = 600;
/// Per stream (stdout, stderr).
pub const OUTPUT_CAP: usize = 1 << 20;
const LOG_CAP: u64 = 256 * 1024;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_ENCODED_COMMAND: usize = 30_000;
/// cmd.exe refuses command lines over 8191 characters; leave room for `/d /s /c "` and the quotes.
const MAX_CMD_COMMAND: usize = 8_000;
/// One incoming JSON-RPC line.
pub const MAX_LINE: usize = 4 << 20;
/// Longest cwd / error text written to the log.
const LOG_FIELD_MAX: usize = 300;
/// Exit code of a refused start.
pub const REFUSED_EXIT: i32 = 3;

// ------------------------------------------------------------------ log

/// Size-capped text log (rolled once to `<name>.1` above 256 KiB). Failures to log are ignored.
pub struct Logger {
    path: Option<PathBuf>,
    /// Host side: every path component below this folder must be link-free (see `safefs`).
    base: Option<PathBuf>,
}

/// At most `n` characters (a cut text ends with `...`).
fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}...", s.chars().take(n).collect::<String>()) }
}

fn utc_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // civil-from-days (proleptic Gregorian)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

impl Logger {
    /// Inside the sandbox (the server itself): plain file access.
    pub fn new(path: Option<PathBuf>) -> Self {
        Self { path, base: None }
    }

    /// On the host: a log below the sandbox home, written link-safe.
    pub fn checked(base: &Path, path: PathBuf) -> Self {
        Self { path: Some(path), base: Some(base.to_path_buf()) }
    }

    /// `<sandbox home>\code-sbx\mcp-shell.log`
    pub fn log_path(sandbox_home: &Path) -> PathBuf {
        sandbox_home.join("code-sbx").join("mcp-shell.log")
    }

    pub fn line(&self, msg: &str) {
        let Some(p) = &self.path else { return };
        let msg = msg.replace(['\r', '\n'], " ");
        let text = format!("{} {msg}", utc_stamp());
        let mut old = p.clone().into_os_string();
        old.push(".1");
        let old = PathBuf::from(old);
        if let Some(base) = &self.base {
            if crate::safefs::ensure_dir(base, p.parent().unwrap_or(base)).is_err()
                || crate::safefs::check_no_links(base, p).is_err()
                || crate::safefs::check_no_links(base, &old).is_err()
            {
                return;
            }
        } else if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if std::fs::metadata(p).is_ok_and(|m| m.len() > LOG_CAP) {
            let _ = std::fs::rename(p, &old);
        }
        match &self.base {
            Some(base) => {
                let _ = crate::safefs::append_line(base, p, &text);
            }
            None => {
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
                    let _ = writeln!(f, "{text}");
                }
            }
        }
    }
}

// ------------------------------------------------------------------ start check

/// What the process can tell about itself; each item may have failed to read (= refuse).
#[derive(Debug, Clone)]
pub struct StartFacts {
    pub appcontainer: Result<bool, String>,
    pub in_job: Result<bool, String>,
    pub limit_flags: Result<u32, String>,
    pub ui_limits: Result<u32, String>,
}

/// Fail closed: every fact must be readable and as the sandbox requires.
pub fn judge_start(f: &StartFacts) -> Result<(), String> {
    let mut why = Vec::new();
    match &f.appcontainer {
        Ok(true) => {}
        Ok(false) => why.push("the token is not an AppContainer token".to_string()),
        Err(e) => why.push(format!("token not readable: {e}")),
    }
    match &f.in_job {
        Ok(true) => {}
        Ok(false) => why.push("the process is not in a job".to_string()),
        Err(e) => why.push(format!("job membership not readable: {e}")),
    }
    match &f.limit_flags {
        Ok(l) => {
            if l & SANDBOX_LIMIT_FLAGS != SANDBOX_LIMIT_FLAGS {
                why.push(format!("job lacks KILL_ON_JOB_CLOSE and DIE_ON_UNHANDLED_EXCEPTION (flags 0x{l:X})"));
            }
            if l & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0 {
                why.push(format!("job allows breakaway (flags 0x{l:X})"));
            }
        }
        Err(e) => why.push(format!("job limits not readable: {e}")),
    }
    match &f.ui_limits {
        Ok(u) if u & SANDBOX_UI_LIMITS == SANDBOX_UI_LIMITS => {}
        Ok(u) => why.push(format!("job UI limits are 0x{u:X}, not 0x{SANDBOX_UI_LIMITS:X}")),
        Err(e) => why.push(format!("job UI limits not readable: {e}")),
    }
    if why.is_empty() { Ok(()) } else { Err(why.join("; ")) }
}

pub fn gather_start_facts() -> StartFacts {
    let appcontainer = crate::token::open_own_token(TOKEN_QUERY)
        .and_then(|t| crate::token::token_is_appcontainer(&t));
    let mut in_job_raw = 0i32;
    let in_job = if unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &raw mut in_job_raw) } == 0 {
        Err(crate::last_win32_error())
    } else {
        Ok(in_job_raw != 0)
    };
    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let limit_flags = if unsafe {
        QueryInformationJobObject(
            std::ptr::null_mut(),
            JobObjectExtendedLimitInformation,
            (&raw mut ext).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    } == 0
    {
        Err(crate::last_win32_error())
    } else {
        Ok(ext.BasicLimitInformation.LimitFlags)
    };
    let mut ui = JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: 0 };
    let ui_limits = if unsafe {
        QueryInformationJobObject(
            std::ptr::null_mut(),
            JobObjectBasicUIRestrictions,
            (&raw mut ui).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            std::ptr::null_mut(),
        )
    } == 0
    {
        Err(crate::last_win32_error())
    } else {
        Ok(ui.UIRestrictionsClass)
    };
    StartFacts { appcontainer, in_job, limit_flags, ui_limits }
}

fn facts_line(f: &StartFacts) -> String {
    let show = |r: &Result<u32, String>| match r {
        Ok(v) => format!("0x{v:X}"),
        Err(e) => format!("error({e})"),
    };
    format!(
        "appcontainer={} in_job={} job_limits={} ui={}",
        match &f.appcontainer {
            Ok(b) => u8::from(*b).to_string(),
            Err(e) => format!("error({e})"),
        },
        match &f.in_job {
            Ok(b) => b.to_string(),
            Err(e) => format!("error({e})"),
        },
        show(&f.limit_flags),
        show(&f.ui_limits)
    )
}

// ------------------------------------------------------------------ running a command

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Run,
    RunCmd,
}

impl Kind {
    pub fn tool_name(self) -> &'static str {
        match self {
            Kind::Run => "run",
            Kind::RunCmd => "run_cmd",
        }
    }
}

/// One stream of output: the first `OUTPUT_CAP` bytes are kept, the rest is counted and dropped.
#[derive(Default)]
pub struct Capped {
    pub data: Vec<u8>,
    pub total: u64,
}

impl Capped {
    pub fn push(&mut self, chunk: &[u8]) {
        self.total += chunk.len() as u64;
        let room = OUTPUT_CAP.saturating_sub(self.data.len());
        self.data.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }

    pub fn truncated(&self) -> bool {
        self.total > self.data.len() as u64
    }

    /// The kept text plus a marker when bytes were dropped.
    pub fn text(&self) -> String {
        self.text_mapped(|s| s)
    }

    /// Like [`Capped::text`], with `f` applied to the kept text before the marker is added.
    pub fn text_mapped(&self, f: impl FnOnce(String) -> String) -> String {
        let mut s = f(String::from_utf8_lossy(&self.data).into_owned());
        if self.truncated() {
            s.push_str(&format!(
                "\n[output truncated: the first {} of {} bytes are shown]",
                self.data.len(),
                self.total
            ));
        }
        s
    }
}

#[derive(Debug)]
pub struct ExecResult {
    pub exit: Option<i32>,
    pub timed_out: bool,
    pub spawn_error: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub duration: Duration,
    /// Processes of the tree that were found at the timeout, `(pid, creation time)`, root first.
    pub tree: Vec<(u32, u64)>,
    pub killed: Vec<u32>,
}

/// The Windows folder, derived from GetSystemDirectoryW (not from the environment).
fn system_root() -> String {
    let sys = crate::system32_dir();
    sys.parent().map_or_else(|| r"C:\Windows".to_string(), |p| p.to_string_lossy().into_owned())
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// The script run by `run`: UTF-8 output, no progress records, the user's command in a script
/// block (so error messages show only its own statement), then an exit code that follows the
/// last statement of the command (powershell.exe -EncodedCommand otherwise reports 1 for any
/// failed native command). The user's line N is line N+1 of the script.
pub fn powershell_script(command: &str) -> String {
    format!(
        "{}$ProgressPreference='SilentlyContinue';try{{[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false;$OutputEncoding=[Console]::OutputEncoding}}catch{{}};& {{\n{command}\n{PS_TRAILER}\n}}\nexit $global:SbxExit",
        crate::netcheck::PS_PROXY_PRELUDE
    )
}

/// The exit-code statement after the user's command (it is what error texts of `Write-Error`
/// would otherwise show as part of "their" statement).
const PS_TRAILER: &str = "$global:SbxExit=if($?){0}elseif($LASTEXITCODE){$LASTEXITCODE}else{1}";
/// Text of the wrapper's own position line in an error ("+ ... catch{};& {").
const PS_WRAPPER_MARK: &str = "catch{};& {";

/// Remove the wrapper from an error text: the trailer line that `Write-Error` shows as part of
/// its statement, and the "At line:1 char:N / + ...& { / + ~~~" position block of the wrapper.
pub fn scrub_wrapper(s: &str) -> String {
    let s = s
        .replace(&format!("\r\n{PS_TRAILER}"), "")
        .replace(&format!("\n{PS_TRAILER}"), "")
        .replace(PS_TRAILER, "");
    let lines: Vec<&str> = s.split_inclusive('\n').collect();
    let (mut out, mut i) = (String::new(), 0);
    while i < lines.len() {
        if lines[i].trim_end().starts_with("At line:1 char:") && lines.get(i + 1).is_some_and(|n| n.contains(PS_WRAPPER_MARK)) {
            i += 2;
            while lines.get(i).is_some_and(|n| n.starts_with('+') && n[1..].trim().chars().all(|c| c == '~')) {
                i += 1;
            }
            continue;
        }
        out.push_str(lines[i]);
        i += 1;
    }
    out
}

fn xml_unescape(s: &str) -> String {
    let s = s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&");
    // CLIXML writes special characters as `_xHHHH_` (one UTF-16 code unit)
    let b = s.as_bytes();
    let mut units: Vec<u16> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'_' && i + 7 <= b.len() && b[i + 1] == b'x' && b[i + 6] == b'_' {
            if let Some(u) = s.get(i + 2..i + 6).and_then(|h| u16::from_str_radix(h, 16).ok()) {
                units.push(u);
                i += 7;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or('\u{fffd}');
        let mut buf = [0u16; 2];
        units.extend_from_slice(ch.encode_utf16(&mut buf));
        i += ch.len_utf8();
    }
    String::from_utf16_lossy(&units)
}

/// powershell.exe writes its error stream as CLIXML (`#< CLIXML` + `<S S="Error">..</S>`) when it
/// ran with `-EncodedCommand` and stderr is a pipe. Return the plain text of the error records
/// (progress records are dropped); text that is not CLIXML is returned unchanged.
pub fn clixml_to_text(s: &str) -> String {
    if !s.starts_with("#< CLIXML") {
        return s.to_string();
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(p) = rest.find("<S S=\"Error\">") {
        let body = &rest[p + "<S S=\"Error\">".len()..];
        let end = body.find("</S>").unwrap_or(body.len());
        out.push_str(&xml_unescape(&body[..end]));
        rest = &body[end..];
    }
    out
}

fn build_command(kind: Kind, command: &str, cwd: &str) -> Result<Command, String> {
    let sys = system_root();
    let mut c;
    match kind {
        Kind::Run => {
            let utf16: Vec<u8> = powershell_script(command).encode_utf16().flat_map(u16::to_le_bytes).collect();
            let enc = base64(&utf16);
            if enc.len() > MAX_ENCODED_COMMAND {
                return Err(format!(
                    "the command is too long for -EncodedCommand ({} characters encoded, limit {MAX_ENCODED_COMMAND}); \
                     write it to a script file and run that",
                    enc.len()
                ));
            }
            c = Command::new(format!(r"{sys}\System32\WindowsPowerShell\v1.0\powershell.exe"));
            c.args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &enc]);
        }
        Kind::RunCmd => {
            if command.chars().count() > MAX_CMD_COMMAND {
                return Err(format!(
                    "the command is too long for cmd.exe (limit {MAX_CMD_COMMAND} characters; cmd stops at 8191); \
                     use `run` or write it to a script file"
                ));
            }
            c = Command::new(format!(r"{sys}\System32\cmd.exe"));
            c.raw_arg("/d /s /c").raw_arg(format!("\"{command}\""));
        }
    }
    c.current_dir(cwd)
        // not Stdio::null(): NUL can be closed to AppContainers;
        // the pipe is closed right after spawn instead
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    Ok(c)
}

fn creation_time_of(h: HANDLE) -> Option<u64> {
    let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    if unsafe { GetProcessTimes(h, &raw mut c, &raw mut e, &raw mut k, &raw mut u) } == 0 {
        return None;
    }
    Some((u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime))
}

/// `(pid, parent pid)` of every process.
fn process_list() -> Vec<(u32, u32)> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let Some(snap) = OwnedHandle::from_raw(snap) else { return Vec::new() };
    let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut out = Vec::new();
    let mut ok = unsafe { Process32FirstW(snap.as_raw(), &raw mut e) };
    while ok != 0 {
        out.push((e.th32ProcessID, e.th32ParentProcessID));
        ok = unsafe { Process32NextW(snap.as_raw(), &raw mut e) };
    }
    out
}

fn open_for_query(pid: u32, extra: u32) -> Option<OwnedHandle> {
    OwnedHandle::from_raw(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | extra, 0, pid) })
}

/// The root and all its descendants. A process counts as a child only when its parent id matches
/// AND it was created at or after the parent (protects against a reused parent id).
fn collect_tree(root_pid: u32, root_time: u64) -> Vec<(u32, u64)> {
    let list = process_list();
    let mut tree = vec![(root_pid, root_time)];
    let mut i = 0;
    while i < tree.len() {
        let (p, pt) = tree[i];
        for &(pid, ppid) in &list {
            if ppid == p && pid != p && !tree.iter().any(|t| t.0 == pid) {
                if let Some(ct) = open_for_query(pid, 0).and_then(|h| creation_time_of(h.as_raw())) {
                    if ct >= pt {
                        tree.push((pid, ct));
                    }
                }
            }
        }
        i += 1;
    }
    tree
}

/// End exactly these processes (children first, root last), each only if its creation time still
/// equals the recorded one. Returns the ids that were terminated.
fn kill_tree(tree: &[(u32, u64)]) -> Vec<u32> {
    let mut killed = Vec::new();
    for &(pid, created) in tree.iter().rev() {
        let Some(h) = open_for_query(pid, PROCESS_TERMINATE) else { continue };
        if creation_time_of(h.as_raw()) != Some(created) {
            continue;
        }
        if unsafe { TerminateProcess(h.as_raw(), 1) } != 0 {
            killed.push(pid);
        }
    }
    killed
}

/// Whether the process with this id and creation time is still running.
pub fn process_alive(pid: u32, created: u64) -> bool {
    let Some(h) = open_for_query(pid, 0) else { return false };
    let mut code = 0u32;
    creation_time_of(h.as_raw()) == Some(created)
        && unsafe { GetExitCodeProcess(h.as_raw(), &raw mut code) } != 0
        && code == 259
}

fn spawn_reader(mut r: impl Read + Send + 'static, buf: Arc<Mutex<Capped>>, done: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match r.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.lock().unwrap_or_else(|e| e.into_inner()).push(&chunk[..n]),
            }
        }
        done.store(true, Ordering::SeqCst);
    });
}

/// Run one command and wait for it (up to `timeout`). On a timeout the process tree is killed by
/// exact ids. Never panics; a start problem is in `spawn_error`.
pub fn run_command(kind: Kind, command: &str, cwd: &str, timeout: Duration) -> ExecResult {
    let started = Instant::now();
    let mut res = ExecResult {
        exit: None,
        timed_out: false,
        spawn_error: None,
        stdout: String::new(),
        stderr: String::new(),
        stdout_bytes: 0,
        stderr_bytes: 0,
        duration: Duration::ZERO,
        tree: Vec::new(),
        killed: Vec::new(),
    };
    let mut cmd = match build_command(kind, command, cwd) {
        Ok(c) => c,
        Err(e) => {
            res.spawn_error = Some(e);
            return res;
        }
    };
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            res.spawn_error = Some(format!("cannot start the command ({e}); cwd `{cwd}`"));
            res.duration = started.elapsed();
            return res;
        }
    };
    drop(child.stdin.take());
    let (out_buf, err_buf) = (Arc::new(Mutex::new(Capped::default())), Arc::new(Mutex::new(Capped::default())));
    let (out_done, err_done) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    match child.stdout.take() {
        Some(o) => spawn_reader(o, out_buf.clone(), out_done.clone()),
        None => out_done.store(true, Ordering::SeqCst),
    }
    match child.stderr.take() {
        Some(e) => spawn_reader(e, err_buf.clone(), err_done.clone()),
        None => err_done.store(true, Ordering::SeqCst),
    }
    let root_pid = child.id();
    let root_time = creation_time_of(child.as_raw_handle()).unwrap_or(0);
    let deadline = started + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                res.exit = st.code();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    res.timed_out = true;
                    res.tree = collect_tree(root_pid, root_time);
                    res.killed = kill_tree(&res.tree);
                    let _ = child.kill(); // in case the root time was unreadable and the root was skipped
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                res.spawn_error = Some(format!("waiting for the command failed: {e}"));
                break;
            }
        }
    }
    // let the readers drain what is still in the pipes; a background process that keeps a pipe
    // open must not hold the answer back
    let grace = Instant::now() + Duration::from_millis(if res.timed_out { 1500 } else { 600 });
    while !(out_done.load(Ordering::SeqCst) && err_done.load(Ordering::SeqCst)) && Instant::now() < grace {
        std::thread::sleep(Duration::from_millis(5));
    }
    let (o, e) = (out_buf.lock().unwrap_or_else(|x| x.into_inner()), err_buf.lock().unwrap_or_else(|x| x.into_inner()));
    res.stdout = o.text();
    res.stderr = if kind == Kind::Run { e.text_mapped(|s| scrub_wrapper(&clixml_to_text(&s))) } else { e.text() };
    (res.stdout_bytes, res.stderr_bytes) = (o.total, e.total);
    res.duration = started.elapsed();
    res
}

/// Text and error flag of a tool result.
pub fn format_result(r: &ExecResult, timeout_s: u64) -> (String, bool) {
    if let Some(e) = &r.spawn_error {
        return (format!("error: {e}"), true);
    }
    let head = if r.timed_out {
        format!("exit code: none (timed out after {timeout_s} s; the process tree was ended)")
    } else {
        format!("exit code: {}", r.exit.map_or_else(|| "unknown".to_string(), |c| c.to_string()))
    };
    let text = format!("{head}\nstdout:\n{}\nstderr:\n{}", r.stdout, r.stderr);
    (text, r.timed_out || r.exit != Some(0))
}

// ------------------------------------------------------------------ output shaping

/// Inline budget (characters, stdout + stderr) before the middle of the output is left out.
pub const INLINE_BUDGET: usize = 24_000;
/// Spill files kept in `shell-output`.
pub const SPILL_KEEP: usize = 20;

/// Remove ANSI/VT escape sequences (CSI, OSC up to BEL or ST, other ESC sequences) and fold
/// carriage-return progress: in a line only the text after the last lone `\r` stays (`\r\n` is
/// a normal line end).
pub fn clean_output(s: &str) -> String {
    let mut plain = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\u{1b}' {
            plain.push(c);
            continue;
        }
        match it.next() {
            Some('[') => {
                // parameters, intermediates, one final byte 0x40..=0x7E
                for n in it.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&n) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(n) = it.next() {
                    if n == '\u{7}' {
                        break;
                    }
                    if n == '\u{1b}' {
                        if it.peek() == Some(&'\\') {
                            it.next();
                        }
                        break;
                    }
                }
            }
            Some(n) if ('\u{20}'..='\u{2f}').contains(&n) => {
                // e.g. ESC ( B: intermediates, then one final character
                while it.peek().is_some_and(|p| ('\u{20}'..='\u{2f}').contains(p)) {
                    it.next();
                }
                it.next();
            }
            _ => {}
        }
    }
    if !plain.contains('\r') {
        return plain;
    }
    let mut out = String::with_capacity(plain.len());
    for line in plain.split_inclusive('\n') {
        let (body, eol) = match line.strip_suffix("\r\n") {
            Some(b) => (b, "\r\n"),
            None => match line.strip_suffix('\n') {
                Some(b) => (b, "\n"),
                None => (line, ""),
            },
        };
        let body = body.trim_end_matches('\r');
        out.push_str(body.rsplit('\r').next().unwrap_or(body));
        out.push_str(eol);
    }
    out
}

/// Largest char boundary at or below `i`.
fn floor_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Head and tail of one stream: about `keep` characters in total, 1/4 head and 3/4 tail, cut at
/// line boundaries where that loses at most half of a piece, and always at char boundaries. One
/// marker line sits in between. A text of at most `keep` characters is returned unchanged.
pub fn shorten(s: &str, keep: usize, where_full: &str) -> String {
    if s.chars().count() <= keep {
        return s.to_string();
    }
    let head_chars = keep / 4;
    let tail_chars = keep - head_chars;
    let byte_at = |n: usize| s.char_indices().nth(n).map_or(s.len(), |(i, _)| i);
    let mut head_end = byte_at(head_chars);
    if let Some(nl) = s[..head_end].rfind('\n') {
        if nl + 1 > head_end / 2 {
            head_end = nl + 1;
        }
    }
    let total_chars = s.chars().count();
    let mut tail_start = byte_at(total_chars - tail_chars).max(head_end);
    if tail_start > 0 && !s[..tail_start].ends_with('\n') {
        if let Some(nl) = s[tail_start..].find('\n') {
            if nl < (s.len() - tail_start) / 2 {
                tail_start += nl + 1;
            }
        }
    }
    tail_start = floor_boundary(s, tail_start);
    let middle = &s[head_end..tail_start];
    let lines = middle.matches('\n').count() + usize::from(!middle.is_empty() && !middle.ends_with('\n'));
    let mut out = String::with_capacity(keep * 4 + 200);
    out.push_str(&s[..head_end]);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("[... {lines} lines / {} bytes omitted; {where_full} ...]\n", middle.len()));
    out.push_str(&s[tail_start..]);
    out
}

/// Whether the cleaned streams are over the inline budget.
pub fn over_budget(stdout: &str, stderr: &str) -> bool {
    stdout.chars().count() + stderr.chars().count() > INLINE_BUDGET
}

/// Shape the two cleaned streams for the answer; `where_full` is the text of the marker that says
/// where the full output is. Within the budget both are returned as they are.
pub fn shape_streams(stdout: &str, stderr: &str, where_full: &str) -> (String, String) {
    let (a, b) = (stdout.chars().count(), stderr.chars().count());
    if a + b <= INLINE_BUDGET {
        return (stdout.to_string(), stderr.to_string());
    }
    let half = INLINE_BUDGET / 2;
    let (ka, kb) = if a <= half {
        (a, INLINE_BUDGET - a)
    } else if b <= half {
        (INLINE_BUDGET - b, b)
    } else {
        let ka = INLINE_BUDGET * a / (a + b);
        (ka, INLINE_BUDGET - ka)
    };
    (shorten(stdout, ka, where_full), shorten(stderr, kb, where_full))
}

static SPILL_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// `<sandbox home>\code-sbx\shell-output` (next to `mcp-shell.log`).
pub fn spill_dir(sandbox_home: &Path) -> PathBuf {
    sandbox_home.join("code-sbx").join("shell-output")
}

/// Write the full cleaned output to `dir\<timestamp>-<n>.txt`, then keep only the newest `keep`
/// files. Returns the absolute path of the new file.
pub fn write_spill(dir: &Path, stdout: &str, stderr: &str, keep: usize) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let stamp: String = utc_stamp().chars().filter(|c| c.is_ascii_digit() || *c == 'T' || *c == 'Z').collect();
    let text = format!("{stdout}\n--- stderr ---\n{stderr}");
    let mut last_err = String::new();
    for _ in 0..1000 {
        let n = SPILL_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
        let path = dir.join(format!("{stamp}-{n:04}.txt"));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                f.write_all(text.as_bytes()).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
                drop(f);
                rotate_spill(&dir, keep);
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => last_err = format!("cannot create {}: {e}", path.display()),
        }
        break;
    }
    Err(if last_err.is_empty() { "no free file name".to_string() } else { last_err })
}

/// Delete all but the newest `keep` `*.txt` files (names sort by time, then number).
fn rotate_spill(dir: &Path, keep: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut names: Vec<String> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.ends_with(".txt"))
        .collect();
    names.sort();
    let drop_n = names.len().saturating_sub(keep);
    for n in &names[..drop_n] {
        let _ = std::fs::remove_file(dir.join(n));
    }
}

/// Clean both streams and, unless `full_output`, shape them (writing the spill file when
/// something is left out). `spill` is the target folder, when known.
pub fn shape_result(r: &mut ExecResult, full_output: bool, spill: Option<&Path>) {
    r.stdout = clean_output(&r.stdout);
    r.stderr = clean_output(&r.stderr);
    if full_output || !over_budget(&r.stdout, &r.stderr) {
        return;
    }
    let where_full = match spill {
        Some(d) => match write_spill(d, &r.stdout, &r.stderr, SPILL_KEEP) {
            Ok(p) => format!("full output: {}", p.display()),
            Err(e) => format!("the full output could not be saved: {e}"),
        },
        None => "the full output could not be saved: no home folder".to_string(),
    };
    (r.stdout, r.stderr) = shape_streams(&r.stdout, &r.stderr, &where_full);
}

// ------------------------------------------------------------------ MCP protocol

const SUPPORTED_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const ROOTS_REQUEST_ID: &str = "sbx-roots-1";

#[derive(Debug, Clone)]
pub struct ToolCall {
    pub kind: Kind,
    pub command: String,
    pub cwd: String,
    pub timeout_s: u64,
    /// Skip the shortening: the cleaned output up to `OUTPUT_CAP` per stream.
    pub full_output: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutcome {
    pub text: String,
    pub is_error: bool,
}

type Runner = Box<dyn FnMut(&ToolCall) -> ToolOutcome>;

pub fn tools_json() -> String {
    let schema = |what: &str| {
        format!(
            "{{\"type\":\"object\",\"properties\":{{\"command\":{{\"type\":\"string\",\"description\":{}}},\
             \"cwd\":{{\"type\":\"string\",\"description\":\"Working directory: the project folder (default: the open workspace folder)\"}},\
             \"timeout_s\":{{\"type\":\"integer\",\"minimum\":1,\"maximum\":{MAX_TIMEOUT_S},\"description\":\"Timeout in seconds (default {DEFAULT_TIMEOUT_S}, max {MAX_TIMEOUT_S}); the process tree is ended on a timeout\"}},\
             \"full_output\":{{\"type\":\"boolean\",\"description\":\"true: return the whole output without shortening (default false)\"}}}},\
             \"required\":[\"command\"]}}",
            format_json_string(what)
        )
    };
    let common = "Returns the exit code, stdout and stderr (each capped at 1 MiB). Long output is shortened (start and end kept, the full text saved to a file named in the output); pass full_output=true to get it all. stdin is closed, so programs that wait for input fail at once.";
    let run = format!("Run a command with PowerShell 5.1 (powershell.exe -NoProfile). {TOOL_NOTE} {common}");
    let run_cmd = format!(
        "Run a command with cmd.exe (cmd /d /s /c). {TOOL_NOTE} In cmd use bare program names or X:\\ paths; \
         full paths under C:\\ or D:\\ fail here. Prefer `run`. {common}"
    );
    format!(
        "{{\"tools\":[{{\"name\":\"run\",\"description\":{},\"inputSchema\":{}}},{{\"name\":\"run_cmd\",\"description\":{},\"inputSchema\":{}}}]}}",
        format_json_string(&run),
        schema("The PowerShell command or script to run"),
        format_json_string(&run_cmd),
        schema("The cmd.exe command line to run")
    )
}

fn err_response(id: &str, code: i32, msg: &str) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code},\"message\":{}}}}}", format_json_string(msg))
}

fn ok_response(id: &str, result: &str) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}")
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if let Some(v) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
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

/// `file:///X:/dir` -> `X:\dir` (only local drive paths).
pub fn root_uri_to_path(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file:///")?;
    let p = percent_decode(rest).replace('/', "\\");
    let b = p.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then_some(p)
}

fn drive_prefix(p: &str) -> Option<String> {
    let b = p.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then(|| p[..2].to_ascii_uppercase())
}

fn timeout_secs(v: &Json) -> Option<u64> {
    let Json::Num(n) = v else { return None };
    let f = n.parse::<f64>().ok().filter(|f| f.is_finite())?;
    Some((f.ceil().max(1.0) as u64).min(MAX_TIMEOUT_S))
}

pub struct Server {
    /// `X:` of the workspace drive, when known.
    drive: Option<String>,
    roots_cwd: Option<String>,
    client_has_roots: bool,
    runner: Runner,
    /// Directory of the process when the server started (the fallback of the default cwd).
    process_cwd: Option<String>,
}

impl Server {
    pub fn new(drive: Option<String>, runner: Runner) -> Self {
        let process_cwd = std::env::current_dir()
            .ok()
            .map(|p| crate::strip_verbatim_prefix(&p).to_string_lossy().into_owned());
        Self { drive: drive.map(|d| d.trim_end_matches(['\\', '/']).to_ascii_uppercase()), roots_cwd: None, client_has_roots: false, runner, process_cwd }
    }

    #[cfg(test)]
    fn with_process_cwd(mut self, cwd: Option<&str>) -> Self {
        self.process_cwd = cwd.map(str::to_string);
        self
    }

    /// Roots of the client, else the process directory when it is on the workspace drive, else the
    /// drive root.
    pub fn default_cwd(&self) -> String {
        if let Some(r) = &self.roots_cwd {
            return r.clone();
        }
        let drive_root = self.drive.as_ref().map(|d| format!("{d}\\"));
        match (&self.drive, &self.process_cwd) {
            (Some(d), Some(c)) if drive_prefix(c).as_deref() == Some(d.as_str()) => c.clone(),
            (Some(_), _) => drive_root.unwrap_or_default(),
            (None, Some(c)) => c.clone(),
            (None, None) => ".".to_string(),
        }
    }

    /// Handle one incoming line; returns the lines to send back (responses and requests).
    pub fn handle_line(&mut self, line: &str) -> Vec<String> {
        let msg = match Json::parse(line.trim()) {
            Ok(m) => m,
            Err(e) => return vec![err_response("null", -32700, &format!("parse error: {e}"))],
        };
        if !msg.is_object() {
            return vec![err_response("null", -32600, "invalid request")];
        }
        let id = msg.get("id").filter(|i| !matches!(i, Json::Null)).map(Json::to_raw);
        let Some(method) = msg.get("method").and_then(Json::as_str) else {
            // a response to a request of ours (roots/list)
            if msg.get("id").and_then(Json::as_str) == Some(ROOTS_REQUEST_ID) {
                self.take_roots(&msg);
            }
            return Vec::new();
        };
        let params = msg.get("params");
        match (method, id) {
            ("initialize", Some(id)) => {
                let want = params.and_then(|p| p.get("protocolVersion")).and_then(Json::as_str);
                let version = want.filter(|v| SUPPORTED_VERSIONS.contains(v)).unwrap_or("2025-06-18");
                self.client_has_roots = params
                    .and_then(|p| p.get("capabilities"))
                    .and_then(|c| c.get("roots"))
                    .is_some_and(Json::is_object);
                let result = format!(
                    "{{\"protocolVersion\":\"{version}\",\"capabilities\":{{\"tools\":{{\"listChanged\":false}}}},\
                     \"serverInfo\":{{\"name\":\"sbx-shell\",\"version\":\"{}\"}},\"instructions\":{}}}",
                    crate::APP_VERSION,
                    format_json_string(RULE_TEXT)
                );
                vec![ok_response(&id, &result)]
            }
            ("notifications/initialized", None) => {
                if self.client_has_roots {
                    vec![format!("{{\"jsonrpc\":\"2.0\",\"id\":\"{ROOTS_REQUEST_ID}\",\"method\":\"roots/list\"}}")]
                } else {
                    Vec::new()
                }
            }
            ("ping", Some(id)) => vec![ok_response(&id, "{}")],
            ("tools/list", Some(id)) => vec![ok_response(&id, &tools_json())],
            ("tools/call", Some(id)) => vec![self.tools_call(&id, params)],
            (_, Some(id)) => vec![err_response(&id, -32601, &format!("method not found: {method}"))],
            (_, None) => Vec::new(), // notifications are ignored
        }
    }

    fn take_roots(&mut self, msg: &Json) {
        let first = msg
            .get("result")
            .and_then(|r| r.get("roots"))
            .and_then(Json::as_array)
            .and_then(|a| a.iter().find_map(|r| r.get("uri").and_then(Json::as_str).and_then(root_uri_to_path)));
        if first.is_some() {
            self.roots_cwd = first;
        }
    }

    fn tools_call(&mut self, id: &str, params: Option<&Json>) -> String {
        let name = params.and_then(|p| p.get("name")).and_then(Json::as_str).unwrap_or("");
        let kind = match name {
            "run" => Kind::Run,
            "run_cmd" => Kind::RunCmd,
            other => return err_response(id, -32602, &format!("unknown tool: {other}")),
        };
        let args = params.and_then(|p| p.get("arguments"));
        let outcome = self.prepare(kind, args).map_or_else(
            |text| ToolOutcome { text, is_error: true },
            |call| (self.runner)(&call),
        );
        let result = format!(
            "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":{}}}",
            format_json_string(&outcome.text),
            outcome.is_error
        );
        ok_response(id, &result)
    }

    fn prepare(&self, kind: Kind, args: Option<&Json>) -> Result<ToolCall, String> {
        let command = match args.and_then(|a| a.get("command")) {
            Some(Json::Str(s)) if !s.trim().is_empty() => s.clone(),
            _ => return Err("error: the required argument `command` (a non-empty string) is missing".into()),
        };
        let cwd = match args.and_then(|a| a.get("cwd")) {
            None | Some(Json::Null) => self.default_cwd(),
            Some(Json::Str(s)) if s.trim().is_empty() => self.default_cwd(),
            Some(Json::Str(s)) => s.clone(),
            Some(_) => return Err("error: `cwd` must be a string".into()),
        };
        let timeout_s = match args.and_then(|a| a.get("timeout_s")) {
            None | Some(Json::Null) => DEFAULT_TIMEOUT_S,
            Some(v) => timeout_secs(v).ok_or_else(|| "error: `timeout_s` must be a number".to_string())?,
        };
        let full_output = match args.and_then(|a| a.get("full_output")) {
            None | Some(Json::Null) => false,
            Some(Json::Bool(b)) => *b,
            Some(_) => return Err("error: `full_output` must be true or false".into()),
        };
        Ok(ToolCall { kind, command, cwd, timeout_s, full_output })
    }
}

/// The real runner: executes the command, logs the call (never the output) and formats the result.
pub fn exec_runner(log: Logger) -> Runner {
    let spill = std::env::var_os("USERPROFILE").map(|h| spill_dir(Path::new(&h)));
    Box::new(move |c: &ToolCall| {
        let mut r = run_command(c.kind, &c.command, &c.cwd, Duration::from_secs(c.timeout_s));
        shape_result(&mut r, c.full_output, spill.as_deref());
        let (text, is_error) = format_result(&r, c.timeout_s);
        let cmd_log = clip(&c.command, LOG_FIELD_MAX);
        log.line(&format!(
            "call tool={} command={} cwd={} exit={} duration_ms={} stdout_bytes={} stderr_bytes={} timed_out={}{}",
            c.kind.tool_name(),
            format_json_string(&cmd_log),
            format_json_string(&clip(&c.cwd, LOG_FIELD_MAX)),
            r.exit.map_or_else(|| "none".to_string(), |x| x.to_string()),
            r.duration.as_millis(),
            r.stdout_bytes,
            r.stderr_bytes,
            r.timed_out,
            r.spawn_error.as_ref().map_or(String::new(), |e| format!(" error={}", format_json_string(&clip(e, LOG_FIELD_MAX))))
        ));
        ToolOutcome { text, is_error }
    })
}

/// Read lines from `input`, answer on `output` until the input ends. A line over `MAX_LINE` bytes
/// is answered with an error and skipped.
pub fn serve(input: &mut impl BufRead, output: &mut impl Write, server: &mut Server) -> std::io::Result<()> {
    let mut raw = Vec::new();
    loop {
        raw.clear();
        if (&mut *input).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut raw)? == 0 {
            return Ok(());
        }
        if raw.len() > MAX_LINE && raw.last() != Some(&b'\n') {
            // skip the rest of the line without keeping it
            loop {
                raw.clear();
                let n = (&mut *input).take(64 * 1024).read_until(b'\n', &mut raw)?;
                if n == 0 || raw.last() == Some(&b'\n') {
                    break;
                }
            }
            output.write_all(err_response("null", -32600, "message too large (over 4 MiB)").as_bytes())?;
            output.write_all(b"\n")?;
            output.flush()?;
            continue;
        }
        let line = String::from_utf8_lossy(&raw);
        if line.trim().is_empty() {
            continue;
        }
        for out in server.handle_line(&line) {
            output.write_all(out.as_bytes())?;
            output.write_all(b"\n")?;
        }
        output.flush()?;
    }
}
fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

/// The `__mcp-shell` entry point. Exit code 0 when the client closed stdin, 3 for a refused start.
pub fn run(args: &[String]) -> i32 {
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    let log = Logger::new(home.as_deref().map(Logger::log_path));
    let facts = gather_start_facts();
    if let Err(why) = judge_start(&facts) {
        log.line(&format!("start-check REFUSED: {why} ({})", facts_line(&facts)));
        eprintln!("code-sbx __mcp-shell: refused to start: {why}");
        return REFUSED_EXIT;
    }
    log.line(&format!("start-check OK pid={} {}", std::process::id(), facts_line(&facts)));
    let mut server = Server::new(flag_value(args, "--drive"), exec_runner(Logger::new(home.as_deref().map(Logger::log_path))));
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let result = serve(&mut stdin.lock(), &mut stdout.lock(), &mut server);
    match result {
        Ok(()) => {
            log.line("stdin closed, exiting");
            0
        }
        Err(e) => {
            log.line(&format!("i/o error, exiting: {e}"));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    type Calls = Rc<RefCell<Vec<ToolCall>>>;

    fn fake_server(drive: Option<&str>) -> (Server, Calls) {
        let calls: Calls = Rc::new(RefCell::new(Vec::new()));
        let c2 = calls.clone();
        let runner: Runner = Box::new(move |c: &ToolCall| {
            c2.borrow_mut().push(c.clone());
            ToolOutcome { text: format!("ran {}", c.command), is_error: false }
        });
        (Server::new(drive.map(str::to_string), runner).with_process_cwd(Some(r"C:\Elsewhere")), calls)
    }

    fn one(s: &mut Server, line: &str) -> Json {
        let out = s.handle_line(line);
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(!out[0].contains('\n'), "one line per message");
        Json::parse(&out[0]).unwrap_or_else(|e| panic!("{e}: {}", out[0]))
    }

    #[test]
    fn initialize_ping_and_tools_list() {
        let (mut s, _) = fake_server(Some("X:"));
        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);
        assert_eq!(r.get("id").unwrap().as_i64(), Some(1));
        let res = r.get("result").unwrap();
        assert_eq!(res.get("protocolVersion").unwrap().as_str(), Some("2024-11-05"));
        assert_eq!(res.get("serverInfo").unwrap().get("name").unwrap().as_str(), Some("sbx-shell"));
        assert!(res.get("capabilities").unwrap().get("tools").is_some());
        // unknown versions get the newest one we know
        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#);
        assert_eq!(r.get("id").unwrap().as_str(), Some("a"));
        assert_eq!(r.get("result").unwrap().get("protocolVersion").unwrap().as_str(), Some("2025-06-18"));

        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
        assert_eq!(r.get("result"), Some(&Json::Obj(Vec::new())));

        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#);
        let tools = r.get("result").unwrap().get("tools").unwrap().as_array().unwrap();
        let names: Vec<_> = tools.iter().filter_map(|t| t.get("name").and_then(Json::as_str)).collect();
        assert_eq!(names, ["run", "run_cmd"]);
        for t in tools {
            let d = t.get("description").unwrap().as_str().unwrap();
            assert!(d.contains(TOOL_NOTE), "tool description carries the note");
            assert!(t.get("inputSchema").unwrap().get("required").is_some());
        }
        let cmd_desc = tools[1].get("description").unwrap().as_str().unwrap();
        assert!(cmd_desc.contains(r"full paths under C:\ or D:\ fail here"), "{cmd_desc}");
        assert!(!tools[0].get("description").unwrap().as_str().unwrap().contains(r"C:\ or D:\"));
    }

    #[test]
    fn notifications_are_ignored_and_unknown_requests_get_an_error() {
        let (mut s, _) = fake_server(None);
        assert!(s.handle_line(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}"#).is_empty());
        assert!(s.handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_empty());
        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":9,"method":"resources/list"}"#);
        assert_eq!(r.get("error").unwrap().get("code").unwrap().as_i64(), Some(-32601));
        let r = one(&mut s, "{not json");
        assert_eq!(r.get("error").unwrap().get("code").unwrap().as_i64(), Some(-32700));
        assert_eq!(r.get("id"), Some(&Json::Null));
        let r = one(&mut s, "[1]");
        assert_eq!(r.get("error").unwrap().get("code").unwrap().as_i64(), Some(-32600));
    }

    #[test]
    fn tools_call_passes_arguments_and_clamps_the_timeout() {
        let (mut s, calls) = fake_server(Some("X:"));
        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run","arguments":{"command":"git status","cwd":"X:\\proj","timeout_s":9999}}}"#);
        let res = r.get("result").unwrap();
        assert_eq!(res.get("isError"), Some(&Json::Bool(false)));
        assert_eq!(res.get("content").unwrap().as_array().unwrap()[0].get("text").unwrap().as_str(), Some("ran git status"));
        let c = calls.borrow()[0].clone();
        assert_eq!((c.kind, c.command.as_str(), c.cwd.as_str(), c.timeout_s), (Kind::Run, "git status", r"X:\proj", 600));

        one(&mut s, r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_cmd","arguments":{"command":"dir"}}}"#);
        let c = calls.borrow()[1].clone();
        assert_eq!((c.kind, c.timeout_s), (Kind::RunCmd, 120));
        assert_eq!(c.cwd, r"X:\", "no cwd: the process directory is elsewhere, so the drive root");

        one(&mut s, r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run","arguments":{"command":"x","timeout_s":0.2}}}"#);
        assert_eq!(calls.borrow()[2].timeout_s, 1);
    }

    #[test]
    fn bad_tool_calls_are_errors_and_run_nothing() {
        let (mut s, calls) = fake_server(None);
        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{}}}"#);
        assert_eq!(r.get("result").unwrap().get("isError"), Some(&Json::Bool(true)));
        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"command":"a","timeout_s":"x"}}}"#);
        assert_eq!(r.get("result").unwrap().get("isError"), Some(&Json::Bool(true)));
        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"a"}}}"#);
        assert_eq!(r.get("error").unwrap().get("code").unwrap().as_i64(), Some(-32602));
        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn roots_of_the_client_become_the_default_cwd() {
        let (mut s, calls) = fake_server(Some("X:"));
        one(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"roots":{"listChanged":true}}}}"#);
        let req = s.handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert_eq!(req.len(), 1);
        let rq = Json::parse(&req[0]).unwrap();
        assert_eq!(rq.get("method").unwrap().as_str(), Some("roots/list"));
        let id = rq.get("id").unwrap().to_raw();
        assert!(s.handle_line(&format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"roots":[{{"uri":"file:///x%3A/my%20proj","name":"p"}}]}}}}"#)).is_empty());
        one(&mut s, r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"command":"x"}}}"#);
        assert_eq!(calls.borrow()[0].cwd, r"x:\my proj");
        assert_eq!(root_uri_to_path("file:///C:/a/b").as_deref(), Some(r"C:\a\b"));
        assert_eq!(root_uri_to_path("file://server/share"), None);
        assert_eq!(root_uri_to_path("https://x"), None);
    }

    #[test]
    fn default_cwd_prefers_the_process_directory_on_the_workspace_drive() {
        let (s, _) = fake_server(Some("X:"));
        let s = s.with_process_cwd(Some(r"x:\proj\sub"));
        assert_eq!(s.default_cwd(), r"x:\proj\sub");
        let s = s.with_process_cwd(Some(r"D:\elsewhere"));
        assert_eq!(s.default_cwd(), r"X:\");
        let (s, _) = fake_server(None);
        assert_eq!(s.with_process_cwd(Some(r"D:\here")).default_cwd(), r"D:\here");
    }

    #[test]
    fn serve_answers_line_by_line_and_stops_at_the_end_of_input() {
        let (mut s, _) = fake_server(None);
        let input = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\r\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}";
        let mut out = Vec::new();
        serve(&mut input.as_bytes(), &mut out, &mut s).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].contains("\"id\":1") && lines[1].contains("\"id\":2"));
    }

    // ---- start check

    fn good() -> StartFacts {
        StartFacts {
            appcontainer: Ok(true),
            in_job: Ok(true),
            limit_flags: Ok(SANDBOX_LIMIT_FLAGS),
            ui_limits: Ok(SANDBOX_UI_LIMITS),
        }
    }

    #[test]
    fn the_start_check_accepts_only_the_sandbox_shape() {
        assert!(judge_start(&good()).is_ok());
        let cases: Vec<(&str, StartFacts)> = vec![
            ("not an AppContainer", StartFacts { appcontainer: Ok(false), ..good() }),
            ("token unreadable", StartFacts { appcontainer: Err("x".into()), ..good() }),
            ("no job", StartFacts { in_job: Ok(false), ..good() }),
            ("job unreadable", StartFacts { in_job: Err("x".into()), ..good() }),
            ("no KILL", StartFacts { limit_flags: Ok(0x400), ..good() }),
            ("no DIE", StartFacts { limit_flags: Ok(0x2000), ..good() }),
            ("breakaway", StartFacts { limit_flags: Ok(SANDBOX_LIMIT_FLAGS | JOB_OBJECT_LIMIT_BREAKAWAY_OK), ..good() }),
            ("silent breakaway", StartFacts { limit_flags: Ok(SANDBOX_LIMIT_FLAGS | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK), ..good() }),
            ("flags unreadable", StartFacts { limit_flags: Err("x".into()), ..good() }),
            ("ui 0", StartFacts { ui_limits: Ok(0), ..good() }),
            ("ui 0xBB", StartFacts { ui_limits: Ok(0xBB), ..good() }),
            ("ui unreadable", StartFacts { ui_limits: Err("x".into()), ..good() }),
        ];
        for (name, f) in cases {
            assert!(judge_start(&f).is_err(), "{name} must be refused");
        }
        // extra restrictions are fine
        assert!(judge_start(&StartFacts { ui_limits: Ok(0xFF), ..good() }).is_ok());
    }

    #[test]
    fn this_test_process_is_not_the_sandbox_so_the_start_is_refused() {
        // the unit tests run on the host: normal token, no sandbox job
        let f = gather_start_facts();
        let why = judge_start(&f).expect_err("must refuse outside the sandbox");
        assert!(why.contains("not an AppContainer"), "{why}");
        assert_eq!(f.appcontainer, Ok(false));
    }

    // ---- output caps and results

    #[test]
    fn output_is_capped_with_a_marker_and_counted() {
        let mut c = Capped::default();
        let chunk = vec![b'a'; 300_000];
        for _ in 0..5 {
            c.push(&chunk);
        }
        assert_eq!(c.data.len(), OUTPUT_CAP);
        assert_eq!(c.total, 1_500_000);
        assert!(c.truncated());
        let t = c.text();
        assert!(t.ends_with("[output truncated: the first 1048576 of 1500000 bytes are shown]"), "{}", &t[t.len() - 90..]);
        let mut small = Capped::default();
        small.push(b"hi");
        assert_eq!(small.text(), "hi");
    }

    #[test]
    fn results_show_exit_code_streams_and_the_error_flag() {
        let mk = |exit: Option<i32>, timed_out: bool| ExecResult {
            exit,
            timed_out,
            spawn_error: None,
            stdout: "out".into(),
            stderr: "err".into(),
            stdout_bytes: 3,
            stderr_bytes: 3,
            duration: Duration::ZERO,
            tree: Vec::new(),
            killed: Vec::new(),
        };
        let (t, e) = format_result(&mk(Some(0), false), 120);
        assert_eq!(t, "exit code: 0\nstdout:\nout\nstderr:\nerr");
        assert!(!e);
        assert!(format_result(&mk(Some(3), false), 120).1);
        let (t, e) = format_result(&mk(None, true), 5);
        assert!(e && t.starts_with("exit code: none (timed out after 5 s"), "{t}");
        let mut r = mk(None, false);
        r.spawn_error = Some("boom".into());
        assert_eq!(format_result(&r, 1), ("error: boom".to_string(), true));
    }

    #[test]
    fn the_wrapper_is_scrubbed_from_error_texts() {
        let raw = format!("Write-Error boom\n{PS_TRAILER} : boom\nAt line:1 char:163\n+ ... Encoding}}catch{{}};& {{\n+     ~~~\n    + CategoryInfo : x\n");
        assert_eq!(scrub_wrapper(&raw), "Write-Error boom : boom\n    + CategoryInfo : x\n");
        assert_eq!(scrub_wrapper("At line:1 char:1\n+ Get-Item x\n+ ~~~\n"), "At line:1 char:1\n+ Get-Item x\n+ ~~~\n");
    }

    #[test]
    fn oversized_input_lines_and_long_cmd_commands_are_refused() {
        let (mut s, _) = fake_server(None);
        let mut input = vec![b'x'; MAX_LINE + 10];
        input.push(b'\n');
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
        let mut out = Vec::new();
        serve(&mut input.as_slice(), &mut out, &mut s).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].contains("-32600") && lines[1].contains("\"id\":1"));
        assert!(build_command(Kind::RunCmd, &"a".repeat(MAX_CMD_COMMAND + 1), r"C:\").is_err());
        assert!(build_command(Kind::RunCmd, &"a".repeat(MAX_CMD_COMMAND), r"C:\").is_ok());
        assert_eq!(clip("abcdef", 3), "abc...");
        assert_eq!(clip("abc", 3), "abc");
    }

    #[test]
    fn clixml_error_records_become_plain_text() {
        let x = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><Obj S=\"progress\"><AV>Preparing</AV></Obj><S S=\"Error\">a &lt;b&gt;_x000D__x000A_</S><S S=\"Error\">c_x000D__x000A_</S></Objs>";
        assert_eq!(clixml_to_text(x), "a <b>\r\nc\r\n");
        assert_eq!(clixml_to_text("plain text"), "plain text");
        assert_eq!(clixml_to_text("#< CLIXML\r\n<Objs><Obj S=\"progress\"></Obj></Objs>"), "");
    }

    #[test]
    fn the_powershell_command_is_encoded_utf16_base64() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        let s = powershell_script("echo hi");
        assert!(s.contains("{\necho hi\n$global:SbxExit=") && s.contains("OutputEncoding") && s.ends_with("exit $global:SbxExit"));
        let too_long = "x".repeat(20_000);
        assert!(build_command(Kind::Run, &too_long, r"C:\").is_err());
    }

    // ---- output shaping

    fn exec(stdout: &str, stderr: &str) -> ExecResult {
        ExecResult {
            exit: Some(0),
            timed_out: false,
            spawn_error: None,
            stdout: stdout.into(),
            stderr: stderr.into(),
            stdout_bytes: 0,
            stderr_bytes: 0,
            duration: Duration::ZERO,
            tree: Vec::new(),
            killed: Vec::new(),
        }
    }

    fn spill_test_dir(name: &str) -> PathBuf {
        let d = std::env::current_dir().unwrap().join(".tmp").join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn the_cleaner_strips_escapes_and_folds_progress() {
        assert_eq!(clean_output("\u{1b}[31mred\u{1b}[0m \u{1b}[1;32mgreen\u{1b}[K"), "red green");
        assert_eq!(clean_output("a\u{1b}]0;title\u{7}b\u{1b}]8;;http://x\u{1b}\\c"), "abc");
        assert_eq!(clean_output("a\u{1b}(Bb\u{1b}=c"), "abc");
        assert_eq!(clean_output("10%\r50%\r100%\ndone\n"), "100%\ndone\n");
        assert_eq!(clean_output("one\r\ntwo\r\n"), "one\r\ntwo\r\n");
        assert_eq!(clean_output("p1\rp2\r\nx"), "p2\r\nx");
        assert_eq!(clean_output("abc\r"), "abc");
        assert_eq!(clean_output("plain \u{e4}\u{20ac}"), "plain \u{e4}\u{20ac}");
    }

    #[test]
    fn within_the_budget_nothing_changes() {
        let a = "x\n".repeat(6_000);
        let b = "y\n".repeat(6_000);
        assert_eq!(a.chars().count() + b.chars().count(), INLINE_BUDGET);
        let mut r = exec(&a, &b);
        shape_result(&mut r, false, None);
        assert_eq!((r.stdout.as_str(), r.stderr.as_str()), (a.as_str(), b.as_str()));
    }

    #[test]
    fn over_the_budget_head_and_tail_stay_with_a_marker() {
        let out: String = (1..=10_000).map(|i| format!("line {i:05}\n")).collect();
        let (o, e) = shape_streams(&out, "err\n", "full output: X:\\f.txt");
        assert_eq!(e, "err\n", "a small stream is kept whole");
        assert!(o.starts_with("line 00001\n") && o.ends_with("line 10000\n"), "{}", &o[o.len() - 30..]);
        let marker = o.lines().find(|l| l.starts_with("[... ")).expect("marker");
        assert!(marker.ends_with("; full output: X:\\f.txt ...]"), "{marker}");
        // counts: kept pieces + omitted = the original
        let kept: usize = o.lines().filter(|l| l.starts_with("line ")).count();
        let n: usize = marker.trim_start_matches("[... ").split(' ').next().unwrap().parse().unwrap();
        assert_eq!(kept + n, 10_000, "{marker}");
        let bytes: usize = marker.split(" / ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
        assert_eq!(o.len() - marker.len() - 1 + bytes, out.len());
        assert!(o.chars().count() <= INLINE_BUDGET - 4 + 120, "{}", o.chars().count());
        // the tail is the larger part
        let head_lines = o.lines().take_while(|l| l.starts_with("line ")).count();
        assert!(head_lines * 2 < kept, "{head_lines} of {kept}");
    }

    #[test]
    fn the_cut_never_splits_a_multibyte_char_and_a_long_line_is_cut_hard() {
        let euro = "\u{20ac}".repeat(40_000);
        let s = shorten(&euro, 1001, "w");
        assert!(s.contains("[... 1 lines / ") && s.chars().filter(|c| *c == '\u{20ac}').count() == 1001, "{}", s.chars().count());
        let mixed: String = "a\u{20ac}\u{1f600}".repeat(20_000);
        let s = shorten(&mixed, 999, "w");
        assert!(s.starts_with('a') && s.contains("omitted"));
        let line = format!("{}\n", "z".repeat(100_000));
        let s = shorten(&line, 4_000, "w");
        assert!(s.chars().count() < 4_200 && s.contains("lines /"), "{}", s.len());
    }

    #[test]
    fn the_spill_keeps_the_newest_twenty_files() {
        let dir = spill_test_dir("spill-rot");
        let mut paths = Vec::new();
        for i in 0..21 {
            paths.push(write_spill(&dir, &format!("out {i}"), "err", SPILL_KEEP).unwrap());
        }
        assert!(paths[0].is_absolute());
        assert!(!paths[0].exists(), "the oldest is gone");
        assert!(paths[1].exists() && paths[20].exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), SPILL_KEEP);
        let text = std::fs::read_to_string(&paths[20]).unwrap();
        assert_eq!(text, "out 20\n--- stderr ---\nerr");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_big_result_is_spilled_and_full_output_bypasses_the_shaping() {
        let dir = spill_test_dir("spill-big");
        let big = "0123456789\n".repeat(5_000);
        let mut r = exec(&big, "");
        shape_result(&mut r, false, Some(&dir));
        assert!(r.stdout.contains("omitted; full output: ") && r.stdout.chars().count() < 25_000, "{}", r.stdout.len());
        let files: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(files.len(), 1);
        assert!(std::fs::read_to_string(files[0].path()).unwrap().starts_with(&big));
        let mut r = exec(&big, "");
        shape_result(&mut r, true, Some(&dir));
        assert_eq!(r.stdout, big);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no new spill file");
        // an unwritable target is named in the marker and the output is still shaped
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let mut r = exec(&big, "");
        shape_result(&mut r, false, Some(&blocker.join("sub")));
        assert!(r.stdout.contains("could not be saved") && r.stdout.contains("omitted"), "{}", &r.stdout[..300]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_output_is_read_from_the_arguments() {
        let (mut s, calls) = fake_server(None);
        one(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","arguments":{"command":"a","full_output":true}}}"#);
        one(&mut s, r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"command":"a"}}}"#);
        assert!(calls.borrow()[0].full_output && !calls.borrow()[1].full_output);
        let r = one(&mut s, r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"command":"a","full_output":"yes"}}}"#);
        assert_eq!(r.get("result").unwrap().get("isError"), Some(&Json::Bool(true)));
        assert_eq!(calls.borrow().len(), 2);
    }

    // ---- real execution (host, plain processes; the sandbox is tested by the host test)

    fn scratch() -> String {
        std::env::current_dir().unwrap().to_string_lossy().into_owned()
    }

    #[test]
    fn run_cmd_runs_a_bare_command_and_reports_the_exit_code() {
        let r = run_command(Kind::RunCmd, "echo ok", &scratch(), Duration::from_secs(30));
        assert_eq!(r.exit, Some(0), "{r:?}");
        assert!(r.stdout.contains("ok") && !r.timed_out);
        let r = run_command(Kind::RunCmd, "exit 7", &scratch(), Duration::from_secs(30));
        assert_eq!(r.exit, Some(7));
        let (_, is_err) = format_result(&r, 30);
        assert!(is_err);
        // stderr is separate, stdin is closed
        let r = run_command(Kind::RunCmd, "echo e 1>&2 & set /p x= & echo done", &scratch(), Duration::from_secs(30));
        assert!(r.stderr.contains('e'), "{r:?}");
        let r = run_command(Kind::RunCmd, "echo x", r"Q:\no\such\dir", Duration::from_secs(5));
        assert!(r.spawn_error.is_some(), "a missing cwd is a start error: {r:?}");
    }

    #[test]
    fn run_executes_powershell_with_utf8_output_and_the_exit_code_of_the_last_statement() {
        let r = run_command(Kind::Run, "Write-Output 'h\u{e4}llo'", &scratch(), Duration::from_secs(60));
        assert_eq!(r.exit, Some(0), "{r:?}");
        assert!(r.stdout.contains("h\u{e4}llo"), "{:?}", r.stdout);
        let r = run_command(Kind::Run, "cmd /c exit 3", &scratch(), Duration::from_secs(60));
        assert_eq!(r.exit, Some(3), "{r:?}");
        let r = run_command(Kind::Run, "Write-Error boom", &scratch(), Duration::from_secs(60));
        assert_eq!(r.exit, Some(1));
        assert!(r.stderr.contains("boom") && !r.stderr.contains("CLIXML"), "{:?}", r.stderr);
        let r = run_command(Kind::Run, "exit 5", &scratch(), Duration::from_secs(60));
        assert_eq!(r.exit, Some(5));
    }

    #[test]
    fn a_big_output_is_capped_while_the_command_still_finishes() {
        // about 3.5 MB on stdout in few, long lines (cmd's per-line cost dominates under load)
        let line = "0123456789".repeat(100);
        let r = run_command(
            Kind::RunCmd,
            &format!("for /l %i in (1,1,3500) do @echo {line}"),
            &scratch(),
            Duration::from_secs(120),
        );
        assert_eq!(
            r.exit,
            Some(0),
            "timed_out={} elapsed={:?} spawn_error={:?} stdout_bytes={} stderr_bytes={} stderr={:?} killed={:?}",
            r.timed_out,
            r.duration,
            r.spawn_error,
            r.stdout_bytes,
            r.stderr_bytes,
            r.stderr,
            r.killed
        );
        assert!(r.stdout_bytes > 3_000_000, "{}", r.stdout_bytes);
        assert!(r.stdout.contains("[output truncated"), "marker present");
        assert!(r.stdout.len() < OUTPUT_CAP + 200);
    }

    #[test]
    fn a_timeout_ends_the_whole_process_tree_by_exact_id() {
        let t0 = Instant::now();
        let r = run_command(Kind::RunCmd, "ping -n 60 127.0.0.1 >nul", &scratch(), Duration::from_secs(1));
        assert!(r.timed_out && r.exit.is_none(), "{r:?}");
        assert!(t0.elapsed() < Duration::from_secs(15), "{:?}", t0.elapsed());
        assert!(r.tree.len() >= 2, "cmd and its ping child were found: {:?}", r.tree);
        assert!(r.killed.len() >= 2, "cmd and ping were ended: {r:?}");
        std::thread::sleep(Duration::from_millis(200));
        for (pid, created) in &r.tree {
            assert!(!process_alive(*pid, *created), "pid {pid} is still alive");
        }
        assert!(format_result(&r, 1).1, "a timeout is an error result");
    }

    #[test]
    fn a_reused_id_is_not_killed() {
        // the recorded creation time does not match the live process: nothing is terminated
        let me = std::process::id();
        assert!(kill_tree(&[(me, 1)]).is_empty());
        assert!(!process_alive(me, 1));
    }

    #[test]
    fn the_log_is_capped_and_never_contains_output() {
        let dir = std::env::current_dir().unwrap().join(".tmp").join(format!("mcp-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = Logger::log_path(&dir);
        let log = Logger::new(Some(path.clone()));
        log.line("hello\nworld");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.trim_end().ends_with("hello world") && text.starts_with("20"), "{text}");
        let big = "x".repeat(10_000);
        for _ in 0..40 {
            log.line(&big);
        }
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size < LOG_CAP + 20_000, "{size}");
        let mut old = path.clone().into_os_string();
        old.push(".1");
        assert!(PathBuf::from(old).is_file(), "rolled once");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::drive;
    use crate::env_host_tests::{TmpGuard, project_tmp};
    use crate::download::PYTHON_ASSET;
    use crate::session::{PROBE_EXE_NAME, Session, SessionOptions, teardown_problems};
    use std::sync::mpsc;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn bin_exe() -> PathBuf {
        let p = root().join("target").join("debug").join("code-sbx.exe");
        assert!(p.is_file(), "build the bin first (cargo build): {}", p.display());
        p
    }

    struct Chat {
        stdin: Option<std::fs::File>,
        rx: mpsc::Receiver<String>,
        next_id: i64,
    }

    impl Chat {
        fn send(&mut self, line: &str) {
            let f = self.stdin.as_mut().expect("stdin open");
            writeln!(f, "{line}").expect("write to the server");
            f.flush().expect("flush");
        }

        fn recv(&self, secs: u64) -> Json {
            let l = self.rx.recv_timeout(Duration::from_secs(secs)).expect("no answer from the server in time");
            Json::parse(&l).unwrap_or_else(|e| panic!("{e}: {l}"))
        }

        fn request(&mut self, method: &str, params: &str, secs: u64) -> Json {
            self.next_id += 1;
            let id = self.next_id;
            self.send(&format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{params}}}"));
            let r = self.recv(secs);
            assert_eq!(r.get("id").and_then(Json::as_i64), Some(id), "{}", r.to_raw());
            r
        }

        /// `(text, isError, wall time)` of one tools/call.
        fn tool(&mut self, name: &str, args: &str, secs: u64) -> (String, bool, Duration) {
            let t0 = Instant::now();
            let r = self.request("tools/call", &format!("{{\"name\":\"{name}\",\"arguments\":{args}}}"), secs);
            let res = r.get("result").unwrap_or_else(|| panic!("no result: {}", r.to_raw()));
            let text = res.get("content").and_then(Json::as_array).and_then(|c| c[0].get("text")).and_then(Json::as_str).unwrap().to_string();
            let is_err = res.get("isError") == Some(&Json::Bool(true));
            println!("tool {name} {args} -> isError={is_err} in {:?}\n{text}\n", t0.elapsed());
            (text, is_err, t0.elapsed())
        }
    }

    /// `sbx-shell` (a plain session process, no IDE server NODE_OPTIONS) gets node, npm and npx on PATH and the
    /// npm cache/prefix variables: `npm --version`, `npx --version`, `npm config get cache` and a global prefix.
    #[test]
    #[ignore = "host: sbx-shell runs npm"]
    fn host_sbx_shell_gets_the_npm_environment() {
        use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET, NPM_ASSET};
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let cache = root().join(".tmp").join("m005-cache");
        let (node, lic) = (cache.join(NODE_ASSET.filename), cache.join(NODE_LICENSE_ASSET.filename));
        let npm_tgz = root().join(".tmp").join("m022-cache").join(NPM_ASSET.filename);
        assert!(node.is_file() && lic.is_file() && npm_tgz.is_file(), "offline cache incomplete");
        let top = project_tmp("m022-sbx-shell");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        crate::setup::install_npm(&dist, &npm_tgz).expect("install npm");
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        let drive_root = session.drive_root.clone();
        let exe = dist.join("tools").join(PROBE_EXE_NAME);
        let cmdline = crate::join_win32_args(&[&exe.to_string_lossy(), MCP_SHELL_ARG, "--drive", &format!("{letter}:")]);
        let mut proc = session.spawn_stdio(&exe, &cmdline, Path::new(&drive_root)).expect("start the server");
        let (tx, rx) = mpsc::channel();
        let out = proc.stdout.take().unwrap();
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let err = proc.stderr.take().unwrap();
        std::thread::spawn(move || for _ in std::io::BufReader::new(err).lines().map_while(Result::ok) {});
        let mut chat = Chat { stdin: proc.stdin.take(), rx, next_id: 0 };
        chat.request("initialize", r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"host-test","version":"1"}}"#, 60);
        chat.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        let mut results = Vec::new();
        for (cmd, want) in [
            ("npm --version", "12.2.3".to_string()),
            ("npx --version", "12.2.3".to_string()),
            ("node -e \"console.log(1+1)\"", "2".to_string()),
            ("npm config get cache", format!("{letter}:\\.npm\\cache")),
            ("npm config get prefix", format!("{letter}:\\.npm\\global")),
            ("$env:NODE_OPTIONS + '|'", "|".to_string()),
        ] {
            let js = format_json_string(cmd);
            let (t, e, _) = chat.tool("run", &format!("{{\"command\":{js}}}"), 180);
            results.push((cmd, e, t.contains(&want), t));
        }
        chat.stdin = None;
        drop(proc.stdin.take());
        unsafe { WaitForSingleObject(proc.process.as_raw(), 15_000) };
        let outcomes = session.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(session);
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        for (cmd, e, ok, t) in &results {
            assert!(!e && *ok, "sbx-shell `{cmd}`: {t}");
        }
    }
    #[test]
    #[ignore = "host: sbx-shell in a real session"]
    fn host_sbx_shell_runs_inside_the_sandbox_and_tears_down_byte_identical() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let top = project_tmp("m009-mcp-shell");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();

        // refusal outside the sandbox: the real binary on the host exits 3 and says why
        let refused = Command::new(bin_exe())
            .arg(MCP_SHELL_ARG)
            .stdin(Stdio::null())
            .output()
            .expect("run the bin on the host");
        assert_eq!(refused.status.code(), Some(REFUSED_EXIT), "{}", String::from_utf8_lossy(&refused.stderr));
        assert!(String::from_utf8_lossy(&refused.stderr).contains("not an AppContainer"));

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        let drive_root = session.drive_root.clone();

        // optional Python from the offline cache (arrives under tools\ with the sandbox grants)
        let py_tar = root().join(".tmp").join("m005-cache").join(PYTHON_ASSET.filename);
        let have_python = py_tar.is_file() && crate::setup::install_python(&dist, &py_tar).is_ok();
        println!("python installed for the test: {have_python}");

        // the seeding the launch does, for the staged exe
        let exe = dist.join("tools").join(PROBE_EXE_NAME);
        let home = crate::env_block::sandbox_home_dir(&dist);
        let seeded = crate::mcp_seed::seed_sbx_shell(&home, &exe, &drive_root, Default::default());
        println!("{seeded:#?}");
        assert!(seeded.iter().all(|l| !l.contains("WARNING")), "{seeded:?}");

        let cmdline = crate::join_win32_args(&[&exe.to_string_lossy(), MCP_SHELL_ARG, "--drive", &format!("{letter}:")]);
        let mut proc = session.spawn_stdio(&exe, &cmdline, Path::new(&drive_root)).expect("start the server");
        let pid = proc.pid;
        let (tx, rx) = mpsc::channel();
        let out = proc.stdout.take().unwrap();
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let err = proc.stderr.take().unwrap();
        let err_text = Arc::new(Mutex::new(String::new()));
        let err2 = err_text.clone();
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                err2.lock().unwrap().push_str(&format!("{l}\n"));
            }
        });
        let mut chat = Chat { stdin: proc.stdin.take(), rx, next_id: 0 };
        assert!(session.job.live_pids().unwrap().contains(&pid), "the server is a job process");

        // MCP handshake and tool list
        let init = chat.request("initialize", r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"host-test","version":"1"}}"#, 60);
        assert_eq!(init.get("result").unwrap().get("serverInfo").unwrap().get("name").unwrap().as_str(), Some("sbx-shell"), "stderr: {}", err_text.lock().unwrap());
        chat.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        let list = chat.request("tools/list", "{}", 30);
        assert_eq!(list.get("result").unwrap().get("tools").unwrap().as_array().unwrap().len(), 2);
        assert_eq!(chat.request("ping", "{}", 30).get("result"), Some(&Json::Obj(Vec::new())));

        // run (PowerShell): echo, default cwd = the workspace drive, exit code of the last statement
        let ds = format!("{letter}:\\\\");
        let (t, e, _) = chat.tool("run", r#"{"command":"echo ok"}"#, 120);
        assert!(!e && t.starts_with("exit code: 0") && t.contains("ok"), "{t}");
        let (t, e, _) = chat.tool("run", &format!(r#"{{"command":"(Get-Location).Path","cwd":"{ds}"}}"#), 120);
        assert!(!e && t.to_ascii_uppercase().contains(&format!("{letter}:\\").to_ascii_uppercase()), "{t}");
        let (t, e, _) = chat.tool("run", r#"{"command":"(Get-Location).Path"}"#, 120);
        assert!(!e && t.to_ascii_uppercase().contains(&format!("{letter}:\\").to_ascii_uppercase()), "default cwd is the drive: {t}");
        let (t, e, _) = chat.tool("run", r#"{"command":"cmd /c exit 3"}"#, 120);
        assert!(e && t.starts_with("exit code: 3"), "{t}");
        let (t, e, _) = chat.tool("run", r#"{"command":"Write-Error boom"}"#, 120);
        assert!(e && t.contains("boom") && !t.contains("CLIXML") && !t.contains("SbxExit") && !t.contains("catch{}"), "{t}");
        let (t, e, _) = chat.tool("run", r#"{"command":"\"hällo €\""}"#, 120);
        assert!(!e && t.contains("h\u{e4}llo \u{20ac}"), "UTF-8 output: {t}");
        if have_python {
            let (t, e, _) = chat.tool("run", r#"{"command":"python --version"}"#, 120);
            assert!(!e && t.contains("Python 3."), "{t}");
        }
        // the host secret stays unreachable from a command (isolation holds for children)
        let secret = root().join(".tmp").join("mock-host").join("secret.txt");
        if secret.is_file() {
            let js = format_json_string(&format!("Get-Content -LiteralPath '{}'", secret.display()));
            let (t, e, _) = chat.tool("run", &format!("{{\"command\":{js}}}"), 120);
            assert!(e, "reading the host secret must fail: {t}");
        }

        // run_cmd with a bare program name and with a failing command
        let (t, e, _) = chat.tool("run_cmd", r#"{"command":"whoami"}"#, 120);
        assert!(!e && t.starts_with("exit code: 0"), "{t}");
        let (t, e, _) = chat.tool("run_cmd", r#"{"command":"echo cmd-ok & exit 4"}"#, 120);
        assert!(e && t.starts_with("exit code: 4") && t.contains("cmd-ok"), "{t}");

        // timeout: the whole tree is ended, nothing is left in the job except the server
        let mut before_pids = session.job.live_pids().unwrap();
        before_pids.sort_unstable();
        let (t, e, took) = chat.tool("run", r#"{"command":"Start-Sleep -Seconds 120","timeout_s":3}"#, 60);
        assert!(e && t.contains("timed out after 3 s"), "{t}");
        assert!(took < Duration::from_secs(30), "{took:?}");
        let until = Instant::now() + Duration::from_secs(10);
        let after = loop {
            let mut a = session.job.live_pids().unwrap();
            a.sort_unstable();
            if a.iter().all(|p| before_pids.contains(p)) || Instant::now() > until {
                break a;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        assert!(after.iter().all(|p| before_pids.contains(p)), "the timed-out tree is gone: before {before_pids:?}, after {after:?}");
        let (t, e, _) = chat.tool("run_cmd", r#"{"command":"powershell -NoProfile -Command Start-Sleep 100","timeout_s":4}"#, 60);
        assert!(e && t.contains("timed out"), "{t}");
        std::thread::sleep(Duration::from_millis(500));
        let mut after2 = session.job.live_pids().unwrap();
        after2.sort_unstable();
        assert!(after2.iter().all(|p| before_pids.contains(p)), "cmd and the PowerShell child are gone: before {before_pids:?}, after {after2:?}");

        // log: start check and calls, no output contents
        let log = std::fs::read_to_string(Logger::log_path(&home)).expect("the server wrote its log");
        println!("{log}");
        assert!(log.contains("start-check OK") && log.contains("appcontainer=1") && log.contains("ui=0xFF"), "{log}");
        assert!(log.contains("tool=run ") && log.contains("tool=run_cmd ") && log.contains("timed_out=true"), "{log}");
        assert!(!log.contains("cmd-ok\r") && !log.contains("stdout:"), "no output contents in the log");

        // closing stdin ends the server cleanly
        chat.stdin = None;
        drop(proc.stdin.take());
        let waited = unsafe { WaitForSingleObject(proc.process.as_raw(), 15_000) };
        assert_eq!(waited, 0, "the server exits when stdin closes");
        let mut code = 0u32;
        unsafe { windows_sys::Win32::System::Threading::GetExitCodeProcess(proc.process.as_raw(), &raw mut code) };
        assert_eq!(code, 0);

        // teardown byte-identical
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

    /// Environment of a process (host side, read-only): PEB -> process parameters -> environment block.
    fn read_process_env(pid: u32) -> Result<Vec<(String, String)>, String> {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
        let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        let h = crate::OwnedHandle::from_raw(raw).ok_or_else(|| format!("OpenProcess({pid}): {}", crate::last_win32_error()))?;
        type Nt = unsafe extern "system" fn(windows_sys::Win32::Foundation::HANDLE, u32, *mut std::ffi::c_void, u32, *mut u32) -> i32;
        let addr = crate::job::ntdll_proc(c"NtQueryInformationProcess").ok_or("no NtQueryInformationProcess")?;
        let nt: Nt = unsafe { std::mem::transmute(addr) };
        let mut pbi = [0usize; 6];
        let st = unsafe { nt(h.as_raw(), 0, pbi.as_mut_ptr().cast(), 48, std::ptr::null_mut()) };
        if st != 0 {
            return Err(format!("NtQueryInformationProcess 0x{:08X}", st as u32));
        }
        let rd = |at: usize, buf: &mut [u8]| -> Result<(), String> {
            let mut n = 0usize;
            let ok = unsafe { ReadProcessMemory(h.as_raw(), at as *const _, buf.as_mut_ptr().cast(), buf.len(), &raw mut n) };
            if ok == 0 || n != buf.len() { Err(format!("ReadProcessMemory({at:#x}): {}", crate::last_win32_error())) } else { Ok(()) }
        };
        let word = |at: usize| -> Result<usize, String> {
            let mut b = [0u8; 8];
            rd(at, &mut b)?;
            Ok(usize::from_le_bytes(b))
        };
        let params = word(pbi[1] + 0x20)?; // PEB.ProcessParameters
        let env_ptr = word(params + 0x80)?; // RTL_USER_PROCESS_PARAMETERS.Environment
        let env_size = word(params + 0x3F0)?; // .EnvironmentSize
        if env_ptr == 0 || env_size == 0 || env_size > 1 << 20 {
            return Err(format!("odd environment block ({env_ptr:#x}, {env_size})"));
        }
        let mut bytes = vec![0u8; env_size];
        rd(env_ptr, &mut bytes)?;
        let wide: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        Ok(wide
            .split(|c| *c == 0)
            .take_while(|e| !e.is_empty())
            .filter_map(|e| {
                let s = String::from_utf16_lossy(e);
                let i = s.get(1..)?.find('=')? + 1;
                Some((s[..i].to_string(), s[i + 1..].to_string()))
            })
            .collect())
    }

    /// The REAL launch flow (`run_parts`: link pipe, IDE server with its real arguments, relay, bridge,
    /// tunnel, window) with the link confirmation dialog answered by the test (never shown) and ShellExecuteW replaced
    /// by a recorder. The environment the server really gives the extension host (the same function the
    /// terminals use) is read from the running process and must keep our BROWSER and `tools\link` on PATH;
    /// with exactly that environment Python's webbrowser, the rundll32 shim (cmd, PowerShell) and sbx-shell
    /// each produce one request at the host. A GUI terminal cannot be driven headless; the extension host
    /// environment is the closest real path.
    #[test]
    #[ignore = "host: real launch flow, link opener"]
    fn host_real_flow_server_env_keeps_our_browser_and_requests_reach_the_host() {
        use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET, REH_ASSET, WEBVIEW2_ASSET};
        use crate::netutil::NetLog;
        use crate::open::{PartsInfo, WindowProbe, run_parts};
        use crate::window::WindowControl;
        use std::sync::atomic::Ordering;
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let cache = root().join(".tmp").join("m005-cache");
        let (node, lic, reh, wv2, py) = (
            cache.join(NODE_ASSET.filename),
            cache.join(NODE_LICENSE_ASSET.filename),
            cache.join(REH_ASSET.filename),
            cache.join(WEBVIEW2_ASSET.filename),
            cache.join(PYTHON_ASSET.filename),
        );
        assert!(node.is_file() && lic.is_file() && reh.is_file() && wv2.is_file() && py.is_file(), "offline cache incomplete");
        let top = project_tmp("m009-link-flow");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        crate::setup::install_reh(&dist, &reh).expect("install reh");
        crate::setup::install_webview2_loader(&dist, &wv2).expect("install webview2 loader");
        crate::setup::install_python(&dist, &py).expect("install python");

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        let control = WindowControl::new();
        control.set_silent();
        let probe = WindowProbe { auto_answer: Some(true), ..WindowProbe::default() };
        let info = Arc::new(Mutex::new(PartsInfo::default()));
        let log = NetLog::new(Some(&top.join("net.log")));
        let helper = crate::link::browser_env_value(&dist);
        let link_dir = crate::link::link_tools_dir(&dist).to_string_lossy().to_lowercase();

        let driver = |session: &Session, control: &Arc<WindowControl>| -> Result<(), String> {
            let until = Instant::now() + Duration::from_secs(180);
            while !control.ready.load(Ordering::SeqCst) {
                if control.nav_failed.load(Ordering::SeqCst) || control.closed.load(Ordering::SeqCst) || Instant::now() > until {
                    return Err("the workbench did not load".into());
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            // the extension host (VSCODE_HANDLES_UNCAUGHT_ERRORS is set by the same server function that builds
            // the terminal environment)
            let until = Instant::now() + Duration::from_secs(120);
            let host_env = loop {
                let found: Vec<(u32, Vec<(String, String)>)> = session
                    .job
                    .live_pids()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|pid| read_process_env(pid).ok().map(|e| (pid, e)))
                    .filter(|(_, e)| e.iter().any(|(k, _)| k == "VSCODE_HANDLES_UNCAUGHT_ERRORS"))
                    .collect();
                if let Some(f) = found.into_iter().next() {
                    break f;
                }
                if Instant::now() > until {
                    return Err("no extension host process with the server environment appeared".into());
                }
                std::thread::sleep(Duration::from_millis(500));
            };
            let get = |k: &str| host_env.1.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone());
            let browser = get("BROWSER").ok_or("extension host env has no BROWSER")?;
            println!("extension host pid {}: BROWSER={browser}", host_env.0);
            if !browser.eq_ignore_ascii_case(&helper) || browser.to_lowercase().contains("browser.cmd") {
                return Err(format!("BROWSER is not our helper: {browser}"));
            }
            let path = get("PATH").ok_or("no PATH")?;
            let lp = path.to_lowercase();
            let (i_link, i_sys) = (lp.find(&link_dir), lp.find(r"\system32"));
            if !(i_link.is_some() && i_sys.is_some() && i_link < i_sys) {
                return Err(format!("tools\\link is not before System32 on PATH: {path}"));
            }
            let pipe = get(crate::link::LINK_PIPE_ENV).ok_or("no CODESBX_LINK_PIPE")?;
            if !pipe.starts_with("codesbx-link-") {
                return Err(format!("odd link pipe name {pipe}"));
            }
            let extras = [("BROWSER", browser.as_str()), ("PATH", path.as_str()), (crate::link::LINK_PIPE_ENV, pipe.as_str())];

            let opened = || control.opened.lock().unwrap().clone();
            let expect = |n: usize| -> Result<(), String> {
                let until = Instant::now() + Duration::from_secs(20);
                while opened().len() < n {
                    if Instant::now() > until {
                        return Err(format!("expected {n} link request(s), got {:?}", opened()));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                std::thread::sleep(Duration::from_millis(1800)); // the cooldown after a dialog
                Ok(())
            };
            let sys = Path::new(r"C:\Windows\System32");
            let pyexe = dist.join("tools").join("python").join("python.exe");
            let cl = |exe: &Path, args: &[&str]| {
                let mut all = vec![exe.to_str().unwrap()];
                all.extend_from_slice(args);
                crate::join_win32_args(&all)
            };
            // 1. Python's webbrowser
            let (c, o) = session.run_command_with_env(&pyexe, &cl(&pyexe, &["-c", "import webbrowser; print(webbrowser.open('https://py.example/x'))"]), 60, &extras)?;
            println!("python: {c} {o:?}");
            if c != 0 || !o.trim().ends_with("True") {
                return Err(format!("python webbrowser: exit {c} {o}"));
            }
            expect(1)?;
            // 2. rundll32 shim from cmd and from PowerShell
            let cmd = sys.join("cmd.exe");
            let (c, o) = session.run_command_with_env(&cmd, &cl(&cmd, &["/c", "rundll32", "url.dll,FileProtocolHandler", "https://cmd.example/"]), 60, &extras)?;
            println!("cmd rundll32: {c} {o:?}");
            expect(2)?;
            let ps = sys.join(r"WindowsPowerShell\v1.0\powershell.exe");
            let (c, o) = session.run_command_with_env(&ps, &cl(&ps, &["-NoProfile", "-Command", "rundll32 \"url.dll,FileProtocolHandler\" https://ps.example/"]), 60, &extras)?;
            println!("powershell rundll32: {c} {o:?}");
            expect(3)?;
            // 3. sbx-shell started with the same environment (as agy's hub would)
            let exe = dist.join("tools").join(PROBE_EXE_NAME);
            let cmdline = crate::join_win32_args(&[&exe.to_string_lossy(), MCP_SHELL_ARG, "--drive", &format!("{letter}:")]);
            let mut proc = session.spawn_stdio_env(&exe, &cmdline, Path::new(&session.drive_root), &extras)?;
            let (tx, rx) = mpsc::channel();
            let out = proc.stdout.take().unwrap();
            std::thread::spawn(move || {
                for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
            });
            let err = proc.stderr.take().unwrap();
            std::thread::spawn(move || for _ in std::io::BufReader::new(err).lines().map_while(Result::ok) {});
            let mut chat = Chat { stdin: proc.stdin.take(), rx, next_id: 0 };
            chat.request("initialize", r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"host-test","version":"1"}}"#, 60);
            chat.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
            let js = format_json_string("python -c \"import webbrowser; print(webbrowser.open('https://sbx1.example/'))\"");
            let (t, e, _) = chat.tool("run", &format!("{{\"command\":{js}}}"), 120);
            if e || !t.contains("True") {
                return Err(format!("sbx-shell python webbrowser: {t}"));
            }
            expect(4)?;
            let js = format_json_string("rundll32 url.dll,FileProtocolHandler https://sbx2.example/");
            let (t, e, _) = chat.tool("run", &format!("{{\"command\":{js}}}"), 120);
            if e {
                return Err(format!("sbx-shell rundll32: {t}"));
            }
            expect(5)?;
            chat.stdin = None;
            drop(proc.stdin.take());
            unsafe { WaitForSingleObject(proc.process.as_raw(), 15_000) };
            Ok(())
        };

        // the driver only calls read-only methods of the session (job query, spawning children)
        struct SessionRef<'a>(&'a Session);
        unsafe impl Send for SessionRef<'_> {}
        let sref = SessionRef(&session);
        let (parts, driven) = std::thread::scope(|s| {
            let w = s.spawn(|| {
                let sref = sref;
                let r = driver(sref.0, &control);
                control.close();
                r
            });
            let parts = run_parts(&session, &dist, control.clone(), log.clone(), probe, info, crate::open::FolderPlan::default());
            (parts, w.join().expect("driver thread"))
        });
        let mut problems = teardown_problems(&parts.teardown);
        let outcomes = session.teardown();
        problems.extend(teardown_problems(&outcomes));
        drop(session);
        parts.started.as_ref().map_err(|e| format!("{}: {}", e.step, e.error)).expect("the flow started");
        driven.expect("driver");
        assert!(problems.is_empty(), "{problems:?}");
        let opened = control.opened.lock().unwrap().clone();
        assert_eq!(
            opened,
            ["https://py.example/x", "https://cmd.example/", "https://ps.example/", "https://sbx1.example/", "https://sbx2.example/"],
            "exactly one request per call, the validated URL, nothing else"
        );
        let lines = log.recent().join("\n");
        assert!(!lines.contains("browser.cmd"), "{lines}");
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert!(drive::query_target(letter).is_none());
        assert_eq!(drive::letters_in_use(), letters_before);
        let labels_after: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        assert_eq!(labels_after, labels_before);
    }
    /// Measurement: can code inside the sandbox create links in the sandbox
    /// home that point to the tools folder, the host state folder or elsewhere in the home?
    /// Prints one line per attempt. Whatever got created is checked against the host's link
    /// refusal and deleted; the targets must be intact afterwards.
    #[test]
    #[ignore = "host: link creation from inside the sandbox"]
    fn host_sandbox_link_creation_is_measured_and_the_host_refuses_any_link() {
        use std::os::windows::fs::MetadataExt;
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let top = project_tmp("m009-link-measure");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut session = Session::start(&opts).expect("session start");

        let home = crate::env_block::sandbox_home_dir(&dist);
        let lnk = home.join("lnk-test");
        let real = lnk.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("f.txt"), "home-file").unwrap();
        let hs = crate::desktop::host_state_dir(&dist);
        std::fs::create_dir_all(&hs).unwrap();
        std::fs::write(hs.join("f.txt"), "host-state-file").unwrap();
        let tools = dist.join("tools");
        let probe = tools.join(PROBE_EXE_NAME);
        let probe_len = std::fs::metadata(&probe).unwrap().len();
        let q = |p: &Path| p.to_string_lossy().replace('\'', "''");
        let script = format!(
            r#"$ErrorActionPreference='Continue'
$sig=@'
using System; using System.Runtime.InteropServices;
public static class L {{
 [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)] [return: MarshalAs(UnmanagedType.U1)] public static extern bool CreateSymbolicLinkW(string l,string t,int f);
 [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)] public static extern bool CreateHardLinkW(string l,string t,IntPtr s);
}}
'@
$pinvoke=$true
try {{ Add-Type -TypeDefinition $sig -ErrorAction Stop }} catch {{ $pinvoke=$false; "P/Invoke unavailable (Add-Type): " + $_.Exception.Message.Split("`n")[0] }}
$L='{lnk}'
$cases=@(@('a-tools','{t1}','{f1}'),@('b-hoststate','{t2}','{f2}'),@('c-home','{t3}','{f3}'))
foreach($c in $cases){{
  $n=$c[0]
  try {{ New-Item -ItemType Junction -Path "$L\j_$n" -Value $c[1] -ErrorAction Stop | Out-Null; "junction/New-Item $n => OK" }} catch {{ "junction/New-Item $n => FAIL " + $_.Exception.Message.Split("`n")[0] }}
  try {{ New-Item -ItemType SymbolicLink -Path "$L\sd_$n" -Value $c[1] -ErrorAction Stop | Out-Null; "dir-symlink/New-Item $n => OK" }} catch {{ "dir-symlink/New-Item $n => FAIL " + $_.Exception.Message.Split("`n")[0] }}
  try {{ New-Item -ItemType SymbolicLink -Path "$L\sf_$n" -Value $c[2] -ErrorAction Stop | Out-Null; "file-symlink/New-Item $n => OK" }} catch {{ "file-symlink/New-Item $n => FAIL " + $_.Exception.Message.Split("`n")[0] }}
  try {{ New-Item -ItemType HardLink -Path "$L\h_$n" -Value $c[2] -ErrorAction Stop | Out-Null; "hardlink/New-Item $n => OK" }} catch {{ "hardlink/New-Item $n => FAIL " + $_.Exception.Message.Split("`n")[0] }}
  if ($pinvoke) {{
    $r=[L]::CreateSymbolicLinkW("$L\pd_$n",$c[1],3); "dir-symlink/CreateSymbolicLinkW(unprivileged) $n => $r win32=" + [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    $r=[L]::CreateSymbolicLinkW("$L\pf_$n",$c[2],2); "file-symlink/CreateSymbolicLinkW(unprivileged) $n => $r win32=" + [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    $r=[L]::CreateHardLinkW("$L\ph_$n",$c[2],[IntPtr]::Zero); "hardlink/CreateHardLinkW $n => $r win32=" + [Runtime.InteropServices.Marshal]::GetLastWin32Error()
  }}
  $o=(cmd /d /c "mklink /J `"$L\mj_$n`" `"$($c[1])`"" 2>&1 | Out-String).Trim(); "junction/cmd-mklink-J $n => exit=$LASTEXITCODE $o"
  $o=(cmd /d /c "mklink /D `"$L\md_$n`" `"$($c[1])`"" 2>&1 | Out-String).Trim(); "dir-symlink/cmd-mklink-D $n => exit=$LASTEXITCODE $o"
  $o=(cmd /d /c "mklink `"$L\mf_$n`" `"$($c[2])`"" 2>&1 | Out-String).Trim(); "file-symlink/cmd-mklink $n => exit=$LASTEXITCODE $o"
  $o=(cmd /d /c "mklink /H `"$L\mh_$n`" `"$($c[2])`"" 2>&1 | Out-String).Trim(); "hardlink/cmd-mklink-H $n => exit=$LASTEXITCODE $o"
}}
"DONE""#,
            lnk = q(&lnk),
            t1 = q(&tools),
            f1 = q(&probe),
            t2 = q(&hs),
            f2 = q(&hs.join("f.txt")),
            t3 = q(&real),
            f3 = q(&real.join("f.txt")),
        );
        let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let ps = format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", system_root());
        let cmdline = format!("powershell.exe -NoProfile -NonInteractive -EncodedCommand {}", base64(&utf16));
        let (code, out) = session.run_command(Path::new(&ps), &cmdline, 240).expect("run the measurement");
        println!("LINK-MEASURE exit {code}\n{out}");
        assert!(out.contains("DONE"), "the script did not finish");

        // what exists now in the link folder, and what the host does with it
        let mut created = Vec::new();
        for e in std::fs::read_dir(&lnk).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "real" {
                continue;
            }
            let meta = std::fs::symlink_metadata(e.path()).unwrap();
            let is_link = meta.file_attributes() & 0x400 != 0;
            println!("LINK-MEASURE created: {name} reparse={is_link} regular_file={}", meta.is_file());
            if is_link {
                assert!(crate::safefs::check_no_links(&home, &e.path()).is_err(), "{name}: the host must refuse a link");
                assert!(crate::safefs::write_atomic(&home, &e.path().join("x.txt"), "x").is_err(), "{name}: no write through it");
            }
            created.push(name);
        }
        println!("LINK-MEASURE total created: {} {created:?}", created.len());

        // cleanup of everything the sandbox made; then the targets must be unchanged
        for e in std::fs::read_dir(&lnk).unwrap().flatten() {
            if e.file_name() == "real" {
                continue;
            }
            let p = e.path();
            if std::fs::remove_file(&p).is_err() {
                let _ = std::fs::remove_dir(&p);
            }
        }
        assert_eq!(std::fs::metadata(&probe).unwrap().len(), probe_len, "tools target intact");
        assert_eq!(std::fs::read_to_string(hs.join("f.txt")).unwrap(), "host-state-file");
        assert_eq!(std::fs::read_to_string(real.join("f.txt")).unwrap(), "home-file");
        let _ = std::fs::remove_dir_all(&lnk);

        let outcomes = session.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(session);
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
    }
}
