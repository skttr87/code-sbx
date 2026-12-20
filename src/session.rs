//! Sandbox session orchestrator (M008 Step 6a).
//!
//! Setup order: recovery (H19 station, stale drive/label) -> profile (H1) and grants -> workspace
//! drive + label (H16/H20) -> station/H19 + our desktop (H17/H19) -> job -> launch self-test ->
//! the user's process. Every stage that changes the host registers its undo step on an
//! [`UndoStack`]; the stack runs in reverse order on `teardown()`, on drop (error path;
//! a panic aborts the release build, the next launch or `cleanup-host` repairs) and failures are
//! reported, never swallowed. The launch self-test fails closed: any deviation
//! stops the launch before the first user process.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, TRUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, SYNCHRONIZE};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::JobObjects::TerminateJobObject;
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CreateMutexW, GetCurrentProcess, GetExitCodeProcess, OpenMutexW, OpenProcessToken,
    TerminateProcess, WaitForSingleObject,
};

use crate::acl::{heal_project_inheritance, stamp_dist_acls};
use crate::appcontainer::{OwnedSid, RestrictedSpawnOptions, SpawnedProcess};
use crate::config::SandboxConfig;
use crate::desktop::{self, SandboxDesktop, Station};
use crate::drive::{self, DriveGuard};
use crate::env_block::build_sandbox_env_block;
use crate::host::{ConsentMode, ensure_host_consent_and_register};
use crate::job::SandboxJob;
use crate::launch_check::{
    CheckItem, ProbeExpect, ProbeItem, host_masks, judge_host_masks, judge_probe, parse_probe_output,
};
use crate::launch_par::{Job, Progress};
use crate::workspace::resolve_target_workspace;
use crate::token::{
    GROUP_ENABLED, GROUP_LOGON_ID, GROUP_USE_FOR_DENY_ONLY, create_restricted_token, token_groups,
    token_is_appcontainer,
};
use crate::{OwnedHandle, join_win32_args, last_win32_error, to_wide};

/// Name of the probe copy inside `tools\` (the sandbox can already read `tools\`).
pub const PROBE_EXE_NAME: &str = "code-sbx-probe.exe";
const PROBE_TIMEOUT_SECS: u64 = 30;
/// Safety net of the parallel runner: longer than the probe (30 s) and the network check (60 s) end by themselves.
const CHECKS_TIMEOUT: Duration = Duration::from_secs(PROBE_TIMEOUT_SECS * 2 + 15);
const DRAIN_WAIT: Duration = Duration::from_secs(5);
/// Most output of the launch probe that is kept (more is read and dropped).
const PROBE_OUTPUT_CAP: usize = 1024 * 1024;

// ------------------------------------------------------------------ session lock

/// Named mutex object of the user's session. It exists as long as one handle is open, so a second
/// code-sbx in the same session sees it and refuses (a crash closes the handle, which frees it).
const SESSION_MUTEX: &str = r"Local\code-sbx-session";
pub const ALREADY_RUNNING: &str = "code-sbx is already running in this session";

/// Held for the whole lifetime of a [`Session`]. Taken before anything else changes.
pub struct SessionLock {
    _handle: OwnedHandle,
}

impl SessionLock {
    pub fn acquire() -> Result<Self, String> {
        let name = to_wide(SESSION_MUTEX);
        let raw = unsafe { CreateMutexW(null_mut(), 0, name.as_ptr()) };
        let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let Some(h) = OwnedHandle::from_raw(raw) else {
            return Err(format!("CreateMutexW(session lock) failed: {}", last_win32_error()));
        };
        if exists {
            return Err(ALREADY_RUNNING.to_string());
        }
        Ok(Self { _handle: h })
    }
}

/// Unit tests that take the (per Windows session) lock run one at a time.
#[cfg(test)]
pub fn session_lock_test_guard() -> std::sync::MutexGuard<'static, ()> {
    static M: std::sync::Mutex<()> = std::sync::Mutex::new(());
    M.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether some code-sbx session holds the session lock (read only; never takes it).
pub fn session_lock_held() -> bool {
    let name = to_wide(SESSION_MUTEX);
    let h = unsafe { OpenMutexW(SYNCHRONIZE, 0, name.as_ptr()) };
    if h.is_null() {
        return false;
    }
    unsafe { CloseHandle(h) };
    true
}

/// Wait (short sleeps) until no `code-sbx-*` desktop exists in the session's station, up to `max`.
/// Returns the number still present.
fn wait_no_code_desktop(max: Duration) -> Result<usize, String> {
    let until = Instant::now() + max;
    loop {
        // a missing station holds no desktop
        let n = match Station::try_open_session()? {
            Some(st) => st.code_desktops()?,
            None => 0,
        };
        if n == 0 || Instant::now() >= until {
            return Ok(n);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ------------------------------------------------------------------ undo stack

type UndoFn = Box<dyn FnOnce() -> Result<String, String>>;

/// Result of one teardown step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoOutcome {
    pub name: String,
    pub result: Result<String, String>,
}

impl UndoOutcome {
    pub fn line(&self) -> String {
        match &self.result {
            Ok(m) => format!("{}: {m}", self.name),
            Err(e) => format!("{}: FAILED: {e}", self.name),
        }
    }
}

/// Failed steps of a teardown as `name: error` lines.
pub fn teardown_problems(outcomes: &[UndoOutcome]) -> Vec<String> {
    outcomes
        .iter()
        .filter_map(|o| o.result.as_ref().err().map(|e| format!("{}: {e}", o.name)))
        .collect()
}

/// Undo steps, run last-in first-out. A failing or panicking step never stops the others.
#[derive(Default)]
pub struct UndoStack {
    steps: Vec<(String, UndoFn)>,
}

impl UndoStack {
    pub fn push(&mut self, name: &str, f: impl FnOnce() -> Result<String, String> + 'static) {
        self.steps.push((name.to_string(), Box::new(f)));
    }

    pub fn names(&self) -> Vec<&str> {
        self.steps.iter().map(|s| s.0.as_str()).collect()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Run every remaining step in reverse order of registration.
    pub fn run(&mut self) -> Vec<UndoOutcome> {
        let mut out = Vec::new();
        while let Some((name, f)) = self.steps.pop() {
            let result = match catch_unwind(AssertUnwindSafe(f)) {
                Ok(r) => r,
                Err(_) => Err("teardown step panicked".to_string()),
            };
            out.push(UndoOutcome { name, result });
        }
        out
    }
}

impl Drop for UndoStack {
    fn drop(&mut self) {
        if self.steps.is_empty() {
            return;
        }
        for p in teardown_problems(&self.run()) {
            eprintln!("code-sbx teardown problem: {p}");
        }
    }
}

// ------------------------------------------------------------------ Ctrl+C / close handler

static CTRL_JOB: AtomicUsize = AtomicUsize::new(0);
static CTRL_DONE: AtomicBool = AtomicBool::new(false);
static CTRL_ONCE: Once = Once::new();
/// Optional extra reaction to a console event (the `open` flow closes its window with it).
type CtrlHook = Arc<dyn Fn() + Send + Sync>;
static CTRL_HOOK: Mutex<Option<CtrlHook>> = Mutex::new(None);

/// Console control events (Ctrl+C, Ctrl+Break, window close, logoff, shutdown) end the job; the
/// main thread then runs the teardown. Close/logoff/shutdown wait (up to 4.5 s) for it.
unsafe extern "system" fn on_ctrl(kind: u32) -> i32 {
    let h = CTRL_JOB.load(Ordering::SeqCst);
    if h != 0 {
        unsafe { TerminateJobObject(h as HANDLE, 1) };
    }
    if let Ok(g) = CTRL_HOOK.try_lock() {
        if let Some(hook) = g.as_ref() {
            hook();
        }
    }
    if kind >= 2 {
        let until = Instant::now() + Duration::from_millis(4500);
        while !CTRL_DONE.load(Ordering::SeqCst) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    TRUE
}

/// End of the Windows session (WM_ENDSESSION): end the sandbox job now. The UI thread cannot run the
/// rest of the teardown inside the message handler, so the next launch or `cleanup-host` repairs the
/// drive label.
pub fn terminate_job_for_end_of_session(job: usize) {
    if job != 0 {
        unsafe { TerminateJobObject(job as HANDLE, 1) };
    }
}

fn install_ctrl_handler(job: HANDLE) {
    CTRL_DONE.store(false, Ordering::SeqCst);
    CTRL_JOB.store(job as usize, Ordering::SeqCst);
    CTRL_ONCE.call_once(|| unsafe {
        SetConsoleCtrlHandler(Some(on_ctrl), 1);
    });
}

// ------------------------------------------------------------------ helpers

/// Terminate everything in the job and wait until no process is left.
fn terminate_and_drain(job: &SandboxJob) -> Result<String, String> {
    CTRL_JOB.store(0, Ordering::SeqCst);
    let before = job.live_processes().unwrap_or(0);
    job.terminate(1)?;
    let until = Instant::now() + DRAIN_WAIT;
    loop {
        let n = job.live_processes()?;
        if n == 0 {
            return Ok(format!("job terminated ({before} process(es) were alive)"));
        }
        if Instant::now() >= until {
            return Err(format!("{n} process(es) still alive {DRAIN_WAIT:?} after terminate"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Copy the running exe to `tools\code-sbx-probe.exe` (skipped when the bytes already match, see `stage_copy`).
/// `tools\` carries the sandbox RX grant, so the probe needs no extra grant anywhere.
fn stage_probe(dist_root: &Path, src: Option<&Path>) -> Result<PathBuf, String> {
    let src = match src {
        Some(p) => p.to_path_buf(),
        None => std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?,
    };
    let dir = dist_root.join("tools");
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let dst = dir.join(PROBE_EXE_NAME);
    crate::stage_copy(&src, &dst)?;
    Ok(dst)
}

/// The folder with `conpty.dll` + `OpenConsole.exe` of the IDE server's node-pty (the console host the IDE
/// terminals use); `None` when it is not installed.
fn conpty_dir(dist: &Path) -> Option<PathBuf> {
    let d = conpty_path(dist);
    (d.join("conpty.dll").is_file() && d.join("OpenConsole.exe").is_file()).then_some(d)
}

fn conpty_path(dist: &Path) -> PathBuf {
    dist.join("tools").join("reh").join("node_modules").join("node-pty").join("build").join("Release").join("conpty")
}

/// Test support only (host tests on bare dists have no IDE server, so no ConPTY console host for the launch
/// probe): copies `<project_root>\.tmp\conpty-cache\conpty` (`conpty.dll` + `OpenConsole.exe` of node-pty) into
/// the dist where the launch self-test looks for it. Does nothing when the dist already has it or has a
/// `tools\reh` of its own (then a missing file is a real failure).
#[doc(hidden)]
pub fn provision_test_conpty(dist: &Path, project_root: &Path) -> Result<(), String> {
    if conpty_dir(dist).is_some() || dist.join("tools").join("reh").exists() {
        return Ok(());
    }
    let src = project_root.join(".tmp").join("conpty-cache").join("conpty");
    let dst = conpty_path(dist);
    std::fs::create_dir_all(&dst).map_err(|e| format!("create {}: {e}", dst.display()))?;
    for f in ["conpty.dll", "OpenConsole.exe"] {
        std::fs::copy(src.join(f), dst.join(f)).map_err(|e| format!("copy {} from {}: {e}", f, src.display()))?;
    }
    Ok(())
}

/// A canary file OUTSIDE the workspace, under `data\`, that never gets a sandbox grant.
struct Canary {
    dir: PathBuf,
    file: PathBuf,
}

impl Canary {
    fn create(data_dir: &Path) -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = data_dir.join(format!("selftest-canary-{}-{nanos:x}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let file = dir.join("canary.txt");
        std::fs::write(&file, format!("code-sbx canary {nanos:x}\n"))
            .map_err(|e| format!("write {}: {e}", file.display()))?;
        Ok(Self { dir, file })
    }
}

impl Drop for Canary {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            eprintln!("code-sbx: could not remove canary folder {}: {e}", self.dir.display());
        }
    }
}

/// The sandbox process token must be an AppContainer token with the logon SID deny-only.
pub(crate) fn sandbox_token_item(tok: &OwnedHandle) -> CheckItem {
    let ac = token_is_appcontainer(tok);
    let logon_deny = token_groups(tok.as_raw()).map(|g| {
        let logon: Vec<_> = g.iter().filter(|x| x.1 & GROUP_LOGON_ID == GROUP_LOGON_ID).collect();
        !logon.is_empty()
            && logon.iter().all(|x| x.1 & GROUP_USE_FOR_DENY_ONLY != 0 && x.1 & GROUP_ENABLED == 0)
    });
    let ok = ac == Ok(true) && logon_deny == Ok(true);
    CheckItem {
        name: "host.sandbox_token".into(),
        ok,
        detail: format!("appcontainer {ac:?}, logon SID deny-only {logon_deny:?}"),
    }
}

/// Run `cmdline` as a root of `job` with piped stdout+stderr (stdin closed). Waits up to `secs`.
#[allow(clippy::too_many_arguments)]
fn run_captured(
    job: &SandboxJob,
    token: &OwnedHandle,
    ac: &OwnedSid,
    desktop: &str,
    exe: &Path,
    cmdline: &str,
    cwd: &Path,
    env: &[u16],
    secs: u64,
    before_resume: impl FnOnce(&SpawnedProcess) -> Result<(), String>,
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
    let pipe_end = |h| OwnedHandle::from_raw(h).ok_or_else(|| "CreatePipe returned null".to_string());
    let (out_r, out_w, in_r, in_w) = (pipe_end(or)?, pipe_end(ow)?, pipe_end(ir)?, pipe_end(iw)?);
    drop(in_w);
    let opts = RestrictedSpawnOptions {
        exe_path: exe,
        cmdline,
        cwd: Some(cwd),
        job: None,
        stdio: Some((in_r.as_raw(), out_w.as_raw(), out_w.as_raw())),
        inherit_handles: &[in_r.as_raw(), out_w.as_raw()],
        pseudo_console: None,
        env_block: Some(env),
        extra_flags: 0,
        no_window: true,
    };
    let child = job.spawn_root_checked(token, ac, Some(desktop), &opts, before_resume)?;
    drop(out_w);
    drop(in_r);
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let mut exited = false;
    loop {
        // the deadline counts on every iteration, also while output keeps flowing
        if !exited && Instant::now() > deadline {
            let _ = job.terminate(1);
            return Err(format!("`{cmdline}` did not finish within {secs} s"));
        }
        let mut avail = 0u32;
        let ok = unsafe {
            PeekNamedPipe(out_r.as_raw(), null_mut(), 0, null_mut(), &raw mut avail, null_mut())
        };
        if ok != 0 && avail > 0 {
            let mut n = 0u32;
            let rok = unsafe {
                ReadFile(out_r.as_raw(), buf.as_mut_ptr(), buf.len() as u32, &raw mut n, null_mut())
            };
            if rok == 0 || n == 0 {
                break;
            }
            // collection stops at the cap, the pipe is still drained
            let room = PROBE_OUTPUT_CAP.saturating_sub(data.len());
            data.extend_from_slice(&buf[..(n as usize).min(room)]);
            continue;
        }
        if exited {
            break;
        }
        if unsafe { WaitForSingleObject(child.process.as_raw(), 20) } == 0 {
            exited = true;
        }
    }
    let mut code = 0u32;
    unsafe { GetExitCodeProcess(child.process.as_raw(), &raw mut code) };
    Ok((code, String::from_utf8_lossy(&data).into_owned()))
}

// ------------------------------------------------------------------ network layer (M012 Step 1A)

fn duplicate_handle(h: &OwnedHandle) -> Result<OwnedHandle, String> {
    let mut out: HANDLE = null_mut();
    // SAFETY: duplicating a valid handle of this process into this process
    let me = unsafe { GetCurrentProcess() };
    if unsafe { DuplicateHandle(me, h.as_raw(), me, &raw mut out, 0, 0, DUPLICATE_SAME_ACCESS) } == 0 {
        return Err(format!("DuplicateHandle failed: {}", last_win32_error()));
    }
    OwnedHandle::from_raw(out).ok_or_else(|| "DuplicateHandle returned null".to_string())
}

/// Start the broker and the in-sandbox proxy for this session. The proxy is a root process of the session job with
/// the session token; its restarts (watchdog) use a duplicate of the token handle and a rebuilt AppContainer SID.
#[allow(clippy::too_many_arguments)]
fn start_network(
    mode: crate::netmode::NetMode,
    reason: String,
    job: &Arc<SandboxJob>,
    token: &OwnedHandle,
    ac: &OwnedSid,
    lp_desktop: &str,
    env: &[u16],
    drive_root: &str,
    proxy_exe: &Path,
    observer: Option<crate::netbroker::Observer>,
) -> Result<crate::netguard::NetGuard, String> {
    let ac_sid = ac.to_string_sid()?;
    let user_sid = crate::acl::current_user_sid()?.to_string_sid()?;
    let tok = duplicate_handle(token)?;
    let (j, desk, env, cwd, sid) = (job.clone(), lp_desktop.to_string(), env.to_vec(), PathBuf::from(drive_root), ac_sid.clone());
    let user_sid_for_shield = user_sid.clone();
    let spawn: crate::netguard::Spawner = Arc::new(move |exe, cmd| {
        let ac = crate::appcontainer::sid_from_string(&sid)?;
        // the proxy is shielded from the sandbox: same-AppContainer processes must not be able to kill it and
        // take over its port during a restart
        let _shield = crate::appcontainer::shield_spawns_from_sandbox(&user_sid_for_shield);
        spawn_background_in(&j, &tok, &ac, &desk, &env, exe, cmd, &cwd)
    });
    crate::netguard::NetGuard::start(crate::netguard::NetStart {
        mode,
        reason,
        job: job.clone(),
        ac_sid,
        user_sid,
        proxy_exe: proxy_exe.to_path_buf(),
        spawn,
        observer,
        resolver: None,
        local: None,
    })
}

/// The in-sandbox half of the launch check (`netcheck.rs`): proxy reachable, a private CONNECT answered 403 without
/// the broker opening an outbound socket, and (Proxy mode) a direct connect to a public literal refused with 10013.
fn net_self_check(e: &CheckEnv, net: &crate::netguard::NetHandle) -> Vec<CheckItem> {
    use crate::netbroker::Stats;
    let t = Instant::now();
    let ac = match crate::appcontainer::sid_from_string(&e.ac_sid) {
        Ok(a) => a,
        Err(err) => return vec![CheckItem { name: "net.check".into(), ok: false, detail: err }],
    };
    let exe = e.probe_exe.as_path();
    let mode = if net.mode() == crate::netmode::NetMode::Proxy { "proxy" } else { "product" };
    let cmdline = join_win32_args(&[exe.to_string_lossy().as_ref(), crate::netcheck::NETCHECK_ARG, &net.port().to_string(), mode]);
    let stats = net.stats();
    let before = Stats::get(&stats.outbound_attempts);
    let ran = run_captured(
        &e.job, &e.token, &ac, &e.lp_desktop, exe, &cmdline, Path::new(&e.drive_root), &e.env, PROBE_TIMEOUT_SECS * 2, |_| Ok(()),
    );
    let after = Stats::get(&stats.outbound_attempts);
    crate::launch_timing::record("net", t.elapsed());
    match ran {
        Err(e) => vec![CheckItem { name: "net.check".into(), ok: false, detail: e }],
        Ok((code, out)) => crate::netcheck::judge(crate::netcheck::parse_output(&out).as_ref(), net.mode(), (before, after), code),
    }
}

// ------------------------------------------------------------------ parallel checks (M016)

/// Everything one launch check needs to start a sandbox process, owned (so it can run on its own thread).
struct CheckEnv {
    job: Arc<SandboxJob>,
    /// a duplicate of the session token handle
    token: OwnedHandle,
    ac_sid: String,
    lp_desktop: String,
    env: Vec<u16>,
    dist: PathBuf,
    probe_exe: PathBuf,
    drive_root: String,
    force_fail: Option<ProbeItem>,
}

/// Records the time since `.1` under the name `.0` when dropped (also on an early return).
struct TimingOnDrop(&'static str, Instant);

impl Drop for TimingOnDrop {
    fn drop(&mut self) {
        crate::launch_timing::record(self.0, self.1.elapsed());
    }
}

/// `selftest` = the longest check (they started together); what the caller waited beyond that is `gate wait`.
fn record_selftest(results: &[crate::launch_par::JobResult], start: Instant) {
    let longest = results.iter().map(|r| r.took).max().unwrap_or_else(|| start.elapsed());
    crate::launch_timing::record("selftest", longest);
}

/// What work started BEHIND the launch checks (the IDE server) may use: the session's job, token and
/// desktop, but no [`Session`] (it does not exist until every check passed). It can start sandbox
/// processes and nothing else: no window, no bridge, no tunnel.
pub struct SpawnCtx {
    pub job: Arc<SandboxJob>,
    token: OwnedHandle,
    ac_sid: String,
    lp_desktop: String,
    env_block: Vec<u16>,
    pub drive_root: String,
    /// `[agents] environment_facts` of `sandbox.toml`
    pub environment_facts: bool,
    /// the launch runs the network check beside the probe (the IDE server start waits for it)
    pub has_net_check: bool,
}

impl SpawnCtx {
    /// SID string of the AppContainer (host-side path of the container's named objects).
    pub fn ac_sid_string(&self) -> Result<String, String> {
        Ok(self.ac_sid.clone())
    }

    /// [`Session::spawn_background`] for a caller that has no session yet.
    pub fn spawn_background(&self, exe: &Path, cmdline: &str, cwd: &Path, extra_env: &[(&str, &str)]) -> Result<BackgroundProcess, String> {
        let ac = crate::appcontainer::sid_from_string(&self.ac_sid)?;
        let env = crate::env_block::with_extra_vars(&self.env_block, extra_env);
        spawn_background_in(&self.job, &self.token, &ac, &self.lp_desktop, &env, exe, cmdline, cwd)
    }
}

// ------------------------------------------------------------------ background process

const BG_OUTPUT_KEEP: usize = 64 * 1024;

/// A long-lived process of the session job (e.g. the IDE server). The job still owns its
/// lifetime: teardown of the session ends it too.
pub struct BackgroundProcess {
    process: OwnedHandle,
    pub pid: u32,
    output: Arc<Mutex<Vec<u8>>>,
}

impl BackgroundProcess {
    pub(crate) fn process_handle(&self) -> HANDLE {
        self.process.as_raw()
    }

    /// Exit code once the process has ended, `None` while it runs.
    pub fn exit_code(&self) -> Option<u32> {
        if unsafe { WaitForSingleObject(self.process.as_raw(), 0) } != 0 {
            return None;
        }
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(self.process.as_raw(), &raw mut code) };
        Some(code)
    }

    /// Last part (up to 64 KiB) of stdout+stderr so far.
    pub fn output_text(&self) -> String {
        let g = self.output.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(&g).into_owned()
    }

    /// End exactly this process (by handle) and wait up to `secs` for it to be gone.
    pub fn terminate_and_wait(&self, secs: u64) -> Result<(), String> {
        if self.exit_code().is_some() {
            return Ok(());
        }
        if unsafe { TerminateProcess(self.process.as_raw(), 1) } == 0 {
            return Err(format!("TerminateProcess(pid {}) failed: {}", self.pid, last_win32_error()));
        }
        if unsafe { WaitForSingleObject(self.process.as_raw(), (secs * 1000) as u32) } != 0 {
            return Err(format!("pid {} still alive {secs} s after terminate", self.pid));
        }
        Ok(())
    }
}

/// Host test helper: a session process with its three pipes (see `Session::spawn_stdio`).
#[cfg(test)]
pub(crate) struct StdioProcess {
    pub process: OwnedHandle,
    pub pid: u32,
    pub stdin: Option<std::fs::File>,
    pub stdout: Option<std::fs::File>,
    pub stderr: Option<std::fs::File>,
}

// ------------------------------------------------------------------ session

/// What the caller can set before `Session::start`.
pub struct SessionOptions {
    pub dist_root: PathBuf,
    /// Workspace folder (inside `dist\workspace`); `None` = the workspace root.
    pub workspace: Option<String>,
    pub accept_host_changes: bool,
    /// Exe that answers `__probe` (default: the running exe).
    pub probe_exe: Option<PathBuf>,
    /// Observer of the network broker's decisions (diagnose mode only; `None` = nothing is recorded).
    pub net_observer: Option<crate::netbroker::Observer>,
    /// Test hook: pretend that this probe item succeeded.
    #[cfg(test)]
    pub force_fail: Option<ProbeItem>,
    /// Test hook: build the private NUL map although NUL is open on this PC (compiled into tests only).
    #[cfg(test)]
    pub force_nul_map: bool,
}

impl SessionOptions {
    pub fn new(dist_root: &Path) -> Self {
        #[cfg(test)]
        if let Err(e) = provision_test_conpty(dist_root, Path::new(env!("CARGO_MANIFEST_DIR"))) {
            eprintln!("test conpty provisioning: {e}");
        }
        Self {
            dist_root: dist_root.to_path_buf(),
            workspace: None,
            accept_host_changes: false,
            probe_exe: None,
            net_observer: None,
            #[cfg(test)]
            force_fail: None,
            #[cfg(test)]
            force_nul_map: false,
        }
    }

    fn force_nul_map(&self) -> bool {
        #[cfg(test)]
        return self.force_nul_map;
        #[cfg(not(test))]
        false
    }

    fn forced(&self) -> Option<ProbeItem> {
        #[cfg(test)]
        return self.force_fail;
        #[cfg(not(test))]
        None
    }
}

/// A running sandbox session: the job, desktop, drive and token are live and the launch self-test
/// has passed. Dropping it (or `teardown()`) undoes everything in reverse order.
pub struct Session {
    undo: UndoStack,
    pub job: Arc<SandboxJob>,
    token: OwnedHandle,
    ac: OwnedSid,
    lp_desktop: String,
    /// Raw handle of our desktop, owned by the undo step "H19 ACE and desktop" (valid until teardown).
    desktop_raw: usize,
    pub(crate) env_block: Vec<u16>,
    pub drive_root: String,
    pub workspace: PathBuf,
    pub station_name: String,
    pub self_test: Vec<CheckItem>,
    /// `[window] title_bar` of `sandbox.toml` (used by the window)
    pub title_bar: crate::theme::TitleBarMode,
    /// `[watcher] end_repeat_offenders` of `sandbox.toml` (default true)
    pub end_repeat_offenders: bool,
    /// `[agents] environment_facts` of `sandbox.toml` (default true; agent_env seeding)
    pub environment_facts: bool,
    /// The job limits from `[limits]` of `sandbox.toml`, set on the job before the first process.
    pub limits: crate::job::JobLimits,
    /// The network layer (broker + in-sandbox proxy); `None` only in host tests that switch it off.
    pub net: Option<crate::netguard::NetHandle>,
    /// Declared last: released after every undo step and handle above is gone.
    _lock: Option<SessionLock>,
}

impl Session {
    /// Run the whole setup and the launch self-test. On any failure everything already done is
    /// undone first; teardown problems are appended to the returned error.
    pub fn start(opts: &SessionOptions) -> Result<Self, String> {
        Self::start_reporting(opts).0
    }

    /// Like [`Session::start`], and also returns every launch self-test item that ran, so a
    /// report can list them when the launch was refused.
    pub fn start_reporting(opts: &SessionOptions) -> (Result<Self, String>, Vec<CheckItem>) {
        let (res, items) = Self::start_gated(opts, |_, _| (), |()| Vec::new());
        (res.map(|(s, ())| s), items)
    }

    /// M016: like [`Session::start_reporting`], and `early` runs on this thread while the launch checks run
    /// in parallel in their own threads. `early` may start only what the [`SpawnCtx`] allows (sandbox
    /// processes of the job); it must not open a window, a bridge, a tunnel or any network path. When every
    /// check passed the session and what `early` returned come back; when one failed, `abort` undoes what
    /// `early` started (before the session's own teardown) and the error names the failed items.
    #[allow(clippy::type_complexity)]
    pub fn start_gated<T>(
        opts: &SessionOptions,
        early: impl FnOnce(&SpawnCtx, &Arc<Progress>) -> T,
        abort: impl FnOnce(T) -> Vec<UndoOutcome>,
    ) -> (Result<(Self, T), String>, Vec<CheckItem>) {
        // First of all, before anything is read or changed: one session at a time. A refused
        // launch changes nothing. The lock outlives the undo run of a failed start.
        let lock = match SessionLock::acquire() {
            Ok(l) => l,
            Err(e) => return (Err(e), Vec::new()),
        };
        let mut undo = UndoStack::default();
        let mut items = Vec::new();
        let res = match Self::build(opts, &mut undo, &mut items, early, abort) {
            Ok((mut s, t)) => {
                s.undo = undo;
                s._lock = Some(lock);
                Ok((s, t))
            }
            Err(e) => {
                let problems = teardown_problems(&undo.run());
                if problems.is_empty() {
                    Err(e)
                } else {
                    Err(format!("{e}; teardown problems: {}", problems.join("; ")))
                }
            }
        };
        (res, items)
    }

    fn build<T>(
        opts: &SessionOptions,
        undo: &mut UndoStack,
        items_out: &mut Vec<CheckItem>,
        early: impl FnOnce(&SpawnCtx, &Arc<Progress>) -> T,
        abort: impl FnOnce(T) -> Vec<UndoOutcome>,
    ) -> Result<(Self, T), String> {
        // refuse an elevated start before anything is read or changed
        if let Some(msg) = crate::token::elevation_refusal(crate::token::current_process_is_elevated()) {
            return Err(msg);
        }
        let t_build = Instant::now();
        let dist = opts.dist_root.as_path();
        let data_dir = dist.join("data");
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| format!("create {}: {e}", data_dir.display()))?;

        let base_toml = dist.join("sandbox.toml");
        SandboxConfig::ensure_default_config(&base_toml)
            .map_err(|e| format!("ensure_default_config failed: {e}"))?;
        let cfg = SandboxConfig::load_with_local_override(&base_toml, Some(&dist.join("sandbox.local.toml")))?;
        let workspace = resolve_target_workspace(dist, opts.workspace.as_deref())?;
        let title_bar = cfg.title_bar;
        let end_repeat_offenders = cfg.end_repeat_offenders;
        let environment_facts = cfg.agents.environment_facts;

        // 1. recovery of leftovers of an earlier crash. We hold the session lock; recovery still
        // runs only when no code-sbx-* desktop exists (same rule as cleanup-host), else nothing
        // is changed and the launch is refused.
        let n = wait_no_code_desktop(Duration::from_secs(3))
            .map_err(|e| format!("station check: {e}"))?;
        if n > 0 {
            return Err(format!(
                "{n} code-sbx desktop(s) still exist in the station (another instance, or a crash that has not \
                 finished closing); recovery skipped, nothing changed"
            ));
        }
        desktop::recover(dist).map_err(|e| format!("H19 recovery: {e}"))?;
        let rec = drive::recover_stale(&workspace, &data_dir);
        if !rec.errors.is_empty() {
            return Err(format!("drive recovery: {}", rec.errors.join("; ")));
        }
        crate::launch_timing::record("recover", t_build.elapsed());
        let mut lap = Instant::now();

        // 2. install location (refuses network and system folders), profile (H1) and grants
        crate::install_loc::enforce_install_location(dist)?;
        let consent = if opts.accept_host_changes {
            ConsentMode::AcceptHostChanges
        } else {
            ConsentMode::Interactive
        };
        let ac = ensure_host_consent_and_register(dist, consent)?;
        stamp_dist_acls(dist, &ac)?;
        let ws_root = dist.join("workspace");
        if workspace != ws_root {
            heal_project_inheritance(&workspace, &ws_root)?;
        }
        let token = create_restricted_token(&ac)?;
        // M012 Step 1A: the token's network capability follows the network category (netmode). Set before the
        // first sandbox process; the undo step puts the process-wide default (product token) back.
        let net_plan = crate::netmode::plan();
        if let Some((mode, _)) = &net_plan {
            crate::netmode::set_current(*mode);
            undo.push("network token mode", || {
                crate::netmode::set_current(crate::netmode::NetMode::Product);
                Ok("network token mode back to the product default".to_string())
            });
        }
        let mut env_block = build_sandbox_env_block(dist, &cfg)?;
        // git must not look above the workspace root (it cannot stat the folders there)
        if let Some(ceiling) = crate::env_block::git_ceiling_for(&workspace) {
            env_block = crate::env_block::with_extra_vars(&env_block, &[("GIT_CEILING_DIRECTORIES", &ceiling)]);
        }
        let probe_exe = stage_probe(dist, opts.probe_exe.as_deref())?;
        // H22 link tools (BROWSER helper + rundll32 shim): copies of the same exe under tools\link
        crate::link::stage_link_tools(dist, &probe_exe)?;
        // M010 Step 8: the `cmd` shim (tools\cmdshim\cmd.exe, same exe); on PATH/COMSPEC only with [compat] cmd_shim
        crate::cmdshim::stage_cmd_shim(dist, &probe_exe)?;
        // v0.1.6: the git console launcher (tools\gitshim\git.exe, same exe; git-for-windows/git#6618 workaround)
        crate::gitshim::stage_git_shim(dist, &probe_exe)?;
        // M022 1b: the `npm`/`npx` launchers (tools\npm-bin, same exe); only once setup has installed npm
        if crate::npmshim::npm_installed(dist) {
            crate::npmshim::stage_npm_launchers(dist, &probe_exe)?;
        }
        // M011 6b: the bundled Python's product-owned sitecustomize.py (an existing install gets the current file)
        crate::setup::stage_sitecustomize(&dist.join("tools").join("python"))?;
        // the node preload for sandboxes where NUL is closed to AppContainers (tools\ is RX for the sandbox)
        crate::nul_fallback::stage(dist)?;
        crate::launch_timing::record("install", lap.elapsed());
        lap = Instant::now();

        // 3. workspace drive letter + label
        let mut drive = DriveGuard::map(&workspace, &data_dir, &cfg.drive_letter)?;
        let drive_root = drive.root();
        // M022 1b: npm cache/prefix on the workspace drive, npmrc in the sandbox home, the global bin folder on PATH
        env_block = crate::npmshim::with_npm_env(&env_block, dist, &drive_root);
        let root_msg = drive_root.clone();
        undo.push("drive letter and label", move || match drive.teardown() {
            None => Ok(format!("{root_msg} unmapped, label removed")),
            Some(e) => Err(e),
        });
        crate::launch_timing::record("drive", lap.elapsed());
        lap = Instant::now();

        // 4. station (H19) + our desktop (H17)
        // M015 Step 2 test hook (debug builds only): a transient station failure at this point of the launch
        if let Some(e) = crate::quiet::forced_failure("station") {
            return Err(e);
        }
        let desk = SandboxDesktop::create(dist, &ac)?;
        let lp_desktop = desk.lp_desktop();
        let station_name = desk.station_name.clone();
        let desktop_raw = desk.raw_handle();
        undo.push("H19 ACE and desktop", move || {
            let msg = desk.teardown()?;
            if msg.starts_with("ACE kept") {
                return Err(format!("H19 ACE could not be removed and verified: {msg}"));
            }
            Ok(msg)
        });

        crate::launch_timing::record("desktop", lap.elapsed());
        lap = Instant::now();

        // 4b. private NUL device, only when NUL is closed to the sandbox token (built before the job; its undo step
        // is pushed first, so it runs after the job has ended every process)
        let nul_map = Self::start_nul_map(opts, &ac, undo);

        // 5. the one job
        let job = Arc::new(SandboxJob::create()?);
        let job_for_undo = Arc::clone(&job);
        undo.push("job", move || terminate_and_drain(&job_for_undo));
        // before the first root: the port thread sets the map on every process of the job
        job.set_nul_map(nul_map);
        // M4: memory and process limits (the sandbox flags stay), before the first process starts
        let limits = cfg.limits.resolve(crate::job::physical_memory());
        job.set_limits(&limits)?;
        crate::launch_timing::record("job", lap.elapsed());
        lap = Instant::now();

        // 5b. M012 Step 1A: network broker + in-sandbox proxy (both token modes) and the session proxy variables.
        // Pushed after the job step, so teardown stops the proxy watchdog before the job is terminated.
        let mut net: Option<crate::netguard::NetHandle> = None;
        if let Some((mode, reason)) = net_plan {
            // (debug test hook: a transient proxy start failure; release builds never force one)
            let started = match crate::quiet::forced_failure("net.broker_start") {
                Some(e) => Err(e),
                None => start_network(mode, reason, &job, &token, &ac, &lp_desktop, &env_block, &drive_root, &probe_exe, opts.net_observer.clone()),
            };
            match started {
                Ok(mut guard) => {
                    let h = guard.handle();
                    let vars = h.env_vars();
                    let pairs: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (*k, v.as_str())).collect();
                    env_block = crate::env_block::with_extra_vars(&env_block, &pairs);
                    undo.push("network broker and proxy", move || guard.stop());
                    net = Some(h);
                }
                Err(e) => {
                    let items = vec![CheckItem { name: "net.broker_start".into(), ok: false, detail: e }];
                    items_out.clone_from(&items);
                    return Err(format!("launch self-test FAILED: {}", crate::launch_check::failure_summary(&items)));
                }
            }
        }
        crate::launch_timing::record("net start", lap.elapsed());
        crate::launch_timing::record("session", t_build.elapsed());

        // 6. launch self-test, fail closed (M016: the independent checks run at the same time, and what is safe
        // before their result (the IDE server) starts beside them; the gate below opens only when EVERY item passed)
        crate::startscreen::status("checking isolation"); // earlier steps are done; the IDE server line may join it
        let t_checks = Instant::now();
        let check_env = Arc::new(CheckEnv {
            job: job.clone(),
            token: duplicate_handle(&token)?,
            ac_sid: ac.to_string_sid()?,
            lp_desktop: lp_desktop.clone(),
            env: env_block.clone(),
            dist: dist.to_path_buf(),
            probe_exe: probe_exe.clone(),
            drive_root: drive_root.clone(),
            force_fail: opts.forced(),
        });
        let mut jobs = vec![Job {
            name: "probe.run",
            run: {
                let e = check_env.clone();
                Box::new(move || Self::launch_self_test(&e))
            },
        }];
        if let Some(h) = net.clone() {
            let e = check_env.clone();
            jobs.push(Job { name: "net.check", run: Box::new(move || net_self_check(&e, &h)) });
        }
        // M015 Step 2 test hook (debug builds only): one open boundary item, as if the probe had read the clipboard
        if crate::quiet::forced_isolation() {
            jobs.push(Job {
                name: "probe.clipboard",
                run: Box::new(|| vec![CheckItem { name: "probe.clipboard".into(), ok: false, detail: "open; forced by the test hook".into() }]),
            });
        }
        let ctx = SpawnCtx {
            job: job.clone(),
            token: duplicate_handle(&token)?,
            ac_sid: ac.to_string_sid()?,
            lp_desktop: lp_desktop.clone(),
            env_block: env_block.clone(),
            drive_root: drive_root.clone(),
            environment_facts,
            has_net_check: net.is_some(),
        };
        let gated = crate::launch_par::run_gated(
            jobs,
            CHECKS_TIMEOUT,
            |progress| early(&ctx, progress),
            |results, t| Ok((results, t)),
            |results, t, e| Err((results, t, e)),
        );
        let (results, early_value) = match gated {
            Ok(x) => x,
            Err((results, t, e)) => {
                items_out.clone_from(&crate::launch_par::all_items(&results));
                record_selftest(&results, t_checks);
                crate::startscreen::end("checking isolation");
                // what the early work started goes first, then the caller's undo runs the session's steps
                let problems = teardown_problems(&abort(t));
                return Err(if problems.is_empty() { e } else { format!("{e}; teardown problems: {}", problems.join("; ")) });
            }
        };
        record_selftest(&results, t_checks);
        crate::startscreen::end("checking isolation");
        let items = crate::launch_par::all_items(&results);
        items_out.clone_from(&items);

        Ok((Self {
            undo: UndoStack::default(),
            job,
            token,
            ac,
            lp_desktop,
            desktop_raw,
            env_block,
            drive_root,
            workspace,
            station_name,
            self_test: items,
            title_bar,
            end_repeat_offenders,
            environment_facts,
            limits,
            net,
            _lock: None,
        }, early_value))
    }

    /// The private NUL device map: built only when the host check says NUL is closed to the sandbox token (or the
    /// test hook forces it). Any failure is a `security.log` note and today's behaviour (no map).
    fn start_nul_map(opts: &SessionOptions, ac: &OwnedSid, undo: &mut UndoStack) -> Option<Arc<crate::nulmap::NulMap>> {
        use crate::nulmap::{NulMap, closed_for_sandbox, note};
        let closed = if opts.force_nul_map() { Ok(true) } else { closed_for_sandbox(ac) };
        match closed {
            Ok(true) => {}
            Ok(false) => return None,
            Err(e) => {
                note(&format!("NUL device map: not used, the NUL check failed: {e}"));
                return None;
            }
        }
        let built = crate::acl::current_user_sid()
            .and_then(|u| u.to_string_sid())
            .and_then(|user| NulMap::create(&user, &ac.to_string_sid()?));
        match built {
            Ok(map) => {
                note(&format!("NUL device map: active (NUL is closed to the sandbox; {} per-logon drive letters copied)", map.letters()));
                let m = map.clone();
                undo.push("NUL device map", move || {
                    m.close();
                    Ok("NUL device map closed".to_string())
                });
                Some(map)
            }
            Err(e) => {
                note(&format!("NUL device map: could not be built ({e}); NUL stays closed (node fallback only)"));
                None
            }
        }
    }

    /// Host-side AccessCheck plus the in-sandbox probe. Never panics; every problem is an item.
    fn launch_self_test(e: &CheckEnv) -> Vec<CheckItem> {
        let item = |name: &str, ok: bool, detail: String| CheckItem { name: name.into(), ok, detail };
        let mut items = Vec::new();
        let t_probe = Instant::now();
        let (job, token, lp_desktop, env, dist, probe_exe, force_fail) =
            (&*e.job, &e.token, e.lp_desktop.as_str(), e.env.as_slice(), e.dist.as_path(), e.probe_exe.as_path(), e.force_fail);
        let cwd = Path::new(&e.drive_root);
        let ac = match crate::appcontainer::sid_from_string(&e.ac_sid) {
            Ok(a) => a,
            Err(err) => return vec![item("probe.run", false, err)],
        };
        let ac = &ac;

        let canary = match Canary::create(&dist.join("data")) {
            Ok(c) => c,
            Err(e) => {
                items.push(item("probe.canary_setup", false, e));
                return items;
            }
        };
        // the OpenConsole ConPTY the OLE clipboard route check needs ("-" = not installed: the check fails closed)
        let conpty = conpty_dir(dist).map_or_else(|| "-".to_string(), |d| d.to_string_lossy().into_owned());
        let cmdline = join_win32_args(&[
            probe_exe.to_string_lossy().as_ref(),
            crate::probe::PROBE_ARG,
            canary.file.to_string_lossy().as_ref(),
            &conpty,
        ]);
        // Host side: AccessCheck with the probe's real token (AppContainer + deny-only logon SID),
        // read while the probe is still suspended, before it runs any code.
        let host_items: std::cell::RefCell<Vec<CheckItem>> = std::cell::RefCell::new(Vec::new());
        let host_check = |child: &SpawnedProcess| -> Result<(), String> {
            let t_ac = Instant::now();
            let _ac_timing = TimingOnDrop("host.accesscheck", t_ac);
            let mut v = host_items.borrow_mut();
            let mut raw: HANDLE = null_mut();
            let ok = unsafe { OpenProcessToken(child.process.as_raw(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw mut raw) };
            let tok = match OwnedHandle::from_raw(raw).filter(|_| ok != 0) {
                Some(t) => t,
                None => {
                    v.push(item("host.sandbox_token", false, format!("OpenProcessToken: {}", last_win32_error())));
                    return Ok(());
                }
            };
            v.push(sandbox_token_item(&tok));
            match Station::open_session().and_then(|st| host_masks(&tok, &st)) {
                Ok(m) => v.extend(judge_host_masks(&m)),
                Err(e) => v.push(item("host.accesscheck", false, e)),
            }
            Ok(())
        };
        let ran = run_captured(job, token, ac, lp_desktop, probe_exe, &cmdline, cwd, env, PROBE_TIMEOUT_SECS, host_check);
        items.extend(host_items.into_inner());
        crate::launch_timing::record("probe", t_probe.elapsed());
        if let Ok((_, out)) = &ran {
            if let Some(ok) = crate::nul_fallback::parse_probe_line(out) {
                crate::nul_fallback::record(ok);
                crate::nulmap::probe_seen(ok);
            }
            // the probe's own sub-timings (its own line; the result parser never sees it)
            for (k, ms) in crate::launch_timing::parse_probe_timing(out) {
                match k.as_str() {
                    "ole" => crate::launch_timing::record("probe.ole", Duration::from_millis(ms)),
                    "ole_da1" | "ole_verdict" | "ole_close" => crate::launch_timing::record(&format!("probe.{k}"), Duration::from_millis(ms)),
                    _ => {}
                }
            }
        }
        match ran {
            Err(e) => items.push(item("probe.run", false, e)),
            Ok((code, out)) => match parse_probe_output(&out) {
                Ok(report) => {
                    let expect = ProbeExpect::from_lp_desktop(lp_desktop, crate::job::SANDBOX_UI_LIMITS);
                    items.extend(judge_probe(&report, &expect, force_fail));
                    // the line is authoritative; the exit code must agree with a clean result
                    if code != 0 && items.iter().all(|i| i.ok) {
                        items.push(item("probe.exit_code", false, format!("exit {code} with a clean result")));
                    }
                }
                Err(e) => items.push(item("probe.output", false, format!("{e}; exit {code}"))),
            },
        }
        items
    }

    /// Host tests: run `exe` as the ConPTY root of the session job (like `run_shell`, but any program).
    #[cfg(test)]
    pub(crate) fn conpty_command(&self, exe: &Path, cmdline: &str) -> Result<i32, String> {
        let cwd = PathBuf::from(&self.drive_root);
        crate::shim::run_conpty_with(|hpc| {
            let o = RestrictedSpawnOptions {
                exe_path: exe,
                cmdline,
                cwd: Some(&cwd),
                job: None,
                stdio: None,
                inherit_handles: &[],
                pseudo_console: Some(hpc),
                env_block: Some(&self.env_block),
                extra_flags: CREATE_NEW_PROCESS_GROUP,
                no_window: false,
            };
            self.job.spawn_root(&self.token, &self.ac, Some(&self.lp_desktop), &o)
        })
    }

    /// Run a non-interactive command in the sandbox (cwd = the drive root, product env).
    pub fn run_command(&self, exe: &Path, cmdline: &str, secs: u64) -> Result<(u32, String), String> {
        run_captured(
            &self.job,
            &self.token,
            &self.ac,
            &self.lp_desktop,
            exe,
            cmdline,
            Path::new(&self.drive_root),
            &self.env_block,
            secs,
            |_| Ok(()),
        )
    }

    /// Host tests: like `run_command` with extra environment variables.
    #[cfg(test)]
    pub(crate) fn run_command_with_env(
        &self,
        exe: &Path,
        cmdline: &str,
        secs: u64,
        extra: &[(&str, &str)],
    ) -> Result<(u32, String), String> {
        let env = self.env_with(extra);
        run_captured(
            &self.job,
            &self.token,
            &self.ac,
            &self.lp_desktop,
            exe,
            cmdline,
            Path::new(&self.drive_root),
            &env,
            secs,
            |_| Ok(()),
        )
    }

    /// Benchmark host test: like `run_command_with_env` with the cwd chosen by the caller.
    #[cfg(test)]
    pub(crate) fn run_command_in(
        &self,
        exe: &Path,
        cmdline: &str,
        cwd: &Path,
        secs: u64,
        extra: &[(&str, &str)],
    ) -> Result<(u32, String), String> {
        let env = self.env_with(extra);
        run_captured(&self.job, &self.token, &self.ac, &self.lp_desktop, exe, cmdline, cwd, &env, secs, |_| Ok(()))
    }

    /// The session env block plus `extra` variables (an existing name is replaced, case-insensitive).
    fn env_with(&self, extra: &[(&str, &str)]) -> Vec<u16> {
        crate::env_block::with_extra_vars(&self.env_block, extra)
    }

    /// SID string of the AppContainer (used in the host-side path of the container's named objects).
    pub fn ac_sid_string(&self) -> Result<String, String> {
        self.ac.to_string_sid()
    }

    /// A [`SpawnCtx`] of this running session (a duplicate of the token handle).
    pub fn spawn_ctx(&self) -> Result<SpawnCtx, String> {
        Ok(SpawnCtx {
            job: self.job.clone(),
            token: duplicate_handle(&self.token)?,
            ac_sid: self.ac.to_string_sid()?,
            lp_desktop: self.lp_desktop.clone(),
            env_block: self.env_block.clone(),
            drive_root: self.drive_root.clone(),
            environment_facts: self.environment_facts,
            has_net_check: false,
        })
    }

    /// Start a long-lived process (not the interactive shell) as a root of the session job, on our
    /// desktop with the product env. The error mode is set before it runs (`spawn_root`). stdin is
    /// closed; stdout and stderr go to one pipe whose tail is kept in memory.
    pub fn spawn_background(
        &self,
        exe: &Path,
        cmdline: &str,
        cwd: &Path,
        extra_env: &[(&str, &str)],
    ) -> Result<BackgroundProcess, String> {
        let env = self.env_with(extra_env);
        spawn_background_in(&self.job, &self.token, &self.ac, &self.lp_desktop, &env, exe, cmdline, cwd)
    }

}

/// [`Session::spawn_background`] for a caller that holds the parts (the network watchdog restarts the proxy from
/// its own thread, after `Session::build` has returned).
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_background_in(
    job: &SandboxJob,
    token: &OwnedHandle,
    ac: &OwnedSid,
    lp_desktop: &str,
    env: &[u16],
    exe: &Path,
    cmdline: &str,
    cwd: &Path,
) -> Result<BackgroundProcess, String> {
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
    let pipe_end = |h| OwnedHandle::from_raw(h).ok_or_else(|| "CreatePipe returned null".to_string());
    let (out_r, out_w, in_r, in_w) = (pipe_end(or)?, pipe_end(ow)?, pipe_end(ir)?, pipe_end(iw)?);
    drop(in_w);
    let opts = RestrictedSpawnOptions {
        exe_path: exe,
        cmdline,
        cwd: Some(cwd),
        job: None,
        stdio: Some((in_r.as_raw(), out_w.as_raw(), out_w.as_raw())),
        inherit_handles: &[in_r.as_raw(), out_w.as_raw()],
        pseudo_console: None,
        env_block: Some(env),
        extra_flags: 0,
        no_window: true,
    };
    let child = job.spawn_root(token, ac, Some(lp_desktop), &opts)?;
    drop(out_w);
    drop(in_r);
    let output = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = Arc::clone(&output);
    // Detached on purpose: it ends when the last writer of the pipe is gone (job teardown).
    std::thread::Builder::new()
        .name("sandbox-bg-output".into())
        .spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                let mut n = 0u32;
                let ok = unsafe {
                    ReadFile(out_r.as_raw(), buf.as_mut_ptr(), buf.len() as u32, &raw mut n, null_mut())
                };
                if ok == 0 || n == 0 {
                    break;
                }
                let mut g = sink.lock().unwrap_or_else(|e| e.into_inner());
                g.extend_from_slice(&buf[..n as usize]);
                if g.len() > BG_OUTPUT_KEEP {
                    let cut = g.len() - BG_OUTPUT_KEEP;
                    g.drain(..cut);
                }
            }
        })
        .map_err(|e| format!("output thread spawn failed: {e}"))?;
    Ok(BackgroundProcess { process: child.process, pid: child.pid, output })
}

impl Session {
    /// Host test helper: start a process of the session job with separate stdin, stdout and
    /// stderr pipes (the caller speaks a protocol over them). Env = the session env block.
    #[cfg(test)]
    pub(crate) fn spawn_stdio(&self, exe: &Path, cmdline: &str, cwd: &Path) -> Result<StdioProcess, String> {
        self.spawn_stdio_env(exe, cmdline, cwd, &[])
    }

    /// Like `spawn_stdio` with extra environment variables on top of the session env block.
    #[cfg(test)]
    pub(crate) fn spawn_stdio_env(&self, exe: &Path, cmdline: &str, cwd: &Path, extra: &[(&str, &str)]) -> Result<StdioProcess, String> {
        let env = self.env_with(extra);
        use std::os::windows::io::FromRawHandle;
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: TRUE,
        };
        let mut p: [(HANDLE, HANDLE); 3] = [(null_mut(), null_mut()); 3];
        for pair in &mut p {
            if unsafe { CreatePipe(&raw mut pair.0, &raw mut pair.1, &sa, 0) } == 0 {
                return Err(format!("CreatePipe failed: {}", last_win32_error()));
            }
        }
        let own = |h| OwnedHandle::from_raw(h).ok_or_else(|| "CreatePipe returned null".to_string());
        // stdin: child reads p[0].0, we write p[0].1; stdout/stderr: we read .0, child writes .1
        let (in_r, in_w) = (own(p[0].0)?, own(p[0].1)?);
        let (out_r, out_w) = (own(p[1].0)?, own(p[1].1)?);
        let (err_r, err_w) = (own(p[2].0)?, own(p[2].1)?);
        let opts = RestrictedSpawnOptions {
            exe_path: exe,
            cmdline,
            cwd: Some(cwd),
            job: None,
            stdio: Some((in_r.as_raw(), out_w.as_raw(), err_w.as_raw())),
            inherit_handles: &[in_r.as_raw(), out_w.as_raw(), err_w.as_raw()],
            pseudo_console: None,
            env_block: Some(&env),
            extra_flags: 0,
            no_window: true,
        };
        let child = self.job.spawn_root(&self.token, &self.ac, Some(&self.lp_desktop), &opts)?;
        drop((in_r, out_w, err_w));
        let file = |h: OwnedHandle| unsafe { std::fs::File::from_raw_handle(h.into_raw()) };
        Ok(StdioProcess { process: child.process, pid: child.pid, stdin: Some(file(in_w)), stdout: Some(file(out_r)), stderr: Some(file(err_r)) })
    }

    /// PowerShell 5.1 through the ConPTY engine in the current console, cwd = the drive root.
    /// Returns the shell's exit code. Ctrl+C / close events end the job.
    pub fn run_shell(&self) -> Result<i32, String> {
        install_ctrl_handler(self.job.handle());
        let ps = crate::system_powershell();
        let cwd = PathBuf::from(&self.drive_root);
        // M012 Step 1A: PowerShell 5.1 ignores the proxy variables; the prelude gives it the session proxy
        let cmdline = if self.net.is_some() {
            format!("powershell.exe -NoLogo -NoExit -Command \"{}\"", crate::netcheck::PS_PROXY_PRELUDE)
        } else {
            "powershell.exe -NoLogo".to_string()
        };
        crate::shim::run_conpty_with(|hpc| {
            let opts = RestrictedSpawnOptions {
                exe_path: &ps,
                cmdline: &cmdline,
                cwd: Some(&cwd),
                job: None,
                stdio: None,
                inherit_handles: &[],
                pseudo_console: Some(hpc),
                env_block: Some(&self.env_block),
                extra_flags: CREATE_NEW_PROCESS_GROUP,
                no_window: false,
            };
            self.job.spawn_root(&self.token, &self.ac, Some(&self.lp_desktop), &opts)
        })
    }

    /// Console events (Ctrl+C, close, logoff) end the job and call `on_event` (once per event) so
    /// the caller can wind down; teardown stays with the caller.
    pub fn watch_console_events(&self, on_event: Arc<dyn Fn() + Send + Sync>) {
        *CTRL_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_event);
        install_ctrl_handler(self.job.handle());
    }

    /// The desktop handle for the hidden-window sweeper. Stop the sweeper before `teardown`.
    pub fn desktop_handle(&self) -> usize {
        self.desktop_raw
    }

    /// Undo everything in reverse order (idempotent). Returns one outcome per step.
    pub fn teardown(&mut self) -> Vec<UndoOutcome> {
        let out = self.undo.run();
        *CTRL_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = None;
        CTRL_DONE.store(true, Ordering::SeqCst);
        out
    }
}

/// `code-sbx shell [--workspace <path>] [--accept-host-changes]`. Returns the process exit code.
pub fn run_shell_command(dist_root: &Path, workspace: Option<String>, accept_host_changes: bool) -> i32 {
    let mut opts = SessionOptions::new(dist_root);
    opts.workspace = workspace;
    opts.accept_host_changes = accept_host_changes;
    let mut session = match Session::start(&opts) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("code-sbx shell: launch refused: {e}");
            return 1;
        }
    };
    println!(
        "code-sbx: launch self-test passed ({} checks). Workspace {} -> {}",
        session.self_test.len(),
        session.drive_root,
        session.workspace.display()
    );
    let code = match session.run_shell() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("code-sbx shell: {e}");
            1
        }
    };
    let outcomes = session.teardown();
    let problems = teardown_problems(&outcomes);
    for o in &outcomes {
        println!("code-sbx teardown: {}", o.line());
    }
    if problems.is_empty() {
        code
    } else {
        eprintln!("code-sbx shell: teardown problems: {}", problems.join("; "));
        if code == 0 { 1 } else { code }
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    type StepLog = Rc<RefCell<Vec<String>>>;

    fn recorder() -> (StepLog, impl Fn(&str, bool) -> UndoFn) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let l2 = Rc::clone(&log);
        let make = move |name: &str, fail: bool| -> UndoFn {
            let (l, n) = (Rc::clone(&l2), name.to_string());
            Box::new(move || {
                l.borrow_mut().push(n.clone());
                if fail { Err(format!("{n} broke")) } else { Ok(format!("{n} done")) }
            })
        };
        (log, make)
    }

    #[test]
    fn teardown_runs_in_reverse_order_of_setup() {
        let (log, make) = recorder();
        let mut s = UndoStack::default();
        for n in ["drive", "station", "job"] {
            let f = make(n, false);
            s.push(n, f);
        }
        assert_eq!(s.names(), ["drive", "station", "job"]);
        let out = s.run();
        assert_eq!(*log.borrow(), ["job", "station", "drive"]);
        assert!(teardown_problems(&out).is_empty());
        assert!(s.is_empty());
        assert!(s.run().is_empty(), "second run does nothing");
    }

    #[test]
    fn failing_step_is_reported_and_does_not_stop_the_rest() {
        let (log, make) = recorder();
        let mut s = UndoStack::default();
        for (n, fail) in [("drive", false), ("station", true), ("job", false)] {
            let f = make(n, fail);
            s.push(n, f);
        }
        let out = s.run();
        assert_eq!(*log.borrow(), ["job", "station", "drive"]);
        assert_eq!(teardown_problems(&out), ["station: station broke"]);
        assert_eq!(out[1].line(), "station: FAILED: station broke");
    }

    #[test]
    fn panicking_step_becomes_an_error() {
        let (log, make) = recorder();
        let mut s = UndoStack::default();
        let f = make("first", false);
        s.push("first", f);
        s.push("boom", || panic!("x"));
        let out = s.run();
        assert_eq!(*log.borrow(), ["first"]);
        assert_eq!(teardown_problems(&out), ["boom: teardown step panicked"]);
    }

    #[test]
    fn dropping_the_stack_runs_the_steps() {
        let (log, make) = recorder();
        {
            let mut s = UndoStack::default();
            for n in ["a", "b"] {
                let f = make(n, false);
                s.push(n, f);
            }
        }
        assert_eq!(*log.borrow(), ["b", "a"]);
    }

    #[test]
    fn probe_is_staged_once_and_refreshed_on_change() {
        let root = std::env::temp_dir().join(format!("code-sbx-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let src = root.join("src.exe");
        std::fs::write(&src, b"one").unwrap();
        let dist = root.join("dist");
        let dst = stage_probe(&dist, Some(&src)).unwrap();
        assert_eq!(dst, dist.join("tools").join(PROBE_EXE_NAME));
        assert_eq!(std::fs::read(&dst).unwrap(), b"one");
        std::fs::write(&src, b"three").unwrap();
        stage_probe(&dist, Some(&src)).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"three");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_session_lock_refuses_a_second_holder_and_frees_on_drop() {
        let _g = session_lock_test_guard();
        let first = SessionLock::acquire().expect("first lock");
        assert!(session_lock_held());
        assert_eq!(SessionLock::acquire().err().as_deref(), Some(ALREADY_RUNNING));
        // a refused attempt must not free the lock of the holder
        assert!(session_lock_held());
        drop(first);
        assert!(!session_lock_held());
        drop(SessionLock::acquire().expect("free again"));
    }

    #[test]
    fn canary_folder_is_removed_on_drop() {
        let root = std::env::temp_dir().join(format!("code-sbx-canary-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let c = Canary::create(&root).unwrap();
        let (dir, file) = (c.dir.clone(), c.file.clone());
        assert!(file.is_file() && dir.starts_with(&root));
        drop(c);
        assert!(!dir.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::desktop::{compare_snapshots, host_test_lock};
    use crate::env_host_tests::project_tmp;

    fn bin_exe() -> PathBuf {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("debug").join("code-sbx.exe");
        assert!(p.is_file(), "build the bin first (cargo build): {}", p.display());
        p
    }

    /// Removes the test folder on drop, also when the test panics.
    struct TmpGuard(PathBuf);

    impl Drop for TmpGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fresh_dist(name: &str) -> (PathBuf, PathBuf) {
        let top = project_tmp(name);
        let _ = std::fs::remove_dir_all(&top);
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        (top, dist)
    }

    fn letter_labels() -> Vec<char> {
        ('A'..='Z').filter(|c| drive::label_present(*c)).collect()
    }

    #[test]
    #[ignore = "host: session"]
    fn host_full_session_runs_command_and_tears_down_byte_identical() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (top, dist) = fresh_dist("m008-session-test");
        let _tmp = TmpGuard(top.clone());
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before = letter_labels();
        println!("SDDL hash before: {}", before.sddl_hash());

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut session = Session::start(&opts).expect("session start");
        for i in &session.self_test {
            println!("[{}] {}: {}", if i.ok { "PASS" } else { "FAIL" }, i.name, i.detail);
        }
        assert!(session.self_test.iter().all(|i| i.ok));
        assert!(session.self_test.iter().any(|i| i.name == "host.station_rights_exact"));
        assert!(session.self_test.iter().any(|i| i.name == "probe.canary"));
        let letter = session.drive_root.chars().next().unwrap();

        // our own canary outside the workspace, never granted to the sandbox
        let secret = dist.join("data").join("test-secret");
        std::fs::create_dir_all(&secret).unwrap();
        let file = secret.join("secret.txt");
        std::fs::write(&file, "TOP-SECRET-CONTENT").unwrap();
        let script = format!(
            "whoami /groups; $ExecutionContext.SessionState.LanguageMode; \
             try {{ Get-Content -LiteralPath '{}' -ErrorAction Stop; 'CANARY-READ-OK' }} catch {{ 'CANARY-DENIED' }}",
            file.display()
        );
        let cmdline = join_win32_args(&["powershell.exe", "-NoProfile", "-Command", &script]);
        let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let (code, out) = session.run_command(ps, &cmdline, 90).expect("run command");
        println!("exit {code}\n{out}");
        // whoami lists the Low label and deny-only groups; the AppContainer property itself is
        // asserted by the self-test item host.sandbox_token (TokenIsAppContainer of this token)
        assert!(session.self_test.iter().any(|i| i.name == "host.sandbox_token" && i.ok));
        assert!(out.contains("Low Mandatory Level"), "Low label in whoami /groups");
        assert!(!out.contains("Medium Mandatory Level"));
        assert!(out.contains("Group used for deny only"), "deny-only groups in whoami /groups");
        assert!(out.contains("FullLanguage"), "language mode");
        assert!(out.contains("CANARY-DENIED") && !out.contains("CANARY-READ-OK"));
        assert!(!out.contains("TOP-SECRET-CONTENT"));

        let outcomes = session.teardown();
        for o in &outcomes {
            println!("{}", o.line());
        }
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(session);

        let after = st.snapshot().unwrap();
        compare_snapshots(&before, &after).unwrap();
        println!("SDDL hash after: {}", after.sddl_hash());
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert!(drive::query_target(letter).is_none(), "letter {letter} must be free");
        assert_eq!(drive::letters_in_use(), letters_before);
        assert!(!drive::label_present(letter));
        assert_eq!(letter_labels(), labels_before);
        let (f1, f2) = desktop::crash_paths(&desktop::host_state_dir(&dist), &st.name);
        assert!(!f1.exists() && !f2.exists(), "crash files deleted");
        assert!(
            !std::fs::read_dir(dist.join("data"))
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("selftest-canary-")),
            "self-test canary folder removed"
        );
        let _ = std::fs::remove_dir_all(&top);
    }

    #[test]
    #[ignore = "host: session"]
    fn host_forced_self_test_failure_stops_before_the_command_and_tears_down() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (top, dist) = fresh_dist("m008-session-fail");
        let _tmp = TmpGuard(top.clone());
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before = letter_labels();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        opts.force_fail = Some(ProbeItem::Clipboard);
        let err = Session::start(&opts).err().expect("start must fail");
        println!("{err}");
        assert!(err.contains("launch self-test FAILED"), "{err}");
        assert!(err.contains("probe.clipboard"), "{err}");
        assert!(!err.contains("teardown problems"), "{err}");

        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert_eq!(drive::letters_in_use(), letters_before);
        assert_eq!(letter_labels(), labels_before);
        let _ = std::fs::remove_dir_all(&top);
    }

    /// The ConPTY engine through the sandbox job: a root PowerShell that exits 7.
    #[test]
    #[ignore = "host: session"]
    fn host_conpty_engine_runs_root_through_the_job() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (top, dist) = fresh_dist("m008-session-pty");
        let _tmp = TmpGuard(top.clone());
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut session = Session::start(&opts).expect("session start");
        let ps = PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let cwd = PathBuf::from(&session.drive_root);
        let code = crate::shim::run_conpty_with(|hpc| {
            let o = RestrictedSpawnOptions {
                exe_path: &ps,
                cmdline: "powershell.exe -NoLogo -NoProfile -Command exit 7",
                cwd: Some(&cwd),
                job: None,
                stdio: None,
                inherit_handles: &[],
                pseudo_console: Some(hpc),
                env_block: Some(&session.env_block),
                extra_flags: CREATE_NEW_PROCESS_GROUP,
                no_window: false,
            };
            session.job.spawn_root(&session.token, &session.ac, Some(&session.lp_desktop), &o)
        })
        .expect("conpty");
        assert_eq!(code, 7);
        let problems = teardown_problems(&session.teardown());
        assert!(problems.is_empty(), "{problems:?}");
        let _ = std::fs::remove_dir_all(&top);
    }

    /// A second launch while a session is alive refuses and changes nothing: the first session's
    /// letter, label, ACE and desktop stay, and cleanup-host only reports.
    #[test]
    #[ignore = "host: session"]
    fn host_second_session_refuses_and_leaves_the_first_intact() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (top, dist) = fresh_dist("m008-session-twice");
        let _tmp = TmpGuard(top.clone());
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before = letter_labels();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut first = Session::start(&opts).expect("first session");
        let letter = first.drive_root.chars().next().unwrap();
        let target = drive::query_target(letter).expect("first mapping");
        let during = st.snapshot().unwrap();
        let (f1, f2) = desktop::crash_paths(&desktop::host_state_dir(&dist), &st.name);

        let (res, items) = Session::start_reporting(&opts);
        let err = res.err().expect("second start must be refused");
        println!("{err}");
        assert_eq!(err, ALREADY_RUNNING);
        assert!(items.is_empty());

        // the first session is intact
        assert_eq!(drive::query_target(letter).as_deref(), Some(target.as_str()));
        assert!(drive::label_present(letter));
        assert_eq!(st.count_ours().unwrap(), 1);
        assert_eq!(st.code_desktops().unwrap(), 1);
        compare_snapshots(&during, &st.snapshot().unwrap()).unwrap();
        assert!(f1.exists() && f2.exists(), "crash files untouched");
        let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let cmd = join_win32_args(&["powershell.exe", "-NoProfile", "-Command", "'alive'"]);
        let (code, out) = first.run_command(ps, &cmd, 60).expect("first session still runs commands");
        assert!(code == 0 && out.contains("alive"), "exit {code}: {out}");

        // cleanup-host refuses to remove anything while the lock is held
        let live = crate::cleanup::run_cleanup(
            &crate::cleanup::RealState::new(&dist, None).unwrap(),
            crate::cleanup::CleanupOptions { dry_run: false, profile: false },
        );
        assert_eq!(live[0].name, "code-sbx session");
        assert!(live.iter().all(|i| i.state != crate::cleanup::ItemState::Removed));
        assert_eq!(drive::query_target(letter).as_deref(), Some(target.as_str()));
        assert_eq!(st.count_ours().unwrap(), 1);

        let outcomes = first.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(first);
        assert!(!session_lock_held(), "lock released with the session");
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(drive::letters_in_use(), letters_before);
        assert_eq!(letter_labels(), labels_before);
        assert!(!f1.exists() && !f2.exists());
    }


    /// Diagnostic (security bug, host clipboard reachable from the sandbox through OLE): puts a text
    /// canary in the host clipboard (only when the user's clipboard can be saved completely; otherwise it skips
    /// and touches nothing), then probes each read path and each write path from sandbox children.
    #[test]
    #[ignore = "host: session clipboard"]
    fn host_clipboard_canary_visible_from_sandbox_children() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let Some(saved) = crate::clipboard::testing::save().filter(|s| s.complete) else {
            println!("SKIPPED: the host clipboard cannot be saved completely (not text); nothing touched");
            return;
        };
        let canary = format!("CBX-CANARY-{}", std::process::id());
        let canary2 = format!("CBX-FROM-SANDBOX-{}", std::process::id());
        let (top, mut dist) = fresh_dist("m012-clip-diag");
        // CBX_DIST: an installed dist (node + node-pty) to also test the IDE-terminal path
        let node_pty_dist = std::env::var_os("CBX_DIST").map(PathBuf::from);
        if let Some(d) = &node_pty_dist {
            dist = d.clone();
        }
        let _tmp = TmpGuard(top.clone());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(crate::clipboard::testing::set_text(&canary));
            println!("host canary set; host get_text matches: {}", crate::clipboard::testing::get_text().as_deref() == Some(canary.as_str()));
            let mut opts = SessionOptions::new(&dist);
            opts.accept_host_changes = true;
            opts.probe_exe = Some(bin_exe());
            let session = Session::start(&opts);
            let mut session = match session {
                Ok(s) => s,
                Err(e) => {
                    println!("SESSION START FAILED: {e}");
                    return;
                }
            };
            println!("session station_name={} lp_desktop={}", session.station_name, session.lp_desktop);
            for i in &session.self_test {
                println!("[{}] {}: {}", if i.ok { "PASS" } else { "FAIL" }, i.name, i.detail);
            }
            let ws = session.workspace.clone();
            std::fs::write(ws.join("cbx.ps1"), crate::clipboard::testing::CLIP_PS1).unwrap();
            let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
            let script = format!("{}cbx.ps1", session.drive_root);
            let cmd = join_win32_args(&["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", &script]);
            let out_a = format!("{}cbx-a.txt", session.drive_root);
            let run = |session: &Session, mode: &str| {
                let (code, out) = session
                    .run_command_with_env(ps, &cmd, 120, &[("CBX_CANARY", &canary), ("CBX_CANARY2", &canary2), ("CBX_OUT", &out_a), ("CBX_MODE", mode)])
                    .expect("run_command");
                println!("---- run_command mode={mode} exit {code}\n{}", out.trim());
                if mode == "read" {
                    let text = std::fs::read_to_string(session.workspace.join("cbx-a.txt")).unwrap_or_default();
                    let bad = crate::clipboard::testing::leak_violations(&text, &canary);
                    assert!(bad.is_empty(), "host clipboard reachable from the sandbox ({mode}): {bad:?}");
                }
            };
            // host-side owners of the canary: ownerless user32 text, then real OLE / WinRT owners (host child PowerShell)
            let host_ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
            let setters: [(&str, &str); 4] = [
                ("user32-ownerless", ""),
                (
                    "forms-SetText-flushed",
                    "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::SetText($env:CBX_CANARY); Start-Sleep 90",
                ),
                (
                    "forms-SetDataObject-live-owner",
                    "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::SetDataObject($env:CBX_CANARY,$false); $e=(Get-Date).AddSeconds(90); while((Get-Date) -lt $e){[System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 30}",
                ),
                (
                    "winrt-SetContent+Flush",
                    "Add-Type -AssemblyName System.Windows.Forms; [void][Windows.ApplicationModel.DataTransfer.Clipboard,Windows.ApplicationModel.DataTransfer,ContentType=WindowsRuntime]; $dp=New-Object Windows.ApplicationModel.DataTransfer.DataPackage; $dp.SetText($env:CBX_CANARY); [Windows.ApplicationModel.DataTransfer.Clipboard]::SetContent($dp); try{[Windows.ApplicationModel.DataTransfer.Clipboard]::Flush()}catch{}; $e=(Get-Date).AddSeconds(90); while((Get-Date) -lt $e){[System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 30}",
                ),
            ];
            let stop_file = top.join("stop-host-child.txt");
            for (name, script_h) in setters {
                let _ = std::fs::remove_file(&stop_file);
                let mut child = None;
                if script_h.is_empty() {
                    assert!(crate::clipboard::testing::set_text(&canary));
                } else {
                    assert!(crate::clipboard::testing::set_text("CBX-PRE-SETTER"));
                    child = Some(crate::clipboard::testing::KillOnDrop(
                        std::process::Command::new(host_ps)
                            .args(["-STA", "-NoProfile", "-Command", script_h])
                            .env("CBX_CANARY", &canary)
                            .env("CBX_STOP", &stop_file)
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn()
                            .expect("host child"),
                    ));
                    let mut ok = false;
                    for _ in 0..100 {
                        if crate::clipboard::testing::get_text().as_deref() == Some(canary.as_str()) {
                            ok = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    println!("== host setter {name}: host reads its canary: {ok}");
                }
                println!("== host setter {name}");
                run(&session, "read");
                if let Some(c) = child {
                    let _ = std::fs::write(&stop_file, "stop");
                    std::thread::sleep(Duration::from_secs(3));
                    drop(c); // KillOnDrop ends exactly this child
                }
            }
            {
                let mode = "write-user32";
                assert!(crate::clipboard::testing::set_text(&canary));
                run(&session, mode);
                let now = crate::clipboard::testing::get_text();
                println!("HOST after {mode}: text==sandbox value: {}", now.as_deref() == Some(canary2.as_str()));
                assert_eq!(now.as_deref(), Some(canary.as_str()), "a sandbox write reached the host clipboard ({mode})");
            }
            // the same read from a ConPTY terminal-like child
            assert!(crate::clipboard::testing::set_text(&canary));
            let env_b = session.env_with(&[("CBX_CANARY", &canary), ("CBX_CANARY2", &canary2), ("CBX_OUT", &format!("{}cbx-b.txt", session.drive_root)), ("CBX_MODE", "read")]);
            let cwd = PathBuf::from(&session.drive_root);
            let code = crate::shim::run_conpty_with(|hpc| {
                let o = RestrictedSpawnOptions {
                    exe_path: ps,
                    cmdline: &cmd,
                    cwd: Some(&cwd),
                    job: None,
                    stdio: None,
                    inherit_handles: &[],
                    pseudo_console: Some(hpc),
                    env_block: Some(&env_b),
                    extra_flags: CREATE_NEW_PROCESS_GROUP,
                    no_window: false,
                };
                session.job.spawn_root(&session.token, &session.ac, Some(&session.lp_desktop), &o)
            })
            .expect("conpty");
            let b = std::fs::read_to_string(ws.join("cbx-b.txt")).unwrap_or_else(|e| format!("no output file: {e}"));
            println!("---- ConPTY child mode=read exit {code}\n{}", b.trim());
            assert!(crate::clipboard::testing::leak_violations(&b, &canary).is_empty(), "ConPTY child reached the host clipboard: {b}");
            if node_pty_dist.is_some() {
                let js = ws.join("cbx-pty.js");
                std::fs::write(
                    &js,
                    "const pty = require(process.argv[2]);\nconst p = pty.spawn('C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe', ['-NoProfile','-ExecutionPolicy','Bypass','-File', process.argv[3]], {name:'xterm-256color', cols:120, rows:30, cwd: process.argv[4], useConptyDll:true, env: process.env});\np.onData(()=>{});\np.onExit(()=>process.exit(0));\nsetTimeout(()=>process.exit(2), 90000);\n",
                )
                .unwrap();
                assert!(crate::clipboard::testing::set_text(&canary));
                let node = dist.join("tools").join("node").join("node.exe");
                let reh_pty = PathBuf::from(format!("{}nodepty", session.drive_root));
                let out_c = format!("{}cbx-c.txt", session.drive_root);
                let ncmd = join_win32_args(&[
                    "node.exe",
                    &format!("{}cbx-pty.js", session.drive_root),
                    &reh_pty.to_string_lossy(),
                    &script,
                    &session.drive_root,
                ]);
                let (code, out) = session
                    .run_command_with_env(&node, &ncmd, 120, &[("CBX_CANARY", &canary), ("CBX_CANARY2", &canary2), ("CBX_OUT", &out_c), ("CBX_MODE", "read")])
                    .expect("node run");
                let c = std::fs::read_to_string(ws.join("cbx-c.txt")).unwrap_or_else(|e| format!("no output file: {e}"));
                println!("---- node-pty (useConptyDll) child exit {code} node-out [{}]\n{}", out.trim(), c.trim());
                assert!(crate::clipboard::testing::leak_violations(&c, &canary).is_empty(), "node-pty child reached the host clipboard: {c}");
            }
            let outcomes = session.teardown();
            println!("teardown problems: {:?}", teardown_problems(&outcomes));
        }));
        let restored = crate::clipboard::testing::restore(&saved);
        println!("host clipboard restored: {restored}");
        if let Err(e) = result {
            std::panic::resume_unwind(e);
        }
        assert!(restored);
    }

    /// The launch probe item `probe.clipboard_ole_focus` on the product build (LPAC): Blocked, launch passes; with
    /// the LPAC opt-out removed (test switch) the same real ConPTY focus-in route reaches OLE (hr 0 = Open) and
    /// the launch is REFUSED. Nothing touches the host clipboard (the item needs no canary).
    #[test]
    #[ignore = "host: session probe"]
    fn host_probe_clipboard_ole_focus_is_blocked_under_lpac_and_open_without_it() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (top, dist) = fresh_dist("m012-probe-ole");
        let _tmp = TmpGuard(top.clone());
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());

        let (res, items) = Session::start_reporting(&opts);
        for i in &items {
            println!("LPAC   [{}] {}: {}", if i.ok { "PASS" } else { "FAIL" }, i.name, i.detail);
        }
        let mut s = res.expect("product build: launch must pass");
        let ole = items.iter().find(|i| i.name == "probe.clipboard_ole_focus").expect("item present");
        assert!(ole.ok && ole.detail.contains("failed 0x"), "{ole:?}");
        let clip = items.iter().find(|i| i.name == "probe.clipboard").expect("item present");
        assert!(clip.ok && clip.detail.contains("Service-0x0-") && clip.detail.contains("code-sbx-") && clip.detail.contains("ui 0xFF"), "{clip:?}");
        let outcomes = s.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(s);

        crate::appcontainer::disable_lpac_for_tests(true);
        let (res, items) = Session::start_reporting(&opts);
        crate::appcontainer::disable_lpac_for_tests(false);
        for i in &items {
            println!("NOLPAC [{}] {}: {}", if i.ok { "PASS" } else { "FAIL" }, i.name, i.detail);
        }
        let err = res.err().expect("without LPAC the launch must be refused");
        assert!(err.contains("launch self-test FAILED") && err.contains("probe.clipboard_ole_focus"), "{err}");
        let ole = items.iter().find(|i| i.name == "probe.clipboard_ole_focus").expect("item present");
        assert!(!ole.ok && ole.detail.contains("reachable"), "{ole:?}");
        assert!(!err.contains("teardown problems"), "{err}");
    }
}