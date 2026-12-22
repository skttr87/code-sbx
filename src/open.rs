//! `code-sbx` / `code-sbx open [folder]` (M009 Step 5): the whole IDE launch.
//!
//! Order: M008 session (recovery, launch self-test) -> IDE server inside the job -> in-sandbox relay
//! -> host bridge -> tunnel -> the code-sbx window on `http://127.0.0.1:<IDE port>/?tkn=..&folder=/<x>:/`.
//! Every started part registers its stop on an [`UndoStack`]; closing the window, a failed start or a
//! console event runs it in reverse order (tunnel, bridge, relay, server) and then the full session
//! teardown (byte-identical H19, drive letter and label removed). A failed start names the failing
//! step, undoes everything already started and returns an error (exit code non-zero).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::bridge::Bridge;
use crate::diagnose::Diagnose;
use crate::ide_server::IdeServer;
use crate::lastfolder;
use crate::link::{LINK_PIPE_ENV, LinkServer, LinkServerOptions};
use crate::netutil::NetLog;
use crate::relay::Relay;
use crate::launch_par::Progress;
use crate::session::{BackgroundProcess, Session, SessionOptions, SpawnCtx, UndoOutcome, UndoStack, teardown_problems};
use crate::tunnel::{Tunnel, TunnelConfig};
use crate::window::{WindowControl, ide_start_url, ide_window_options_for, run_window};
use crate::window_rules::LinkSource;
use crate::workspace::validate_workspace_path;

/// Last workspace, one absolute path in `data\`.
pub const LAST_WORKSPACE_FILE: &str = "last-workspace.txt";
/// Host-side log of bridge, tunnel and window decisions (host names only, never tokens), `data\`.
pub const NET_LOG_FILE: &str = "ide-net.log";

// ------------------------------------------------------------------ arguments

#[derive(Debug, Default, PartialEq, Eq)]
pub struct OpenArgs {
    pub folder: Option<String>,
    pub accept_host_changes: bool,
    /// `diagnose`: the normal start plus extra logging (M011 Step 8, 3b)
    pub diagnose: bool,
    /// `--no-open` (diagnose, tests): the report is written but not opened in Notepad
    pub no_open: bool,
}

/// Arguments after the program name. `open` or `diagnose` may come first; `--accept-host-changes` anywhere;
/// the first plain argument is the folder. Any other flag or a second folder is an error.
pub fn parse_open_args(args: &[String]) -> Result<OpenArgs, String> {
    let mut out = OpenArgs::default();
    let rest = match args.first().map(String::as_str) {
        Some("open") => &args[1..],
        Some("diagnose") => {
            out.diagnose = true;
            &args[1..]
        }
        _ => args,
    };
    for a in rest {
        if a == "--accept-host-changes" {
            out.accept_host_changes = true;
        } else if a == "--no-open" && out.diagnose {
            out.no_open = true;
        } else if a.starts_with('-') {
            return Err(format!("unknown option `{a}`"));
        } else if out.folder.is_some() {
            return Err(format!("only one folder can be opened (got a second one: `{a}`)"));
        } else {
            out.folder = Some(a.clone());
        }
    }
    Ok(out)
}

/// Whether the arguments (after the program name) start the IDE: none at all, `open ...`, `diagnose ...`,
/// or only `--accept-host-changes`.
pub fn is_open_command(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        None | Some("open" | "diagnose") => true,
        Some(a) => a == "--accept-host-changes",
    }
}

// ------------------------------------------------------------------ last workspace

pub fn read_last_workspace(data_dir: &Path) -> Option<String> {
    let t = std::fs::read_to_string(data_dir.join(LAST_WORKSPACE_FILE)).ok()?;
    let line = t.lines().next()?.trim();
    (!line.is_empty()).then(|| line.to_string())
}

pub fn write_last_workspace(data_dir: &Path, workspace: &Path) -> Result<(), String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", data_dir.display()))?;
    let f = data_dir.join(LAST_WORKSPACE_FILE);
    std::fs::write(&f, workspace.to_string_lossy().as_bytes())
        .map_err(|e| format!("write(`{}`) failed: {e}", f.display()))
}

/// Which workspace to open: the given folder, else the last-used one while it still exists inside
/// `dist\workspace`, else `None` (= `dist\workspace` itself). Changes nothing on disk.
pub fn pick_workspace(dist_root: &Path, folder: Option<&str>, last: Option<&str>) -> Option<String> {
    if let Some(f) = folder {
        return Some(f.to_string());
    }
    let l = last?;
    let p = PathBuf::from(l);
    (p.is_dir() && validate_workspace_path(dist_root, &p).is_ok()).then(|| l.to_string())
}

// ------------------------------------------------------------------ start steps

/// One start step: starts a part and registers its stop on the undo stack.
pub type StepFn<C> = fn(&mut C, &mut UndoStack) -> Result<(), String>;

/// Called after each start step with its name, how long it took and whether it succeeded.
type StepTiming<'a> = &'a mut dyn FnMut(&str, Duration, bool);

#[derive(Debug, PartialEq, Eq)]
pub struct StepFailure {
    pub step: &'static str,
    pub error: String,
}

/// Run `steps` in order; stop at the first failure and name it. The caller runs the undo stack.
pub fn run_steps<C>(
    ctx: &mut C,
    undo: &mut UndoStack,
    steps: &[(&'static str, StepFn<C>)],
) -> Result<(), StepFailure> {
    run_steps_timed(ctx, undo, steps, &mut |_, _, _| {})
}

/// [`run_steps`] that reports each step's duration to `timing` (diagnose mode).
fn run_steps_timed<C>(
    ctx: &mut C,
    undo: &mut UndoStack,
    steps: &[(&'static str, StepFn<C>)],
    timing: StepTiming<'_>,
) -> Result<(), StepFailure> {
    for (name, f) in steps {
        let t = std::time::Instant::now();
        // M015 Step 2 test hook (debug builds only): a forced transient failure of this step
        let r = match crate::quiet::forced_failure(name) {
            Some(e) => Err(e),
            None => f(ctx, undo),
        };
        timing(name, t.elapsed(), r.is_ok());
        r.map_err(|error| StepFailure { step: name, error })?;
    }
    Ok(())
}

// ------------------------------------------------------------------ the flow

pub struct OpenOptions {
    pub dist_root: PathBuf,
    pub folder: Option<String>,
    pub accept_host_changes: bool,
    /// Exe that answers `__probe` / `__relay` (default: the running exe).
    pub probe_exe: Option<PathBuf>,
    /// Lets the caller close the window and watch its state (the launch flow creates its own).
    pub control: Arc<WindowControl>,
    /// diagnose mode (extra logs only; nothing about the sandbox changes)
    pub diagnose: Option<Arc<Diagnose>>,
}

impl OpenOptions {
    pub fn new(dist_root: &Path) -> Self {
        Self {
            dist_root: dist_root.to_path_buf(),
            folder: None,
            accept_host_changes: false,
            probe_exe: None,
            control: WindowControl::new(),
            diagnose: None,
        }
    }
}

#[derive(Debug)]
pub struct OpenOutcome {
    pub workspace: PathBuf,
    pub drive_root: String,
    pub ide_port: u16,
    pub proxy_port: u16,
    /// Stops of the parts and the session teardown, in the order they ran.
    pub teardown: Vec<UndoOutcome>,
}

impl OpenOutcome {
    pub fn problems(&self) -> Vec<String> {
        teardown_problems(&self.teardown)
    }
}

#[derive(Debug)]
pub struct OpenError {
    /// `session`, `link pipe`, `IDE server`, `relay`, `bridge`, `tunnel` or `window`.
    pub step: String,
    pub error: String,
    /// Problems of the undo that followed (empty = everything undone cleanly).
    pub teardown_problems: Vec<String>,
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "step `{}` failed: {}", self.step, self.error)?;
        if !self.teardown_problems.is_empty() {
            write!(f, "; teardown problems: {}", self.teardown_problems.join("; "))?;
        }
        Ok(())
    }
}

/// Page scripts for the self-test (`self-test --isolation`); the normal launch has none.
#[derive(Clone, Default)]
pub struct WindowProbe {
    pub page: Option<String>,
    pub frame: Option<String>,
    /// tests only (the field does not exist in the product build): answer the H22 dialog without showing it
    #[cfg(test)]
    pub auto_answer: Option<bool>,
}

/// What a running IDE stack lets an observer (the self-test) see.
#[derive(Default)]
pub struct PartsInfo {
    pub server: Option<Arc<BackgroundProcess>>,
    pub ide_port: u16,
    pub proxy_port: u16,
}

/// Values the steps hand to each other.
struct Flow<'a> {
    session: &'a Session,
    dist: PathBuf,
    log: Arc<NetLog>,
    control: Arc<WindowControl>,
    probe: WindowProbe,
    info: Arc<Mutex<PartsInfo>>,
    server: Option<Arc<BackgroundProcess>>,
    relay: Option<Arc<BackgroundProcess>>,
    token: String,
    server_pipe: String,
    relay_pipe: String,
    /// name of the H22 link pipe (`CODESBX_LINK_PIPE` of the sandbox)
    link_pipe: String,
    ide_port: u16,
    proxy_port: u16,
    /// per-launch proxy password (F5, never logged)
    proxy_password: String,
    /// the folder to open instead of the drive root (restored from the last run)
    restore: Option<lastfolder::Target>,
    /// store the folder the IDE has open (the normal launch; the self-test does not)
    remember_folder: bool,
    /// diagnose mode: step timings and the window title suffix
    diagnose: Option<Arc<Diagnose>>,
    /// M016: called when the window is shown / the IDE page has loaded (writes the timing lines)
    on_shown: Option<WindowHook>,
    on_ready: Option<WindowHook>,
}

/// A callback of the launch flow for a window event (any thread).
pub type WindowHook = Arc<dyn Fn() + Send + Sync>;

// ------------------------------------------------------------------ early parts (M016)

/// Steps that run BESIDE the launch self-test: they only start processes inside the job and a host pipe the
/// sandbox can talk to (link requests are refused until a window exists). No window, bridge, tunnel or
/// network path is among them.
pub const EARLY_STEPS: [&str; 2] = ["link pipe", "IDE server"];
/// Steps that start only after EVERY launch check passed (the gate): the network path (relay, bridge, tunnel)
/// and the window.
pub const GATED_STEPS: [&str; 4] = ["relay", "bridge", "tunnel", "window"];
/// How long the IDE server start waits for the network check (it has its own, longer, time limits).
const NET_CHECK_WAIT: Duration = Duration::from_secs(90);

/// What [`start_early`] started: its undo stack (link pipe, IDE server) and what the later steps need.
#[derive(Default)]
pub struct EarlyParts {
    undo: UndoStack,
    link_pipe: String,
    token: String,
    server_pipe: String,
    server: Option<Arc<BackgroundProcess>>,
    /// the step that failed (the rest of the early steps did not run)
    failure: Option<StepFailure>,
}

impl EarlyParts {
    /// The failed early step, if one failed (a transient one is retried by the caller like any other step).
    pub fn failure(&self) -> Option<&StepFailure> {
        self.failure.as_ref()
    }

    /// Undo what was started (reverse order); used when a launch check failed.
    pub fn undo(&mut self) -> Vec<UndoOutcome> {
        self.undo.run()
    }

    /// Names of the steps that were started and not yet undone.
    pub fn started(&self) -> Vec<&str> {
        self.undo.names()
    }
}

/// What the early steps need besides the spawn context.
pub struct EarlyInput {
    pub dist: PathBuf,
    pub control: Arc<WindowControl>,
    pub log: Arc<NetLog>,
    pub info: Arc<Mutex<PartsInfo>>,
}

/// H22 link pipe, started with the context's AppContainer SID. Returns the pipe name.
fn start_link_pipe(ctx: &SpawnCtx, control: &Arc<WindowControl>, log: &Arc<NetLog>, undo: &mut UndoStack) -> Result<String, String> {
    let job = ctx.job.clone();
    let control = control.clone();
    let mut server = LinkServer::start(LinkServerOptions {
        ac_sid: ctx.ac_sid_string()?,
        in_job: Arc::new(move |pid| job.live_pids().is_ok_and(|v| v.contains(&pid))),
        submit: Arc::new(move |link| control.submit_link(link, LinkSource::Program)),
        log: log.clone(),
        #[cfg(test)]
        ac_mask: None,
    })?;
    let name = server.pipe_name().to_string();
    undo.push("link pipe", move || {
        server.stop();
        Ok("link pipe closed".to_string())
    });
    Ok(name)
}

/// What the IDE server start hands to the later steps.
struct ServerStarted {
    token: String,
    pipe: String,
    process: Option<Arc<BackgroundProcess>>,
}

fn start_ide_server(
    ctx: &SpawnCtx,
    dist: &Path,
    link_pipe: &str,
    undo: &mut UndoStack,
    before_spawn: &dyn Fn(),
    cancel: &dyn Fn() -> bool,
) -> Result<ServerStarted, String> {
    let link_env = [(LINK_PIPE_ENV, link_pipe)];
    let mut server = IdeServer::start_in(ctx, dist, &link_env, before_spawn, cancel)?;
    let started = ServerStarted { token: server.token().to_string(), pipe: server.host_pipe_path().to_string(), process: server.process_handle() };
    undo.push("IDE server", move || server.stop());
    Ok(started)
}

/// Runs on the launch thread while the checks run: seeds the agent files, starts the link pipe and the IDE
/// server. The server is only a node process of the sandbox job: before a client connects it starts no
/// extension host (plan\knowledge.md, M016), so no workspace code runs; it waits for the network check to
/// finish before it is created (the broker's outbound counter must see only that check).
pub fn start_early(ctx: &SpawnCtx, progress: &Arc<Progress>, input: &EarlyInput) -> EarlyParts {
    let mut e = EarlyParts::default();
    let t = std::time::Instant::now();
    seed_agent_files(&input.dist, &ctx.drive_root, ctx.environment_facts);
    crate::launch_timing::record("seed", t.elapsed());
    crate::startscreen::begin("starting IDE server");
    let fail = |step: &'static str, error: String| Some(StepFailure { step, error });
    // step 1: the link pipe
    let t = std::time::Instant::now();
    let r = match crate::quiet::forced_failure("link pipe") {
        Some(err) => Err(err),
        None => start_link_pipe(ctx, &input.control, &input.log, &mut e.undo),
    };
    crate::launch_timing::record("link pipe", t.elapsed());
    match r {
        Ok(name) => e.link_pipe = name,
        Err(error) => {
            e.failure = fail("link pipe", error);
            crate::startscreen::end("starting IDE server");
            return e;
        }
    }
    // step 2: the IDE server
    let r = match crate::quiet::forced_failure("IDE server") {
        Some(err) => Err(err),
        None => start_ide_server(
            ctx,
            &input.dist,
            &e.link_pipe,
            &mut e.undo,
            &|| {
                if ctx.has_net_check {
                    progress.wait_done("net.check", NET_CHECK_WAIT);
                }
            },
            &|| progress.failed(),
        ),
    };
    match r {
        Ok(s) => {
            e.token = s.token;
            e.server_pipe = s.pipe;
            e.server = s.process;
            input.info.lock().unwrap_or_else(|x| x.into_inner()).server = e.server.clone();
        }
        Err(error) => e.failure = fail("IDE server", error),
    }
    crate::startscreen::end("starting IDE server");
    e
}

// ------------------------------------------------------------------ IDE server watchdog

/// How often the watchdog looks at the server process.
pub const WATCHDOG_POLL: Duration = Duration::from_millis(500);
/// After the server is seen dead: wait this long for a close that is already under way (console
/// event, user) before reporting it as a failure.
pub const WATCHDOG_GRACE: Duration = Duration::from_millis(400);

/// Text of the message box and of the error when the IDE server stops during a session.
pub fn server_died_message(code: u32) -> String {
    format!(
        "The IDE server inside the sandbox stopped unexpectedly (exit code {code}), so code-sbx is closing this \
         window and ending the session. Your files are not affected. Start code-sbx again to continue."
    )
}

/// Polls `exit_code` (the server process) until it reports an exit or `stop` is set. On an exit that is
/// not part of a close already under way it calls `control.fail(..)` (message, then window close) and
/// returns the exit code. Returns `None` when stopped or when the window was closing anyway.
pub fn watch_server(
    exit_code: impl Fn() -> Option<u32>,
    control: &WindowControl,
    stop: &AtomicBool,
    poll: Duration,
    grace: Duration,
) -> Option<u32> {
    watch_part(exit_code, control, stop, poll, grace, server_died_message)
}

/// Text of the message box and of the error when the in-sandbox relay stops during a session (F10): the
/// same message as for the server, naming the network relay.
pub fn relay_died_message(code: u32) -> String {
    format!(
        "The network relay inside the sandbox stopped unexpectedly (exit code {code}), so code-sbx is closing this \
         window and ending the session. Your files are not affected. Start code-sbx again to continue."
    )
}

/// [`watch_server`] for the relay process.
pub fn watch_relay(
    exit_code: impl Fn() -> Option<u32>,
    control: &WindowControl,
    stop: &AtomicBool,
    poll: Duration,
    grace: Duration,
) -> Option<u32> {
    watch_part(exit_code, control, stop, poll, grace, relay_died_message)
}

/// The shared watchdog: `message(code)` is the text shown when the watched process exits.
fn watch_part(
    exit_code: impl Fn() -> Option<u32>,
    control: &WindowControl,
    stop: &AtomicBool,
    poll: Duration,
    grace: Duration,
    message: fn(u32) -> String,
) -> Option<u32> {
    while !stop.load(Ordering::SeqCst) {
        if let Some(code) = exit_code() {
            // a console event ends the job first and closes the window a moment later
            std::thread::sleep(grace);
            if stop.load(Ordering::SeqCst) || control.is_closing() {
                return None;
            }
            control.fail(&message(code));
            return Some(code);
        }
        std::thread::sleep(poll);
    }
    None
}

/// H22: the link pipe (sandbox AppContainer SID only, client must be in the session job) whose
/// requests go to the window's confirmation dialog. Started before the IDE server, which passes the
/// pipe name on to every program inside.
fn step_links(c: &mut Flow<'_>, undo: &mut UndoStack) -> Result<(), String> {
    c.link_pipe = start_link_pipe(&c.session.spawn_ctx()?, &c.control, &c.log, undo)?;
    Ok(())
}

/// Used when the server is started after the checks (`run_parts` without early parts: the self-test pages
/// and the MCP tests); the launch itself starts it through [`start_early`].
fn step_server(c: &mut Flow<'_>, undo: &mut UndoStack) -> Result<(), String> {
    crate::startscreen::status("starting IDE server");
    let s = start_ide_server(&c.session.spawn_ctx()?, &c.dist, &c.link_pipe, undo, &|| {}, &|| false)?;
    c.token = s.token;
    c.server_pipe = s.pipe;
    c.server = s.process;
    c.info.lock().unwrap_or_else(|e| e.into_inner()).server = c.server.clone();
    Ok(())
}

fn step_relay(c: &mut Flow<'_>, undo: &mut UndoStack) -> Result<(), String> {
    let mut relay = Relay::start(c.session, &c.dist)?;
    c.relay_pipe = relay.host_pipe_path().to_string();
    c.relay = relay.process_handle();
    undo.push("relay", move || relay.stop());
    Ok(())
}

fn step_bridge(c: &mut Flow<'_>, undo: &mut UndoStack) -> Result<(), String> {
    let mut bridge =
        Bridge::start(&c.dist.join("data"), c.server_pipe.clone(), c.token.clone(), c.log.clone(), Some(c.session.job.clone()))?;
    c.ide_port = bridge.port();
    c.info.lock().unwrap_or_else(|e| e.into_inner()).ide_port = c.ide_port;
    let port = c.ide_port;
    undo.push("bridge", move || {
        bridge.stop();
        drop(bridge);
        Ok(format!("bridge on port {port} closed"))
    });
    Ok(())
}

fn step_tunnel(c: &mut Flow<'_>, undo: &mut UndoStack) -> Result<(), String> {
    let mut tunnel = Tunnel::start(
        c.session.job.clone(),
        c.relay_pipe.clone(),
        c.ide_port,
        TunnelConfig::default(),
        c.log.clone(),
    )?;
    c.proxy_port = tunnel.port();
    c.proxy_password = tunnel.password().to_string();
    c.info.lock().unwrap_or_else(|e| e.into_inner()).proxy_port = c.proxy_port;
    let port = c.proxy_port;
    undo.push("tunnel", move || {
        tunnel.stop();
        drop(tunnel);
        Ok(format!("tunnel on port {port} closed"))
    });
    Ok(())
}

/// Runs the message loop of the window on this thread until the window closes.
fn step_window(c: &mut Flow<'_>, _undo: &mut UndoStack) -> Result<(), String> {
    crate::startscreen::status("opening window");
    // M016: the window reports when it is shown and when the IDE page has loaded (timing lines)
    let t_window = std::time::Instant::now();
    let shown = c.on_shown.clone();
    c.control.set_shown_hook(Box::new(move || {
        crate::launch_timing::record("window", t_window.elapsed());
        if let Some(f) = &shown {
            f();
        }
    }));
    if let Some(f) = c.on_ready.clone() {
        c.control.set_ready_hook(Box::new(move || f()));
    }
    if c.probe.page.is_none() {
        println!(
            "code-sbx: IDE open on 127.0.0.1:{} (workspace {} -> {}). Close the window to end the session.",
            c.ide_port,
            c.session.drive_root,
            c.session.workspace.display()
        );
    }
    let mut opts = ide_window_options_for(
        &c.session.drive_root,
        &c.token,
        c.ide_port,
        c.proxy_port,
        &c.proxy_password,
        &c.dist,
        c.log.clone(),
        c.control.clone(),
    );
    opts.probe_script = c.probe.page.clone();
    opts.frame_probe = c.probe.frame.clone();
    opts.title_bar = c.session.title_bar;
    opts.diagnose = c.diagnose.is_some();
    // the folder the IDE has open: restored from the last run (same workspace root, also with an explicit
    // argument), and remembered again whenever the IDE page changes it
    let letter = c.session.drive_root.chars().next().unwrap_or('X');
    if let Some(t) = c.restore.as_ref() {
        opts.url = ide_start_url(c.ide_port, &c.token, letter, Some(t));
    }
    if c.remember_folder {
        let (data, root, log) = (c.dist.join("data"), c.session.workspace.clone(), c.log.clone());
        opts.on_folder = Some(Arc::new(move |t: &lastfolder::Target| {
            if let Err(e) = lastfolder::save(&data, &root, t) {
                log.log(&format!("open folder not stored: {e}"));
            }
        }));
    }
    // logoff / shutdown / restart: the folder is flushed by the window, then the sandbox job ends (the
    // host changes undone by the normal teardown are repaired by the next launch or `cleanup-host`)
    let job = c.session.job.handle() as usize;
    opts.on_end_session = Some(Arc::new(move || crate::session::terminate_job_for_end_of_session(job)));
    #[cfg(test)]
    {
        opts.auto_answer = c.probe.auto_answer;
    }
    // watchdog: if the server process dies, the window shows a message and closes, and the caller
    // tears everything down as after a normal close
    // (F10: the same watchdog also watches the in-sandbox relay; either one dying ends the session)
    let stop = Arc::new(AtomicBool::new(false));
    let watched: [(&'static str, Option<Arc<BackgroundProcess>>); 2] =
        [("IDE server", c.server.clone()), ("relay", c.relay.clone())];
    let watchers: Vec<_> = watched
        .into_iter()
        .filter_map(|(what, p)| {
            let p = p?;
            let (ctl, stop2, log) = (c.control.clone(), stop.clone(), c.log.clone());
            std::thread::Builder::new()
                .name(format!("code-sbx-watchdog-{what}"))
                .spawn(move || {
                    let code = if what == "relay" {
                        watch_relay(|| p.exit_code(), &ctl, &stop2, WATCHDOG_POLL, WATCHDOG_GRACE)
                    } else {
                        watch_server(|| p.exit_code(), &ctl, &stop2, WATCHDOG_POLL, WATCHDOG_GRACE)
                    };
                    if let Some(code) = code {
                        log.log(&format!("watchdog: {what} exited with code {code}; closing the window"));
                    }
                })
                .ok()
        })
        .collect();
    let result = run_window(opts);
    stop.store(true, Ordering::SeqCst);
    for w in watchers {
        let _ = w.join();
    }
    result
}

fn start_steps<'a>() -> [(&'static str, StepFn<Flow<'a>>); 6] {
    [
        ("link pipe", step_links),
        ("IDE server", step_server),
        ("relay", step_relay),
        ("bridge", step_bridge),
        ("tunnel", step_tunnel),
        ("window", step_window),
    ]
}

/// Result of [`run_parts`].
pub struct PartsRun {
    pub started: Result<(), StepFailure>,
    /// Stops of the parts (tunnel, bridge, relay, server), in the order they ran.
    pub teardown: Vec<UndoOutcome>,
    pub ide_port: u16,
    pub proxy_port: u16,
}

/// What the window opens and remembers (`run_parts`): the self-test opens the drive root and remembers nothing.
#[derive(Default)]
pub struct FolderPlan {
    pub restore: Option<lastfolder::Target>,
    pub remember: bool,
    /// diagnose mode
    pub diagnose: Option<Arc<Diagnose>>,
    /// M016: the window is shown / the IDE page has loaded (the launch writes its timing lines there)
    pub on_shown: Option<WindowHook>,
    pub on_ready: Option<WindowHook>,
}

/// Start the IDE server, relay, bridge and tunnel inside `session`, run the window on this thread until
/// it closes (or a step failed), then stop the parts in reverse order. The session itself stays up.
pub fn run_parts(
    session: &Session,
    dist: &Path,
    control: Arc<WindowControl>,
    log: Arc<NetLog>,
    probe: WindowProbe,
    info: Arc<Mutex<PartsInfo>>,
    folder: FolderPlan,
) -> PartsRun {
    run_parts_with(session, dist, control, log, probe, info, folder, None)
}

/// [`run_parts`] with the early parts (link pipe, IDE server) already started beside the self-test: only the
/// gated steps (relay, bridge, tunnel, window) run here. A failed early step is returned as the failure of
/// the start, after its parts were undone.
#[allow(clippy::too_many_arguments)]
pub fn run_parts_with(
    session: &Session,
    dist: &Path,
    control: Arc<WindowControl>,
    log: Arc<NetLog>,
    probe: WindowProbe,
    info: Arc<Mutex<PartsInfo>>,
    folder: FolderPlan,
    early: Option<EarlyParts>,
) -> PartsRun {
    let FolderPlan { restore, remember: remember_folder, diagnose, on_shown, on_ready } = folder;
    let mut flow = Flow {
        session,
        dist: dist.to_path_buf(),
        log,
        control,
        probe,
        info,
        server: None,
        relay: None,
        token: String::new(),
        server_pipe: String::new(),
        relay_pipe: String::new(),
        link_pipe: String::new(),
        ide_port: 0,
        proxy_port: 0,
        proxy_password: String::new(),
        restore,
        remember_folder,
        diagnose: diagnose.clone(),
        on_shown,
        on_ready,
    };
    let mut undo = UndoStack::default();
    let all = start_steps();
    let mut steps: &[(&'static str, StepFn<Flow<'_>>)] = &all;
    if let Some(mut e) = early {
        if let Some(f) = e.failure.take() {
            return PartsRun { started: Err(f), teardown: e.undo.run(), ide_port: 0, proxy_port: 0 };
        }
        undo = std::mem::take(&mut e.undo);
        flow.link_pipe = std::mem::take(&mut e.link_pipe);
        flow.token = std::mem::take(&mut e.token);
        flow.server_pipe = std::mem::take(&mut e.server_pipe);
        flow.server = e.server.take();
        steps = &all[EARLY_STEPS.len()..];
    }
    let mut timing = |name: &str, took: Duration, ok: bool| {
        if matches!(name, "relay" | "bridge" | "tunnel") {
            crate::launch_timing::record(name, took);
        }
        if let Some(d) = &diagnose {
            let ok = if ok { "" } else { " (failed)" };
            if name == "window" {
                // this step runs until the window is closed
                d.note(&format!("window step ended after {} ms (it runs until the window closes){ok}", took.as_millis()));
            } else {
                d.step(&format!("{name}{ok}"), took);
            }
        }
    };
    let started = run_steps_timed(&mut flow, &mut undo, steps, &mut timing);
    let (ide_port, proxy_port) = (flow.ide_port, flow.proxy_port);
    drop(flow);
    PartsRun { started, teardown: undo.run(), ide_port, proxy_port }
}
/// Seed the `sbx-shell` MCP entry and the global rule for Antigravity (M009 Step 6b) and the agent
/// environment facts (M010 Step 7b, `[agents] environment_facts`) before the IDE server starts. The
/// server exe is the staged `tools\code-sbx-probe.exe` (the sandbox can run it, cannot write it).
/// Problems are warnings only; the launch goes on. Returns the lines (also logged).
pub(crate) fn seed_agent_files(dist: &Path, drive_root: &str, environment_facts: bool) -> Vec<String> {
    let exe = crate::strip_verbatim_prefix(&dist.join("tools").join(crate::session::PROBE_EXE_NAME));
    let home = crate::env_block::sandbox_home_dir(dist);
    let log = crate::mcp_shell::Logger::checked(&home, crate::mcp_shell::Logger::log_path(&home));
    let facts = crate::agent_env::Facts { enabled: environment_facts, canary: crate::agent_env::canary_enabled() };
    let lines = crate::mcp_seed::seed_sbx_shell(&home, &exe, drive_root, facts);
    for line in &lines {
        if line.starts_with("WARNING") {
            eprintln!("code-sbx: {line}");
        }
        log.line(&format!("seed: {line}"));
    }
    if facts.canary {
        println!("code-sbx: agent environment canary ON (debug build, {}=1)", crate::agent_env::CANARY_ENV);
    }
    lines
}

/// The IDE network log: a file (with the F5 rotation: the previous launch's log is kept as .1, the one before as
/// .2, the new launch starts empty) only in diagnose mode; otherwise no file at all.
#[cfg(test)]
pub(crate) fn net_log_for(log_file: &Path, diagnose: bool) -> Arc<NetLog> {
    let log = NetLog::with_cap(None, crate::netutil::IDE_NET_LOG_CAP);
    if diagnose {
        attach_net_log_file(&log, log_file);
    }
    log
}

/// Diagnose mode: the rotated `ide-net.log` joins a log that so far lives in memory only (it is built before the
/// session start, because the link pipe starts beside the launch self-test).
fn attach_net_log_file(log: &NetLog, log_file: &Path) {
    crate::netutil::rotate_session_log(log_file);
    log.attach_file(log_file, crate::netutil::IDE_NET_LOG_CAP);
}

/// Start everything, show the window, and tear everything down when it closes.
pub fn run_open(opts: &OpenOptions) -> Result<OpenOutcome, OpenError> {
    let dist = opts.dist_root.as_path();
    let data_dir = dist.join("data");
    let last = read_last_workspace(&data_dir);
    let pick = pick_workspace(dist, opts.folder.as_deref(), last.as_deref());

    let mut sopts = SessionOptions::new(dist);
    sopts.workspace = pick;
    sopts.accept_host_changes = opts.accept_host_changes;
    sopts.probe_exe = opts.probe_exe.clone();
    // M012 Step 1B: the broker's decisions are observed (and logged) only in diagnose mode
    sopts.net_observer = opts.diagnose.as_ref().map(|d| d.broker_observer());
    // F2 (6b): the old workspace\.ignore is removed on every launch, before the sandbox runs anything
    let ignore_note = crate::seed::remove_old_workspace_ignore(dist);
    let diag = opts.diagnose.clone();
    let control = opts.control.clone();
    // M016: the IDE network log and the parts info exist before the session, because the link pipe and the IDE
    // server start beside the launch self-test (in diagnose mode the log's file is attached after the session
    // start, when `data\` has its permissions)
    let net_log = NetLog::with_cap(None, crate::netutil::IDE_NET_LOG_CAP);
    let info = Arc::new(Mutex::new(PartsInfo::default()));
    let early_in = EarlyInput { dist: dist.to_path_buf(), control: control.clone(), log: net_log.clone(), info: info.clone() };
    let t_session = std::time::Instant::now();
    // the checks run in parallel and the link pipe + IDE server start beside them; relay, bridge, tunnel, window,
    // watchers and everything else wait behind the gate (`Session::start_gated` returns only when EVERY check passed)
    let (started, _items) = Session::start_gated(
        &sopts,
        |ctx, progress| start_early(ctx, progress, &early_in),
        |mut early: EarlyParts| early.undo(),
    );
    let (mut session, early) = started
        .map_err(|error| OpenError { step: "session".into(), error, teardown_problems: Vec::new() })?;
    if let Some(d) = &diag {
        d.step("session (recovery, launch self-test, IDE server)", t_session.elapsed());
        // after the session start: `data\` has its permissions now, the folder inherits them
        if let Err(e) = d.open_folder() {
            eprintln!("code-sbx diagnose: {e}");
        }
        attach_net_log_file(&net_log, &data_dir.join(NET_LOG_FILE));
    }
    println!(
        "code-sbx: launch self-test passed ({} checks). Workspace {} -> {}",
        session.self_test.len(),
        session.drive_root,
        session.workspace.display()
    );
    if let Err(e) = write_last_workspace(&data_dir, &session.workspace) {
        eprintln!("code-sbx: could not remember the workspace: {e}");
    }
    // the folder argument is the workspace ROOT (mapped to the drive), not the folder the IDE has open: the stored
    // folder comes back whenever this launch's root is the root it belongs to (load compares the roots)
    let t_after = std::time::Instant::now();
    let restore = lastfolder::load(&data_dir, &session.workspace);
    let hook_control = control.clone();
    session.watch_console_events(Arc::new(move || hook_control.close()));

    // M010 Steps 2 and 3: system-box watcher (data\security.log) with the badge and the IDE banner for boxes
    // attributed to the sandbox; fail-safe, a failed start only warns
    let warnings = crate::warn::Warnings::new(Some(control.clone()));
    // M010 Step 5: a second attributed box of the same process within 60 s is closed and, once confirmed, the
    // process is ended (`sandbox.toml [watcher] end_repeat_offenders`, default true)
    let offenders = crate::offender::Offenders::new(session.end_repeat_offenders, session.job.clone(), warnings.notice_fn());
    let mut watcher = crate::watcher::start_for_job(
        session.job.clone(),
        &data_dir,
        Some(crate::offender::chain(warnings.sink(), offenders.sink())),
        session.end_repeat_offenders,
    );
    if let Some(w) = watcher.as_ref() {
        offenders.attach_log(w.log());
    }
    // M010 Step 4: WM_CLOSE for stray GUI windows of sandbox programs on our own hidden desktop
    let mut sweeper = crate::desktop_sweeper::start_for_session(
        session.desktop_handle(),
        session.job.clone(),
        &data_dir,
        watcher.as_ref().map(|w| w.log()),
    );
    // M011 Step 1: job accounting in data\security.log every 5 min and once at session end
    let security_log = watcher.as_ref().map_or_else(
        || NetLog::with_cap(Some(&data_dir.join(crate::watcher::SECURITY_LOG_FILE)), crate::netutil::SECURITY_LOG_CAP),
        |w| w.log(),
    );
    if let Some(d) = &diag {
        // diagnose mode: copies of the security log (usage every minute) and the process events go to the folder
        security_log.set_tee(d.security_copy());
        if let Some(l) = d.log() {
            session.job.start_process_log(l);
        }
        session.job.start_usage_log_every(security_log.clone(), crate::diagnose::USAGE_EVERY);
    } else {
        session.job.start_usage_log(security_log.clone());
    }
    if let Some(n) = &ignore_note {
        security_log.log(&format!("{} {n}", crate::netutil::local_stamp()));
    }
    security_log.log(&format!("{} {}", crate::netutil::local_stamp(), crate::appcontainer::token_mode_line()));
    // the private NUL device map's notes (built, failed, closed) go to security.log too
    crate::nulmap::attach_log(security_log.clone());
    for note in crate::safefs::take_moved_notes() {
        security_log.log(&format!("{} {}", crate::netutil::local_stamp(), note));
    }
    // M012 Step 1A: why this token (the network category); one line per session, no traffic
    if let Some(n) = &session.net {
        security_log.log(&format!("{} network: {}", crate::netutil::local_stamp(), n.reason()));
    }
    // a session on the product token keeps it if a Public network appears later: warn (no session end)
    let mut public_watch = (session.net.is_some() && crate::netmode::current() == crate::netmode::NetMode::Product)
        .then(|| crate::netmode::start_public_watch(security_log.clone(), warnings.notice_fn()));
    // M011 Step 2b (M4): limit warnings and hard-limit refusals -> security.log line + IDE banner (rate limited)
    security_log.log(&crate::job::format_limits_line(
        &crate::netutil::local_stamp(),
        &session.limits,
        crate::job::physical_memory(),
    ));
    let timing_log = security_log.clone();
    session.job.start_limit_reports(crate::job::limit_report_sink(security_log, warnings.notice_fn()));

    // M012 Step 1B: network decisions (window, bridge, tunnel, broker) are written only in diagnose mode; a normal
    // run keeps them in memory only and creates no ide-net.log (an old one is left as it is)
    if let Some(d) = &diag {
        net_log.set_tee_urls_reduced(d.net_copy());
        d.step("watcher, sweeper and limits started", t_after.elapsed());
    }
    // M016: the timing line goes to security.log when the window is shown, the page line when the IDE page loaded
    let timer = crate::launch_timing::current().unwrap_or_else(crate::launch_timing::begin);
    let on_shown: WindowHook = {
        let (timer, log, diag) = (timer.clone(), timing_log.clone(), diag.clone());
        Arc::new(move || {
            log.log(&format!("{} {}", crate::netutil::local_stamp(), timer.line(timer.elapsed())));
            if let Some(l) = crate::nul_fallback::log_line() {
                log.log(&format!("{} {l}", crate::netutil::local_stamp()));
            }
            if let Some(d) = &diag {
                for l in timer.detail_lines() {
                    d.note(&l);
                }
            }
        })
    };
    let on_ready: WindowHook = {
        let (timer, log) = (timer.clone(), timing_log);
        Arc::new(move || {
            log.log(&format!(
                "{} {} IDE page loaded {} after the start",
                crate::netutil::local_stamp(),
                crate::launch_timing::PAGE_PREFIX,
                crate::launch_timing::fmt_duration(timer.elapsed())
            ));
        })
    };
    let parts = run_parts_with(
        &session,
        dist,
        control,
        net_log,
        WindowProbe::default(),
        info,
        FolderPlan { restore, remember: true, diagnose: diag.clone(), on_shown: Some(on_shown), on_ready: Some(on_ready) },
        Some(early),
    );
    let (started, ide_port, proxy_port) = (parts.started, parts.ide_port, parts.proxy_port);
    // stopped before the session ends (the sweeper first: its desktop handle goes with the teardown);
    // a box still open is logged and left alone
    if let Some(s) = sweeper.as_mut() {
        s.stop();
    }
    drop(sweeper);
    if let Some(p) = public_watch.as_mut() {
        p.stop();
    }
    drop(public_watch);
    if let Some(w) = watcher.as_mut() {
        w.stop();
    }
    drop(watcher);
    drop(offenders); // holds the job: gone before the session is torn down
    warnings.stop(); // the badges go before the session is torn down

    // window closed, or a step failed: parts in reverse order (done by run_parts), then the whole session
    let mut outcomes = parts.teardown;
    session.job.stop_limit_reports();
    session.job.finish_usage_log();
    let t_teardown = std::time::Instant::now();
    outcomes.extend(session.teardown());
    if let Some(d) = &diag {
        d.step("session teardown", t_teardown.elapsed());
        for o in &outcomes {
            d.note(&format!("teardown: {}", o.line()));
        }
    }
    let workspace = session.workspace.clone();
    let drive_root = session.drive_root.clone();
    drop(session);
    match started {
        Ok(()) => Ok(OpenOutcome { workspace, drive_root, ide_port, proxy_port, teardown: outcomes }),
        Err(f) => Err(OpenError {
            step: f.step.to_string(),
            error: f.error,
            teardown_problems: teardown_problems(&outcomes),
        }),
    }
}

/// `code-sbx` / `code-sbx open [folder]` from the command line. Returns the process exit code: 0 only
/// when the window closed normally and every teardown step was clean.
pub fn run_open_command(dist_root: &Path, args: &OpenArgs) -> i32 {
    // "Try again" in the calm dialog runs the whole start again, start screen included
    loop {
        if let Some(code) = start_once(dist_root, args) {
            return code;
        }
    }
}

/// Waits `d` in short slices; false when the user closed the program meanwhile (console event).
fn wait_unless_closing(control: &WindowControl, d: Duration) -> bool {
    let end = std::time::Instant::now() + d;
    while std::time::Instant::now() < end {
        if control.is_closing() {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100).min(end.saturating_duration_since(std::time::Instant::now())));
    }
    !control.is_closing()
}

/// M015 Step 2: the silent repairs, then the launch with whole-launch retries for temporary failures (about
/// 60 s, `quiet::RetryPolicy`). Every attempt undoes everything it changed before it returns its error, so a
/// retry starts from the same host state as the first try. An isolation failure or anything not clearly
/// transient (`quiet::classify`) is returned at once. Returns the last result and the number of attempts.
pub(crate) fn run_open_quietly(opts: &OpenOptions) -> (Result<OpenOutcome, OpenError>, u32) {
    let dist = opts.dist_root.as_path();
    let t_repair = std::time::Instant::now();
    crate::quiet::silent_repair(dist);
    crate::launch_timing::record("repair", t_repair.elapsed());
    let t0 = std::time::Instant::now();
    crate::quiet::retry_loop(
        &crate::quiet::RetryPolicy::default(),
        |n| {
            if n > 1 {
                if let Some(t) = crate::launch_timing::current() {
                    t.new_attempt();
                }
            } else {
                crate::startscreen::mark_attempt();
            }
            run_open(opts)
        },
        |e| crate::quiet::classify(&e.step, &e.error, &e.teardown_problems),
        || t0.elapsed(),
        |n, e, delay| {
            crate::quiet::log_line(
                dist,
                &format!("launch attempt {n} failed at step `{}` (temporary; everything undone; next try in {} s): {}", e.step, delay.as_secs(), e.error),
            );
            // ONE start-screen line, updated in place for every retry
            crate::startscreen::wait(&format!("waiting for Windows, trying again ({})", n + 1));
            let t_wait = std::time::Instant::now();
            let go_on = wait_unless_closing(&opts.control, delay);
            crate::quiet::log_line(dist, &format!("waited {} ms before try {}", t_wait.elapsed().as_millis(), n + 1));
            go_on
        },
    )
}

/// One start (screen, repair, launch, window, teardown, failure dialog). `None` = the user chose "Try again".
fn start_once(dist_root: &Path, args: &OpenArgs) -> Option<i32> {
    use crate::quiet::{Choice, DialogKind, FailureClass, FailureInfo};
    // M015 Step 1: the start screen comes first; it closes when the IDE window is shown or the launch fails
    let timer = crate::launch_timing::begin();
    crate::startscreen::start(dist_root);
    timer.record("screen", timer.elapsed());
    let mut opts = OpenOptions::new(dist_root);
    opts.folder = args.folder.clone();
    opts.accept_host_changes = args.accept_host_changes;
    if args.diagnose {
        opts.diagnose = Some(Diagnose::start(dist_root));
    }
    let (result, attempts) = run_open_quietly(&opts);
    crate::startscreen::close();
    // a message box of the watchdog is answered only after the host is already restored
    opts.control.wait_for_notice();
    let code = match result {
        Err(e) => {
            let class = crate::quiet::classify(&e.step, &e.error, &e.teardown_problems);
            if let Some(d) = &opts.diagnose {
                d.note(&format!("open failed: {e}"));
            }
            let kind_words = match class {
                FailureClass::Isolation => "refused by the isolation self-test (never retried)",
                FailureClass::Transient => "temporary problem that did not go away",
                FailureClass::NonRetryable => "not retried",
            };
            crate::quiet::log_line(dist_root, &format!("launch failed after {attempts} attempt(s), {kind_words}: {e}"));
            eprintln!("code-sbx open: {e}"); // console only (the detached start has no console)
            let info = FailureInfo {
                step: e.step.clone(),
                error: e.error.clone(),
                teardown_problems: e.teardown_problems.clone(),
                attempts,
                class,
            };
            let kind = crate::quiet::dialog_kind(class, &e.error);
            match crate::quiet::failure_dialog(dist_root, kind, &info) {
                Choice::TryAgain => return None,
                Choice::Close => 1,
            }
        }
        Ok(out) => {
            for o in &out.teardown {
                println!("code-sbx teardown: {}", o.line());
            }
            let problems = out.problems();
            if problems.is_empty() {
                println!(
                    "code-sbx: closed. {} step(s) undone cleanly; {} released, host restored.",
                    out.teardown.len(),
                    out.drive_root
                );
                0
            } else {
                let text = problems.join("; ");
                crate::quiet::log_line(dist_root, &format!("closed with teardown problems: {text}"));
                eprintln!("code-sbx open: teardown problems: {text}");
                let info = FailureInfo {
                    step: "teardown".into(),
                    error: text,
                    teardown_problems: problems,
                    attempts,
                    class: FailureClass::NonRetryable,
                };
                let _ = crate::quiet::failure_dialog(dist_root, DialogKind::ClosedWithProblems, &info);
                1
            }
        }
    };
    if let Some(d) = &opts.diagnose {
        finish_diagnose(dist_root, d, args.no_open);
    }
    Some(code)
}

/// Diagnose mode at the end: the redacted report (with the diagnose logs) goes into the diagnose folder and
/// is opened in Notepad (the folder is not opened); one line says what to do with it. Nothing is uploaded.
/// A launch that failed before the session started has no folder (it is made after the session start): then
/// nothing is created and there is no report.
fn finish_diagnose(dist_root: &Path, d: &Diagnose, no_open: bool) {
    let Some(dir) = d.dir() else {
        eprintln!("code-sbx diagnose: the launch ended before the session started, so there is no diagnose folder and no report");
        return;
    };
    let text = crate::report::build_report(
        dist_root,
        &crate::report::ReportOptions {
            diagnose_dir: Some(dir.clone()),
            headline: Some(crate::diagnose::CLOSING_LINE.to_string()),
            ..Default::default()
        },
    );
    let file = dir.join("report.txt");
    if let Err(e) = crate::report::write_new(&file, &text) {
        crate::host::notify_error(&format!("code-sbx diagnose: {e}"));
        return;
    }
    println!("code-sbx diagnose: report written to {}", crate::strip_verbatim_prefix(&file).display());
    println!("{}", crate::diagnose::CLOSING_LINE);
    if !no_open {
        if let Err(e) = crate::report::open_in_notepad(&file) {
            eprintln!("code-sbx diagnose: {e}");
        }
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env_host_tests::project_tmp;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn network_logs_are_files_only_in_diagnose_mode_and_a_normal_run_has_no_observer() {
        let top = project_tmp(&format!("netlog-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let _g = crate::env_host_tests::TmpGuard(top.clone());
        let file = top.join("data").join(NET_LOG_FILE);
        // normal: lines are kept in memory only, no file and no folder is created, an old file is left as it is
        let n = net_log_for(&file, false);
        n.log("tunnel: CONNECT example.com:443 ok");
        assert_eq!(n.recent().len(), 1);
        assert!(!file.exists() && !top.join("data").exists());
        std::fs::create_dir_all(top.join("data")).unwrap();
        std::fs::write(&file, "old launch\n").unwrap();
        let _ = net_log_for(&file, false);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "old launch\n");
        // diagnose: the file is written, the old one rotated to .1
        let d = net_log_for(&file, true);
        d.log("tunnel: CONNECT example.com:443 ok");
        assert!(std::fs::read_to_string(&file).unwrap().contains("CONNECT example.com:443"));
        assert_eq!(std::fs::read_to_string(top.join("data").join("ide-net.log.1")).unwrap(), "old launch\n");
        // the broker observer exists only for a diagnose run
        let normal = OpenOptions::new(&top);
        assert!(normal.diagnose.is_none());
        assert!(normal.diagnose.as_ref().map(|d| d.broker_observer()).is_none());
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn the_early_steps_start_no_window_or_network_path_and_the_gated_ones_come_after_them() {
        let all: Vec<&str> = start_steps().iter().map(|(n, _)| *n).collect();
        let joined: Vec<&str> = EARLY_STEPS.iter().chain(GATED_STEPS.iter()).copied().collect();
        assert_eq!(all, joined, "the step order is: early steps, then the gated ones");
        // what must wait for every check: the network path and the window
        for gated in ["relay", "bridge", "tunnel", "window"] {
            assert!(GATED_STEPS.contains(&gated), "{gated} must be behind the gate");
            assert!(!EARLY_STEPS.contains(&gated), "{gated} must not start beside the checks");
        }
        assert_eq!(EARLY_STEPS, ["link pipe", "IDE server"]);
    }

    #[test]
    fn a_failed_check_undoes_the_early_parts_in_reverse_order_and_nothing_behind_the_gate_starts() {
        use crate::launch_check::CheckItem;
        use crate::launch_par::{Job, run_gated};
        let order: Rc<RefCell<Vec<String>>> = Rc::default();
        let mut early = EarlyParts::default();
        for name in ["link pipe", "IDE server"] {
            let o = order.clone();
            early.undo.push(name, move || {
                o.borrow_mut().push(name.to_string());
                Ok(format!("{name} stopped"))
            });
        }
        assert_eq!(early.started(), ["link pipe", "IDE server"]);
        let gated_ran = Rc::new(RefCell::new(false));
        let g = gated_ran.clone();
        let jobs = vec![Job {
            name: "probe.run",
            run: Box::new(|| vec![CheckItem { name: "probe.clipboard_ole_focus".into(), ok: false, detail: "open".into() }]),
        }];
        let err = run_gated(
            jobs,
            Duration::from_secs(20),
            |_| early,
            move |_, _| {
                *g.borrow_mut() = true; // relay, bridge, tunnel, window would start here
                String::new()
            },
            |_, mut e, err| {
                let outcomes = e.undo();
                assert!(teardown_problems(&outcomes).is_empty(), "the early parts are undone cleanly");
                err
            },
        );
        assert!(err.starts_with("launch self-test FAILED: probe.clipboard_ole_focus (open)"), "{err}");
        assert!(!*gated_ran.borrow(), "nothing behind the gate may start after a failed check");
        assert_eq!(*order.borrow(), ["IDE server", "link pipe"], "reverse order, like every undo");
        // an isolation item stays an isolation failure for the M015 classifier (never retried)
        assert_eq!(crate::quiet::classify("session", &err, &[]), crate::quiet::FailureClass::Isolation);
    }

    #[test]
    fn a_failed_early_step_is_the_start_failure_and_its_parts_are_undone() {
        let mut early = EarlyParts::default();
        early.undo.push("link pipe", || Ok("link pipe closed".to_string()));
        early.failure = Some(StepFailure { step: "IDE server", error: "IDE server did not listen within 60s: ".into() });
        assert_eq!(early.failure().map(|f| f.step), Some("IDE server"));
        // a transient server failure is classified like it was before the server started beside the checks
        let f = early.failure().unwrap();
        assert_eq!(crate::quiet::classify(f.step, &f.error, &[]), crate::quiet::FailureClass::Transient);
        let out = early.undo();
        assert_eq!(out.len(), 1);
        assert!(early.started().is_empty());
    }

    #[test]
    fn no_arguments_and_open_start_the_ide() {
        assert!(is_open_command(&[]));
        assert!(is_open_command(&s(&["open"])));
        assert!(is_open_command(&s(&["open", "proj"])));
        assert!(is_open_command(&s(&["--accept-host-changes"])));
        for other in ["shell", "setup", "self-test", "cleanup-host", "logout", "help", "--help", "typo"] {
            assert!(!is_open_command(&s(&[other])), "{other}");
        }
    }

    #[test]
    fn open_arguments_are_folder_and_consent_flag() {
        assert_eq!(parse_open_args(&[]).unwrap(), OpenArgs::default());
        assert_eq!(parse_open_args(&s(&["open"])).unwrap(), OpenArgs::default());
        let a = parse_open_args(&s(&["open", "my proj"])).unwrap();
        assert_eq!(a.folder.as_deref(), Some("my proj"));
        assert!(!a.accept_host_changes);
        let a = parse_open_args(&s(&["open", "--accept-host-changes", r"D:\x\workspace\a"])).unwrap();
        assert_eq!(a.folder.as_deref(), Some(r"D:\x\workspace\a"));
        assert!(a.accept_host_changes);
        let a = parse_open_args(&s(&["--accept-host-changes"])).unwrap();
        assert!(a.accept_host_changes && a.folder.is_none());
        assert!(parse_open_args(&s(&["open", "a", "b"])).is_err());
        assert!(parse_open_args(&s(&["open", "--bogus"])).is_err());
    }

    #[test]
    fn diagnose_is_the_open_flow_with_a_flag() {
        assert!(is_open_command(&s(&["diagnose"])));
        assert!(is_open_command(&s(&["diagnose", "proj"])));
        let a = parse_open_args(&s(&["diagnose"])).unwrap();
        assert!(a.diagnose && a.folder.is_none() && !a.no_open);
        let a = parse_open_args(&s(&["diagnose", "proj", "--no-open", "--accept-host-changes"])).unwrap();
        assert!(a.diagnose && a.no_open && a.accept_host_changes && a.folder.as_deref() == Some("proj"));
        assert!(!parse_open_args(&s(&["open", "proj"])).unwrap().diagnose);
        // --no-open belongs to diagnose only
        assert!(parse_open_args(&s(&["open", "--no-open"])).is_err());
        assert!(parse_open_args(&s(&["diagnose", "--bogus"])).is_err());
    }

    #[test]
    fn last_workspace_roundtrips_and_ignores_blank_files() {
        let d = project_tmp("m009-lastws");
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(read_last_workspace(&d), None);
        write_last_workspace(&d, Path::new(r"D:\dist\workspace\proj")).unwrap();
        assert_eq!(read_last_workspace(&d).as_deref(), Some(r"D:\dist\workspace\proj"));
        assert!(d.join(LAST_WORKSPACE_FILE).is_file());
        std::fs::write(d.join(LAST_WORKSPACE_FILE), "  \n").unwrap();
        assert_eq!(read_last_workspace(&d), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn folder_beats_last_used_and_a_gone_workspace_falls_back_to_the_default() {
        let top = project_tmp("m009-pick");
        let _ = std::fs::remove_dir_all(&top);
        let dist = top.join("dist");
        let ws = dist.join("workspace");
        std::fs::create_dir_all(ws.join("a")).unwrap();
        std::fs::create_dir_all(top.join("outside")).unwrap();
        let a = ws.join("a").to_string_lossy().into_owned();
        // an explicit folder is taken as given (the session validates it)
        assert_eq!(pick_workspace(&dist, Some("b"), Some(&a)).as_deref(), Some("b"));
        // no folder: the last-used one while it is valid
        assert_eq!(pick_workspace(&dist, None, Some(&a)).as_deref(), Some(a.as_str()));
        // no folder, nothing remembered: the default workspace
        assert_eq!(pick_workspace(&dist, None, None), None);
        // remembered folder deleted or outside dist\workspace: the default workspace
        std::fs::remove_dir_all(ws.join("a")).unwrap();
        assert_eq!(pick_workspace(&dist, None, Some(&a)), None);
        let outside = top.join("outside").to_string_lossy().into_owned();
        assert_eq!(pick_workspace(&dist, None, Some(&outside)), None);
        let _ = std::fs::remove_dir_all(&top);
    }

    /// Steps that record their start and push a recording undo; step `fail_at` fails.
    struct Rec {
        log: Rc<RefCell<Vec<String>>>,
        fail_at: Option<&'static str>,
    }

    fn rec_step(c: &mut Rec, undo: &mut UndoStack, name: &'static str) -> Result<(), String> {
        if c.fail_at == Some(name) {
            return Err(format!("{name} broke"));
        }
        c.log.borrow_mut().push(format!("start {name}"));
        let l = c.log.clone();
        undo.push(name, move || {
            l.borrow_mut().push(format!("stop {name}"));
            Ok(format!("{name} stopped"))
        });
        Ok(())
    }

    fn st_server(c: &mut Rec, u: &mut UndoStack) -> Result<(), String> {
        rec_step(c, u, "IDE server")
    }
    fn st_relay(c: &mut Rec, u: &mut UndoStack) -> Result<(), String> {
        rec_step(c, u, "relay")
    }
    fn st_bridge(c: &mut Rec, u: &mut UndoStack) -> Result<(), String> {
        rec_step(c, u, "bridge")
    }
    fn st_tunnel(c: &mut Rec, u: &mut UndoStack) -> Result<(), String> {
        rec_step(c, u, "tunnel")
    }
    fn st_window(c: &mut Rec, u: &mut UndoStack) -> Result<(), String> {
        rec_step(c, u, "window")
    }

    const REC_STEPS: &[(&str, StepFn<Rec>)] = &[
        ("IDE server", st_server),
        ("relay", st_relay),
        ("bridge", st_bridge),
        ("tunnel", st_tunnel),
        ("window", st_window),
    ];

    fn run_rec(fail_at: Option<&'static str>) -> (Result<(), StepFailure>, Vec<String>, Vec<UndoOutcome>) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut c = Rec { log: log.clone(), fail_at };
        let mut undo = UndoStack::default();
        let r = run_steps(&mut c, &mut undo, REC_STEPS);
        let out = undo.run();
        let l = log.borrow().clone();
        (r, l, out)
    }

    #[test]
    fn a_failed_start_undoes_exactly_what_was_started_in_reverse_order() {
        let (r, log, out) = run_rec(Some("tunnel"));
        assert_eq!(r, Err(StepFailure { step: "tunnel", error: "tunnel broke".into() }));
        assert_eq!(
            log,
            ["start IDE server", "start relay", "start bridge", "stop bridge", "stop relay", "stop IDE server"]
        );
        assert!(teardown_problems(&out).is_empty());

        let (r, log, _) = run_rec(Some("IDE server"));
        assert_eq!(r.unwrap_err().step, "IDE server");
        assert!(log.is_empty(), "nothing started, nothing to undo: {log:?}");

        let (r, log, _) = run_rec(Some("window"));
        assert_eq!(r.unwrap_err().step, "window");
        assert_eq!(log.last().map(String::as_str), Some("stop IDE server"));
        assert_eq!(log.len(), 8);
    }

    #[test]
    fn a_clean_start_stops_the_parts_tunnel_bridge_relay_server() {
        let (r, log, out) = run_rec(None);
        assert!(r.is_ok());
        let stops: Vec<&str> = log.iter().filter_map(|l| l.strip_prefix("stop ")).collect();
        assert_eq!(stops, ["window", "tunnel", "bridge", "relay", "IDE server"]);
        assert_eq!(out.len(), 5);
    }

    #[test]
    fn the_real_start_order_is_link_pipe_server_relay_bridge_tunnel_window() {
        let names: Vec<&str> = start_steps().iter().map(|s| s.0).collect();
        assert_eq!(names, ["link pipe", "IDE server", "relay", "bridge", "tunnel", "window"]);
    }

    fn quiet_control() -> Arc<WindowControl> {
        let c = WindowControl::new();
        c.set_silent();
        c
    }

    #[test]
    fn watchdog_fails_the_window_when_the_server_dies() {
        let ctl = quiet_control();
        let stop = AtomicBool::new(false);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let code = watch_server(
            || (calls.fetch_add(1, Ordering::SeqCst) >= 3).then_some(7),
            &ctl,
            &stop,
            Duration::from_millis(5),
            Duration::from_millis(5),
        );
        assert_eq!(code, Some(7));
        assert!(ctl.is_closing(), "the window must be asked to close");
        let e = ctl.error().expect("an error with the message");
        assert!(e.contains("IDE server") && e.contains("exit code 7") && e.contains("ending the session"), "{e}");
    }

    #[test]
    fn watchdog_fails_the_window_when_the_relay_dies() {
        let ctl = quiet_control();
        let stop = AtomicBool::new(false);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let code = watch_relay(
            || (calls.fetch_add(1, Ordering::SeqCst) >= 2).then_some(9),
            &ctl,
            &stop,
            Duration::from_millis(5),
            Duration::from_millis(5),
        );
        assert_eq!(code, Some(9));
        assert!(ctl.is_closing(), "the window must be asked to close");
        let e = ctl.error().expect("an error with the message");
        assert!(e.contains("relay") && e.contains("exit code 9") && e.contains("ending the session"), "{e}");
        // quiet when stopped
        let ctl = quiet_control();
        let stop = AtomicBool::new(true);
        assert_eq!(watch_relay(|| Some(1), &ctl, &stop, Duration::from_millis(5), Duration::ZERO), None);
        assert!(!ctl.is_closing() && ctl.error().is_none());
    }

    #[test]
    fn watchdog_stays_quiet_when_stopped_or_when_a_close_is_already_under_way() {
        // stopped before the server died (normal close: the parts are stopped afterwards)
        let ctl = quiet_control();
        let stop = AtomicBool::new(true);
        assert_eq!(watch_server(|| Some(1), &ctl, &stop, Duration::from_millis(5), Duration::ZERO), None);
        assert!(!ctl.is_closing() && ctl.error().is_none());

        // the server is seen dead, but the user (or a console event) is closing the window anyway
        let ctl = quiet_control();
        let stop = AtomicBool::new(false);
        let c2 = ctl.clone();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            c2.close();
        });
        let r = watch_server(|| Some(1), &ctl, &stop, Duration::from_millis(5), Duration::from_millis(300));
        closer.join().unwrap();
        assert_eq!(r, None);
        assert!(ctl.error().is_none(), "no failure message for a close that was already under way");
    }

    #[test]
    fn a_failed_window_that_does_not_exist_yet_still_closes() {
        // fail() before the window was created: the close request is remembered (run() posts WM_CLOSE
        // right after creating the window)
        let ctl = quiet_control();
        ctl.fail("x");
        assert!(ctl.is_closing());
        assert_eq!(ctl.error().as_deref(), Some("x"));
        ctl.wait_for_notice(); // silent: nothing to wait for
    }

    #[test]
    fn open_error_names_the_step_and_the_teardown_problems() {
        let e = OpenError { step: "bridge".into(), error: "no free port".into(), teardown_problems: vec![] };
        assert_eq!(e.to_string(), "step `bridge` failed: no free port");
        let e = OpenError {
            step: "relay".into(),
            error: "x".into(),
            teardown_problems: vec!["job: 1 left".into()],
        };
        assert_eq!(e.to_string(), "step `relay` failed: x; teardown problems: job: 1 left");
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET, REH_ASSET, WEBVIEW2_ASSET};
    use crate::drive;
    use crate::env_host_tests::project_tmp;
    use std::net::{SocketAddr, TcpStream};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    struct TmpGuard(PathBuf);
    impl Drop for TmpGuard {
        fn drop(&mut self) {
            // WebView2Loader.dll stays loaded in the test process, so its folder can only go when the
            // process ends (the next run removes it first); everything else is removed here.
            for _ in 0..4 {
                if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            eprintln!("could not fully remove test folder {}", self.0.display());
        }
    }

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn port_closed(p: u16) -> bool {
        TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], p)), Duration::from_millis(500)).is_err()
    }

    fn open_ports_in_range() -> Vec<u16> {
        (crate::bridge::IDE_PORT_FIRST..=crate::bridge::IDE_PORT_LAST)
            .filter(|p| TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], *p)), Duration::from_millis(150)).is_ok())
            .collect()
    }

    /// Processes of ours (read-only CIM query): `node.exe` from `dist\tools\node`, and
    /// `msedgewebview2.exe` whose command line holds the window's user data folder.
    fn our_processes(dist: &Path) -> Vec<String> {
        let node = dist.join("tools").join("node").join("node.exe").to_string_lossy().to_lowercase().replace('\'', "''");
        let udf = dist.join("data").join("webview2").to_string_lossy().to_lowercase().replace('\'', "''");
        let script = format!(
            "$n = '{node}'; $u = '{udf}'; \
             Get-CimInstance Win32_Process | Where-Object {{ \
               ($_.Name -eq 'node.exe' -and $_.ExecutablePath -and $_.ExecutablePath.ToLower() -eq $n) -or \
               ($_.Name -eq 'msedgewebview2.exe' -and $_.CommandLine -and $_.CommandLine.ToLower().Contains($u)) \
             }} | ForEach-Object {{ $_.Name + '|' + $_.ProcessId }}"
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .expect("powershell");
        String::from_utf8_lossy(&out.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect()
    }

    fn wait_no_processes(dist: &Path) {
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let left = our_processes(dist);
            if left.is_empty() {
                return;
            }
            assert!(Instant::now() < until, "processes of ours still running: {left:?}");
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Runs the whole `open` flow once; a helper thread closes the window `after` the workbench loaded.
    fn open_once(dist: &Path, folder: Option<&str>, after: Duration) -> OpenOutcome {
        open_once_with(dist, folder, after, |_| {}).0
    }

    /// [`open_once`], running `during` on the loaded window first; also returns the window control.
    fn open_once_with(
        dist: &Path,
        folder: Option<&str>,
        after: Duration,
        during: impl FnOnce(&Arc<WindowControl>) + Send + 'static,
    ) -> (OpenOutcome, Arc<WindowControl>) {
        let mut opts = OpenOptions::new(dist);
        opts.accept_host_changes = true;
        opts.folder = folder.map(String::from);
        let exe = root().join("target").join("debug").join("code-sbx.exe");
        assert!(exe.is_file(), "build the bin first (cargo build): {}", exe.display());
        opts.probe_exe = Some(exe);
        let control = opts.control.clone();
        let control_out = control.clone();
        let watcher = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(180);
            while !control.ready.load(Ordering::SeqCst) {
                if control.nav_failed.load(Ordering::SeqCst) || Instant::now() > until || control.closed.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            let loaded = control.ready.load(Ordering::SeqCst);
            if loaded {
                println!("workbench loaded");
                during(&control);
                std::thread::sleep(after);
            }
            control.close();
            loaded
        });
        let res = run_open(&opts);
        let loaded = watcher.join().expect("watcher thread");
        let out = res.unwrap_or_else(|e| panic!("open failed: {e}"));
        assert!(loaded, "the workbench did not load");
        (out, control_out)
    }

    /// Script for the page: make the page URL name the folder `/x:/<rel>` without navigating.
    fn switch_folder_script(rel: &str) -> String {
        format!(
            "(function(){{var u=new URL(location.href);var f=u.searchParams.get('folder')||'/x:/';\
             u.searchParams.set('folder',f.slice(0,3)+'/{rel}');history.replaceState(null,'',u.toString());}})();"
        )
    }

    #[test]
    #[ignore = "host: open"]
    fn host_open_flow_runs_closes_clean_and_reuses_the_last_workspace() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let cache = root().join(".tmp").join("m005-cache");
        let (node, lic, reh, wv2) = (
            cache.join(NODE_ASSET.filename),
            cache.join(NODE_LICENSE_ASSET.filename),
            cache.join(REH_ASSET.filename),
            cache.join(WEBVIEW2_ASSET.filename),
        );
        assert!(node.is_file() && lic.is_file() && reh.is_file() && wv2.is_file(), "offline cache incomplete");
        let top = project_tmp("m009-open");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        crate::setup::install_reh(&dist, &reh).expect("install reh");
        crate::setup::install_webview2_loader(&dist, &wv2).expect("install webview2 loader");
        let proj = dist.join("workspace").join("proj-a");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("hello.txt"), "hello").unwrap();

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        let ports_before = open_ports_in_range();

        // 1. open a named folder; close the window after ~20 s
        let out = open_once(&dist, Some("proj-a"), Duration::from_secs(20));
        println!("workspace {} on {}, ide {}, proxy {}", out.workspace.display(), out.drive_root, out.ide_port, out.proxy_port);
        for o in &out.teardown {
            println!("{}", o.line());
        }
        assert!(out.problems().is_empty(), "{:?}", out.teardown);
        let names: Vec<&str> = out.teardown.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(
            names,
            ["tunnel", "bridge", "relay", "IDE server", "link pipe", "job", "H19 ACE and desktop", "drive letter and label"],
            "parts first (tunnel, bridge, relay, server, link pipe), then the session in reverse order"
        );
        let last = dist.join("data").join(LAST_WORKSPACE_FILE);
        assert!(last.is_file(), "last-workspace.txt written");
        assert_eq!(std::fs::read_to_string(&last).unwrap().trim(), out.workspace.to_string_lossy());
        assert!(out.workspace.ends_with("proj-a"), "{}", out.workspace.display());
        assert_check_clean(&dist, &st, &before, &letters_before, &labels_before, &ports_before, &out);

        // 2. open again without a folder: the last workspace comes back
        let out2 = open_once(&dist, None, Duration::from_secs(3));
        assert_eq!(out2.workspace, out.workspace, "second open reuses the last workspace");
        assert!(out2.problems().is_empty(), "{:?}", out2.teardown);
        assert_check_clean(&dist, &st, &before, &letters_before, &labels_before, &ports_before, &out2);

        // 3. last folder (acceptance fix 4): the IDE switches to a subfolder and the window closes; the next open
        // of the same workspace root restores it (with or without the root as folder argument); a missing folder
        // is ignored; another root opens at the drive root
        let target = |rel: &str| Some(lastfolder::Target { kind: lastfolder::Kind::Folder, rel: rel.into() });
        std::fs::create_dir_all(proj.join("prj1").join("sub")).unwrap();
        let (out3, c3) = open_once_with(&dist, None, Duration::from_secs(1), |c| {
            assert_eq!(*c.open_target.lock().unwrap(), Some(lastfolder::Target { kind: lastfolder::Kind::Folder, rel: String::new() }));
            c.run_script(&switch_folder_script("prj1/sub"));
            std::thread::sleep(Duration::from_secs(2));
        });
        assert_eq!(*c3.open_target.lock().unwrap(), target("prj1/sub"));
        assert!(out3.problems().is_empty(), "{:?}", out3.teardown);
        let stored = std::fs::read_to_string(dist.join("data").join(lastfolder::LAST_FOLDER_FILE)).unwrap();
        println!("last-folder.txt:\n{stored}");
        assert!(stored.contains("rel=prj1/sub"), "{stored}");
        assert_check_clean(&dist, &st, &before, &letters_before, &labels_before, &ports_before, &out3);

        let (out4, c4) = open_once_with(&dist, None, Duration::from_secs(1), |_| {});
        assert_eq!(*c4.open_target.lock().unwrap(), target("prj1/sub"), "the last folder is restored");
        assert!(out4.problems().is_empty(), "{:?}", out4.teardown);
        assert_check_clean(&dist, &st, &before, &letters_before, &labels_before, &ports_before, &out4);

        std::fs::remove_dir_all(proj.join("prj1").join("sub")).unwrap();
        let (out5, c5) = open_once_with(&dist, None, Duration::from_secs(1), |_| {});
        assert_eq!(*c5.open_target.lock().unwrap(), target(""), "a missing folder is ignored");
        assert!(out5.problems().is_empty(), "{:?}", out5.teardown);

        std::fs::create_dir_all(proj.join("prj1").join("sub")).unwrap();
        let (_o6, c6) = open_once_with(&dist, None, Duration::from_secs(1), |c| {
            c.run_script(&switch_folder_script("prj1/sub"));
            std::thread::sleep(Duration::from_secs(2));
        });
        assert_eq!(*c6.open_target.lock().unwrap(), target("prj1/sub"));
        let (o7, c7) = open_once_with(&dist, Some("proj-a"), Duration::from_secs(1), |_| {});
        assert_eq!(*c7.open_target.lock().unwrap(), target("prj1/sub"), "the same root as explicit argument restores the folder");
        assert!(o7.problems().is_empty(), "{:?}", o7.teardown);
        assert_check_clean(&dist, &st, &before, &letters_before, &labels_before, &ports_before, &o7);
        // another root as argument opens at the drive root and restores nothing
        std::fs::create_dir_all(dist.join("workspace").join("proj-b")).unwrap();
        let (o8, c8) = open_once_with(&dist, Some("proj-b"), Duration::from_secs(1), |_| {});
        assert_eq!(*c8.open_target.lock().unwrap(), target(""), "a different root does not restore");
        assert!(o8.problems().is_empty(), "{:?}", o8.teardown);
    }

    /// Kill the server (exact PID of our node.exe) while the window is open: the watchdog must close the
    /// window with a message, and the teardown must be as clean as after a normal close.
    #[test]
    #[ignore = "host: open"]
    fn host_server_death_closes_the_window_and_tears_down_clean() {
        part_death_scenario("m009-watchdog", find_server_pid, "IDE server");
    }

    /// F10: the same with the in-sandbox relay (`tools\code-sbx-probe.exe __relay`, exact PID).
    #[test]
    #[ignore = "host: open"]
    fn host_relay_death_closes_the_window_and_tears_down_clean() {
        part_death_scenario("m009-relay-death", find_relay_pid, "relay");
    }

    fn find_server_pid(dist: &Path) -> Option<u32> {
        our_processes(dist)
            .iter()
            .filter_map(|l| l.strip_prefix("node.exe|").and_then(|p| p.parse::<u32>().ok()))
            .find(|p| node_cmdline_has(*p, "server-main.js"))
    }

    /// The relay: our staged probe copy started with `__relay` (read-only CIM query, scoped to this dist).
    fn find_relay_pid(dist: &Path) -> Option<u32> {
        let exe = dist.join("tools").join(crate::session::PROBE_EXE_NAME).to_string_lossy().to_lowercase().replace('\'', "''");
        let script = format!(
            "$e = '{exe}'; Get-CimInstance Win32_Process -Filter \"Name='code-sbx-probe.exe'\" | Where-Object {{ \
             $_.ExecutablePath -and $_.ExecutablePath.ToLower() -eq $e -and $_.CommandLine -match '__relay' }} | ForEach-Object {{ $_.ProcessId }}"
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .expect("powershell");
        String::from_utf8_lossy(&out.stdout).lines().find_map(|l| l.trim().parse().ok())
    }

    fn part_death_scenario(tag: &str, find_pid: fn(&Path) -> Option<u32>, expect: &str) {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let cache = root().join(".tmp").join("m005-cache");
        let (node, lic, reh, wv2) = (
            cache.join(NODE_ASSET.filename),
            cache.join(NODE_LICENSE_ASSET.filename),
            cache.join(REH_ASSET.filename),
            cache.join(WEBVIEW2_ASSET.filename),
        );
        assert!(node.is_file() && lic.is_file() && reh.is_file() && wv2.is_file(), "offline cache incomplete");
        let top = project_tmp(tag);
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        crate::setup::install_reh(&dist, &reh).expect("install reh");
        crate::setup::install_webview2_loader(&dist, &wv2).expect("install webview2 loader");
        std::fs::create_dir_all(dist.join("workspace").join("proj-a")).unwrap();

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        let ports_before = open_ports_in_range();

        let mut opts = OpenOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.folder = Some("proj-a".into());
        let exe = root().join("target").join("debug").join("code-sbx.exe");
        assert!(exe.is_file(), "build the bin first (cargo build): {}", exe.display());
        opts.probe_exe = Some(exe);
        // ide-net.log is written in diagnose mode only (M012 Step 1B)
        opts.diagnose = Some(Diagnose::start(&dist));
        opts.control.set_silent();
        let control = opts.control.clone();
        let dist2 = dist.clone();
        let killer = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(180);
            while !control.ready.load(Ordering::SeqCst) {
                if control.nav_failed.load(Ordering::SeqCst) || Instant::now() > until || control.closed.load(Ordering::SeqCst) {
                    control.close();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            // kill exactly one process of ours by its PID (never by name): the server is the node.exe whose
            // command line holds server-main.js, the relay our staged probe copy started with __relay
            let victim = find_pid(&dist2);
            if let Some(pid) = victim {
                kill_pid(pid);
            } else {
                control.close();
            }
            victim
        });
        let res = run_open(&opts);
        let killed = killer.join().expect("killer thread");
        assert!(killed.is_some(), "the {expect} process was not found");
        let err = res.expect_err("the open flow must fail when a part dies");
        println!("{err}");
        assert_eq!(err.step, "window");
        assert!(err.error.contains(expect) && err.error.contains("stopped unexpectedly"), "{}", err.error);
        assert!(err.teardown_problems.is_empty(), "{:?}", err.teardown_problems);
        wait_no_processes(&dist);
        compare_snapshots(&before, &st.snapshot().unwrap()).expect("station byte-identical");
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert_eq!(drive::letters_in_use(), letters_before);
        let labels_after: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        assert_eq!(labels_after, labels_before);
        assert_eq!(open_ports_in_range(), ports_before, "no listener left on 47613-47699");
        assert!(!dist.join("data").join("sandbox-home").join("ide-server").join("token.txt").exists());
        let net = std::fs::read_to_string(dist.join("data").join(NET_LOG_FILE)).unwrap_or_default();
        assert!(net.contains(&format!("watchdog: {expect} exited")), "the watchdog decision is logged");
        assert!(!net.contains("tkn="), "the token must never be logged");
    }

    /// Puts the debug test hooks back to "off" when a test ends (also on a panic).
    struct HooksOff;
    impl Drop for HooksOff {
        fn drop(&mut self) {
            crate::quiet::set_hooks(None, false);
        }
    }

    /// A test install (`dist`) with the IDE server, Node and the WebView2 loader from the offline cache.
    fn quiet_dist(tag: &str) -> (TmpGuard, PathBuf) {
        let cache = root().join(".tmp").join("m005-cache");
        let (node, lic, reh, wv2) = (
            cache.join(NODE_ASSET.filename),
            cache.join(NODE_LICENSE_ASSET.filename),
            cache.join(REH_ASSET.filename),
            cache.join(WEBVIEW2_ASSET.filename),
        );
        assert!(node.is_file() && lic.is_file() && reh.is_file() && wv2.is_file(), "offline cache incomplete");
        let top = project_tmp(tag);
        let _ = std::fs::remove_dir_all(&top);
        let guard = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        crate::setup::install_reh(&dist, &reh).expect("install reh");
        crate::setup::install_webview2_loader(&dist, &wv2).expect("install webview2 loader");
        std::fs::create_dir_all(dist.join("workspace").join("proj-a")).unwrap();
        (guard, dist)
    }

    fn quiet_options(dist: &Path) -> OpenOptions {
        let mut opts = OpenOptions::new(dist);
        opts.accept_host_changes = true;
        opts.folder = Some("proj-a".into());
        let exe = root().join("target").join("debug").join("code-sbx.exe");
        assert!(exe.is_file(), "build the bin first (cargo build): {}", exe.display());
        opts.probe_exe = Some(exe);
        opts.control.set_silent();
        opts
    }

    /// M015 Step 2, acceptance 3: a forced transient failure of the IDE server step, twice, is retried (whole
    /// launch, everything undone in between) and the third attempt reaches the IDE window and opens it: no
    /// error comes back (`start_once` shows the calm dialog only for an `Err`, so there is none). Covered:
    /// retry, teardown between attempts (host state compared after the run), security.log lines. The window
    /// is closed by a helper once the workbench has loaded, as in the other open host tests.
    #[test]
    #[ignore = "host: open (needs the offline cache; refuses while a code-sbx session holds the lock)"]
    fn host_m015_forced_transient_failures_are_retried_and_the_ide_opens() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (_tmp, dist) = quiet_dist("m015-transient");
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let ports_before = open_ports_in_range();

        let _off = HooksOff;
        crate::quiet::set_hooks(Some(("IDE server", 2)), false);
        let opts = quiet_options(&dist);
        let control = opts.control.clone();
        let watcher = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(240);
            while !control.ready.load(Ordering::SeqCst) {
                if control.nav_failed.load(Ordering::SeqCst) || Instant::now() > until {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            std::thread::sleep(Duration::from_secs(2));
            control.close();
        });
        let t = Instant::now();
        let (res, attempts) = run_open_quietly(&opts);
        watcher.join().unwrap();
        let out = res.unwrap_or_else(|e| panic!("the forced transient failures must be retried away: {e}"));
        assert_eq!(attempts, 3, "two forced failures, then success");
        assert!(t.elapsed() >= Duration::from_secs(5), "the waits of the schedule (2 s + 3 s) happened: {:?}", t.elapsed());
        assert!(out.problems().is_empty(), "{:?}", out.teardown);
        wait_no_processes(&dist);
        compare_snapshots(&before, &st.snapshot().unwrap()).expect("station byte-identical");
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert_eq!(drive::letters_in_use(), letters_before);
        assert_eq!(open_ports_in_range(), ports_before);
        let log = std::fs::read_to_string(dist.join("data").join(crate::watcher::SECURITY_LOG_FILE)).unwrap_or_default();
        assert_eq!(log.matches("launch attempt").count(), 2, "{log}");
        assert!(log.contains("step `IDE server`") && log.contains("everything undone"), "{log}");
    }

    /// M015 Step 2, acceptance 4: a forced isolation failure stops at once (one attempt, no retry wait), starts
    /// nothing of the IDE, leaves the host as it was and gets the safety-check dialog text.
    #[test]
    #[ignore = "host: open (needs the offline cache; refuses while a code-sbx session holds the lock)"]
    fn host_m015_forced_isolation_failure_is_never_retried_into_a_launch() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (_tmp, dist) = quiet_dist("m015-isolation");
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();

        let _off = HooksOff;
        crate::quiet::set_hooks(None, true);
        let opts = quiet_options(&dist);
        let t = Instant::now();
        let (res, attempts) = run_open_quietly(&opts);
        let e = res.expect_err("an open boundary item must stop the launch");
        assert_eq!(attempts, 1, "no retry");
        assert!(t.elapsed() < Duration::from_secs(60), "no retry wait: {:?}", t.elapsed());
        assert_eq!(e.step, "session");
        assert!(e.error.contains("probe.clipboard (open; forced by the test hook)"), "{}", e.error);
        let class = crate::quiet::classify(&e.step, &e.error, &e.teardown_problems);
        assert_eq!(class, crate::quiet::FailureClass::Isolation);
        let kind = crate::quiet::dialog_kind(class, &e.error);
        assert_eq!(kind, crate::quiet::DialogKind::SafetyCheck);
        assert!(crate::quiet::dialog_text(kind).1.contains("safety check did not pass"));
        assert!(our_processes(&dist).is_empty(), "no IDE server was started");
        compare_snapshots(&before, &st.snapshot().unwrap()).expect("station byte-identical");
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert_eq!(drive::letters_in_use(), letters_before);
        assert!(!dist.join("data").join("sandbox-home").join("ide-server").join("token.txt").exists());
    }

    /// Command line of process `pid` contains `needle` (read-only CIM query).
    fn node_cmdline_has(pid: u32, needle: &str) -> bool {
        let script = format!(
            "(Get-CimInstance Win32_Process -Filter \"ProcessId={pid}\").CommandLine"
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .expect("powershell");
        String::from_utf8_lossy(&out.stdout).contains(needle)
    }

    /// Terminate one process by its exact PID.
    fn kill_pid(pid: u32) {
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
        let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        assert!(!h.is_null(), "OpenProcess({pid}) failed");
        let h = crate::OwnedHandle::from_raw(h).unwrap();
        assert!(unsafe { TerminateProcess(h.as_raw(), 9) } != 0, "TerminateProcess({pid}) failed");
    }

    fn assert_check_clean(
        dist: &Path,
        st: &Station,
        before: &crate::desktop::Snapshot,
        letters_before: &std::collections::BTreeSet<char>,
        labels_before: &[char],
        ports_before: &[u16],
        out: &OpenOutcome,
    ) {
        wait_no_processes(dist);
        assert!(port_closed(out.ide_port) && port_closed(out.proxy_port), "bridge and proxy ports closed");
        compare_snapshots(before, &st.snapshot().unwrap()).expect("station byte-identical");
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        let letter = out.drive_root.chars().next().unwrap();
        assert!(drive::query_target(letter).is_none(), "letter {letter} must be free");
        assert!(!drive::label_present(letter));
        assert_eq!(&drive::letters_in_use(), letters_before);
        let labels_after: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        assert_eq!(labels_after, labels_before);
        assert_eq!(open_ports_in_range(), ports_before, "no listener left on 47613-47699");
        assert!(!dist.join("data").join("sandbox-home").join("ide-server").join("token.txt").exists());
        let net = std::fs::read_to_string(dist.join("data").join(NET_LOG_FILE)).unwrap_or_default();
        assert!(!net.contains("tkn="), "the token must never be logged");
    }
}
