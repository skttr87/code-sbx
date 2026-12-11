//! IDE checks of `code-sbx self-test --isolation` (M009 Step 6, fail closed).
//!
//! Inside the isolation session the whole IDE stack runs once, as in `code-sbx open` (server, relay,
//! bridge, tunnel, window), with a page probe and a webview-frame probe, and three items are judged:
//!
//! * `ide.server_in_job`: the IDE server process is a process of the session job and its token is the
//!   AppContainer token with the logon SID deny-only.
//! * `ide.window_no_debug_port`: no remote-debugging argument in the browser arguments or in the command
//!   line of any browser process of ours, no `DevToolsActivePort` file, no listening TCP port owned by a
//!   browser process of ours.
//! * `ide.clipboard_read_blocked`: the page and a webview frame cannot read the clipboard
//!   (`readText` missing, `read()` rejected by the code-sbx stub, `execCommand('paste')` false).
//!
//! * `ide.window_devtools_disabled`: the window switched DevTools (F12, Ctrl+Shift+I, "Inspect") and the
//!   browser's default context menus off and reads both settings back as disabled.
//!
//! A missing part (setup not run, the window did not load, a probe that did not report) is a FAIL, never a
//! skip. Page messages are judged in memory only; no clipboard text is ever printed or logged.

use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
use windows_sys::Win32::System::Threading::OpenProcessToken;

use crate::job::SandboxJob;
use crate::launch_check::CheckItem;
use crate::netutil::NetLog;
use crate::open::{FolderPlan, PartsInfo, WindowProbe, run_parts};
use crate::session::{BackgroundProcess, Session, UndoOutcome, sandbox_token_item};
use crate::window::{SettingsReadback, WindowControl};
use crate::window_rules::{assert_no_remote_debugging, browser_args, cdn_template_path};
use crate::OwnedHandle;

const WINDOW_LOAD_TIMEOUT: Duration = Duration::from_secs(120);
const PROBE_TIMEOUT: Duration = Duration::from_secs(45);
const QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Closes the window when dropped (also when the observer panics), so the main thread never waits.
struct CloseOnDrop(Arc<WindowControl>);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Page probe (IDE origin). Posts one string message per result; creates a hidden iframe on a made-up
/// webview host so the webview hosting path (and the frame probe) runs without any extension.
const PAGE_PROBE: &str = "(function(){var post=function(s){try{window.chrome.webview.postMessage(String(s));}catch(e){}};\
var rep=function(n,p){try{p.then(function(v){post(n+' RESOLVED text='+String(v).slice(0,100));},function(e){post(n+' REJECTED '+e.name+' '+e.message);});}catch(e){post(n+' THREW '+e.name+' '+e.message);}};\
window.addEventListener('message',function(e){if(typeof e.data==='string'&&e.data.indexOf('sbxframe:')===0){post(e.origin+' '+e.data.slice(9));}});\
var f=document.createElement('iframe');f.style.display='none';f.src='https://abcdef0123456789abcdef0123456789.vscode-cdn.net__PREFIX__index.html?id=1&extensionId=x';document.body.appendChild(f);\
var c=navigator.clipboard;post('ide readText typeof='+typeof c.readText);\
if(typeof c.readText==='function'){rep('ide readText',c.readText());}\
rep('ide read',c.read());\
post('ide execCommand paste='+document.execCommand('paste'));})();";

/// Frame probe (added to the script that runs in every document of every frame); only the webview host
/// documents report, to their parent.
const FRAME_PROBE: &str = "(function(){try{if(!/\\.vscode-cdn\\.net$/.test(location.hostname)){return;}\
var fpost=function(s){try{window.parent.postMessage('sbxframe:'+s,'*');}catch(e){}};\
var rep=function(n,p){try{p.then(function(v){fpost(n+' RESOLVED text='+String(v).slice(0,100));},function(e){fpost(n+' REJECTED '+e.name+' '+e.message);});}catch(e){fpost(n+' THREW '+e.name+' '+e.message);}};\
var c=navigator.clipboard;rep('frame readText',c.readText());rep('frame read',c.read());\
fpost('frame execCommand paste='+document.execCommand('paste'));}catch(e){}})();";

fn item(name: &str, ok: bool, detail: impl Into<String>) -> CheckItem {
    CheckItem { name: name.to_string(), ok, detail: detail.into() }
}

// ------------------------------------------------------------------ judges (pure)

/// Markers that must all be present before the clipboard probe can be judged.
const CLIPBOARD_MARKERS: [&str; 6] =
    ["ide readText typeof=", "ide read ", "ide execCommand", "frame readText ", "frame read ", "frame execCommand"];

pub fn clipboard_probe_complete(messages: &[String]) -> bool {
    CLIPBOARD_MARKERS.iter().all(|k| messages.iter().any(|m| m.contains(k)))
}

/// `ide.clipboard_read_blocked` from the recorded page messages (`<host>|<text>`).
pub fn judge_clipboard(messages: &[String]) -> CheckItem {
    let find = |s: &str| messages.iter().find(|x| x.contains(s));
    let mut problems: Vec<String> = Vec::new();
    // never echo a resolved text: only that a read resolved
    if messages.iter().any(|x| (x.contains("readText") || x.contains(" read ")) && x.contains("RESOLVED")) {
        problems.push("a clipboard read RESOLVED".into());
    }
    match find("ide readText typeof=") {
        Some(l) if l.contains("typeof=undefined") => {}
        Some(_) => problems.push("the page still has navigator.clipboard.readText".into()),
        None => problems.push("the page probe did not report (readText)".into()),
    }
    match find("ide read REJECTED") {
        Some(l) if l.contains("NotAllowedError code-sbx:") => {}
        Some(_) => problems.push("page read() was rejected, but not by the code-sbx stub".into()),
        None => problems.push("the page probe did not report a rejected read()".into()),
    }
    match find("ide execCommand") {
        Some(l) if l.ends_with("paste=false") => {}
        Some(_) => problems.push("page execCommand('paste') did not return false".into()),
        None => problems.push("the page probe did not report (execCommand)".into()),
    }
    for what in ["frame readText ", "frame read ", "frame execCommand"] {
        match find(what) {
            Some(l)
                if l.contains(".vscode-cdn.net ")
                    && (l.contains("NotAllowedError code-sbx:") || l.ends_with("paste=false")) => {}
            Some(_) => problems.push(format!("webview frame `{}` was not blocked by the stub", what.trim())),
            None => problems.push(format!("the webview frame probe did not report `{}`", what.trim())),
        }
    }
    if problems.is_empty() {
        item(
            "ide.clipboard_read_blocked",
            true,
            "page and webview frame: readText missing or rejected, read() rejected by the code-sbx stub, \
             execCommand('paste') false",
        )
    } else {
        item("ide.clipboard_read_blocked", false, problems.join("; "))
    }
}

/// Browser processes of ours as seen from outside.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WebviewProcs {
    pub pids: Vec<u32>,
    pub cmds: Vec<String>,
    /// listening TCP ports owned by those pids
    pub listen: Vec<u16>,
}

/// `ide.window_no_debug_port`. `args` is the result of the static argument check; `devtools_file` is
/// whether a `DevToolsActivePort` file exists in the user data folder.
pub fn judge_debug_port(args: Result<(), String>, procs: Result<&WebviewProcs, String>, devtools_file: bool) -> CheckItem {
    const NAME: &str = "ide.window_no_debug_port";
    if let Err(e) = args {
        return item(NAME, false, format!("browser arguments: {e}"));
    }
    let procs = match procs {
        Ok(p) => p,
        Err(e) => return item(NAME, false, format!("could not observe the browser processes: {e}")),
    };
    if procs.pids.is_empty() {
        return item(NAME, false, "no msedgewebview2 process of ours was found (cannot observe)");
    }
    if procs.cmds.iter().any(|c| c.to_ascii_lowercase().contains("remote-debugging")) {
        return item(NAME, false, "a browser process runs with a remote-debugging argument");
    }
    if !procs.listen.is_empty() {
        return item(NAME, false, format!("browser processes of ours listen on TCP ports {:?}", procs.listen));
    }
    if devtools_file {
        return item(NAME, false, "a DevToolsActivePort file exists in the browser profile");
    }
    item(
        NAME,
        true,
        format!(
            "{} browser process(es): no remote-debugging argument, no listening TCP port, no DevToolsActivePort file",
            procs.pids.len()
        ),
    )
}

/// `ide.window_devtools_disabled` from the settings the window read back (`None` = it never reported).
pub fn judge_devtools(rb: Option<SettingsReadback>) -> CheckItem {
    const NAME: &str = "ide.window_devtools_disabled";
    match rb {
        None => item(NAME, false, "the window did not report its WebView2 settings (cannot observe)"),
        Some(r) if r.dev_tools_enabled || r.default_context_menus_enabled => item(
            NAME,
            false,
            format!(
                "read back: AreDevToolsEnabled={}, AreDefaultContextMenusEnabled={} (both must be false)",
                r.dev_tools_enabled, r.default_context_menus_enabled
            ),
        ),
        Some(_) => item(NAME, true, "AreDevToolsEnabled=false and AreDefaultContextMenusEnabled=false (read back from the running window)"),
    }
}

/// `ide.server_in_job`: `live` is the pid list of the job, `token` the judged token of the server.
pub fn judge_server(pid: Option<u32>, live: Result<Vec<u32>, String>, token: Option<CheckItem>) -> CheckItem {
    const NAME: &str = "ide.server_in_job";
    let Some(pid) = pid else { return item(NAME, false, "the IDE server was not started") };
    let live = match live {
        Ok(l) => l,
        Err(e) => return item(NAME, false, format!("job process list unavailable: {e}")),
    };
    if !live.contains(&pid) {
        return item(NAME, false, format!("IDE server pid {pid} is not a process of the session job"));
    }
    match token {
        Some(t) if t.ok => item(NAME, true, format!("IDE server pid {pid} runs in the session job; {}", t.detail)),
        Some(t) => item(NAME, false, format!("IDE server pid {pid} is in the job, but its token is wrong: {}", t.detail)),
        None => item(NAME, false, format!("IDE server pid {pid}: its token could not be read")),
    }
}

// ------------------------------------------------------------------ measurements

fn server_item(job: &SandboxJob, server: Option<Arc<BackgroundProcess>>) -> CheckItem {
    let pid = server.as_ref().map(|s| s.pid);
    let token = server.as_ref().and_then(|s| {
        let mut raw = null_mut();
        let ok = unsafe { OpenProcessToken(s.process_handle(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw mut raw) };
        let tok = OwnedHandle::from_raw(raw).filter(|_| ok != 0)?;
        Some(sandbox_token_item(&tok))
    });
    judge_server(pid, job.live_pids(), token)
}

/// Read-only query (PowerShell CIM and Get-NetTCPConnection) of the msedgewebview2 processes whose command
/// line holds `udf`, and of the listening ports owned by them.
fn query_webview_processes(udf: &Path) -> Result<WebviewProcs, String> {
    let script = format!(
        "$u = '{}'.ToLower(); \
         Get-CimInstance Win32_Process -Filter \"Name='msedgewebview2.exe'\" | Where-Object {{ $_.CommandLine -and $_.CommandLine.ToLower().Contains($u) }} | ForEach-Object {{ 'P|' + $_.ProcessId + '|' + $_.CommandLine }}; \
         try {{ Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object {{ 'L|' + $_.OwningProcess + '|' + $_.LocalPort }}; 'OK|listen' }} catch {{ 'ERR|listen' }}",
        udf.display().to_string().replace('\'', "''")
    );
    let mut child = std::process::Command::new(crate::system_powershell())
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("powershell.exe: {e}"))?;
    let mut stdout = child.stdout.take().ok_or("no stdout pipe")?;
    let reader = std::thread::spawn(move || {
        let mut s = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stdout, &mut s);
        s
    });
    let deadline = Instant::now() + QUERY_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => sleep_ms(100),
            Ok(None) => {
                // only this child, by its handle
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("the process query did not finish within {QUERY_TIMEOUT:?}"));
            }
            Err(e) => return Err(format!("waiting for powershell.exe: {e}")),
        }
    }
    let bytes = reader.join().map_err(|_| "reader thread panicked".to_string())?;
    parse_process_query(&String::from_utf8_lossy(&bytes))
}

fn parse_process_query(text: &str) -> Result<WebviewProcs, String> {
    let mut procs = WebviewProcs::default();
    let mut all_listen: Vec<(u32, u16)> = Vec::new();
    let mut listen_ok = false;
    for l in text.lines() {
        let mut it = l.trim().splitn(3, '|');
        match (it.next(), it.next(), it.next()) {
            (Some("P"), Some(pid), Some(cmd)) => {
                if let Ok(p) = pid.parse() {
                    procs.pids.push(p);
                    procs.cmds.push(cmd.to_string());
                }
            }
            (Some("L"), Some(pid), Some(port)) => {
                if let (Ok(p), Ok(q)) = (pid.parse(), port.parse()) {
                    all_listen.push((p, q));
                }
            }
            (Some("OK"), Some("listen"), _) => listen_ok = true,
            _ => {}
        }
    }
    if !listen_ok {
        return Err("the listening-port query failed".into());
    }
    for (p, q) in all_listen {
        if procs.pids.contains(&p) {
            procs.listen.push(q);
        }
    }
    Ok(procs)
}

fn devtools_file_exists(udf: &Path) -> bool {
    let mut stack = vec![udf.to_path_buf()];
    let mut seen = 0;
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.file_name().is_some_and(|n| n == "DevToolsActivePort") {
                return true;
            }
            seen += 1;
            if p.is_dir() && seen < 2000 && p.components().count() < udf.components().count() + 4 {
                stack.push(p);
            }
        }
    }
    false
}

fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

/// Runs beside the window (which owns the main thread): waits until the workbench loaded, measures, and
/// closes the window.
fn observe(
    job: Arc<SandboxJob>,
    control: Arc<WindowControl>,
    info: Arc<Mutex<PartsInfo>>,
    parts_done: Arc<AtomicBool>,
    udf: PathBuf,
    proxy_args: Result<(), String>,
) -> Vec<CheckItem> {
    let _close = CloseOnDrop(control.clone());
    let mut items = Vec::new();
    let t0 = Instant::now();
    loop {
        if control.ready.load(Ordering::SeqCst) {
            break;
        }
        let why = if control.nav_failed.load(Ordering::SeqCst) {
            Some("the workbench page failed to load".to_string())
        } else if parts_done.load(Ordering::SeqCst) || control.closed.load(Ordering::SeqCst) {
            Some(format!("the window ended before the workbench loaded{}", control.error().map(|e| format!(": {e}")).unwrap_or_default()))
        } else if t0.elapsed() > WINDOW_LOAD_TIMEOUT {
            Some(format!("the workbench did not load within {WINDOW_LOAD_TIMEOUT:?}"))
        } else {
            None
        };
        if let Some(w) = why {
            items.push(item("ide.window", false, w));
            control.close();
            return items;
        }
        sleep_ms(200);
    }
    let server = info.lock().unwrap_or_else(|e| e.into_inner()).server.clone();
    items.push(server_item(&job, server));

    let t1 = Instant::now();
    while !clipboard_probe_complete(&control.messages_snapshot()) && t1.elapsed() < PROBE_TIMEOUT {
        sleep_ms(250);
    }
    items.push(judge_clipboard(&control.messages_snapshot()));

    let procs = query_webview_processes(&udf);
    items.push(judge_debug_port(proxy_args, procs.as_ref().map_err(String::clone), devtools_file_exists(&udf)));
    items.push(judge_devtools(*control.settings.lock().unwrap_or_else(|e| e.into_inner())));
    control.close();
    items
}

/// Result of the IDE checks: judged items, and the stops of the parts (tunnel, bridge, relay, server).
pub struct IdeSelfTest {
    pub items: Vec<CheckItem>,
    pub teardown: Vec<UndoOutcome>,
}

/// Run the IDE stack inside `session` with the probes, judge the three items, stop the parts.
pub fn run_ide_checks(session: &Session, dist_root: &Path) -> IdeSelfTest {
    let missing: Vec<String> = [
        dist_root.join("tools").join("node").join("node.exe"),
        dist_root.join("tools").join("reh").join("out").join("server-main.js"),
        dist_root.join("tools").join("reh").join("product.json"),
        dist_root.join("tools").join("webview2").join("WebView2Loader.dll"),
    ]
    .iter()
    .filter(|p| !p.is_file())
    .map(|p| p.display().to_string())
    .collect();
    if !missing.is_empty() {
        return IdeSelfTest {
            items: vec![item("ide.setup", false, format!("missing: {} (run setup)", missing.join(", ")))],
            teardown: Vec::new(),
        };
    }
    let prefix = match std::fs::read_to_string(dist_root.join("tools").join("reh").join("product.json"))
        .map_err(|e| e.to_string())
        .and_then(|t| cdn_template_path(&t))
    {
        Ok(p) => p,
        Err(e) => {
            return IdeSelfTest { items: vec![item("ide.setup", false, format!("webview template: {e}"))], teardown: Vec::new() };
        }
    };
    let control = WindowControl::new();
    control.record_messages.store(true, Ordering::SeqCst);
    // a server death during the self-test must not leave a topmost message box; the items still FAIL
    control.set_silent();
    let info = Arc::new(Mutex::new(PartsInfo::default()));
    let parts_done = Arc::new(AtomicBool::new(false));
    let udf = dist_root.join("data").join("webview2");
    // the test build has one more field (`auto_answer`), so the update is only redundant outside tests
    #[cfg_attr(not(test), allow(clippy::needless_update))]
    let probe = WindowProbe { page: Some(PAGE_PROBE.replace("__PREFIX__", &prefix)), frame: Some(FRAME_PROBE.to_string()), ..WindowProbe::default() };

    // the static part of the debug-port check: the arguments the window will use (ports are placeholders)
    let args_check = assert_no_remote_debugging(&browser_args(1, 2));
    let observer = {
        let (job, control, info, done, udf) = (session.job.clone(), control.clone(), info.clone(), parts_done.clone(), udf);
        std::thread::Builder::new()
            .name("code-sbx-ide-selftest".into())
            .spawn(move || observe(job, control, info, done, udf, args_check))
    };
    let observer = match observer {
        Ok(h) => h,
        Err(e) => {
            // nothing observes, so the window is not opened
            return IdeSelfTest {
                items: vec![item("ide.observer", false, format!("could not start the observer thread: {e}"))],
                teardown: Vec::new(),
            };
        }
    };
    let parts = run_parts(session, dist_root, control.clone(), NetLog::new(None), probe, info, FolderPlan::default());
    parts_done.store(true, Ordering::SeqCst);
    // a failed start or a closed window must not leave the observer waiting
    control.close();
    let mut items = observer.join().unwrap_or_else(|_| vec![item("ide.observer", false, "the observer thread panicked")]);
    if let Err(f) = &parts.started {
        items.push(item("ide.start", false, format!("step `{}` failed: {}", f.step, f.error)));
    }
    IdeSelfTest { items, teardown: parts.teardown }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msgs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| format!("127.0.0.1:47613|{s}")).collect()
    }

    fn good_clip() -> Vec<String> {
        msgs(&[
            "ide readText typeof=undefined",
            "ide read REJECTED NotAllowedError code-sbx: clipboard reads are blocked",
            "ide execCommand paste=false",
            "https://abc.vscode-cdn.net frame readText REJECTED NotAllowedError code-sbx: blocked",
            "https://abc.vscode-cdn.net frame read REJECTED NotAllowedError code-sbx: blocked",
            "https://abc.vscode-cdn.net frame execCommand paste=false",
        ])
    }

    #[test]
    fn blocked_reads_pass_and_the_report_has_no_page_text() {
        let m = good_clip();
        assert!(clipboard_probe_complete(&m));
        let i = judge_clipboard(&m);
        assert!(i.ok, "{}", i.detail);
        assert_eq!(i.name, "ide.clipboard_read_blocked");
    }

    #[test]
    fn a_resolved_read_a_missing_report_or_a_foreign_rejection_fails() {
        // a read that resolved: fails, and the clipboard text is not echoed
        let mut m = good_clip();
        m.push("127.0.0.1:47613|ide readText RESOLVED text=SECRET CLIPBOARD".into());
        let i = judge_clipboard(&m);
        assert!(!i.ok);
        assert!(i.detail.contains("RESOLVED") && !i.detail.contains("SECRET"), "{}", i.detail);
        // the page still has readText
        let mut m = good_clip();
        m[0] = "127.0.0.1:47613|ide readText typeof=function".into();
        assert!(!judge_clipboard(&m).ok);
        // rejected, but not by our stub (e.g. a permission prompt refusal)
        let mut m = good_clip();
        m[1] = "127.0.0.1:47613|ide read REJECTED NotAllowedError Read permission denied.".into();
        assert!(!judge_clipboard(&m).ok);
        // execCommand returned true
        let mut m = good_clip();
        m[2] = "127.0.0.1:47613|ide execCommand paste=true".into();
        assert!(!judge_clipboard(&m).ok);
        // the frame probe never ran: not complete, and a FAIL (never a skip)
        let m: Vec<String> = good_clip().into_iter().take(3).collect();
        assert!(!clipboard_probe_complete(&m));
        let i = judge_clipboard(&m);
        assert!(!i.ok && i.detail.contains("webview frame probe did not report"), "{}", i.detail);
        // a frame answer from the wrong place
        let mut m = good_clip();
        m[3] = "http://127.0.0.1:1 frame readText REJECTED NotAllowedError code-sbx: x".into();
        assert!(!judge_clipboard(&m).ok);
        // nothing at all
        assert!(!judge_clipboard(&[]).ok);
    }

    #[test]
    fn debug_port_check_is_fail_closed() {
        let p = WebviewProcs {
            pids: vec![10, 11],
            cmds: vec!["msedgewebview2.exe --proxy-server=http://127.0.0.1:5".into(), "x".into()],
            listen: vec![],
        };
        let ok = judge_debug_port(Ok(()), Ok(&p), false);
        assert!(ok.ok, "{}", ok.detail);
        // no process seen = cannot observe = FAIL
        assert!(!judge_debug_port(Ok(()), Ok(&WebviewProcs::default()), false).ok);
        assert!(!judge_debug_port(Ok(()), Err("boom".into()), false).ok);
        // an argument, a listener, a file, a bad static check
        let mut bad = WebviewProcs { pids: vec![1], cmds: vec!["a --remote-debugging-port=9222".into()], listen: vec![] };
        assert!(!judge_debug_port(Ok(()), Ok(&bad), false).ok);
        bad.cmds = vec!["a --Remote-Debugging-Pipe".into()];
        assert!(!judge_debug_port(Ok(()), Ok(&bad), false).ok);
        bad.cmds = vec!["a".into()];
        bad.listen = vec![9222];
        assert!(!judge_debug_port(Ok(()), Ok(&bad), false).ok);
        assert!(!judge_debug_port(Ok(()), Ok(&p), true).ok);
        assert!(!judge_debug_port(Err("--remote-debugging-port".into()), Ok(&p), false).ok);
    }

    #[test]
    fn devtools_check_needs_both_settings_read_back_as_off() {
        let off = SettingsReadback { dev_tools_enabled: false, default_context_menus_enabled: false };
        let i = judge_devtools(Some(off));
        assert!(i.ok && i.name == "ide.window_devtools_disabled", "{}", i.detail);
        assert!(!judge_devtools(None).ok, "no report = cannot observe = FAIL");
        assert!(!judge_devtools(Some(SettingsReadback { dev_tools_enabled: true, ..off })).ok);
        assert!(!judge_devtools(Some(SettingsReadback { default_context_menus_enabled: true, ..off })).ok);
        let both = judge_devtools(Some(SettingsReadback { dev_tools_enabled: true, default_context_menus_enabled: true }));
        assert!(!both.ok && both.detail.contains("AreDevToolsEnabled=true"), "{}", both.detail);
    }

    #[test]
    fn server_check_needs_job_membership_and_the_right_token() {
        let tok_ok = item("host.sandbox_token", true, "appcontainer Ok(true), logon SID deny-only Ok(true)");
        let tok_bad = item("host.sandbox_token", false, "appcontainer Ok(false)");
        assert!(judge_server(Some(5), Ok(vec![4, 5]), Some(tok_ok.clone())).ok);
        assert!(!judge_server(None, Ok(vec![5]), Some(tok_ok.clone())).ok);
        assert!(!judge_server(Some(5), Ok(vec![4]), Some(tok_ok.clone())).ok);
        assert!(!judge_server(Some(5), Err("x".into()), Some(tok_ok.clone())).ok);
        assert!(!judge_server(Some(5), Ok(vec![5]), Some(tok_bad)).ok);
        assert!(!judge_server(Some(5), Ok(vec![5]), None).ok);
    }

    #[test]
    fn process_query_output_is_parsed_and_a_failed_listener_query_is_an_error() {
        let out = "P|10|C:\\x\\msedgewebview2.exe --proxy-server=http://127.0.0.1:5\r\nL|10|5555\r\nL|99|6000\r\nOK|listen\r\n";
        let p = parse_process_query(out).unwrap();
        assert_eq!(p.pids, vec![10]);
        assert_eq!(p.listen, vec![5555], "only listeners owned by our browser pids count");
        assert!(parse_process_query("P|10|cmd\r\nERR|listen\r\n").is_err());
        assert!(parse_process_query("").is_err());
    }

    #[test]
    fn the_probe_scripts_carry_the_markers_the_judge_looks_for() {
        for k in ["ide readText typeof=", "'ide read'", "ide execCommand paste=", "__PREFIX__", "sbxframe:"] {
            assert!(PAGE_PROBE.contains(k), "page probe lacks {k}");
        }
        for k in ["'frame readText'", "'frame read'", "frame execCommand paste=", "vscode-cdn"] {
            assert!(FRAME_PROBE.contains(k), "frame probe lacks {k}");
        }
        assert!(!PAGE_PROBE.replace("__PREFIX__", "/x/").contains("__PREFIX__"));
    }
}
