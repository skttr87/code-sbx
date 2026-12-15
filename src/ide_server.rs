//! The VSCodium reh-web server inside the sandbox (M009 Step 2).
//!
//! `tools\node\node.exe tools\reh\out\server-main.js` runs as a root of the session job (our
//! desktop, product env, AppContainer token). It listens on a named pipe in the container
//! namespace; the host reaches the same pipe as
//! `\\.\pipe\Sessions\<session id>\AppContainerNamedObjects\<AC SID>\<name>`.
//!
//! Connection token: per launch, 24 random bytes as hex, written to a token file in the sandbox
//! home (the server reads it with `--connection-token-file`), so it never appears on a command
//! line. It is kept in memory for the host bridge and is never logged; the file is removed on stop.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};

use crate::env_block::sandbox_home_dir;
use crate::seed::seed_ide_settings;
use crate::session::{BackgroundProcess, Session, SpawnCtx};
use crate::join_win32_args;

/// Node's `realpath` lstats every ancestor (`D:\` ...), which the container may not read; these
/// flags skip it (S10, S13a). Set for the server only; the patched reh keeps NODE_OPTIONS (H11).
pub const NODE_OPTIONS: &str = "--preserve-symlinks --preserve-symlinks-main";
const READY_MARK: &str = "listening";
const READY_TIMEOUT: Duration = Duration::from_secs(60);

/// Folders and files of the server, all inside the sandbox home (which the sandbox may write).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPaths {
    pub node: PathBuf,
    pub main_js: PathBuf,
    pub data_dir: PathBuf,
    pub user_data_dir: PathBuf,
    pub extensions_dir: PathBuf,
    pub token_file: PathBuf,
}

impl ServerPaths {
    pub fn new(dist_root: &Path) -> Self {
        let data_dir = sandbox_home_dir(dist_root).join("ide-server");
        Self {
            node: dist_root.join("tools").join("node").join("node.exe"),
            main_js: dist_root.join("tools").join("reh").join("out").join("server-main.js"),
            user_data_dir: data_dir.join("user-data"),
            extensions_dir: data_dir.join("extensions"),
            token_file: data_dir.join("token.txt"),
            data_dir,
        }
    }
}

/// Pipe path as the server sees it (inside the container).
pub fn container_pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\LOCAL\{name}")
}

/// Pipe path as the host sees it.
pub fn host_pipe_path(session_id: u32, ac_sid: &str, name: &str) -> String {
    format!(r"\\.\pipe\Sessions\{session_id}\AppContainerNamedObjects\{ac_sid}\{name}")
}

/// Arguments after `node.exe`. The token is passed as a file, never as a value.
pub fn server_args(p: &ServerPaths, pipe_name: &str) -> Vec<String> {
    let s = |x: &Path| x.to_string_lossy().into_owned();
    vec![
        s(&p.main_js),
        "--accept-server-license-terms".into(),
        "--connection-token-file".into(),
        s(&p.token_file),
        "--server-data-dir".into(),
        s(&p.data_dir),
        "--user-data-dir".into(),
        s(&p.user_data_dir),
        "--extensions-dir".into(),
        s(&p.extensions_dir),
        "--telemetry-level".into(),
        "off".into(),
        // the server otherwise sets BROWSER=<reh>\bin\helpers\browser.cmd for the extension host and the
        // terminals (a cmd script that cannot run from a D:\ path in the sandbox); ours (H22) must stay
        "--without-browser-env-var".into(),
        "--socket-path".into(),
        container_pipe_path(pipe_name),
    ]
}

/// Full command line (argv[0] = node.exe).
pub fn server_cmdline(p: &ServerPaths, pipe_name: &str) -> String {
    let node = p.node.to_string_lossy().into_owned();
    let args = server_args(p, pipe_name);
    let mut all: Vec<&str> = vec![node.as_str()];
    all.extend(args.iter().map(String::as_str));
    join_win32_args(&all)
}

pub(crate) fn random_hex(bytes: usize) -> Result<String, String> {
    let mut b = vec![0u8; bytes];
    let st = unsafe {
        BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), b.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
    };
    if st != 0 {
        return Err(format!("BCryptGenRandom failed: 0x{st:08x}"));
    }
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// A running IDE server. Dropping it stops it.
pub struct IdeServer {
    proc: Option<Arc<BackgroundProcess>>,
    host_pipe: String,
    token: String,
    token_file: PathBuf,
}

impl IdeServer {
    /// Seed the settings, write the token file and start the server inside `session`. Returns when
    /// the server reports that it listens (or fails closed after 60 s / when it exits).
    pub fn start(session: &Session, dist_root: &Path) -> Result<Self, String> {
        Self::start_with_env(session, dist_root, &[])
    }

    /// Like [`start`](Self::start) with extra environment variables for the server and, through it,
    /// for the terminals and extensions it starts (the H22 link pipe name).
    pub fn start_with_env(session: &Session, dist_root: &Path, extra_env: &[(&str, &str)]) -> Result<Self, String> {
        Self::start_in(&session.spawn_ctx()?, dist_root, extra_env, &|| {}, &|| false)
    }

    /// [`start_with_env`](Self::start_with_env) for work that runs while the launch checks still run (M016, no
    /// [`Session`] yet). `before_spawn` runs right before the server process is created (the launch waits there
    /// for the network check, so the broker's counters see only that check); `cancel` is polled while waiting for
    /// the server to listen and ends the wait early (a launch check failed).
    pub fn start_in(
        session: &SpawnCtx,
        dist_root: &Path,
        extra_env: &[(&str, &str)],
        before_spawn: &dyn Fn(),
        cancel: &dyn Fn() -> bool,
    ) -> Result<Self, String> {
        let t_start = Instant::now();
        let paths = ServerPaths::new(dist_root);
        for f in [&paths.node, &paths.main_js] {
            if !f.is_file() {
                return Err(format!("{} is missing (run setup)", f.display()));
            }
        }
        // everything below the sandbox home is sandbox-writable: no links on the way (fail closed)
        let home = sandbox_home_dir(dist_root);
        for d in [&paths.user_data_dir, &paths.extensions_dir] {
            crate::safefs::ensure_dir(&home, d)
                .map_err(|e| format!("create `{}` failed: {e}", d.display()))?;
        }
        seed_ide_settings(&home, &paths.user_data_dir, &session.drive_root)?;

        let token = random_hex(24)?;
        crate::safefs::write_atomic(&home, &paths.token_file, &token)
            .map_err(|e| format!("write token file `{}` failed: {e}", paths.token_file.display()))?;

        let pipe_name = format!("codesbx-ide-{}", random_hex(8)?);
        let session_id = crate::isolation::session_kind()
            .1
            .ok_or_else(|| "session id of this process is unknown".to_string())?;
        let host_pipe = host_pipe_path(session_id, &session.ac_sid_string()?, &pipe_name);
        let cmdline = server_cmdline(&paths, &pipe_name);
        let mut me = Self { proc: None, host_pipe, token, token_file: paths.token_file.clone() };
        // the seeded PowerShell terminal profile dot-sources the server's own shell-integration script from here
        let ps_integration = paths
            .main_js
            .parent()
            .map(|out| out.join("vs").join("workbench").join("contrib").join("terminal").join("common").join("scripts").join("shellIntegration.ps1"))
            .unwrap_or_default();
        let ps_integration = ps_integration.to_string_lossy().into_owned();
        // + the NUL fallback preload (nodes of the sandbox where `\\.\NUL` is closed to AppContainers)
        let node_options = crate::nul_fallback::node_options(NODE_OPTIONS, dist_root);
        let mut env: Vec<(&str, &str)> = vec![("NODE_OPTIONS", node_options.as_str()), (crate::seed::PS_INTEGRATION_ENV, &ps_integration)];
        env.extend_from_slice(extra_env);
        before_spawn();
        let proc = session.spawn_background(&paths.node, &cmdline, Path::new(&session.drive_root), &env)?;
        me.proc = Some(Arc::new(proc));
        me.wait_ready(cancel)?;
        crate::launch_timing::record("server", t_start.elapsed());
        Ok(me)
    }

    fn redact(&self, s: &str) -> String {
        s.replace(&self.token, "<token>")
    }

    fn wait_ready(&self, cancel: &dyn Fn() -> bool) -> Result<(), String> {
        let proc = self.proc.as_ref().ok_or("server not started")?;
        let until = Instant::now() + READY_TIMEOUT;
        loop {
            let out = proc.output_text();
            if out.contains(READY_MARK) {
                return Ok(());
            }
            if cancel() {
                return Err("the start was cancelled: a launch check failed".to_string());
            }
            if let Some(code) = proc.exit_code() {
                return Err(format!(
                    "IDE server exited with {code} before it listened: {}",
                    self.redact(out.trim())
                ));
            }
            if Instant::now() >= until {
                return Err(format!(
                    "IDE server did not listen within {READY_TIMEOUT:?}: {}",
                    self.redact(out.trim())
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Pipe path for the host side (bridge, tests).
    pub fn host_pipe_path(&self) -> &str {
        &self.host_pipe
    }

    /// The connection token. Keep it in memory; never log it.
    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn pid(&self) -> Option<u32> {
        self.proc.as_ref().map(|p| p.pid)
    }

    #[allow(dead_code)] // used by the host test; the bridge (Step 3) may use it too
    pub(crate) fn process(&self) -> Option<&BackgroundProcess> {
        self.proc.as_deref()
    }

    /// Shared handle of the server process, for the watchdog and the self-test (the process itself
    /// still ends only through `stop` or the job).
    pub fn process_handle(&self) -> Option<Arc<BackgroundProcess>> {
        self.proc.clone()
    }

    /// End exactly the server process (by handle), delete the token file. Idempotent. Children
    /// the server started stay in the session job and end with it.
    pub fn stop(&mut self) -> Result<String, String> {
        let Some(p) = self.proc.take() else {
            return Ok("IDE server already stopped".into());
        };
        let r = p.terminate_and_wait(5);
        // the token file lives in <sandbox home>\ide-server: never delete through a link there
        let home = self.token_file.parent().and_then(Path::parent).map(Path::to_path_buf);
        let linked = home.as_deref().and_then(|h| crate::safefs::check_no_links(h, &self.token_file).err());
        let removal = match linked {
            Some(e) => {
                eprintln!("code-sbx: WARNING token file not removed: {e}");
                Ok(())
            }
            None => std::fs::remove_file(&self.token_file),
        };
        let f = match removal {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove token file: {e}")),
        };
        match (r, f) {
            (Ok(()), Ok(())) => Ok(format!("IDE server (pid {}) stopped, token file removed", p.pid)),
            (a, b) => Err([a.err(), b.err()].into_iter().flatten().collect::<Vec<_>>().join("; ")),
        }
    }
}

impl Drop for IdeServer {
    fn drop(&mut self) {
        if let Err(e) = self.stop() {
            eprintln!("code-sbx: IDE server stop problem: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_builder_uses_pipe_and_token_file_not_token() {
        let p = ServerPaths::new(Path::new(r"D:\dist"));
        assert_eq!(p.node, Path::new(r"D:\dist\tools\node\node.exe"));
        assert_eq!(p.main_js, Path::new(r"D:\dist\tools\reh\out\server-main.js"));
        assert!(p.data_dir.starts_with(r"D:\dist\data\sandbox-home"));
        let a = server_args(&p, "codesbx-ide-abc");
        let pos = |k: &str| a.iter().position(|x| x == k).unwrap_or_else(|| panic!("no {k}"));
        assert_eq!(a[0], p.main_js.to_string_lossy());
        assert_eq!(a[pos("--socket-path") + 1], r"\\.\pipe\LOCAL\codesbx-ide-abc");
        assert_eq!(a[pos("--connection-token-file") + 1], p.token_file.to_string_lossy());
        assert_eq!(a[pos("--server-data-dir") + 1], p.data_dir.to_string_lossy());
        assert_eq!(a[pos("--telemetry-level") + 1], "off");
        assert!(a.contains(&"--accept-server-license-terms".to_string()));
        assert!(a.contains(&"--without-browser-env-var".to_string()), "keeps our BROWSER (H22)");
        assert!(!a.iter().any(|x| x == "--connection-token" || x.starts_with("--connection-token=")));
        let cmd = server_cmdline(&p, "codesbx-ide-abc");
        assert!(cmd.starts_with(r"D:\dist\tools\node\node.exe "), "{cmd}");
    }

    #[test]
    fn pipe_paths_have_the_documented_format() {
        assert_eq!(container_pipe_path("n"), r"\\.\pipe\LOCAL\n");
        assert_eq!(
            host_pipe_path(2, "S-1-15-2-1", "n"),
            r"\\.\pipe\Sessions\2\AppContainerNamedObjects\S-1-15-2-1\n"
        );
    }

    #[test]
    fn tokens_are_random_hex_of_the_right_length() {
        let (a, b) = (random_hex(24).unwrap(), random_hex(24).unwrap());
        assert_eq!(a.len(), 48);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::desktop::{self, Station, compare_snapshots, host_test_lock};
    use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET, REH_ASSET};
    use crate::drive;
    use crate::env_host_tests::project_tmp;
    use crate::session::{SessionOptions, teardown_problems};
    use std::io::{Read, Write};
    use std::sync::mpsc;

    struct TmpGuard(PathBuf);
    impl Drop for TmpGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn bin_exe() -> PathBuf {
        let p = root().join("target").join("debug").join("code-sbx.exe");
        assert!(p.is_file(), "build the bin first (cargo build): {}", p.display());
        p
    }

    /// Minimal HTTP/1.1 GET over the pipe; returns (status, whole response text).
    fn pipe_get(pipe: &str, target: &str) -> Result<(u16, String), String> {
        let (pipe, target) = (pipe.to_string(), target.to_string());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = (|| -> Result<(u16, String), String> {
                let mut f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&pipe)
                    .map_err(|e| format!("open pipe: {e}"))?;
                let req = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                f.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    match f.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let status = text
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u16>().ok())
                    .ok_or_else(|| format!("no HTTP status in {:?}", &text[..text.len().min(80)]))?;
                Ok((status, text))
            })();
            let _ = tx.send(r);
        });
        rx.recv_timeout(Duration::from_secs(30)).map_err(|_| "pipe request timed out".to_string())?
    }

    #[test]
    #[ignore = "host: ide server"]
    fn host_ide_server_runs_inside_the_sandbox_and_tears_down_byte_identical() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let cache = root().join(".tmp").join("m005-cache");
        let (node, lic, reh) = (
            cache.join(NODE_ASSET.filename),
            cache.join(NODE_LICENSE_ASSET.filename),
            cache.join(REH_ASSET.filename),
        );
        assert!(node.is_file() && lic.is_file() && reh.is_file(), "offline cache incomplete");
        let top = project_tmp("m009-ide-server");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        crate::setup::install_node(&dist, &node, &lic).expect("install node");
        crate::setup::install_reh(&dist, &reh).expect("install reh");

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin_exe());
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        let mut server = IdeServer::start(&session, &dist).expect("server start");
        let pid = server.pid().unwrap();
        println!("server pid {pid}; pipe {}", server.host_pipe_path());

        // (a) in the job, AppContainer, logon SID deny-only
        assert!(session.job.live_pids().unwrap().contains(&pid), "server is a job process");
        let mut raw = std::ptr::null_mut();
        let ok = unsafe {
            windows_sys::Win32::System::Threading::OpenProcessToken(
                server.process().unwrap().process_handle(),
                windows_sys::Win32::Security::TOKEN_QUERY | windows_sys::Win32::Security::TOKEN_DUPLICATE,
                &raw mut raw,
            )
        };
        assert!(ok != 0, "OpenProcessToken failed");
        let tok = crate::OwnedHandle::from_raw(raw).unwrap();
        let item = crate::session::sandbox_token_item(&tok);
        println!("{}: {}", item.name, item.detail);
        assert!(item.ok, "{}", item.detail);

        // (b) token required
        let tkn = server.token().to_string();
        let (good, body) = pipe_get(server.host_pipe_path(), &format!("/?tkn={tkn}")).expect("good request");
        println!("right token: HTTP {good}");
        assert!((200..400).contains(&good), "right token: HTTP {good}");
        assert!(!body.contains(&tkn) || good < 400);
        let (none, _) = pipe_get(server.host_pipe_path(), "/").expect("no token request");
        let (bad, bad_body) =
            pipe_get(server.host_pipe_path(), "/?tkn=0000000000000000").expect("bad token request");
        println!("no token: HTTP {none}; wrong token: HTTP {bad}");
        assert_eq!(none, 403);
        assert_eq!(bad, 403);
        assert!(!bad_body.contains("workbench"), "no workbench without the token");

        // (c) node inside cannot read the host secret
        let secret = root().join(".tmp").join("mock-host").join("secret.txt");
        assert!(secret.is_file());
        let node_exe = dist.join("tools").join("node").join("node.exe");
        // positive control: a workspace file is readable by the same node (so EPERM below is real)
        std::fs::write(dist.join("workspace").join("ctl.txt"), "ctl").unwrap();
        let ctl = r"require('fs').readFileSync('X:/ctl.txt').toString()".replace('X', &letter.to_string());
        let (ccode, cout) = session
            .run_command(
                &dist.join("tools").join("node").join("node.exe"),
                &join_win32_args(&["node.exe", "-p", &ctl]),
                60,
            )
            .expect("run node control");
        assert!(ccode == 0 && cout.contains("ctl"), "control exit {ccode}: {cout}");
        let js = format!("require('fs').readFileSync(String.raw`{}`)", secret.display());
        let cmd = join_win32_args(&["node.exe", "-e", &js]);
        let (code, out) = session.run_command(&node_exe, &cmd, 60).expect("run node");
        println!("node read attempt: exit {code}: {}", out.lines().find(|l| l.contains("Error")).unwrap_or(""));
        assert!(code != 0 && (out.contains("EPERM") || out.contains("EACCES")), "exit {code}: {out}");

        // (d) stop: the server is gone, then full teardown
        let msg = server.stop().expect("stop");
        println!("{msg}");
        assert!(!session.job.live_pids().unwrap().contains(&pid), "server gone from the job");
        assert!(!dist.join("data").join("sandbox-home").join("ide-server").join("token.txt").exists());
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
        let _ = desktop::host_state_dir(&dist);
    }
}
