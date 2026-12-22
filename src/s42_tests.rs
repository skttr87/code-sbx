//! Test only, no product change: do the REAL agents (Claude Code native binary, Antigravity agy) and the
//! IDE CLIs work through the broker design (LPAC + privateNetworkClientServer, no internetClient, in-sandbox proxy on
//! 127.0.0.1:38417 -> pipe -> host broker)? Runs inside the test copy `.tmp\m009-accept` with its own sandbox home
//! (existing logins; this file never opens a credential or state file). Reuses the broker of `s40_tests`.
//! Host tests are `#[ignore]` (real session, internet, real agent calls); run one with
//! `cargo test --lib host_s42_t1_t4 -- --ignored --nocapture` after `cargo build` (bin).
//! Variants: (a) token V2 (LPAC, no internetClient, + privateNetworkClientServer) + broker + proxy env,
//! (b) the current product token without proxy (control), zero = LPAC with no network capability.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::appcontainer::{extra_caps_for_tests, no_internet_for_tests};
use crate::desktop::host_test_lock;
use crate::s40_tests::{Broker, one_line};
use crate::session::{BackgroundProcess, Session, SessionOptions, teardown_problems};

const PROXY_PORT: u16 = 38417;
/// Sandbox mask of the broker pipe (no FILE_CREATE_PIPE_INSTANCE), as in `s40_tests`.
const AC_MASK: u32 = 0x0012_0083;
const NODE_OPTS: &str = "--preserve-symlinks --preserve-symlinks-main";
pub(crate) const PROMPT: &str = "Reply with the single word OK";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Tok {
    /// the shipped token (internetClient), the control
    Product,
    /// variant 2: LPAC + product caps minus internetClient + privateNetworkClientServer
    V2,
    /// zero-cap: LPAC + product caps minus internetClient, nothing else
    Zero,
}

pub(crate) fn set_tok(t: Tok) {
    no_internet_for_tests(t != Tok::Product);
    extra_caps_for_tests(if t == Tok::V2 { &["wk:PrivateNetworkClientServer"] } else { &[] });
}

fn ic(args: &[&str]) -> (bool, String) {
    match std::process::Command::new(r"C:\Windows\System32\icacls.exe").args(args).output() {
        Ok(o) => (o.status.success(), one_line(&String::from_utf8_lossy(&o.stdout), 300)),
        Err(e) => (false, e.to_string()),
    }
}

/// Anything that looks like an e-mail address or a long token-like word is replaced.
fn redact(s: &str) -> String {
    s.split_whitespace()
        .map(|w| {
            let tokenish = w.len() >= 28
                && w.chars().all(|c| c.is_ascii_alphanumeric() || "-_./+=".contains(c))
                && w.chars().any(|c| c.is_ascii_digit())
                && w.chars().any(|c| c.is_ascii_alphabetic());
            if w.contains('@') {
                "<email>".to_string()
            } else if tokenish || w.starts_with("sk-") || w.starts_with("ya29.") || w.starts_with("eyJ") {
                "<redacted>".to_string()
            } else {
                w.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn first_err(o: &str) -> String {
    const KEYS: [&str; 12] = ["error", "fail", "denied", "refused", "unable", "econn", "eacces", "10013", "timed out", "timeout", "not logged", "could not"];
    for l in o.split(['\n', '\r']) {
        let low = l.to_lowercase();
        if KEYS.iter().any(|k| low.contains(k)) {
            return one_line(&redact(l), 260);
        }
    }
    "(none)".into()
}

pub(crate) struct Cleanup {
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) grants: Vec<PathBuf>,
    pub(crate) ac_sid: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        set_tok(Tok::Product);
        for g in self.grants.drain(..) {
            let _ = ic(&[&g.to_string_lossy(), "/remove:g", &format!("*{}", self.ac_sid)]);
        }
        for p in self.paths.drain(..) {
            let _ = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
        }
    }
}

pub(crate) struct Rig {
    pub(crate) s: Session,
    pub(crate) dist: PathBuf,
    pub(crate) broker: Broker,
    pub(crate) proxy_exe: PathBuf,
    pub(crate) pipe_path: String,
    pub(crate) drive: String,
    bg: RefCell<Option<BackgroundProcess>>,
    mark: Cell<usize>,
    pub(crate) px: String,
    pub(crate) cleanup: Cleanup,
}

pub(crate) fn rig42() -> Rig {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dist = root.join(".tmp").join("m009-accept");
    let bin = root.join("target").join("debug").join("code-sbx.exe");
    let proxy_src = root.join("spikes").join("s40").join("proxy").join("target").join("release").join("s40-proxy.exe");
    assert!(dist.join("data").join("sandbox-home").is_dir(), "the test copy .tmp\\m009-accept is missing");
    assert!(bin.is_file(), "build the bin first (cargo build)");
    assert!(proxy_src.is_file(), "build spikes\\s40\\proxy first");
    let tools = dist.join("tools").join("s42");
    let _ = std::fs::remove_dir_all(&tools);
    std::fs::create_dir_all(&tools).unwrap();
    let proxy_exe = tools.join("s40-proxy.exe");
    std::fs::copy(&proxy_src, &proxy_exe).unwrap();
    let scratch = dist.join("workspace").join("s42");
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();

    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(bin);
    set_tok(Tok::Product);
    let s = Session::start(&opts).unwrap_or_else(|e| panic!("session start failed: {e}"));
    let who = std::process::Command::new(r"C:\Windows\System32\whoami.exe").args(["/user", "/fo", "csv", "/nh"]).output().unwrap();
    let user_sid = String::from_utf8_lossy(&who.stdout).trim().rsplit(',').next().unwrap().trim_matches('"').to_string();
    assert!(user_sid.starts_with("S-1-5-21-"));
    let ac_sid = s.ac_sid_string().unwrap();
    let pipe_name = format!("codesbx-s42-{}", crate::ide_server::random_hex(8).unwrap());
    let job = s.job.clone();
    let broker = Broker::start_with_mask(&pipe_name, &ac_sid, &user_sid, Box::new(move |pid| job.live_pids().map(|v| v.contains(&pid)).unwrap_or(false)), AC_MASK);
    let drive = s.drive_root.clone();
    println!("[S42] session started on the test copy (product token), drive {drive}");
    Rig {
        s,
        dist,
        broker,
        proxy_exe,
        pipe_path: format!(r"\\.\pipe\{pipe_name}"),
        drive,
        bg: RefCell::new(None),
        mark: Cell::new(0),
        px: format!("http://127.0.0.1:{PROXY_PORT}"),
        cleanup: Cleanup { paths: vec![tools, scratch], grants: Vec::new(), ac_sid },
    }
}

impl Rig {
    pub(crate) fn proxy_env(&self) -> Vec<(&str, &str)> {
        vec![("HTTPS_PROXY", &self.px), ("HTTP_PROXY", &self.px), ("https_proxy", &self.px), ("http_proxy", &self.px), ("NO_PROXY", ""), ("no_proxy", "")]
    }

    /// The in-sandbox proxy (V2 token, as in `s40_tests`); restarted when it has exited.
    pub(crate) fn ensure_proxy(&self) {
        if self.bg.borrow().as_ref().is_some_and(|b| b.exit_code().is_none()) {
            return;
        }
        set_tok(Tok::V2);
        let cl = crate::join_win32_args(&[self.proxy_exe.to_str().unwrap(), &self.pipe_path, &PROXY_PORT.to_string()]);
        let bg = self.s.spawn_background(&self.proxy_exe, &cl, Path::new(&self.drive), &[]).expect("spawn proxy");
        set_tok(Tok::Product);
        std::thread::sleep(Duration::from_millis(1500));
        println!("[S42] proxy started: {}", one_line(&bg.output_text(), 200));
        *self.bg.borrow_mut() = Some(bg);
    }

    /// Broker ALLOW/REFUSE/ERROR lines since the last call, as "host:port DECISION xN" (host:port only).
    pub(crate) fn broker_summary(&self) -> String {
        let log = self.broker.ctx.log.lock().unwrap();
        let from = self.mark.replace(log.len()).min(log.len());
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        for l in &log[from..] {
            let mut it = l.split_whitespace();
            if let (Some(hp), Some(d)) = (it.next(), it.next()) {
                if ["ALLOW", "REFUSE", "ERROR"].contains(&d) {
                    *m.entry(format!("{hp} {d}")).or_default() += 1;
                }
            }
            if l.starts_with("dropped") {
                *m.entry("dropped (not in job)".into()).or_default() += 1;
            }
        }
        if m.is_empty() { "(no broker lines)".into() } else { m.into_iter().map(|(k, n)| format!("{k} x{n}")).collect::<Vec<_>>().join("; ") }
    }

    pub(crate) fn run(&self, tok: Tok, label: &str, exe: &Path, args: &[&str], secs: u64, env: &[(&str, &str)]) -> (u32, String) {
        if tok == Tok::V2 {
            self.ensure_proxy();
        }
        let _ = self.broker_summary();
        let mut v = vec![exe.to_str().unwrap()];
        v.extend_from_slice(args);
        let cl = crate::join_win32_args(&v);
        set_tok(tok);
        let t = Instant::now();
        let r = self.s.run_command_with_env(exe, &cl, secs, env);
        set_tok(Tok::Product);
        let ms = t.elapsed().as_millis();
        let (c, o) = r.unwrap_or_else(|e| (u32::MAX, format!("ERROR {e}")));
        println!("[S42] {label} | token {tok:?} | exit {c:#x} | {ms} ms | first_err: {}", first_err(&o));
        println!("[S42]   output: {}", one_line(&redact(&o), 500));
        let more: Vec<String> = o
            .split(['\n', '\r'])
            .filter(|l| {
                let low = l.to_lowercase();
                ["error", "fail", "denied", "refused", "econn", "eacces", "10013", "timed out", "proxy"].iter().any(|k| low.contains(k))
            })
            .take(8)
            .map(|l| one_line(&redact(l), 200))
            .collect();
        if more.len() > 1 {
            println!("[S42]   error lines: {}", more.join(" || "));
        }
        println!("[S42]   broker: {}", self.broker_summary());
        (c, o)
    }

    pub(crate) fn claude_exe(&self) -> PathBuf {
        let ext = crate::env_block::sandbox_home_dir(&self.dist).join("ide-server").join("extensions");
        let mut names: Vec<_> = std::fs::read_dir(&ext).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("anthropic.claude-code-")).collect();
        names.sort();
        let n = names.pop().expect("claude extension folder");
        ext.join(n).join("resources").join("native-binary").join("claude.exe")
    }

    fn agy_exe(&self) -> PathBuf {
        crate::env_block::sandbox_home_dir(&self.dist).join(".gemini").join("bin").join("agy.exe")
    }

    pub(crate) fn finish(self) {
        let Rig { mut s, mut broker, cleanup, .. } = self;
        println!("[S42] broker totals: connects (all runs) were counted per run above");
        broker.stop();
        let outcomes = s.teardown();
        drop(cleanup);
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    }
}

// ---------------------------------------------------------------- T1 + T4: Claude Code

#[test]
#[ignore = "host: S42 T1+T4 Claude Code native binary through the broker (real session, real agent calls)"]
fn host_s42_t1_t4_claude() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = rig42();
    let claude = r.claude_exe();
    println!("[S42] claude binary: {}", claude.display());
    let args = ["-p", PROMPT, "--max-turns", "1"];
    r.run(Tok::Product, "T1 (b) control: product token, no proxy, claude --version", &claude, &["--version"], 60, &[]);
    r.run(Tok::Product, "T1 (b) control: product token, no proxy", &claude, &args, 120, &[]);
    r.run(Tok::V2, "T1 (a) V2 token + broker + HTTPS_PROXY/HTTP_PROXY", &claude, &args, 120, &r.proxy_env());
    // retry with the documented / present-in-binary proxy variables (names found by a read-only string scan)
    let mut e = r.proxy_env();
    e.extend([
        ("NODE_USE_ENV_PROXY", "1"),
        ("ALL_PROXY", r.px.as_str()),
        ("CLAUDE_CODE_HTTPS_PROXY", r.px.as_str()),
        ("CLAUDE_CODE_HTTP_PROXY", r.px.as_str()),
        ("CLAUDE_CODE_PROXY_URL", r.px.as_str()),
        ("GLOBAL_AGENT_HTTPS_PROXY", r.px.as_str()),
    ]);
    r.run(Tok::V2, "T1 (a) retry: V2 + proxy env + NODE_USE_ENV_PROXY + ALL_PROXY + CLAUDE_CODE_*_PROXY + CLAUDE_CODE_PROXY_URL", &claude, &args, 120, &e);
    r.run(Tok::Zero, "T4 zero-cap token (no network capability), no proxy", &claude, &args, 120, &[]);
    r.finish();
}

#[test]
#[ignore = "host: S42 T4b zero-cap Claude Code with debug output and no retries (real session)"]
fn host_s42_t4b_claude_zero_debug() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = rig42();
    let claude = r.claude_exe();
    r.run(Tok::Zero, "T4b zero-cap, no proxy, --debug, CLAUDE_CODE_MAX_RETRIES=0, API_TIMEOUT_MS=15000", &claude, &["-p", PROMPT, "--max-turns", "1", "--debug"], 90, &[("CLAUDE_CODE_MAX_RETRIES", "0"), ("API_TIMEOUT_MS", "15000")]);
    r.run(Tok::Zero, "T4b zero-cap, proxy env set (loopback is 10013 for it), CLAUDE_CODE_MAX_RETRIES=0", &claude, &["-p", PROMPT, "--max-turns", "1", "--debug"], 90, &[("CLAUDE_CODE_MAX_RETRIES", "0"), ("API_TIMEOUT_MS", "15000"), ("HTTPS_PROXY", r.px.as_str()), ("HTTP_PROXY", r.px.as_str())]);
    r.finish();
}

// ---------------------------------------------------------------- T2: Antigravity agy

#[test]
#[ignore = "host: S42 T2 Antigravity agy through the broker (real session, real agent calls)"]
fn host_s42_t2_agy() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = rig42();
    let agy = r.agy_exe();
    println!("[S42] agy binary: {}", agy.display());
    r.run(Tok::Product, "T2 agy --version (no network expected)", &agy, &["--version"], 60, &[]);
    for (tok, tag, env) in [(Tok::Product, "(b) control product token, no proxy", Vec::new()), (Tok::V2, "(a) V2 + broker + proxy env", r.proxy_env())] {
        r.run(tok, &format!("T2 {tag}: agy changelog"), &agy, &["changelog"], 60, &env);
        r.run(tok, &format!("T2 {tag}: agy models"), &agy, &["models"], 60, &env);
        r.run(tok, &format!("T2 {tag}: agy -p (one short prompt)"), &agy, &["-p", PROMPT], 120, &env);
        r.run(tok, &format!("T2 {tag}: agy --hub (30 s watch, ended by the timeout)"), &agy, &["--hub", "--hub-port=38999", "--app_data_dir=antigravity"], 30, &env);
    }
    r.run(Tok::Zero, "T2 zero-cap: agy models", &agy, &["models"], 60, &[]);
    r.finish();
}

// ---------------------------------------------------------------- T3: VSCodium CLI install-extension

#[test]
#[ignore = "host: S42 T3 VSCodium CLIs install-extension through the broker (real session, internet)"]
fn host_s42_t3_codium() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let mut r = rig42();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let scratch = r.dist.join("workspace").join("s42");
    let sc = |n: &str| {
        let p = scratch.join(n);
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
    };
    let dr = r.drive.clone();
    let (ext, ud) = (format!("{dr}s42\\ext"), format!("{dr}s42\\ud"));
    let node = r.dist.join("tools").join("node").join("node.exe");
    let reh = r.dist.join("tools").join("reh").join("out").join("server-main.js");
    let app = root.join(".tmp").join("m008-accept").join("app");
    let codium = app.join("VSCodium.exe");
    let cli_js = app.join("resources").join("app").join("out").join("cli.js");
    assert!(node.is_file() && reh.is_file(), "node / reh missing in the test copy");
    let ac = r.cleanup.ac_sid.clone();
    if codium.is_file() {
        let g = ic(&[&app.to_string_lossy(), "/grant", &format!("*{ac}:(OI)(CI)RX")]);
        println!("[S42] grant app dir RX to the sandbox: {g:?}");
        if g.0 {
            r.cleanup.grants.push(app.clone());
        }
    }
    let inst = ["--install-extension", "redhat.vscode-yaml", "--extensions-dir", ext.as_str(), "--user-data-dir", ud.as_str()];
    let px_flag = format!("--proxy-server={}", r.px);
    let reh_s = reh.to_string_lossy().into_owned();
    let cli_s = cli_js.to_string_lossy().into_owned();
    let installed = |label: &str| {
        let n = std::fs::read_dir(scratch.join("ext")).map(|d| d.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("redhat.vscode-yaml")).count()).unwrap_or(0);
        println!("[S42]   {label}: extension folders installed = {n}");
    };

    // reh server CLI (the product's own server, Node)
    let mut base: Vec<&str> = vec![reh_s.as_str(), "--accept-server-license-terms"];
    base.extend_from_slice(&inst);
    let no_env = [("NODE_OPTIONS", NODE_OPTS)];
    let mut penv = r.proxy_env();
    penv.push(("NODE_OPTIONS", NODE_OPTS));
    sc("ext");
    sc("ud");
    r.run(Tok::Product, "T3 reh CLI (b) control: product token, no proxy", &node, &base, 240, &no_env);
    installed("reh (b)");
    sc("ext");
    sc("ud");
    r.run(Tok::V2, "T3 reh CLI (a1) V2 + broker + HTTPS_PROXY env", &node, &base, 240, &penv);
    installed("reh (a1)");
    sc("ext");
    sc("ud");
    let mut with_flag = base.clone();
    with_flag.push(px_flag.as_str());
    r.run(Tok::V2, "T3 reh CLI (a2) V2 + --proxy-server flag, no env proxy", &node, &with_flag, 240, &no_env);
    installed("reh (a2)");

    // the VSCodium desktop CLI (Electron as node, what bin\codium.cmd does: ELECTRON_RUN_AS_NODE=1 VSCodium.exe cli.js)
    if codium.is_file() && cli_js.is_file() {
        let c_env: Vec<(&str, &str)> = vec![("ELECTRON_RUN_AS_NODE", "1"), ("VSCODE_DEV", ""), ("NODE_OPTIONS", NODE_OPTS)];
        let mut cbase: Vec<&str> = vec![cli_s.as_str()];
        cbase.extend_from_slice(&inst);
        let mut cp = r.proxy_env();
        cp.extend_from_slice(&c_env);
        sc("ext");
        sc("ud");
        r.run(Tok::Product, "T3 VSCodium CLI (b) control: product token, no proxy", &codium, &cbase, 240, &c_env);
        installed("codium (b)");
        sc("ext");
        sc("ud");
        r.run(Tok::V2, "T3 VSCodium CLI (a1) V2 + broker + HTTPS_PROXY env", &codium, &cbase, 240, &cp);
        installed("codium (a1)");
        sc("ext");
        sc("ud");
        let mut cf = cbase.clone();
        cf.push(px_flag.as_str());
        r.run(Tok::V2, "T3 VSCodium CLI (a2) V2 + --proxy-server flag, no env proxy", &codium, &cf, 240, &c_env);
        installed("codium (a2)");
    } else {
        println!("[S42] T3 the Electron CLI copy .tmp\\m008-accept\\app is missing: skipped");
    }
    println!("[S42] broker connects total {}", r.broker.ctx.connected.load(Ordering::SeqCst));
    r.finish();
}
