//! S40 spike (test only, no product change): a host-side network broker over a named pipe plus an in-sandbox
//! proxy (`spikes\s40\proxy`), measured in a real session whose token has no `internetClient` and carries
//! `privateNetworkClientServer` ("variant 2"). See plan\knowledge.md "Network, pipes, credentials", S40.
//! The broker copies `tunnel::connect_external` (private) and reuses `tunnel::filter_external`,
//! `tunnel::ip_not_public`, `tunnel::parse_authority`, `tunnel::LocalAddrs` and `netutil::pump_tcp_pipe`.

use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};

use crate::netutil::{Pipe, ReadRes, pump_tcp_pipe};
use crate::to_wide;
use crate::tunnel::{LocalAddrs, filter_external, parse_authority};

const IDLE: Duration = Duration::from_secs(60);
/// Sandbox mask (no FILE_CREATE_PIPE_INSTANCE) and host user mask (keeps 0x4), as the link-opener pipe (knowledge §1).
const AC_MASK: u32 = 0x0012_0083;
const USER_MASK: u32 = 0x0012_019F;
const REFUSED_PRIVATE: &str = "refused: private address";
const PROXY_PORT: u16 = 38417;

struct SecDesc(*mut std::ffi::c_void);
unsafe impl Send for SecDesc {}
unsafe impl Sync for SecDesc {}
impl Drop for SecDesc {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn make_sd(sddl: &str) -> SecDesc {
    let w = to_wide(sddl);
    let mut sd = null_mut();
    let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) };
    assert!(ok != 0, "SDDL error {}", unsafe { GetLastError() });
    SecDesc(sd)
}

fn make_instance(path: &[u16], first: bool, sd: &SecDesc) -> Result<Pipe, u32> {
    let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: 0 };
    let mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let h = unsafe {
        CreateNamedPipeW(path.as_ptr(), mode, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 255, 65536, 65536, 0, &sa)
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(unsafe { GetLastError() });
    }
    unsafe { Pipe::from_raw(h) }.map_err(|e| e.raw_os_error().unwrap_or(0) as u32)
}

fn client_pid(p: &Pipe) -> Option<u32> {
    let mut pid = 0u32;
    (unsafe { GetNamedPipeClientProcessId(p.raw(), &raw mut pid) } != 0).then_some(pid)
}

/// Copy of `tunnel::connect_external` (private there): resolve on the host, drop private/special/own addresses,
/// connect to what is left.
pub(crate) fn connect_external(host: &str, port: u16, local: &LocalAddrs) -> Result<TcpStream, String> {
    let h = host.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(host);
    let all: Vec<SocketAddr> = (h, port).to_socket_addrs().map_err(|e| format!("resolve: {e}"))?.collect();
    let any = !all.is_empty();
    let addrs = filter_external(all, &local.get());
    if addrs.is_empty() {
        return Err(if any { REFUSED_PRIVATE.into() } else { "no address".into() });
    }
    let mut last = "no address".to_string();
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(10)) {
            Ok(s) => return Ok(s),
            Err(e) => last = format!("connect: {e}"),
        }
    }
    Err(last)
}

pub(crate) struct Ctx {
    pub(crate) log: Mutex<Vec<String>>,
    /// outbound connections that really succeeded
    pub(crate) connected: AtomicUsize,
    /// pipe clients dropped because their PID is not in the job
    pub(crate) dropped: AtomicUsize,
    pid_ok: Box<dyn Fn(u32) -> bool + Send + Sync>,
    local: LocalAddrs,
    stop: AtomicBool,
    pending: Mutex<Option<Arc<Pipe>>>,
}

impl Ctx {
    fn log(&self, s: String) {
        self.log.lock().unwrap().push(s);
    }
}

fn read_exact(p: &Pipe, n: usize, within: Duration) -> Option<Vec<u8>> {
    let end = Instant::now() + within;
    let mut out = Vec::new();
    let mut tmp = [0u8; 512];
    while out.len() < n {
        let left = end.checked_duration_since(Instant::now())?;
        let want = (n - out.len()).min(tmp.len());
        match p.read(&mut tmp[..want], Some(left)) {
            ReadRes::Data(k) => out.extend_from_slice(&tmp[..k]),
            _ => return None,
        }
    }
    Some(out)
}

fn serve(pipe: Arc<Pipe>, ctx: &Ctx) {
    // the real gate: the client must be inside the session job
    let ok = client_pid(&pipe).is_some_and(|p| (ctx.pid_ok)(p));
    if !ok {
        ctx.dropped.fetch_add(1, Ordering::SeqCst);
        ctx.log("dropped: client not in the job".into());
        return;
    }
    let Some(h) = read_exact(&pipe, 3, Duration::from_secs(3)) else { return ctx.log("frame: no head".into()) };
    let (kind, len) = (h[0], u16::from_le_bytes([h[1], h[2]]) as usize);
    if !(kind == b'C' || kind == b'H') || len == 0 || len > 300 {
        return ctx.log("frame: bad head".into());
    }
    let Some(b) = read_exact(&pipe, len, Duration::from_secs(3)) else { return ctx.log("frame: short".into()) };
    let hp = String::from_utf8_lossy(&b).into_owned();
    let (host, port) = match parse_authority(&hp, None) {
        Ok(v) => v,
        Err(e) => {
            ctx.log(format!("{hp} REFUSE (authority: {e})"));
            let _ = pipe.write_all(b"R");
            pipe.flush();
            return;
        }
    };
    match connect_external(&host, port, &ctx.local) {
        Ok(tcp) => {
            ctx.connected.fetch_add(1, Ordering::SeqCst);
            ctx.log(format!("{host}:{port} ALLOW"));
            if pipe.write_all(b"O").is_err() {
                return;
            }
            let (why, up, down) = pump_tcp_pipe(&tcp, &pipe, Some(IDLE));
            ctx.log(format!("{host}:{port} closed ({why}) up={up} down={down}"));
        }
        Err(e) => {
            let refused = e == REFUSED_PRIVATE;
            ctx.log(format!("{host}:{port} {} ({e})", if refused { "REFUSE" } else { "ERROR" }));
            let _ = pipe.write_all(if refused { b"R" } else { b"E" });
            pipe.flush();
        }
    }
}

pub(crate) struct Broker {
    pub(crate) ctx: Arc<Ctx>,
    thread: Option<JoinHandle<()>>,
}

impl Broker {
    fn start(name: &str, ac_sid: &str, user_sid: &str, pid_ok: Box<dyn Fn(u32) -> bool + Send + Sync>) -> Broker {
        Self::start_with_mask(name, ac_sid, user_sid, pid_ok, AC_MASK)
    }

    /// S41: the sandbox ACE mask is a parameter (stock libuv needs more than `AC_MASK` to open the pipe).
    pub(crate) fn start_with_mask(name: &str, ac_sid: &str, user_sid: &str, pid_ok: Box<dyn Fn(u32) -> bool + Send + Sync>, ac_mask: u32) -> Broker {
        let ctx = Arc::new(Ctx {
            log: Mutex::new(Vec::new()),
            connected: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
            pid_ok,
            local: LocalAddrs::system(),
            stop: AtomicBool::new(false),
            pending: Mutex::new(None),
        });
        let sd = make_sd(&format!("D:P(A;;0x{ac_mask:X};;;{ac_sid})(A;;0x{USER_MASK:X};;;{user_sid})"));
        let path = to_wide(&format!(r"\\.\pipe\{name}"));
        // the first instance exists before the thread starts (the client can connect at once)
        let mut first = Some(make_instance(&path, true, &sd).expect("first pipe instance"));
        let c2 = ctx.clone();
        let thread = std::thread::spawn(move || {
            loop {
                let inst = match first.take() {
                    Some(p) => p,
                    None => match make_instance(&path, false, &sd) {
                        Ok(p) => p,
                        Err(e) => return c2.log(format!("create instance error {e}")),
                    },
                };
                let inst = Arc::new(inst);
                *c2.pending.lock().unwrap() = Some(inst.clone());
                if c2.stop.load(Ordering::SeqCst) || !inst.connect_cancellable(Duration::from_millis(500)) {
                    return;
                }
                *c2.pending.lock().unwrap() = None;
                let c3 = c2.clone();
                std::thread::spawn(move || serve(inst, &c3));
            }
        });
        Broker { ctx, thread: Some(thread) }
    }

    pub(crate) fn stop(&mut self) {
        self.ctx.stop.store(true, Ordering::SeqCst);
        if let Some(p) = self.ctx.pending.lock().unwrap().as_ref() {
            p.cancel();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub(crate) fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (p, q) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy_tree(&p, &q);
        } else {
            std::fs::copy(&p, &q).unwrap();
        }
    }
}

pub(crate) fn one_line(o: &str, max: usize) -> String {
    let s = o.replace("\r\n", " / ").replace('\n', " / ");
    let s = s.trim().to_string();
    if s.chars().count() > max { format!("{}...", s.chars().take(max).collect::<String>()) } else { s }
}

const DIRECT_PS1: &str = r#"param($gw)
function T($h,$p){ $sw=[Diagnostics.Stopwatch]::StartNew(); $c=New-Object Net.Sockets.TcpClient
  try { $c.Connect($h,$p); "CONNECTED ${h}:$p in $($sw.ElapsedMilliseconds) ms" }
  catch { $e=$_.Exception; while($e.InnerException){$e=$e.InnerException}; $code=''; if($e -is [Net.Sockets.SocketException]){$code=$e.NativeErrorCode}; "FAIL ${h}:$p code=$code $($e.Message) in $($sw.ElapsedMilliseconds) ms" }
  finally { $c.Close() } }
T $gw 80
T '1.1.1.1' 443
try { 'getaddrinfo(.NET) example.com -> ' + (([Net.Dns]::GetHostAddresses('example.com') | % { $_.ToString() }) -join ',') } catch { $e=$_.Exception; while($e.InnerException){$e=$e.InnerException}; 'DNS FAIL ' + $e.Message }
"#;

const DNS_PY: &str = "import socket\ntry:\n    print('getaddrinfo(python) example.com ->', sorted({a[4][0] for a in socket.getaddrinfo('example.com', 443, proto=socket.IPPROTO_TCP)}))\nexcept Exception as e:\n    print('DNS FAIL', repr(e))\n";

const REFUSE_PS1: &str = r#"param($port,$targets)
foreach ($t in ($targets -split ',')) {
  $line=''
  try {
    $c=New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1',[int]$port); $s=$c.GetStream(); $s.ReadTimeout=40000
    $b=[Text.Encoding]::ASCII.GetBytes("CONNECT $t HTTP/1.1`r`nHost: $t`r`n`r`n"); $s.Write($b,0,$b.Length)
    $buf=New-Object byte[] 512; $n=$s.Read($buf,0,512); $line=([Text.Encoding]::ASCII.GetString($buf,0,$n) -split "`r`n")[0]; $c.Close()
  } catch { $line='READ/CONNECT FAIL ' + $_.Exception.Message }
  "$t => $line"
}
"#;

const IWR_PS1: &str = r#"param($mode,$proxy)
$ProgressPreference='SilentlyContinue'
try {
  if ($mode -eq 'proxy') { $r = Invoke-WebRequest -UseBasicParsing -Uri https://example.com -Proxy $proxy -TimeoutSec 30 }
  else { $r = Invoke-WebRequest -UseBasicParsing -Uri https://example.com -TimeoutSec 30 }
  "IWR($mode) STATUS " + $r.StatusCode
} catch { $e=$_.Exception; while($e.InnerException){$e=$e.InnerException}; "IWR($mode) FAIL " + $e.GetType().Name + ': ' + $e.Message }
'DefaultWebProxy=' + ([Net.WebRequest]::DefaultWebProxy.GetProxy([Uri]'https://example.com').AbsoluteUri)
"#;

const URLLIB_PY: &str = "import urllib.request\ntry:\n    r = urllib.request.urlopen('https://example.com', timeout=30)\n    print('urllib STATUS', r.status)\nexcept Exception as e:\n    print('urllib FAIL', repr(e))\n";

const NODE_HTTPS_JS: &str = "const https=require('https');\nhttps.get('https://example.com',{timeout:30000},r=>{console.log('https STATUS',r.statusCode);r.resume();}).on('error',e=>console.log('https ERR',e.code,e.message)).on('timeout',function(){console.log('https TIMEOUT');this.destroy()});\n";

const NODE_FETCH_JS: &str = "console.log('node',process.version,'NODE_USE_ENV_PROXY='+process.env.NODE_USE_ENV_PROXY);\nfetch('https://example.com',{signal:AbortSignal.timeout(30000)}).then(r=>console.log('fetch STATUS',r.status)).catch(e=>console.log('fetch ERR',e.name,e.message,e.cause&&(e.cause.code||e.cause.message)));\n";

const NODE_HTTP_JS: &str = "const http=require('http');\nhttp.get('http://example.com/',{timeout:30000},r=>{console.log('http STATUS',r.statusCode);r.resume();}).on('error',e=>console.log('http ERR',e.code,e.message));\n";

fn timed_host(cmd: &mut std::process::Command, n: usize) -> Vec<(i32, u128)> {
    (0..n)
        .map(|_| {
            let t = Instant::now();
            let o = cmd.output().expect("host command");
            (o.status.code().unwrap_or(-1), t.elapsed().as_millis())
        })
        .collect()
}

/// S40: broker + in-sandbox proxy in a real session with the variant-2 token. Prints the measurement table.
/// Needs S40_GW (the LAN gateway) and `spikes\s40\proxy\target\release\s40-proxy.exe`, `.tmp\s40\npm`.
#[test]
#[ignore = "host: S40 broker measurement (internet, real session)"]
fn host_s40_broker_measure() {
    use crate::appcontainer::{ensure_appcontainer_profile, extra_caps_for_tests, no_internet_for_tests};
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::download::{MINGIT_ASSET, NODE_ASSET, NODE_LICENSE_ASSET, PYTHON_ASSET};
    use crate::env_host_tests::{PS, TmpGuard, project_tmp};
    use crate::session::{BackgroundProcess, Session, SessionOptions, teardown_problems};

    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let gw = std::env::var("S40_GW").expect("S40_GW");
    let cache = root.join(".tmp").join("m005-cache");
    let py_tar = cache.join(PYTHON_ASSET.filename);
    let git_zip = root.join(".tmp").join("s24").join("dl").join(MINGIT_ASSET.filename);
    let proxy_src = root.join("spikes").join("s40").join("proxy").join("target").join("release").join("s40-proxy.exe");
    let npm_src = root.join(".tmp").join("s40").join("npm");
    let claude_src = root.join(".tmp").join("s12").join("claude").join("extension").join("resources").join("native-binary").join("claude.exe");
    assert!(proxy_src.is_file() && npm_src.is_dir(), "build the proxy / extract npm first");
    let top = project_tmp("s40-run");
    let _ = std::fs::remove_dir_all(&top);
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let bin = root.join("target").join("debug").join("code-sbx.exe");
    assert!(bin.is_file(), "build the bin first (cargo build)");

    let (ac, _) = ensure_appcontainer_profile().unwrap();
    crate::acl::stamp_dist_acls(&dist, &ac).unwrap();
    crate::setup::install_python(&dist, &py_tar).unwrap();
    crate::setup::install_mingit_core(&dist, &git_zip).unwrap();
    crate::setup::install_node(&dist, &cache.join(NODE_ASSET.filename), &cache.join(NODE_LICENSE_ASSET.filename)).unwrap();

    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    // variant 2: LPAC + product capabilities MINUS internetClient PLUS privateNetworkClientServer
    no_internet_for_tests(true);
    extra_caps_for_tests(&["wk:PrivateNetworkClientServer"]);
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(bin);
    let started = Session::start(&opts);
    let mut s = match started {
        Ok(s) => s,
        Err(e) => {
            no_internet_for_tests(false);
            extra_caps_for_tests(&[]);
            panic!("session start with variant 2 failed: {e}");
        }
    };
    println!("[S40] session started with variant 2 token");

    // user SID (only the SID, never printed)
    let who = std::process::Command::new(r"C:\Windows\System32\whoami.exe").args(["/user", "/fo", "csv", "/nh"]).output().unwrap();
    let user_sid = String::from_utf8_lossy(&who.stdout).trim().rsplit(',').next().unwrap().trim_matches('"').to_string();
    assert!(user_sid.starts_with("S-1-5-21-"));
    let ac_sid = s.ac_sid_string().unwrap();
    let pipe_name = format!("codesbx-s40-{}", crate::ide_server::random_hex(8).unwrap());
    let job = s.job.clone();
    let mut broker = Broker::start(&pipe_name, &ac_sid, &user_sid, Box::new(move |pid| job.live_pids().map(|v| v.contains(&pid)).unwrap_or(false)));

    // stage the proxy, npm and claude below tools\s40 (inherits the sandbox RX grant of the dist)
    let tools = dist.join("tools").join("s40");
    std::fs::create_dir_all(&tools).unwrap();
    let proxy_exe = tools.join("s40-proxy.exe");
    std::fs::copy(&proxy_src, &proxy_exe).unwrap();
    copy_tree(&npm_src, &dist.join("workspace").join("npm"));
    let have_claude = claude_src.is_file() && std::fs::copy(&claude_src, tools.join("claude.exe")).is_ok();
    let ws = dist.join("workspace");
    for (n, c) in [
        ("direct.ps1", DIRECT_PS1),
        ("dns.py", DNS_PY),
        ("refuse.ps1", REFUSE_PS1),
        ("iwr.ps1", IWR_PS1),
        ("s40_urllib.py", URLLIB_PY),
        ("n_https.js", NODE_HTTPS_JS),
        ("n_fetch.js", NODE_FETCH_JS),
        ("n_http.js", NODE_HTTP_JS),
    ] {
        std::fs::write(ws.join(n), c).unwrap();
    }
    let x = s.drive_root.clone();
    let pipe_path = format!(r"\\.\pipe\{pipe_name}");
    let drive_cwd = PathBuf::from(&x);
    let spawn_proxy = |s: &Session| -> BackgroundProcess {
        let cl = crate::join_win32_args(&[proxy_exe.to_str().unwrap(), &pipe_path, &PROXY_PORT.to_string()]);
        let bg = s.spawn_background(&proxy_exe, &cl, &drive_cwd, &[]).expect("spawn proxy");
        std::thread::sleep(Duration::from_millis(1500));
        println!("[S40] proxy output: {}", one_line(&bg.output_text(), 300));
        bg
    };
    let bg = std::cell::RefCell::new(spawn_proxy(&s));

    let px = format!("http://127.0.0.1:{PROXY_PORT}");
    let proxy_env: Vec<(&str, &str)> = vec![
        ("HTTPS_PROXY", &px),
        ("HTTP_PROXY", &px),
        ("https_proxy", &px),
        ("http_proxy", &px),
        ("NO_PROXY", "localhost,127.0.0.1"),
        ("no_proxy", "localhost,127.0.0.1"),
    ];
    let py = dist.join(r"tools\python\python.exe");
    let git = dist.join(r"tools\git\ucrt64\bin\git.exe");
    let node = dist.join(r"tools\node\node.exe");
    let ps = Path::new(PS);
    let curl = Path::new(r"C:\Windows\System32\curl.exe");
    let rows: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let run = |label: &str, exe: &Path, args: &[&str], secs: u64, env: &[(&str, &str)]| -> (u32, String, u128) {
        if bg.borrow().exit_code().is_some() {
            println!("[S40] proxy had exited; restarting");
            *bg.borrow_mut() = spawn_proxy(&s);
        }
        let mut v = vec![exe.to_str().unwrap()];
        v.extend_from_slice(args);
        let cl = crate::join_win32_args(&v);
        let t = Instant::now();
        let r = s.run_command_with_env(exe, &cl, secs, env);
        let ms = t.elapsed().as_millis();
        let (c, o) = r.unwrap_or_else(|e| (u32::MAX, format!("ERROR {e}")));
        let line = format!("[S40] {label}: exit {c:#x} {ms} ms: {}", one_line(&o, 700));
        println!("{line}");
        rows.lock().unwrap().push(line);
        (c, o, ms)
    };
    let psf = |label: &str, file: &str, extra: &[&str], env: &[(&str, &str)]| {
        let f = format!("{x}{file}");
        let mut a = vec!["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", f.as_str()];
        a.extend_from_slice(extra);
        run(label, ps, &a, 120, env)
    };
    let hdr = |t: &str| println!("[S40] ---- {t}");

    hdr("A. direct (no proxy), variant 2 token");
    psf("A1 direct connects + .NET DNS", "direct.ps1", &[&gw], &[]);
    run("A2 python getaddrinfo", &py, &[&format!("{x}dns.py")], 60, &[]);
    run("A3 curl direct", curl, &["-sS", "-I", "--max-time", "20", "https://example.com"], 60, &[]);

    hdr("B. through the proxy");
    run("B1 curl -I https://example.com", curl, &["-sS", "-I", "--max-time", "30", "https://example.com"], 90, &proxy_env);
    run("B1b curl -I http://example.com (plain, absolute form)", curl, &["-sS", "-I", "--max-time", "30", "http://example.com"], 90, &proxy_env);
    run("B2 git ls-remote https://github.com/git/git HEAD", &git, &["ls-remote", "https://github.com/git/git", "HEAD"], 120, &[proxy_env.as_slice(), &[("GIT_TERMINAL_PROMPT", "0")]].concat());
    let pipdl = format!("{x}s40-pipdl");
    run("B3 pip download six", &py, &["-m", "pip", "download", "six", "--no-deps", "--no-cache-dir", "-q", "-d", &pipdl], 180, &[proxy_env.as_slice(), &[("PIP_REQUIRE_VIRTUALENV", "0")]].concat());
    let npm_cli = format!("{x}npm\\bin\\npm-cli.js");
    let npm_env: Vec<(&str, String)> = vec![("npm_config_cache", format!("{x}s40-npmcache")), ("npm_config_userconfig", format!("{x}s40-npmrc")), ("npm_config_update_notifier", "false".into())];
    let mut e = proxy_env.clone();
    for (k, v) in &npm_env {
        e.push((*k, v.as_str()));
    }
    run("B4 npm view is-number version", &node, &[&npm_cli, "view", "is-number", "version"], 180, &e);
    run("B5 python urllib https://example.com", &py, &[&format!("{x}s40_urllib.py")], 60, &proxy_env);
    psf("B6 Invoke-WebRequest (env only)", "iwr.ps1", &["env", &px], &proxy_env);
    psf("B6b Invoke-WebRequest -Proxy", "iwr.ps1", &["proxy", &px], &proxy_env);
    run("B7 node https module", &node, &[&format!("{x}n_https.js")], 60, &proxy_env);
    run("B7b node https module, NODE_USE_ENV_PROXY=1", &node, &[&format!("{x}n_https.js")], 60, &[proxy_env.as_slice(), &[("NODE_USE_ENV_PROXY", "1")]].concat());
    run("B8 node fetch (no NODE_USE_ENV_PROXY)", &node, &[&format!("{x}n_fetch.js")], 60, &proxy_env);
    run("B8b node fetch, NODE_USE_ENV_PROXY=1", &node, &[&format!("{x}n_fetch.js")], 60, &[proxy_env.as_slice(), &[("NODE_USE_ENV_PROXY", "1")]].concat());
    run("B8c node http module (plain), NODE_USE_ENV_PROXY=1", &node, &[&format!("{x}n_http.js")], 60, &[proxy_env.as_slice(), &[("NODE_USE_ENV_PROXY", "1")]].concat());

    hdr("C. broker refusals (CONNECT through the in-sandbox proxy)");
    let host_l = TcpListener::bind("127.0.0.1:0").unwrap();
    host_l.set_nonblocking(true).unwrap();
    let hp = host_l.local_addr().unwrap().port();
    let connected_before = broker.ctx.connected.load(Ordering::SeqCst);
    let targets = format!("{gw}:80,10.0.0.1:443,192.168.1.1:443,127.0.0.1:{hp},localhost:{hp},[::1]:{hp},169.254.169.254:80,0.0.0.0:80,[::ffff:10.0.0.1]:443,100.64.0.1:443");
    psf("C1 refusals", "refuse.ps1", &[&PROXY_PORT.to_string(), &targets], &[]);
    let mut accepted = 0;
    while host_l.accept().is_ok() {
        accepted += 1;
    }
    let connected_after = broker.ctx.connected.load(Ordering::SeqCst);
    println!("[S40] C result: broker outbound connects during C = {}, connections that reached the host loopback listener = {accepted}", connected_after - connected_before);

    hdr("D. host-side same-user client (not in the job)");
    {
        let before = broker.ctx.connected.load(Ordering::SeqCst);
        let p = Pipe::open(&pipe_path);
        match p {
            Ok(p) => {
                let hp = b"example.com:443";
                let mut f = vec![b'C'];
                f.extend_from_slice(&(hp.len() as u16).to_le_bytes());
                f.extend_from_slice(hp);
                let w = p.write_all(&f);
                let mut a = [0u8; 1];
                let r = match p.read(&mut a, Some(Duration::from_secs(4))) {
                    ReadRes::Data(_) => format!("ANSWER {}", a[0] as char),
                    ReadRes::Timeout => "timeout (no answer)".into(),
                    ReadRes::Eof => "eof (dropped)".into(),
                };
                println!("[S40] D host client: write {w:?}, read: {r}; broker connects {} -> {}; dropped_by_pid_check={}", before, broker.ctx.connected.load(Ordering::SeqCst), broker.ctx.dropped.load(Ordering::SeqCst));
            }
            Err(e) => println!("[S40] D host client could not open the pipe: {e}"),
        }
    }

    hdr("E. ssh, claude");
    run("E1 ssh -V", Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe"), &["-V"], 30, &[]);
    if have_claude {
        let c = tools.join("claude.exe");
        run("E2 claude --version", &c, &["--version"], 60, &proxy_env);
    }

    hdr("F. performance (3 runs each; host direct vs sandbox through the broker)");
    let hh = top.join("hosthome");
    std::fs::create_dir_all(&hh).unwrap();
    let hh_s = hh.to_string_lossy().to_string();
    let ca = dist.join(r"tools\python\Lib\site-packages\pip\_vendor\certifi\cacert.pem");
    let mut hg = std::process::Command::new(&git);
    hg.args(["ls-remote", "https://github.com/git/git", "HEAD"]).env("HOME", &hh_s).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
    let host_git = timed_host(&mut hg, 3);
    println!("[S40] F host git ls-remote (exit, ms): {host_git:?}");
    let piph = top.join("pip-host");
    let mut hp_ = std::process::Command::new(&py);
    hp_.args(["-m", "pip", "download", "six", "--no-deps", "--no-cache-dir", "-q", "-d", piph.to_str().unwrap()])
        .env("SSL_CERT_FILE", &ca)
        .env("USERPROFILE", &hh_s)
        .env("APPDATA", &hh_s)
        .env("LOCALAPPDATA", &hh_s)
        .env("PIP_CONFIG_FILE", "NUL")
        .env("PIP_REQUIRE_VIRTUALENV", "0");
    let host_pip = timed_host(&mut hp_, 3);
    println!("[S40] F host pip download six (exit, ms): {host_pip:?}");
    let mut sg = Vec::new();
    let mut sp = Vec::new();
    for i in 0..3 {
        let genv = [proxy_env.as_slice(), &[("GIT_TERMINAL_PROMPT", "0")]].concat();
        let (c, _, ms) = run(&format!("F{i} sandbox+broker git ls-remote"), &git, &["ls-remote", "https://github.com/git/git", "HEAD"], 120, &genv);
        sg.push((c, ms));
        let (c, _, ms) = run(&format!("F{i} sandbox+broker pip download six"), &py, &["-m", "pip", "download", "six", "--no-deps", "--no-cache-dir", "-q", "-d", &format!("{x}s40-pipdl2")], 180, &[proxy_env.as_slice(), &[("PIP_REQUIRE_VIRTUALENV", "0")]].concat());
        sp.push((c, ms));
    }
    println!("[S40] F broker git ls-remote (exit, ms): {sg:?}");
    println!("[S40] F broker pip download six (exit, ms): {sp:?}");

    println!("[S40] ---- broker log (host:port and decision only)");
    for l in broker.ctx.log.lock().unwrap().iter() {
        println!("[S40] broker: {l}");
    }
    println!("[S40] proxy final output tail: {}", one_line(&bg.borrow().output_text(), 1500));

    broker.stop();
    no_internet_for_tests(false);
    extra_caps_for_tests(&[]);
    let outcomes = s.teardown();
    let compare = compare_snapshots(&before, &st.snapshot().unwrap());
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare.unwrap();
    assert_eq!(connected_after - connected_before, 0, "a refused target must never connect");
    assert_eq!(accepted, 0, "nothing may reach the host loopback listener");
}
