//! S41 spike (test only, no product change): what a ZERO-capability LPAC token (our product LPAC minus
//! internetClient, no privateNetworkClientServer, no lpacClipboard) can still do, and whether the clipboard
//! service's LPAC refusal is enforced on the server side. Probe exe: `spikes\s41\probe` (std + windows-sys).
//! Host tests are `#[ignore]` (real sessions, internet); run one with
//! `cargo test --lib host_s41_t1 -- --ignored --nocapture` after `cargo build` (bin) and building the probe.
//! Never calls a clipboard method, never requests IDataObject or clipboard data.

use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Networking::WinSock as ws;

use crate::appcontainer::{disable_lpac_for_tests, ensure_appcontainer_profile, no_internet_for_tests};
use crate::desktop::host_test_lock;
use crate::env_host_tests::{PS, TmpGuard, project_tmp};
use crate::s40_tests::{Broker, connect_external, one_line};
use crate::session::{Session, SessionOptions, teardown_problems};
use crate::tunnel::LocalAddrs;

/// Sandbox ACE mask of the S40 broker pipe (no FILE_CREATE_PIPE_INSTANCE).
const AC_MASK: u32 = 0x0012_0083;
/// Host user mask, also granted to the sandbox in the "wide" variant (stock libuv needs it).
const WIDE_MASK: u32 = 0x0012_019F;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tok {
    /// the shipped token: LPAC + registryRead + 12 lpac* + internetClient
    Product,
    /// zero-cap LPAC: product minus internetClient, nothing else
    Zero,
    /// non-LPAC AppContainer with the product capabilities (control)
    NonLpac,
    /// product LPAC + lpacClipboard (control for T1: does the capability change the server's answer?)
    ProductClip,
}

fn set_tok(t: Tok) {
    disable_lpac_for_tests(t == Tok::NonLpac);
    no_internet_for_tests(t == Tok::Zero);
    crate::appcontainer::extra_caps_for_tests(if t == Tok::ProductClip { &["lpacClipboard"] } else { &[] });
}

fn ic(args: &[&str]) -> (bool, String) {
    match std::process::Command::new(r"C:\Windows\System32\icacls.exe").args(args).output() {
        Ok(o) => (o.status.success(), one_line(&String::from_utf8_lossy(&o.stdout), 400)),
        Err(e) => (false, e.to_string()),
    }
}

struct Rig {
    s: Session,
    dist: PathBuf,
    probe: PathBuf,
    ac_sid: String,
    user_sid: String,
    scratch: PathBuf,
    grants: Vec<PathBuf>,
    _tmp: TmpGuard,
}

impl Rig {
    fn grant(&mut self, path: &Path, spec: &str) -> (bool, String) {
        let r = ic(&[&path.to_string_lossy(), "/grant", &format!("*{}:{spec}", self.ac_sid)]);
        if r.0 && !self.grants.iter().any(|g| g == path) {
            self.grants.push(path.to_path_buf());
        }
        r
    }

    fn ungrant_all(&mut self) {
        for g in self.grants.drain(..) {
            let _ = ic(&[&g.to_string_lossy(), "/remove:g", &format!("*{}", self.ac_sid)]);
        }
    }

    fn run(&self, tok: Tok, label: &str, exe: &Path, args: &[&str], secs: u64, env: &[(&str, &str)]) -> (u32, String) {
        let mut v = vec![exe.to_str().unwrap()];
        v.extend_from_slice(args);
        let cl = crate::join_win32_args(&v);
        set_tok(tok);
        let t = Instant::now();
        let r = self.s.run_command_with_env(exe, &cl, secs, env);
        set_tok(Tok::Product);
        let ms = t.elapsed().as_millis();
        let (c, o) = r.unwrap_or_else(|e| (u32::MAX, format!("ERROR {e}")));
        println!("[S41] {label} | exit {c:#x} | {ms} ms | {}", one_line(&o, 900));
        (c, o)
    }

    fn finish(mut self) {
        self.ungrant_all();
        let outcomes = self.s.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.ungrant_all();
    }
}

fn rig(git: bool, node: bool) -> Rig {
    use crate::download::{MINGIT_ASSET, NODE_ASSET, NODE_LICENSE_ASSET};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let probe_src = root.join("spikes").join("s41").join("probe").join("target").join("release").join("s41-probe.exe");
    let bin = root.join("target").join("debug").join("code-sbx.exe");
    assert!(probe_src.is_file(), "build spikes\\s41\\probe first");
    assert!(bin.is_file(), "build the bin first (cargo build)");
    let top = project_tmp("s41-run");
    let _ = std::fs::remove_dir_all(&top);
    let tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let (ac, _) = ensure_appcontainer_profile().unwrap();
    let ac_sid = ac.to_string_sid().unwrap();
    crate::acl::stamp_dist_acls(&dist, &ac).unwrap();
    let cache = root.join(".tmp").join("m005-cache");
    if git {
        let zip = root.join(".tmp").join("s24").join("dl").join(MINGIT_ASSET.filename);
        crate::setup::install_mingit_core(&dist, &zip).unwrap();
    }
    if node {
        crate::setup::install_node(&dist, &cache.join(NODE_ASSET.filename), &cache.join(NODE_LICENSE_ASSET.filename)).unwrap();
    }
    let tools = dist.join("tools").join("s41");
    std::fs::create_dir_all(&tools).unwrap();
    let probe = tools.join("s41-probe.exe");
    std::fs::copy(&probe_src, &probe).unwrap();
    let scratch = root.join(".tmp").join("s41");
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(scratch.join("rw")).unwrap();
    let who = std::process::Command::new(r"C:\Windows\System32\whoami.exe").args(["/user", "/fo", "csv", "/nh"]).output().unwrap();
    let user_sid = String::from_utf8_lossy(&who.stdout).trim().rsplit(',').next().unwrap().trim_matches('"').to_string();
    assert!(user_sid.starts_with("S-1-5-21-"));
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(bin);
    set_tok(Tok::Product);
    let s = Session::start(&opts).unwrap_or_else(|e| panic!("session start failed: {e}"));
    println!("[S41] session started (product token), drive {}", s.drive_root);
    let mut r = Rig { s, dist, probe, ac_sid, user_sid, scratch: scratch.clone(), grants: Vec::new(), _tmp: tmp };
    let g = r.grant(&scratch.join("rw"), "(OI)(CI)M");
    println!("[S41] grant rw dir (OI)(CI)M: {g:?}");
    r
}

// ---------------------------------------------------------------- AF_UNIX host side

mod uds {
    use super::ws;

    pub struct Sock(pub usize);
    impl Drop for Sock {
        fn drop(&mut self) {
            unsafe { ws::closesocket(self.0) };
        }
    }

    pub fn init() {
        static O: std::sync::Once = std::sync::Once::new();
        O.call_once(|| {
            let mut d: ws::WSADATA = unsafe { std::mem::zeroed() };
            unsafe { ws::WSAStartup(0x0202, &raw mut d) };
        });
    }

    fn addr(path: &str) -> [u8; 110] {
        let mut a = [0u8; 110];
        a[0] = 1;
        let p = path.as_bytes();
        let n = p.len().min(107);
        a[2..2 + n].copy_from_slice(&p[..n]);
        a
    }

    pub fn timeouts(s: &Sock, ms: u32) {
        for opt in [ws::SO_RCVTIMEO, ws::SO_SNDTIMEO] {
            unsafe { ws::setsockopt(s.0, ws::SOL_SOCKET, opt, (&raw const ms).cast(), 4) };
        }
    }

    /// Bound, listening, non-blocking AF_UNIX stream socket. Error = WSAGetLastError.
    pub fn listen(path: &str) -> Result<Sock, i32> {
        init();
        let s = unsafe { ws::socket(1, ws::SOCK_STREAM, 0) };
        if s == ws::INVALID_SOCKET {
            return Err(unsafe { ws::WSAGetLastError() });
        }
        let s = Sock(s);
        let a = addr(path);
        if unsafe { ws::bind(s.0, a.as_ptr().cast(), 110) } != 0 || unsafe { ws::listen(s.0, 8) } != 0 {
            return Err(unsafe { ws::WSAGetLastError() });
        }
        let mut one = 1u32;
        unsafe { ws::ioctlsocket(s.0, ws::FIONBIO, &raw mut one) };
        Ok(s)
    }

    pub fn accept_for(l: &Sock, dur: std::time::Duration) -> Option<Sock> {
        let end = std::time::Instant::now() + dur;
        while std::time::Instant::now() < end {
            let c = unsafe { ws::accept(l.0, std::ptr::null_mut(), std::ptr::null_mut()) };
            if c != ws::INVALID_SOCKET {
                let mut zero = 0u32;
                unsafe { ws::ioctlsocket(c, ws::FIONBIO, &raw mut zero) };
                let c = Sock(c);
                timeouts(&c, 5000);
                return Some(c);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        None
    }

    pub fn recv(s: &Sock, b: &mut [u8]) -> isize {
        unsafe { ws::recv(s.0, b.as_mut_ptr(), b.len() as i32, 0) as isize }
    }

    pub fn recv_exact(s: &Sock, n: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; n];
        let mut got = 0;
        while got < n {
            let k = recv(s, &mut out[got..]);
            if k <= 0 {
                return None;
            }
            got += k as usize;
        }
        Some(out)
    }

    pub fn send_all(s: &Sock, mut b: &[u8]) -> bool {
        while !b.is_empty() {
            let k = unsafe { ws::send(s.0, b.as_ptr(), b.len().min(1 << 20) as i32, 0) };
            if k <= 0 {
                return false;
            }
            b = &b[k as usize..];
        }
        true
    }
}

/// Serves the listener until `stop`: "PING" -> "PONG"; returns what happened.
fn ping_server(l: uds::Sock, stop: Arc<AtomicBool>) -> Vec<String> {
    let mut ev = Vec::new();
    while !stop.load(Ordering::SeqCst) {
        if let Some(c) = uds::accept_for(&l, Duration::from_millis(200)) {
            let mut b = [0u8; 16];
            let n = uds::recv(&c, &mut b);
            let got = String::from_utf8_lossy(&b[..n.max(0) as usize]).into_owned();
            let ok = n == 4 && &b[..4] == b"PING" && uds::send_all(&c, b"PONG");
            ev.push(format!("accepted, recv {n} {got:?}, PONG sent: {ok}"));
        }
    }
    ev
}

/// Minimal SOCKS5 (no auth, CONNECT only) over AF_UNIX that forwards to the S40 broker policy
/// (`connect_external`: DNS on the host, private/loopback/link-local/CGNAT refused).
struct Relay {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    log: Arc<Mutex<Vec<String>>>,
    connects: Arc<AtomicUsize>,
}

impl Relay {
    fn start(l: uds::Sock) -> Relay {
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(Mutex::new(Vec::new()));
        let connects = Arc::new(AtomicUsize::new(0));
        let (s2, l2, c2) = (stop.clone(), log.clone(), connects.clone());
        let thread = std::thread::spawn(move || {
            let local = Arc::new(LocalAddrs::system());
            while !s2.load(Ordering::SeqCst) {
                if let Some(c) = uds::accept_for(&l, Duration::from_millis(200)) {
                    let (l3, c3, lo) = (l2.clone(), c2.clone(), local.clone());
                    std::thread::spawn(move || socks_conn(c, &lo, &l3, &c3));
                }
            }
        });
        Relay { stop, thread: Some(thread), log, connects }
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn socks_conn(c: uds::Sock, local: &LocalAddrs, log: &Mutex<Vec<String>>, connects: &AtomicUsize) {
    let say = |s: String| log.lock().unwrap().push(s);
    uds::timeouts(&c, 120_000);
    let Some(h) = uds::recv_exact(&c, 2) else { return say("greeting: short".into()) };
    if h[0] != 5 || uds::recv_exact(&c, h[1] as usize).is_none() {
        return say("greeting: bad".into());
    }
    uds::send_all(&c, &[5, 0]);
    let Some(r) = uds::recv_exact(&c, 4) else { return say("request: short".into()) };
    if r[0] != 5 || r[1] != 1 {
        uds::send_all(&c, &[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
        return say(format!("request: cmd {} not supported", r[1]));
    }
    let host = match r[3] {
        1 => uds::recv_exact(&c, 4).map(|b| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])),
        3 => uds::recv_exact(&c, 1).and_then(|l| uds::recv_exact(&c, l[0] as usize)).map(|b| String::from_utf8_lossy(&b).into_owned()),
        4 => uds::recv_exact(&c, 16).map(|b| std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&b[..]).unwrap()).to_string()),
        _ => None,
    };
    let (Some(host), Some(p)) = (host, uds::recv_exact(&c, 2)) else { return say("request: bad".into()) };
    let port = u16::from_be_bytes([p[0], p[1]]);
    match connect_external(&host, port, local) {
        Ok(tcp) => {
            connects.fetch_add(1, Ordering::SeqCst);
            say(format!("{host}:{port} ALLOW (atyp {})", r[3]));
            uds::send_all(&c, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            let t2 = tcp.try_clone().unwrap();
            let c_raw = c.0;
            let up = std::thread::spawn(move || {
                let c2 = uds::Sock(c_raw);
                let mut t = t2;
                let mut b = vec![0u8; 16 * 1024];
                loop {
                    let n = uds::recv(&c2, &mut b);
                    if n <= 0 || std::io::Write::write_all(&mut t, &b[..n as usize]).is_err() {
                        break;
                    }
                }
                let _ = t.shutdown(std::net::Shutdown::Both);
                std::mem::forget(c2); // owned by the other thread
            });
            let mut t = tcp;
            let mut b = vec![0u8; 16 * 1024];
            loop {
                match std::io::Read::read(&mut t, &mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if !uds::send_all(&c, &b[..n]) {
                            break;
                        }
                    }
                }
            }
            let _ = t.shutdown(std::net::Shutdown::Both);
            let _ = up.join();
        }
        Err(e) => {
            say(format!("{host}:{port} REFUSE/ERR ({e})"));
            let rep = if e.starts_with("refused") { 2 } else { 5 };
            uds::send_all(&c, &[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
    }
}

// ---------------------------------------------------------------- helpers

/// The clipboard user service's COM ALPC port (`OLE<hex>`), read-only like R1: pid from Win32_Service, then
/// `spikes\r1\peek` (names ALPC handles of a same-user process). `S41_OLE` overrides.
fn discover_ole_endpoint() -> String {
    if let Ok(v) = std::env::var("S41_OLE") {
        return v;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let o = std::process::Command::new(PS)
        .args(["-NoProfile", "-Command", "(Get-CimInstance Win32_Service -Filter \"Name like 'cbdhsvc%'\").ProcessId"])
        .output()
        .unwrap();
    let pid = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let peek = root.join("spikes").join("r1").join("peek").join("target").join("release").join("r1-peek.exe");
    let o = std::process::Command::new(peek).arg(&pid).output().expect("r1-peek");
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    println!("[S41] cbdhsvc pid {pid}; peek: {}", one_line(&out, 300));
    let i = out.find(r"\RPC Control\OLE").expect("no OLE port found");
    let rest = &out[i + r"\RPC Control\".len()..];
    rest.split(|c: char| c.is_whitespace()).next().unwrap().to_string()
}

fn lan_gateway() -> String {
    if let Ok(v) = std::env::var("S41_GW") {
        return v;
    }
    let o = std::process::Command::new(r"C:\Windows\System32\ROUTE.EXE").args(["print", "-4"]).output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned();
    for l in s.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 5 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" {
            return f[2].to_string();
        }
    }
    panic!("no default gateway in the routing table");
}

fn fwd(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

// ---------------------------------------------------------------- T1

/// T1: is the clipboard service's LPAC refusal enforced server-side? Raw ncalrpc bind + a raw ORPC
/// IRemUnknown::RemQueryInterface (nil IPID, IID_IUnknown) from product LPAC, non-LPAC AC (control) and zero-cap.
#[test]
#[ignore = "host: S41 T1 ORPC probe against the clipboard service port (real session)"]
fn host_s41_t1_orpc() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let ep = discover_ole_endpoint();
    println!("[S41] T1 endpoint ncalrpc:[{ep}]");
    let r = rig(false, false);
    for (tok, name) in [(Tok::Product, "product LPAC"), (Tok::NonLpac, "non-LPAC AC (control)"), (Tok::Zero, "zero-cap LPAC"), (Tok::ProductClip, "product LPAC + lpacClipboard (control)")] {
        for v in ["1", "2"] {
            r.run(tok, &format!("T1 {name} rpc variant {v}"), &r.probe, &["rpc", &ep, v], 60, &[]);
        }
    }
    r.finish();
}

// ---------------------------------------------------------------- T2

#[test]
#[ignore = "host: S41 T2 AF_UNIX with zero network capabilities (real session, internet for the curl part)"]
fn host_s41_t2_af_unix() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let mut r = rig(true, false);
    let probe = r.probe.clone();
    let ux = r.scratch.join("ux");
    std::fs::create_dir_all(&ux).unwrap();
    let sock = ux.join("t.sock");
    let sock_s = sock.to_string_lossy().into_owned();
    let sid = r.ac_sid.clone();
    // (label, [(target: 'd' dir after bind, 'D' dir inheritable before bind, 'f' file after bind, spec)])
    let cfgs: Vec<(&str, Vec<(char, &str)>)> = vec![
        ("C0 no ACE for the AC", vec![]),
        ("C1 dir (RX)", vec![('d', "(RX)")]),
        ("C2 file (R)", vec![('f', "(R)")]),
        ("C3 file (W)", vec![('f', "(W)")]),
        ("C4 file (R,W)", vec![('f', "(R,W)")]),
        ("C5 dir (RX) + file (R,W)", vec![('d', "(RX)"), ('f', "(R,W)")]),
        ("C6 dir (OI)(CI)(M) set BEFORE bind (file inherits)", vec![('D', "(OI)(CI)(M)")]),
    ];
    let mut best: Option<(usize, Vec<(char, String)>)> = None;
    for (i, (label, acl)) in cfgs.iter().enumerate() {
        let _ = ic(&[&ux.to_string_lossy(), "/remove:g", &format!("*{sid}")]);
        let _ = std::fs::remove_file(&sock);
        for (t, spec) in acl {
            if *t == 'D' {
                println!("[S41] T2 {label}: {:?}", r.grant(&ux, spec));
            }
        }
        let l = match uds::listen(&sock_s) {
            Ok(l) => l,
            Err(e) => {
                println!("[S41] T2 {label}: HOST listen FAILED wsa {e}");
                continue;
            }
        };
        for (t, spec) in acl {
            match t {
                'd' => println!("[S41] T2 {label}: grant dir {spec}: {:?}", r.grant(&ux, spec)),
                'f' => println!("[S41] T2 {label}: grant file {spec}: {:?}", r.grant(&sock, spec)),
                _ => {}
            }
        }
        println!("[S41] T2 {label}: file ACL now: {}", ic(&[&sock_s]).1);
        let stop = Arc::new(AtomicBool::new(false));
        let (stop2, h) = (stop.clone(), std::thread::spawn({
            let stop = stop.clone();
            move || ping_server(l, stop)
        }));
        let (_, out) = r.run(Tok::Zero, &format!("T2 zero-cap unix-conn {label}"), &probe, &["unix-conn", &sock_s], 30, &[]);
        stop2.store(true, Ordering::SeqCst);
        let ev = h.join().unwrap();
        println!("[S41] T2 {label}: host server saw: {ev:?}");
        if best.is_none() && out.contains("PONG") {
            best = Some((i, acl.iter().map(|(t, s)| (*t, (*s).to_string())).collect()));
        }
    }
    println!("[S41] T2 minimal working config: {}", best.as_ref().map_or("none".to_string(), |b| cfgs[b.0].0.to_string()));

    // reverse: the zero-cap child binds its own AF_UNIX listener in a folder it can write to
    let rw = r.scratch.join("rw");
    let b = rw.join("b.sock");
    r.run(Tok::Zero, "T2 zero-cap unix-bind in writable folder", &probe, &["unix-bind", &b.to_string_lossy()], 30, &[]);
    // the drive root X:\ is the workspace folder (writable for the sandbox)
    r.run(Tok::Zero, "T2 zero-cap unix-bind in the workspace (X:\\)", &probe, &["unix-bind", &format!("{}b.sock", r.s.drive_root)], 30, &[]);
    // reverse into a folder it cannot write to (the dist root: RX only)
    let ro = r.dist.join("b.sock");
    r.run(Tok::Zero, "T2 zero-cap unix-bind in read-only folder (dist root)", &probe, &["unix-bind", &ro.to_string_lossy()], 30, &[]);
    // control: AF_INET loopback
    r.run(Tok::Zero, "T2 control zero-cap AF_INET 127.0.0.1:38417", &probe, &["inet", "127.0.0.1:38417"], 30, &[]);
    r.run(Tok::Product, "T2 control product LPAC AF_INET 127.0.0.1:38417 (nothing listens)", &probe, &["inet", "127.0.0.1:38417"], 30, &[]);

    // curl / git over SOCKS5 on AF_UNIX
    if let Some((bi, acl)) = best {
        // X:\ (the drive root of the session, cwd of the child) is dist\workspace
        let (ux_path, root_path) = (sock_s.clone(), r.dist.join("workspace").join("sx.sock").to_string_lossy().into_owned());
        let _ = std::fs::remove_file(&ux_path);
        let _ = std::fs::remove_file(&root_path);
        for (t, spec) in &acl {
            if *t == 'D' {
                let _ = r.grant(&ux, spec);
            }
        }
        let l1 = uds::listen(&ux_path).expect("relay listen (ux)");
        let l2 = uds::listen(&root_path).expect("relay listen (dist root)");
        for (t, spec) in &acl {
            match t {
                'd' => {
                    let _ = r.grant(&ux, spec);
                }
                'f' => {
                    let _ = r.grant(Path::new(&ux_path), spec);
                    let _ = r.grant(Path::new(&root_path), spec);
                }
                _ => {}
            }
        }
        println!("[S41] T2 relay sockets from config {}; X:\\sx.sock ACL: {}", cfgs[bi].0, ic(&[&root_path]).1);
        let (mut rel1, mut rel2) = (Relay::start(l1), Relay::start(l2));
        let curl = Path::new(r"C:\Windows\System32\curl.exe");
        let git = r.dist.join(r"tools\git\ucrt64\bin\git.exe");
        let git = if git.is_file() { git } else { r.dist.join(r"tools\git\cmd\git.exe") };
        r.run(Tok::Zero, "T2 curl --version", curl, &["--version"], 30, &[]);
        let ux_fwd = fwd(Path::new(&ux_path));
        let ux_pct = ux_fwd.replacen(':', "%3A", 1);
        let gw = lan_gateway();
        for (label, url) in [
            ("P1 socks5h://localhost/sx.sock (dist-root socket, cwd = drive root)", "socks5h://localhost/sx.sock".to_string()),
            ("P2 socks5h://localhost/<D:/full/path>", format!("socks5h://localhost/{ux_fwd}")),
            ("P3 socks5h://localhost/<D%3A/full/path>", format!("socks5h://localhost/{ux_pct}")),
            ("P4 socks5h://localhost//<D:/full/path>", format!("socks5h://localhost//{ux_fwd}")),
            ("P5 socks5h://localhost//./<D:/full/path> (DOS device prefix)", format!("socks5h://localhost//./{ux_fwd}")),
            ("P6 socks5h://localhost/<full path, backslashes>", format!("socks5h://localhost/{}", ux_path.replace('\\', "%5C"))),
        ] {
            r.run(Tok::Zero, &format!("T2 curl {label} https://example.com"), curl, &["-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "40", "--proxy", &url, "https://example.com"], 90, &[]);
        }
        r.run(Tok::Zero, "T2 curl P1 -> http://<LAN gateway>/ (must be refused)", curl, &["-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "20", "--proxy", "socks5h://localhost/sx.sock", &format!("http://{gw}/")], 60, &[]);
        r.run(Tok::Zero, "T2 curl P1 -> http://127.0.0.1:9/ (must be refused)", curl, &["-sS", "-o", "NUL", "-w", "%{http_code}", "--max-time", "20", "--proxy", "socks5h://localhost/sx.sock", "http://127.0.0.1:9/"], 60, &[]);
        r.run(Tok::Zero, "T2 MinGit git -c http.proxy=socks5h://localhost/sx.sock ls-remote https://github.com/git/git HEAD", &git, &["-c", "http.proxy=socks5h://localhost/sx.sock", "ls-remote", "https://github.com/git/git", "HEAD"], 120, &[("GIT_TERMINAL_PROMPT", "0")]);
        rel1.stop();
        rel2.stop();
        for (n, rel) in [("ux", &rel1), ("dist-root", &rel2)] {
            for l in rel.log.lock().unwrap().iter() {
                println!("[S41] T2 relay[{n}]: {l}");
            }
        }
        println!("[S41] T2 relay outbound connects: ux={} dist-root={}", rel1.connects.load(Ordering::SeqCst), rel2.connects.load(Ordering::SeqCst));
    } else {
        println!("[S41] T2 AF_UNIX connect never worked: curl/git SOCKS part skipped");
    }
    r.finish();
}

// ---------------------------------------------------------------- T3

#[test]
#[ignore = "host: S41 T3 DNS with zero network capabilities (real session)"]
fn host_s41_t3_dns() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let known = "example.com".to_string();
    let host_ips: Vec<String> = (known.as_str(), 443).to_socket_addrs().map(|v| v.map(|a| a.ip().to_string()).collect()).unwrap_or_default();
    println!("[S41] T3 host resolved example.com first: {host_ips:?}");
    let rand = format!("s41-{}.example.com", crate::ide_server::random_hex(6).unwrap());
    println!("[S41] T3 nonexistent name: {rand}");
    let r = rig(false, false);
    for (tok, name) in [(Tok::Zero, "zero-cap LPAC"), (Tok::Product, "product LPAC (control)")] {
        for n in [&known, &rand] {
            r.run(tok, &format!("T3 {name} dns {n}"), &r.probe, &["dns", n], 90, &[]);
        }
    }
    r.finish();
}

// ---------------------------------------------------------------- T4

#[test]
#[ignore = "host: S41 T4 ssh through a pipe helper with zero network capabilities (real session, internet)"]
fn host_s41_t4_ssh() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = rig(true, false);
    let pipe_name = format!("codesbx-s41-{}", crate::ide_server::random_hex(8).unwrap());
    let pipe_path = format!(r"\\.\pipe\{pipe_name}");
    let job = r.s.job.clone();
    let mut broker = Broker::start_with_mask(&pipe_name, &r.ac_sid, &r.user_sid, Box::new(move |pid| job.live_pids().map(|v| v.contains(&pid)).unwrap_or(false)), AC_MASK);
    let gw = lan_gateway();
    println!("[S41] T4 LAN gateway (routing table): {gw}");
    let helper = fwd(&r.probe);
    let kh = fwd(&r.scratch.join("rw").join("known_hosts"));
    let mut sshs = vec![("Win32-OpenSSH System32", PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh.exe"))];
    for p in [r"tools\git\usr\bin\ssh.exe", r"tools\git\mingw64\bin\ssh.exe", r"tools\git\ucrt64\bin\ssh.exe"] {
        if r.dist.join(p).is_file() {
            sshs.push(("MinGit", r.dist.join(p)));
        }
    }
    println!("[S41] T4 ssh binaries: {:?}", sshs.iter().map(|s| s.1.display().to_string()).collect::<Vec<_>>());
    // the helper alone (no ssh): transport zero-cap child -> pipe -> broker -> github:22 (banner expected), and the refusal
    let env = [("S41_PIPE", pipe_path.as_str())];
    r.run(Tok::Zero, "T4 helper alone -> github.com 22 (banner expected, stdin closed, 15 s cap)", &r.probe, &["pipehelper", "github.com", "22"], 15, &env);
    r.run(Tok::Zero, "T4 helper alone -> ssh.github.com 443 (banner expected; port 22 may be blocked by the network)", &r.probe, &["pipehelper", "ssh.github.com", "443"], 15, &env);
    r.run(Tok::Zero, "T4 helper alone -> LAN gateway 22 (refusal expected, exit 5)", &r.probe, &["pipehelper", &gw, "22"], 30, &env);
    // is ssh itself runnable under the other tokens? (S25b/S40: ssh -V exits 255 silently under the product token)
    for (name, exe) in &sshs {
        for (tok, tn) in [(Tok::Product, "product LPAC"), (Tok::NonLpac, "non-LPAC AC")] {
            r.run(tok, &format!("T4 control {name} ssh -V under {tn}"), exe, &["-V"], 30, &[]);
        }
    }
    let pc = format!("ProxyCommand={helper} pipehelper %h %p");
    let ukh = format!("UserKnownHostsFile={kh}");
    for (name, exe) in &sshs {
        r.run(Tok::Zero, &format!("T4 {name} ssh -V"), exe, &["-V"], 30, &[]);
        for (nul, tag) in [("NUL", "-F NUL"), ("/dev/null", "-F /dev/null")] {
            for (target, what) in [("git@github.com".to_string(), "github"), (format!("user@{gw}"), "LAN gateway (must be refused)")] {
                let (_, o) = r.run(
                    Tok::Zero,
                    &format!("T4 {name} {tag} -> {what}"),
                    exe,
                    &["-F", nul, "-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=accept-new", "-o", &ukh, "-o", &pc, "-T", &target],
                    120,
                    &[("S41_PIPE", pipe_path.as_str())],
                );
                if o.contains("Permission denied") || what.starts_with("LAN") {
                    break; // the other -F spelling is only needed when this one could not run
                }
            }
        }
    }
    for l in broker.ctx.log.lock().unwrap().iter() {
        println!("[S41] T4 broker: {l}");
    }
    println!("[S41] T4 broker outbound connects={} dropped={}", broker.ctx.connected.load(Ordering::SeqCst), broker.ctx.dropped.load(Ordering::SeqCst));
    broker.stop();
    r.finish();
}

// ---------------------------------------------------------------- T5

const SHIM_JS: &str = r#"'use strict';
// S41: redirect net.Socket.connect to the broker pipe (S40 frame protocol).
// S41_MODE=proxy (default): only the fake proxy 127.0.0.1:38417; the HTTP CONNECT text is turned into a frame.
// S41_MODE=direct: every TCP connect (host:port) becomes a frame, the app then talks to the target transparently.
const net = require('net');
const PIPE = process.env.S41_PIPE;
const MODE = process.env.S41_MODE || 'proxy';
const orig = net.Socket.prototype.connect;
const say = (s) => process.stderr.write('S41 shim: ' + s + '\n');
say('loaded, mode=' + MODE + ', pipe=' + PIPE);
net.Socket.prototype.connect = function (...args) {
  let a0 = args[0];
  let cb = args.find((x) => typeof x === 'function');
  let host, port;
  if (Array.isArray(a0)) { cb = a0[1] || cb; a0 = a0[0]; }
  if (a0 && typeof a0 === 'object') { host = a0.host; port = a0.port; }
  else if (typeof a0 === 'number') { port = a0; host = typeof args[1] === 'string' ? args[1] : 'localhost'; }
  if (MODE === 'direct' && host && port && !(a0 && a0.path)) {
    const sock = this;
    const ow = sock.write, op = sock.push;
    let answered = false;
    say('direct connect ' + host + ':' + port);
    sock.push = function (c) {
      if (!answered && c) {
        answered = true;
        say('broker answer ' + String.fromCharCode(c[0]));
        if (c[0] !== 0x4f) { sock.destroy(new Error('broker answer ' + c[0])); return false; }
        return c.length > 1 ? op.call(sock, c.slice(1)) : true;
      }
      return op.call(sock, c);
    };
    const r = orig.call(this, { path: PIPE }, cb);
    const hp = Buffer.from(host + ':' + port);
    const fr = Buffer.alloc(3 + hp.length);
    fr[0] = 0x43; fr.writeUInt16LE(hp.length, 1); hp.copy(fr, 3);
    ow.call(sock, fr);
    return r;
  }
  if ((host === '127.0.0.1' || host === 'localhost') && Number(port) === 38417) {
    say('proxy-mode connect intercepted');
    const sock = this;
    const ow = sock.write, op = sock.push;
    let head = Buffer.alloc(0), sent = false, answered = false;
    sock.write = function (chunk, enc, cb2) {
      if (sent) return ow.call(sock, chunk, enc, cb2);
      head = Buffer.concat([head, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, typeof enc === 'string' ? enc : 'utf8')]);
      const end = head.indexOf('\r\n\r\n');
      const done = typeof enc === 'function' ? enc : cb2;
      if (end < 0) { if (done) done(); return true; }
      const first = head.slice(0, head.indexOf('\r\n')).toString().split(' ');
      sent = true;
      const hp = Buffer.from(first[1]);
      const fr = Buffer.alloc(3 + hp.length);
      fr[0] = 0x43; fr.writeUInt16LE(hp.length, 1); hp.copy(fr, 3);
      say('request ' + first[0] + ' ' + first[1]);
      return ow.call(sock, fr, done);
    };
    sock.push = function (c) {
      if (!answered && c) {
        answered = true;
        const ans = c[0];
        say('broker answer ' + String.fromCharCode(ans));
        op.call(sock, Buffer.from(ans === 0x4f ? 'HTTP/1.1 200 Connection established\r\n\r\n' : 'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n'));
        if (c.length > 1) return op.call(sock, c.slice(1));
        return true;
      }
      return op.call(sock, c);
    };
    return orig.call(this, { path: PIPE }, cb);
  }
  return orig.apply(this, args);
};
"#;

/// No shim, no proxy env: a plain script that opens the broker pipe itself, sends the frame, then runs TLS + HTTPS over it.
const PIPE_TLS_JS: &str = r#"const net = require('net'), tls = require('tls'), https = require('https');
const log = (...a) => console.log('pipe-tls', ...a);
const done = () => process.exit(0);
setTimeout(() => { log('TIMEOUT'); done(); }, 25000);
const s = net.connect({ path: process.env.S41_PIPE });
s.on('error', (e) => { log('pipe error', e.code, e.message); done(); });
s.once('connect', () => {
  log('node', process.version, 'electron', process.versions.electron || '-', 'pipe connected');
  const hp = Buffer.from('example.com:443');
  const f = Buffer.alloc(3 + hp.length); f[0] = 0x43; f.writeUInt16LE(hp.length, 1); hp.copy(f, 3);
  s.write(f);
});
s.once('data', (d) => {
  log('broker answer', String.fromCharCode(d[0]));
  if (d[0] !== 0x4f) return done();
  const req = https.get({ host: 'example.com', path: '/', createConnection: () => tls.connect({ socket: s, servername: 'example.com' }) }, (res) => {
    log('HTTPS STATUS', res.statusCode); res.resume(); res.on('end', done);
  });
  req.on('error', (e) => { log('https error', e.code, e.message); done(); });
});
"#;

const FETCH_JS: &str = "console.log('node', process.version, 'electron', process.versions.electron || '-', 'NODE_OPTIONS=' + (process.env.NODE_OPTIONS || ''));\nfetch('https://example.com', {signal: AbortSignal.timeout(20000)}).then(async (r) => { const t = await r.text(); console.log('fetch STATUS', r.status, 'bytes', t.length); process.exit(0); }).catch((e) => { console.log('fetch ERR', e.name, e.message, e.cause && (e.cause.code || e.cause.message)); process.exit(0); });\n";

/// Electron fuse wire of an exe (read only): sentinel, version, length, one char per fuse ('1' on, '0' off, 'r' removed).
fn fuse_wire(exe: &Path) -> String {
    const S: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
    let b = std::fs::read(exe).unwrap();
    let mut from = 0;
    while let Some(p) = b[from..].iter().position(|&x| x == b'd') {
        let i = from + p;
        if b.len() > i + S.len() + 2 && &b[i..i + S.len()] == S {
            let (ver, n) = (b[i + S.len()], b[i + S.len() + 1] as usize);
            let fl = &b[i + S.len() + 2..i + S.len() + 2 + n];
            let names = ["RunAsNode", "EnableCookieEncryption", "EnableNodeOptionsEnvironmentVariable", "EnableNodeCliInspectArguments", "EnableEmbeddedAsarIntegrityValidation", "OnlyLoadAppFromAsar", "LoadBrowserProcessSpecificV8Snapshot", "GrantFileProtocolExtraPrivileges"];
            let v: Vec<String> = fl.iter().enumerate().map(|(k, c)| format!("{}={}", names.get(k).unwrap_or(&"?"), *c as char)).collect();
            return format!("fuse wire v{ver}: {}", v.join(", "));
        }
        from = i + 1;
    }
    "no fuse sentinel found".into()
}

#[test]
#[ignore = "host: S41 T5 VSCodium as node with zero network capabilities (real session, internet)"]
fn host_s41_t5_node() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let app = root.join(".tmp").join("m008-accept").join("app");
    let codium = app.join("VSCodium.exe");
    assert!(codium.is_file(), "the accept copy of VSCodium is missing");
    println!("[S41] T5 {}", fuse_wire(&codium));
    let mut r = rig(false, true);
    // node fails with EPERM lstat 'D:\' on a main script given by its D: path: scripts live in the workspace, used as X:\...
    let js = r.dist.join("workspace");
    std::fs::write(js.join("pipe-shim.js"), SHIM_JS).unwrap();
    std::fs::write(js.join("fetch.js"), FETCH_JS).unwrap();
    std::fs::write(js.join("pipe-tls.js"), PIPE_TLS_JS).unwrap();
    println!("[S41] T5 grant VSCodium app dir (OI)(CI)RX: {:?}", r.grant(&app, "(OI)(CI)RX"));
    let node = r.dist.join(r"tools\node\node.exe");
    let mut brokers = Vec::new();
    let mut pipes = Vec::new();
    for (tag, mask) in [("narrow", AC_MASK), ("wide", WIDE_MASK)] {
        let name = format!("codesbx-s41-{tag}-{}", crate::ide_server::random_hex(6).unwrap());
        let job = r.s.job.clone();
        brokers.push(Broker::start_with_mask(&name, &r.ac_sid, &r.user_sid, Box::new(move |pid| job.live_pids().map(|v| v.contains(&pid)).unwrap_or(false)), mask));
        pipes.push((tag, mask, format!(r"\\.\pipe\{name}")));
    }
    let shim = format!("{}pipe-shim.js", r.s.drive_root.replace('\\', "/"));
    let fetch = format!("{}fetch.js", r.s.drive_root);
    let nopt = format!("--require {shim}");
    let px = "http://127.0.0.1:38417";
    for (exe, name, env_node) in [(&codium, "VSCodium.exe (ELECTRON_RUN_AS_NODE=1)", true), (&node, "project node.exe (control)", false)] {
        // direct (no proxy, no shim): shows what zero-cap does on its own
        let mut e0: Vec<(&str, &str)> = vec![];
        if env_node {
            e0.push(("ELECTRON_RUN_AS_NODE", "1"));
        }
        r.run(Tok::Zero, &format!("T5 {name} direct, no shim"), exe, &[&fetch], 90, &e0);
        for (pi, mode) in [(0usize, "proxy"), (1, "proxy"), (1, "direct")] {
            let (tag, mask, pipe) = &pipes[pi];
            let mut e: Vec<(&str, &str)> = vec![("NODE_OPTIONS", nopt.as_str()), ("S41_MODE", mode), ("S41_PIPE", pipe.as_str())];
            if mode == "proxy" {
                e.extend_from_slice(&[("HTTPS_PROXY", px), ("HTTP_PROXY", px), ("https_proxy", px), ("http_proxy", px), ("NODE_USE_ENV_PROXY", "1")]);
            }
            if env_node {
                e.push(("ELECTRON_RUN_AS_NODE", "1"));
            }
            r.run(Tok::Zero, &format!("T5 {name} shim mode={mode}, pipe ACE mask {mask:#x} ({tag})"), exe, &[&fetch], 60, &e);
        }
        for pi in [0usize, 1] {
            let (tag, mask, pipe) = &pipes[pi];
            let mut e: Vec<(&str, &str)> = vec![("S41_PIPE", pipe.as_str())];
            if env_node {
                e.push(("ELECTRON_RUN_AS_NODE", "1"));
            }
            let tls_js = format!("{}pipe-tls.js", r.s.drive_root);
            r.run(Tok::Zero, &format!("T5 {name} own pipe + TLS + https.get (no shim, no proxy env), pipe ACE mask {mask:#x} ({tag})"), exe, &[&tls_js], 60, &e);
        }
    }
    for (i, b) in brokers.iter_mut().enumerate() {
        let lg = b.ctx.log.lock().unwrap();
        println!("[S41] T5 broker[{}]: {} log lines, connected={}, dropped={}", pipes[i].0, lg.len(), b.ctx.connected.load(Ordering::SeqCst), b.ctx.dropped.load(Ordering::SeqCst));
        for l in lg.iter().take(15) {
            println!("[S41] T5 broker[{}]: {l}", pipes[i].0);
        }
        drop(lg);
        b.stop();
    }
    r.finish();
}
