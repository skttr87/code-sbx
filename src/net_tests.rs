//! Host tests of the network layer (M012 Step 1A): token per category, the Proxy-mode network (direct = 10013,
//! broker refusals, internet through the proxy), proxy restart, the launch self-check, a large download.
//!
//! All `#[ignore]`: real sessions on a throwaway dist under `.tmp\` (python from `.tmp\m005-cache`), real internet.
//! Build the bin first (`cargo build`, the session stages it as the proxy), then for one test:
//! `cargo test --lib host_net_a2 -- --ignored --nocapture`. LAN/VPN addresses are read at run time (`route print`,
//! `ipconfig /all`) and only printed as roles, never stored.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::acl::stamp_dist_acls;
use crate::appcontainer::ensure_appcontainer_profile;
use crate::desktop::{Snapshot, Station, compare_snapshots, host_test_lock};
use crate::download::PYTHON_ASSET;
use crate::env_host_tests::{PS, TmpGuard, project_tmp};
use crate::netbroker::Stats;
use crate::netmode::{NetMode, TestNet, net_for_tests};
use crate::session::{Session, SessionOptions, teardown_problems};

const PY_ENV: [(&str, &str); 3] = [("PIP_REQUIRE_VIRTUALENV", "0"), ("PIP_DISABLE_PIP_VERSION_CHECK", "1"), ("PIP_NO_CACHE_DIR", "1")];

struct Rig {
    s: Option<Session>,
    dist: PathBuf,
    st: Station,
    before: Snapshot,
    _tmp: TmpGuard,
}

impl Rig {
    fn start(name: &str, net: TestNet, python: bool) -> Rig {
        Self::start_observed(name, net, python, |_| None)
    }

    /// `observer` gets the dist folder and returns the broker observer (diagnose mode) or `None` (normal run).
    fn start_observed(name: &str, net: TestNet, python: bool, observer: impl FnOnce(&Path) -> Option<crate::netbroker::Observer>) -> Rig {
        Self::start_full(name, net, python, false, observer)
    }

    fn start_full(name: &str, net: TestNet, python: bool, git: bool, observer: impl FnOnce(&Path) -> Option<crate::netbroker::Observer>) -> Rig {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let top = project_tmp(name);
        let _ = std::fs::remove_dir_all(&top);
        let tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        let bin = root.join("target").join("debug").join("code-sbx.exe");
        assert!(bin.is_file(), "build the bin first (cargo build)");
        let (ac, _) = ensure_appcontainer_profile().unwrap();
        stamp_dist_acls(&dist, &ac).unwrap();
        if python {
            let py_tar = root.join(".tmp").join("m005-cache").join(PYTHON_ASSET.filename);
            crate::setup::install_python(&dist, &py_tar).expect("install python");
        }
        if git {
            let git_zip = root.join(".tmp").join("m005-cache").join(crate::download::MINGIT_ASSET.filename);
            crate::setup::install_mingit_core(&dist, &git_zip).expect("install git");
        }
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin);
        opts.net_observer = observer(&dist);
        net_for_tests(net);
        let s = Session::start(&opts);
        net_for_tests(TestNet::Off);
        Rig { s: Some(s.unwrap_or_else(|e| panic!("session start failed: {e}"))), dist, st, before, _tmp: tmp }
    }

    fn s(&self) -> &Session {
        self.s.as_ref().unwrap()
    }

    fn net(&self) -> crate::netguard::NetHandle {
        self.s().net.clone().expect("network layer")
    }

    fn py_exe(&self) -> PathBuf {
        self.dist.join(r"tools\python\python.exe")
    }

    fn drive(&self) -> String {
        self.s().drive_root.clone()
    }

    /// Run `exe args...` in the session (session env, product token of the session mode).
    fn run(&self, exe: &Path, args: &[&str], secs: u64, env: &[(&str, &str)]) -> (u32, String) {
        let mut v = vec![exe.to_str().unwrap()];
        v.extend_from_slice(args);
        self.s().run_command_with_env(exe, &crate::join_win32_args(&v), secs, env).unwrap_or_else(|e| (u32::MAX, format!("ERROR {e}")))
    }

    /// Write `script` into the workspace and run it with the bundled Python.
    fn py(&self, name: &str, script: &str, args: &[&str], secs: u64) -> (u32, String) {
        std::fs::write(self.dist.join("workspace").join(name), script).unwrap();
        let file = format!("{}{name}", self.drive());
        let mut a = vec![file.as_str()];
        a.extend_from_slice(args);
        self.run(&self.py_exe(), &a, secs, &PY_ENV)
    }

    fn finish(mut self) {
        let mut s = self.s.take().unwrap();
        let outcomes = s.teardown();
        drop(s);
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        compare_snapshots(&self.before, &self.st.snapshot().unwrap()).unwrap();
        assert_eq!(crate::netmode::current(), NetMode::Product, "the network mode is back to the product default");
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        net_for_tests(TestNet::Off);
        if let Some(mut s) = self.s.take() {
            let _ = s.teardown();
        }
    }
}

/// Capability SIDs of a running process's token.
fn capabilities_of(pid: u32) -> Vec<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_GROUPS, TOKEN_QUERY, TokenCapabilities};
    use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        assert!(!p.is_null(), "OpenProcess {pid}");
        let mut tok = std::ptr::null_mut();
        assert!(OpenProcessToken(p, TOKEN_QUERY, &raw mut tok) != 0, "OpenProcessToken");
        let mut need = 0u32;
        GetTokenInformation(tok, TokenCapabilities, std::ptr::null_mut(), 0, &raw mut need);
        let mut buf = vec![0u64; (need as usize).div_ceil(8).max(1)];
        assert!(GetTokenInformation(tok, TokenCapabilities, buf.as_mut_ptr().cast(), need, &raw mut need) != 0, "GetTokenInformation");
        let g = &*buf.as_ptr().cast::<TOKEN_GROUPS>();
        let mut out = Vec::new();
        for i in 0..g.GroupCount as usize {
            let mut w: *mut u16 = std::ptr::null_mut();
            assert!(ConvertSidToStringSidW((*g.Groups.as_ptr().add(i)).Sid, &raw mut w) != 0);
            let mut n = 0;
            while *w.add(n) != 0 {
                n += 1;
            }
            out.push(String::from_utf16_lossy(std::slice::from_raw_parts(w, n)));
            LocalFree(w.cast());
        }
        CloseHandle(tok);
        CloseHandle(p);
        out
    }
}

const INTERNET_CLIENT: &str = "S-1-15-3-1";
const PRIVATE_NETWORK_CLIENT_SERVER: &str = "S-1-15-3-3";

/// Private IPv4 addresses of this PC's network setup (own address, gateway, DNS servers, DHCP server ...), read at
/// run time from `route print -4` and `ipconfig /all` (read-only). Never stored; printed as a count only.
fn lan_addresses() -> Vec<String> {
    let run = |exe: &str, args: &[&str]| {
        std::process::Command::new(format!(r"C:\Windows\System32\{exe}")).args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
    };
    let text = format!("{}\n{}", run("route.exe", &["print", "-4"]), run("ipconfig.exe", &["/all"]));
    let mut out: Vec<String> = Vec::new();
    for tok in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        if let Ok(ip) = tok.parse::<std::net::Ipv4Addr>() {
            let o = ip.octets();
            let private = ip.is_private() || (o[0] == 100 && (64..=127).contains(&o[1]));
            let mask_like = o.iter().all(|b| matches!(*b, 0 | 128 | 192 | 224 | 240 | 248 | 252 | 254 | 255));
            // route print also lists network and broadcast addresses (x.x.x.0 / x.x.x.255): not hosts
            if private && !mask_like && o[3] != 0 && o[3] != 255 && !out.contains(&tok.to_string()) {
                out.push(tok.to_string());
            }
        }
    }
    out.truncate(10);
    out
}

// ------------------------------------------------------------------ acceptance 1: token per category

#[test]
#[ignore = "host: M012 acceptance 1, token per network category (real sessions)"]
fn host_net_a1_token_per_category() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let cats = crate::netmode::detect_categories();
    let want = match &cats {
        Ok(c) => crate::netmode::decide(Ok(c)),
        Err(e) => crate::netmode::decide(Err(e)),
    };
    println!("[A1] categories on this PC: {cats:?} -> {:?} ({})", want.0, want.1);
    for (label, t, expect) in [("detect", TestNet::Detect, want.0), ("force Proxy", TestNet::Force(NetMode::Proxy), NetMode::Proxy), ("force Product", TestNet::Force(NetMode::Product), NetMode::Product)] {
        let r = Rig::start("m012-net-a1", t, false);
        let net = r.net();
        assert_eq!(net.mode(), expect, "{label}");
        let ps = Path::new(PS);
        let bg = r.s().spawn_background(ps, "powershell.exe -NoProfile -Command Start-Sleep 30", Path::new(&r.drive()), &[]).expect("sleeper");
        let caps = capabilities_of(bg.pid);
        println!("[A1] {label}: mode {:?}, {} capabilities, internetClient {}, privateNetworkClientServer {}; token line: {}", net.mode(), caps.len(), caps.iter().any(|c| c == INTERNET_CLIENT), caps.iter().any(|c| c == PRIVATE_NETWORK_CLIENT_SERVER), crate::appcontainer::token_mode_line());
        assert_eq!(caps.len(), crate::appcontainer::SANDBOX_CAPABILITY_COUNT, "{caps:?}");
        match expect {
            NetMode::Proxy => {
                assert!(!caps.iter().any(|c| c == INTERNET_CLIENT), "Public: no internetClient");
                assert!(caps.iter().any(|c| c == PRIVATE_NETWORK_CLIENT_SERVER));
            }
            NetMode::Product => {
                assert!(caps.iter().any(|c| c == INTERNET_CLIENT), "Private/Domain: the product token");
                assert!(!caps.iter().any(|c| c == PRIVATE_NETWORK_CLIENT_SERVER));
            }
        }
        // both modes: the proxy runs, the variables are set, the launch check passed
        let names: Vec<_> = r.s().self_test.iter().map(|i| i.name.as_str()).collect();
        for n in ["net.env", "net.proxy_reachable", "net.private_refused", "net.broker_no_outbound", "net.direct_blocked"] {
            assert!(r.s().self_test.iter().any(|i| i.name == n && i.ok), "{n} in {names:?}");
        }
        assert_eq!(crate::netmode::current(), expect);
        bg.terminate_and_wait(5).unwrap();
        r.finish();
    }
}

// ------------------------------------------------------------------ acceptance 2: Public network behaviour

const NET_SCRIPT: &str = r#"
import os, socket, sys, threading, urllib.request

def direct(target):
    host, port = target.rsplit(':', 1)
    host = host.strip('[]')
    try:
        s = socket.create_connection((host, int(port)), timeout=4); s.close(); return 'OPEN'
    except OSError as e:
        return str(getattr(e, 'winerror', None) or e.errno or type(e).__name__)

def via_proxy(target):
    h, p = os.environ['HTTPS_PROXY'].split('//')[1].split(':')
    s = socket.create_connection((h, int(p)), timeout=10)
    s.sendall(('CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' % (target, target)).encode())
    s.settimeout(40)
    r = s.recv(200).decode('latin1').split('\r\n')[0]
    s.close()
    return r.split(' ')[1] if ' ' in r else r

mode = sys.argv[1]
targets = sys.argv[2:]
if mode == 'direct':
    for t in targets: print('DIRECT', t if t.startswith('1.') or t.startswith('8.') else 'private', direct(t))
elif mode == 'proxy':
    for t in targets: print('PROXY', t, via_proxy(t))
elif mode == 'internet':
    r = urllib.request.urlopen('https://example.com', timeout=30)
    print('INTERNET', r.status)
    r = urllib.request.urlopen('http://example.com/', timeout=30)
    print('INTERNET-HTTP', r.status)
elif mode == 'loopback':
    srv = socket.socket(); srv.bind(('127.0.0.1', 0)); srv.listen(1); port = srv.getsockname()[1]
    t = threading.Thread(target=lambda: srv.accept()[0].sendall(b'hi')); t.start()
    c = socket.create_connection(('127.0.0.1', port), timeout=5)
    print('LOOPBACK', c.recv(2).decode())
"#;

fn lines_of<'a>(out: &'a str, tag: &str) -> Vec<Vec<&'a str>> {
    out.lines().filter(|l| l.starts_with(tag)).map(|l| l.split_whitespace().collect()).collect()
}

#[test]
#[ignore = "host: M012 acceptance 2, Public network: direct = 10013, broker refusals, internet through the proxy (real session, internet)"]
fn host_net_a2_public_direct_blocked_and_broker_filters() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = Rig::start("m012-net-a2", TestNet::Force(NetMode::Proxy), true);
    let net = r.net();
    let stats = net.stats();
    let lan = lan_addresses();
    println!("[A2] {} private LAN/VPN addresses of this PC found at run time (not printed)", lan.len());
    assert!(!lan.is_empty(), "no private address found on this PC: the LAN rows cannot be tested");

    // direct connects: every non-loopback target is refused by Windows with 10013
    let mut direct: Vec<String> = vec!["1.1.1.1:443".into(), "8.8.8.8:443".into()];
    direct.extend(lan.iter().map(|a| format!("{a}:80")));
    let args: Vec<&str> = std::iter::once("direct").chain(direct.iter().map(String::as_str)).collect();
    let (c, o) = r.py("net.py", NET_SCRIPT, &args, 120);
    println!("[A2] direct (exit {c}):\n{o}");
    let rows = lines_of(&o, "DIRECT");
    assert_eq!(rows.len(), direct.len(), "{o}");
    // an address of THIS PC is local traffic (the stack answers itself: refused 10061 or not available 10049, and
    // the host's own listeners are not visible to the AppContainer); every other target must be 10013
    let own: Vec<String> = crate::tunnel::LocalAddrs::system().get().iter().map(|a| a.addr.to_string()).collect();
    for (t, r) in direct.iter().zip(&rows) {
        let ip = t.rsplit_once(':').unwrap().0;
        let code = if own.iter().any(|a| a == ip) { r[2] != "OPEN" && ["10013", "10061", "10049"].contains(&r[2]) } else { r[2] == "10013" };
        assert!(code, "direct connect result {} for {} target", r[2], if own.iter().any(|a| a == ip) { "an own" } else { "a remote" });
    }

    // same-sandbox loopback keeps working
    let (_, o) = r.py("net.py", NET_SCRIPT, &["loopback"], 60);
    println!("[A2] {}", o.trim());
    assert!(o.contains("LOOPBACK hi"), "{o}");

    // through the proxy: every private/special target is refused with 403 and the broker opens no outbound socket
    let mut private: Vec<String> = ["10.0.0.1:443", "127.0.0.1:8080", "localhost:8080", "[::1]:80", "169.254.169.254:80", "[fe80::1]:80", "[fd00::1]:80", "[fc00::1]:80", "[::ffff:10.0.0.1]:443", "[::ffff:127.0.0.1]:80", "100.64.0.1:443", "192.168.1.1:80", "172.16.0.1:80", "0.0.0.0:80", "224.0.0.1:80"].map(String::from).to_vec();
    private.extend(lan.iter().flat_map(|a| [format!("{a}:80"), format!("{a}:443"), format!("{a}:53")]));
    let args: Vec<&str> = std::iter::once("proxy").chain(private.iter().map(String::as_str)).collect();
    let (out0, ref0) = (Stats::get(&stats.outbound_attempts), Stats::get(&stats.refused));
    let (c, o) = r.py("net.py", NET_SCRIPT, &args, 300);
    println!("[A2] proxy private targets (exit {c}): {} rows", lines_of(&o, "PROXY").len());
    let rows = lines_of(&o, "PROXY");
    assert_eq!(rows.len(), private.len(), "{o}");
    assert!(rows.iter().all(|r| r[2] == "403"), "every private target must be refused with 403: {}", rows.iter().filter(|r| r[2] != "403").map(|r| format!("{} {}", if r[1].contains("10.0.0.1") || r[1].contains("::") || r[1].starts_with("169") { r[1] } else { "<lan>" }, r[2])).collect::<Vec<_>>().join("; "));
    assert_eq!(Stats::get(&stats.outbound_attempts), out0, "refused destinations must not open any outbound socket");
    assert_eq!(Stats::get(&stats.refused) - ref0, private.len() as u64);

    // internet through the proxy, https and http (host DNS)
    let (c, o) = r.py("net.py", NET_SCRIPT, &["internet"], 120);
    println!("[A2] internet via proxy (exit {c}): {}", o.trim().replace('\n', " | "));
    assert!(o.contains("INTERNET 200") && o.contains("INTERNET-HTTP 200"), "{o}");
    let (c, o) = r.run(Path::new(r"C:\Windows\System32\curl.exe"), &["-sS", "-o", "NUL", "-w", "%{http_code}", "https://example.com"], 60, &[]);
    println!("[A2] curl.exe via env proxy: exit {c} status {o}");
    assert!(c == 0 && o.trim() == "200", "{o}");
    // curl without the proxy goes nowhere (no direct path)
    let (c, _) = r.run(Path::new(r"C:\Windows\System32\curl.exe"), &["-sS", "-o", "NUL", "--noproxy", "*", "--max-time", "8", "https://example.com"], 30, &[]);
    assert_ne!(c, 0, "curl --noproxy must fail in Proxy mode");

    // a same-user HOST process that opens the pipe is dropped by the job-PID check (no answer, no connect)
    let (d0, o0) = (Stats::get(&stats.dropped), Stats::get(&stats.outbound_attempts));
    let p = crate::netutil::Pipe::open(net.pipe_path()).expect("the user can open the pipe");
    p.write_all(&crate::netbroker::proto::frame(b'C', "example.com:443").unwrap()).unwrap();
    let mut a = [0u8; 1];
    assert!(!matches!(p.read(&mut a, Some(Duration::from_secs(5))), crate::netutil::ReadRes::Data(_)));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(Stats::get(&stats.dropped), d0 + 1);
    assert_eq!(Stats::get(&stats.outbound_attempts), o0);
    r.finish();
}

// ------------------------------------------------------------------ acceptance 4: proxy restart

#[test]
#[ignore = "host: M012 acceptance 4, the proxy is killed mid-session and restarted, never a direct fallback (real session, internet)"]
fn host_net_a4_proxy_restart_never_direct() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = Rig::start("m012-net-a4", TestNet::Force(NetMode::Proxy), true);
    let net = r.net();
    let port = net.port();
    let mut last = net.proxy_pid().expect("proxy running");
    for i in 1..=3u32 {
        let t = Instant::now();
        assert_eq!(net.kill_proxy_for_tests(), Some(last), "killed exactly the proxy");
        let until = Instant::now() + Duration::from_secs(30);
        while !(net.restarts() == i && net.proxy_pid().is_some()) {
            assert!(Instant::now() < until, "the proxy was not restarted (restarts {})", net.restarts());
            std::thread::sleep(Duration::from_millis(50));
        }
        let now = net.proxy_pid().unwrap();
        println!("[A4] kill {i}: restarted in {:?}, pid {last} -> {now}, port {} -> {}", t.elapsed(), port, net.port());
        assert_ne!(now, last);
        assert_eq!(net.port(), port, "the session env keeps working: same port");
        last = now;
        assert!(r.s().job.live_pids().unwrap().contains(&now), "the new proxy is a job process");
        let (_, o) = r.py("net.py", NET_SCRIPT, &["internet"], 120);
        assert!(o.contains("INTERNET 200"), "after restart {i}: {o}");
    }
    // still no direct way out
    let (_, o) = r.py("net.py", NET_SCRIPT, &["direct", "1.1.1.1:443"], 60);
    assert!(o.contains("10013"), "{o}");
    // while the proxy is down a client gets an error, not a direct connection: stop the watchdog's effect by
    // pointing a client at a dead proxy port through the same env
    let (c, _) = r.run(Path::new(r"C:\Windows\System32\curl.exe"), &["-sS", "-o", "NUL", "--max-time", "8", "https://example.com"], 30, &[("HTTPS_PROXY", "http://127.0.0.1:9"), ("https_proxy", "http://127.0.0.1:9")]);
    assert_eq!(c, 7, "a dead proxy is a connection error, never a direct fallback");
    r.finish();
}

// ------------------------------------------------------------------ git / curl (schannel) revocation through the proxy

#[test]
#[ignore = "host: M012 git revocation fix, MinGit and curl.exe over https through the proxy (real session, internet)"]
fn host_net_git_curl_https_best_effort_revocation() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = Rig::start_full("m012-net-git", TestNet::Force(NetMode::Proxy), false, true, |_| None);
    let git = r.dist.join(r"tools\git\ucrt64\bin\git.exe");
    let curl = Path::new(r"C:\Windows\System32\curl.exe");
    // the seeded config and curlrc are what the sandbox reads
    let (c, o) = r.run(&git, &["config", "--get", "http.schannelCheckRevoke"], 60, &[]);
    assert!(c == 0 && o.trim() == "best-effort", "{c} {o}");
    // libcurl logs which revocation mode git really applied
    let (_, o) = r.run(&git, &["ls-remote", "https://github.com/git/git", "HEAD"], 120, &[("GIT_CURL_VERBOSE", "1")]);
    assert!(o.contains("ignore revocation offline errors"), "best-effort not applied: {o}");
    // popular host, and hosts this PC may never have contacted (revocation data not cached)
    for url in ["https://github.com/git/git", "https://git.sr.ht/~sircmpwn/scdoc", "https://codeberg.org/forgejo/forgejo", "https://gitlab.com/gitlab-org/gitlab-shell"] {
        let (c, o) = r.run(&git, &["ls-remote", url, "HEAD"], 120, &[]);
        println!("[GIT] ls-remote {url}: exit {c} {}", o.trim());
        assert!(c == 0 && o.contains("HEAD"), "{url}: {o}");
    }
    let dest = format!("{}clone-test", r.drive());
    let (c, o) = r.run(&git, &["clone", "--depth", "1", "https://github.com/octocat/Hello-World", &dest], 180, &[]);
    println!("[GIT] clone: exit {c} {}", o.trim());
    assert!(c == 0 && r.dist.join(r"workspace\clone-test\README").is_file(), "{o}");
    let _ = std::fs::remove_dir_all(r.dist.join(r"workspace\clone-test"));
    // a user's own setting still wins: strict checking fails offline-revocation again (or works if the answer is cached)
    let (c, o) = r.run(&git, &["-c", "http.schannelCheckRevoke=true", "ls-remote", "https://codeberg.org/forgejo/forgejo", "HEAD"], 120, &[]);
    println!("[GIT] strict override: exit {c} {}", o.trim());
    // curl.exe
    for url in ["https://example.com", "https://codeberg.org", "https://git.sr.ht"] {
        let (c, o) = r.run(curl, &["-sS", "-o", "NUL", "-w", "%{http_code}", url], 60, &[]);
        println!("[CURL] {url}: exit {c} {}", o.trim());
        assert!(c == 0 && o.trim().starts_with('2') || o.trim().starts_with('3'), "{url}: {o}");
    }
    // curl.exe (8.x, no revocation line in its log) finds the seeded .curlrc in the sandbox HOME: a marker line added
    // to the file shows up as the User-Agent, and `-q` (no config file) leaves it out
    let rc = crate::env_block::sandbox_curlrc_path(&r.dist);
    assert_eq!(std::fs::read_to_string(&rc).unwrap(), crate::env_block::SANDBOX_CURLRC);
    std::fs::write(&rc, format!("{}user-agent = \"curlrc-marker\"\n", crate::env_block::SANDBOX_CURLRC)).unwrap();
    let (c, o) = r.run(curl, &["-sv", "-o", "NUL", "https://git.sr.ht"], 60, &[]);
    println!("[CURL] verbose: exit {c}, marker read {}", o.contains("curlrc-marker"));
    assert!(c == 0 && o.contains("User-Agent: curlrc-marker"), "curl did not read the .curlrc: {o}");
    let (c, o) = r.run(curl, &["-q", "-sv", "-o", "NUL", "https://git.sr.ht"], 60, &[]);
    println!("[CURL] -q: exit {c}, marker read {}", o.contains("curlrc-marker"));
    assert!(!o.contains("curlrc-marker"), "{o}");
    r.finish();
}

/// OpenProcess / OpenThread of a pid from a sandbox process, with several access masks; prints `OPEN <what> <result>`.
const OPEN_SCRIPT: &str = r#"
import ctypes, sys
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenProcess.restype = ctypes.c_void_p
k.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
pid = int(sys.argv[1])
for name, mask in (("TERMINATE", 0x0001), ("QUERY_LIMITED", 0x1000), ("VM_WRITE", 0x0020), ("CREATE_THREAD", 0x0002), ("DUP_HANDLE", 0x0040), ("ALL", 0x1FFFFF)):
    h = k.OpenProcess(mask, 0, pid)
    print("OPEN", name, "OK" if h else ctypes.get_last_error(), flush=True)
"#;

#[test]
#[ignore = "host: M012 review fix, a sandbox process cannot open or terminate the proxy (real session)"]
fn host_net_proxy_cannot_be_opened_by_sandbox_processes() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = Rig::start("m012-net-shield", TestNet::Force(NetMode::Proxy), true);
    let net = r.net();
    let pid = net.proxy_pid().expect("proxy running").to_string();
    let (c, o) = r.py("open.py", OPEN_SCRIPT, &[&pid], 60);
    println!("[SHIELD] OpenProcess({pid}) from the sandbox (exit {c}):\n{o}");
    let rows = lines_of(&o, "OPEN");
    assert_eq!(rows.len(), 6, "{o}");
    for row in &rows {
        assert_eq!(row[2], "5", "OpenProcess {} must fail with access denied: {o}", row[1]);
    }
    // the host still stops it by handle, the watchdog brings it back and the new one is shielded too
    let first = net.proxy_pid().unwrap();
    assert_eq!(net.kill_proxy_for_tests(), Some(first));
    let until = Instant::now() + Duration::from_secs(30);
    while !(net.restarts() == 1 && net.proxy_pid().is_some()) {
        assert!(Instant::now() < until, "the proxy was not restarted");
        std::thread::sleep(Duration::from_millis(50));
    }
    let pid2 = net.proxy_pid().unwrap().to_string();
    let (_, o) = r.py("open.py", OPEN_SCRIPT, &[&pid2], 60);
    assert!(lines_of(&o, "OPEN").iter().all(|row| row[2] == "5"), "restarted proxy: {o}");
    let (_, o) = r.py("net.py", NET_SCRIPT, &["internet"], 120);
    assert!(o.contains("INTERNET 200"), "proxy works while shielded: {o}");
    r.finish();
}

// ------------------------------------------------------------------ acceptance 5: launch self-check, fail closed

#[test]
#[ignore = "host: M012 acceptance 5, launch self-check fails closed (real sessions)"]
fn host_net_a5_launch_self_check_fails_closed() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = root.join("target").join("debug").join("code-sbx.exe");
    assert!(bin.is_file(), "build the bin first (cargo build)");
    let start = |name: &str, setup: &dyn Fn()| {
        let top = project_tmp(name);
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        let (ac, _) = ensure_appcontainer_profile().unwrap();
        stamp_dist_acls(&dist, &ac).unwrap();
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin.clone());
        net_for_tests(TestNet::Force(NetMode::Proxy));
        setup();
        let (res, items) = Session::start_reporting(&opts);
        net_for_tests(TestNet::Off);
        crate::appcontainer::extra_caps_for_tests(&[]);
        crate::netguard::fail_start_for_tests(false);
        let err = res.err().expect("the launch must be refused");
        println!("[A5] {name}: refused: {err}");
        println!("[A5] {name}: items: {:?}", items.iter().map(|i| format!("{}={}", i.name, i.ok)).collect::<Vec<_>>());
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(crate::netmode::current(), NetMode::Product, "the mode is reset after a refused launch");
        (err, items)
    };
    // the broker cannot start
    let (err, items) = start("m012-net-a5a", &|| crate::netguard::fail_start_for_tests(true));
    assert!(err.contains("net.broker_start") && err.contains("network broker could not start"), "{err}");
    assert!(items.iter().any(|i| i.name == "net.broker_start" && !i.ok));
    // a token that is not closed (internetClientServer on top): direct access is open, the check refuses the launch
    let (err, items) = start("m012-net-a5b", &|| crate::appcontainer::extra_caps_for_tests(&["wk:InternetClientServer"]));
    assert!(err.contains("net.direct_blocked"), "{err}");
    assert!(items.iter().any(|i| i.name == "net.direct_blocked" && !i.ok));
    assert!(items.iter().any(|i| i.name == "net.private_refused" && i.ok), "the rest of the check still ran");
}

// ------------------------------------------------------------------ acceptance 6: large download

#[test]
#[ignore = "host: M012 acceptance 6, a pip wheel through the broker vs direct (real session, internet)"]
fn host_net_a6_download_through_the_broker_vs_direct() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = Rig::start("m012-net-a6", TestNet::Force(NetMode::Proxy), true);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let scratch = root.join(".tmp").join("m012-net-a6-host");
    let _ = std::fs::remove_dir_all(&scratch);
    let _g = TmpGuard(scratch.clone());
    for d in ["tmp", "appdata", "local", "dl"] {
        std::fs::create_dir_all(scratch.join(d)).unwrap();
    }
    // the host run: the same python, a clean environment inside the project, no pip cache
    let host_run = |n: usize| -> (Duration, u64) {
        let dl = scratch.join("dl").join(format!("host{n}"));
        std::fs::create_dir_all(&dl).unwrap();
        let t = Instant::now();
        let o = std::process::Command::new(r.py_exe())
            .args(["-m", "pip", "download", "--no-deps", "--only-binary=:all:", "--no-cache-dir", "-q", "-d"])
            .arg(&dl)
            .arg("cryptography")
            .env_clear()
            .env("SystemRoot", r"C:\Windows")
            .env("TEMP", scratch.join("tmp"))
            .env("TMP", scratch.join("tmp"))
            .env("APPDATA", scratch.join("appdata"))
            .env("LOCALAPPDATA", scratch.join("local"))
            .env("USERPROFILE", &scratch)
            .env("HOME", &scratch)
            .env("PIP_REQUIRE_VIRTUALENV", "0")
            .env("PIP_DISABLE_PIP_VERSION_CHECK", "1")
            .output()
            .expect("host pip");
        assert!(o.status.success(), "host pip: {}", String::from_utf8_lossy(&o.stderr));
        (t.elapsed(), dir_bytes(&dl))
    };
    let mut host = Vec::new();
    let mut sbx = Vec::new();
    for n in 0..3 {
        host.push(host_run(n));
        let dl = format!("{}dl{n}", r.drive());
        std::fs::create_dir_all(r.dist.join("workspace").join(format!("dl{n}"))).unwrap();
        let t = Instant::now();
        let (c, o) = r.run(&r.py_exe(), &["-m", "pip", "download", "--no-deps", "--only-binary=:all:", "--no-cache-dir", "-q", "-d", &dl, "cryptography"], 600, &PY_ENV);
        let el = t.elapsed();
        assert_eq!(c, 0, "sandbox pip: {o}");
        sbx.push((el, dir_bytes(&r.dist.join("workspace").join(format!("dl{n}")))));
    }
    println!("[A6] host direct   (s, bytes): {:?}", host.iter().map(|(d, b)| (d.as_secs_f32(), *b)).collect::<Vec<_>>());
    println!("[A6] sandbox+broker (s, bytes): {:?}", sbx.iter().map(|(d, b)| (d.as_secs_f32(), *b)).collect::<Vec<_>>());
    assert!(host[0].1 > 1_000_000, "a wheel of a few MB");
    assert!(sbx.iter().all(|(_, b)| *b == host[0].1), "the downloaded wheel has the same size");
    let avg = |v: &[(Duration, u64)]| v.iter().map(|(d, _)| d.as_secs_f64()).sum::<f64>() / v.len() as f64;
    println!("[A6] average: host {:.2} s, sandbox+broker {:.2} s", avg(&host), avg(&sbx));
    assert!(avg(&sbx) < avg(&host) * 3.0 + 10.0, "the broker path is not unreasonably slow");
    r.finish();
}

fn dir_bytes(d: &Path) -> u64 {
    std::fs::read_dir(d).map(|rd| rd.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum()).unwrap_or(0)
}

// ------------------------------------------------------------------ acceptance 9: logs only in diagnose mode

fn files_named(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => todo.push(p),
                Ok(t) if t.is_file() && e.file_name().to_string_lossy().contains(needle) => out.push(p),
                _ => {}
            }
        }
    }
    out
}

#[test]
#[ignore = "host: M012 acceptance 9, network logs only in diagnose mode (real sessions, internet)"]
fn host_net_a9_network_logs_only_in_diagnose_mode() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    // a normal session (no observer): requests through the proxy leave no broker log and no ide-net.log
    let r = Rig::start("m012-net-a9n", TestNet::Force(NetMode::Proxy), true);
    let (c, o) = r.py("net.py", NET_SCRIPT, &["proxy", "example.com:443", "10.0.0.1:443"], 120);
    println!("[A9] normal session (exit {c}): {}", o.trim().replace('\n', " | "));
    assert_eq!(lines_of(&o, "PROXY").iter().map(|r| r[2]).collect::<Vec<_>>(), ["200", "403"], "{o}");
    let data = r.dist.join("data");
    assert!(files_named(&data, "net-broker").is_empty() && files_named(&data, "ide-net").is_empty(), "no network log in a normal run");
    assert!(!data.join(crate::diagnose::DIAGNOSE_DIR).exists());
    r.finish();

    // a diagnose session: the broker log has an ALLOW and a REFUSE line (host:port, no address)
    let diag = std::cell::RefCell::new(None);
    let r = Rig::start_observed("m012-net-a9d", TestNet::Force(NetMode::Proxy), true, |dist| {
        let d = crate::diagnose::Diagnose::start(dist);
        let o = d.broker_observer();
        *diag.borrow_mut() = Some(d);
        Some(o)
    });
    let d = diag.borrow_mut().take().unwrap();
    let dir = d.open_folder().expect("diagnose folder");
    let (c, o) = r.py("net.py", NET_SCRIPT, &["proxy", "example.com:443", "10.0.0.1:443"], 120);
    println!("[A9] diagnose session (exit {c}): {}", o.trim().replace('\n', " | "));
    let text = std::fs::read_to_string(dir.join(crate::diagnose::BROKER_LOG)).unwrap();
    println!("[A9] {}:\n{text}", crate::diagnose::BROKER_LOG);
    assert!(text.lines().any(|l| l.contains(" ALLOW example.com:443")), "{text}");
    assert!(text.lines().any(|l| l.contains(" REFUSE 10.0.0.1:443 ")), "{text}");
    assert!(!text.contains("HTTP/1.1") && !text.contains("Host:"), "{text}");
    r.finish();
}

// ------------------------------------------------------------------ PowerShell

#[test]
#[ignore = "host: M012 PowerShell default proxy in a Proxy-mode session (real session, internet)"]
fn host_net_ps_default_proxy() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let r = Rig::start("m012-net-ps", TestNet::Force(NetMode::Proxy), false);
    // the session PowerShell has no per-user profile (measured): known folders are empty, only $PSHOME\profile.ps1
    let probe = "'PROFILE=[' + $PROFILE.CurrentUserAllHosts + '] DOCS=[' + [Environment]::GetFolderPath('MyDocuments') + ']'; \
        'PROXY=' + [System.Net.WebRequest]::DefaultWebProxy.GetProxy('https://example.com'); \
        'LOCAL=' + [System.Net.WebRequest]::DefaultWebProxy.GetProxy('http://127.0.0.1:8080'); \
        try { 'IWR=' + (Invoke-WebRequest https://example.com -UseBasicParsing -TimeoutSec 30).StatusCode } catch { 'IWR-FAIL ' + $_.Exception.Message }";
    // 1. without the prelude PowerShell ignores the proxy variables (and has no direct way out)
    let (c, o) = r.run(Path::new(PS), &["-NoLogo", "-Command", probe], 90, &[]);
    println!("[PS] plain powershell.exe (exit {c}):\n{o}");
    assert!(o.contains("IWR-FAIL"), "{o}");
    // 2. `code-sbx shell` starts it with the prelude (there with -NoExit, so the shell stays; here the script ends)
    let cmd = format!("{}{probe}", crate::netcheck::PS_PROXY_PRELUDE);
    let (c, o) = r.run(Path::new(PS), &["-NoLogo", "-Command", &cmd], 90, &[]);
    println!("[PS] with the prelude, `code-sbx shell` form (exit {c}):\n{o}");
    // 3. the sbx-shell `run` tool script (-EncodedCommand), as the agent's tool starts it
    let utf16: Vec<u8> = crate::mcp_shell::powershell_script(probe).encode_utf16().flat_map(u16::to_le_bytes).collect();
    let (c, o2) = r.run(Path::new(PS), &["-NoProfile", "-NonInteractive", "-EncodedCommand", &crate::mcp_shell::base64(&utf16)], 90, &[]);
    println!("[PS] sbx-shell run script (exit {c}):\n{o2}");
    for out in [&o, &o2] {
        assert!(out.contains("IWR=200"), "{out}");
        assert!(out.contains("PROXY=http://127.0.0.1:") && out.contains("LOCAL=http://127.0.0.1:8080/"), "{out}");
    }
    // 4. the seeded IDE-terminal profile (M012 Step 1C): `-NoLogo -NoExit -Command <seed::ps_terminal_command()>`, with the
    //    server's own shell-integration script named by CODESBX_PS_INTEGRATION. `; ...; exit` ends the script here.
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp").join("m009-accept").join("tools").join("reh").join("out")
        .join("vs").join("workbench").join("contrib").join("terminal").join("common").join("scripts").join("shellIntegration.ps1");
    std::fs::copy(&script, r.dist.join("workspace").join("si.ps1")).expect("copy the reh shellIntegration.ps1 (needs .tmp\\m009-accept)");
    let si = format!("{}si.ps1", r.drive());
    // (PowerShell 5.1's PSReadLine 2.0 has no -Chord: the script catches that, only the caught records stay in $Error)
    let probe2 = "'SI=' + [bool]($Global:__VSCodeState.OriginalPrompt); $e = @($Error | Where-Object { $_.ToString() -notmatch \"parameter name 'Chord'\" }); 'ERRORS=' + $e.Count; $e | ForEach-Object { 'ERR: ' + $_.ToString() }; \
        $p = ((prompt) -replace [char]27,'<ESC>' -replace [char]7,'<BEL>'); 'PROMPT=' + $p.Substring(0,[Math]::Min(40,$p.Length)); \
        'PROXY=' + [System.Net.WebRequest]::DefaultWebProxy.GetProxy('https://example.com'); \
        try { 'IWR=' + (Invoke-WebRequest https://example.com -UseBasicParsing -TimeoutSec 30).StatusCode } catch { 'IWR-FAIL ' + $_.Exception.Message }";
    let cmd = format!("{}; {probe2}; exit", crate::seed::ps_terminal_command());
    let (c, o3) = r.run(Path::new(PS), &["-NoLogo", "-NoExit", "-Command", &cmd], 90, &[(crate::seed::PS_INTEGRATION_ENV, &si)]);
    println!("[PS] seeded IDE-terminal command line (exit {c}):\n{o3}");
    assert!(o3.contains("IWR=200") && o3.contains("PROXY=http://127.0.0.1:"), "{o3}");
    assert!(o3.contains("SI=True") && o3.contains("ERRORS=0") && o3.contains("<ESC>]633;"), "{o3}");
    r.finish();
}
