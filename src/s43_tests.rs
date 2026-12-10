//! S43 spike (test only, no product change): what can sandbox processes reach while the host is behind a VPN
//! (split tunnel: some private ranges routed through the VPN adapter)? Measurement only; no assertions on the
//! network. Targets come from the environment, never from source:
//!   `S43_TARGETS` = `role=ip;role=ip;...` (e.g. LAN gateway, VPN peer, VPN DNS servers). Each is probed on TCP
//!   53, 80, 443 only (2.5 s timeout, connect and close), plus the control 1.1.1.1:443. Output never prints an IP.
//! Test 1 `host_s43_matrix`: host (no sandbox) + product LPAC + V2 (LPAC + privateNetworkClientServer, no
//!   internetClient) + zero-cap LPAC, one `spikes\s43\prober` run each (no session).
//! Test 2 `host_s43_broker`: S40 broker + V2 token + in-sandbox proxy (S42 rig): curl through the proxy, CONNECT to
//!   each private target (must be refused), host-side DNS filter check, Claude Code variant (a).

use std::path::Path;

use crate::appcontainer::{RestrictedSpawnOptions, disable_lpac_for_tests, ensure_appcontainer_profile, extra_caps_for_tests, no_internet_for_tests, spawn_restricted_in_appcontainer};
use crate::desktop::host_test_lock;
use crate::s42_tests::{PROMPT, Tok, rig42, set_tok};
use crate::token::create_restricted_token;
use crate::tunnel::{LocalAddrs, filter_external};

fn targets() -> Vec<(String, String)> {
    std::env::var("S43_TARGETS")
        .expect("S43_TARGETS=role=ip;role=ip")
        .split(';')
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            let (r, ip) = s.split_once('=').expect("role=ip");
            (r.trim().to_string(), ip.trim().to_string())
        })
        .collect()
}

fn prober_src() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("spikes").join("s43").join("prober").join("target").join("release").join("s43-prober.exe")
}

/// The prober's spec arguments for the TCP matrix: every target on 53/80/443, the control, DNS of example.com.
fn matrix_specs(t: &[(String, String)]) -> Vec<String> {
    let mut v = Vec::new();
    for (role, ip) in t {
        for port in [53, 80, 443] {
            v.push(format!("tcp,{role},{ip},{port}"));
        }
    }
    v.push("tcp,control,1.1.1.1,443".to_string());
    v.push("dns,example.com".to_string());
    v
}

#[test]
#[ignore = "host: S43 token matrix under a VPN (needs S43_TARGETS)"]
fn host_s43_matrix() {
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, ResumeThread, TerminateProcess, WaitForSingleObject};
    let _g = crate::profile_test_lock();
    let (ac, _) = ensure_appcontainer_profile().expect("profile");
    let sid = ac.to_string_sid().unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = root.join(".tmp").join("s43-run");
    let _ = std::fs::remove_dir_all(&run);
    std::fs::create_dir_all(&run).unwrap();
    let exe = run.join("s43-prober.exe");
    std::fs::copy(prober_src(), &exe).unwrap();
    let ic = |args: &[&str]| {
        let o = std::process::Command::new(r"C:\Windows\System32\icacls.exe").args(args).output().unwrap();
        assert!(o.status.success(), "icacls {args:?}: {}", String::from_utf8_lossy(&o.stdout));
    };
    let dir = run.to_string_lossy().to_string();
    ic(&[&dir, "/grant", &format!("*{sid}:(OI)(CI)M")]);
    let specs = matrix_specs(&targets());

    // host baseline (no sandbox)
    let o = std::process::Command::new(&exe).arg("-").args(&specs).output().unwrap();
    println!("---- H host (no sandbox)\n{}", String::from_utf8_lossy(&o.stdout).trim());

    // (label, no_internet, extra caps)
    let variants: [(&str, bool, &[&str]); 3] = [("P product LPAC (internetClient)", false, &[]), ("V2 LPAC + privateNetworkClientServer, no internetClient", true, &["wk:PrivateNetworkClientServer"]), ("Z zero-cap LPAC", true, &[])];
    for (label, no_inet, caps) in variants {
        disable_lpac_for_tests(false);
        no_internet_for_tests(no_inet);
        extra_caps_for_tests(caps);
        let token = create_restricted_token(&ac).expect("restricted token");
        let out = run.join(format!("out-{}.txt", &label[..2].trim()));
        let _ = std::fs::remove_file(&out);
        let cmdline = format!("\"{}\" \"{}\" {}", exe.display(), out.display(), specs.join(" "));
        let opts = RestrictedSpawnOptions {
            exe_path: &exe,
            cmdline: &cmdline,
            cwd: Some(&run),
            job: None,
            stdio: None,
            inherit_handles: &[],
            pseudo_console: None,
            env_block: None,
            extra_flags: 0,
            no_window: true,
        };
        let spawned = spawn_restricted_in_appcontainer(&token, &ac, None, &opts);
        no_internet_for_tests(false);
        extra_caps_for_tests(&[]);
        let child = match spawned {
            Ok(c) => c,
            Err(e) => {
                println!("---- {label} SPAWN FAILED: {e}");
                continue;
            }
        };
        unsafe { ResumeThread(child.thread.as_raw()) };
        let waited = unsafe { WaitForSingleObject(child.process.as_raw(), 90_000) };
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(child.process.as_raw(), &raw mut code) };
        if waited != 0 {
            unsafe { TerminateProcess(child.process.as_raw(), 9) };
        }
        println!("---- {label} wait={waited} exit={code:#x}\n{}", std::fs::read_to_string(&out).unwrap_or_else(|e| format!("(no output: {e})")).trim());
    }
    ic(&[&dir, "/remove", &format!("*{sid}")]);
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
#[ignore = "host: S43 broker design under a VPN (real session, internet, needs S43_TARGETS; one Claude Code call)"]
fn host_s43_broker() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let t = targets();
    let r = rig42();

    // 1. host-side DNS: does the broker's resolution (through the VPN DNS) hand back private addresses?
    let local = LocalAddrs::system();
    for name in ["example.com", "api.anthropic.com", "github.com", "open-vsx.org", "raw.githubusercontent.com"] {
        use std::net::ToSocketAddrs;
        let all: Vec<_> = (name, 443u16).to_socket_addrs().map(|i| i.collect()).unwrap_or_default();
        let kept = filter_external(all.clone(), &local.get());
        println!("[S43] host DNS {name}: {} addresses, {} dropped by the broker filter (private/special/own)", all.len(), all.len() - kept.len());
    }
    // the private targets themselves must be dropped by the filter
    for (role, ip) in &t {
        let a: std::net::SocketAddr = format!("{ip}:443").parse().unwrap();
        println!("[S43] filter_external({role}) kept {}", filter_external(vec![a], &local.get()).len());
    }

    // 2. proxy + prober inside the sandbox (V2 token)
    r.ensure_proxy();
    let prober = r.dist.join("tools").join("s42").join("s43-prober.exe");
    std::fs::copy(prober_src(), &prober).unwrap();
    let curl = Path::new(r"C:\Windows\System32\curl.exe");
    let cl = crate::join_win32_args(&["C:\\Windows\\System32\\curl.exe", "-sS", "-m", "30", "-o", "NUL", "-w", "%{http_code}", "-x", &r.px, "https://example.com"]);
    set_tok(Tok::V2);
    let c = r.s.run_command_with_env(curl, &cl, 60, &[]);
    set_tok(Tok::Product);
    println!("[S43] curl https://example.com through the proxy (V2): {:?}", c.map(|(c, o)| (c, o.trim().to_string())));
    let mut specs: Vec<String> = t.iter().map(|(role, ip)| format!("px,127.0.0.1:{},{role},{ip}:443", 38417)).collect();
    specs.push("px,127.0.0.1:38417,control,example.com:443".to_string());
    let mut args: Vec<String> = vec!["-".into()];
    args.extend(specs);
    let mut v: Vec<&str> = vec![prober.to_str().unwrap()];
    v.extend(args.iter().map(String::as_str));
    let cl = crate::join_win32_args(&v);
    set_tok(Tok::V2);
    let pr = r.s.run_command_with_env(&prober, &cl, 120, &[]);
    set_tok(Tok::Product);
    println!("[S43] CONNECT through the proxy (V2):\n{}", pr.map(|(c, o)| format!("exit {c:#x}\n{}", o.trim())).unwrap_or_else(|e| format!("ERROR {e}")));
    {
        let log = r.broker.ctx.log.lock().unwrap();
        let ips: Vec<&str> = t.iter().map(|(_, ip)| ip.as_str()).collect();
        let count = |d: &str| log.iter().filter(|l| l.contains(&format!(" {d}"))).count();
        let private_allow = log.iter().filter(|l| l.contains(" ALLOW") && ips.iter().any(|ip| l.contains(ip))).count();
        println!("[S43] broker log: REFUSE {} ERROR {} ALLOW {} (ALLOW lines naming a private target: {private_allow})", count("REFUSE"), count("ERROR"), count("ALLOW"));
    }

    // 3. host_s42 test 1, variant (a) only
    let claude = r.claude_exe();
    r.run(Tok::V2, "S43 T1 (a) V2 token + broker + HTTPS_PROXY/HTTP_PROXY: claude -p", &claude, &["-p", PROMPT, "--max-turns", "1"], 120, &r.proxy_env());
    r.finish();
}
