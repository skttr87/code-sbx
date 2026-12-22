//! Measurement (no product change): llama.cpp INSIDE a real code-sbx session on this PC.
//!
//! `#[ignore]` host test. Needs the downloads in `.tmp\llamacpp-test\dl\` (see `MANIFEST.txt` there: llama.cpp
//! Windows CPU, CUDA 12.4 + cudart and Vulkan zips, and one tiny GGUF), a dist with workspace (default the perf copy
//! `.tmp\m014-perf\dist\code-sbx`, or `CODESBX_TEST_DIST`), a built `target\debug\code-sbx.exe` and no other running
//! code-sbx session. Never touches `.tmp\m009-accept`. The host only downloads/unzips/copies; every llama.cpp binary
//! runs inside the session. Run: `cargo test --lib host_llamacpp -- --ignored --nocapture`.
//! Output: `[LLT]` lines, full logs and `report.txt` under `.tmp\llamacpp-test\`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::desktop::host_test_lock;
use crate::netmode::{NetMode, TestNet, net_for_tests};
use crate::session::{Session, SessionOptions, teardown_problems};

const MODEL: &str = "SmolLM2-135M-Instruct-Q8_0.gguf";
const HF_REPO: &str = "bartowski/SmolLM2-135M-Instruct-GGUF";
const PORT: u16 = 8080;

fn dist() -> PathBuf {
    std::env::var_os("CODESBX_TEST_DIST")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp").join("m014-perf").join("dist").join("code-sbx"))
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp").join("llamacpp-test")
}

struct Report {
    lines: Vec<String>,
}

impl Report {
    fn say(&mut self, s: impl AsRef<str>) {
        for l in s.as_ref().lines() {
            println!("[LLT] {l}");
            self.lines.push(l.to_string());
        }
    }
}

/// Unzip (system tar) when `bin-<name>` has no `marker` file yet; host side only, nothing is run.
fn ensure_extracted(name: &str, zips: &[&str], marker: &str) -> PathBuf {
    let out = root().join(format!("bin-{name}"));
    if !out.join(marker).is_file() {
        std::fs::create_dir_all(&out).unwrap();
        for z in zips {
            let zip = root().join("dl").join(z);
            assert!(zip.is_file(), "missing download {}", zip.display());
            let st = std::process::Command::new(r"C:\Windows\System32\tar.exe").arg("-xf").arg(&zip).arg("-C").arg(&out).status().unwrap();
            assert!(st.success(), "unzip {z}");
        }
    }
    assert!(out.join(marker).is_file(), "{marker} not in {}", out.display());
    out
}

/// Copy (not move) a folder into the workspace; a file with the same size is kept.
fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for e in std::fs::read_dir(src).unwrap().flatten() {
        let (from, to) = (e.path(), dst.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy_tree(&from, &to);
        } else if std::fs::metadata(&to).map(|m| m.len()).ok() != std::fs::metadata(&from).map(|m| m.len()).ok() {
            std::fs::copy(&from, &to).unwrap_or_else(|er| panic!("copy {}: {er}", from.display()));
        }
    }
}

fn keep(out: &str, keys: &[&str], max: usize) -> String {
    let v: Vec<String> = out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && keys.iter().any(|k| l.to_lowercase().contains(&k.to_lowercase())))
        .map(|l| if l.len() > 220 { format!("{}...", &l[..220]) } else { l.to_string() })
        .take(max)
        .collect();
    v.iter().map(|l| format!("      | {l}")).collect::<Vec<_>>().join("\n")
}

struct Rig<'a> {
    s: &'a Session,
    rep: Report,
    logs: PathBuf,
    n: u32,
}

impl Rig<'_> {
    /// Run `exe args` in the session, log everything to a file, print the key lines.
    fn run(&mut self, label: &str, exe: &Path, args: &[&str], secs: u64, env: &[(&str, &str)], keys: &[&str]) -> (u32, String) {
        let mut v = vec![exe.to_str().unwrap()];
        v.extend_from_slice(args);
        let cl = crate::join_win32_args(&v);
        let t = Instant::now();
        let (code, out) = match self.s.run_command_with_env(exe, &cl, secs, env) {
            Ok(r) => r,
            Err(e) => (u32::MAX, format!("ERROR {e}")),
        };
        self.n += 1;
        let log = self.logs.join(format!("{:02}-{}.txt", self.n, label.replace([' ', '/', '\\', ':'], "_")));
        let _ = std::fs::write(&log, format!("{cl}\nexit {code:#x}\n{out}"));
        let shown = args.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ");
        self.rep.say(format!(
            "{label}: {} {shown}\n   exit {code:#x} ({code}) in {:.1}s, {} output lines, log {}\n{}",
            exe.file_name().unwrap().to_string_lossy(),
            t.elapsed().as_secs_f64(),
            out.lines().count(),
            log.file_name().unwrap().to_string_lossy(),
            keep(&out, keys, 14)
        ));
        (code, out)
    }

    fn mem(&mut self, when: &str) {
        match self.s.job.usage() {
            Ok(u) => self.rep.say(format!("memory {when}: job peak commit {} MiB, current commit {:?} MiB", u.peak_memory >> 20, u.commit.map(|c| c >> 20))),
            Err(e) => self.rep.say(format!("memory {when}: usage unavailable: {e}")),
        }
    }
}

const GEN_KEYS: [&str; 14] = ["version", "load_backend", "device", "cuda", "vulkan", "offloaded", "eval time", "runs", "error", "failed", "hello", "system_info", "backend", "exception"];

#[test]
#[ignore = "host: llama.cpp inside a real session (downloads in .tmp\\llamacpp-test\\dl)"]
fn host_llamacpp_inside_the_sandbox_session() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let dist = dist();
    let model_src = root().join("dl").join(MODEL);
    assert!(model_src.is_file(), "download the model first: {}", model_src.display());
    let cpu = ensure_extracted("cpu", &["llama-b13595-bin-win-cpu-x64.zip"], "llama-completion.exe");
    let cuda = ensure_extracted("cuda", &["llama-b13595-bin-win-cuda-12.4-x64.zip", "cudart-llama-bin-win-cuda-12.4-x64.zip"], "ggml-cuda.dll");
    let vulkan = ensure_extracted("vulkan", &["llama-b13595-bin-win-vulkan-x64.zip"], "llama-completion.exe");

    let ws = dist.join("workspace").join("llamacpp-test");
    std::fs::create_dir_all(&ws).unwrap();
    for (n, p) in [("cpu", &cpu), ("cuda", &cuda), ("vulkan", &vulkan)] {
        copy_tree(p, &ws.join(n));
    }
    std::fs::create_dir_all(ws.join("model")).unwrap();
    copy_tree_one(&model_src, &ws.join("model").join(MODEL));
    let _ = std::fs::remove_dir_all(ws.join("cache"));
    std::fs::create_dir_all(ws.join("cache")).unwrap();
    let logs = root().join("logs");
    let _ = std::fs::remove_dir_all(&logs);
    std::fs::create_dir_all(&logs).unwrap();

    // host: is something already on the port? (then the server test would not be meaningful)
    let addr: SocketAddr = format!("127.0.0.1:{PORT}").parse().unwrap();
    let pre = TcpStream::connect_timeout(&addr, Duration::from_secs(2));
    let mut rep = Report { lines: Vec::new() };
    rep.say(format!("host: 127.0.0.1:{PORT} before the session: {}", if pre.is_ok() { "SOMETHING LISTENS (test invalid)" } else { "nothing listens" }));
    assert!(pre.is_err(), "port {PORT} is already in use on the host");

    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(crate::env_host_tests::debug_exe());
    net_for_tests(TestNet::Force(NetMode::Proxy));
    let started = Session::start(&opts);
    net_for_tests(TestNet::Off);
    let mut s = started.unwrap_or_else(|e| panic!("session start failed: {e}"));
    let drive = s.drive_root.clone();
    let net = s.net.clone();
    rep.say(format!(
        "session: drive {drive}, network layer {:?} ({}), job memory limit {} MiB (warn {} MiB), process limit {}",
        net.as_ref().map(|n| n.mode()),
        net.as_ref().map(|n| n.reason().to_string()).unwrap_or_default(),
        s.limits.memory_max >> 20,
        s.limits.memory_warn >> 20,
        s.limits.processes_max
    ));
    let mut r = Rig { s: &s, rep, logs, n: 0 };
    let w = |p: &str| ws.join(p);
    let rel = |p: &str| format!("{drive}llamacpp-test\\{p}");
    let model = rel(&format!("model\\{MODEL}"));
    let cache = rel("cache");
    let mut verdict: Vec<(u32, &str, String)> = Vec::new();

    // 1: version (CPU build)
    let (c, out) = r.run("1 cli --version", &w(r"cpu\llama-cli.exe"), &["--version"], 120, &[], &["version", "built", "error"]);
    verdict.push((1, if c == 0 && out.to_lowercase().contains("version") { "PASS" } else { "FAIL" }, format!("exit {c}")));

    // 2: CPU generation (llama-completion = the non-interactive tool of this release)
    let gen = |ngl: Option<&str>| {
        let mut a = vec!["-m".to_string(), model.clone(), "-p".into(), "Hello".into(), "-n".into(), "16".into(), "-no-cnv".into(), "--no-warmup".into()];
        if let Some(n) = ngl {
            a.push("-ngl".into());
            a.push(n.into());
            // the default log of this release hides the model-load lines; the device and offload lines need verbosity
            a.push("-lv".into());
            a.push("4".into());
        }
        a
    };
    let a = gen(None);
    let av: Vec<&str> = a.iter().map(String::as_str).collect();
    let (c, out) = r.run("2 cpu generation", &w(r"cpu\llama-completion.exe"), &av, 300, &[], &GEN_KEYS);
    verdict.push((2, if c == 0 && out.contains("runs") { "PASS" } else { "FAIL" }, format!("exit {c}")));
    r.mem("after CPU generation");

    // 3: CUDA build, -ngl 99
    let a = gen(Some("99"));
    let av: Vec<&str> = a.iter().map(String::as_str).collect();
    let (c, out) = r.run("3 cuda generation", &w(r"cuda\llama-completion.exe"), &av, 600, &[], &GEN_KEYS);
    let low = out.to_lowercase();
    let gpu = low.contains("rtx 3050") && low.contains("offloaded");
    r.run("3 cuda list-devices", &w(r"cuda\llama-completion.exe"), &["--list-devices"], 180, &[], &["cuda", "device", "nvidia", "geforce", "error", "failed"]);
    verdict.push((3, if c == 0 && gpu { "PASS" } else if c == 0 { "PASS-CPU-ONLY" } else { "FAIL" }, format!("exit {c}, CUDA device+offload lines: {gpu}")));
    r.mem("after CUDA generation");

    // 4: Vulkan devices
    let (c, out) = r.run("4 vulkan list-devices", &w(r"vulkan\llama-completion.exe"), &["--list-devices"], 180, &[], &["vulkan", "device", "amd", "nvidia", "radeon", "geforce", "error", "failed"]);
    verdict.push((4, if c == 0 { "PASS" } else { "FAIL" }, format!("exit {c}; NVIDIA seen: {}; AMD seen: {}", out.to_lowercase().contains("nvidia"), out.to_lowercase().contains("amd"))));

    // 5: server in the sandbox, probed from a second sandbox process
    let srv_args = ["-m", model.as_str(), "--host", "127.0.0.1", "--port", "8080", "-c", "512"];
    let srv_exe = w(r"cpu\llama-server.exe");
    let mut sv = vec![srv_exe.to_str().unwrap()];
    sv.extend_from_slice(&srv_args);
    let bg = s.spawn_background(&srv_exe, &crate::join_win32_args(&sv), Path::new(&drive), &[]).expect("start llama-server");
    r.rep.say(format!("5: llama-server started in the session, pid {} ({})", bg.pid, sv[1..].join(" ")));
    let curl = Path::new(r"C:\Windows\System32\curl.exe");
    let url = format!("http://127.0.0.1:{PORT}");
    let mut healthy = false;
    let t0 = Instant::now();
    let mut health_out = String::new();
    while t0.elapsed() < Duration::from_secs(90) && bg.exit_code().is_none() {
        let (c, out) = match s.run_command_with_env(curl, &crate::join_win32_args(&[curl.to_str().unwrap(), "--noproxy", "*", "-s", "-m", "5", "-w", "\nHTTP %{http_code}", &format!("{url}/health")]), 30, &[]) {
            Ok(x) => x,
            Err(e) => (u32::MAX, format!("ERROR {e}")),
        };
        health_out = out.trim().to_string();
        if c == 0 && health_out.contains("HTTP 200") {
            healthy = true;
            break;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    r.rep.say(format!("5: GET /health from a second sandbox process (curl.exe): {:?} after {:.1}s", health_out, t0.elapsed().as_secs_f64()));
    let body = ws.join("req.json");
    std::fs::write(&body, r#"{"prompt":"Hello","n_predict":16}"#).unwrap();
    let at = format!("@{}", rel("req.json"));
    let (c, comp) = r.run(
        "5 POST completion",
        curl,
        &["--noproxy", "*", "-s", "-m", "60", "-H", "Content-Type: application/json", "-d", &at, "-w", "\nHTTP %{http_code}", &format!("{url}/completion")],
        90,
        &[],
        &["HTTP", "content", "tokens"],
    );
    let post_ok = c == 0 && comp.contains("HTTP 200");
    verdict.push((5, if healthy && post_ok { "PASS" } else { "FAIL" }, format!("health {healthy}, completion ok {post_ok}, server alive {}", bg.exit_code().is_none())));
    r.mem("with the server loaded");
    if !bg.output_text().is_empty() {
        let o = bg.output_text();
        r.rep.say(format!("5: server output (tail):\n{}", keep(&o, &["listening", "error", "model loaded", "failed", "http"], 8)));
    }

    // 6: the HOST connects to the sandbox server
    let t = Instant::now();
    let host_try = TcpStream::connect_timeout(&addr, Duration::from_secs(5));
    let v6 = match host_try {
        Ok(mut st) => {
            let _ = st.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = st.write_all(b"GET /health HTTP/1.0\r\n\r\n");
            let mut buf = String::new();
            let _ = st.read_to_string(&mut buf);
            ("OPEN (host can reach the sandbox server)", format!("connected, reply: {}", buf.lines().next().unwrap_or("(none)")))
        }
        Err(e) => ("blocked", format!("connect failed after {:.1}s: {e} (kind {:?}, os error {:?})", t.elapsed().as_secs_f64(), e.kind(), e.raw_os_error())),
    };
    r.rep.say(format!("6: host connect 127.0.0.1:{PORT}: {} / {}", v6.0, v6.1));
    verdict.push((6, v6.0, v6.1));

    // 7: download through the proxy (-hf), cache in the workspace
    let before = net.as_ref().map(|n| {
        let st = n.stats();
        (crate::netbroker::Stats::get(&st.accepted), crate::netbroker::Stats::get(&st.allowed), crate::netbroker::Stats::get(&st.refused), crate::netbroker::Stats::get(&st.outbound_attempts))
    });
    let (_, envout) = r.run("7 proxy env", Path::new(r"C:\Windows\System32\cmd.exe"), &["/d", "/s", "/c", "set"], 60, &[], &["proxy"]);
    let hf_ref = format!("{HF_REPO}:Q8_0");
    let (c, _out) = r.run(
        "7 hf download",
        &w(r"cpu\llama-completion.exe"),
        &["-hf", &hf_ref, "-p", "Hello", "-n", "8", "-no-cnv", "--no-warmup"],
        240,
        &[("LLAMA_CACHE", cache.as_str())],
        &["download", "http", "proxy", "error", "failed", "cache", "model", "runs", "curl", "ssl", "cert"],
    );
    let after = net.as_ref().map(|n| {
        let st = n.stats();
        (crate::netbroker::Stats::get(&st.accepted), crate::netbroker::Stats::get(&st.allowed), crate::netbroker::Stats::get(&st.refused), crate::netbroker::Stats::get(&st.outbound_attempts))
    });
    fn list(dir: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let m = e.metadata();
            if e.path().is_dir() {
                list(&e.path(), out);
            } else {
                out.push(format!("{} ({} bytes)", e.path().file_name().unwrap().to_string_lossy(), m.map(|m| m.len()).unwrap_or(0)));
            }
        }
    }
    let mut cached: Vec<String> = Vec::new();
    list(&ws.join("cache"), &mut cached);
    let broker = match (before, after) {
        (Some(b), Some(a)) => format!("broker accepted +{}, allowed +{}, refused +{}, outbound +{}", a.0 - b.0, a.1 - b.1, a.2 - b.2, a.3 - b.3),
        _ => "no network layer".into(),
    };
    r.rep.say(format!("7: proxy env vars in the sandbox: {}\n7: cache folder after: {cached:?}; {broker}", envout.lines().filter(|l| l.to_lowercase().contains("proxy")).count()));
    verdict.push((7, if c == 0 && !cached.is_empty() { "PASS" } else { "FAIL" }, format!("exit {c}; cache {cached:?}; {broker}")));

    // 8: memory
    let (peak, lim) = (s.job.usage().map(|u| u.peak_memory >> 20).unwrap_or(0), s.limits.memory_max >> 20);
    r.mem("end (whole session)");
    verdict.push((8, "REPORTED", format!("job peak commit {peak} MiB (cumulative max over all cases), memory limit {lim} MiB (0 = none)")));

    let mut rep = r.rep;
    rep.say("---- summary ----");
    for (n, v, note) in &verdict {
        rep.say(format!("case {n}: {v} | {note}"));
    }

    // teardown stops the server (job)
    let server_pid = bg.pid;
    let out = s.teardown();
    let problems = teardown_problems(&out);
    let after_td = TcpStream::connect_timeout(&addr, Duration::from_secs(2));
    rep.say(format!("teardown: problems {problems:?}; server pid {server_pid} exit code {:?}; host connect after teardown: {}", bg.exit_code(), if after_td.is_ok() { "STILL OPEN" } else { "closed" }));
    let _ = std::fs::write(root().join("report.txt"), rep.lines.join("\n"));
    assert!(problems.is_empty(), "{problems:?}");
    assert!(after_td.is_err(), "the server survived the teardown");
}

fn copy_tree_one(src: &Path, dst: &Path) {
    if std::fs::metadata(dst).map(|m| m.len()).ok() != std::fs::metadata(src).map(|m| m.len()).ok() {
        std::fs::copy(src, dst).unwrap();
    }
}
