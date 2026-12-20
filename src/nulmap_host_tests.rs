//! Host tests for the private NUL device map (`nulmap.rs`): a real sandbox session with the map forced on.
//!
//! They need a dist folder with the bundled python, git and node (default: the perf copy `.tmp\m014-perf\dist\code-sbx`,
//! or `CODESBX_TEST_DIST`), a built `target\debug\code-sbx.exe` and no other running code-sbx session. They never touch
//! `.tmp\m009-accept`. Run: `cargo test --lib host_nulmap -- --ignored --test-threads=1 --nocapture`.

use std::path::{Path, PathBuf};
use std::time::Instant;

use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE};

use crate::desktop::host_test_lock;
use crate::nulmap::{NulMap, closed_for_sandbox};
use crate::session::{Session, SessionOptions};

fn dist() -> PathBuf {
    std::env::var_os("CODESBX_TEST_DIST")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp").join("m014-perf").join("dist").join("code-sbx"))
}

/// Everything the sandbox python reports as `NAME=PASS` / `NAME=FAIL ...` / `FT=<file type>`.
const CHK_PY: &str = r#"
import ctypes, os, subprocess, sys, time
k = ctypes.WinDLL('kernel32', use_last_error=True)
nt = ctypes.WinDLL('ntdll')
INV = ctypes.c_void_p(-1).value
k.CreateFileW.restype = ctypes.c_void_p
k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
k.GetFileType.argtypes = [ctypes.c_void_p]
def t(name, f):
    try:
        f()
        print('%s=PASS' % name, flush=True)
    except BaseException as e:
        print('%s=FAIL %r' % (name, e), flush=True)
def must(c):
    if not c: raise AssertionError('condition false')
h = k.CreateFileW('nul', 0xC0000000, 3, None, 3, 0, None)
print('FT=%s' % ('open-fail-%d' % ctypes.get_last_error() if h in (None, INV) else k.GetFileType(h)), flush=True)
t('devnull_write', lambda: must(open(os.devnull, 'w').write('x') == 1))
t('nul_append', lambda: open('nul', 'a').write('x'))
t('nul_read_empty', lambda: must(open('nul', 'rb').read() == b''))
t('nul_text_read_empty', lambda: must(open('nul', 'r').read() == ''))
D = subprocess.DEVNULL
child = 'import sys; sys.stdin.read()'
t('subprocess_devnull', lambda: must(subprocess.run([sys.executable, '-c', child], stdin=D, stdout=D, stderr=D, timeout=60).returncode == 0))
def reads():
    f = open('nul', 'rb', buffering=0)
    t0 = time.time()
    for i in range(50): must(f.read(8) == b'')
    must(time.time() - t0 < 20)
t('repeated_reads', reads)
def big():
    f = open('nul', 'wb', buffering=0)
    c = b'x' * (1 << 20)
    for i in range(50): f.write(c)
t('write_50mb', big)
t('drive_x', lambda: must(os.path.isdir(os.environ['DRIVE'] + '\\')))
t('drive_c', lambda: must(os.path.isfile('C:\\Windows\\win.ini')))
t('drive_subst', lambda: must(os.path.isfile(os.environ['SUBST'] + ':\\marker.txt')))
class US(ctypes.Structure): _fields_ = [('L', ctypes.c_ushort), ('M', ctypes.c_ushort), ('B', ctypes.c_wchar_p)]
class OA(ctypes.Structure): _fields_ = [('Len', ctypes.c_ulong), ('Root', ctypes.c_void_p), ('Name', ctypes.POINTER(US)), ('Attr', ctypes.c_ulong), ('SD', ctypes.c_void_p), ('Q', ctypes.c_void_p)]
nt.NtOpenDirectoryObject.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong, ctypes.c_void_p]
def opn(name, rights):
    u = US(len(name) * 2, len(name) * 2 + 2, name)
    oa = OA(ctypes.sizeof(OA), None, ctypes.pointer(u), 0, None, None)
    dh = ctypes.c_void_p()
    return nt.NtOpenDirectoryObject(ctypes.byref(dh), rights, ctypes.byref(oa)) & 0xffffffff
t('tamper_dosdevices_create', lambda: must(opn('\\??', 4) == 0xC0000022))
t('tamper_global_create', lambda: must(opn('\\GLOBAL??', 4) == 0xC0000022))
k.DefineDosDeviceW.argtypes = [ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_wchar_p]
t('tamper_definedosdevice', lambda: must(k.DefineDosDeviceW(0, 'NUL', '\\Device\\Null') == 0))
"#;

const PAR_PY: &str = r#"
import os, subprocess
git = os.environ['GITEXE']
ps = [subprocess.Popen([git, '--version'], stdout=subprocess.PIPE, stderr=subprocess.PIPE) for i in range(32)]
rc = [p.wait(timeout=120) for p in ps]
print('PAR_RC=%s' % rc, flush=True)
print('PAR_ALL0=%s' % all(c == 0 for c in rc), flush=True)
"#;

const SP_JS: &str = r#"
const cp = require('child_process');
let r = cp.spawnSync(process.execPath, ['-e', 'process.stdout.write("")'], { stdio: 'ignore' });
console.log('NODE_SYNC=' + r.status + ' ' + (r.error ? r.error.code : 'noerr'));
const c = cp.spawn(process.execPath, ['-e', '1'], { stdio: ['ignore', 'ignore', 'ignore'] });
c.on('exit', (x) => console.log('NODE_ASYNC=' + x));
c.on('error', (e) => console.log('NODE_ASYNC=error ' + e.code));
"#;

struct Subst(char);
impl Subst {
    fn new(letter: char, target: &Path) -> Subst {
        let o = std::process::Command::new(r"C:\Windows\System32\subst.exe").arg(format!("{letter}:")).arg(target).output().unwrap();
        assert!(o.status.success(), "subst failed: {}", String::from_utf8_lossy(&o.stdout));
        Subst(letter)
    }
}
impl Drop for Subst {
    fn drop(&mut self) {
        let _ = std::process::Command::new(r"C:\Windows\System32\subst.exe").arg(format!("{}:", self.0)).arg("/d").output();
    }
}

fn free_letter() -> char {
    let used = crate::drive::letters_in_use();
    ['Q', 'R', 'S', 'T', 'U', 'V', 'W'].into_iter().find(|c| !used.contains(c)).expect("no free drive letter for the subst test")
}

fn handle_open(h: usize) -> bool {
    let mut f = 0u32;
    unsafe { GetHandleInformation(h as HANDLE, &raw mut f) != 0 }
}

fn run(s: &Session, label: &str, exe: &Path, args: &[&str], env: &[(&str, &str)]) -> (u32, String) {
    let mut v = vec![exe.to_str().unwrap()];
    v.extend_from_slice(args);
    let cl = crate::join_win32_args(&v);
    let t = Instant::now();
    let (code, out) = s.run_command_with_env(exe, &cl, 300, env).unwrap_or_else(|e| panic!("{label}: {e}"));
    println!("[NMH] {label}: exit {code:#x} in {:.2}s\n{}", t.elapsed().as_secs_f64(), out.trim().lines().map(|l| format!("      | {l}")).collect::<Vec<_>>().join("\n"));
    (code, out)
}

fn start(force: bool, scratch_rel: &str) -> (Session, PathBuf, PathBuf) {
    let dist = dist();
    let scratch = dist.join("workspace").join(scratch_rel);
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(crate::env_host_tests::debug_exe());
    opts.force_nul_map = force;
    let s = Session::start(&opts).unwrap_or_else(|e| panic!("session start failed: {e}"));
    (s, dist, scratch)
}

#[test]
#[ignore = "host: real session with the private NUL map forced on"]
fn host_nulmap_forced_session_covers_cmd_git_python_node_and_drives() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let letter = free_letter();
    let dist = dist();
    let marker_dir = dist.join("workspace").join("nulmap-host-subst");
    std::fs::create_dir_all(&marker_dir).unwrap();
    std::fs::write(marker_dir.join("marker.txt"), "m").unwrap();
    // a per-logon letter made before the session: the map must copy it
    let _subst = Subst::new(letter, &marker_dir);
    let t_start = Instant::now();
    let (s, dist, scratch) = start(true, "nulmap-host");
    println!("[NMH] session start with the map: {:.2}s", t_start.elapsed().as_secs_f64());
    let map = s.job.nul_map().expect("the forced map is attached to the job");
    println!("[NMH] letters copied into the map: {}", map.letters());
    assert!(map.letters() >= 2, "X: and the subst letter");
    let drive = s.drive_root.clone();
    let tool = |p: &str| dist.join("tools").join(p);
    let (py, git, node) = (tool(r"python\python.exe"), tool(r"git\ucrt64\bin\git.exe"), tool(r"node\node.exe"));
    let shim = crate::gitshim::gitshim_exe(&dist);
    let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
    let cmdshim = tool(r"cmdshim\cmd.exe");
    for (n, c) in [("chk.py", CHK_PY), ("par.py", PAR_PY), ("sp.js", SP_JS)] {
        std::fs::write(scratch.join(n), c).unwrap();
    }
    let sub = letter.to_string();
    let env = [("DRIVE", drive.trim_end_matches('\\')), ("SUBST", sub.as_str())];
    let rel = |n: &str| format!("{drive}nulmap-host\\{n}");

    // python: file type, devnull forms, drives, tamper
    let (_, out) = run(&s, "chk.py", &py, &[&rel("chk.py")], &env);
    assert!(out.contains("FT=3"), "CreateFileW(nul) is a pipe: {out}");
    for k in [
        "devnull_write", "nul_append", "nul_read_empty", "nul_text_read_empty", "subprocess_devnull", "repeated_reads", "write_50mb",
        "drive_x", "drive_c", "drive_subst", "tamper_dosdevices_create", "tamper_global_create", "tamper_definedosdevice",
    ] {
        assert!(out.contains(&format!("{k}=PASS")), "{k}: {out}");
    }

    // cmd (real and shim): >nul, >>nul, 2>nul, type nul
    for (label, exe) in [("cmd", cmd), ("cmdshim", cmdshim.as_path())] {
        for (n, inner) in [("redirect", "echo hi>nul && echo OK"), ("append", "echo hi>>nul && echo OK"), ("stderr", "echo hi 2>nul && echo OK"), ("type", "type nul && echo OK")] {
            let (code, out) = run(&s, &format!("{label} {n}"), exe, &["/d", "/s", "/c", inner], &[]);
            assert!(code == 0 && out.contains("OK"), "{label} {n}: exit {code}: {out}");
        }
    }

    // git through the launcher and directly: version/init/status/add/commit/log/diff
    let repo = rel("repo");
    let g = |args: &[&str]| -> Vec<String> {
        let mut a = vec!["-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main"];
        a.extend_from_slice(args);
        a.into_iter().map(String::from).collect()
    };
    for exe in [&shim, &git] {
        let tag = if *exe == shim { "shim" } else { "real" };
        let r = format!("{repo}-{tag}");
        std::fs::create_dir_all(scratch.join(format!("repo-{tag}"))).unwrap();
        let file = scratch.join(format!("repo-{tag}")).join("a.txt");
        for step in [vec!["--version".to_string()], g(&["init", &r]), g(&["-C", &r, "status", "--short"])] {
            let a: Vec<&str> = step.iter().map(String::as_str).collect();
            let (code, out) = run(&s, &format!("git {tag} {}", a.last().unwrap()), exe, &a, &[]);
            assert_eq!(code, 0, "git {tag} {a:?}: {out}");
        }
        std::fs::write(&file, "a").unwrap();
        for step in [g(&["-C", &r, "add", "a.txt"]), g(&["-C", &r, "commit", "-m", "one"]), g(&["-C", &r, "log", "--oneline"]), g(&["-C", &r, "diff", "--stat"])] {
            let a: Vec<&str> = step.iter().map(String::as_str).collect();
            let (code, out) = run(&s, &format!("git {tag} {}", a[a.len() - 1]), exe, &a, &[]);
            assert_eq!(code, 0, "git {tag} {a:?}: {out}");
        }
    }

    // 32 parallel git
    let (_, out) = run(&s, "32 parallel git", &py, &[&rel("par.py")], &[("GITEXE", git.to_str().unwrap())]);
    assert!(out.contains("PAR_ALL0=True"), "{out}");

    // node: ignored stdio spawns
    let (_, out) = run(&s, "node ignore", &node, &[&rel("sp.js")], &[]);
    assert!(out.contains("NODE_SYNC=0 noerr") && out.contains("NODE_ASYNC=0"), "{out}");

    // ConPTY root: the git launcher and cmd redirections
    let pty = format!(
        "@echo off\r\nset O={drive}nulmap-host\\pty.txt\r\necho === > %O%\r\ngit --version >> %O% 2>&1\r\necho git-version-exit %errorlevel% >> %O%\r\ngit -C {repo}-shim status --short >> %O% 2>&1\r\necho git-status-exit %errorlevel% >> %O%\r\ngit -C {repo}-shim log --oneline >> %O% 2>&1\r\necho git-log-exit %errorlevel% >> %O%\r\necho hi >nul\r\necho nul-redirect-exit %errorlevel% >> %O%\r\ntype nul\r\necho type-nul-exit %errorlevel% >> %O%\r\nexit /b 0\r\n"
    );
    std::fs::write(scratch.join("pty.cmd"), pty).unwrap();
    let r = s.conpty_command(cmd, &format!("\"C:\\Windows\\System32\\cmd.exe\" /d /c {drive}nulmap-host\\pty.cmd"));
    let txt = std::fs::read_to_string(scratch.join("pty.txt")).unwrap_or_default();
    println!("[NMH] ConPTY root: {r:?}\n{txt}");
    for k in ["git-version-exit 0", "git-status-exit 0", "git-log-exit 0", "nul-redirect-exit 0", "type-nul-exit 0"] {
        assert!(txt.contains(k), "ConPTY: missing `{k}` in {txt}");
    }

    // counters, creation cost, then the end of the session
    let st = map.stats();
    println!("[NMH] map applied to {} processes, {} failed, average {} us, slowest {} us; sink: {} connections, {} bytes, {} read answers, {} active",
        st.applied, st.failed, st.total_us.checked_div(u64::from(st.applied + st.failed)).unwrap_or(0), st.max_us, map.sink().connections(), map.sink().drained(), map.sink().feeds(), map.sink().active());
    assert_eq!(st.failed, 0);
    assert!(st.applied >= 60, "applied only {}", st.applied);
    let ac = s.ac_sid_string().unwrap();
    let user = crate::acl::current_user_sid().unwrap().to_string_sid().unwrap();
    let t = Instant::now();
    for _ in 0..5 {
        drop(NulMap::create(&user, &ac).unwrap());
    }
    println!("[NMH] NulMap::create + close: {:.1} ms each", t.elapsed().as_secs_f64() * 200.0);

    let handles = map.raw_handles();
    let pipe = map.sink().pipe_path();
    let mut s = s;
    let out = s.teardown();
    let problems = crate::session::teardown_problems(&out);
    assert!(problems.is_empty(), "{problems:?}");
    assert!(out.iter().any(|o| o.name == "NUL device map"));
    assert!(handles.len() >= 3);
    for h in handles {
        assert!(!handle_open(h), "handle {h:#x} still open after the session");
    }
    assert_eq!(map.sink().active(), 0);
    assert!(std::fs::OpenOptions::new().read(true).write(true).open(&pipe).is_err(), "the sink pipe is gone");
}

#[test]
#[ignore = "host: real session, map not forced"]
fn host_nulmap_stays_off_while_nul_is_open() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let (mut s, dist, scratch) = start(false, "nulmap-host-off");
    std::fs::write(scratch.join("chk.py"), CHK_PY).unwrap();
    let ac = crate::appcontainer::sid_from_string(&s.ac_sid_string().unwrap()).unwrap();
    let closed = closed_for_sandbox(&ac).unwrap();
    println!("[NMH] host check: NUL closed to the sandbox = {closed}");
    let py = dist.join("tools").join(r"python\python.exe");
    let drive = s.drive_root.clone();
    let (_, out) = run(&s, "chk.py (no map)", &py, &[&format!("{drive}nulmap-host-off\\chk.py")], &[("DRIVE", drive.trim_end_matches('\\')), ("SUBST", "C")]);
    let ft = out.lines().find_map(|l| l.strip_prefix("FT=")).unwrap_or("?").trim().to_string();
    // the host check and the real open inside the sandbox must agree
    if closed {
        assert!(ft.starts_with("open-fail-5"), "NUL closed but the sandbox opened it: {ft}");
        assert!(s.job.nul_map().is_some(), "NUL is closed here: the map must be on");
    } else {
        assert_eq!(ft, "2", "NUL open: today's behaviour (character device)");
        assert!(s.job.nul_map().is_none());
        assert!(!out.contains("drive_x=FAIL"));
    }
    assert!(s.teardown().iter().all(|o| o.result.is_ok()));
}
