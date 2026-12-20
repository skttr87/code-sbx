//! Host tests for the sandbox environment (M008 Step 5). They run on our own desktop through a
//! SandboxJob with the product environment block.

use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, TRUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

use crate::appcontainer::{OwnedSid, RestrictedSpawnOptions};
use crate::job::SandboxJob;
use crate::{OwnedHandle, last_win32_error};

pub const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

/// Run `cmdline` as a root in `job` with piped stdout/stderr, wait up to `secs`, return (exit, output).
#[allow(clippy::too_many_arguments)]
pub fn run_in_job(
    job: &SandboxJob,
    token: &OwnedHandle,
    ac: &OwnedSid,
    lp: &str,
    exe: &Path,
    cmdline: &str,
    cwd: &Path,
    env: Option<&[u16]>,
    secs: u64,
) -> Result<(u32, String), String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: TRUE,
    };
    let (mut or, mut ow, mut ir, mut iw): (HANDLE, HANDLE, HANDLE, HANDLE) =
        (null_mut(), null_mut(), null_mut(), null_mut());
    if unsafe { CreatePipe(&raw mut or, &raw mut ow, &sa, 0) } == 0
        || unsafe { CreatePipe(&raw mut ir, &raw mut iw, &sa, 0) } == 0
    {
        return Err(format!("CreatePipe failed: {}", last_win32_error()));
    }
    let (out_r, out_w) = (OwnedHandle::from_raw(or).unwrap(), OwnedHandle::from_raw(ow).unwrap());
    let (in_r, in_w) = (OwnedHandle::from_raw(ir).unwrap(), OwnedHandle::from_raw(iw).unwrap());
    drop(in_w);
    let opts = RestrictedSpawnOptions {
        exe_path: exe,
        cmdline,
        cwd: Some(cwd),
        job: None,
        stdio: Some((in_r.as_raw(), out_w.as_raw(), out_w.as_raw())),
        inherit_handles: &[in_r.as_raw(), out_w.as_raw()],
        pseudo_console: None,
        env_block: env,
        extra_flags: 0,
        no_window: true,
    };
    let child = job.spawn_root(token, ac, Some(lp), &opts)?;
    drop(out_w);
    drop(in_r);
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let mut exited = false;
    loop {
        let mut avail = 0u32;
        let ok = unsafe {
            PeekNamedPipe(out_r.as_raw(), null_mut(), 0, null_mut(), &raw mut avail, null_mut())
        };
        if ok != 0 && avail > 0 {
            let mut n = 0u32;
            let rok = unsafe {
                ReadFile(out_r.as_raw(), buf.as_mut_ptr(), buf.len() as u32, &raw mut n, null_mut())
            };
            if rok == 0 || n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n as usize]);
            continue;
        }
        if exited {
            break;
        }
        if unsafe { WaitForSingleObject(child.process.as_raw(), 20) } == 0 {
            exited = true;
            continue;
        }
        if Instant::now() > deadline {
            let _ = job.terminate(1);
            return Err(format!("`{cmdline}` did not finish within {secs} s"));
        }
    }
    let mut code = 0u32;
    unsafe { GetExitCodeProcess(child.process.as_raw(), &raw mut code) };
    Ok((code, String::from_utf8_lossy(&data).into_owned()))
}

/// Removes a test folder on drop (best effort), also when the test panics.
pub struct TmpGuard(pub PathBuf);

impl Drop for TmpGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn project_tmp(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp").join(name)
}

/// The debug `code-sbx.exe` the host tests spawn (CARGO_BIN_EXE_* exists only for integration tests).
pub fn debug_exe() -> PathBuf {
    let bin = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("debug").join("code-sbx.exe");
    let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified());
    let bin_t = mtime(&bin).unwrap_or_else(|_| panic!("run cargo build first; `{}` is missing", bin.display()));
    let me = std::env::current_exe().expect("current_exe");
    if mtime(&me).is_ok_and(|t| bin_t < t) {
        panic!("run cargo build first; target\\debug\\code-sbx.exe is stale (older than this test binary)");
    }
    bin
}
use crate::acl::stamp_dist_acls;
use crate::appcontainer::ensure_appcontainer_profile;
use crate::config::SandboxConfig;
use crate::desktop::{SandboxDesktop, Station, compare_snapshots, host_test_lock};
use crate::download::{MINGIT_ASSET, PYTHON_ASSET, verify_sha256};
use crate::drive::DriveGuard;
use crate::env_block::build_sandbox_env_block;
use crate::token::create_restricted_token;

const SYS32: &str = r"C:\Windows\System32";

struct Rec {
    rows: Vec<(String, bool, String)>,
}

impl Rec {
    fn add(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        let detail = detail.into();
        println!("[{}] {name}: {}", if ok { "PASS" } else { "FAIL" }, detail.replace("\r\n", " / ").replace('\n', " / "));
        self.rows.push((name.to_string(), ok, detail));
    }
}

fn icacls(args: &[&std::ffi::OsStr]) -> String {
    let o = std::process::Command::new(r"C:\Windows\System32\icacls.exe")
        .args(args)
        .output()
        .expect("icacls");
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// Host test (M008 Step 5): product environment, PowerShell language mode, git, python.
/// Part A finding: with the host USERPROFILE/LOCALAPPDATA (not writable for the sandbox SID)
/// PowerShell 5.1 starts in ConstrainedLanguage; either of them pointing at a writable folder
/// gives FullLanguage.
#[test]
#[ignore = "host: env"]
fn host_sandbox_env_language_git_python() {
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let top = project_tmp("m008-env-test");
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    let _ = std::fs::remove_dir_all(&top);
    std::fs::create_dir_all(&dist).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let py_tar = root.join(".tmp").join("m005-cache").join(PYTHON_ASSET.filename);
    let git_zip = root.join(".tmp").join("s24").join("dl").join(MINGIT_ASSET.filename);
    verify_sha256(&py_tar, PYTHON_ASSET.sha256).expect("cached python archive");

    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    println!("SDDL hash before: {}", before.sddl_hash());
    let (ac, _) = ensure_appcontainer_profile().unwrap();
    let sid = ac.to_string_sid().unwrap();

    // grants first (inherited by what the installs extract), then the tools
    stamp_dist_acls(&dist, &ac).unwrap();
    crate::setup::install_python(&dist, &py_tar).unwrap();
    crate::setup::install_mingit_core(&dist, &git_zip).unwrap();
    let busy = dist.join(r"tools\git\ucrt64\bin\busybox.exe");
    let sh = dist.join(r"tools\git\ucrt64\bin\sh.exe");
    assert_eq!(
        crate::download::sha256_file(&busy).unwrap(),
        crate::download::sha256_file(&sh).unwrap(),
        "sh.exe must be a byte copy of busybox.exe"
    );

    let mut cfg = SandboxConfig::default();
    cfg.identity.git_name = "Test User".into();
    cfg.identity.git_email = "test@example.invalid".into();
    let env = build_sandbox_env_block(&dist, &cfg).unwrap();

    let ws = dist.join("workspace");
    let drive = DriveGuard::map(&ws, &dist.join("data"), "X").unwrap();
    let x = drive.root();
    println!("workspace mapped to {x}");

    let token = create_restricted_token(&ac).unwrap();
    let desk = SandboxDesktop::create(&dist, &ac).unwrap();
    let lp = desk.lp_desktop();
    let job = SandboxJob::create().unwrap();
    let xroot = PathBuf::from(&x);
    let mut rec = Rec { rows: Vec::new() };
    let run = |exe: &Path, cmdline: &str, secs: u64| -> (u32, String) {
        match run_in_job(&job, &token, &ac, &lp, exe, cmdline, &xroot, Some(&env), secs) {
            Ok(r) => r,
            Err(e) => (u32::MAX, format!("ERROR {e}")),
        }
    };
    let ps = Path::new(PS);

    // (a) env dump from inside
    let (c, out) = run(Path::new(&format!(r"{SYS32}\cmd.exe")), "cmd.exe /c set", 60);
    let dist_l = dist.to_string_lossy().to_ascii_lowercase();
    let mut bad = Vec::new();
    let mut nvars = 0;
    for line in out.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        nvars += 1;
        for part in v.split(';') {
            let p = part.trim().to_ascii_lowercase();
            let drive_path = p.len() > 2 && p.as_bytes()[1] == b':' && p.as_bytes()[2] == b'\\';
            if drive_path
                && !(p.starts_with(&dist_l) || p.starts_with(r"c:\windows"))
            {
                bad.push(format!("{k}={part}"));
            }
            if p.contains(r"c:\users\") {
                bad.push(format!("{k} (host profile) = {part}"));
            }
        }
    }
    rec.add("a env dump: only in-project paths", c == 0 && nvars > 10 && bad.is_empty(), format!("exit {c}, {nvars} vars, outside: {bad:?}"));
    println!("---- env dump ----\n{out}------------------");

    // (b) language mode
    let (c, out) = run(ps, "powershell.exe -NoProfile -Command \"$ExecutionContext.SessionState.LanguageMode\"", 60);
    rec.add("b LanguageMode (root)", c == 0 && out.trim() == "FullLanguage", format!("exit {c}: {}", out.trim()));
    let (c, out) = run(
        ps,
        "powershell.exe -NoProfile -Command \"& powershell.exe -NoProfile -Command '$ExecutionContext.SessionState.LanguageMode'\"",
        60,
    );
    rec.add("b LanguageMode (child PowerShell)", c == 0 && out.trim() == "FullLanguage", format!("exit {c}: {}", out.trim()));

    // (c) git
    let git = dist.join(r"tools\git\cmd\git.exe");
    let git_s = git.to_string_lossy().to_string();
    let g = |args: &[&str]| -> (u32, String) {
        let mut v = vec![git_s.as_str()];
        v.extend_from_slice(args);
        run(&git, &crate::join_win32_args(&v), 120)
    };
    let (c, o) = g(&["--version"]);
    rec.add("c git --version", c == 0, format!("exit {c}: {}", o.trim()));
    let (c, o) = g(&["init", "--initial-branch=main", &format!("{x}repo1")]);
    rec.add("c git init", c == 0, format!("exit {c}: {}", o.trim()));
    let (c, o) = g(&["-C", &format!("{x}repo1"), "rev-parse", "--show-ref-format"]);
    rec.add("c ref format reftable", c == 0 && o.trim() == "reftable", format!("exit {c}: {}", o.trim()));
    let r1 = ws.join("repo1");
    let r1x = format!("{x}repo1");
    std::fs::write(r1.join("a.txt"), "first\n").unwrap();
    let (c, o) = g(&["-C", &r1x, "add", "a.txt"]);
    rec.add("c git add", c == 0, format!("exit {c}: {}", o.trim()));
    let (c, o) = g(&["-C", &r1x, "commit", "-q", "-m", "first"]);
    rec.add("c git commit", c == 0, format!("exit {c}: {}", o.trim()));
    let hook = r1.join(".git").join("hooks").join("pre-commit");
    let marker = r1.join(".git").join("hook-ran.txt");
    std::fs::write(&hook, "#!/bin/sh\necho ran > .git/hook-ran.txt\nexit 0\n").unwrap();
    std::fs::write(r1.join("a.txt"), "hook pass\n").unwrap();
    g(&["-C", &r1x, "add", "a.txt"]);
    let (c, o) = g(&["-C", &r1x, "commit", "-q", "-m", "hook pass"]);
    rec.add("c pre-commit exit 0 -> commit ok", c == 0 && marker.exists(), format!("exit {c}, hook ran {}: {}", marker.exists(), o.trim()));
    let _ = std::fs::remove_file(&marker);
    std::fs::write(&hook, "#!/bin/sh\necho ran > .git/hook-ran.txt\nexit 1\n").unwrap();
    std::fs::write(r1.join("a.txt"), "hook block\n").unwrap();
    g(&["-C", &r1x, "add", "a.txt"]);
    let (c, o) = g(&["-C", &r1x, "commit", "-q", "-m", "hook block"]);
    rec.add("c pre-commit exit 1 -> commit refused", c != 0 && c != u32::MAX && marker.exists(), format!("exit {c}, hook ran {}: {}", marker.exists(), o.trim()));
    let _ = std::fs::remove_file(&hook);
    let (c, o) = g(&["-C", &r1x, "config", "alias.hi", "!echo ok"]);
    rec.add("c git config alias", c == 0, format!("exit {c}: {}", o.trim()));
    let (c, o) = g(&["-C", &r1x, "hi"]);
    rec.add("c git hi (! alias)", c == 0 && o.trim() == "ok", format!("exit {c}: {}", o.trim()));
    let (c, o) = g(&["clone", &r1x, &format!("{x}repo2")]);
    rec.add("c local path clone", c == 0, format!("exit {c}: {}", o.trim()));
    let (c, o) = g(&["-C", &format!("{x}repo2"), "log", "--oneline", "-n", "1"]);
    rec.add("c clone has history", c == 0 && !o.trim().is_empty(), format!("exit {c}: {}", o.trim()));

    // (d) python venv + pip
    let py = dist.join(r"tools\python\python.exe");
    let (c, o) = run(&py, &format!("python.exe -m venv {x}venv"), 180);
    rec.add("d python -m venv", c == 0, format!("exit {c}: {}", o.trim()));
    let vpy = format!("{x}venv\\Scripts\\python.exe");
    let (c, o) = run(Path::new(&vpy), "python.exe -c \"print(1)\"", 60);
    rec.add("d venv python print(1)", c == 0 && o.trim() == "1", format!("exit {c}: {}", o.trim()));
    // the base install has no pip.exe (Scripts is empty); pip.exe comes with the venv
    let pip = format!("{x}venv\\Scripts\\pip.exe");
    let (c, o) = run(Path::new(&pip), "pip.exe --version", 60);
    rec.add("d pip --version (venv)", c == 0 && o.contains("pip "), format!("exit {c}: {}", o.trim()));
    let (c, o) = run(&py, "python.exe -m pip --version", 60);
    rec.add("d python -m pip --version (base)", c == 0 && o.contains("pip "), format!("exit {c}: {}", o.trim()));

    // teardown and cleanup checks
    let _ = job.terminate(1);
    drop(job);
    drop(token);
    let msg = desk.teardown().unwrap();
    println!("{msg}");
    let after = st.snapshot().unwrap();
    let same = compare_snapshots(&before, &after);
    println!("SDDL hash after: {}", after.sddl_hash());
    rec.add("cleanup: station SDDL/DACL unchanged", same.is_ok() && before.sddl_hash() == after.sddl_hash(), format!("{same:?}"));
    let mut drive = drive;
    let letter = drive.letter();
    let un = drive.teardown();
    rec.add("cleanup: drive unmapped", un.is_none() && crate::drive::query_target(letter).is_none(), format!("{un:?}"));
    let rm = icacls(&[dist.as_os_str(), "/remove".as_ref(), format!("*{sid}").as_ref(), "/T".as_ref(), "/C".as_ref(), "/Q".as_ref()]);
    let find = icacls(&[top.as_os_str(), "/findsid".as_ref(), format!("*{sid}").as_ref(), "/T".as_ref(), "/C".as_ref(), "/Q".as_ref()]);
    println!("icacls remove: {}\nicacls findsid after remove: {}", rm.trim(), find.trim());
    rec.add("cleanup: no grant left (icacls /findsid)", !find.contains("SID Found"), find.trim().to_string());
    let del = std::fs::remove_dir_all(&top);
    rec.add("cleanup: test folder deleted", del.is_ok() && !top.exists(), format!("{del:?}"));

    let failed: Vec<&str> = rec.rows.iter().filter(|r| !r.1).map(|r| r.0.as_str()).collect();
    assert!(failed.is_empty(), "failed checks: {failed:?}");
}

/// M011 6b F3/F6: PowerShell must not write `Microsoft\Windows\PowerShell\ModuleAnalysisCache` into the current
/// folder (the project), and a measurement of what the sandbox resolves for the profile folders; then `tasklist`
/// with a timeout (it was reported to hang). The tasklist run is last because a timeout ends the session's job.
#[test]
#[ignore = "host: powershell cache folder, tasklist"]
fn host_powershell_cache_stays_out_of_the_project_and_tasklist_is_measured() {
    use crate::session::{Session, SessionOptions, teardown_problems};
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let top = project_tmp("m011-ps-cache");
    let _ = std::fs::remove_dir_all(&top);
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    let bin = debug_exe();
    opts.probe_exe = Some(bin);
    let s = Session::start(&opts).expect("session");
    let ps = Path::new(PS);
    let script = "$e=$env:PSModuleAnalysisCachePath; 'CACHEVAR=' + $e; 'LOCALAPPDATA=' + $env:LOCALAPPDATA; \
        'FOLDER=' + [Environment]::GetFolderPath('LocalApplicationData'); 'CWD=' + (Get-Location).Path; \
        'WHOAMI=' + [Security.Principal.WindowsIdentity]::GetCurrent().Name; \
        $m = Get-Module -ListAvailable | Measure-Object; 'MODULES=' + $m.Count; \
        Import-Module Microsoft.PowerShell.Utility; 'DONE'";
    let cl = format!("powershell.exe -NoProfile -Command \"{script}\"");
    let (c, o) = s.run_command(ps, &cl, 120).expect("powershell");
    println!("powershell exit {c}:\n{o}");
    let ws = dist.join("workspace");
    let stray = ws.join("Microsoft");
    let cache = crate::env_block::ps_module_analysis_cache_path(&dist);
    println!("stray folder in the project: {} / cache file in the sandbox home: {}", stray.exists(), cache.exists());

    // the cache folder is writable for the sandbox (a probe file next to the cache path)
    let probe = r#"$e=$env:PSModuleAnalysisCachePath; Set-Content -Path ($e + '.probe') -Value x; 'PROBE=' + (Test-Path ($e + '.probe'))"#;
    let (c2, o2) = s.run_command(ps, &format!("powershell.exe -NoProfile -Command \"{probe}\""), 60).expect("probe");
    println!("probe exit {c2}: {}", o2.trim());
    assert!(o2.contains("PROBE=True"), "the cache folder must be writable: {o2}");
    // baseline: without the variable (empty), where does PowerShell put its cache?
    let (cb, ob) = s
        .run_command_with_env(ps, "powershell.exe -NoProfile -Command \"Get-Module -ListAvailable | Out-Null; (Get-Location).Path\"", 60, &[("PSModuleAnalysisCachePath", "")])
        .expect("baseline");
    println!("baseline (variable empty) exit {cb}: {} / stray folder: {}", ob.trim(), ws.join("Microsoft").exists());
    let _ = std::fs::remove_dir_all(ws.join("Microsoft"));

    // F6: tasklist variants, each started by PowerShell with a 10 s limit (only that child is killed)
    let tl = r#"function T($a){ $f=$env:TEMP+'\tl.txt'; $e=$env:TEMP+'\tl.err'; $sw=[Diagnostics.Stopwatch]::StartNew(); $p=Start-Process tasklist.exe -ArgumentList $a -PassThru -WindowStyle Hidden -RedirectStandardOutput $f -RedirectStandardError $e; if($p.WaitForExit(10000)){ 'TL ['+$a+'] exit '+$p.ExitCode+' in '+$sw.ElapsedMilliseconds+' ms: '+((Get-Content $f,$e -ErrorAction SilentlyContinue | Select-Object -First 2) -join ' | ') } else { $p.Kill(); 'TL ['+$a+'] HANG (killed after 10 s)' } }; T '/FI \"IMAGENAME eq cmd.exe\"'; T '/NH'; T '/FI \"PID eq 4\" /NH'; T '/SVC'"#;
    let (c3, o3) = s.run_command(ps, &format!("powershell.exe -NoProfile -Command \"{tl}\""), 120).expect("tasklist variants");
    println!("tasklist variants exit {c3}:\n{o3}");
    let t0 = Instant::now();
    let tl = s.run_command(Path::new(&format!(r"{SYS32}\tasklist.exe")), "tasklist.exe /NH", 20);
    println!("tasklist piped directly after {:?}: {:?}", t0.elapsed(), tl.as_ref().map(|(c, o)| (*c, o.chars().take(200).collect::<String>())));
    let mut s = s;
    let outcomes = s.teardown();
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("DONE"), "{o}");
    assert!(!stray.exists(), "PowerShell wrote Microsoft\\ into the project folder");
}
/// M009 Step 6b manual-test bug: `git status` in a folder that is not a repository failed with
/// "failed to stat <dist>: Permission denied" because git walked above the workspace root.
/// GIT_CEILING_DIRECTORIES (parent of the workspace root) makes it answer "not a git repository"
/// and must still find repositories at the root and in subfolders.
#[test]
#[ignore = "host: git repository discovery"]
fn host_git_discovery_stops_at_the_workspace_root() {
    use crate::session::{Session, SessionOptions, teardown_problems};
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let top = project_tmp("m009-git-ceiling");
    let _ = std::fs::remove_dir_all(&top);
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let git_zip = [root.join(".tmp").join("s24").join("dl"), root.join(".tmp").join("m005-cache")]
        .into_iter()
        .map(|d| d.join(MINGIT_ASSET.filename))
        .find(|p| p.is_file())
        .expect("cached MinGit archive");
    let bin = debug_exe();
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();

    let git_exe = dist.join(r"tools\git\cmd\git.exe");
    let run = |s: &crate::session::Session, args: &[&str]| -> (u32, String) {
        let mut a = vec!["git.exe"];
        a.extend_from_slice(args);
        let (c, o) = s.run_command(&git_exe, &crate::join_win32_args(&a), 60).expect("run git");
        println!("git {args:?} -> {c}: {}", o.trim());
        (c, o)
    };
    let not_repo = |(c, o): (u32, String), what: &str| {
        assert_eq!(c, 128, "{what}: {o}");
        assert!(o.contains("not a git repository"), "{what}: {o}");
        assert!(!o.contains("Permission denied") && !o.contains("failed to stat"), "{what}: {o}");
    };

    // session 1: the workspace root (dist\workspace) is not a repository
    {
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin.clone());
        let mut s = Session::start(&opts).expect("session 1");
        crate::setup::install_mingit_core(&dist, &git_zip).expect("install git");
        let x = s.drive_root.clone();
        let ws = dist.join("workspace");
        std::fs::create_dir_all(ws.join("prj1")).unwrap();
        std::fs::create_dir_all(ws.join("nested").join("sub")).unwrap();
        not_repo(run(&s, &["-C", &format!("{x}prj1"), "status"]), "(a) empty folder");
        not_repo(run(&s, &["-C", &x, "status"]), "(a) workspace root");
        let (c, o) = run(&s, &["init", &format!("{x}nested")]);
        assert_eq!(c, 0, "{o}");
        for sub in ["nested", r"nested\sub"] {
            let (c, o) = run(&s, &["-C", &format!("{x}{sub}"), "status"]);
            assert_eq!(c, 0, "(c) nested repo from {sub}: {o}");
        }
        let (c, o) = run(&s, &["-C", &format!("{x}prj1"), "status"]);
        assert_eq!(c, 128, "a sibling of the nested repo is still not a repository: {o}");
        let outcomes = s.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    }

    // session 2: the workspace root itself is a repository, with a subfolder
    {
        let ws2 = dist.join("workspace").join("repows");
        std::fs::create_dir_all(ws2.join("sub")).unwrap();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin.clone());
        opts.workspace = Some(ws2.to_string_lossy().into_owned());
        let mut s = Session::start(&opts).expect("session 2");
        let x = s.drive_root.clone();
        let (c, o) = run(&s, &["init", &x]);
        assert_eq!(c, 0, "{o}");
        for sub in ["", "sub"] {
            let (c, o) = run(&s, &["-C", &format!("{x}{sub}"), "status"]);
            assert_eq!(c, 0, "(b) repo at the workspace root, from `{sub}`: {o}");
        }
        let outcomes = s.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    }
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
}
/// The JavaScript run by node inside the sandbox for [`host_claude_powershell_wrapper_spawned_like_claude_does`]: it
/// starts Claude Code's PowerShell wrapper the way claude.exe does (Node `child_process`, the task output file as
/// stdout/stderr or the cmd.exe launcher with all three streams NUL) and prints one `VARIANT <name> exit <code>` line.
const CLAUDE_WRAP_JS: &str = r#"
const {spawn}=require('child_process'),fs=require('fs'),os=require('os'),path=require('path');
const ps='C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const cmdexe='C:\\WINDOWS\\System32\\cmd.exe';
const IB="try { $PSDefaultParameterValues['Out-File:Encoding'] = 'utf8' } catch {}; if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') { try { $OutputEncoding = [System.Text.UTF8Encoding]::new() } catch {}; if ($null -ne $PSStyle) { try { $PSStyle.OutputRendering = 'PlainText' } catch {} } }; ";
const tmp=os.tmpdir(); const dir=path.join(tmp,'claude'); fs.mkdirSync(dir,{recursive:true});
const pwdFile=path.join(dir,'claude-pwd-ps-1');
const wrap=(user)=>IB+user+"\n; $_ec = if ($null -ne $LASTEXITCODE) { $LASTEXITCODE } elseif ($?) { 0 } else { 1 }\n; (Get-Location).Path | Out-File -FilePath '"+pwdFile+"' -Encoding utf8 -NoNewline\n; if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') { $host.SetShouldExit($_ec) } else { exit $_ec }";
const run=(name,cmd,launcher)=>new Promise(res=>{
  const out=path.join(tmp,'task-'+name+'.output');
  let child;
  if(launcher){
    const inner='"'+ps+'" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT = $null; Invoke-Expression -Command $__claudeCodeScript"';
    const line='""C:\\WINDOWS\\System32\\chcp.com" 65001 >nul & '+inner+' > "'+out+'" 2>&1"';
    child=spawn(cmdexe,['/d','/s','/c',line],{cwd:process.cwd(),env:Object.assign({},process.env,{CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT:wrap(cmd)}),stdio:['ignore','ignore','ignore'],windowsVerbatimArguments:true,windowsHide:true});
  } else {
    const fd=fs.openSync(out,'w');
    child=spawn(ps,['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-Command',wrap(cmd)],{cwd:process.cwd(),env:process.env,stdio:['ignore',fd,fd],windowsHide:true});
  }
  child.on('error',e=>{console.log('VARIANT',name,'error',e.code);res();});
  child.on('exit',(code)=>{setTimeout(()=>{let t='';try{t=fs.readFileSync(out,'utf8')}catch(e){t='<'+e.code+'>'};console.log('VARIANT',name,'exit',code,'out',JSON.stringify(t.slice(0,80)));res();},200);});
});
(async()=>{
  console.log('ENV launcher-switch='+process.env.CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER);
  await run('direct-output','Write-Output hi',false);
  await run('direct-native','whoami',false);
  await run('direct-native-3','cmd /c exit 3',false);
  await run('direct-failure','Write-Error boom',false);
  await run('launcher-output','Write-Output hi',true);
  await run('launcher-native','whoami',true);
})();
"#;

/// Claude Code's "Exit code 5" (M009 acceptance fix 5), measured in a real session with Claude's own wrapper
/// (claude.exe 2.1.337, `Pkd` + launcher `E6t`): started directly (stdout = the output file) every exit code is the
/// command's; through the cmd.exe launcher (`cmd /d /s /c "chcp ... & powershell ... > file 2>&1"`, all three streams
/// NUL) cmd.exe itself ends with 0xC0000005 (its low byte is the 5 Claude shows), whatever the command did. The
/// session environment carries `CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER=1`, which makes Claude start PowerShell
/// directly. The launcher result is printed, not asserted (it documents the crash).
#[test]
#[ignore = "host: claude powershell wrapper"]
fn host_claude_powershell_wrapper_spawned_like_claude_does() {
    use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET};
    use crate::session::{Session, SessionOptions, teardown_problems};
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cache = root.join(".tmp").join("m005-cache");
    let (node, lic) = (cache.join(NODE_ASSET.filename), cache.join(NODE_LICENSE_ASSET.filename));
    assert!(node.is_file() && lic.is_file(), "offline cache incomplete");
    let top = project_tmp("m009-claude-ps-node");
    let _ = std::fs::remove_dir_all(&top);
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    crate::setup::install_node(&dist, &node, &lic).expect("install node");
    let bin = debug_exe();
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(bin);
    let mut s = Session::start(&opts).expect("session");
    let x = s.drive_root.clone();
    std::fs::create_dir_all(dist.join("workspace").join("prj1")).unwrap();
    std::fs::write(dist.join("workspace").join("run.js"), CLAUDE_WRAP_JS).unwrap();
    let node_exe = dist.join("tools").join("node").join("node.exe");
    let cl = crate::join_win32_args(&["node.exe", &format!("{x}run.js")]);
    let (c, o) = s.run_command(&node_exe, &cl, 120).expect("node run");
    println!("node exit {c}:\n{o}");
    let outcomes = s.teardown();
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();

    assert_eq!(c, 0, "{o}");
    assert!(o.contains("ENV launcher-switch=1"), "the sandbox environment must carry CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER=1: {o}");
    let exit_of = |name: &str| -> Option<String> {
        o.lines().find_map(|l| l.strip_prefix(&format!("VARIANT {name} exit "))).map(|r| r.split_whitespace().next().unwrap_or("").to_string())
    };
    for (name, want) in [("direct-output", "0"), ("direct-native", "0"), ("direct-native-3", "3"), ("direct-failure", "1")] {
        assert_eq!(exit_of(name).as_deref(), Some(want), "{name}: Claude's wrapper, started directly, must give the command's exit code: {o}");
    }
}
/// M010 Step 6 measurement driver (not a pass/fail test): starts a real session with git and python installed,
/// copies `.tmp\step6\scripts\*` to `X:\s6\` and runs `CODESBX_STEP6` = `<ps|py>|<file>|<args>` inside, printing the
/// output. Used for the process-start, git-launcher, per-file and cmd-crash measurements and for `bench.ps1`.
#[test]
#[ignore = "host: step 6 measurements"]
fn host_step6_measure() {
    use crate::session::{Session, SessionOptions, teardown_problems};
    let Ok(spec) = std::env::var("CODESBX_STEP6") else { return };
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let py_tar = root.join(".tmp").join("m005-cache").join(PYTHON_ASSET.filename);
    let git_zip = root.join(".tmp").join("s24").join("dl").join(MINGIT_ASSET.filename);
    let top = project_tmp("step6-run");
    let _ = std::fs::remove_dir_all(&top);
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let bin = debug_exe();
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(bin);
    let s = Session::start(&opts).expect("session");
    crate::setup::install_python(&dist, &py_tar).expect("install python");
    crate::setup::install_mingit_core(&dist, &git_zip).expect("install git");
    if spec.starts_with("node|") {
        use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET};
        let cache = root.join(".tmp").join("m005-cache");
        crate::setup::install_node(&dist, &cache.join(NODE_ASSET.filename), &cache.join(NODE_LICENSE_ASSET.filename)).expect("install node");
    }
    let x = s.drive_root.clone();
    let wsdir = dist.join("workspace").join("s6");
    std::fs::create_dir_all(&wsdir).unwrap();
    for e in std::fs::read_dir(root.join(".tmp").join("step6").join("scripts")).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), wsdir.join(e.file_name())).unwrap();
    }
    let mut it = spec.splitn(3, '|');
    let (kind, file, args) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap_or(""));
    let script = format!("{x}s6\\{file}");
    let (exe, cl) = if kind == "node" {
        (dist.join(r"tools\node\node.exe"), format!("node.exe {script} {args}"))
    } else if kind == "py" {
        (dist.join(r"tools\python\python.exe"), format!("python.exe {script} {args}"))
    } else {
        (
            PathBuf::from(PS),
            format!("powershell.exe -NoProfile -ExecutionPolicy Bypass -File {script} {args}"),
        )
    };
    let secs: u64 = std::env::var("CODESBX_STEP6_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(900);
    let r = s.run_command(&exe, &cl, secs);
    let mut s = s;
    let outcomes = s.teardown();
    match r {
        Ok((c, o)) => println!("STEP6 exit {c}\n{o}\nSTEP6 END"),
        Err(e) => println!("STEP6 ERROR {e}"),
    }
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
}
const GIT_BARE_CHECK_PS1: &str = r##"
$ErrorActionPreference = 'Continue'
$bad = 0
$env:GIT_AUTHOR_NAME='t'; $env:GIT_COMMITTER_NAME='t'; $env:GIT_AUTHOR_EMAIL='t@example.invalid'; $env:GIT_COMMITTER_EMAIL='t@example.invalid'
function Chk([string]$n, [bool]$ok, $d) { if (-not $ok) { $script:bad++ }; "CHK {0} {1}: {2}" -f ($(if ($ok) { 'PASS' } else { 'FAIL' })), $n, ("$d" -replace "[\r\n]+", ' / ') }
$src = (Get-Command git.exe).Source
Chk 'bare git is the launcher' ($src -like '*\tools\gitshim\git.exe') $src
$o = git --version 2>&1; Chk 'git --version' ($LASTEXITCODE -eq 0) $o
$o = git config --get core.fscache 2>&1; Chk 'seeded core.fscache' ("$o".Trim() -eq 'true') $o
$o = git --exec-path 2>&1; Chk 'exec path exists' (Test-Path -LiteralPath "$o") $o
New-Item -ItemType Directory -Force X:\g1 | Out-Null
$o = git init -q X:\g1 2>&1; Chk 'init' ($LASTEXITCODE -eq 0) $o
$o = git -C X:\g1 rev-parse --show-ref-format 2>&1; Chk 'reftable' ("$o".Trim() -eq 'reftable') $o
Set-Content -Path X:\g1\a.txt -Value one
git -C X:\g1 add a.txt 2>&1 | Out-Null
$o = git -C X:\g1 commit -q -m first 2>&1; Chk 'commit' ($LASTEXITCODE -eq 0) $o
Set-Content -Path X:\g1\.git\hooks\pre-commit -Value "#!/bin/sh`necho ran > .git/hook-ran.txt`nexit 1`n" -Encoding ASCII
Set-Content -Path X:\g1\a.txt -Value two
git -C X:\g1 add a.txt 2>&1 | Out-Null
$o = git -C X:\g1 commit -q -m blocked 2>&1
Chk 'pre-commit hook runs and blocks' (($LASTEXITCODE -ne 0) -and (Test-Path X:\g1\.git\hook-ran.txt)) "exit $LASTEXITCODE $o"
Remove-Item X:\g1\.git\hooks\pre-commit
git -C X:\g1 config alias.hi '!echo ok'
$o = git -C X:\g1 hi 2>&1; Chk '! alias (sh.exe)' ("$o".Trim() -eq 'ok') $o
$o = git clone -q X:\g1 X:\g2 2>&1; Chk 'local clone' ($LASTEXITCODE -eq 0 -and (Test-Path X:\g2\a.txt)) $o
"protocol=https`nhost=example.invalid`nusername=u`npassword=p`n`n" | git -c credential.helper="store --file=X:/g1/cred" credential approve 2>&1 | Out-Null
$o = "protocol=https`nhost=example.invalid`n`n" | git -c credential.helper="store --file=X:/g1/cred" credential fill 2>&1
Chk 'credential helper (store) via git-core' ("$o" -match 'password=p') $o
New-Item -ItemType Directory -Force X:\g3 | Out-Null
$o = git -C X:\g3 status 2>&1; Chk 'non-repo folder: 128 not a git repository (ceiling)' (($LASTEXITCODE -eq 128) -and ("$o" -match 'not a git repository')) "exit $LASTEXITCODE $o"
$o = git -C X:\g1 status --porcelain 2>&1; Chk 'status clean after hook run' ($LASTEXITCODE -eq 0) $o
"BAD=$bad"
"##;

/// M010 Step 6 (v0.1.6: the bare `git` is the `tools\gitshim` launcher, which starts the real `ucrt64\bin\git.exe`): a bare `git`
/// must still do everything the launcher did (hooks and `!` aliases through sh.exe, local clone, credential helper
/// from git-core, repository discovery stop at the workspace root) and the seeded `core.fscache` must be active.
#[test]
#[ignore = "host: git by bare name"]
fn host_git_bare_name_uses_the_real_binary() {
    use crate::session::{Session, SessionOptions, teardown_problems};
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let git_zip = [root.join(".tmp").join("s24").join("dl"), root.join(".tmp").join("m005-cache")]
        .into_iter()
        .map(|d| d.join(MINGIT_ASSET.filename))
        .find(|p| p.is_file())
        .expect("cached MinGit archive");
    let top = project_tmp("step6-git-bare");
    let _ = std::fs::remove_dir_all(&top);
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let bin = debug_exe();
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(bin);
    let mut s = Session::start(&opts).expect("session");
    crate::setup::install_mingit_core(&dist, &git_zip).expect("install git");
    let ws = dist.join("workspace");
    std::fs::write(ws.join("gitcheck.ps1"), GIT_BARE_CHECK_PS1).unwrap();
    let x = s.drive_root.clone();
    let cl = format!("powershell.exe -NoProfile -ExecutionPolicy Bypass -File {x}gitcheck.ps1");
    let r = s.run_command(Path::new(PS), &cl, 180);
    let outcomes = s.teardown();
    let (c, o) = r.expect("run check");
    println!("exit {c}\n{o}");
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("BAD=0") && !o.contains("CHK FAIL"), "{o}");
    assert!(o.contains("CHK PASS bare git is the launcher"), "{o}");
}

const GIT_IDENTITY_CHECK_PS1: &str = r##"
$ErrorActionPreference = 'Continue'
$bad = 0
function Chk([string]$n, [bool]$ok, $d) { if (-not $ok) { $script:bad++ }; "CHK {0} {1}: {2}" -f ($(if ($ok) { 'PASS' } else { 'FAIL' })), $n, ("$d" -replace "[\r\n]+", ' / ') }
New-Item -ItemType Directory -Force X:\i1 | Out-Null
git init -q X:\i1 2>&1 | Out-Null
$o = git -C X:\i1 commit -q --allow-empty -m x 2>&1; Chk 'default identity commit' ($LASTEXITCODE -eq 0) $o
$o = git -C X:\i1 log -1 --format='%an <%ae>|%cn <%ce>' 2>&1; Chk 'default author is user <user@code-sbx>' ("$o".Trim() -eq 'user <user@code-sbx>|user <user@code-sbx>') $o
New-Item -ItemType Directory -Force X:\i0 | Out-Null
$o = git init X:\i0 2>&1 | Out-String; Chk 'git init prints no hint' (($o -notmatch 'hint:') -and ($o -match 'Initialized')) $o
$o = git var GIT_PAGER 2>&1; Chk 'default pager is cat' ("$o".Trim() -eq 'cat') $o
git config --global core.pager more 2>&1 | Out-Null
$o = git var GIT_PAGER 2>&1; Chk 'own core.pager wins' ("$o".Trim() -eq 'more') $o
git config --global --unset core.pager 2>&1 | Out-Null
git config --global user.name me 2>&1 | Out-Null
New-Item -ItemType Directory -Force X:\i2 | Out-Null
git init -q X:\i2 2>&1 | Out-Null
$o = git -C X:\i2 commit -q --allow-empty -m x 2>&1; Chk 'own identity commit' ($LASTEXITCODE -eq 0) $o
$o = git -C X:\i2 log -1 --format='%an <%ae>' 2>&1; Chk 'own name wins, default email stays' ("$o".Trim() -eq 'me <user@code-sbx>') $o
"BAD=$bad"
"##;

/// A first commit inside the sandbox gets the default author `user <user@code-sbx>`; a name set with
/// `git config --global` wins.
#[test]
#[ignore = "host: git default identity"]
fn host_git_default_identity_and_user_override() {
    use crate::session::{Session, SessionOptions, teardown_problems};
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let git_zip = [root.join(".tmp").join("s24").join("dl"), root.join(".tmp").join("m005-cache")]
        .into_iter()
        .map(|d| d.join(MINGIT_ASSET.filename))
        .find(|p| p.is_file())
        .expect("cached MinGit archive");
    let top = project_tmp("git-identity");
    let _ = std::fs::remove_dir_all(&top);
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let bin = debug_exe();
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(bin);
    let mut s = Session::start(&opts).expect("session");
    crate::setup::install_mingit_core(&dist, &git_zip).expect("install git");
    let ws = dist.join("workspace");
    std::fs::write(ws.join("gitident.ps1"), GIT_IDENTITY_CHECK_PS1).unwrap();
    let x = s.drive_root.clone();
    let cl = format!("powershell.exe -NoProfile -ExecutionPolicy Bypass -File {x}gitident.ps1");
    let r = s.run_command(Path::new(PS), &cl, 180);
    let outcomes = s.teardown();
    let (c, o) = r.expect("run check");
    println!("exit {c}\n{o}");
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
    assert_eq!(c, 0, "{o}");
    assert!(o.contains("BAD=0") && !o.contains("CHK FAIL"), "{o}");
    assert!(o.contains("CHK PASS default author is user <user@code-sbx>"), "{o}");
    assert!(o.contains("CHK PASS own name wins"), "{o}");
    assert!(o.contains("CHK PASS git init prints no hint"), "{o}");
    assert!(o.contains("CHK PASS default pager is cat"), "{o}");
    assert!(o.contains("CHK PASS own core.pager wins"), "{o}");
}

/// M011 Step 2b items 6b/6c, run inside the sandbox (base Python and a venv): multiprocessing works with the
/// product sitecustomize (Pool, Manager, ProcessPoolExecutor, `compileall -j 0`), and https works with the
/// stdlib (urllib, http.client) through SSL_CERT_FILE.
const PY_CHECK: &str = r#"
import os, sys, time, subprocess

def sq(x):
    return x * x

def chk(name, f):
    t = time.time()
    try:
        print(f"CHK PASS {name}: {f()} ({time.time() - t:.1f} s)", flush=True)
    except BaseException as e:
        print(f"CHK FAIL {name}: {type(e).__name__}: {str(e)[:300]}", flush=True)

def pool():
    import multiprocessing as mp
    with mp.Pool(4) as p:
        r = sum(p.map(sq, range(100)))
    assert r == 328350, r
    return r

def manager():
    import multiprocessing as mp
    with mp.Manager() as m:
        d = m.dict(); d["a"] = 1; l = m.list([1, 2]); l.append(3)
        r = (dict(d), list(l))
    assert r == ({"a": 1}, [1, 2, 3]), r
    return r

def ppe():
    from concurrent.futures import ProcessPoolExecutor
    with ProcessPoolExecutor(3) as ex:
        r = sum(ex.map(sq, range(50)))
    assert r == 40425, r
    return r

def compileall_j0():
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ctree-" + str(os.getpid()))
    os.makedirs(d, exist_ok=True)
    for i in range(60):
        with open(os.path.join(d, f"m{i}.py"), "w") as f:
            f.write(f"def f{i}(x):\n    return x + {i}\n")
    r = subprocess.run([sys.executable, "-m", "compileall", "-q", "-j", "0", d], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, (r.returncode, r.stdout[-300:], r.stderr[-300:])
    n = len(os.listdir(os.path.join(d, "__pycache__")))
    assert n == 60, n
    return f"exit 0, {n} pyc"

def address():
    import multiprocessing.connection as c
    a = c.arbitrary_address("AF_PIPE")
    assert a.startswith("\\\\.\\pipe\\LOCAL\\pyc-"), a
    import sitecustomize
    return sitecustomize.__file__

def https_urllib():
    import urllib.request
    return urllib.request.urlopen("https://example.com", timeout=30).status

def https_httpclient():
    import http.client
    c = http.client.HTTPSConnection("example.com", timeout=30)
    c.request("GET", "/")
    return c.getresponse().status

def stores():
    import ssl
    return (os.environ.get("SSL_CERT_FILE"), ssl.create_default_context().cert_store_stats())

if __name__ == "__main__":
    print("PY", sys.executable, sys.prefix, flush=True)
    for name, f in [("sitecustomize + LOCAL address", address), ("Pool map", pool), ("Manager", manager),
                    ("ProcessPoolExecutor", ppe), ("compileall -j 0", compileall_j0), ("cert stores", stores),
                    ("https urllib", https_urllib), ("https http.client", https_httpclient)]:
        chk(name, f)
"#;

const PY_CHECK_PS1: &str = r#"
$ErrorActionPreference = 'Continue'
"SSL_CERT_FILE=$env:SSL_CERT_FILE"
"== base python"
python X:\pycheck.py 2>&1 | ForEach-Object { "$_" }
"== venv"
python -m venv X:\venv1 2>&1 | ForEach-Object { "$_" }
"venv exit $LASTEXITCODE"
X:\venv1\Scripts\python.exe X:\pycheck.py 2>&1 | ForEach-Object { "$_" }
"== other tools with SSL_CERT_FILE set"
$c = curl.exe -s -o NUL -w '%{http_code}' https://example.com; "curl $LASTEXITCODE $c"
if ($LASTEXITCODE -eq 0 -and $c -eq '200') { 'CHK PASS curl https' } else { 'CHK FAIL curl https' }
$g = git ls-remote https://github.com/git/git.git HEAD 2>&1 | Out-String; "git $LASTEXITCODE $g"
if ($LASTEXITCODE -eq 0) { 'CHK PASS git https' } else { 'CHK FAIL git https' }
$node = Get-Command node.exe -ErrorAction SilentlyContinue
if ($node) {
  $n = & $node.Source -e "require('https').get('https://example.com',r=>{console.log(r.statusCode)}).on('error',e=>console.log('ERR '+e.message))" 2>&1 | Out-String
  "node $n"
  if ($n.Trim() -eq '200') { 'CHK PASS node https' } else { 'CHK FAIL node https' }
} else { 'node not on PATH (skipped)' }
"#;

#[test]
#[ignore = "host: python multiprocessing + https in a session (headless, internet)"]
fn host_python_multiprocessing_and_https_in_a_session() {
    use crate::session::{Session, SessionOptions, teardown_problems};
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cache = root.join(".tmp").join("m005-cache");
    let py_tar = cache.join(PYTHON_ASSET.filename);
    let git_zip = root.join(".tmp").join("s24").join("dl").join(MINGIT_ASSET.filename);
    let top = project_tmp("m011-python");
    let _ = std::fs::remove_dir_all(&top);
    let _tmp = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let bin = debug_exe();
    // the tools before the session, so the session env sees the CA file (grants first: the installs inherit them)
    let (ac, _) = ensure_appcontainer_profile().unwrap();
    stamp_dist_acls(&dist, &ac).unwrap();
    crate::setup::install_python(&dist, &py_tar).unwrap();
    crate::setup::install_mingit_core(&dist, &git_zip).unwrap();
    let node = cache.join(crate::download::NODE_ASSET.filename);
    let lic = cache.join(crate::download::NODE_LICENSE_ASSET.filename);
    if node.is_file() && lic.is_file() {
        crate::setup::install_node(&dist, &node, &lic).unwrap();
    }
    // an install made before this step has the old file: the launch must put the current one in place
    let site = dist.join(r"tools\python\Lib\sitecustomize.py");
    std::fs::write(&site, "import nt\n").unwrap();
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(bin);
    let mut s = Session::start(&opts).expect("session");
    let restaged = std::fs::read(&site).unwrap() == crate::setup::SITECUSTOMIZE_PY.as_bytes();
    let ws = dist.join("workspace");
    std::fs::write(ws.join("pycheck.py"), PY_CHECK).unwrap();
    std::fs::write(ws.join("pycheck.ps1"), PY_CHECK_PS1).unwrap();
    let x = s.drive_root.clone();
    let mut node_path = String::new();
    if dist.join(r"tools\node\node.exe").is_file() {
        node_path = format!("$env:PATH = '{};' + $env:PATH; ", dist.join(r"tools\node").display());
    }
    let cl = format!("powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"{node_path}& {x}pycheck.ps1\"");
    let r = s.run_command(Path::new(PS), &cl, 600);
    let outcomes = s.teardown();
    let (c, o) = r.expect("run check");
    println!("exit {c}\n{o}");
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
    assert!(restaged, "the launch re-staged sitecustomize.py");
    assert!(o.contains(r"SSL_CERT_FILE=") && o.contains("cacert.pem"), "{o}");
    assert!(!o.contains("CHK FAIL"), "{o}");
    // 8 Python checks twice (base and venv) + curl + git (+ node)
    assert!(o.matches("CHK PASS").count() >= 18, "{o}");
    assert!(o.contains("venv1"), "{o}");
}

// ------------------------------------------------------------------ S36 (measurements, no product change)

/// Probe for the nested-job breakaway test. `main` runs as a direct member of the session job only; it creates a
/// nested job with the libuv flags 0x3C00, starts `child` into it, and `child` starts two grandchildren (one with
/// CREATE_BREAKAWAY_FROM_JOB, one plain). Results are printed as `KEY field=value` lines; the host adds the
/// outer-job and teardown columns.
const S36_NESTED_PY: &str = r#"
import ctypes, sys, time, os
from ctypes import wintypes as w
k = ctypes.WinDLL('kernel32', use_last_error=True)
role, tag = sys.argv[1], sys.argv[2]
HERE = os.path.abspath(__file__)
WS = os.path.dirname(HERE)
PY = sys.executable
NOWIN, BRK, SUSP = 0x08000000, 0x01000000, 4
class PI(ctypes.Structure):
    _fields_ = [('hProcess', w.HANDLE), ('hThread', w.HANDLE), ('dwProcessId', w.DWORD), ('dwThreadId', w.DWORD)]
class SI(ctypes.Structure):
    _fields_ = [('cb', w.DWORD), ('r', w.LPWSTR), ('d', w.LPWSTR), ('t', w.LPWSTR), ('x', w.DWORD), ('y', w.DWORD),
                ('xs', w.DWORD), ('ys', w.DWORD), ('xc', w.DWORD), ('yc', w.DWORD), ('fa', w.DWORD), ('fl', w.DWORD),
                ('sw', w.WORD), ('cb2', w.WORD), ('r2', ctypes.c_void_p), ('hi', w.HANDLE), ('ho', w.HANDLE), ('he', w.HANDLE)]
class BASIC(ctypes.Structure):
    _fields_ = [('a', ctypes.c_int64), ('b', ctypes.c_int64), ('LimitFlags', w.DWORD), ('mn', ctypes.c_size_t),
                ('mx', ctypes.c_size_t), ('ap', w.DWORD), ('af', ctypes.c_size_t), ('pc', w.DWORD), ('sc', w.DWORD)]
class EXT(ctypes.Structure):
    _fields_ = [('Basic', BASIC), ('io', ctypes.c_uint64 * 6), ('pm', ctypes.c_size_t), ('jm', ctypes.c_size_t),
                ('ppm', ctypes.c_size_t), ('pjm', ctypes.c_size_t)]
k.CreateProcessW.argtypes = [w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, w.BOOL, w.DWORD, ctypes.c_void_p,
                             w.LPCWSTR, ctypes.POINTER(SI), ctypes.POINTER(PI)]
k.CreateJobObjectW.restype = w.HANDLE
k.CreateJobObjectW.argtypes = [ctypes.c_void_p, w.LPCWSTR]
k.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
k.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
k.ResumeThread.argtypes = [w.HANDLE]
k.OpenProcess.restype = w.HANDLE
k.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
k.IsProcessInJob.argtypes = [w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL)]

def log(s):
    print(s, flush=True)

def spawn(cmd, flags):
    si = SI(); si.cb = ctypes.sizeof(si); pi = PI()
    buf = ctypes.create_unicode_buffer(cmd)
    ok = k.CreateProcessW(None, buf, None, None, False, flags | NOWIN, None, None, ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        return 0, ctypes.get_last_error(), None
    return pi.dwProcessId, 0, pi

SLEEP = '"%s" -c "import time; time.sleep(120)"' % PY
CHILD_FILE = os.path.join(WS, 's36-%s-child.txt' % tag)

if role == 'main':
    pid, err, pi = spawn(SLEEP, BRK)
    log('DIRECT_BREAKAWAY pid=%d err=%d' % (pid, err))
    nj = k.CreateJobObjectW(None, None)
    ext = EXT()
    ext.Basic.LimitFlags = 0x3C00
    ok = k.SetInformationJobObject(nj, 9, ctypes.byref(ext), ctypes.sizeof(ext))
    log('NESTED_JOB created=%d set_ok=%d set_err=%d flags=0x%X' % (1 if nj else 0, ok, ctypes.get_last_error() if not ok else 0, ext.Basic.LimitFlags))
    cpid, err, cpi = spawn('"%s" -u "%s" child %s' % (PY, HERE, tag), SUSP)
    a_ok, a_err = 0, 0
    if cpi:
        a_ok = k.AssignProcessToJobObject(nj, cpi.hProcess)
        a_err = 0 if a_ok else ctypes.get_last_error()
        k.ResumeThread(cpi.hThread)
    log('CHILD pid=%d err=%d assign_ok=%d assign_err=%d' % (cpid, err, a_ok, a_err))
    t0 = time.time()
    txt = ''
    while time.time() - t0 < 60:
        if os.path.exists(CHILD_FILE):
            txt = open(CHILD_FILE).read()
            if 'GB ' in txt and txt.endswith('\n'):
                break
        time.sleep(0.2)
    for line in txt.splitlines():
        log('CHILDFILE ' + line)
        key, rest = line.split(' ', 1)
        gpid = int(rest.split('pid=')[1].split()[0])
        if gpid:
            h = k.OpenProcess(0x1000, False, gpid)
            n, a = w.BOOL(), w.BOOL()
            ok1 = k.IsProcessInJob(h, nj, ctypes.byref(n)) if h else 0
            ok2 = k.IsProcessInJob(h, None, ctypes.byref(a)) if h else 0
            log('NESTED_CHECK_%s pid=%d opened=%d in_nested=%d any_job=%d' % (key, gpid, 1 if h else 0, n.value if ok1 else -1, a.value if ok2 else -1))
    h = k.OpenProcess(0x1000, False, cpid)
    n = w.BOOL()
    ok1 = k.IsProcessInJob(h, nj, ctypes.byref(n)) if h else 0
    log('NESTED_CHECK_CHILD pid=%d in_nested=%d' % (cpid, n.value if ok1 else -1))
    log('READY')
    time.sleep(90)
else:
    ga = spawn(SLEEP, BRK)
    gb = spawn(SLEEP, 0)
    tmp = CHILD_FILE + '.tmp'
    with open(tmp, 'w') as f:
        f.write('GA pid=%d err=%d\nGB pid=%d err=%d\n' % (ga[0], ga[1], gb[0], gb[1]))
    os.replace(tmp, CHILD_FILE)
    time.sleep(100)
"#;

/// Probe for the Global\ namespace test: creates a mutex and a file mapping under `Global\`, `Local\` and a plain
/// name, prints the result and the object's NT path (NtQueryObject ObjectNameInformation), tries to open two
/// host-created mutexes (control), waits for the done file and closes everything.
const S36_NAMES_PY: &str = r#"
import ctypes, sys, time, os
from ctypes import wintypes as w
k = ctypes.WinDLL('kernel32', use_last_error=True)
nt = ctypes.WinDLL('ntdll')
tag = sys.argv[1]
WS = os.path.dirname(os.path.abspath(__file__))
k.CreateMutexW.restype = w.HANDLE
k.CreateMutexW.argtypes = [ctypes.c_void_p, w.BOOL, w.LPCWSTR]
k.CreateFileMappingW.restype = w.HANDLE
k.CreateFileMappingW.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD, w.DWORD, w.DWORD, w.LPCWSTR]
k.OpenMutexW.restype = w.HANDLE
k.OpenMutexW.argtypes = [w.DWORD, w.BOOL, w.LPCWSTR]
k.CloseHandle.argtypes = [w.HANDLE]
nt.NtQueryObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.ULONG, ctypes.POINTER(w.ULONG)]

def log(s):
    print(s, flush=True)

def ntname(h):
    buf = ctypes.create_string_buffer(2048)
    n = w.ULONG()
    st = nt.NtQueryObject(h, 1, buf, 2048, ctypes.byref(n))
    if st != 0:
        return 'NtQueryObject status 0x%08X' % (st & 0xFFFFFFFF)
    ln = int.from_bytes(buf.raw[0:2], 'little')
    ptr = int.from_bytes(buf.raw[8:16], 'little')
    return ctypes.wstring_at(ptr, ln // 2) if ln else '(empty name)'

held = []
for prefix, suf in (('Global\\', 'g'), ('Local\\', 'l'), ('', 'n')):
    name = '%scodesbx-s36-%s-%s' % (prefix, tag, suf)
    h = k.CreateMutexW(None, False, name)
    e = ctypes.get_last_error()
    log('RES mutex name=%s ok=%d err=%d nt=%s' % (name, 1 if h else 0, e, ntname(h) if h else '-'))
    if h:
        held.append(h)
    name = '%scodesbx-s36-map-%s-%s' % (prefix, tag, suf)
    h = k.CreateFileMappingW(w.HANDLE(-1), None, 4, 0, 4096, name)
    e = ctypes.get_last_error()
    log('RES mapping name=%s ok=%d err=%d nt=%s' % (name, 1 if h else 0, e, ntname(h) if h else '-'))
    if h:
        held.append(h)
for name in ('Global\\codesbx-s36-hostg-%s' % tag, 'Local\\codesbx-s36-hostl-%s' % tag):
    h = k.OpenMutexW(0x00100000, False, name)
    e = ctypes.get_last_error()
    log('RES open_host_mutex name=%s ok=%d err=%d' % (name, 1 if h else 0, e))
    if h:
        held.append(h)
log('READY')
done = os.path.join(WS, 's36-%s.done' % tag)
t0 = time.time()
while not os.path.exists(done) and time.time() - t0 < 90:
    time.sleep(0.2)
for h in held:
    k.CloseHandle(h)
log('CLOSED %d' % len(held))
"#;

fn s36_tag() -> String {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{:08x}", (n as u64 ^ (u64::from(std::process::id()) << 20)) as u32)
}

/// A real session on a throw-away dist with the cached Python only (the caller holds the host locks).
fn s36_start(name: &str) -> (TmpGuard, PathBuf, crate::session::Session) {
    use crate::session::{Session, SessionOptions};
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let py_tar = root.join(".tmp").join("m005-cache").join(PYTHON_ASSET.filename);
    let top = project_tmp(name);
    let _ = std::fs::remove_dir_all(&top);
    let guard = TmpGuard(top.clone());
    let dist = top.join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let bin = debug_exe();
    let (ac, _) = ensure_appcontainer_profile().unwrap();
    stamp_dist_acls(&dist, &ac).unwrap();
    crate::setup::install_python(&dist, &py_tar).unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(bin);
    let s = Session::start(&opts).expect("session");
    (guard, dist, s)
}

/// Wait until the probe has printed `marker` (or ended, or `secs` passed); returns its output so far.
fn s36_wait_for(bg: &crate::session::BackgroundProcess, marker: &str, secs: u64) -> String {
    let t0 = Instant::now();
    while !bg.output_text().contains(marker) && bg.exit_code().is_none() && t0.elapsed() < Duration::from_secs(secs) {
        std::thread::sleep(Duration::from_millis(200));
    }
    bg.output_text()
}

/// `field=<n>` of the first output line that starts with `key `.
fn s36_field(out: &str, key: &str, field: &str) -> Option<i64> {
    let line = out.lines().find(|l| l.starts_with(&format!("{key} ")))?;
    let rest = line.split(&format!("{field}=")).nth(1)?;
    rest.split_whitespace().next()?.parse().ok()
}

/// Ends whatever of these processes is still running when it drops (survivors of a breakaway), by exact handle.
struct S36Kill(Vec<OwnedHandle>);

impl Drop for S36Kill {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Threading::TerminateProcess;
        for h in &self.0 {
            if unsafe { WaitForSingleObject(h.as_raw(), 0) } != 0 {
                unsafe { TerminateProcess(h.as_raw(), 1) };
            }
        }
    }
}

fn s36_open_process(pid: u32) -> Option<OwnedHandle> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
    OwnedHandle::from_raw(h)
}

/// S36 (1): nested job with the libuv flags inside the sandbox; where do a breakaway and a silent-breakaway
/// grandchild end up, and does the session teardown kill them?
#[test]
#[ignore = "host: S36 nested job breakaway (real session, project Python, measurement)"]
fn host_s36_nested_job_breakaway_is_measured() {
    use crate::session::teardown_problems;
    use windows_sys::Win32::System::JobObjects::IsProcessInJob;
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let (_g, dist, mut s) = s36_start("s36-nested");
    let tag = s36_tag();
    std::fs::write(dist.join("workspace").join("s36a.py"), S36_NESTED_PY).unwrap();
    let py = dist.join(r"tools\python\python.exe");
    let cl = format!("\"{}\" -u \"{}s36a.py\" main {tag}", py.display(), s.drive_root);
    let bg = s.spawn_background(&py, &cl, Path::new(&s.drive_root), &[]).expect("probe");
    let out = s36_wait_for(&bg, "READY", 90);
    println!("---- probe output ----\n{out}----------------------");

    // host side: outer-job membership by handle
    let mut rows: Vec<(&str, u32, OwnedHandle)> = Vec::new();
    let mut add = |name: &'static str, pid: i64| {
        if pid > 0 {
            if let Some(h) = s36_open_process(pid as u32) {
                rows.push((name, pid as u32, h));
            } else {
                println!("{name}: pid {pid} cannot be opened (already gone?)");
            }
        }
    };
    add("MAIN", i64::from(bg.pid));
    add("DIRECT", s36_field(&out, "DIRECT_BREAKAWAY", "pid").unwrap_or(0));
    add("CHILD", s36_field(&out, "CHILD", "pid").unwrap_or(0));
    add("GA", s36_field(&out, "CHILDFILE GA", "pid").unwrap_or(0));
    add("GB", s36_field(&out, "CHILDFILE GB", "pid").unwrap_or(0));
    let _kill = S36Kill(rows.iter().filter_map(|(_, p, _)| s36_open_process(*p)).collect());
    let mut outer: Vec<(&str, u32, i32)> = Vec::new();
    for (name, pid, h) in &rows {
        let mut b = 0i32;
        let ok = unsafe { IsProcessInJob(h.as_raw(), s.job.handle(), &raw mut b) };
        outer.push((name, *pid, if ok != 0 { b } else { -1 }));
    }
    let outcomes = s.teardown();
    let mut gone: Vec<(&str, bool)> = Vec::new();
    for (name, _, h) in &rows {
        gone.push((name, unsafe { WaitForSingleObject(h.as_raw(), 5000) } == 0));
    }
    drop(bg);
    drop(s);
    println!("---- S36 (1) host table ----");
    println!("DIRECT_BREAKAWAY (probe in our job only): {}", out.lines().find(|l| l.starts_with("DIRECT_BREAKAWAY")).unwrap_or("(missing)"));
    for ((name, pid, o), (_, g)) in outer.iter().zip(&gone) {
        let nested = s36_field(&out, &format!("NESTED_CHECK_{name}"), "in_nested");
        let any = s36_field(&out, &format!("NESTED_CHECK_{name}"), "any_job");
        println!("{name:<7} pid {pid:>6}  in_outer_job={o}  in_nested_job(probe)={nested:?}  in_any_job(probe)={any:?}  signalled_after_teardown={g}");
    }
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
    assert!(out.contains("READY"), "the probe did not finish its checks: {out}");
    assert_eq!(s36_field(&out, "DIRECT_BREAKAWAY", "err"), Some(5), "CREATE_BREAKAWAY_FROM_JOB from a process in only our job must give error 5: {out}");
    // measured S36: a nested job's breakaway flags only leave the NESTED job; the outer session job keeps every
    // descendant and ends it at teardown
    for name in ["CHILD", "GA", "GB"] {
        assert!(outer.iter().any(|(n, _, o)| *n == name && *o == 1), "{name} must stay in the outer job: {outer:?}");
        assert!(gone.iter().any(|(n, g)| *n == name && *g), "{name} must end with the session: {gone:?}");
    }
    assert_eq!(s36_field(&out, "NESTED_CHECK_GA", "in_nested"), Some(0));
    assert_eq!(s36_field(&out, "NESTED_CHECK_GB", "in_nested"), Some(0));
}

/// S36 (2): Global\ names from inside the AppContainer and what the host sees.
#[test]
#[ignore = "host: S36 Global\\ namespace (real session, project Python, measurement)"]
fn host_s36_global_namespace_is_measured() {
    use crate::session::teardown_problems;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Memory::{FILE_MAP_READ, OpenFileMappingW};
    use windows_sys::Win32::System::Threading::{CreateMutexW, OpenMutexW};
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let (_g, dist, mut s) = s36_start("s36-names");
    let tag = s36_tag();
    let ws = dist.join("workspace");
    std::fs::write(ws.join("s36b.py"), S36_NAMES_PY).unwrap();
    // host control mutexes (normal token): can the sandbox see a host object?
    let mut host_ctl: Vec<(String, Option<OwnedHandle>)> = Vec::new();
    for name in [format!(r"Global\codesbx-s36-hostg-{tag}"), format!(r"Local\codesbx-s36-hostl-{tag}")] {
        let w = crate::to_wide(&name);
        let h = unsafe { CreateMutexW(std::ptr::null(), 0, w.as_ptr()) };
        let err = if h.is_null() { last_win32_error() } else { "ok".into() };
        println!("host control CreateMutexW {name}: {err}");
        host_ctl.push((name, OwnedHandle::from_raw(h)));
    }
    let py = dist.join(r"tools\python\python.exe");
    let cl = format!("\"{}\" -u \"{}s36b.py\" {tag}", py.display(), s.drive_root);
    let bg = s.spawn_background(&py, &cl, Path::new(&s.drive_root), &[]).expect("probe");
    let out = s36_wait_for(&bg, "READY", 90);
    println!("---- probe output (inside the AppContainer) ----\n{out}----------------------");
    println!("---- S36 (2) host side, normal token ----");
    let mut host_seen = 0;
    for suf in ["g", "l", "n"] {
        for (kind, base) in [("mutex", format!("codesbx-s36-{tag}-{suf}")), ("mapping", format!("codesbx-s36-map-{tag}-{suf}"))] {
            for prefix in [r"Global\", r"Local\"] {
                let name = format!("{prefix}{base}");
                let w = crate::to_wide(&name);
                let r = if kind == "mutex" {
                    let h = unsafe { OpenMutexW(SYNCHRONIZE, 0, w.as_ptr()) };
                    if h.is_null() { format!("not opened, {}", last_win32_error()) } else { unsafe { CloseHandle(h) }; host_seen += 1; "OPENED".to_string() }
                } else {
                    let h = unsafe { OpenFileMappingW(FILE_MAP_READ, 0, w.as_ptr()) };
                    if h.is_null() { format!("not opened, {}", last_win32_error()) } else { unsafe { CloseHandle(h) }; host_seen += 1; "OPENED".to_string() }
                };
                println!("host Open{} {name}: {r}", if kind == "mutex" { "MutexW" } else { "FileMappingW" });
            }
        }
    }
    std::fs::write(ws.join(format!("s36-{tag}.done")), "x").unwrap();
    let out2 = s36_wait_for(&bg, "CLOSED", 30);
    let outcomes = s.teardown();
    drop(bg);
    drop(s);
    drop(host_ctl);
    println!("closed: {}", out2.lines().find(|l| l.starts_with("CLOSED")).unwrap_or("(no CLOSED line)"));
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
    assert!(out.contains("READY") && out2.contains("CLOSED"), "{out2}");
    println!("host opened {host_seen} of 12 attempts");
    // measured S36: every create succeeds inside and lands under the container's own object directory
    // (`Global\` is kept as a sub-name there); the host sees none of it
    assert_eq!(out.matches(" ok=1 err=0 nt=\\Sessions\\").count(), 6, "{out}");
    assert_eq!(out.matches("AppContainerNamedObjects").count(), 6, "{out}");
    assert_eq!(host_seen, 0, "the host must not see any sandbox object");
}