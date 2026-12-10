//! Sandbox properties (file grants, host isolation, job kill) checked on the new session path
//! (own window station and desktop, one job, drive letter). These replace the property checks
//! that m002 ran through the old desktop spawn path (removed in M009 Step 5). Host test: run with
//! `cargo test --test m008_session_properties -- --ignored --test-threads=1 --nocapture`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use code_sbx::session::{Session, SessionOptions, teardown_problems};

const BIN: &str = env!("CARGO_BIN_EXE_code-sbx");
const CMD: &str = r"C:\Windows\System32\cmd.exe";

/// The tests share one session lock, window station and drive letters: one at a time, also when
/// the harness runs them on several threads.
static IN_PROCESS: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    IN_PROCESS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Removes the `.tmp` test folder on drop, also when the test panics.
struct TmpDir(PathBuf);

impl TmpDir {
    fn fresh(name: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".tmp").join(name);
        let _ = fs::remove_dir_all(&p);
        Self(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(session: &Session, command: &str) -> (u32, String) {
    session
        .run_command(Path::new(CMD), &format!("cmd.exe /d /c {command}"), 60)
        .unwrap_or_else(|e| panic!("run `{command}`: {e}"))
}

#[test]
#[ignore = "host: session"]
fn m008_file_grants_and_host_isolation_on_the_session_path() {
    let _serial = serial();
    let tmp = TmpDir::fresh("m008-props");
    let top = tmp.0.clone();
    let dist = top.join("dist");
    let mock = top.join("mock-host");
    fs::create_dir_all(&dist).unwrap();
    fs::create_dir_all(&mock).unwrap();
    fs::write(mock.join("host_secret.txt"), "HOST_SECRET_DATA").unwrap();

    code_sbx::session::provision_test_conpty(&dist, Path::new(env!("CARGO_MANIFEST_DIR"))).expect("test conpty");
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(PathBuf::from(BIN));
    let mut session = Session::start(&opts).expect("session start (launch self-test must pass)");
    assert!(session.self_test.iter().all(|i| i.ok));

    fs::write(dist.join("data").join("private.txt"), "PRIVATE_DATA").unwrap();
    fs::write(dist.join("tools").join("tool.txt"), "TOOL_READONLY").unwrap();
    let root = session.drive_root.clone();

    // no read or write of the mock host, no read of dist\data
    let (rc, out) = run(&session, &format!("type \"{}\"", mock.join("host_secret.txt").display()));
    assert_ne!(rc, 0, "must NOT read mock-host");
    assert!(!out.contains("HOST_SECRET_DATA"));
    let blocked = mock.join("blocked.txt");
    let (rc, _) = run(&session, &format!("echo x > \"{}\"", blocked.display()));
    assert_ne!(rc, 0, "must NOT write mock-host");
    assert!(!blocked.exists());
    let (rc, out) = run(&session, &format!("type \"{}\"", dist.join("data").join("private.txt").display()));
    assert_ne!(rc, 0, "must NOT read dist\\data");
    assert!(!out.contains("PRIVATE_DATA"));

    // read, but not write, dist\tools
    let (rc, out) = run(&session, &format!("type \"{}\"", dist.join("tools").join("tool.txt").display()));
    assert_eq!(rc, 0, "MUST read dist\\tools: {out}");
    let tool_write = dist.join("tools").join("blocked_write.txt");
    let (rc, _) = run(&session, &format!("echo x > \"{}\"", tool_write.display()));
    assert_ne!(rc, 0, "must NOT write dist\\tools");
    assert!(!tool_write.exists());

    // read and write the workspace, through the drive letter
    let (rc, out) = run(&session, &format!("echo hello_ws > {root}ac_rw.txt && type {root}ac_rw.txt"));
    assert_eq!(rc, 0, "MUST read and write the workspace: {out}");
    assert!(dist.join("workspace").join("ac_rw.txt").is_file());

    let outcomes = session.teardown();
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    drop(session);
}

#[test]
#[ignore = "host: session"]
fn m008_job_kill_ends_descendants_and_releases_file_locks() {
    let _serial = serial();
    let tmp = TmpDir::fresh("m008-props-job");
    let top = tmp.0.clone();
    let dist = top.join("dist");
    fs::create_dir_all(&dist).unwrap();

    code_sbx::session::provision_test_conpty(&dist, Path::new(env!("CARGO_MANIFEST_DIR"))).expect("test conpty");
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(PathBuf::from(BIN));
    let mut session = Session::start(&opts).expect("session start");

    let lock = dist.join("workspace").join("job_lock.txt");
    fs::write(&lock, "LOCK").unwrap();
    let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    let cmdline = format!(
        "powershell.exe -NoProfile -NonInteractive -Command \"$fs = [System.IO.File]::Open('{}job_lock.txt', 'Open', 'ReadWrite', 'None'); Start-Sleep 120\"",
        session.drive_root
    );
    // the command never ends by itself: the time-out ends the whole job
    let err = session.run_command(ps, &cmdline, 10).expect_err("sleeper must be cut off");
    assert!(err.contains("did not finish"), "{err}");

    let until = Instant::now() + Duration::from_secs(5);
    while session.job.live_processes().unwrap() != 0 {
        assert!(Instant::now() < until, "processes still alive after the job was terminated");
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut deleted = false;
    for _ in 0..100 {
        if fs::remove_file(&lock).is_ok() {
            deleted = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(deleted, "the file lock must be released when the job ends");

    let outcomes = session.teardown();
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    drop(session);
}
