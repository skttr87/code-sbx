//! `code-sbx self-test --isolation` (M008 Step 6b): run the session orchestrator with the launch
//! self-test, one short non-interactive command and the IDE checks (`ide_selftest`: server in the job,
//! no debug port, clipboard read blocked), tear down, and print a report that Ihsan can paste from
//! another PC (console or remote desktop). Exit code 0 only when everything passed.

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RegGetValueW};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::WindowsAndMessaging::GetSystemMetrics;

use crate::desktop::{Station, compare_snapshots};
use crate::drive;
use crate::launch_check::CheckItem;
use crate::session::{Session, SessionOptions, UndoOutcome, teardown_problems};
use crate::to_wide;

const SM_REMOTESESSION: i32 = 0x1000;
const RRF_RT_REG_SZ: u32 = 0x2;
const RRF_RT_REG_DWORD: u32 = 0x10;
const NT_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const COMMAND_MARKER: &str = "CODESBX_ISOLATION_CMD_OK";

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ProcessIdToSessionId(process_id: u32, session_id: *mut u32) -> i32;
}

fn reg_value(name: &str, flags: u32, buf: &mut [u8]) -> Option<u32> {
    let sub = to_wide(NT_KEY);
    let val = to_wide(name);
    let mut len = buf.len() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            sub.as_ptr(),
            val.as_ptr(),
            flags,
            null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut len,
        )
    };
    (rc == 0).then_some(len)
}

fn reg_string(name: &str) -> Option<String> {
    let mut buf = [0u8; 256];
    let len = reg_value(name, RRF_RT_REG_SZ, &mut buf)? as usize;
    let wide: Vec<u16> = buf[..len.min(buf.len())]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|c| *c != 0)
        .collect();
    Some(String::from_utf16_lossy(&wide))
}

fn reg_dword(name: &str) -> Option<u32> {
    let mut buf = [0u8; 4];
    reg_value(name, RRF_RT_REG_DWORD, &mut buf)?;
    Some(u32::from_le_bytes(buf))
}

/// `10.0.<CurrentBuild>.<UBR> (<DisplayVersion>)`, read only from HKLM.
pub fn windows_build() -> String {
    let build = reg_string("CurrentBuild").unwrap_or_else(|| "?".into());
    let ubr = reg_dword("UBR").map_or_else(|| "?".to_string(), |u| u.to_string());
    match reg_string("DisplayVersion") {
        Some(v) if !v.is_empty() => format!("10.0.{build}.{ubr} ({v})"),
        _ => format!("10.0.{build}.{ubr}"),
    }
}

/// `(is_remote_session, session_id)` of this process.
pub fn session_kind() -> (bool, Option<u32>) {
    let remote = unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0;
    let mut sid = 0u32;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &raw mut sid) } != 0;
    (remote, ok.then_some(sid))
}

/// Everything the report prints.
pub struct IsolationReport {
    pub windows_build: String,
    pub remote_session: bool,
    pub session_id: Option<u32>,
    pub station: String,
    /// Launch self-test items plus the command item.
    pub items: Vec<CheckItem>,
    /// Why the session did not start, if it did not.
    pub start_error: Option<String>,
    pub teardown: Vec<UndoOutcome>,
    /// Checks after the teardown (H19 byte-identical, letter and label gone, ...).
    pub post: Vec<CheckItem>,
}

impl IsolationReport {
    pub fn failure_count(&self) -> usize {
        usize::from(self.start_error.is_some())
            + self.items.iter().filter(|i| !i.ok).count()
            + teardown_problems(&self.teardown).len()
            + self.post.iter().filter(|i| !i.ok).count()
            + usize::from(self.items.is_empty())
            + usize::from(self.post.is_empty())
    }

    pub fn passed(&self) -> bool {
        self.failure_count() == 0
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        let tag = |ok: bool| if ok { "PASS" } else { "FAIL" };
        s.push_str("code-sbx self-test --isolation\n");
        s.push_str(&format!("Windows build: {}\n", self.windows_build));
        let kind = if self.remote_session { "remote desktop (RDP)" } else { "console" };
        let id = self.session_id.map_or_else(|| "?".to_string(), |i| i.to_string());
        s.push_str(&format!("Session type: {kind}, session id {id}\n"));
        s.push_str(&format!("Window station: {}\n", self.station));
        s.push_str("Launch self-test:\n");
        if let Some(e) = &self.start_error {
            s.push_str(&format!("  [FAIL] session start: {e}\n"));
        }
        if self.items.is_empty() {
            s.push_str("  [FAIL] no self-test item ran\n");
        }
        for i in &self.items {
            s.push_str(&format!("  [{}] {}: {}\n", tag(i.ok), i.name, i.detail));
        }
        s.push_str("Teardown:\n");
        for o in &self.teardown {
            s.push_str(&format!("  [{}] {}\n", tag(o.result.is_ok()), o.line()));
        }
        s.push_str("Post-teardown checks:\n");
        for i in &self.post {
            s.push_str(&format!("  [{}] {}: {}\n", tag(i.ok), i.name, i.detail));
        }
        let n = self.failure_count();
        if n == 0 {
            s.push_str("Result: PASS\n");
        } else {
            s.push_str(&format!("Result: FAIL ({n} problem(s))\n"));
        }
        s
    }
}

fn check(name: &str, ok: bool, detail: impl Into<String>) -> CheckItem {
    CheckItem { name: name.to_string(), ok, detail: detail.into() }
}

/// The checks after the teardown: the station equals the baseline (H19 byte-identical), no ACE or
/// code-sbx desktop is left, the drive letter and label added by the session are gone.
fn post_checks(
    station: Option<&Station>,
    before: Option<&crate::desktop::Snapshot>,
    baseline_absent: bool,
    letter: Option<char>,
    letters_before: &BTreeSet<char>,
    labels_before: &BTreeSet<char>,
) -> Vec<CheckItem> {
    let mut v = Vec::new();
    match (station, before) {
        (Some(st), Some(b)) => {
            let r = st.snapshot().and_then(|now| {
                compare_snapshots(b, &now).map(|()| now.sddl_hash())
            });
            match r {
                Ok(h) => v.push(check(
                    "teardown.h19_byte_identical",
                    true,
                    format!("station SDDL and DACL equal the baseline (sddl hash {h})"),
                )),
                Err(e) => v.push(check("teardown.h19_byte_identical", false, e)),
            }
            let ours = st.count_ours();
            let desks = st.code_desktops();
            let ok = matches!((&ours, &desks), (Ok(0), Ok(0)));
            v.push(check(
                "teardown.station_clean",
                ok,
                format!("our ACE copies {ours:?}, code-sbx desktops {desks:?}"),
            ));
        }
        _ if baseline_absent => {
            // no station before the session: afterwards it is gone, or present without our ACE/desktop
            let now = match Station::try_open_session() {
                Ok(Some(st)) => Some((st.count_ours(), st.code_desktops())),
                Ok(None) => None,
                Err(e) => Some((Err(e.clone()), Err(e))),
            };
            let (ok, detail) = absent_baseline_ok(now);
            v.push(check("teardown.station_clean", ok, detail));
        }
        _ => v.push(check("teardown.h19_byte_identical", false, "no baseline snapshot of the station")),
    }
    let letters_now = drive::letters_in_use();
    let letter_free = letter.is_none_or(|l| drive::query_target(l).is_none());
    v.push(check(
        "teardown.drive_letter_free",
        letter_free && letters_now == *letters_before,
        match letter {
            Some(l) => format!("{l}: free, letters in use unchanged"),
            None => "no letter was mapped; letters in use unchanged".to_string(),
        },
    ));
    let labels_now = labels();
    let label_gone = letter.is_none_or(|l| !drive::label_present(l));
    v.push(check(
        "teardown.drive_label_removed",
        label_gone && labels_now == *labels_before,
        match letter {
            Some(l) => format!("{l}: label removed, other labels unchanged"),
            None => "no label was added; other labels unchanged".to_string(),
        },
    ));
    v
}

/// Post-condition when no station existed before the session: `None` = station gone (pass);
/// `Some((ours, desktops))` = present, which passes only without our ACE copies and code-sbx desktops.
fn absent_baseline_ok(now: Option<(Result<usize, String>, Result<usize, String>)>) -> (bool, String) {
    match now {
        None => (true, "no station before the session, none left afterwards".to_string()),
        Some((ours, desks)) => {
            let ok = matches!((&ours, &desks), (Ok(0), Ok(0)));
            (ok, format!("no station before the session; now present, our ACE copies {ours:?}, code-sbx desktops {desks:?}"))
        }
    }
}

fn labels() -> BTreeSet<char> {
    ('A'..='Z').filter(|c| drive::label_present(*c)).collect()
}

/// The short non-interactive probe command run inside the sandbox.
fn command_item(session: &Session) -> CheckItem {
    let exe = crate::system32_dir().join("cmd.exe");
    let cmdline = format!("cmd.exe /d /c echo {COMMAND_MARKER}");
    match session.run_command(&exe, &cmdline, 30) {
        Ok((0, out)) if out.contains(COMMAND_MARKER) => {
            check("run.command", true, format!("cmd.exe ran at {} and exited 0", session.drive_root))
        }
        Ok((code, out)) => check(
            "run.command",
            false,
            format!("exit {code}, output {:?}", out.trim()),
        ),
        Err(e) => check("run.command", false, e),
    }
}

/// Run the isolation self-test against the real host and print the report.
pub fn run_isolation_selftest(dist_root: &Path, accept_host_changes: bool) -> i32 {
    let report = build_isolation_report(dist_root, accept_host_changes);
    print!("{}", report.render());
    i32::from(!report.passed())
}

/// Run the isolation self-test against the real host and return the report (nothing printed).
pub fn build_isolation_report(dist_root: &Path, accept_host_changes: bool) -> IsolationReport {
    let (remote_session, session_id) = session_kind();
    // a missing session station is a legal state (Windows destroys it with its last handle): no baseline then
    let station_res = Station::try_open_session();
    let baseline_absent = matches!(station_res, Ok(None));
    let station_name = match &station_res {
        Ok(Some(s)) => s.name.clone(),
        Ok(None) => "not present at start (the launch creates it)".to_string(),
        Err(e) => format!("unavailable ({e})"),
    };
    let station = match station_res {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(String::new()),
        Err(e) => Err(e),
    };
    // Repair leftovers of an earlier crash FIRST (the session's own recovery would do the same),
    // so the baseline below is the clean station, not the crashed state. Only when no session is
    // running (lock free) and no code-sbx desktop exists; errors surface in the session start.
    if let Ok(_lock) = crate::session::SessionLock::acquire() {
        if station.as_ref().ok().and_then(|s| s.code_desktops().ok()) == Some(0) {
            let _ = crate::desktop::recover(dist_root);
            let _ = drive::recover_stale(&dist_root.join("workspace"), &dist_root.join("data"));
        }
    }
    let before = station.as_ref().ok().and_then(|s| s.snapshot().ok());
    let letters_before = drive::letters_in_use();
    let labels_before = labels();

    let mut opts = SessionOptions::new(dist_root);
    opts.accept_host_changes = accept_host_changes;
    let (res, mut items) = Session::start_reporting(&opts);
    let mut teardown = Vec::new();
    let mut start_error = None;
    let mut letter = None;
    match res {
        Ok(mut session) => {
            letter = session.drive_root.chars().next();
            items.push(command_item(&session));
            // IDE checks (M009 Step 6): server in the job, no debug port, clipboard read blocked
            let ide = crate::ide_selftest::run_ide_checks(&session, dist_root);
            items.extend(ide.items);
            teardown = ide.teardown;
            teardown.extend(session.teardown());
        }
        Err(e) => start_error = Some(e),
    }
    let post = post_checks(
        station.as_ref().ok(),
        before.as_ref(),
        baseline_absent,
        letter,
        &letters_before,
        &labels_before,
    );
    IsolationReport {
        windows_build: windows_build(),
        remote_session,
        session_id,
        station: station_name,
        items,
        start_error,
        teardown,
        post,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::UndoStack;

    fn item(name: &str, ok: bool, detail: &str) -> CheckItem {
        check(name, ok, detail)
    }

    fn good() -> IsolationReport {
        let mut undo = UndoStack::default();
        undo.push("drive letter and label", || Ok("X:\\ unmapped, label removed".into()));
        undo.push("job", || Ok("job terminated".into()));
        IsolationReport {
            windows_build: "10.0.26100.1 (24H2)".into(),
            remote_session: false,
            session_id: Some(1),
            station: "Service-0x0-1234$".into(),
            items: vec![
                item("host.winsta0_denied", true, "rights 0x00000000"),
                item("host.station_rights_exact", true, "rights 0x00020026, expected 0x00020026"),
                item("run.command", true, "ok"),
            ],
            start_error: None,
            teardown: undo.run(),
            post: vec![item("teardown.h19_byte_identical", true, "equal")],
        }
    }

    #[test]
    fn absent_baseline_accepts_gone_or_clean_station_only() {
        assert!(absent_baseline_ok(None).0);
        assert!(absent_baseline_ok(Some((Ok(0), Ok(0)))).0);
        assert!(!absent_baseline_ok(Some((Ok(1), Ok(0)))).0);
        assert!(!absent_baseline_ok(Some((Ok(0), Ok(2)))).0);
        assert!(!absent_baseline_ok(Some((Err("x".into()), Ok(0)))).0);
    }

    #[test]
    fn report_lists_environment_every_item_and_result() {
        let r = good();
        let text = r.render();
        assert!(r.passed());
        for needle in [
            "Windows build: 10.0.26100.1 (24H2)",
            "Session type: console, session id 1",
            "Window station: Service-0x0-1234$",
            "[PASS] host.winsta0_denied: rights 0x00000000",
            "[PASS] host.station_rights_exact: rights 0x00020026, expected 0x00020026",
            "[PASS] run.command: ok",
            "[PASS] job: job terminated",
            "[PASS] drive letter and label: X:\\ unmapped, label removed",
            "[PASS] teardown.h19_byte_identical: equal",
            "Result: PASS",
        ] {
            assert!(text.contains(needle), "missing `{needle}` in:\n{text}");
        }
    }

    #[test]
    fn rdp_session_is_named_and_any_failure_fails_the_report() {
        let mut r = good();
        r.remote_session = true;
        r.items[1].ok = false;
        assert!(!r.passed());
        let text = r.render();
        assert!(text.contains("remote desktop (RDP)"));
        assert!(text.contains("[FAIL] host.station_rights_exact"));
        assert!(text.contains("Result: FAIL (1 problem(s))"));
    }

    #[test]
    fn start_error_teardown_failure_and_empty_report_all_fail() {
        let mut r = good();
        r.start_error = Some("launch self-test FAILED: probe.clipboard (open)".into());
        assert!(!r.passed());
        assert!(r.render().contains("[FAIL] session start: launch self-test FAILED"));

        let mut r = good();
        let mut undo = UndoStack::default();
        undo.push("H19 ACE and desktop", || Err("VERIFY FAILED".into()));
        r.teardown = undo.run();
        assert!(!r.passed());
        assert!(r.render().contains("[FAIL] H19 ACE and desktop: FAILED: VERIFY FAILED"));

        let mut r = good();
        r.items.clear();
        assert!(!r.passed());
        assert!(r.render().contains("no self-test item ran"));
    }

    #[test]
    fn system_info_reads_something() {
        let b = windows_build();
        assert!(b.starts_with("10.0."), "{b}");
        assert!(!b.contains("?."), "CurrentBuild must be readable: {b}");
        let (_, id) = session_kind();
        assert!(id.is_some());
    }
}
