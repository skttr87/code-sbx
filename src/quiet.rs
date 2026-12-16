//! M015 Step 2: quiet start.
//!
//! A normal user double-clicks code-sbx and it opens. Housekeeping and temporary failures are handled
//! silently (`data\security.log` only); only a lasting problem shows ONE calm dialog.
//!
//! * [`silent_repair`]: the safe `cleanup-host` repairs (no `--profile`) before every start.
//! * [`classify`]: every failed launch attempt is TRANSIENT (retried), ISOLATION (the boundary is open:
//!   never retried into a launch, never bypassed) or NON-RETRYABLE (anything not clearly transient).
//! * [`RetryPolicy`] / [`retry_loop`]: whole-launch retries with backoff for about 60 s. Every attempt
//!   (`open::run_open`) undoes everything it changed before it returns its error, so each retry starts from
//!   the same host state as the first try.
//! * [`DialogKind`] / [`dialog_text`] / [`failure_dialog`]: the calm final dialog and its Details view.
//! * Debug-only test hooks ([`forced_failure`], [`forced_isolation`]); release builds never read them.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::dialog::{self, Button, DialogSpec};

// ------------------------------------------------------------------ classification

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// Environmental and short-lived: the whole launch is retried.
    Transient,
    /// A launch self-test item reports the boundary OPEN: the launch stops at once, no retry.
    Isolation,
    /// Anything not clearly transient (also: a failed teardown, missing install parts): no retry.
    NonRetryable,
}

/// Launch self-test items whose failure means the boundary is open or differs from what it must be
/// (window station / desktop opened, clipboard read, outside canary readable, OLE clipboard route open, wrong
/// station rights, network not blocked). Matched as `<name> (` in the failure summary.
pub const ISOLATION_ITEMS: [&str; 11] = [
    "host.winsta0_denied",
    "host.winsta0_default_denied",
    "host.station_rights_exact",
    "probe.winsta0",
    "probe.default_desktop",
    "probe.clipboard",
    "probe.clipboard_ole_focus",
    "probe.canary",
    "net.direct_blocked",
    "net.private_refused",
    "net.broker_no_outbound",
];

/// The clearly transient failures: (step, text of the error). Everything else is not retried.
///
/// * `session` / missing or non-Windows window station (`desktop.rs`, v0.1.1): Windows' own session station is
///   missing for a while, or only default entries (nothing was changed).
/// * `session` / code-sbx desktops of an earlier crash still closing (recovery skipped, nothing changed).
/// * `session` / `net.broker_start` (network broker or in-sandbox proxy would not start, e.g. 0xC0000142 while
///   the station was not ready): the only failed item of that launch self-test.
/// * `IDE server` / `relay`: the process did not listen in time or exited before it did.
/// * `bridge`: no free IDE port; `tunnel`: the loopback bind failed.
pub const TRANSIENT: [(&str, &str); 10] = [
    ("session", "is missing right now"),
    ("session", "does not look like the one Windows creates for this sign-in"),
    ("session", "code-sbx desktop(s) still exist in the station"),
    ("session", "launch self-test FAILED: net.broker_start ("),
    ("IDE server", "did not listen within"),
    ("IDE server", "before it listened"),
    ("relay", "relay did not listen within"),
    ("relay", "relay exited with"),
    ("bridge", "no free IDE port"),
    ("tunnel", "tunnel bind failed"),
];

/// Classify one failed launch attempt from the failing step, its error text and the teardown problems.
pub fn classify(step: &str, error: &str, teardown_problems: &[String]) -> FailureClass {
    // isolation first: nothing outranks an open boundary
    if error.contains("launch self-test FAILED") && ISOLATION_ITEMS.iter().any(|n| error.contains(&format!("{n} ("))) {
        return FailureClass::Isolation;
    }
    // a host change that could not be undone is never retried over
    if !teardown_problems.is_empty() || error.contains("teardown problems") {
        return FailureClass::NonRetryable;
    }
    if TRANSIENT.iter().any(|(s, needle)| *s == step && error.contains(needle)) {
        return FailureClass::Transient;
    }
    FailureClass::NonRetryable
}

// ------------------------------------------------------------------ retry schedule

/// Backoff for the whole-launch retries: waits grow, the total (waits plus the attempts themselves, measured
/// from the first start) stays within `budget`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    pub budget: Duration,
    /// waits after attempt 1, 2, ...; the last one repeats
    pub delays_secs: Vec<u64>,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self { budget: Duration::from_secs(60), delays_secs: vec![2, 3, 5, 8, 10, 12, 15] }
    }
}

impl RetryPolicy {
    /// The wait before the next attempt after `failed` attempts (1-based) when `elapsed` has passed since the
    /// first start; `None` when the budget would be exceeded.
    pub fn next_delay(&self, failed: u32, elapsed: Duration) -> Option<Duration> {
        let i = (failed.max(1) as usize - 1).min(self.delays_secs.len().saturating_sub(1));
        let d = Duration::from_secs(*self.delays_secs.get(i)?);
        (elapsed + d <= self.budget).then_some(d)
    }
}

/// Run `attempt` (1-based number) until it succeeds, fails non-transiently, or the budget is used up. Returns
/// the last result and the number of attempts. `on_wait(attempt, error, delay)` logs, updates the start
/// screen and sleeps; it returns false to stop retrying (the user closed the program). `attempt` must have
/// undone everything it changed when it returns an error (`open::run_open` does).
pub fn retry_loop<T, E>(
    policy: &RetryPolicy,
    mut attempt: impl FnMut(u32) -> Result<T, E>,
    class_of: impl Fn(&E) -> FailureClass,
    mut elapsed: impl FnMut() -> Duration,
    mut on_wait: impl FnMut(u32, &E, Duration) -> bool,
) -> (Result<T, E>, u32) {
    let mut n = 0;
    loop {
        n += 1;
        match attempt(n) {
            Ok(v) => return (Ok(v), n),
            Err(e) => {
                if class_of(&e) != FailureClass::Transient {
                    return (Err(e), n);
                }
                match policy.next_delay(n, elapsed()) {
                    Some(d) if on_wait(n, &e, d) => {}
                    _ => return (Err(e), n),
                }
            }
        }
    }
}

// ------------------------------------------------------------------ the calm dialog

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogKind {
    /// transient after the retries, or any other error
    CouldNotStart,
    /// the launch self-test reported the boundary open
    SafetyCheck,
    /// the window closed normally but not every undo step was clean
    ClosedWithProblems,
    /// another code-sbx holds the session lock
    AlreadyRunning,
    /// started with "Run as administrator" (refused before anything changed)
    RunsAsAdmin,
}

/// Which dialog a failure gets.
pub fn dialog_kind(class: FailureClass, error: &str) -> DialogKind {
    if class == FailureClass::Isolation {
        DialogKind::SafetyCheck
    } else if error.contains(crate::session::ALREADY_RUNNING) {
        DialogKind::AlreadyRunning
    } else if error.contains(crate::token::RUNS_AS_ADMIN) {
        DialogKind::RunsAsAdmin
    } else {
        DialogKind::CouldNotStart
    }
}

/// `(title, text)`. Plain language, no absolute claims. The safety-check text does not say that files were not
/// exposed: that is not something this code can guarantee, so it only says that code-sbx did not open.
pub fn dialog_text(kind: DialogKind) -> (&'static str, &'static str) {
    match kind {
        DialogKind::CouldNotStart => ("code-sbx", "code-sbx couldn't start. Restarting Windows usually fixes this."),
        DialogKind::SafetyCheck => (
            "code-sbx",
            "code-sbx did not open because a safety check did not pass. Restarting Windows usually fixes this; if it keeps happening, use Details to report it.",
        ),
        DialogKind::ClosedWithProblems => (
            "code-sbx",
            "code-sbx closed, but it could not undo every change it made. Starting code-sbx again repairs this automatically. Use Details to see what it was.",
        ),
        DialogKind::AlreadyRunning => ("code-sbx", "code-sbx is already running in this session."),
        DialogKind::RunsAsAdmin => (
            "code-sbx",
            "code-sbx does not run as administrator. Close this and start code-sbx.exe normally (not with \"Run as administrator\"). If User Account Control is turned off or you use the built-in Administrator account, use a normal user account.",
        ),
    }
}

/// The buttons of a kind, left to right (Try again re-runs the whole start).
pub fn dialog_buttons(kind: DialogKind) -> Vec<Button> {
    let try_again = Button { id: dialog::ID_TRY_AGAIN, label: "Try again" };
    let details = Button { id: dialog::ID_DETAILS, label: "Details" };
    let close = Button { id: dialog::ID_CLOSE, label: "Close" };
    match kind {
        DialogKind::CouldNotStart | DialogKind::SafetyCheck => vec![try_again, details, close],
        DialogKind::ClosedWithProblems => vec![details, close],
        DialogKind::AlreadyRunning | DialogKind::RunsAsAdmin => vec![close],
    }
}

/// The main dialog of a kind.
pub fn main_spec(kind: DialogKind) -> DialogSpec {
    let (title, text) = dialog_text(kind);
    let buttons = dialog_buttons(kind);
    let default_id = buttons.first().map_or(dialog::ID_CLOSE, |b| b.id);
    DialogSpec { title: title.into(), text: text.into(), buttons, default_id, cancel_id: dialog::ID_CLOSE, scroll_text: false }
}

/// What the Details view shows.
#[derive(Debug, Clone)]
pub struct FailureInfo {
    pub step: String,
    pub error: String,
    pub teardown_problems: Vec<String>,
    pub attempts: u32,
    pub class: FailureClass,
}

fn class_words(c: FailureClass) -> &'static str {
    match c {
        FailureClass::Transient => "temporary problem that did not go away",
        FailureClass::Isolation => "safety check did not pass",
        FailureClass::NonRetryable => "other problem",
    }
}

/// The technical text of the Details view: step, error codes and where the log is.
pub fn details_text(info: &FailureInfo, dist_root: &Path) -> String {
    let log = crate::strip_verbatim_prefix(&dist_root.join("data").join(crate::watcher::SECURITY_LOG_FILE));
    let mut s = format!(
        "Step: {}\nKind: {}\nAttempts: {}\nMessage: {}\n",
        info.step,
        class_words(info.class),
        info.attempts,
        info.error.trim()
    );
    if !info.teardown_problems.is_empty() {
        s.push_str(&format!("Undo problems: {}\n", info.teardown_problems.join("; ")));
    }
    s.push_str(&format!(
        "\nLog file: {}\n\nWrite report saves a redacted report to the data folder and opens it in Notepad. Read it before you share it; nothing is sent anywhere.",
        log.display()
    ));
    s
}

/// The Details dialog: `with_report` offers "Write report".
pub fn details_spec(text: &str, with_report: bool) -> DialogSpec {
    let back = Button { id: dialog::ID_BACK, label: "Back" };
    let mut buttons = Vec::new();
    if with_report {
        buttons.push(Button { id: dialog::ID_REPORT, label: "Write report" });
    }
    buttons.push(back);
    let default_id = buttons.first().map_or(dialog::ID_BACK, |b| b.id);
    DialogSpec { title: "code-sbx details".into(), text: text.into(), buttons, default_id, cancel_id: dialog::ID_BACK, scroll_text: true }
}

/// Write `data\report-<time>.txt` (the same logic as `code-sbx report`) and open it in Notepad.
pub fn write_report(dist_root: &Path) -> Result<PathBuf, String> {
    let data = dist_root.join("data");
    if !data.is_dir() {
        return Err("there is no data folder yet, so there is nothing to report".into());
    }
    let text = crate::report::build_report(dist_root, &crate::report::ReportOptions::default());
    crate::report::prune_reports(&data);
    let file = data.join(format!("report-{}.txt", crate::report::file_stamp(&crate::netutil::local_stamp())));
    crate::report::write_new(&file, &text)?;
    if let Err(e) = crate::report::open_in_notepad(&file) {
        return Err(format!("the report was written to {} but Notepad did not open: {e}", crate::strip_verbatim_prefix(&file).display()));
    }
    Ok(file)
}

/// What the user chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    TryAgain,
    Close,
}

/// Show the calm dialog (and Details / report on request) until the user picks Try again or Close.
pub fn failure_dialog(dist_root: &Path, kind: DialogKind, info: &FailureInfo) -> Choice {
    let mut details = details_text(info, dist_root);
    loop {
        let id = dialog::show(&main_spec(kind));
        match id {
            dialog::ID_TRY_AGAIN => return Choice::TryAgain,
            dialog::ID_DETAILS => loop {
                let can_report = !details.contains("Report: ");
                if dialog::show(&details_spec(&details, can_report)) == dialog::ID_REPORT {
                    match write_report(dist_root) {
                        Ok(p) => details.push_str(&format!("\n\nReport: {}", crate::strip_verbatim_prefix(&p).display())),
                        Err(e) => details.push_str(&format!("\n\nReport: not written: {e}")),
                    }
                } else {
                    break;
                }
            },
            _ => return Choice::Close,
        }
    }
}

// ------------------------------------------------------------------ security.log

/// The `data\security.log` writer (the same file and cap as the rest of the host side).
pub fn security_log(dist_root: &Path) -> std::sync::Arc<crate::netutil::NetLog> {
    crate::netutil::NetLog::with_cap(
        Some(&dist_root.join("data").join(crate::watcher::SECURITY_LOG_FILE)),
        crate::netutil::SECURITY_LOG_CAP,
    )
}

/// One log line: time stamp, then the text on a single line.
pub fn log_line(dist_root: &Path, text: &str) {
    security_log(dist_root).log(&format!("{} {}", crate::netutil::local_stamp(), text.replace(['\r', '\n'], " ")));
}

// ------------------------------------------------------------------ silent self-repair

/// The first start-screen line (the silent repair of what an earlier session may have left).
pub const PREVIOUS_SESSION_LINE: &str = "checking previous session";

/// Whether the repair changed something (an item found and removed); a clean run, a report-only item or a dry
/// run is not "repaired".
pub fn repaired_something(items: &[crate::cleanup::CleanupItem]) -> bool {
    use crate::cleanup::ItemState;
    items.iter().any(|i| matches!(i.state, ItemState::Removed | ItemState::RemovedUnverified))
}

/// Before every start: the safe `cleanup-host` repairs (crash recovery of the H19 ACE, stale drive mappings and
/// labels, stale crash files). Nothing is printed; findings go to `data\security.log`. The AppContainer profile
/// and `host-changes.log` are never touched. While a session holds the lock nothing is repaired (the launch
/// itself then refuses).
pub fn silent_repair(dist_root: &Path) {
    crate::startscreen::status(PREVIOUS_SESSION_LINE);
    let result = crate::cleanup::run_silent_repair(dist_root);
    // the line ends "... repaired" when something was found and fixed, else "... done" (and before the next step starts)
    crate::startscreen::end_repaired(PREVIOUS_SESSION_LINE, result.as_ref().is_ok_and(|i| repaired_something(i)));
    match result {
        Ok(items) => {
            let found: Vec<String> = items
                .iter()
                .filter(|i| i.state != crate::cleanup::ItemState::Clean)
                .map(|i| i.line().replacen("cleanup-host: ", "", 1))
                .collect();
            // `data\` is made (with its permissions) by the first launch; the repair never creates it
            if !found.is_empty() && dist_root.join("data").is_dir() {
                log_line(dist_root, &format!("self-repair: {}", found.join("; ")));
            }
        }
        Err(e) if e.contains(crate::session::ALREADY_RUNNING) => {}
        Err(e) => {
            if dist_root.join("data").is_dir() {
                log_line(dist_root, &format!("self-repair skipped: {e}"));
            }
        }
    }
}

// ------------------------------------------------------------------ debug-only test hooks

/// `<step>:<n>` : the next `n` tries of that step fail with a transient error (`station`, `net.broker_start`,
/// `IDE server`, `relay`, `bridge`, `tunnel`). Debug builds only.
pub const FORCE_TRANSIENT_ENV: &str = "CODESBX_TEST_TRANSIENT";
/// `1` : the launch self-test gets one failed isolation item (`probe.clipboard`, open). Debug builds only.
pub const FORCE_ISOLATION_ENV: &str = "CODESBX_TEST_ISOLATION";

/// The error text a forced transient failure of `step` has (each is classified TRANSIENT with its step).
pub fn forced_message(step: &str) -> Option<(&'static str, String)> {
    let (s, m) = match step {
        "station" => ("session", "Windows' background window station for this sign-in (forced) is missing right now. (forced by the test hook)"),
        "net.broker_start" => ("session", "launch self-test FAILED: net.broker_start (forced by the test hook)"),
        "IDE server" => ("IDE server", "IDE server did not listen within 60s: (forced by the test hook)"),
        "relay" => ("relay", "relay did not listen within 60s (forced by the test hook)"),
        "bridge" => ("bridge", "no free IDE port in 47613-47699 (forced by the test hook)"),
        "tunnel" => ("tunnel", "tunnel bind failed: (forced by the test hook)"),
        _ => return None,
    };
    Some((s, m.to_string()))
}

#[cfg(debug_assertions)]
mod hooks {
    use std::sync::Mutex;

    #[derive(Debug, Default, PartialEq, Eq)]
    pub struct Hooks {
        pub transient: Option<(String, u32)>,
        pub isolation: bool,
    }

    impl Hooks {
        /// From the values of the two environment variables.
        pub fn parse(transient: Option<&str>, isolation: Option<&str>) -> Self {
            let transient = transient.and_then(|v| {
                let (step, n) = v.rsplit_once(':')?;
                Some((step.to_string(), n.trim().parse().ok()?))
            });
            Hooks { transient, isolation: isolation == Some("1") }
        }

        /// One forced failure of `step` is due (and used up).
        pub fn take_transient(&mut self, step: &str) -> bool {
            match self.transient.as_mut() {
                Some((s, n)) if s == step && *n > 0 => {
                    *n -= 1;
                    true
                }
                _ => false,
            }
        }
    }

    pub static STATE: Mutex<Option<Hooks>> = Mutex::new(None);

    pub fn from_env() -> Hooks {
        let get = |k: &str| std::env::var(k).ok();
        Hooks::parse(get(super::FORCE_TRANSIENT_ENV).as_deref(), get(super::FORCE_ISOLATION_ENV).as_deref())
    }

    #[cfg(test)]
    pub mod tests {
        use super::*;

        #[test]
        fn the_hooks_parse_and_count_down() {
            assert_eq!(Hooks::parse(None, None), Hooks::default());
            assert_eq!(Hooks::parse(Some("IDE server:2"), Some("1")).transient, Some(("IDE server".to_string(), 2)));
            assert!(Hooks::parse(None, Some("1")).isolation);
            assert!(!Hooks::parse(None, Some("0")).isolation);
            assert_eq!(Hooks::parse(Some("garbage"), None).transient, None);
            assert_eq!(Hooks::parse(Some("tunnel:x"), None).transient, None);
            let mut h = Hooks::parse(Some("IDE server:2"), None);
            assert!(!h.take_transient("relay"));
            assert!(h.take_transient("IDE server") && h.take_transient("IDE server"));
            assert!(!h.take_transient("IDE server"), "only N failures, then success");
        }
    }
}

/// Test hook (debug builds): replace the hooks (`None` / `false` = off) instead of reading the environment.
#[cfg(debug_assertions)]
pub fn set_hooks(transient: Option<(&str, u32)>, isolation: bool) {
    *hooks::STATE.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(hooks::Hooks { transient: transient.map(|(s, n)| (s.to_string(), n)), isolation });
}

/// The error of a forced transient failure at `step`, while the test hook has failures left for it. Release
/// builds: always `None`, nothing is read.
pub fn forced_failure(step: &str) -> Option<String> {
    #[cfg(debug_assertions)]
    {
        let mut g = hooks::STATE.lock().unwrap_or_else(|e| e.into_inner());
        if g.get_or_insert_with(hooks::from_env).take_transient(step) {
            return forced_message(step).map(|(_, m)| m);
        }
    }
    let _ = step;
    None
}

/// Whether the isolation test hook is on (debug builds only; release builds: always false).
pub fn forced_isolation() -> bool {
    #[cfg(debug_assertions)]
    {
        let mut g = hooks::STATE.lock().unwrap_or_else(|e| e.into_inner());
        g.get_or_insert_with(hooks::from_env).isolation
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const NO_PROBLEMS: &[String] = &[];

    #[test]
    fn the_previous_session_line_says_repaired_only_when_something_was_fixed() {
        use crate::cleanup::{CleanupItem, ItemState};
        let item = |s| CleanupItem { name: "x".into(), state: s, detail: String::new() };
        assert!(!repaired_something(&[]));
        assert!(!repaired_something(&[item(ItemState::Clean), item(ItemState::ReportOnly), item(ItemState::Found)]));
        assert!(repaired_something(&[item(ItemState::Clean), item(ItemState::Removed)]));
        assert!(repaired_something(&[item(ItemState::RemovedUnverified)]));
        // the lines keep the real order and keep "repaired" when the next step starts
        let mut m = crate::startscreen::StatusModel::new();
        m.step(PREVIOUS_SESSION_LINE);
        m.end_as(PREVIOUS_SESSION_LINE, crate::startscreen::LineState::Repaired);
        m.step("checking isolation");
        m.begin("starting IDE server");
        m.end("starting IDE server");
        m.step("opening window");
        assert_eq!(
            m.display(9),
            ["checking previous session ... repaired", "checking isolation ... done", "starting IDE server ... done", "opening window ..."]
        );
    }

    #[test]
    fn every_known_transient_message_is_transient_and_only_for_its_step() {
        for (step, needle) in TRANSIENT {
            let msg = format!("x {needle} y");
            assert_eq!(classify(step, &msg, NO_PROBLEMS), FailureClass::Transient, "{step}: {needle}");
            // the same text in another step is not clearly transient
            assert_eq!(classify("window", &msg, NO_PROBLEMS), FailureClass::NonRetryable, "{needle}");
        }
        // the real texts of the sources
        let station = "Windows' background window station for this sign-in (Service-0x0-3e7$) is missing right now. Wait a few minutes and start code-sbx again, or sign out of Windows and back in.";
        assert_eq!(classify("session", station, NO_PROBLEMS), FailureClass::Transient);
        let broker = "launch self-test FAILED: net.broker_start (the proxy exited with 0xC0000142)";
        assert_eq!(classify("session", broker, NO_PROBLEMS), FailureClass::Transient);
        let server = "IDE server did not listen within 60s: ";
        assert_eq!(classify("IDE server", server, NO_PROBLEMS), FailureClass::Transient);
        assert_eq!(classify("IDE server", "IDE server exited with 1 before it listened: EADDRINUSE", NO_PROBLEMS), FailureClass::Transient);
    }

    #[test]
    fn every_open_boundary_item_is_isolation_and_wins_over_transient_text() {
        for item in ISOLATION_ITEMS {
            let msg = format!("launch self-test FAILED: {item} (open; station `WinSta0`)");
            assert_eq!(classify("session", &msg, NO_PROBLEMS), FailureClass::Isolation, "{item}");
        }
        // transient and isolation failures together: the open boundary decides
        let both = "launch self-test FAILED: net.broker_start (x); probe.clipboard (open; y)";
        assert_eq!(classify("session", both, NO_PROBLEMS), FailureClass::Isolation);
        // an isolation failure with teardown problems stays an isolation failure
        let with_td = "launch self-test FAILED: probe.canary (open); teardown problems: job: 1 left";
        assert_eq!(classify("session", with_td, NO_PROBLEMS), FailureClass::Isolation);
        // a clipboard item name that only starts the same is another item
        assert_eq!(
            classify("session", "launch self-test FAILED: probe.clipboard_ole_focus (x)", NO_PROBLEMS),
            FailureClass::Isolation
        );
    }

    #[test]
    fn unknown_and_unclear_failures_are_not_retried() {
        for (step, msg) in [
            ("session", "something nobody has seen before"),
            ("session", "launch self-test FAILED: probe.run (cannot start the probe)"),
            ("session", "launch self-test FAILED: host.accesscheck (error 5)"),
            ("session", "code-sbx is already running in this session"),
            ("session", "Host AppContainer registration declined by user."),
            ("session", "launch self-test FAILED: net.proxy_reachable (proxy on 127.0.0.1: closed)"),
            ("IDE server", "/x/node.exe is missing (run setup)"),
            ("link pipe", "cannot create the link pipe (error 5)"),
            ("window", "IDE server stopped unexpectedly"),
            ("", ""),
        ] {
            assert_eq!(classify(step, msg, NO_PROBLEMS), FailureClass::NonRetryable, "{step}: {msg}");
        }
    }

    #[test]
    fn a_failed_teardown_is_never_retried_over() {
        let problems = vec!["drive letter and label: still mapped".to_string()];
        assert_eq!(
            classify("IDE server", "IDE server did not listen within 60s: ", &problems),
            FailureClass::NonRetryable
        );
        assert_eq!(
            classify("session", "launch self-test FAILED: net.broker_start (x); teardown problems: job: 1 left", NO_PROBLEMS),
            FailureClass::NonRetryable
        );
    }

    #[test]
    fn the_forced_messages_are_transient_for_their_step() {
        for step in ["station", "net.broker_start", "IDE server", "relay", "bridge", "tunnel"] {
            let (s, m) = forced_message(step).unwrap();
            assert_eq!(classify(s, &m, NO_PROBLEMS), FailureClass::Transient, "{step}");
        }
        assert!(forced_message("window").is_none());
    }

    #[test]
    fn the_retry_schedule_stays_within_the_budget() {
        let p = RetryPolicy::default();
        let mut elapsed = Duration::ZERO;
        let mut waits = Vec::new();
        let mut n = 1;
        while let Some(d) = p.next_delay(n, elapsed) {
            waits.push(d.as_secs());
            elapsed += d;
            n += 1;
        }
        assert_eq!(waits, [2, 3, 5, 8, 10, 12, 15]);
        assert!(elapsed <= p.budget && elapsed >= Duration::from_secs(50), "{elapsed:?}");
        // attempts that take time use up the same budget
        assert_eq!(p.next_delay(1, Duration::from_secs(59)), None);
        assert_eq!(p.next_delay(1, Duration::from_secs(58)), Some(Duration::from_secs(2)));
        // the last delay repeats
        assert_eq!(p.next_delay(40, Duration::ZERO), Some(Duration::from_secs(15)));
    }

    #[test]
    fn retries_tear_down_between_attempts_and_stop_on_success() {
        let events = RefCell::new(Vec::<String>::new());
        let clock = Cell::new(Duration::ZERO);
        let (r, n) = retry_loop(
            &RetryPolicy::default(),
            |k| {
                events.borrow_mut().push(format!("up{k}"));
                // the attempt undoes what it did before it returns
                events.borrow_mut().push(format!("down{k}"));
                if k < 3 { Err("transient") } else { Ok(k) }
            },
            |_| FailureClass::Transient,
            || clock.get(),
            |k, _, d| {
                events.borrow_mut().push(format!("wait{k}"));
                clock.set(clock.get() + d);
                true
            },
        );
        assert_eq!((r, n), (Ok(3), 3));
        assert_eq!(*events.borrow(), ["up1", "down1", "wait1", "up2", "down2", "wait2", "up3", "down3"]);
        assert_eq!(clock.get(), Duration::from_secs(5), "2 s + 3 s of waiting");
    }

    #[test]
    fn a_transient_failure_that_stays_gives_up_inside_the_budget() {
        let clock = Cell::new(Duration::ZERO);
        let (r, n) = retry_loop(
            &RetryPolicy::default(),
            |_| -> Result<(), &str> {
                clock.set(clock.get() + Duration::from_secs(1)); // each attempt takes a second
                Err("transient")
            },
            |_| FailureClass::Transient,
            || clock.get(),
            |_, _, d| {
                clock.set(clock.get() + d);
                true
            },
        );
        assert_eq!(r, Err("transient"));
        assert!((4..=9).contains(&n), "{n} attempts");
        assert!(clock.get() <= Duration::from_secs(61), "{:?}", clock.get());
    }

    #[test]
    fn isolation_and_unknown_failures_are_not_retried_and_a_stop_request_ends_the_loop() {
        for class in [FailureClass::Isolation, FailureClass::NonRetryable] {
            let calls = Cell::new(0);
            let (r, n) = retry_loop(
                &RetryPolicy::default(),
                |_| -> Result<(), &str> {
                    calls.set(calls.get() + 1);
                    Err("x")
                },
                |_| class,
                || Duration::ZERO,
                |_, _, _| panic!("no wait for {class:?}"),
            );
            assert_eq!((r, n, calls.get()), (Err("x"), 1, 1));
        }
        let (r, n) = retry_loop(&RetryPolicy::default(), |_| -> Result<(), &str> { Err("x") }, |_| FailureClass::Transient, || Duration::ZERO, |_, _, _| false);
        assert_eq!((r, n), (Err("x"), 1));
    }

    #[test]
    fn the_dialog_text_follows_the_failure() {
        assert_eq!(dialog_kind(FailureClass::Isolation, "anything"), DialogKind::SafetyCheck);
        assert_eq!(dialog_kind(FailureClass::Transient, "x"), DialogKind::CouldNotStart);
        assert_eq!(dialog_kind(FailureClass::NonRetryable, "x"), DialogKind::CouldNotStart);
        assert_eq!(dialog_kind(FailureClass::NonRetryable, crate::session::ALREADY_RUNNING), DialogKind::AlreadyRunning);
        // the isolation text wins over the already-running one
        assert_eq!(dialog_kind(FailureClass::Isolation, crate::session::ALREADY_RUNNING), DialogKind::SafetyCheck);
        assert_eq!(dialog_text(DialogKind::CouldNotStart), ("code-sbx", "code-sbx couldn't start. Restarting Windows usually fixes this."));
        let (title, safety) = dialog_text(DialogKind::SafetyCheck);
        assert_eq!(title, "code-sbx");
        assert!(safety.starts_with("code-sbx did not open because a safety check did not pass."), "{safety}");
        assert!(safety.contains("Restarting Windows usually fixes this") && safety.contains("use Details to report it"));
        // no absolute claim, no technical text
        let admin = crate::token::elevation_refusal(Ok(true)).unwrap();
        assert_eq!(dialog_kind(FailureClass::NonRetryable, &admin), DialogKind::RunsAsAdmin);
        // a failed elevation check is not called an admin start
        let unknown = crate::token::elevation_refusal(Err("x".into())).unwrap();
        assert_eq!(dialog_kind(FailureClass::NonRetryable, &unknown), DialogKind::CouldNotStart);
        assert!(dialog_text(DialogKind::RunsAsAdmin).1.starts_with(crate::token::RUNS_AS_ADMIN));
        for k in [DialogKind::CouldNotStart, DialogKind::SafetyCheck, DialogKind::ClosedWithProblems, DialogKind::AlreadyRunning, DialogKind::RunsAsAdmin] {
            let (_, t) = dialog_text(k);
            for bad in ["not exposed", "secure", "guarantee", "0x", "error", "step"] {
                assert!(!t.contains(bad), "{k:?}: {t}");
            }
        }
        let labels = |k| dialog_buttons(k).iter().map(|b| b.label).collect::<Vec<_>>();
        assert_eq!(labels(DialogKind::CouldNotStart), ["Try again", "Details", "Close"]);
        assert_eq!(labels(DialogKind::SafetyCheck), ["Try again", "Details", "Close"]);
        assert_eq!(labels(DialogKind::ClosedWithProblems), ["Details", "Close"]);
        assert_eq!(labels(DialogKind::AlreadyRunning), ["Close"]);
        assert_eq!(labels(DialogKind::RunsAsAdmin), ["Close"]);
        assert_eq!(main_spec(DialogKind::CouldNotStart).default_id, dialog::ID_TRY_AGAIN);
        assert_eq!(main_spec(DialogKind::SafetyCheck).cancel_id, dialog::ID_CLOSE);
    }

    #[test]
    fn the_details_hold_step_codes_and_the_log_path() {
        let info = FailureInfo {
            step: "IDE server".into(),
            error: "IDE server exited with 3221225794 before it listened: x".into(),
            teardown_problems: vec!["job: 1 left".into()],
            attempts: 4,
            class: FailureClass::Transient,
        };
        let t = details_text(&info, Path::new(r"D:\apps\code-sbx"));
        for need in ["Step: IDE server", "Attempts: 4", "3221225794", "Undo problems: job: 1 left", r"D:\apps\code-sbx\data\security.log", "Write report"] {
            assert!(t.contains(need), "{need} in {t}");
        }
        assert!(details_spec(&t, true).buttons.iter().any(|b| b.id == dialog::ID_REPORT));
        assert!(!details_spec(&t, false).buttons.iter().any(|b| b.id == dialog::ID_REPORT));
        assert!(details_spec(&t, true).scroll_text);
    }

    #[test]
    fn the_hooks_are_off_unless_set_and_never_read_in_release() {
        // (the countdown and parsing are unit-tested on `hooks::Hooks`; the global state is not touched here:
        // other tests start sessions)
        if !cfg!(debug_assertions) {
            assert!(forced_failure("IDE server").is_none() && !forced_isolation());
        }
        assert!(forced_message("window").is_none());
    }

    /// Screenshots of every dialog variant (one at 100 %, one at 150 %, details at 125 %): `.tmp\m015-dialog\`.
    /// Run with `cargo test --lib host_m015_dialog -- --ignored`.
    #[test]
    #[ignore = "opens windows for a few seconds"]
    fn host_m015_dialog_screenshots() {
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp").join("m015-dialog");
        let info = FailureInfo {
            step: "IDE server".into(),
            error: "IDE server did not listen within 60s: ".into(),
            teardown_problems: vec![],
            attempts: 5,
            class: FailureClass::Transient,
        };
        let details = details_text(&info, Path::new(r"D:\code-sbx-test"));
        for (name, spec, dpi) in [
            ("could-not-start-100", main_spec(DialogKind::CouldNotStart), 96),
            ("could-not-start-150", main_spec(DialogKind::CouldNotStart), 144),
            ("safety-check-100", main_spec(DialogKind::SafetyCheck), 96),
            ("safety-check-200", main_spec(DialogKind::SafetyCheck), 192),
            ("closed-with-problems-100", main_spec(DialogKind::ClosedWithProblems), 96),
            ("already-running-100", main_spec(DialogKind::AlreadyRunning), 96),
            ("details-100", details_spec(&details, true), 96),
            ("details-150", details_spec(&details, true), 144),
        ] {
            let png = out.join(format!("{name}.png"));
            let _ = std::fs::remove_file(&png);
            crate::dialog::tests::screenshot(&spec, dpi, &png);
            assert!(png.is_file(), "{name} not captured");
        }
    }
}
