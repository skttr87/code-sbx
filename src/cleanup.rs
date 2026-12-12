//! `code-sbx cleanup-host [--dry-run] [--profile] [--workspace <path>]` (M008 Step 6b).
//!
//! Removes what a crashed session can leave behind: the H19 station ACE (verified against the
//! station crash file), stale H16 drive mappings and H20 labels that point exactly at our
//! workspace. `code-sbx-*` desktops are only reported (they vanish when their handles close). The
//! AppContainer profile and the older `host-changes.log` are only touched with `--profile`.
//! While a session lock is held (a session is running) nothing is removed, only reported. Mappings are
//! found through the default workspace and through the `data\host-state\drive-<letter>.txt` files of
//! earlier sessions. The logic works on a [`HostState`] so it can be tested with injected state.

use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, KEY_READ, RegCloseKey, RegOpenKeyExW};

use crate::appcontainer::{APPCONTAINER_NAME, derive_appcontainer_sid};
use crate::desktop::{self, Station};
use crate::drive::{self, RecoveryReport};
use crate::host::{cleanup_host, host_changes_log_path};
use crate::to_wide;

const NOTHING_TO_RECOVER: &str = "nothing to recover";
const MAPPINGS_KEY: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupOptions {
    /// Report only, change nothing.
    pub dry_run: bool,
    /// Also delete the `CodeSbx.Cmd` profile and the older `host-changes.log`.
    pub profile: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemState {
    /// Nothing found.
    Clean,
    /// Found; dry run, not removed.
    Found,
    /// Found, removed and verified.
    Removed,
    /// Found and removed, but there was nothing to verify against.
    RemovedUnverified,
    /// Found; deliberately not touched.
    ReportOnly,
    /// Information only (does not count as a finding).
    Info,
    /// Found, but removal or verification failed.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupItem {
    pub name: String,
    pub state: ItemState,
    pub detail: String,
}

impl CleanupItem {
    fn new(name: &str, state: ItemState, detail: impl Into<String>) -> Self {
        Self { name: name.to_string(), state, detail: detail.into() }
    }

    /// One output line: `cleanup-host: <item>: <status>[ - <detail>]`.
    pub fn line(&self) -> String {
        let status = match self.state {
            ItemState::Clean => "not found",
            ItemState::Found => "found (dry run, not removed)",
            ItemState::Removed => "found, removed, verified",
            ItemState::RemovedUnverified => "found, removed (not verified)",
            ItemState::ReportOnly => "found, reported only",
            ItemState::Info => "info",
            ItemState::Failed => "found, FAILED",
        };
        if self.detail.is_empty() {
            format!("cleanup-host: {}: {status}", self.name)
        } else {
            format!("cleanup-host: {}: {status} - {}", self.name, self.detail)
        }
    }
}

/// True when nothing was found (clean and info lines only).
pub fn nothing_to_do(items: &[CleanupItem]) -> bool {
    items.iter().all(|i| matches!(i.state, ItemState::Clean | ItemState::Info))
}

pub fn has_failures(items: &[CleanupItem]) -> bool {
    items.iter().any(|i| i.state == ItemState::Failed)
}

/// All output lines, with a closing summary line.
pub fn render(items: &[CleanupItem]) -> Vec<String> {
    let mut out: Vec<String> = items.iter().map(CleanupItem::line).collect();
    if nothing_to_do(items) {
        out.push("cleanup-host: nothing to do.".to_string());
    }
    out
}

/// What the cleanup reads and changes. The real implementation is [`RealState`].
pub trait HostState {
    fn ace_count(&self) -> Result<usize, String>;
    /// `desktop::recover`: remove a leftover ACE and verify it against the crash file.
    fn recover_ace(&self) -> Result<String, String>;
    fn code_desktops(&self) -> Result<usize, String>;
    /// A code-sbx session holds the session lock right now.
    fn session_active(&self) -> bool;
    /// Letters mapped exactly to our workspace, and letters carrying our H20 label (read only).
    fn find_stale_drive(&self) -> (Vec<char>, Vec<char>);
    fn recover_drive(&self) -> RecoveryReport;
    fn profile_present(&self) -> bool;
    fn log_present(&self) -> bool;
    /// Older host changes: delete the profile and replay `host-changes.log`.
    fn delete_profile_and_log(&self) -> Result<Vec<String>, String>;
}

/// "nothing to recover" with or without a suffix such as " (the session station does not exist right now)".
fn is_nothing_to_recover(m: &str) -> bool {
    m.starts_with(NOTHING_TO_RECOVER)
}

fn ace_items(env: &dyn HostState, opts: CleanupOptions, out: &mut Vec<CleanupItem>) {
    const NAME: &str = "H19 station ACE";
    let n = match env.ace_count() {
        Ok(n) => n,
        Err(e) => return out.push(CleanupItem::new(NAME, ItemState::Failed, e)),
    };
    if n == 0 {
        // stale crash files without an ACE are deleted by the recovery itself
        if !opts.dry_run {
            match env.recover_ace() {
                Ok(m) if is_nothing_to_recover(&m) => {}
                Ok(m) if m.starts_with(desktop::STALE_RECREATED) => {
                    return out.push(CleanupItem::new(NAME, ItemState::Info, m));
                }
                Ok(m) => return out.push(CleanupItem::new(NAME, ItemState::Removed, m)),
                Err(e) => return out.push(CleanupItem::new(NAME, ItemState::Failed, e)),
            }
        }
        return out.push(CleanupItem::new(NAME, ItemState::Clean, ""));
    }
    if opts.dry_run {
        return out.push(CleanupItem::new(NAME, ItemState::Found, format!("{n} copy/copies of our ACE")));
    }
    out.push(match env.recover_ace() {
        Ok(m) if m.starts_with("ACE kept") => CleanupItem::new(NAME, ItemState::ReportOnly, m),
        Ok(m) if m.contains("verified byte-identical") => CleanupItem::new(NAME, ItemState::Removed, m),
        Ok(m) => CleanupItem::new(NAME, ItemState::RemovedUnverified, m),
        Err(e) => CleanupItem::new(NAME, ItemState::Failed, e),
    });
}

fn desktop_item(env: &dyn HostState, out: &mut Vec<CleanupItem>) -> usize {
    const NAME: &str = "code-sbx desktops";
    match env.code_desktops() {
        Ok(0) => {
            out.push(CleanupItem::new(NAME, ItemState::Clean, ""));
            0
        }
        Ok(n) => {
            out.push(CleanupItem::new(
                NAME,
                ItemState::ReportOnly,
                format!("{n} present; they vanish when their handles close"),
            ));
            n
        }
        Err(e) => {
            out.push(CleanupItem::new(NAME, ItemState::Failed, e));
            0
        }
    }
}

fn drive_items(env: &dyn HostState, opts: CleanupOptions, live: bool, out: &mut Vec<CleanupItem>) {
    const MAP: &str = "drive mapping";
    const LABEL: &str = "drive label";
    let (maps, labels) = env.find_stale_drive();
    if maps.is_empty() && labels.is_empty() {
        out.push(CleanupItem::new("drive mappings and labels", ItemState::Clean, ""));
        return;
    }
    let ls = |v: &[char]| v.iter().map(|c| format!("{c}:")).collect::<Vec<_>>().join(", ");
    if opts.dry_run || live {
        let why = if live { "a code-sbx desktop exists, so a session is probably running" } else { "" };
        let state = if live { ItemState::ReportOnly } else { ItemState::Found };
        if !maps.is_empty() {
            out.push(CleanupItem::new(MAP, state, format!("{} {why}", ls(&maps)).trim_end().to_string()));
        }
        if !labels.is_empty() {
            out.push(CleanupItem::new(LABEL, state, format!("{} {why}", ls(&labels)).trim_end().to_string()));
        }
        return;
    }
    let rep = env.recover_drive();
    let (after_maps, after_labels) = env.find_stale_drive();
    for l in &rep.unmapped {
        let verified = !after_maps.contains(l);
        let st = if verified { ItemState::Removed } else { ItemState::Failed };
        out.push(CleanupItem::new(MAP, st, format!("{l}:")));
    }
    for l in &rep.labels_removed {
        let verified = !after_labels.contains(l);
        let st = if verified { ItemState::Removed } else { ItemState::Failed };
        out.push(CleanupItem::new(LABEL, st, format!("{l}:")));
    }
    for e in &rep.errors {
        out.push(CleanupItem::new(MAP, ItemState::Failed, e.clone()));
    }
    // anything still reported after the recovery was not removed
    for l in after_maps.iter().filter(|l| !rep.unmapped.contains(l)) {
        out.push(CleanupItem::new(MAP, ItemState::Failed, format!("{l}: still mapped after recovery")));
    }
    for l in after_labels.iter().filter(|l| !rep.labels_removed.contains(l)) {
        out.push(CleanupItem::new(LABEL, ItemState::Failed, format!("{l}: still present after recovery")));
    }
}

fn profile_items(env: &dyn HostState, opts: CleanupOptions, out: &mut Vec<CleanupItem>) {
    const NAME: &str = "AppContainer profile and host-changes.log";
    let present = env.profile_present();
    let log = env.log_present();
    if !opts.profile {
        if present {
            out.push(CleanupItem::new(
                "AppContainer profile",
                ItemState::Info,
                format!("{APPCONTAINER_NAME} present, kept (use --profile to delete it)"),
            ));
        }
        return;
    }
    if !present && !log {
        out.push(CleanupItem::new(NAME, ItemState::Clean, ""));
        return;
    }
    if opts.dry_run {
        let what = match (present, log) {
            (true, true) => "profile and log",
            (true, false) => "profile",
            _ => "log",
        };
        out.push(CleanupItem::new(NAME, ItemState::Found, what));
        return;
    }
    out.push(match env.delete_profile_and_log() {
        Ok(actions) if env.profile_present() => CleanupItem::new(
            NAME,
            ItemState::Failed,
            format!("profile still present after deleting ({})", actions.join("; ")),
        ),
        Ok(actions) => CleanupItem::new(NAME, ItemState::Removed, actions.join("; ")),
        Err(e) => CleanupItem::new(NAME, ItemState::Failed, e),
    });
}

/// Run (or, with `dry_run`, only inspect) the cleanup. One or more items per category. While a
/// session lock is held nothing is removed: the run is a dry run and its findings are report-only.
pub fn run_cleanup(env: &dyn HostState, opts: CleanupOptions) -> Vec<CleanupItem> {
    if env.session_active() {
        let mut items = run_cleanup_inner(env, CleanupOptions { dry_run: true, ..opts });
        if !opts.dry_run {
            for i in &mut items {
                if i.state == ItemState::Found {
                    i.state = ItemState::ReportOnly;
                }
            }
        }
        items.insert(
            0,
            CleanupItem::new(
                "code-sbx session",
                ItemState::ReportOnly,
                "running (session lock held); nothing was removed",
            ),
        );
        return items;
    }
    run_cleanup_inner(env, opts)
}

fn run_cleanup_inner(env: &dyn HostState, opts: CleanupOptions) -> Vec<CleanupItem> {
    let mut out = Vec::new();
    ace_items(env, opts, &mut out);
    let desktops = desktop_item(env, &mut out);
    drive_items(env, opts, desktops > 0, &mut out);
    profile_items(env, opts, &mut out);
    out
}

// ------------------------------------------------------------------ real state

/// The host as it is now: current station, drive letters, HKCU.
pub struct RealState {
    dist_root: PathBuf,
    workspace: PathBuf,
    data_dir: PathBuf,
    /// True while this cleanup run itself holds the session lock (non-dry runs), so its own lock
    /// is not mistaken for a running session.
    own_lock: bool,
}

impl RealState {
    /// `workspace` = the folder given with `--workspace` (resolved like `code-sbx shell`);
    /// `None` = the default `dist\workspace`. State files of earlier sessions are used either way.
    pub fn new(dist_root: &Path, workspace: Option<&str>) -> Result<Self, String> {
        let workspace = match workspace {
            Some(w) => crate::workspace::resolve_target_workspace(dist_root, Some(w))?,
            None => dist_root.join("workspace"),
        };
        Ok(Self { dist_root: dist_root.to_path_buf(), workspace, data_dir: dist_root.join("data"), own_lock: false })
    }
}

/// Whether the `CodeSbx.Cmd` profile is registered (its AppContainer mapping key exists in HKCU).
pub(crate) fn appcontainer_profile_exists() -> bool {
    let Ok(sid) = derive_appcontainer_sid().and_then(|s| s.to_string_sid()) else {
        return false;
    };
    let path = to_wide(&format!(r"{MAPPINGS_KEY}\{sid}"));
    let mut h: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &raw mut h) };
    if rc == ERROR_SUCCESS {
        unsafe { RegCloseKey(h) };
        true
    } else {
        false
    }
}

impl HostState for RealState {
    fn ace_count(&self) -> Result<usize, String> {
        Station::try_open_session()?.map_or(Ok(0), |s| s.count_ours())
    }

    fn recover_ace(&self) -> Result<String, String> {
        desktop::recover(&self.dist_root)
    }

    fn code_desktops(&self) -> Result<usize, String> {
        Station::try_open_session()?.map_or(Ok(0), |s| s.code_desktops())
    }

    fn session_active(&self) -> bool {
        !self.own_lock && crate::session::session_lock_held()
    }

    fn find_stale_drive(&self) -> (Vec<char>, Vec<char>) {
        drive::find_stale(&self.workspace, &self.data_dir)
    }

    fn recover_drive(&self) -> RecoveryReport {
        drive::recover_stale(&self.workspace, &self.data_dir)
    }

    fn profile_present(&self) -> bool {
        appcontainer_profile_exists()
    }

    fn log_present(&self) -> bool {
        host_changes_log_path(&self.dist_root).exists()
    }

    fn delete_profile_and_log(&self) -> Result<Vec<String>, String> {
        cleanup_host(&self.dist_root)
    }
}

/// `code-sbx cleanup-host`: run against the real host and print one line per item.
/// Exit code 0 unless an item failed.
pub fn run_cleanup_command(dist_root: &Path, opts: CleanupOptions, workspace: Option<&str>) -> i32 {
    let mut state = match RealState::new(dist_root, workspace) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cleanup-host: {e}");
            return 1;
        }
    };
    // A real run holds the session lock for its whole duration, so no launch can start (and map a
    // drive or create the profile) while cleanup removes things. If a session already holds it,
    // the run stays report-only (session_active() is true).
    let _lock = if opts.dry_run { None } else { crate::session::SessionLock::acquire().ok() };
    state.own_lock = _lock.is_some();
    let items = run_cleanup(&state, opts);
    for l in render(&items) {
        println!("{l}");
    }
    i32::from(has_failures(&items))
}

/// M015 Step 2: the safe repairs of `cleanup-host` (no `--profile`), run silently before every start: the H19
/// ACE recovery, stale drive mappings and labels, stale crash files. Takes the session lock for the duration
/// (so no launch can start meanwhile) and releases it before returning. `Err` when the repair could not run
/// (a session holds the lock: the text is [`crate::session::ALREADY_RUNNING`]). Prints nothing.
pub fn run_silent_repair(dist_root: &Path) -> Result<Vec<CleanupItem>, String> {
    let mut state = RealState::new(dist_root, None)?;
    let lock = crate::session::SessionLock::acquire()?;
    state.own_lock = true;
    let items = run_cleanup(&state, CleanupOptions { dry_run: false, profile: false });
    drop(lock);
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        aces: usize,
        desktops: usize,
        session: bool,
        maps: RefCell<Vec<char>>,
        labels: RefCell<Vec<char>>,
        profile: RefCell<bool>,
        log: bool,
        ace_msg: String,
        calls: RefCell<Vec<&'static str>>,
    }

    impl HostState for Fake {
        fn ace_count(&self) -> Result<usize, String> {
            Ok(self.aces)
        }
        fn recover_ace(&self) -> Result<String, String> {
            self.calls.borrow_mut().push("recover_ace");
            Ok(if self.aces == 0 && self.ace_msg.is_empty() { NOTHING_TO_RECOVER.to_string() } else { self.ace_msg.clone() })
        }
        fn code_desktops(&self) -> Result<usize, String> {
            Ok(self.desktops)
        }
        fn session_active(&self) -> bool {
            self.session
        }
        fn find_stale_drive(&self) -> (Vec<char>, Vec<char>) {
            (self.maps.borrow().clone(), self.labels.borrow().clone())
        }
        fn recover_drive(&self) -> RecoveryReport {
            self.calls.borrow_mut().push("recover_drive");
            RecoveryReport {
                unmapped: self.maps.take(),
                labels_removed: self.labels.take(),
                errors: Vec::new(),
            }
        }
        fn profile_present(&self) -> bool {
            *self.profile.borrow()
        }
        fn log_present(&self) -> bool {
            self.log
        }
        fn delete_profile_and_log(&self) -> Result<Vec<String>, String> {
            self.calls.borrow_mut().push("delete_profile");
            *self.profile.borrow_mut() = false;
            Ok(vec!["Deleted AppContainer profile".to_string()])
        }
    }

    const DRY: CleanupOptions = CleanupOptions { dry_run: true, profile: false };
    const REAL: CleanupOptions = CleanupOptions { dry_run: false, profile: false };

    #[test]
    fn dry_run_on_a_clean_state_reports_nothing_to_do() {
        let f = Fake::default();
        let items = run_cleanup(&f, DRY);
        assert!(nothing_to_do(&items) && !has_failures(&items));
        assert!(f.calls.borrow().is_empty(), "a dry run changes nothing");
        let lines = render(&items);
        assert_eq!(lines.last().unwrap(), "cleanup-host: nothing to do.");
        assert!(lines.contains(&"cleanup-host: H19 station ACE: not found".to_string()));
        assert!(lines.contains(&"cleanup-host: code-sbx desktops: not found".to_string()));
    }

    #[test]
    fn the_profile_alone_is_not_a_finding_without_the_profile_flag() {
        let f = Fake { profile: RefCell::new(true), ..Fake::default() };
        let items = run_cleanup(&f, DRY);
        assert!(nothing_to_do(&items));
        assert!(items.iter().any(|i| i.state == ItemState::Info && i.line().contains("--profile")));
        assert!(f.calls.borrow().is_empty());
    }

    #[test]
    fn dry_run_reports_leftovers_without_touching_them() {
        let f = Fake {
            aces: 1,
            maps: RefCell::new(vec!['X']),
            labels: RefCell::new(vec!['X']),
            ..Fake::default()
        };
        let items = run_cleanup(&f, DRY);
        assert!(!nothing_to_do(&items));
        let lines = render(&items).join("\n");
        assert!(lines.contains("H19 station ACE: found (dry run, not removed)"), "{lines}");
        assert!(lines.contains("drive mapping: found (dry run, not removed) - X:"), "{lines}");
        assert!(lines.contains("drive label: found (dry run, not removed) - X:"), "{lines}");
        assert!(f.calls.borrow().is_empty());
        assert_eq!(f.maps.borrow().len(), 1);
    }

    #[test]
    fn cleanup_removes_and_verifies_each_item() {
        let f = Fake {
            aces: 1,
            ace_msg: "leftover ACE removed (w); verified byte-identical to the crash file".into(),
            maps: RefCell::new(vec!['X']),
            labels: RefCell::new(vec!['X']),
            ..Fake::default()
        };
        let items = run_cleanup(&f, REAL);
        assert!(!has_failures(&items), "{items:?}");
        let lines = render(&items).join("\n");
        assert!(lines.contains("H19 station ACE: found, removed, verified"), "{lines}");
        assert!(lines.contains("drive mapping: found, removed, verified - X:"), "{lines}");
        assert!(lines.contains("drive label: found, removed, verified - X:"), "{lines}");
        // a second run finds nothing
        let again = run_cleanup(&Fake::default(), DRY);
        assert!(nothing_to_do(&again));
    }

    #[test]
    fn stale_crash_files_of_a_recreated_station_are_an_info_line() {
        let msg = format!("{} (DACL bytes differ); stale crash files removed", desktop::STALE_RECREATED);
        let f = Fake { aces: 0, ace_msg: msg.clone(), ..Fake::default() };
        let items = run_cleanup(&f, REAL);
        assert_eq!(items[0].state, ItemState::Info, "{items:?}");
        assert!(!has_failures(&items));
        let line = items[0].line();
        assert!(line.starts_with("cleanup-host: H19 station ACE: info - ACE absent; the station was recreated"), "{line}");
        assert!(line.ends_with("stale crash files removed"), "{line}");
        assert!(!line.contains("by hand") && !line.contains("FAILED"), "{line}");
    }

    #[test]
    fn an_ace_without_crash_file_is_not_called_verified() {
        let f = Fake { aces: 1, ace_msg: "leftover ACE removed (w); no crash file, not verified".into(), ..Fake::default() };
        let items = run_cleanup(&f, REAL);
        assert_eq!(items[0].state, ItemState::RemovedUnverified);
    }

    #[test]
    fn nothing_to_recover_with_a_suffix_is_clean() {
        let f = Fake {
            ace_msg: "nothing to recover (the session station does not exist right now)".into(),
            ..Fake::default()
        };
        let items = run_cleanup(&f, REAL);
        assert_eq!(items[0].state, ItemState::Clean);
        assert!(is_nothing_to_recover("nothing to recover"));
        assert!(!is_nothing_to_recover("leftover ACE removed (w)"));
    }

    #[test]
    fn live_desktops_are_reported_only_and_protect_the_drive() {
        let f = Fake {
            aces: 1,
            ace_msg: "ACE kept: 1 code-sbx desktop(s) remain in the station".into(),
            desktops: 1,
            maps: RefCell::new(vec!['X']),
            ..Fake::default()
        };
        let items = run_cleanup(&f, REAL);
        assert!(!has_failures(&items));
        assert!(items.iter().filter(|i| i.state == ItemState::ReportOnly).count() >= 3);
        assert_eq!(*f.calls.borrow(), ["recover_ace"], "drive must not be touched while a session lives");
        assert_eq!(f.maps.borrow().len(), 1);
    }

    #[test]
    fn a_running_session_blocks_every_removal() {
        let f = Fake {
            aces: 1,
            ace_msg: "must not be used".into(),
            session: true,
            maps: RefCell::new(vec!['X']),
            labels: RefCell::new(vec!['X']),
            profile: RefCell::new(true),
            log: true,
            ..Fake::default()
        };
        let with = CleanupOptions { dry_run: false, profile: true };
        let items = run_cleanup(&f, with);
        assert!(f.calls.borrow().is_empty(), "nothing may be changed: {:?}", f.calls.borrow());
        assert_eq!(f.maps.borrow().len(), 1);
        assert!(*f.profile.borrow());
        assert!(!has_failures(&items) && !nothing_to_do(&items));
        assert_eq!(items[0].name, "code-sbx session");
        assert!(items.iter().all(|i| !matches!(i.state, ItemState::Found | ItemState::Removed)));
        assert!(items.iter().any(|i| i.name == "H19 station ACE" && i.state == ItemState::ReportOnly));
        // a dry run only adds the session line
        let dry = run_cleanup(&f, DRY);
        assert_eq!(dry[0].name, "code-sbx session");
        assert!(f.calls.borrow().is_empty());
    }

    #[test]
    fn profile_is_deleted_only_with_the_flag() {
        let f = Fake { profile: RefCell::new(true), log: true, ..Fake::default() };
        let items = run_cleanup(&f, REAL);
        assert!(f.calls.borrow().iter().all(|c| *c != "delete_profile"));
        assert!(*f.profile.borrow());
        assert!(items.iter().all(|i| i.state != ItemState::Removed));

        let with = CleanupOptions { dry_run: false, profile: true };
        let dry = CleanupOptions { dry_run: true, profile: true };
        let items = run_cleanup(&f, dry);
        assert!(items.iter().any(|i| i.state == ItemState::Found && i.detail == "profile and log"));
        assert!(*f.profile.borrow());
        let items = run_cleanup(&f, with);
        assert!(items.iter().any(|i| i.state == ItemState::Removed && i.name.contains("profile")));
        assert!(!*f.profile.borrow());
    }

    #[test]
    fn a_failed_station_read_fails_the_item() {
        struct Broken;
        impl HostState for Broken {
            fn ace_count(&self) -> Result<usize, String> { Err("no station".into()) }
            fn recover_ace(&self) -> Result<String, String> { Err("x".into()) }
            fn code_desktops(&self) -> Result<usize, String> { Err("no station".into()) }
            fn session_active(&self) -> bool { false }
            fn find_stale_drive(&self) -> (Vec<char>, Vec<char>) { (vec![], vec![]) }
            fn recover_drive(&self) -> RecoveryReport { RecoveryReport::default() }
            fn profile_present(&self) -> bool { false }
            fn log_present(&self) -> bool { false }
            fn delete_profile_and_log(&self) -> Result<Vec<String>, String> { Ok(vec![]) }
        }
        let items = run_cleanup(&Broken, DRY);
        assert!(has_failures(&items));
        assert_eq!(items[0].line(), "cleanup-host: H19 station ACE: found, FAILED - no station");
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::desktop::{compare_snapshots, crash_paths, host_state_dir, host_test_lock};
    use crate::env_host_tests::project_tmp;
    use crate::session::{Session, SessionOptions};
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const HOLD_ENV: &str = "CODESBX_HOLD_DIST";
    const HOLD_WS_ENV: &str = "CODESBX_HOLD_WS";

    /// Removes the test folder on drop, also when the test panics.
    struct TmpGuard(PathBuf);

    impl Drop for TmpGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn bin_exe() -> PathBuf {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("debug").join("code-sbx.exe");
        assert!(p.is_file(), "build the bin first (cargo build): {}", p.display());
        p
    }

    fn fresh_dist(name: &str) -> (PathBuf, PathBuf) {
        let top = project_tmp(name);
        let _ = std::fs::remove_dir_all(&top);
        let dist = top.join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        (top, dist)
    }

    fn labels() -> BTreeSet<char> {
        ('A'..='Z').filter(|c| drive::label_present(*c)).collect()
    }

    /// Child process of the crash test: starts a session, prints a marker and waits to be killed.
    /// Does nothing unless the parent test sets the environment variable.
    #[test]
    #[ignore = "host: helper process of the crash test"]
    fn host_hold_session_helper() {
        let Ok(dist) = std::env::var(HOLD_ENV) else { return };
        let mut opts = SessionOptions::new(Path::new(&dist));
        opts.accept_host_changes = true;
        opts.workspace = std::env::var(HOLD_WS_ENV).ok();
        opts.probe_exe = Some(bin_exe());
        let s = Session::start(&opts).expect("helper session start");
        println!("HOLD-READY {}", s.drive_root);
        let _ = std::io::stdout().flush();
        std::thread::sleep(Duration::from_secs(600));
        drop(s);
    }

    /// Start the helper process (a session that holds until killed); returns it with its drive letter.
    fn spawn_helper(dist: &Path, workspace: Option<&str>) -> (std::process::Child, char) {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--ignored", "--exact", "cleanup::host_tests::host_hold_session_helper"])
            .args(["--nocapture", "--test-threads=1"])
            .env(HOLD_ENV, dist)
            .stdout(Stdio::piped());
        if let Some(w) = workspace {
            cmd.env(HOLD_WS_ENV, w);
        }
        let mut child = cmd.spawn().expect("spawn helper");
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let out = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let mut letter = None;
        let until = Instant::now() + Duration::from_secs(180);
        while Instant::now() < until {
            if let Ok(line) = rx.recv_timeout(Duration::from_millis(500)) {
                println!("helper: {line}");
                // the test harness prints "test <name> ... " on the same line
                if let Some(at) = line.find("HOLD-READY ") {
                    letter = line[at + "HOLD-READY ".len()..].chars().next();
                    break;
                }
            }
        }
        let Some(letter) = letter else {
            let _ = child.kill();
            let _ = child.wait();
            panic!("helper session did not become ready");
        };
        (child, letter)
    }

    /// Crash the helper by its exact child handle (no teardown runs) and wait until its desktop is gone.
    fn crash_helper(mut child: std::process::Child, st: &Station) {
        child.kill().expect("kill helper");
        child.wait().expect("wait helper");
        let until = Instant::now() + Duration::from_secs(15);
        while st.code_desktops().unwrap() != 0 {
            assert!(Instant::now() < until, "desktop must vanish when the helper's handles close");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    #[test]
    #[ignore = "host: session"]
    fn host_isolation_selftest_end_to_end_returns_0_with_every_item() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (top, dist) = fresh_dist("m008-isolation-e2e");
        let _tmp = TmpGuard(top.clone());
        let exe = dist.join("code-sbx.exe");
        std::fs::copy(bin_exe(), &exe).unwrap();
        // the IDE checks need the IDE tools (offline cache, as in the open.rs host tests)
        {
            use crate::download::{NODE_ASSET, NODE_LICENSE_ASSET, REH_ASSET, WEBVIEW2_ASSET};
            let cache = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".tmp").join("m005-cache");
            let (node, lic, reh, wv2) = (
                cache.join(NODE_ASSET.filename),
                cache.join(NODE_LICENSE_ASSET.filename),
                cache.join(REH_ASSET.filename),
                cache.join(WEBVIEW2_ASSET.filename),
            );
            assert!(node.is_file() && lic.is_file() && reh.is_file() && wv2.is_file(), "offline cache incomplete");
            crate::setup::install_node(&dist, &node, &lic).expect("install node");
            crate::setup::install_reh(&dist, &reh).expect("install reh");
            crate::setup::install_webview2_loader(&dist, &wv2).expect("install webview2 loader");
        }
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before = labels();

        let out = Command::new(&exe)
            .args(["self-test", "--isolation", "--accept-host-changes"])
            .output()
            .expect("run self-test --isolation");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        println!("{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(0), "exit code");
        for needle in [
            "Windows build: 10.0.",
            "Session type: ",
            "Window station: Service-0x",
            "[PASS] host.sandbox_token",
            "[PASS] host.winsta0_denied",
            "[PASS] host.winsta0_default_denied",
            "[PASS] host.station_rights_exact: rights 0x00020026",
            "[PASS] probe.winsta0",
            "[PASS] probe.default_desktop",
            "[PASS] probe.clipboard",
            "[PASS] probe.canary",
            "[PASS] run.command",
            "[PASS] ide.server_in_job",
            "[PASS] ide.clipboard_read_blocked",
            "[PASS] ide.window_no_debug_port",
            "[PASS] ide.window_devtools_disabled",
            "[PASS] IDE server",
            "[PASS] H19 ACE and desktop",
            "[PASS] drive letter and label",
            "[PASS] teardown.h19_byte_identical",
            "[PASS] teardown.station_clean",
            "[PASS] teardown.drive_letter_free",
            "[PASS] teardown.drive_label_removed",
            "Result: PASS",
        ] {
            assert!(stdout.contains(needle), "report lacks `{needle}`");
        }
        assert!(!stdout.contains("[FAIL]"));

        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(drive::letters_in_use(), letters_before);
        assert_eq!(labels(), labels_before);
        let _ = cleanup_host(&dist);
        let _ = std::fs::remove_dir_all(&top);
    }

    #[test]
    #[ignore = "host: session"]
    fn host_crash_leftovers_are_removed_by_cleanup_host() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (top, dist) = fresh_dist("m008-cleanup-crash");
        let _tmp = TmpGuard(top.clone());
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before = labels();

        let (child, letter) = spawn_helper(&dist, None);
        assert_eq!(st.count_ours().unwrap(), 1, "ACE present while the session runs");
        assert!(appcontainer_profile_exists(), "profile registered by the session");

        // while the session lives, cleanup-host (even without --dry-run) only reports
        let live = run_cleanup(&RealState::new(&dist, None).unwrap(), CleanupOptions { dry_run: false, profile: true });
        for l in render(&live) {
            println!("live: {l}");
        }
        assert_eq!(live[0].name, "code-sbx session");
        assert!(!has_failures(&live) && live.iter().all(|i| i.state != ItemState::Removed));
        assert_eq!(st.count_ours().unwrap(), 1, "live session: ACE untouched");
        assert!(drive::query_target(letter).is_some() && drive::label_present(letter));
        assert!(appcontainer_profile_exists(), "live session: profile untouched");

        // crash: end the helper by its exact child handle (PID), no teardown runs
        crash_helper(child, &st);

        // leftovers are there
        assert_eq!(st.count_ours().unwrap(), 1);
        assert!(drive::query_target(letter).is_some());
        assert!(drive::label_present(letter));
        let (f1, f2) = crash_paths(&host_state_dir(&dist), &st.name);
        assert!(f1.exists() && f2.exists(), "crash files present");

        // dry run reports everything and changes nothing
        let state = RealState::new(&dist, None).unwrap();
        let dry = run_cleanup(&state, CleanupOptions { dry_run: true, profile: true });
        for l in render(&dry) {
            println!("{l}");
        }
        let has = |items: &[CleanupItem], name: &str, s: ItemState| {
            items.iter().any(|i| i.name == name && i.state == s)
        };
        assert!(has(&dry, "H19 station ACE", ItemState::Found));
        assert!(has(&dry, "drive mapping", ItemState::Found));
        assert!(has(&dry, "drive label", ItemState::Found));
        assert!(has(&dry, "AppContainer profile and host-changes.log", ItemState::Found));
        assert!(!nothing_to_do(&dry));
        assert_eq!(st.count_ours().unwrap(), 1, "dry run must not remove the ACE");
        assert!(drive::query_target(letter).is_some(), "dry run must not unmap");

        // cleanup without --profile keeps the profile
        let real = run_cleanup(&state, CleanupOptions { dry_run: false, profile: false });
        for l in render(&real) {
            println!("{l}");
        }
        assert!(!has_failures(&real), "{real:?}");
        assert!(has(&real, "H19 station ACE", ItemState::Removed), "{real:?}");
        assert!(has(&real, "drive mapping", ItemState::Removed));
        assert!(has(&real, "drive label", ItemState::Removed));
        compare_snapshots(&before, &st.snapshot().unwrap()).expect("station byte-identical");
        assert_eq!(st.count_ours().unwrap(), 0);
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert!(drive::query_target(letter).is_none(), "letter {letter} free");
        assert_eq!(drive::letters_in_use(), letters_before);
        assert!(!drive::label_present(letter));
        assert_eq!(labels(), labels_before);
        assert!(!f1.exists() && !f2.exists(), "crash files deleted");
        assert!(appcontainer_profile_exists(), "profile stays without --profile");

        // a second dry run finds nothing (the profile line is information only)
        let again = run_cleanup(&state, CleanupOptions { dry_run: true, profile: false });
        assert!(nothing_to_do(&again), "{again:?}");
        assert_eq!(render(&again).last().unwrap(), "cleanup-host: nothing to do.");

        // --profile deletes the profile and the log
        let prof = run_cleanup(&state, CleanupOptions { dry_run: false, profile: true });
        assert!(has(&prof, "AppContainer profile and host-changes.log", ItemState::Removed), "{prof:?}");
        assert!(!appcontainer_profile_exists());
        assert!(!host_changes_log_path(&dist).exists());
        let _ = std::fs::remove_dir_all(&top);
    }

    /// A crash with `--workspace <sub>`: the mapping targets the sub folder, not `dist\workspace`.
    /// cleanup-host finds it through the state file and removes it, byte-identically.
    #[test]
    #[ignore = "host: session"]
    fn host_crash_with_a_workspace_is_found_by_the_state_file_and_removed() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let (top, dist) = fresh_dist("m008-cleanup-ws");
        let _tmp = TmpGuard(top.clone());
        std::fs::create_dir_all(dist.join("workspace").join("sub")).unwrap();
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before = labels();

        let (child, letter) = spawn_helper(&dist, Some("sub"));
        crash_helper(child, &st);

        let data = dist.join("data");
        let state_file = drive::state_file(&data, letter);
        assert!(state_file.is_file(), "state file written by the session");
        let target = drive::query_target(letter).expect("mapping left behind");
        println!("leftover {letter}: {target}");
        assert!(target.to_ascii_lowercase().ends_with(r"\workspace\sub"), "{target}");
        assert!(drive::label_present(letter));
        assert_eq!(st.count_ours().unwrap(), 1);

        // the default workspace alone would not match; the state file does
        let default_only = RealState::new(&dist, None).unwrap();
        let dry = run_cleanup(&default_only, CleanupOptions { dry_run: true, profile: false });
        for l in render(&dry) {
            println!("{l}");
        }
        assert!(dry.iter().any(|i| i.name == "drive mapping" && i.state == ItemState::Found), "{dry:?}");
        // --workspace sub finds the same mapping
        let with_ws = RealState::new(&dist, Some("sub")).unwrap();
        let (maps, _) = with_ws.find_stale_drive();
        assert_eq!(maps, vec![letter]);
        assert!(drive::query_target(letter).is_some(), "dry run must not unmap");

        let real = run_cleanup(&default_only, CleanupOptions { dry_run: false, profile: false });
        for l in render(&real) {
            println!("{l}");
        }
        assert!(!has_failures(&real), "{real:?}");
        assert!(real.iter().any(|i| i.name == "drive mapping" && i.state == ItemState::Removed));
        assert!(drive::query_target(letter).is_none(), "letter {letter} free");
        assert!(!drive::label_present(letter));
        assert!(!state_file.exists(), "state file deleted after the verified unmap");
        compare_snapshots(&before, &st.snapshot().unwrap()).expect("station byte-identical");
        assert_eq!(drive::letters_in_use(), letters_before);
        assert_eq!(labels(), labels_before);
        let again = run_cleanup(&default_only, CleanupOptions { dry_run: true, profile: false });
        assert!(nothing_to_do(&again), "{again:?}");
        let _ = cleanup_host(&dist);
    }
}