//! Diagnose mode (M011 Step 8, 3b): `code-sbx.exe diagnose` is the normal `open` flow with extra logging
//! into `data\diagnose\<time>\` (host-only: the folder is created after the session start has stamped the
//! `data\` permissions, so it inherits them). Nothing about the sandbox, token, job limits or window
//! rules changes; only logs are added: launch step timings, process start and exit (image name and exit
//! code, never a command line), a copy of `security.log` (usage every minute) and `ide-net.log` lines
//! (window, navigation, process failure, network decisions by host, refused clipboard reads).
//! The raw logs stay in the folder (useful locally, NOT redacted); on close the redacted report (with these
//! logs) is written into it as `report.txt` and opened in Notepad. The folder is not opened: attach only
//! `report.txt`. The `ide-net.log` copy has URL paths and queries dropped (host only); bare request paths in
//! its lines are not cut, so only the report is safe to attach. `net-broker.log` (M012 Step 1B) has one line per
//! network broker decision (time, ALLOW/REFUSE/ERROR/DROPPED/BUSY/BADFRAME, host:port, the reason of a refusal); no
//! resolved address, path, header or body. A normal run writes no network log at all.
//!
//! At the start, diagnose folders older than 7 days, and all but the newest 3, are removed. Only folders
//! with our name pattern are touched, and no link is ever followed.

use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::netbroker::{Event, Observer, event_line};
use crate::netutil::{NetLog, local_stamp};

pub const DIAGNOSE_DIR: &str = "diagnose";
/// The broker log inside a diagnose folder (written only in diagnose mode).
pub const BROKER_LOG: &str = "net-broker.log";
pub const KEEP_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
pub const KEEP_COUNT: usize = 3;
/// Interval of the usage line in diagnose mode.
pub const USAGE_EVERY: Duration = Duration::from_secs(60);
pub const CLOSING_LINE: &str = "Read it, then attach it to a GitHub issue. Attach only report.txt.";
/// Cap of each diagnose log file (rolled once to `.1`).
const LOG_CAP: u64 = 4 * 1024 * 1024;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// `YYYYMMDD-HHMMSS` (what [`crate::report::file_stamp`] makes).
pub fn is_diagnose_folder_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 15 && b[8] == b'-' && b.iter().enumerate().all(|(i, c)| i == 8 || c.is_ascii_digit())
}

/// Which folders to remove: of the matching names, everything but the newest `keep` (names sort by time)
/// and everything older than `max_age`. `entries` are `(name, age)`. Other names are never returned.
pub fn select_removals(entries: &[(String, Duration)], keep: usize, max_age: Duration) -> Vec<String> {
    let mut ours: Vec<&(String, Duration)> = entries.iter().filter(|(n, _)| is_diagnose_folder_name(n)).collect();
    ours.sort_by(|a, b| b.0.cmp(&a.0));
    ours.iter().enumerate().filter(|(i, (_, age))| *i >= keep || *age > max_age).map(|(_, (n, _))| n.clone()).collect()
}

/// Removes `path` and everything below it without following a link: a real folder is emptied then removed;
/// a link (symlink or junction) or file is removed itself, never entered.
pub fn remove_tree_no_follow(path: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let is_link = meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    if meta.is_dir() && !is_link {
        for e in fs::read_dir(path)? {
            remove_tree_no_follow(&e?.path())?;
        }
        return fs::remove_dir(path);
    }
    // a directory link (junction or directory symlink) is removed as a directory entry, which only deletes the link
    if meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
}

/// Removes the diagnose folders that are too old or too many; returns the names removed.
pub fn prune(diag_root: &Path) -> Vec<String> {
    prune_except(diag_root, None)
}

/// Like [`prune`], but the folder named `current` (the run in progress) is never touched or counted.
pub fn prune_except(diag_root: &Path, current: Option<&str>) -> Vec<String> {
    let Ok(rd) = fs::read_dir(diag_root) else { return Vec::new() };
    let now = SystemTime::now();
    let mut entries = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if current == Some(name.as_str()) {
            continue;
        }
        // only real folders of our pattern (a link with such a name is left alone)
        let Ok(m) = fs::symlink_metadata(e.path()) else { continue };
        if !m.is_dir() || m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            continue;
        }
        let age = m.created().or_else(|_| m.modified()).ok().and_then(|t| now.duration_since(t).ok()).unwrap_or_default();
        entries.push((name, age));
    }
    let mut removed = Vec::new();
    for name in select_removals(&entries, KEEP_COUNT, KEEP_MAX_AGE) {
        if remove_tree_no_follow(&diag_root.join(&name)).is_ok() {
            removed.push(name);
        }
    }
    removed
}

struct State {
    dir: Option<PathBuf>,
    log: Option<Arc<NetLog>>,
    net: Option<Arc<NetLog>>,
    security: Option<Arc<NetLog>>,
    /// `net-broker.log`: the network broker's decisions (host:port only)
    broker: Option<Arc<NetLog>>,
    /// lines from before the folder exists
    early: Vec<String>,
    /// broker lines from before the folder exists (the launch self-check runs first)
    broker_early: Vec<String>,
}

/// One diagnose run: the folder, its logs and the launch clock.
pub struct Diagnose {
    data_dir: PathBuf,
    t0: Instant,
    state: Mutex<State>,
}

impl Diagnose {
    /// Starts the run: removes old diagnose folders. The folder itself is made by [`Self::open_folder`].
    pub fn start(dist_root: &Path) -> Arc<Self> {
        let data_dir = dist_root.join("data");
        let removed = prune(&data_dir.join(DIAGNOSE_DIR));
        let d = Arc::new(Self {
            data_dir,
            t0: Instant::now(),
            state: Mutex::new(State { dir: None, log: None, net: None, security: None, broker: None, early: Vec::new(), broker_early: Vec::new() }),
        });
        d.note("diagnose mode start");
        if !removed.is_empty() {
            d.note(&format!("removed {} old diagnose folder(s)", removed.len()));
        }
        d
    }

    /// Creates `data\diagnose\<time>\` and its logs (call after the session start stamped `data\`).
    pub fn open_folder(&self) -> Result<PathBuf, String> {
        let root = self.data_dir.join(DIAGNOSE_DIR);
        fs::create_dir_all(&root).map_err(|e| format!("cannot create `{}`: {e}", root.display()))?;
        let base = crate::report::file_stamp(&local_stamp());
        let mut dir = root.join(&base);
        let mut n = 1;
        loop {
            match fs::create_dir(&dir) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 50 => {
                    n += 1;
                    dir = root.join(format!("{base}-{n}"));
                }
                Err(e) => return Err(format!("cannot create `{}`: {e}", dir.display())),
            }
        }
        let mk = |name: &str| NetLog::with_cap(Some(&dir.join(name)), LOG_CAP);
        let (log, net, security) = (mk("diagnose.log"), mk("ide-net.log"), mk("security.log"));
        let broker = mk(BROKER_LOG);
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for l in s.early.drain(..) {
            log.log(&l);
        }
        for l in s.broker_early.drain(..) {
            broker.log(&l);
        }
        s.broker = Some(broker);
        s.dir = Some(dir.clone());
        s.log = Some(log);
        s.net = Some(net);
        s.security = Some(security);
        Ok(dir)
    }

    pub fn dir(&self) -> Option<PathBuf> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).dir.clone()
    }

    /// The main diagnose log (launch timings, process events, errors).
    pub fn log(&self) -> Option<Arc<NetLog>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).log.clone()
    }

    /// Copy target of `ide-net.log` (window, bridge, tunnel events).
    pub fn net_copy(&self) -> Option<Arc<NetLog>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).net.clone()
    }

    /// Copy target of `security.log` (usage lines every minute, boxes, limits).
    pub fn security_copy(&self) -> Option<Arc<NetLog>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).security.clone()
    }

    /// The observer for the network broker: one stamped line per decision (kept in memory until the folder exists).
    /// Only diagnose mode makes one; a normal run attaches none, so it records no network traffic.
    pub fn broker_observer(self: &Arc<Self>) -> Observer {
        let d = self.clone();
        Arc::new(move |e: &Event| d.broker_note(&event_line(e)))
    }

    fn broker_note(&self, text: &str) {
        let line = format!("{} {text}", local_stamp());
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match s.broker.clone() {
            Some(l) => {
                drop(s);
                l.log(&line);
            }
            None => {
                if s.broker_early.len() < 1000 {
                    s.broker_early.push(line);
                }
            }
        }
    }

    /// A line with a time stamp (kept in memory until the folder exists).
    pub fn note(&self, line: &str) {
        let line = format!("{} {line}", local_stamp());
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match s.log.clone() {
            Some(l) => {
                drop(s);
                l.log(&line);
            }
            None => s.early.push(line),
        }
    }

    /// A launch step finished: `<what>: N ms (at +M ms)`.
    pub fn step(&self, what: &str, took: Duration) {
        self.note(&format!("launch step {what}: {} ms (at +{} ms)", took.as_millis(), self.t0.elapsed().as_millis()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(n: &str, days: u64) -> (String, Duration) {
        (n.to_string(), Duration::from_secs(days * 24 * 3600))
    }

    #[test]
    fn only_our_folder_names_match() {
        assert!(is_diagnose_folder_name("20261209-202353"));
        for bad in ["", "20261209-20235", "20261209_202353", "2026120a-202353", "20261209-202353-2", "diagnose", "..", "20261209-2023530"] {
            assert!(!is_diagnose_folder_name(bad), "{bad}");
        }
    }

    #[test]
    fn old_and_surplus_folders_are_selected_and_foreign_names_never() {
        let v = [
            e("20261201-100000", 8),
            e("20261208-100000", 1),
            e("20261209-100000", 0),
            e("20261207-100000", 2),
            e("20261206-100000", 3),
            e("notes", 30),
            e("20261209-100000-2", 30),
        ];
        let mut r = select_removals(&v, 3, Duration::from_secs(7 * 24 * 3600));
        r.sort();
        // newest 3 kept: 12-09, 12-08, 12-07; 12-06 is surplus, 12-01 is surplus and old
        assert_eq!(r, ["20261201-100000", "20261206-100000"]);
        // within the 3 but older than 7 days
        let v = [e("20261209-100000", 0), e("20261201-100000", 8)];
        assert_eq!(select_removals(&v, 3, Duration::from_secs(7 * 24 * 3600)), ["20261201-100000"]);
        assert!(select_removals(&[e("20261209-100000", 0)], 3, KEEP_MAX_AGE).is_empty());
        assert!(select_removals(&[], 3, KEEP_MAX_AGE).is_empty());
    }

    #[test]
    fn prune_removes_surplus_folders_and_never_enters_a_link() {
        let top = crate::env_host_tests::project_tmp(&format!("diag-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        let _g = crate::env_host_tests::TmpGuard(top.clone());
        let root = top.join("data").join(DIAGNOSE_DIR);
        for n in ["20261201-000001", "20261202-000001", "20261203-000001", "20261204-000001", "20261205-000001"] {
            fs::create_dir_all(root.join(n).join("sub")).unwrap();
            fs::write(root.join(n).join("sub").join("a.log"), "x").unwrap();
        }
        fs::create_dir_all(root.join("mine")).unwrap();
        fs::write(root.join("mine").join("keep.txt"), "x").unwrap();
        // a junction with a matching old name that points at a folder with a file: left alone, target untouched
        let target = top.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("precious.txt"), "x").unwrap();
        let junction = root.join("20261100-000001");
        let linked = crate::safefs::test_support::junction(&junction, &target);
        let removed = prune(&root);
        assert_eq!(removed.len(), 2, "{removed:?}");
        for n in ["20261203-000001", "20261204-000001", "20261205-000001", "mine"] {
            assert!(root.join(n).is_dir(), "{n}");
        }
        assert!(!root.join("20261201-000001").exists() && !root.join("20261202-000001").exists());
        assert!(target.join("precious.txt").is_file());
        if linked {
            assert!(junction.exists(), "a link with our pattern is skipped, not removed");
            // remove_tree_no_follow on a junction removes only the link
            remove_tree_no_follow(&junction).unwrap();
            assert!(!junction.exists() && target.join("precious.txt").is_file());
        }
        assert!(prune(&top.join("missing")).is_empty());
    }

    #[test]
    fn the_broker_observer_writes_one_stamped_line_per_event_into_the_diagnose_folder() {
        use crate::netbroker::{Event, Refusal};
        let top = crate::env_host_tests::project_tmp(&format!("diag-broker-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        let _g = crate::env_host_tests::TmpGuard(top.clone());
        let d = Diagnose::start(&top);
        let obs = d.broker_observer();
        // an event before the folder exists is kept and written once the folder is made
        obs(&Event::Refuse { kind: b'C', host: "10.0.0.1".into(), port: 443, reason: Refusal::Address("10.0.0.1".parse().unwrap()) });
        let dir = d.open_folder().unwrap();
        obs(&Event::Allow { kind: b'C', host: "example.com".into(), port: 443 });
        let text = fs::read_to_string(dir.join(BROKER_LOG)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(lines[0].contains(" REFUSE 10.0.0.1:443 ") && lines[1].ends_with(" ALLOW example.com:443"), "{text}");
        // the stamp comes first: `YYYY-MM-DD HH:MM:SS.mmm +HH:MM `
        assert!(lines[1].as_bytes()[4] == b'-' && lines[1].as_bytes()[19] == b'.', "{text}");
        // never written outside the diagnose folder
        assert!(!top.join("data").join("net-broker.log").exists() && !top.join("data").join("ide-net.log").exists());
    }

    #[test]
    fn the_run_keeps_early_lines_and_writes_its_logs_into_a_new_folder() {
        let top = crate::env_host_tests::project_tmp(&format!("diag-run-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        let _g = crate::env_host_tests::TmpGuard(top.clone());
        let d = Diagnose::start(&top);
        d.step("session", Duration::from_millis(1234));
        assert!(d.dir().is_none() && d.log().is_none());
        let dir = d.open_folder().unwrap();
        assert!(dir.starts_with(top.join("data").join(DIAGNOSE_DIR)) && dir.is_dir());
        d.note("later");
        let text = fs::read_to_string(dir.join("diagnose.log")).unwrap();
        assert!(text.contains("diagnose mode start") && text.contains("launch step session: 1234 ms") && text.contains("later"), "{text}");
        assert!(dir.join("ide-net.log").is_file() && dir.join("security.log").is_file());
        // a copy target receives what is teed into it
        let src = NetLog::new(None);
        src.set_tee(d.net_copy());
        src.log("window: navigation starting");
        assert!(fs::read_to_string(dir.join("ide-net.log")).unwrap().contains("window: navigation starting"));
        // the ide-net copy keeps the host only of a URL
        let src2 = NetLog::new(None);
        src2.set_tee_urls_reduced(d.net_copy());
        src2.log("tunnel: GET https://example.org/private/path?tkn=1 ok");
        let copy = fs::read_to_string(dir.join("ide-net.log")).unwrap();
        assert!(copy.contains("GET https://example.org ok") && !copy.contains("private"), "{copy}");
        // the folder of the current run is never pruned, even when it would be surplus
        let root = top.join("data").join(DIAGNOSE_DIR);
        let cur = dir.file_name().unwrap().to_string_lossy().into_owned();
        for n in ["29990101-000001", "29990102-000001", "29990103-000001", "29990104-000001"] {
            fs::create_dir(root.join(n)).unwrap();
        }
        let removed = prune_except(&root, Some(&cur));
        assert!(!removed.contains(&cur) && dir.is_dir(), "{removed:?}");
    }
}
