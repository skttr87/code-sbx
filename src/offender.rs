//! M010 Step 5 (rules row H26, approved 2026-12-08): end repeat offenders.
//!
//! The first system box attributed to a sandbox process only gets the warning (Steps 2 and 3). If a SECOND
//! box attributed to the SAME process (same PID and same creation time) appears within 60 s, the host
//! posts WM_CLOSE to THAT box. When the watcher then reports the close as confirmed (the culprit thread's wait
//! ended within 50 ms of the close, knowledge section 1), the process is ended by an exact handle: opened by
//! PID, in our job (`IsProcessInJob`), creation time equal, then `TerminateProcess`. Not confirmed = the process
//! is left alone and the warnings go on.
//!
//! Only attributed boxes are ever closed; unattributed boxes are never closed and never counted; counting is
//! per process (a burst from several processes is not combined); the counter of an ended process is cleared.
//! Switch: `sandbox.toml [watcher] end_repeat_offenders` (default true; false = warn only, one log line).
//! No thread of its own: it is a [`Sink`] that runs on the watcher's worker thread.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{BOOL, FILETIME, HWND};
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, TerminateProcess,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};

use crate::OwnedHandle;
use crate::job::SandboxJob;
use crate::netutil::{NetLog, local_stamp};
use crate::warn::{ended_text, safe_image};
use crate::watcher::{Confirmation, Culprit, Sink, WatchEvent};

/// A second box of the same process within this long is a repeat.
pub const REPEAT_WINDOW: Duration = Duration::from_secs(60);
/// The box must be reported closed this long after our WM_CLOSE, else it was not our close.
pub const CLOSE_GRACE: Duration = Duration::from_millis(2500);
/// Exit code of an ended process.
pub const ENDED_EXIT_CODE: u32 = 0x5B01;
const MAX_KEYS: usize = 64;
const MAX_STAMPS: usize = 64;
const MAX_PENDING: usize = 16;

// ------------------------------------------------------------------ the counter (pure)

/// Boxes per process (PID + creation time, so a reused PID is another process) inside the window.
#[derive(Default)]
pub struct Counter {
    seen: HashMap<(u32, i64), Vec<Instant>>,
}

impl Counter {
    /// Note one more attributed box of the process. Returns how many boxes of THIS process lie in the last
    /// 60 s (this one included) and the time from the oldest of them to now.
    pub fn note(&mut self, now: Instant, pid: u32, created: i64) -> (usize, Duration) {
        self.seen.retain(|_, v| {
            v.retain(|t| now.saturating_duration_since(*t) <= REPEAT_WINDOW);
            !v.is_empty()
        });
        let key = (pid, created);
        if !self.seen.contains_key(&key) && self.seen.len() >= MAX_KEYS {
            // bounded memory: the process whose last box is the oldest goes
            if let Some(old) = self.seen.iter().min_by_key(|(_, v)| v.last().copied()).map(|(k, _)| *k) {
                self.seen.remove(&old);
            }
        }
        let v = self.seen.entry(key).or_default();
        v.push(now);
        if v.len() > MAX_STAMPS {
            v.remove(0);
        }
        (v.len(), now.saturating_duration_since(v[0]))
    }

    /// After a process was ended its count starts over.
    pub fn clear(&mut self, pid: u32, created: i64) {
        self.seen.remove(&(pid, created));
    }
}

// ------------------------------------------------------------------ what the host does (a fake in the tests)

pub trait Actions: Send + Sync {
    /// Post WM_CLOSE to the attributed box. False when it is no longer a box of the session's csrss.exe.
    fn close_box(&self, hwnd: isize, csrss_pid: u32) -> bool;
    /// End the process by its exact handle (checked: in our job, same creation time).
    fn end_process(&self, c: &Culprit) -> Result<(), String>;
    /// Tell the user in the IDE banner.
    fn notice(&self, text: &str);
}

pub struct RealActions {
    job: Arc<SandboxJob>,
    notice: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}

impl Actions for RealActions {
    fn close_box(&self, hwnd: isize, csrss_pid: u32) -> bool {
        crate::watcher::is_live_session_box(hwnd, csrss_pid) && unsafe { PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0) } != 0
    }

    fn end_process(&self, c: &Culprit) -> Result<(), String> {
        if !self.job.live_pids().map_err(|e| format!("job process list: {e}"))?.contains(&c.pid) {
            return Err("the process is not in the job's process list any more".into());
        }
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, 0, c.pid) };
        let h = OwnedHandle::from_raw(raw).ok_or_else(|| format!("OpenProcess failed: {}", crate::last_win32_error()))?;
        let mut inside: BOOL = 0;
        if unsafe { IsProcessInJob(h.as_raw(), self.job.handle(), &raw mut inside) } == 0 || inside == 0 {
            return Err("the process is not in our job".into());
        }
        let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut cr, mut e, mut k, mut u) = (z, z, z, z);
        if unsafe { GetProcessTimes(h.as_raw(), &raw mut cr, &raw mut e, &raw mut k, &raw mut u) } == 0 {
            return Err(format!("GetProcessTimes failed: {}", crate::last_win32_error()));
        }
        let created = ((cr.dwHighDateTime as i64) << 32) | i64::from(cr.dwLowDateTime);
        if created != c.created {
            return Err("creation time differs (the PID belongs to another process now)".into());
        }
        if unsafe { TerminateProcess(h.as_raw(), ENDED_EXIT_CODE) } == 0 {
            return Err(format!("TerminateProcess failed: {}", crate::last_win32_error()));
        }
        Ok(())
    }

    fn notice(&self, text: &str) {
        if let Some(n) = &self.notice {
            n(text);
        }
    }
}

// ------------------------------------------------------------------ the decision

struct Pending {
    culprit: Culprit,
    n: usize,
    span: Duration,
    posted: Instant,
}

#[derive(Default)]
struct State {
    counter: Counter,
    /// boxes we posted WM_CLOSE to, by watcher box id
    pending: HashMap<u64, Pending>,
}

pub struct Offenders {
    enabled: bool,
    act: Box<dyn Actions>,
    log: OnceLock<Arc<NetLog>>,
    state: Mutex<State>,
}

impl Offenders {
    /// Real use. `notice` shows a text in the IDE banner (`Warnings::notice_fn`).
    pub fn new(enabled: bool, job: Arc<SandboxJob>, notice: Option<Arc<dyn Fn(&str) + Send + Sync>>) -> Arc<Offenders> {
        Offenders::with_actions(enabled, Box::new(RealActions { job, notice }))
    }

    pub fn with_actions(enabled: bool, act: Box<dyn Actions>) -> Arc<Offenders> {
        Arc::new(Offenders { enabled, act, log: OnceLock::new(), state: Mutex::new(State::default()) })
    }

    /// The security log (the watcher's: one writer per file). Call once, right after the watcher started.
    pub fn attach_log(&self, log: Arc<NetLog>) {
        let _ = self.log.set(log);
    }

    pub fn sink(self: &Arc<Self>) -> Sink {
        let me = self.clone();
        Arc::new(move |ev: &WatchEvent| me.handle(ev, Instant::now()))
    }

    fn line(&self, rest: &str) {
        if let Some(l) = self.log.get() {
            l.log(&format!("{} {rest}", local_stamp()));
        }
    }

    pub fn handle(&self, ev: &WatchEvent, now: Instant) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pending.retain(|_, p| now.saturating_duration_since(p.posted) <= CLOSE_GRACE * 4);
        match ev {
            WatchEvent::Attributed { info, culprit, .. } => {
                let (n, span) = st.counter.note(now, culprit.pid, culprit.created);
                if n < 2 {
                    return; // the first box: warning only
                }
                let who = format!("{}/{}", safe_image(&culprit.image), culprit.pid);
                let secs = span.as_secs_f64();
                if !self.enabled {
                    self.line(&format!("repeat offender detected, ending disabled ({who}, {n} system boxes in {secs:.1} s)"));
                    return;
                }
                if !self.act.close_box(info.hwnd, info.csrss_pid) {
                    self.line(&format!("repeat offender {who}: the box could not be closed (not a session box any more), not ended"));
                    return;
                }
                if st.pending.len() >= MAX_PENDING {
                    let oldest = st.pending.iter().min_by_key(|(_, p)| p.posted).map(|(k, _)| *k);
                    if let Some(k) = oldest {
                        st.pending.remove(&k);
                    }
                }
                self.line(&format!("repeat offender {who}: {n} system boxes in {secs:.1} s, WM_CLOSE sent to box hwnd=0x{:x}", info.hwnd));
                st.pending.insert(info.id, Pending { culprit: culprit.clone(), n, span, posted: now });
            }
            WatchEvent::Closed { info, culprit, confirmation, .. } => {
                let Some(p) = st.pending.remove(&info.id) else { return };
                let who = format!("{}/{}", safe_image(&p.culprit.image), p.culprit.pid);
                if now.saturating_duration_since(p.posted) > CLOSE_GRACE {
                    self.line(&format!("repeat box of {who} closed late (not by our WM_CLOSE) - not ended"));
                    return;
                }
                if culprit.as_ref().map(|c| (c.pid, c.created)) != Some((p.culprit.pid, p.culprit.created)) {
                    self.line(&format!("repeat box of {who}: the close was not attributed to it - not ended"));
                    return;
                }
                match confirmation {
                    Confirmation::Confirmed => match self.act.end_process(&p.culprit) {
                        Ok(()) => {
                            st.counter.clear(p.culprit.pid, p.culprit.created);
                            self.line(&format!("ended {who} after {} system boxes in {:.1} s (confirmed)", p.n, p.span.as_secs_f64()));
                            self.act.notice(&ended_text(&safe_image(&p.culprit.image)));
                        }
                        Err(e) => self.line(&format!("could not end {who}: {e}")),
                    },
                    Confirmation::NotConfirmed(why) => {
                        self.line(&format!("repeat box not confirmed \u{2014} not ended ({who}: {why})"));
                    }
                    Confirmation::NotApplicable => {
                        self.line(&format!("repeat box not confirmed \u{2014} not ended ({who}: not attributed)"));
                    }
                }
            }
            WatchEvent::Unattributed { .. } => {}
        }
    }
}

/// Both sinks, in order (badge and banner first, then the offender rule).
pub fn chain(a: Sink, b: Sink) -> Sink {
    Arc::new(move |ev: &WatchEvent| {
        a(ev);
        b(ev);
    })
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watcher::BoxInfo;
    use std::path::Path;

    #[derive(Default)]
    struct Calls {
        closed: Vec<(isize, u32)>,
        ended: Vec<u32>,
        notices: Vec<String>,
    }

    struct Fake {
        calls: Arc<Mutex<Calls>>,
        can_close: bool,
        end_ok: bool,
    }

    impl Actions for Fake {
        fn close_box(&self, hwnd: isize, csrss_pid: u32) -> bool {
            self.calls.lock().unwrap().closed.push((hwnd, csrss_pid));
            self.can_close
        }

        fn end_process(&self, c: &Culprit) -> Result<(), String> {
            self.calls.lock().unwrap().ended.push(c.pid);
            if self.end_ok { Ok(()) } else { Err("denied".into()) }
        }

        fn notice(&self, text: &str) {
            self.calls.lock().unwrap().notices.push(text.to_string());
        }
    }

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = crate::env_host_tests::project_tmp(tag);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn setup(tag: &str, enabled: bool, can_close: bool, end_ok: bool) -> (Arc<Offenders>, Arc<Mutex<Calls>>, std::path::PathBuf) {
        let d = tmp(tag);
        let calls = Arc::new(Mutex::new(Calls::default()));
        let o = Offenders::with_actions(enabled, Box::new(Fake { calls: calls.clone(), can_close, end_ok }));
        o.attach_log(NetLog::new(Some(&d.join(crate::watcher::SECURITY_LOG_FILE))));
        (o, calls, d)
    }

    fn log_of(d: &Path) -> String {
        std::fs::read_to_string(d.join(crate::watcher::SECURITY_LOG_FILE)).unwrap_or_default()
    }

    fn info(id: u64) -> BoxInfo {
        BoxInfo { id, hwnd: 0x100 + id as isize, csrss_pid: 600, shown_tick: 1, time: String::new() }
    }

    fn culprit(pid: u32, created: i64) -> Culprit {
        Culprit { pid, created, image: "powershell.exe".into(), tid: 7, wait_time: 1 }
    }

    fn attributed(id: u64, c: &Culprit) -> WatchEvent {
        WatchEvent::Attributed { info: info(id), culprit: c.clone(), text: "t".into(), decided_ms: 220 }
    }

    fn closed(id: u64, c: Option<&Culprit>, conf: Confirmation) -> WatchEvent {
        WatchEvent::Closed { info: info(id), culprit: c.cloned(), open_ms: 100, confirmation: conf }
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn counter_counts_per_process_inside_sixty_seconds() {
        let mut c = Counter::default();
        let t0 = Instant::now();
        assert_eq!(c.note(t0, 10, 1).0, 1);
        assert_eq!(c.note(t0 + secs(30), 10, 1).0, 2);
        // sliding window: 60 s after the first, still in; 61 s, the first is gone
        assert_eq!(c.note(t0 + secs(60), 10, 1).0, 3);
        let (n, span) = c.note(t0 + secs(91), 10, 1);
        assert_eq!(n, 2, "the boxes at 0 s and 30 s are out of the window");
        assert_eq!(span, secs(31));
        // alone for more than 60 s: a new first box
        assert_eq!(c.note(t0 + secs(400), 10, 1).0, 1);
        // another process or a reused PID (other creation time) is another count
        let mut c = Counter::default();
        assert_eq!(c.note(t0, 10, 1).0, 1);
        assert_eq!(c.note(t0 + secs(1), 11, 1).0, 1, "other pid");
        assert_eq!(c.note(t0 + secs(2), 10, 2).0, 1, "same pid, other creation time");
        assert_eq!(c.note(t0 + secs(3), 12, 5).0, 1);
        assert_eq!(c.note(t0 + secs(4), 10, 1).0, 2, "the first process is counted on its own");
        // cleared after it was ended
        c.clear(10, 1);
        assert_eq!(c.note(t0 + secs(5), 10, 1).0, 1);
    }

    #[test]
    fn counter_memory_is_bounded() {
        let mut c = Counter::default();
        let t0 = Instant::now();
        for i in 0..500u32 {
            for j in 0..3 {
                c.note(t0 + Duration::from_millis(u64::from(i) * 3 + j), i, 1);
            }
        }
        assert!(c.seen.len() <= MAX_KEYS && c.seen.values().all(|v| v.len() <= MAX_STAMPS));
        let mut c = Counter::default();
        for i in 0..300u64 {
            c.note(t0 + Duration::from_millis(i), 1, 1);
        }
        assert_eq!(c.seen[&(1, 1)].len(), MAX_STAMPS);
    }

    #[test]
    fn the_second_box_is_closed_and_a_confirmed_close_ends_the_process() {
        let (o, calls, d) = setup("m010-off-1", true, true, true);
        let c = culprit(10, 111);
        let t0 = Instant::now();
        // first box: warning only, nothing is closed
        o.handle(&attributed(1, &c), t0);
        assert!(calls.lock().unwrap().closed.is_empty());
        o.handle(&closed(1, Some(&c), Confirmation::Confirmed), t0 + secs(2)); // closed by the user
        assert!(calls.lock().unwrap().ended.is_empty(), "a close we did not ask for never ends anything");
        // second box 5 s later: WM_CLOSE to THAT box, nothing ended yet
        o.handle(&attributed(2, &c), t0 + secs(5));
        assert_eq!(calls.lock().unwrap().closed, vec![(0x102, 600)]);
        assert!(calls.lock().unwrap().ended.is_empty(), "not ended before the close is confirmed");
        // the close arrives and is confirmed
        o.handle(&closed(2, Some(&c), Confirmation::Confirmed), t0 + secs(5) + Duration::from_millis(40));
        {
            let k = calls.lock().unwrap();
            assert_eq!(k.ended, vec![10]);
            assert_eq!(k.notices, vec!["code-sbx ended powershell.exe because it kept opening system message boxes.".to_string()]);
        }
        let log = log_of(&d);
        assert!(log.contains("ended powershell.exe/10 after 2 system boxes in 5.0 s (confirmed)"), "{log}");
        // the counter was cleared: the next box of that PID/creation time is a first box again
        o.handle(&attributed(3, &c), t0 + secs(8));
        assert_eq!(calls.lock().unwrap().closed.len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_unconfirmed_close_leaves_the_process_and_keeps_warning() {
        let (o, calls, d) = setup("m010-off-2", true, true, true);
        let c = culprit(10, 111);
        let t0 = Instant::now();
        o.handle(&attributed(1, &c), t0);
        o.handle(&attributed(2, &c), t0 + secs(3));
        assert_eq!(calls.lock().unwrap().closed.len(), 1);
        for conf in [Confirmation::NotConfirmed("wait ended 400 ms after the box closed".into()), Confirmation::NotApplicable] {
            o.handle(&attributed(9, &c), t0 + secs(4));
            o.handle(&closed(9, Some(&c), conf), t0 + secs(4) + Duration::from_millis(30));
        }
        o.handle(&closed(2, Some(&c), Confirmation::NotConfirmed("still waiting after the box closed".into())), t0 + secs(3) + Duration::from_millis(30));
        assert!(calls.lock().unwrap().ended.is_empty() && calls.lock().unwrap().notices.is_empty());
        let log = log_of(&d);
        assert!(log.contains("repeat box not confirmed \u{2014} not ended"), "{log}");
        assert!(!log.contains("ended powershell.exe/10 after"), "{log}");
        // the count is kept: the next box is a repeat again
        let before = calls.lock().unwrap().closed.len();
        o.handle(&attributed(4, &c), t0 + secs(10));
        assert_eq!(calls.lock().unwrap().closed.len(), before + 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_close_with_another_culprit_or_too_late_or_by_the_user_never_ends() {
        let (o, calls, d) = setup("m010-off-3", true, true, true);
        let c = culprit(10, 111);
        let t0 = Instant::now();
        o.handle(&attributed(1, &c), t0);
        o.handle(&attributed(2, &c), t0 + secs(1));
        // the close came much later (the box ignored WM_CLOSE and the user closed it): not our close
        o.handle(&closed(2, Some(&c), Confirmation::Confirmed), t0 + secs(1) + CLOSE_GRACE + Duration::from_millis(1));
        assert!(calls.lock().unwrap().ended.is_empty());
        assert!(log_of(&d).contains("closed late"), "{}", log_of(&d));
        // the close names another culprit
        o.handle(&attributed(3, &c), t0 + secs(2));
        o.handle(&closed(3, Some(&culprit(11, 5)), Confirmation::Confirmed), t0 + secs(2));
        assert!(calls.lock().unwrap().ended.is_empty());
        // a close of a box we know nothing about
        o.handle(&closed(77, Some(&c), Confirmation::Confirmed), t0 + secs(3));
        assert!(calls.lock().unwrap().ended.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn different_processes_are_not_combined_and_unattributed_boxes_are_never_closed() {
        let (o, calls, d) = setup("m010-off-4", true, true, true);
        let t0 = Instant::now();
        // a burst of boxes from five different processes (and one reused PID with another creation time)
        for (i, (pid, created)) in [(10, 1), (11, 1), (12, 1), (13, 1), (10, 2)].into_iter().enumerate() {
            o.handle(&attributed(i as u64 + 1, &culprit(pid, created)), t0 + Duration::from_millis(i as u64 * 50));
        }
        assert!(calls.lock().unwrap().closed.is_empty(), "no process has two boxes");
        // unattributed boxes (a host program, or no unique candidate) are never counted, never closed
        for i in 0..5u64 {
            o.handle(&WatchEvent::Unattributed { info: info(50 + i), why: "x".into(), decided_ms: 220 }, t0 + secs(i));
            o.handle(&closed(50 + i, None, Confirmation::NotApplicable), t0 + secs(i));
        }
        let k = calls.lock().unwrap();
        assert!(k.closed.is_empty() && k.ended.is_empty() && k.notices.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn switch_off_only_warns_and_logs_that_ending_is_disabled() {
        let (o, calls, d) = setup("m010-off-5", false, true, true);
        let c = culprit(10, 111);
        let t0 = Instant::now();
        o.handle(&attributed(1, &c), t0);
        o.handle(&attributed(2, &c), t0 + secs(4));
        o.handle(&closed(2, Some(&c), Confirmation::Confirmed), t0 + secs(5));
        {
            let k = calls.lock().unwrap();
            assert!(k.closed.is_empty(), "with the switch off no box is closed");
            assert!(k.ended.is_empty() && k.notices.is_empty());
        }
        let log = log_of(&d);
        assert!(log.contains("repeat offender detected, ending disabled (powershell.exe/10, 2 system boxes in 4.0 s)"), "{log}");
        assert!(!log.contains("ended powershell.exe/10 after"), "{log}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_box_that_cannot_be_closed_and_a_failing_end_are_logged_and_leave_the_process() {
        // the box is no longer a session box: not closed, nothing pending
        let (o, calls, d) = setup("m010-off-6", true, false, true);
        let c = culprit(10, 111);
        let t0 = Instant::now();
        o.handle(&attributed(1, &c), t0);
        o.handle(&attributed(2, &c), t0 + secs(1));
        o.handle(&closed(2, Some(&c), Confirmation::Confirmed), t0 + secs(1));
        assert!(calls.lock().unwrap().ended.is_empty());
        assert!(log_of(&d).contains("could not be closed"), "{}", log_of(&d));
        let _ = std::fs::remove_dir_all(&d);
        // the end itself fails (PID reused, not in the job...): logged, no banner, the count stays
        let (o, calls, d) = setup("m010-off-7", true, true, false);
        o.handle(&attributed(1, &c), t0);
        o.handle(&attributed(2, &c), t0 + secs(1));
        o.handle(&closed(2, Some(&c), Confirmation::Confirmed), t0 + secs(1));
        assert_eq!(calls.lock().unwrap().ended, vec![10]);
        assert!(calls.lock().unwrap().notices.is_empty());
        assert!(log_of(&d).contains("could not end powershell.exe/10: denied"), "{}", log_of(&d));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_chain_runs_both_sinks_in_order_and_the_banner_text_is_the_agreed_one() {
        let order = Arc::new(Mutex::new(Vec::new()));
        let (o1, o2) = (order.clone(), order.clone());
        let a: Sink = Arc::new(move |_| o1.lock().unwrap().push("a"));
        let b: Sink = Arc::new(move |_| o2.lock().unwrap().push("b"));
        chain(a, b)(&WatchEvent::Unattributed { info: info(1), why: "x".into(), decided_ms: 0 });
        assert_eq!(*order.lock().unwrap(), ["a", "b"]);
        assert_eq!(ended_text("node.exe"), "code-sbx ended node.exe because it kept opening system message boxes.");
    }

    // ------------------------------------------------------------------ host test (real session)

    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::drive;
    use crate::env_host_tests::TmpGuard;
    use crate::session::{Session, SessionOptions, teardown_problems};
    use std::path::PathBuf;
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsWindow, MB_SERVICE_NOTIFICATION, MessageBoxW};

    fn wait_for(events: &Arc<Mutex<Vec<WatchEvent>>>, secs: u64, what: &str, f: impl Fn(&WatchEvent) -> bool) -> WatchEvent {
        let until = Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(e) = events.lock().unwrap().iter().find(|e| f(e)).cloned() {
                return e;
            }
            assert!(Instant::now() < until, "timed out waiting for {what}; events: {:?}", events.lock().unwrap());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn is_window(h: isize) -> bool {
        unsafe { IsWindow(h as HWND) != 0 }
    }

    fn close_by_test(h: isize) {
        unsafe { PostMessageW(h as HWND, WM_CLOSE, 0, 0) };
    }

    /// PowerShell that shows `n` service-notification boxes in a row, then sleeps (so the process is alive
    /// when the host decides).
    fn trigger(n: u32, tag: &str) -> String {
        let mut s = String::from(
            "Add-Type -Namespace W -Name Nm -MemberDefinition '[System.Runtime.InteropServices.DllImport(\"user32.dll\", \
             CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern int MessageBoxW(System.IntPtr h, string t, string c, uint f);'; ",
        );
        for i in 1..=n {
            s.push_str(&format!("[W.Nm]::MessageBoxW([IntPtr]::Zero, 'CODE-SBX {tag} {i}', 'CODE-SBX {tag} BOX', 0x200040) | Out-Null; "));
        }
        s.push_str("Start-Sleep -Seconds 120");
        s
    }

    fn attributed_boxes(events: &Arc<Mutex<Vec<WatchEvent>>>) -> Vec<BoxInfo> {
        events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| if let WatchEvent::Attributed { info, .. } = e { Some(info.clone()) } else { None })
            .collect()
    }

    /// Real session, 7 boxes in total (each one is closed by this test or by the host's repeat rule):
    /// A) child PowerShell shows two boxes: the test closes the first, the host closes the second and ends the child
    /// B) a child with ONE box is never ended; C) two boxes of a host thread of ours are untouched;
    /// D) with the switch off: second box stays up, nothing ended, the log says disabled.
    #[test]
    #[ignore = "host: repeat offender boxes"]
    fn host_repeat_offender_is_ended_after_the_second_box_and_only_then() {
        let _h = host_test_lock();
        let _p = crate::profile_test_lock();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let bin = root.join("target").join("debug").join("code-sbx.exe");
        assert!(bin.is_file(), "build the bin first (cargo build): {}", bin.display());
        let top = crate::env_host_tests::project_tmp("m010-offender");
        let _ = std::fs::remove_dir_all(&top);
        let _tmp = TmpGuard(top.clone());
        let dist = top.join("dist");
        std::fs::create_dir_all(dist.join("data")).unwrap();

        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let letters_before = drive::letters_in_use();
        let labels_before: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();

        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(bin);
        let mut session = Session::start(&opts).expect("session start");
        let letter = session.drive_root.chars().next().unwrap();
        assert!(session.end_repeat_offenders, "default from the shipped sandbox.toml is true");

        let ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        let spawn = |session: &Session, script: &str| {
            let cmd = crate::join_win32_args(&[ps.to_str().unwrap(), "-NoProfile", "-Command", script]);
            session.spawn_background(ps, &cmd, Path::new(&session.drive_root), &[]).expect("start the trigger")
        };

        let banners: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let make = |enabled: bool, session: &Session, dist: &Path| {
            let events: Arc<Mutex<Vec<WatchEvent>>> = Arc::new(Mutex::new(Vec::new()));
            let ev = events.clone();
            let capture: Sink = Arc::new(move |e| ev.lock().unwrap().push(e.clone()));
            let b2 = banners.clone();
            let warnings = crate::warn::Warnings::banner_only(Arc::new(move |js| b2.lock().unwrap().push(js)));
            let off = Offenders::new(enabled, session.job.clone(), warnings.notice_fn());
            let sink = chain(chain(capture, warnings.sink()), off.sink());
            let watcher = crate::watcher::start_for_job(session.job.clone(), &dist.join("data"), Some(sink), enabled).expect("watcher must start");
            off.attach_log(watcher.log());
            (events, watcher, off, warnings)
        };

        // ---- switch ON
        let (events, mut watcher, off, warnings) = make(true, &session, &dist);

        // A) two boxes from one child: the test closes the first, the host closes the second and ends the child
        let a = spawn(&session, &trigger(2, "REPEAT"));
        let first = wait_for(&events, 40, "box 1", |e| matches!(e, WatchEvent::Attributed { .. }));
        let WatchEvent::Attributed { info: i1, culprit: c1, .. } = first else { unreachable!() };
        assert_eq!(c1.pid, a.pid);
        std::thread::sleep(Duration::from_millis(500));
        assert!(is_window(i1.hwnd) && a.exit_code().is_none(), "one box only warns: it stays up and the child lives");
        close_by_test(i1.hwnd);
        let until = Instant::now() + Duration::from_secs(30);
        while attributed_boxes(&events).len() < 2 {
            assert!(Instant::now() < until, "second box did not show: {:?}", events.lock().unwrap());
            std::thread::sleep(Duration::from_millis(20));
        }
        let i2 = attributed_boxes(&events).remove(1);
        let until = Instant::now() + Duration::from_secs(15);
        let code = loop {
            if let Some(c) = a.exit_code() {
                break c;
            }
            assert!(Instant::now() < until, "the child was not ended; events: {:?}", events.lock().unwrap());
            std::thread::sleep(Duration::from_millis(20));
        };
        println!("A: child ended with exit code 0x{code:x}");
        assert_eq!(code, ENDED_EXIT_CODE, "ended by the host (not by the script)");
        assert!(!is_window(i2.hwnd), "the host closed the second box");
        assert!(!session.job.live_pids().unwrap().contains(&a.pid), "gone from the job");
        let closed2 = wait_for(&events, 10, "close of box 2", |e| matches!(e, WatchEvent::Closed { info, .. } if info.id == i2.id));
        assert!(matches!(closed2, WatchEvent::Closed { confirmation: Confirmation::Confirmed, .. }), "{closed2:?}");
        {
            let b = banners.lock().unwrap();
            assert!(b.last().is_some_and(|js| js.contains("code-sbx ended powershell.exe because it kept opening system message boxes.")), "{b:?}");
        }

        // B) a child with ONE box is never ended
        let b1 = spawn(&session, &trigger(1, "SINGLE"));
        let n_before = attributed_boxes(&events).len();
        let until = Instant::now() + Duration::from_secs(30);
        while attributed_boxes(&events).len() <= n_before {
            assert!(Instant::now() < until, "single box did not show");
            std::thread::sleep(Duration::from_millis(20));
        }
        let ib = attributed_boxes(&events).pop().unwrap();
        std::thread::sleep(Duration::from_millis(700));
        assert!(is_window(ib.hwnd), "a single box is not closed by the host");
        close_by_test(ib.hwnd);
        wait_for(&events, 10, "close of the single box", |e| matches!(e, WatchEvent::Closed { info, .. } if info.id == ib.id));
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(b1.exit_code(), None, "a single box never ends the process");
        assert!(session.job.live_pids().unwrap().contains(&b1.pid));
        let _ = b1.terminate_and_wait(10);

        // C) two boxes from a host thread of ours (outside the job): never closed, never counted
        let n_att = attributed_boxes(&events).len();
        for k in 0..2 {
            let known: Vec<u64> = events
                .lock()
                .unwrap()
                .iter()
                .filter_map(|e| if let WatchEvent::Unattributed { info, .. } = e { Some(info.id) } else { None })
                .collect();
            let t = std::thread::spawn(move || {
                let w: Vec<u16> = format!("CODE-SBX HOST CONTROL BOX {k}\0").encode_utf16().collect();
                unsafe { MessageBoxW(std::ptr::null_mut(), w.as_ptr(), w.as_ptr(), MB_SERVICE_NOTIFICATION | 0x40) };
            });
            let un = wait_for(&events, 30, "host box decision", |e| matches!(e, WatchEvent::Unattributed { info, .. } if !known.contains(&info.id)));
            let WatchEvent::Unattributed { info, .. } = un else { unreachable!() };
            std::thread::sleep(Duration::from_millis(700));
            assert!(is_window(info.hwnd), "a host box is never closed by the host rule");
            close_by_test(info.hwnd);
            t.join().unwrap();
            wait_for(&events, 10, "close of the host box", |e| matches!(e, WatchEvent::Closed { info: i, .. } if i.id == info.id));
        }
        assert_eq!(attributed_boxes(&events).len(), n_att, "host boxes are not attributed");
        watcher.stop();
        drop(watcher);
        drop(off);
        warnings.stop();

        // ---- switch OFF: new watcher, same session
        let (events, mut watcher, off, warnings) = make(false, &session, &dist);
        let d = spawn(&session, &trigger(2, "OFF"));
        let first = wait_for(&events, 40, "box 1 (switch off)", |e| matches!(e, WatchEvent::Attributed { .. }));
        let WatchEvent::Attributed { info: j1, .. } = first else { unreachable!() };
        close_by_test(j1.hwnd);
        let until = Instant::now() + Duration::from_secs(30);
        while attributed_boxes(&events).len() < 2 {
            assert!(Instant::now() < until, "second box (switch off) did not show");
            std::thread::sleep(Duration::from_millis(20));
        }
        let j2 = attributed_boxes(&events).remove(1);
        std::thread::sleep(Duration::from_millis(1200));
        assert!(is_window(j2.hwnd), "switch off: the second box is not closed by the host");
        assert_eq!(d.exit_code(), None, "switch off: the process is not ended");
        close_by_test(j2.hwnd);
        wait_for(&events, 10, "close of box 2 (switch off)", |e| matches!(e, WatchEvent::Closed { info, .. } if info.id == j2.id));
        std::thread::sleep(Duration::from_millis(800));
        assert_eq!(d.exit_code(), None);
        let _ = d.terminate_and_wait(10);
        watcher.stop();
        drop(watcher);
        drop(off);
        warnings.stop();

        let log = std::fs::read_to_string(dist.join("data").join(crate::watcher::SECURITY_LOG_FILE)).unwrap();
        println!("---- security.log\n{log}----");
        assert!(log.contains(&format!("ended powershell.exe/{} after 2 system boxes in", a.pid)) && log.contains("(confirmed)"), "{log}");
        assert!(log.matches(" ended powershell.exe/").count() == 1, "exactly one process was ended: {log}");
        assert!(log.contains(&format!("powershell.exe/{}", d.pid)) && log.contains("repeat offender detected, ending disabled"), "{log}");
        assert!(!log.contains(&format!("ended powershell.exe/{}", b1.pid)) && !log.contains(&format!("ended powershell.exe/{}", d.pid)), "{log}");

        // teardown: byte-identical host
        let outcomes = session.teardown();
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        drop(session);
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
        assert_eq!(st.code_desktops().unwrap(), 0);
        assert_eq!(st.count_ours().unwrap(), 0);
        assert!(drive::query_target(letter).is_none());
        assert_eq!(drive::letters_in_use(), letters_before);
        let labels_after: Vec<char> = ('A'..='Z').filter(|c| drive::label_present(*c)).collect();
        assert_eq!(labels_after, labels_before);
    }
}
