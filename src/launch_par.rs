//! M016 Step 3: the parallel runner of the launch checks and the gate behind them.
//!
//! The launch self-test items that do not share state run at the same time (each in its own thread and its
//! own sandbox process); the caller's thread meanwhile does the work that is safe before the checks are
//! known (`early`). Nothing is skipped and nothing is cached: every job runs on every launch, every item of
//! every job is returned, and one failing job never hides another.
//!
//! [`run_gated`] is the gate: its `open` closure is the only place the caller starts anything that must wait
//! for every check (relay, bridge, tunnel, window, watchers). It runs only when every job reported at least
//! one item, no item failed and no job timed out or panicked. Otherwise `closed` runs (undo the early work,
//! end the job) and `open` never does.

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::launch_check::{CheckItem, failure_summary};

pub type JobFn = Box<dyn FnOnce() -> Vec<CheckItem> + Send + 'static>;

/// One independent check. `name` is the item that reports a timeout, a panic or an empty result.
pub struct Job {
    pub name: &'static str,
    pub run: JobFn,
}

/// What one job returned and how long it took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobResult {
    pub name: String,
    pub items: Vec<CheckItem>,
    pub took: Duration,
}

/// What the caller's `early` closure can see of the jobs: which finished, whether one already failed.
#[derive(Default)]
pub struct Progress {
    done: Mutex<HashSet<String>>,
    cv: Condvar,
    failed: AtomicBool,
}

impl Progress {
    fn finish(&self, name: &str, ok: bool) {
        if !ok {
            self.failed.store(true, Ordering::SeqCst);
        }
        self.done.lock().unwrap_or_else(|e| e.into_inner()).insert(name.to_string());
        self.cv.notify_all();
    }

    /// True once a job reported a failing item (or timed out / panicked): early work can stop waiting.
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    /// Wait until job `name` has finished (any outcome). False when `max` passed first.
    pub fn wait_done(&self, name: &str, max: Duration) -> bool {
        let end = Instant::now() + max;
        let mut g = self.done.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if g.contains(name) {
                return true;
            }
            let now = Instant::now();
            if now >= end {
                return false;
            }
            g = self.cv.wait_timeout(g, end - now).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

fn fail_item(name: &str, detail: String) -> Vec<CheckItem> {
    vec![CheckItem { name: name.to_string(), ok: false, detail }]
}

/// Run every job in its own thread while `early` runs on the calling thread. Returns the results in the
/// order of `jobs` (never fewer: a job that panics, returns nothing or does not finish within `timeout`
/// still gets a failing result) and what `early` returned.
pub fn run_parallel<T>(jobs: Vec<Job>, timeout: Duration, early: impl FnOnce(&Arc<Progress>) -> T) -> (Vec<JobResult>, T) {
    let progress = Arc::new(Progress::default());
    let start = Instant::now();
    let (tx, rx) = channel::<(usize, Vec<CheckItem>, Duration)>();
    let names: Vec<&'static str> = jobs.iter().map(|j| j.name).collect();
    let mut spawn_failed: Vec<(usize, String)> = Vec::new();
    for (i, job) in jobs.into_iter().enumerate() {
        let (tx, prog, name) = (tx.clone(), progress.clone(), job.name);
        let run = job.run;
        let spawned = std::thread::Builder::new().name(format!("code-sbx-check-{name}")).spawn(move || {
            let t = Instant::now();
            let items = match catch_unwind(AssertUnwindSafe(run)) {
                Ok(v) if v.is_empty() => fail_item(name, "the check reported nothing".to_string()),
                Ok(v) => v,
                Err(_) => fail_item(name, "the check stopped unexpectedly (panic)".to_string()),
            };
            prog.finish(name, items.iter().all(|i| i.ok));
            let _ = tx.send((i, items, t.elapsed()));
        });
        if let Err(e) = spawned {
            progress.finish(name, false);
            spawn_failed.push((i, format!("could not start the check thread: {e}")));
        }
    }
    drop(tx);
    let early_value = early(&progress);

    let mut slots: Vec<Option<(Vec<CheckItem>, Duration)>> = (0..names.len()).map(|_| None).collect();
    for (i, why) in spawn_failed {
        slots[i] = Some((fail_item(names[i], why), Duration::ZERO));
    }
    let end = start + timeout;
    while slots.iter().any(Option::is_none) {
        match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok((i, items, took)) => slots[i] = Some((items, took)),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
        }
    }
    let results = slots
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            let (items, took) = s.unwrap_or_else(|| {
                // the thread is left behind; the caller ends the job (terminates the sandbox processes)
                progress.finish(names[i], false);
                (fail_item(names[i], format!("the check did not finish within {} s", timeout.as_secs())), timeout)
            });
            JobResult { name: names[i].to_string(), items, took }
        })
        .collect();
    (results, early_value)
}

/// All items of all results, in job order.
pub fn all_items(results: &[JobResult]) -> Vec<CheckItem> {
    results.iter().flat_map(|r| r.items.iter().cloned()).collect()
}

/// The gate's verdict on the collected items: `Ok` only when there is at least one item and every item
/// passed; otherwise the text of the failure (`launch self-test FAILED: <name> (<detail>); ...`).
pub fn gate_verdict(items: &[CheckItem]) -> Result<(), String> {
    if items.is_empty() {
        return Err("launch self-test FAILED: no check reported a result".to_string());
    }
    if items.iter().any(|i| !i.ok) {
        return Err(format!("launch self-test FAILED: {}", failure_summary(items)));
    }
    Ok(())
}

/// Run `jobs` beside `early`, then pass the gate: `open(items, early)` when every check passed, else
/// `closed(items, early, error)`. Exactly one of the two runs, and only after every job has reported.
pub fn run_gated<T, R>(
    jobs: Vec<Job>,
    timeout: Duration,
    early: impl FnOnce(&Arc<Progress>) -> T,
    open: impl FnOnce(Vec<JobResult>, T) -> R,
    closed: impl FnOnce(Vec<JobResult>, T, String) -> R,
) -> R {
    let (results, early_value) = run_parallel(jobs, timeout, early);
    match gate_verdict(&all_items(&results)) {
        Ok(()) => open(results, early_value),
        Err(e) => closed(results, early_value, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    fn item(name: &str, ok: bool) -> CheckItem {
        CheckItem { name: name.into(), ok, detail: if ok { "fine".into() } else { "broken".into() } }
    }

    fn job(name: &'static str, f: impl FnOnce() -> Vec<CheckItem> + Send + 'static) -> Job {
        Job { name, run: Box::new(f) }
    }

    const LONG: Duration = Duration::from_secs(20);

    #[test]
    fn every_item_of_every_job_is_reported_in_job_order() {
        let jobs = vec![
            job("a", || {
                std::thread::sleep(Duration::from_millis(60));
                vec![item("a.1", true), item("a.2", true)]
            }),
            job("b", || vec![item("b.1", true)]),
        ];
        let (results, early) = run_parallel(jobs, LONG, |_| 7);
        assert_eq!(early, 7);
        assert_eq!(results.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        let names: Vec<String> = all_items(&results).into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["a.1", "a.2", "b.1"]);
        assert!(gate_verdict(&all_items(&results)).is_ok());
    }

    #[test]
    fn one_failing_job_is_not_lost_and_the_others_still_report() {
        let jobs = vec![job("a", || vec![item("a.1", false)]), job("b", || vec![item("b.1", true), item("b.2", false)])];
        let (results, ()) = run_parallel(jobs, LONG, |_| ());
        let items = all_items(&results);
        assert_eq!(items.len(), 3, "the failure of one job does not drop the items of the other");
        let err = gate_verdict(&items).unwrap_err();
        assert!(err.starts_with("launch self-test FAILED: "), "{err}");
        assert!(err.contains("a.1 (broken)") && err.contains("b.2 (broken)") && !err.contains("b.1"), "{err}");
    }

    #[test]
    fn the_jobs_really_run_at_the_same_time() {
        let start = Instant::now();
        let jobs = (0..3)
            .map(|_| {
                job("p", || {
                    std::thread::sleep(Duration::from_millis(300));
                    vec![item("p.ok", true)]
                })
            })
            .collect();
        let (results, ()) = run_parallel(jobs, LONG, |_| std::thread::sleep(Duration::from_millis(300)));
        assert_eq!(results.len(), 3);
        assert!(start.elapsed() < Duration::from_millis(850), "serial would take 1.2 s, took {:?}", start.elapsed());
    }

    #[test]
    fn a_job_that_does_not_finish_in_time_fails_by_name_and_does_not_hide_the_rest() {
        let jobs = vec![
            job("slow", || {
                std::thread::sleep(Duration::from_secs(3));
                vec![item("slow.1", true)]
            }),
            job("fast", || vec![item("fast.1", true)]),
        ];
        let (results, ()) = run_parallel(jobs, Duration::from_millis(250), |_| ());
        assert_eq!(results[1].items, vec![item("fast.1", true)]);
        assert_eq!(results[0].items.len(), 1);
        assert_eq!(results[0].items[0].name, "slow");
        assert!(!results[0].items[0].ok && results[0].items[0].detail.contains("did not finish"), "{:?}", results[0]);
        assert!(gate_verdict(&all_items(&results)).is_err());
    }

    #[test]
    fn a_panic_or_an_empty_result_is_a_failure_not_a_pass() {
        let jobs = vec![job("boom", || panic!("test panic")), job("empty", Vec::new), job("ok", || vec![item("ok.1", true)])];
        let (results, ()) = run_parallel(jobs, LONG, |_| ());
        assert!(results[0].items[0].detail.contains("panic") && !results[0].items[0].ok);
        assert!(results[1].items[0].detail.contains("nothing") && !results[1].items[0].ok);
        assert!(results[2].items[0].ok);
        assert!(gate_verdict(&all_items(&results)).is_err());
    }

    #[test]
    fn no_items_at_all_never_passes_the_gate() {
        assert!(gate_verdict(&[]).is_err());
        let (results, ()) = run_parallel(Vec::new(), LONG, |_| ());
        assert!(results.is_empty());
        assert!(gate_verdict(&all_items(&results)).is_err());
    }

    #[test]
    fn early_work_can_wait_for_one_job_and_sees_a_failure() {
        let jobs = vec![job("net", || vec![item("net.1", true)]), job("probe", || {
            std::thread::sleep(Duration::from_millis(150));
            vec![item("probe.1", false)]
        })];
        let (results, (net_done, failed_seen)) = run_parallel(jobs, LONG, |p| {
            let net_done = p.wait_done("net", Duration::from_secs(5));
            assert!(p.wait_done("probe", Duration::from_secs(5)));
            (net_done, p.failed())
        });
        assert!(net_done && failed_seen);
        assert_eq!(results.len(), 2);
        // a job name that never finishes is a timeout, not a hang
        let p = Progress::default();
        assert!(!p.wait_done("never", Duration::from_millis(20)));
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Ev {
        EarlyStart,
        EarlyDone,
        CheckEnd,
        Open,
        Closed,
    }

    /// Records the order of events of one gated run. `gated` stands for everything the launch starts behind the
    /// gate (relay, bridge, tunnel, window).
    fn gated_run(check_ok: bool) -> (Vec<Ev>, bool) {
        let log = Arc::new(StdMutex::new(Vec::new()));
        let (l_job, l_early, l_open, l_closed) = (log.clone(), log.clone(), log.clone(), log.clone());
        let gated_started = Arc::new(AtomicBool::new(false));
        let (g_open, g_closed) = (gated_started.clone(), gated_started.clone());
        let jobs = vec![job("probe", move || {
            std::thread::sleep(Duration::from_millis(120));
            l_job.lock().unwrap().push(Ev::CheckEnd);
            vec![item("probe.1", check_ok)]
        })];
        run_gated(
            jobs,
            LONG,
            move |_| {
                l_early.lock().unwrap().push(Ev::EarlyStart);
                l_early.lock().unwrap().push(Ev::EarlyDone);
            },
            move |_, ()| {
                l_open.lock().unwrap().push(Ev::Open);
                g_open.store(true, Ordering::SeqCst);
            },
            move |_, (), e| {
                assert!(e.contains("probe.1"));
                l_closed.lock().unwrap().push(Ev::Closed);
                let _ = &g_closed;
            },
        );
        let events = std::mem::take(&mut *log.lock().unwrap());
        (events, gated_started.load(Ordering::SeqCst))
    }

    #[test]
    fn the_gate_opens_only_after_the_early_work_started_and_every_check_ended() {
        let (events, gated) = gated_run(true);
        assert!(gated);
        let pos = |e: Ev| events.iter().position(|x| *x == e).unwrap();
        assert!(pos(Ev::EarlyStart) < pos(Ev::CheckEnd), "early work starts while the check still runs: {events:?}");
        assert!(pos(Ev::CheckEnd) < pos(Ev::Open), "{events:?}");
        assert!(!events.contains(&Ev::Closed));
    }

    #[test]
    fn a_failed_check_closes_the_gate_and_the_gated_part_never_runs() {
        let (events, gated) = gated_run(false);
        assert!(!gated, "nothing behind the gate may start");
        assert!(!events.contains(&Ev::Open));
        let closed = events.iter().position(|x| *x == Ev::Closed).unwrap();
        assert!(events.iter().position(|x| *x == Ev::CheckEnd).unwrap() < closed);
    }

    #[test]
    fn the_early_value_is_handed_back_so_it_can_be_undone() {
        let jobs = vec![job("probe", || vec![item("probe.1", false)])];
        let undone = run_gated(
            jobs,
            LONG,
            |_| "server-handle".to_string(),
            |_, _| false,
            |_, early, _| early == "server-handle",
        );
        assert!(undone);
    }
}
