//! M016 Step 1: per-step timing of one launch.
//!
//! Every launch step records how long it took ([`record`], [`span`]); when the IDE window is shown the whole
//! launch is written as ONE compact line in `data\security.log`:
//!
//! `launch timing: repair 12 ms, session 340 ms, selftest 6.9 s (probe 4.5 s, ole 4.1 s, net 0.4 s), server 900 ms
//! (parallel), relay 150 ms, bridge 3 ms, tunnel 2 ms, window 400 ms, total 8.6 s`
//!
//! Diagnose mode adds one line per recorded step to its log (`detail_lines`). Timing only observes: it changes
//! nothing about the launch, and a launch without a started timer records nothing.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Prefix of the one line per launch (also what `.tmp\m016\measure.ps1` looks for).
pub const LINE_PREFIX: &str = "launch timing:";
/// Prefix of the second line, written when the IDE page has loaded (first paint of the workbench).
pub const PAGE_PREFIX: &str = "launch page:";

/// Steps of the launch in the order the line lists them. A step that did not run is left out. The names in
/// brackets belong to the step before them (sub-steps, parallel work).
const ORDER: &[&str] = &[
    "screen",
    "repair",
    "session",
    "selftest",
    "probe",
    "probe.ole",
    "host.accesscheck",
    "net",
    "seed",
    "link pipe",
    "server",
    "gate wait",
    "relay",
    "bridge",
    "tunnel",
    "window",
];

/// Sub-steps printed inside the brackets after `selftest`.
const SELFTEST_PARTS: &[&str] = &["probe", "probe.ole", "probe.ole_da1", "probe.ole_verdict", "probe.ole_close", "host.accesscheck", "net"];
/// Steps that run beside the self-test (marked `parallel`).
const PARALLEL: &[&str] = &["seed", "link pipe", "server"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    /// when the step ended, counted from the start of the launch
    pub at: Duration,
    pub took: Duration,
}

/// The timings of one launch (all attempts of the whole-launch retry share the start time).
pub struct LaunchTimer {
    t0: Instant,
    entries: Mutex<Vec<Entry>>,
    attempts: Mutex<u32>,
}

impl LaunchTimer {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { t0: Instant::now(), entries: Mutex::new(Vec::new()), attempts: Mutex::new(1) })
    }

    pub fn elapsed(&self) -> Duration {
        self.t0.elapsed()
    }

    /// Record a finished step (any thread).
    pub fn record(&self, name: &str, took: Duration) {
        let e = Entry { name: name.to_string(), at: self.t0.elapsed(), took };
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).push(e);
    }

    /// A new whole-launch attempt starts: the steps of the failed one are dropped, the clock keeps running
    /// (waits and retries count toward the total), `screen` and `repair` stay.
    pub fn new_attempt(&self) {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|e| e.name == "screen" || e.name == "repair");
        *self.attempts.lock().unwrap_or_else(|e| e.into_inner()) += 1;
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn took(&self, name: &str) -> Option<Duration> {
        // the last record of a name wins
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).iter().rev().find(|e| e.name == name).map(|e| e.took)
    }

    /// The compact line for a launch that took `total` until the window was shown.
    pub fn line(&self, total: Duration) -> String {
        let mut parts: Vec<String> = Vec::new();
        for name in ORDER {
            if SELFTEST_PARTS.contains(name) {
                continue; // inside the brackets of `selftest`
            }
            let Some(d) = self.took(name) else { continue };
            let mut s = format!("{} {}", label(name), fmt_duration(d));
            if *name == "selftest" {
                let inner: Vec<String> = SELFTEST_PARTS
                    .iter()
                    .filter_map(|p| self.took(p).map(|d| format!("{} {}", label(p), fmt_duration(d))))
                    .collect();
                if !inner.is_empty() {
                    s.push_str(&format!(" ({})", inner.join(", ")));
                }
            } else if PARALLEL.contains(name) {
                s.push_str(" (parallel)");
            }
            parts.push(s);
        }
        let attempts = *self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        let tail = if attempts > 1 { format!(", attempts {attempts}") } else { String::new() };
        format!("{LINE_PREFIX} {}, total {}{tail}", parts.join(", "), fmt_duration(total))
    }

    /// One line per recorded step, for the diagnose log.
    pub fn detail_lines(&self) -> Vec<String> {
        let mut v = self.entries();
        v.sort_by_key(|e| e.at);
        v.iter()
            .map(|e| format!("timing: {} took {} ms, ended at +{} ms", e.name, e.took.as_millis(), e.at.as_millis()))
            .collect()
    }
}

fn label(name: &str) -> &str {
    match name {
        "probe.ole" => "ole",
        "probe.ole_da1" => "ole_da1",
        "probe.ole_verdict" => "ole_verdict",
        "probe.ole_close" => "ole_close",
        "host.accesscheck" => "accesscheck",
        "net" => "net",
        other => other,
    }
}

/// `850 ms` below one second, `6.9 s` above (one decimal).
pub fn fmt_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        format!("{:.1} s", ms as f64 / 1000.0)
    }
}

// ------------------------------------------------------------------ the launch's timer

static CURRENT: OnceLock<Mutex<Option<Arc<LaunchTimer>>>> = OnceLock::new();

fn slot() -> &'static Mutex<Option<Arc<LaunchTimer>>> {
    CURRENT.get_or_init(|| Mutex::new(None))
}

/// Start the timer of this launch (replaces an earlier one) and make it the current one.
pub fn begin() -> Arc<LaunchTimer> {
    let t = LaunchTimer::new();
    *slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(t.clone());
    t
}

/// The current timer; `None` before [`begin`] (then nothing is recorded).
pub fn current() -> Option<Arc<LaunchTimer>> {
    slot().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Record a finished step on the current timer, if any.
pub fn record(name: &str, took: Duration) {
    if let Some(t) = current() {
        t.record(name, took);
    }
}

/// Run `f` and record its duration under `name`.
pub fn span<R>(name: &str, f: impl FnOnce() -> R) -> R {
    let t = Instant::now();
    let r = f();
    record(name, t.elapsed());
    r
}

/// The sub-timings the in-sandbox probe printed (`CODESBX_TIMING v1 ole=4120 rest=3`, milliseconds): its
/// own line, which the result parser ignores. `(key, ms)` pairs, malformed tokens skipped.
pub fn parse_probe_timing(text: &str) -> Vec<(String, u64)> {
    let Some(line) = text.lines().map(str::trim).find(|l| l.starts_with(PROBE_TIMING_PREFIX)) else { return Vec::new() };
    line[PROBE_TIMING_PREFIX.len()..]
        .split_whitespace()
        .filter_map(|t| {
            let (k, v) = t.split_once('=')?;
            Some((k.to_string(), v.parse().ok()?))
        })
        .collect()
}

/// Prefix of the probe's timing line (differs from `CODESBX_PROBE`, so the strict result parser never sees it).
pub const PROBE_TIMING_PREFIX: &str = "CODESBX_TIMING v1";

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn durations_are_short_and_plain() {
        assert_eq!(fmt_duration(ms(0)), "0 ms");
        assert_eq!(fmt_duration(ms(999)), "999 ms");
        assert_eq!(fmt_duration(ms(1000)), "1.0 s");
        assert_eq!(fmt_duration(ms(6940)), "6.9 s");
    }

    #[test]
    fn the_line_lists_steps_in_order_with_selftest_parts_and_parallel_marks() {
        let t = LaunchTimer::new();
        t.record("repair", ms(12));
        t.record("session", ms(340));
        t.record("probe", ms(4500));
        t.record("probe.ole", ms(4100));
        t.record("net", ms(400));
        t.record("selftest", ms(6900));
        t.record("server", ms(900));
        t.record("window", ms(400));
        let line = t.line(ms(8600));
        assert_eq!(
            line,
            "launch timing: repair 12 ms, session 340 ms, selftest 6.9 s (probe 4.5 s, ole 4.1 s, net 400 ms), server 900 ms (parallel), window 400 ms, total 8.6 s"
        );
        assert!(!line.contains('\n'));
    }

    #[test]
    fn a_retry_drops_the_failed_attempt_but_keeps_repair_and_counts_attempts() {
        let t = LaunchTimer::new();
        t.record("repair", ms(5));
        t.record("session", ms(100));
        t.new_attempt();
        t.record("session", ms(120));
        let line = t.line(ms(5000));
        assert!(line.contains("repair 5 ms, session 120 ms"), "{line}");
        assert!(line.ends_with("total 5.0 s, attempts 2"), "{line}");
    }

    #[test]
    fn detail_lines_follow_time_order() {
        let t = LaunchTimer::new();
        t.record("a", ms(1));
        std::thread::sleep(ms(2));
        t.record("b", ms(1));
        let d = t.detail_lines();
        assert_eq!(d.len(), 2);
        assert!(d[0].starts_with("timing: a took 1 ms") && d[1].starts_with("timing: b took 1 ms"));
    }

    #[test]
    fn the_probe_timing_line_is_parsed_and_malformed_tokens_are_skipped() {
        let out = "CODESBX_PROBE v3 winsta0=blocked:5\nCODESBX_TIMING v1 ole=4120 rest=3 bad x=y\n";
        assert_eq!(parse_probe_timing(out), vec![("ole".to_string(), 4120), ("rest".to_string(), 3)]);
        assert!(parse_probe_timing("CODESBX_PROBE v3").is_empty());
        // the strict result parser never sees the timing line
        assert!(!PROBE_TIMING_PREFIX.starts_with(crate::launch_check::PROBE_PREFIX));
    }

    #[test]
    fn the_result_parser_still_accepts_the_probe_output_with_the_timing_line() {
        use crate::launch_check::{Outcome, ProbeInfo, ProbeItem, format_probe_line, parse_probe_output};
        let items = ProbeItem::ALL.map(|i| (i, Outcome::Blocked(5)));
        let out = format!("{}\n{PROBE_TIMING_PREFIX} ole=4100 rest=2\n", format_probe_line(&items, &ProbeInfo::default()));
        assert!(parse_probe_output(&out).is_ok());
        assert_eq!(parse_probe_timing(&out), vec![("ole".to_string(), 4100), ("rest".to_string(), 2)]);
    }

    #[test]
    fn nothing_is_recorded_without_a_current_timer_and_span_returns_the_value() {
        assert_eq!(span("x", || 7), 7);
    }
}
