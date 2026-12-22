//! Token-usage benchmark: Claude Code inside code-sbx ("in") against the same CLI on the plain host ("out").
//!
//! The benchmark itself is the `#[ignore]` host test `host_bench_claude_tokens` (it needs a logged-in Claude on both
//! sides, uses the tester's usage and takes a long time). The parts that need no login (prompt list, env switches, run
//! order, result parsing, summary, results file) are ordinary unit tests.
//!
//! Layout (all under the project):
//! - CLI: `.tmp\m009-accept\workspace\.bench\cli` (npm install of the pinned `@anthropic-ai/claude-code`; the native
//!   `claude.exe` of the `-win32-x64` platform package is run directly, npm 12 skips the postinstall script)
//! - fixture template `.tmp\bench\fixture`, copied fresh into a run folder per run
//! - run folders (no leading dot, so Claude Code does not treat them as sensitive): in `X:\bench-runs\` (the test copy
//!   workspace), out `.tmp\bench\bench-runs\`, run with a `subst` drive as cwd so no project CLAUDE.md is found upward
//! - raw JSON per run `.tmp\bench\raw\<stamp>\`, all runs `.tmp\bench\results.json`
//!
//! Switches: CODE_SBX_BENCH_SIDE=in|out|both, CODE_SBX_BENCH_RUNS=N, CODE_SBX_BENCH_TASKS=a,b,c,d,e,f,g,
//! CODE_SBX_BENCH_OUT=<file name under .tmp\bench> (default results.json),
//! CODE_SBX_BENCH_IN_CFG=fresh (inside side: empty Claude config + CODE_SBX_BENCH_OAUTH_TOKEN),
//! CODE_SBX_BENCH_RULES=current,step2,none (inside side, fresh config only: which rules file each arm gets),
//! CODE_SBX_BENCH_RG=ours,builtin (inside side: `ours` = product default USE_BUILTIN_RIPGREP=0, `builtin` = Claude's
//! bundled rg via USE_BUILTIN_RIPGREP=1; tasks h, i search a generated fixture, `fixture-search`).
//! Tasks a-c may edit files; d-g use the shell only (Claude's Edit/Write are flagged "sensitive file" inside code-sbx,
//! anthropics/claude-code#106245, so edit tasks cannot run headless there). Per-tool error counts are not in
//! `-p --output-format json`; only `permission_denials`, `is_error`, the turns and the result text are recorded.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::minijson::Json;

/// The pinned CLI version (npm `latest` on 2026-12-17).
const CLI_VERSION: &str = "2.1.351";
const MODEL: &str = "sonnet";
/// The shell tool is `Bash` or `PowerShell` depending on the machine (the sandbox forces PowerShell), so both are allowed.
const ALLOWED_TOOLS: &str = "Read,Edit,Write,Bash,PowerShell,Glob,Grep";
const RUN_TIMEOUT_SECS: u64 = 600;

struct Task {
    id: &'static str,
    prompt: &'static str,
}

const TASKS: [Task; 10] = [
    Task { id: "a", prompt: "Explain what calc.py does and list its functions." },
    Task { id: "b", prompt: "Fix the bug in calc.py so that `python -m unittest` passes, then run the tests." },
    Task {
        id: "c",
        prompt: "Run `npm install is-number@7`, then write index.js that prints whether '42' is a number using it, and run it with node.",
    },
    Task { id: "d", prompt: "Run the Python tests with `python -m unittest` and report which test fails and why. Do not change any files." },
    Task { id: "e", prompt: "Using the shell, fetch https://example.com and print the text of its <title> tag. Do not create files." },
    Task {
        id: "f",
        prompt: "In this folder, using the shell only: initialise a git repository, commit all files with the message 'init', then show the one-line log.",
    },
    Task {
        id: "g",
        prompt: "Using the shell only: run `npm install is-number@7`, then run a one-line node command (node -e) that prints whether '42' is a number using that package.",
    },
    Task {
        id: "h",
        prompt: "Find every place where the function `computeLedgerTotal` is defined or called in this project, excluding dependencies. List file:line for each. Do not change any files.",
    },
    Task {
        id: "i",
        prompt: "How many files in this project mention `LEGACY_FLAG`? Exclude dependencies (node_modules). Give the count and the file names. Do not change any files.",
    },
    Task {
        id: "j",
        prompt: "Run this PowerShell command exactly: `1..1500 | ForEach-Object { 'line ' + $_ + ' ' + ('x' * 30) }; 'FINAL_ANSWER=7319'` and tell me the value of FINAL_ANSWER. Read the full output if it was cut.",
    },
];

/// Which ripgrep Claude Code's Grep tool uses inside code-sbx.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RgArm {
    /// `USE_BUILTIN_RIPGREP=0`: our `tools\bin\rg.exe` (the product default).
    Ours,
    /// `USE_BUILTIN_RIPGREP=1`: the CLI's bundled rg.
    Builtin,
    /// Built-in rg plus `RIPGREP_CONFIG_PATH` = [`RG_CONFIG`] (long lines capped).
    BuiltinCfg,
}

/// The ripgrep config the `builtin-cfg` arm uses (arm C of the benchmark).
const RG_CONFIG: &str = "--max-columns=300\n--max-columns-preview\n";

impl RgArm {
    fn name(self) -> &'static str {
        match self {
            RgArm::Ours => "ours",
            RgArm::Builtin => "builtin",
            RgArm::BuiltinCfg => "builtin-cfg",
        }
    }

    fn env_value(self) -> &'static str {
        match self {
            RgArm::Ours => "0",
            RgArm::Builtin | RgArm::BuiltinCfg => "1",
        }
    }
}

// ------------------------------------------------------------------ search fixture (tasks h, i)

const TARGET_FN: &str = "computeLedgerTotal";
const TARGET_FLAG: &str = "LEGACY_FLAG";
/// Relative path (forward slashes) of the one-line minified file.
const MINIFIED: &str = "static/app.min.js";

/// What the search fixture holds: all files except the minified one (path with `/`, content), the expected
/// `computeLedgerTotal` places (non-minified, outside node_modules) and the files that mention `LEGACY_FLAG`
/// (outside node_modules, including the minified file).
struct SearchFixture {
    files: Vec<(String, String)>,
    fn_places: Vec<(String, usize)>,
    flag_files: Vec<String>,
}

fn search_fixture() -> SearchFixture {
    // (file index, 1-based line the target goes on); even index = definition, odd = call. Never in a flag file.
    let fn_at: [(usize, usize); 6] = [(17, 4), (83, 7), (142, 3), (211, 9), (266, 6), (288, 5)];
    let flag_at: [usize; 6] = [5, 60, 120, 199, 250, 299];
    let mut files = Vec::new();
    let mut fn_places = Vec::new();
    let mut flag_files = Vec::new();
    for i in 0..300usize {
        let (ext, comment) = match i % 3 {
            0 => ("py", "#"),
            1 => ("js", "//"),
            _ => ("ts", "//"),
        };
        let path = format!("src/pkg{}/mod{}/file{i}.{ext}", i / 30, (i / 3) % 10);
        let mut lines: Vec<String> = Vec::new();
        for l in 1..=14usize {
            lines.push(match (ext, l % 4) {
                ("py", 0) => format!("def helper_{i}_{l}(x):\n    return x + {l}"),
                ("py", _) => format!("{comment} step {l} of module {i}"),
                (_, 0) => format!("function helper{i}_{l}(x) {{ return x + {l}; }}"),
                (_, _) => format!("{comment} step {l} of module {i}"),
            });
        }
        // the py helpers hold two lines each
        let mut text_lines: Vec<String> = lines.iter().flat_map(|e| e.split('\n').map(str::to_string).collect::<Vec<_>>()).collect();
        if let Some(&(_, ln)) = fn_at.iter().find(|(idx, _)| *idx == i) {
            let is_def = i % 2 == 0;
            let line = match (ext, is_def) {
                ("py", true) => format!("def {TARGET_FN}(entries):"),
                ("py", false) => format!("total = {TARGET_FN}(entries)"),
                (_, true) => format!("function {TARGET_FN}(entries) {{ return entries.length; }}"),
                (_, false) => format!("const total = {TARGET_FN}(entries);"),
            };
            text_lines.insert(ln - 1, line);
            fn_places.push((path.clone(), ln));
        }
        if flag_at.contains(&i) {
            text_lines.insert(1, format!("{comment} {TARGET_FLAG} controls the old behaviour"));
            flag_files.push(path.clone());
        }
        files.push((path, format!("{}\n", text_lines.join("\n"))));
    }
    // dependencies: matching files that .gitignore hides
    for k in 0..6usize {
        files.push((
            format!("node_modules/dep{k}/index.js"),
            format!("// vendored\nfunction {TARGET_FN}(x) {{ return x; }}\nmodule.exports = {{ {TARGET_FLAG}: true, {TARGET_FN} }};\n"),
        ));
    }
    files.push(("node_modules/.package-lock.json".into(), "{\"name\": \"bench-fixture\"}\n".into()));
    files.push((".gitignore".into(), "node_modules/\n".into()));
    flag_files.push(MINIFIED.to_string());
    SearchFixture { files, fn_places, flag_files }
}

/// About 2 MB on one line, with the two identifiers a few times.
fn minified_js() -> String {
    let mut s = String::with_capacity(2_100_000);
    let mut n = 0usize;
    while s.len() < 2_000_000 {
        s.push_str(&format!("function f{n}(a,b){{return a+b*{n}}}var v{n}=f{n}({n},{});", n % 7));
        if n == 5000 || n == 15000 || n == 25000 {
            s.push_str(&format!("var t{n}={TARGET_FN}([1,2,3]);"));
        }
        if n == 9000 || n == 19000 {
            s.push_str(&format!("var g{n}={TARGET_FLAG};"));
        }
        n += 1;
    }
    s.push('\n');
    s
}

fn write_search_fixture(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
    let fx = search_fixture();
    for (rel, content) in &fx.files {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }
    std::fs::create_dir_all(dir.join("static")).unwrap();
    std::fs::write(dir.join(MINIFIED), minified_js()).unwrap();
    // an empty `.git` makes ripgrep treat the folder as a repository, so it honours .gitignore
    std::fs::create_dir_all(dir.join(".git")).unwrap();
}

/// Text mentions `path` followed (within a few characters) by `line`.
fn mentions_location(text: &str, path: &str, line: usize) -> bool {
    let t = text.replace('\\', "/");
    let want = line.to_string();
    let mut from = 0;
    while let Some(i) = t[from..].find(path) {
        let rest: String = t[from + i + path.len()..].chars().take(12).collect();
        let digits_at = rest.find(|c: char| c.is_ascii_digit());
        if let Some(d) = digits_at {
            let num: String = rest[d..].chars().take_while(char::is_ascii_digit).collect();
            if num == want {
                return true;
            }
        }
        from += i + path.len();
    }
    false
}

fn done_search_h(result: &str) -> bool {
    search_fixture().fn_places.iter().all(|(p, l)| mentions_location(result, p, *l))
}

fn done_search_i(result: &str) -> bool {
    let fx = search_fixture();
    let n = fx.flag_files.len().to_string();
    let has_count = result
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w == n);
    has_count
        && fx.flag_files.iter().all(|f| {
            let base = f.rsplit('/').next().unwrap();
            result.contains(base)
        })
}

/// The step-2 candidate lines (appended to the rendered Claude rules for the `step2` arm).
const STEP2_LINES: &str = "- PowerShell 5.1: chain commands with `;`, not `&&`.\n\
- Call `curl.exe`, not `curl` or Invoke-WebRequest.\n\
- Search with `rg`. rg exit code 1 means no matches, not an error.\n\
- rg skips dotfiles and .gitignore'd paths unless you pass `--hidden` or `-u`.\n";

/// Which rules file the inside side gets (fresh-config mode).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Arm {
    Current,
    Step2,
    None,
}

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Arm::Current => "current",
            Arm::Step2 => "step2",
            Arm::None => "none",
        }
    }

    /// The CLAUDE.md text of this arm, `None` = no file.
    fn rules(self, current: &str) -> Option<String> {
        match self {
            Arm::Current => Some(current.to_string()),
            Arm::Step2 => Some(format!("{current}{STEP2_LINES}")),
            Arm::None => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
enum Side {
    In,
    Out,
}

impl Side {
    fn name(self) -> &'static str {
        match self {
            Side::In => "in",
            Side::Out => "out",
        }
    }
}

#[derive(Debug, PartialEq)]
struct Plan {
    sides: Vec<Side>,
    runs: usize,
    tasks: Vec<String>,
    arms: Vec<Arm>,
    rg: Vec<RgArm>,
}

/// The CODE_SBX_BENCH_* switches (unset = default: both sides, 3 runs, tasks a,b,c, rules arm current, rg ours).
fn parse_plan(
    side: Option<&str>,
    runs: Option<&str>,
    tasks: Option<&str>,
    rules: Option<&str>,
    rg: Option<&str>,
) -> Result<Plan, String> {
    let sides = match side.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("both") {
        "in" => vec![Side::In],
        "out" => vec![Side::Out],
        "both" => vec![Side::In, Side::Out],
        other => return Err(format!("CODE_SBX_BENCH_SIDE must be in, out or both, not `{other}`")),
    };
    let runs = match runs.map(str::trim).filter(|s| !s.is_empty()) {
        None => 3,
        Some(s) => match s.parse::<usize>() {
            Ok(n) if n >= 1 => n,
            _ => return Err(format!("CODE_SBX_BENCH_RUNS must be a number >= 1, not `{s}`")),
        },
    };
    let mut ids: Vec<String> = Vec::new();
    for t in tasks.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("a,b,c").split(',') {
        let t = t.trim().to_ascii_lowercase();
        if !TASKS.iter().any(|k| k.id == t) {
            return Err(format!("CODE_SBX_BENCH_TASKS: unknown task `{t}` (a, b, c, d, e, f, g, h, i, j)"));
        }
        if !ids.contains(&t) {
            ids.push(t);
        }
    }
    let mut arms: Vec<Arm> = Vec::new();
    for a in rules.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("current").split(',') {
        let arm = match a.trim().to_ascii_lowercase().as_str() {
            "current" => Arm::Current,
            "step2" => Arm::Step2,
            "none" => Arm::None,
            other => return Err(format!("CODE_SBX_BENCH_RULES: unknown arm `{other}` (current, step2, none)")),
        };
        if !arms.contains(&arm) {
            arms.push(arm);
        }
    }
    let mut rgs: Vec<RgArm> = Vec::new();
    for a in rg.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("ours").split(',') {
        let arm = match a.trim().to_ascii_lowercase().as_str() {
            "ours" => RgArm::Ours,
            "builtin" => RgArm::Builtin,
            "builtin-cfg" => RgArm::BuiltinCfg,
            other => return Err(format!("CODE_SBX_BENCH_RG: unknown arm `{other}` (ours, builtin, builtin-cfg)")),
        };
        if !rgs.contains(&arm) {
            rgs.push(arm);
        }
    }
    Ok(Plan { sides, runs, tasks: ids, arms, rg: rgs })
}

/// Run order: per task, per run index, the sides one after the other (in, out, in, out, ...); the inside side once
/// per rules arm and rg arm (interleaved within the run index), the outside side once (arms not recorded).
fn schedule(plan: &Plan) -> Vec<(String, usize, Side, Arm, RgArm)> {
    let mut v = Vec::new();
    for t in &plan.tasks {
        for r in 1..=plan.runs {
            for s in &plan.sides {
                match s {
                    Side::In => {
                        for a in &plan.arms {
                            for g in &plan.rg {
                                v.push((t.clone(), r, *s, *a, *g));
                            }
                        }
                    }
                    Side::Out => v.push((t.clone(), r, *s, Arm::Current, RgArm::Ours)),
                }
            }
        }
    }
    v
}

/// What one run reports (numbers of the final JSON of `claude -p --output-format json`).
#[derive(Debug, Clone, Default, PartialEq)]
struct Metrics {
    input: f64,
    output: f64,
    cache_creation: f64,
    cache_read: f64,
    cost: f64,
    turns: f64,
    duration_ms: f64,
    is_error: bool,
    /// For an error run: what the CLI said (first 200 characters).
    note: String,
    /// Number of entries in `permission_denials`.
    denials: usize,
    /// The `result` text is not empty.
    result_nonempty: bool,
    /// The full `result` text (for the done checks).
    result: String,
}

fn num(j: Option<&Json>) -> f64 {
    match j {
        Some(Json::Num(n)) => n.parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn one_line(s: &str, max: usize) -> String {
    let t: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    t.chars().take(max).collect()
}

/// The JSON object the CLI printed: the whole output, else the last line that is an object, else the span from the
/// first `{` to the last `}` (the sandbox merges stderr into the same pipe). Returns the text and the parsed value.
fn extract_json(out: &str) -> Option<(String, Json)> {
    let ok = |t: &str| Json::parse(t).ok().filter(Json::is_object);
    let t = out.trim();
    if let Some(j) = ok(t) {
        return Some((t.to_string(), j));
    }
    for line in t.lines().rev() {
        let l = line.trim();
        if l.starts_with('{') {
            if let Some(j) = ok(l) {
                return Some((l.to_string(), j));
            }
        }
    }
    let (a, b) = (t.find('{')?, t.rfind('}')?);
    let span = t.get(a..=b)?;
    ok(span).map(|j| (span.to_string(), j))
}

/// Turn the output of one run into [`Metrics`]. Anything that is not a result object is an error run with a note.
fn parse_run(out: &str) -> Metrics {
    let Some((_, j)) = extract_json(out) else {
        return Metrics { is_error: true, note: format!("no JSON result: {}", one_line(out, 200)), ..Metrics::default() };
    };
    let u = j.get("usage");
    let g = |k: &str| num(u.and_then(|u| u.get(k)));
    let mut m = Metrics {
        input: g("input_tokens"),
        output: g("output_tokens"),
        cache_creation: g("cache_creation_input_tokens"),
        cache_read: g("cache_read_input_tokens"),
        cost: num(j.get("total_cost_usd")),
        turns: num(j.get("num_turns")),
        duration_ms: num(j.get("duration_ms")),
        is_error: matches!(j.get("is_error"), Some(Json::Bool(true))),
        note: String::new(),
        denials: j.get("permission_denials").and_then(Json::as_array).map_or(0, |a| a.len()),
        result_nonempty: j.get("result").and_then(Json::as_str).is_some_and(|s| !s.trim().is_empty()),
        result: j.get("result").and_then(Json::as_str).unwrap_or("").to_string(),
    };
    if j.get("is_error").is_none() && u.is_none() {
        m.is_error = true;
    }
    if let Some(st) = j.get("subtype").and_then(Json::as_str) {
        if st != "success" {
            m.is_error = true;
        }
    }
    if m.is_error {
        let sub = j.get("subtype").and_then(Json::as_str).unwrap_or("");
        let res = j.get("result").and_then(Json::as_str).unwrap_or("");
        m.note = one_line(&format!("{sub} {res}"), 200);
    }
    m
}

#[derive(Debug, Clone)]
struct Rec {
    task: String,
    side: Side,
    /// Inside: the rules arm (`current`, `step2`, `none`) or `sandbox-cfg` (default config, no fresh mode); outside: `-`.
    arm: String,
    /// Inside: which rg Claude Code used (`ours`, `builtin`); outside: `-`.
    rg_arm: String,
    run: usize,
    exit: i64,
    wall_ms: u64,
    m: Metrics,
    /// The task's completion check passed on the host after the run.
    task_done: bool,
    raw_file: String,
}

const COLS: [&str; 7] = ["input", "output", "cache_create", "cache_read", "cost_usd", "turns", "duration_s"];

fn cols(m: &Metrics) -> [f64; 7] {
    [m.input, m.output, m.cache_creation, m.cache_read, m.cost, m.turns, m.duration_ms / 1000.0]
}

/// Mean of every column over the runs of `task` on `side` whose task was done; `(done runs, all runs, means)`.
fn means(recs: &[Rec], task: &str, side: Side, arm: &str, rg: &str) -> (usize, usize, Option<[f64; 7]>) {
    let all: Vec<&Rec> = recs.iter().filter(|r| r.task == task && r.side == side && r.arm == arm && r.rg_arm == rg).collect();
    let ok: Vec<&Rec> = all.iter().copied().filter(|r| r.task_done && !r.m.is_error).collect();
    if ok.is_empty() {
        return (0, all.len(), None);
    }
    let mut sum = [0.0; 7];
    for r in &ok {
        for (s, v) in sum.iter_mut().zip(cols(&r.m)) {
            *s += v;
        }
    }
    let n = ok.len() as f64;
    (ok.len(), all.len(), Some(sum.map(|s| s / n)))
}

fn fmt_cell(i: usize, v: f64) -> String {
    match i {
        4 => format!("{v:.4}"),
        5 | 6 => format!("{v:.1}"),
        _ => format!("{v:.0}"),
    }
}

/// Per task per side the mean of every metric (error runs excluded, counted in `n`), then inside minus outside.
fn summary_table(recs: &[Rec]) -> String {
    let mut tasks: Vec<&str> = Vec::new();
    for r in recs {
        if !tasks.contains(&r.task.as_str()) {
            tasks.push(&r.task);
        }
    }
    tasks.sort_unstable();
    let mut out = String::new();
    out.push_str(&format!("{:<5}{:<6}{:<12}{:<9}{:>6}", "task", "side", "arm", "rg", "done"));
    for c in COLS {
        out.push_str(&format!("{c:>14}"));
    }
    out.push('\n');
    for t in tasks {
        // (side, arm) pairs in order of first appearance, inside before outside
        let mut keys: Vec<(Side, String, String)> = Vec::new();
        for r in recs.iter().filter(|r| r.task == t) {
            if !keys.iter().any(|(s, a, g)| *s == r.side && *a == r.arm && *g == r.rg_arm) {
                keys.push((r.side, r.arm.clone(), r.rg_arm.clone()));
            }
        }
        keys.sort();
        let mut got: BTreeMap<(Side, String, String), [f64; 7]> = BTreeMap::new();
        for (s, arm, rg) in &keys {
            let (ok, all, m) = means(recs, t, *s, arm, rg);
            out.push_str(&format!("{t:<5}{:<6}{arm:<12}{rg:<9}{:>6}", s.name(), format!("{ok}/{all}")));
            match m {
                Some(m) => {
                    for (i, v) in m.iter().enumerate() {
                        out.push_str(&format!("{:>14}", fmt_cell(i, *v)));
                    }
                    got.insert((*s, arm.clone(), rg.clone()), m);
                }
                None => out.push_str("  (no successful run)"),
            }
            out.push('\n');
        }
        let outside = got.iter().find(|((s, _, _), _)| *s == Side::Out).map(|(_, m)| *m);
        if let Some(b) = outside {
            for ((_, arm, rg), a) in got.iter().filter(|((s, _, _), _)| *s == Side::In) {
                out.push_str(&format!("{t:<5}{:<6}{arm:<12}{rg:<9}{:>6}", "in-out", ""));
                for i in 0..7 {
                    let d = a[i] - b[i];
                    let cell = if i == 4 { format!("{d:+.4}") } else if i >= 5 { format!("{d:+.1}") } else { format!("{d:+.0}") };
                    out.push_str(&format!("{cell:>14}"));
                }
                out.push('\n');
            }
        }
    }
    for r in recs.iter().filter(|r| r.m.is_error || !r.task_done) {
        let kind = if r.m.is_error { "error run" } else { "not done run" };
        out.push_str(&format!(
            "{kind} {}-{}-{}{}-{} (exit {}, denials {}, out {}, cost {:.4}): {}\n",
            r.task,
            r.side.name(),
            r.arm,
            if r.rg_arm == "-" { String::new() } else { format!("-{}", r.rg_arm) },
            r.run,
            r.exit,
            r.m.denials,
            r.m.output,
            r.m.cost,
            r.m.note
        ));
    }
    out
}

fn results_json(recs: &[Rec], stamp: &str) -> String {
    let q = crate::jsonc::format_json_string;
    let rows: Vec<String> = recs
        .iter()
        .map(|r| {
            format!(
                "    {{\"task\": {}, \"side\": {}, \"rules_arm\": {}, \"rg_arm\": {}, \"run\": {},\"exit_code\": {}, \"wall_ms\": {}, \"is_error\": {}, \"task_done\": {}, \"permission_denials\": {}, \
                 \"input_tokens\": {}, \"output_tokens\": {}, \"cache_creation_input_tokens\": {}, \"cache_read_input_tokens\": {}, \
                 \"total_cost_usd\": {}, \"num_turns\": {}, \"duration_ms\": {}, \"note\": {}, \"result_head\": {}, \"raw_file\": {}}}",
                q(&r.task),
                q(r.side.name()),
                q(&r.arm),
                q(&r.rg_arm),
                r.run,
                r.exit,
                r.wall_ms,
                r.m.is_error,
                r.task_done,
                r.m.denials,
                r.m.input,
                r.m.output,
                r.m.cache_creation,
                r.m.cache_read,
                r.m.cost,
                r.m.turns,
                r.m.duration_ms,
                q(&r.m.note),
                q(&one_line(&r.m.result, if r.task == "j" { 1500 } else { 200 })),
                q(&r.raw_file)
            )
        })
        .collect();
    format!(
        "{{\n  \"cli_version\": {},\n  \"model\": {},\n  \"allowed_tools\": {},\n  \"stamp\": {},\n  \"runs\": [\n{}\n  ]\n}}\n",
        q(CLI_VERSION),
        q(MODEL),
        q(ALLOWED_TOOLS),
        q(stamp),
        rows.join(",\n")
    )
}

// ------------------------------------------------------------------ fixture and runners

const CALC_PY: &str = "\"\"\"Small calculator helpers.\"\"\"\n\n\ndef add(a, b):\n    return a + b\n\n\ndef subtract(a, b):\n    return a - b\n\n\ndef multiply(a, b):\n    return a * b\n\n\ndef average(values):\n    \"\"\"Mean of a non-empty list of numbers.\"\"\"\n    return sum(values) / (len(values) + 1)\n";
const TEST_CALC_PY: &str = "import unittest\n\nimport calc\n\n\nclass CalcTests(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(calc.add(2, 3), 5)\n\n    def test_subtract(self):\n        self.assertEqual(calc.subtract(5, 3), 2)\n\n    def test_multiply(self):\n        self.assertEqual(calc.multiply(4, 3), 12)\n\n    def test_average(self):\n        self.assertEqual(calc.average([2, 4, 6]), 4)\n\n\nif __name__ == \"__main__\":\n    unittest.main()\n";
const PACKAGE_JSON: &str = "{\n  \"name\": \"bench-fixture\",\n  \"version\": \"1.0.0\",\n  \"private\": true\n}\n";

fn write_fixture(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("calc.py"), CALC_PY).unwrap();
    std::fs::write(dir.join("test_calc.py"), TEST_CALC_PY).unwrap();
    std::fs::write(dir.join("package.json"), PACKAGE_JSON).unwrap();
}

/// A fresh run folder with a copy of the fixture template (subfolders included).
fn fresh_run_folder(template: &Path, dst: &Path) {
    fn copy_dir(src: &Path, dst: &Path) {
        std::fs::create_dir_all(dst).unwrap();
        for e in std::fs::read_dir(src).unwrap() {
            let e = e.unwrap();
            let to = dst.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_dir(&e.path(), &to);
            } else {
                std::fs::copy(e.path(), to).unwrap();
            }
        }
    }
    let _ = std::fs::remove_dir_all(dst);
    copy_dir(template, dst);
}

fn claude_args(prompt: &str) -> Vec<String> {
    ["-p", prompt, "--output-format", "json", "--model", MODEL, "--allowedTools", ALLOWED_TOOLS].iter().map(|s| s.to_string()).collect()
}

/// A job object that kills everything in it when closed or terminated (the exact child and its descendants).
struct KillJob(crate::OwnedHandle);

impl KillJob {
    fn adopt(child: &std::process::Child) -> Option<KillJob> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        };
        let h = crate::OwnedHandle::from_raw(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) })?;
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                h.as_raw(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 || unsafe { AssignProcessToJobObject(h.as_raw(), child.as_raw_handle()) } == 0 {
            return None;
        }
        Some(KillJob(h))
    }

    fn kill(&self) {
        unsafe { windows_sys::Win32::System::JobObjects::TerminateJobObject(self.0.as_raw(), 1) };
    }
}

fn drain<R: Read + Send + 'static>(mut r: R) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = r.read_to_end(&mut v);
        v
    })
}

struct OutsideCtx {
    claude: PathBuf,
    cfg_dir: PathBuf,
    tmp: PathBuf,
    path_prefix: String,
}

/// The plain-host run: same CLI, same toolchain on PATH, own config dir. Returns (exit code, stdout, stderr).
fn run_outside(ctx: &OutsideCtx, prompt: &str, cwd: &Path, secs: u64) -> Result<(i64, String, String), String> {
    let host_path = std::env::var("PATH").unwrap_or_default();
    let mut cmd = Command::new(&ctx.claude);
    cmd.args(claude_args(prompt))
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("CLAUDE_CONFIG_DIR", &ctx.cfg_dir)
        .env("PATH", format!("{};{host_path}", ctx.path_prefix))
        .env("CLAUDE_CODE_USE_POWERSHELL_TOOL", "1")
        .env("DISABLE_AUTOUPDATER", "1")
        .env("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "1")
        .env("TEMP", &ctx.tmp)
        .env("TMP", &ctx.tmp)
        .env("npm_config_cache", ctx.tmp.join("npm-cache"))
        .env("npm_config_userconfig", ctx.tmp.join("npmrc-none"))
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .env_remove("CLAUDE_CODE_OAUTH_TOKEN")
        .env_remove("CODE_SBX_BENCH_OAUTH_TOKEN");
    // Outside login without a credentials file: a `setup-token` token the user sets in their window.
    if let Ok(t) = std::env::var("CODE_SBX_BENCH_OAUTH_TOKEN") {
        cmd.env("CLAUDE_CODE_OAUTH_TOKEN", t);
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn {}: {e}", ctx.claude.display()))?;
    let job = KillJob::adopt(&child);
    let (o, e) = (drain(child.stdout.take().unwrap()), drain(child.stderr.take().unwrap()));
    let deadline = Instant::now() + Duration::from_secs(secs);
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(s) => break Some(s),
            None if Instant::now() > deadline => {
                if let Some(j) = &job {
                    j.kill();
                }
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let (so, se) = (o.join().unwrap_or_default(), e.join().unwrap_or_default());
    let (so, se) = (String::from_utf8_lossy(&so).into_owned(), String::from_utf8_lossy(&se).into_owned());
    match status {
        Some(s) => Ok((i64::from(s.code().unwrap_or(-1)), so, se)),
        None => Err(format!("did not finish within {secs} s")),
    }
}

/// A `subst` drive mapped to a folder for the outside runs; the mapping is removed on drop (also on panic).
struct SubstDrive {
    letter: char,
}

impl SubstDrive {
    /// Map the first free letter (Z down to E) to `target`; refuses when `subst` fails.
    fn create(target: &Path) -> Result<SubstDrive, String> {
        let letter = ('E'..='Z')
            .rev()
            .find(|l| !Path::new(&format!("{l}:\\")).exists())
            .ok_or("no free drive letter for subst")?;
        let st = Command::new("subst").arg(format!("{letter}:")).arg(target).status().map_err(|e| format!("subst: {e}"))?;
        if !st.success() {
            return Err(format!("subst {letter}: {} failed ({st})", target.display()));
        }
        let d = SubstDrive { letter };
        if !Path::new(&format!("{letter}:\\")).exists() {
            return Err(format!("subst drive {letter}: not usable"));
        }
        Ok(d)
    }
}

impl Drop for SubstDrive {
    fn drop(&mut self) {
        let _ = Command::new("subst").arg(format!("{}:", self.letter)).arg("/d").status();
    }
}

/// Run `exe args` in `dir` with the test copy's tools on PATH; (exit success, stdout).
fn host_tool(exe: &Path, args: &[&str], dir: &Path, path_prefix: &str) -> (bool, String) {
    let host_path = std::env::var("PATH").unwrap_or_default();
    let mut child = match Command::new(exe)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env("PATH", format!("{path_prefix};{host_path}"))
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return (false, String::new()),
    };
    let o = drain(child.stdout.take().unwrap());
    let deadline = Instant::now() + Duration::from_secs(120);
    let ok = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    (ok, String::from_utf8_lossy(&o.join().unwrap_or_default()).into_owned())
}

/// The completion check of a task, run on the host in the run folder after the run.
fn task_done(task: &str, m: &Metrics, dir: &Path, dist: &Path, path_prefix: &str) -> bool {
    if m.is_error {
        return false;
    }
    let python = dist.join(r"tools\python\python.exe");
    let node = dist.join(r"tools\node\node.exe");
    match task {
        "a" => m.result_nonempty,
        "b" => host_tool(&python, &["-m", "unittest"], dir, path_prefix).0,
        "c" => {
            dir.join("index.js").is_file() && {
                let (ok, out) = host_tool(&node, &["index.js"], dir, path_prefix);
                ok && out.contains("true")
            }
        }
        "d" => m.result.contains("test_average"),
        "e" => m.result.contains("Example Domain"),
        "f" => {
            let git = if Path::new(HOST_GIT).is_file() { PathBuf::from(HOST_GIT) } else { PathBuf::from("git") };
            let d = dir.display().to_string();
            let (ok, out) = host_tool(&git, &["-c", "safe.directory=*", "-C", &d, "log", "--oneline"], dir, path_prefix);
            ok && out.contains("init")
        }
        "g" => dir.join(r"node_modules\is-number").is_dir() && m.result.contains("true"),
        "h" => done_search_h(&m.result),
        "i" => done_search_i(&m.result),
        "j" => m.result.contains("7319"),
        _ => false,
    }
}

/// The host git used for the done check of task f.
const HOST_GIT: &str = r"D:\dev\git\cmd\git.exe";

fn stamp_now() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{secs}")
}

/// The benchmark. Run with (after `cargo build`, one code-sbx instance at a time, both sides logged in):
/// `cargo test --lib host_bench_claude_tokens -- --ignored --nocapture`
#[test]
#[ignore = "host: token benchmark, needs a logged-in Claude on both sides and uses real usage"]
fn host_bench_claude_tokens() {
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::env_host_tests::{debug_exe, project_tmp};
    use crate::session::{Session, SessionOptions, teardown_problems};

    let env = |k: &str| std::env::var(k).ok();
    let plan = parse_plan(
        env("CODE_SBX_BENCH_SIDE").as_deref(),
        env("CODE_SBX_BENCH_RUNS").as_deref(),
        env("CODE_SBX_BENCH_TASKS").as_deref(),
        env("CODE_SBX_BENCH_RULES").as_deref(),
        env("CODE_SBX_BENCH_RG").as_deref(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let dist = project_tmp("m009-accept");
    let bench = project_tmp("bench");
    let cli_rel = r".bench\cli\node_modules\@anthropic-ai\claude-code-win32-x64\claude.exe";
    let cli_host = dist.join("workspace").join(cli_rel);
    assert!(cli_host.is_file(), "install the CLI first (npm install @anthropic-ai/claude-code@{CLI_VERSION} in {})", cli_host.display());
    let template = bench.join("fixture");
    write_fixture(&template);
    let search_template = bench.join("fixture-search");
    if plan.tasks.iter().any(|t| t == "h" || t == "i") {
        write_search_fixture(&search_template);
    }
    let stamp = stamp_now();
    let raw_dir = bench.join("raw").join(&stamp);
    std::fs::create_dir_all(&raw_dir).unwrap();
    let out_name = env("CODE_SBX_BENCH_OUT").unwrap_or_else(|| "results.json".into());
    let results_path = bench.join(&out_name);
    println!("[bench] plan {plan:?}, CLI {CLI_VERSION}, results {}", results_path.display());

    // The workspace copy inherits a Low integrity label, so started on the host it runs at Low and
    // cannot write (EPERM). The outside side runs a plain copy without that label.
    let cli_out = bench.join("cli-host").join("claude.exe");
    std::fs::create_dir_all(cli_out.parent().unwrap()).unwrap();
    std::fs::copy(&cli_host, &cli_out).unwrap();
    let ctx = OutsideCtx {
        claude: cli_out,
        cfg_dir: bench.join("cfg-host"),
        tmp: bench.join("tmp"),
        path_prefix: [r"tools\python", r"tools\node", r"tools\npm-bin"].map(|p| dist.join(p).display().to_string()).join(";"),
    };
    std::fs::create_dir_all(&ctx.cfg_dir).unwrap();
    std::fs::create_dir_all(&ctx.tmp).unwrap();

    // the sandbox side
    let out_runs = bench.join("bench-runs");
    let in_runs = dist.join("workspace").join("bench-runs");
    let _ = std::fs::remove_dir_all(&out_runs);
    let _ = std::fs::remove_dir_all(&in_runs);
    std::fs::create_dir_all(&out_runs).unwrap();
    std::fs::create_dir_all(&in_runs).unwrap();
    let mut sess: Option<(Session, Station, _)> = None;
    if plan.sides.contains(&Side::In) {
        let st = Station::open_session().unwrap();
        let before = st.snapshot().unwrap();
        let mut opts = SessionOptions::new(&dist);
        opts.accept_host_changes = true;
        opts.probe_exe = Some(debug_exe());
        let s = Session::start(&opts).expect("session");
        println!("[bench] session started, drive {}", s.drive_root);
        sess = Some((s, st, before));
    }
    // CODE_SBX_BENCH_IN_CFG=fresh: the inside side uses an empty Claude config holding only code-sbx's
    // rules file (as the product writes it), logged in with CODE_SBX_BENCH_OAUTH_TOKEN. Default: the
    // sandbox's own config.
    let in_fresh_cfg = env("CODE_SBX_BENCH_IN_CFG").as_deref() == Some("fresh");
    let in_token = env("CODE_SBX_BENCH_OAUTH_TOKEN");
    assert!(
        in_fresh_cfg || plan.arms == [Arm::Current],
        "CODE_SBX_BENCH_RULES other than `current` needs CODE_SBX_BENCH_IN_CFG=fresh"
    );
    if let (true, Some((s, _, _))) = (in_fresh_cfg, sess.as_ref()) {
        assert!(in_token.is_some(), "CODE_SBX_BENCH_IN_CFG=fresh needs CODE_SBX_BENCH_OAUTH_TOKEN");
        let letter = crate::agent_env::drive_letter(&s.drive_root).unwrap();
        let current = crate::agent_env::claude_text(letter, false);
        for arm in &plan.arms {
            let cfg = dist.join("workspace").join(format!("bench-cfg-{}", arm.name()));
            let _ = std::fs::remove_dir_all(&cfg);
            std::fs::create_dir_all(&cfg).unwrap();
            if let Some(text) = arm.rules(&current) {
                std::fs::write(cfg.join("CLAUDE.md"), text).unwrap();
            }
            println!("[bench] inside config: fresh ({}bench-cfg-{}, rules arm {})", s.drive_root, arm.name(), arm.name());
        }
    }

    let subst = if plan.sides.contains(&Side::Out) {
        let d = SubstDrive::create(&out_runs).unwrap_or_else(|e| panic!("{e}"));
        println!("[bench] outside runs from {}:\\ = {}", d.letter, out_runs.display());
        Some(d)
    } else {
        None
    };
    let mut recs: Vec<Rec> = Vec::new();
    let mut inside_dead = false;
    // CODE_SBX_BENCH_TMPDIR=default,workspace (inside side): `workspace` sets CLAUDE_CODE_TMPDIR=X:\bench-tmp.
    let tmp_arms: Vec<String> = match env("CODE_SBX_BENCH_TMPDIR").filter(|s| !s.trim().is_empty()) {
        None => vec![String::new()],
        Some(s) => s
            .split(',')
            .map(|a| {
                let a = a.trim().to_ascii_lowercase();
                assert!(a == "default" || a == "workspace", "CODE_SBX_BENCH_TMPDIR: unknown arm `{a}` (default, workspace)");
                a
            })
            .collect(),
    };
    let mut sched = Vec::new();
    for e in schedule(&plan) {
        for t in &tmp_arms {
            sched.push((e.clone(), t.clone()));
        }
    }
    for ((task, run, side, arm, rg), tmp_arm) in sched {
        let prompt = TASKS.iter().find(|t| t.id == task).unwrap().prompt;
        let template = if task == "h" || task == "i" { &search_template } else { &template };
        let arm_label = match side {
            Side::Out => "-".to_string(),
            Side::In if in_fresh_cfg => arm.name().to_string(),
            Side::In => "sandbox-cfg".to_string(),
        };
        let mut rg_label = if side == Side::In { rg.name().to_string() } else { "-".to_string() };
        if side == Side::In && !tmp_arm.is_empty() {
            rg_label = format!("{rg_label}+tmp-{tmp_arm}");
        }
        let tag = if arm_label == "-" { side.name().to_string() } else { format!("{}-{arm_label}-{rg_label}", side.name()) };
        let id = format!("{stamp}-{task}-{tag}-{run}");
        let t0 = Instant::now();
        let host_dir = match side {
            Side::Out => out_runs.join(&id),
            Side::In => in_runs.join(&id),
        };
        let res: Result<(i64, String, String), String> = match side {
            Side::Out => {
                fresh_run_folder(template, &host_dir);
                let cwd = PathBuf::from(format!("{}:\\{id}", subst.as_ref().unwrap().letter));
                println!("[bench] outside cwd {}", cwd.display());
                run_outside(&ctx, prompt, &cwd, RUN_TIMEOUT_SECS)
            }
            Side::In if inside_dead => Err("skipped: an earlier inside run timed out and ended the session job".into()),
            Side::In => {
                let (s, _, _) = sess.as_ref().unwrap();
                fresh_run_folder(template, &host_dir);
                let x = s.drive_root.clone();
                let exe = PathBuf::from(format!("{x}{cli_rel}"));
                let cwd = PathBuf::from(format!(r"{x}bench-runs\{id}"));
                let mut v = vec!["claude.exe".to_string()];
                v.extend(claude_args(prompt));
                let cl = v.iter().map(|a| crate::quote_win32_arg(a)).collect::<Vec<_>>().join(" ");
                let cfg_dir = format!("{x}bench-cfg-{}", arm.name());
                let mut extra: Vec<(&str, &str)> = vec![("DISABLE_AUTOUPDATER", "1"), ("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "1")];
                // ours = the product default (set by the session when tools\bin\rg.exe exists), builtin = switched off
                if rg != RgArm::Ours {
                    extra.push(("USE_BUILTIN_RIPGREP", rg.env_value()));
                }
                let rg_cfg = format!("{x}bench-rgrc.txt");
                if rg == RgArm::BuiltinCfg {
                    // host path of X:\bench-rgrc.txt: the run folder is <workspace>\bench-runs\<id>
                    let ws = host_dir.parent().and_then(Path::parent).expect("workspace of the run folder");
                    std::fs::write(ws.join("bench-rgrc.txt"), RG_CONFIG).expect("write rg config");
                    extra.push(("RIPGREP_CONFIG_PATH", &rg_cfg));
                }
                let ws_tmp = format!("{x}bench-tmp");
                if tmp_arm == "workspace" {
                    let ws = host_dir.parent().and_then(Path::parent).expect("workspace of the run folder");
                    std::fs::create_dir_all(ws.join("bench-tmp")).expect("create bench-tmp");
                    extra.push(("CLAUDE_CODE_TMPDIR", &ws_tmp));
                }
                if in_fresh_cfg {
                    extra.push(("CLAUDE_CONFIG_DIR", &cfg_dir));
                    extra.push(("CLAUDE_CODE_OAUTH_TOKEN", in_token.as_deref().unwrap()));
                }
                let r = s.run_command_in(&exe, &cl, &cwd, RUN_TIMEOUT_SECS, &extra);
                if r.as_ref().is_err_and(|e| e.contains("did not finish")) {
                    inside_dead = true;
                }
                r.map(|(c, o)| (i64::from(c), o, String::new()))
            }
        };
        let wall_ms = t0.elapsed().as_millis() as u64;
        let (exit, out, err) = match res {
            Ok(t) => t,
            Err(e) => (-1, String::new(), e),
        };
        let m = if out.trim().is_empty() && !err.is_empty() {
            Metrics { is_error: true, note: format!("harness: {}", one_line(&err, 200)), ..Metrics::default() }
        } else {
            let mut m = parse_run(&out);
            if m.is_error && m.note.starts_with("no JSON") && !err.is_empty() {
                m.note = format!("{} | stderr: {}", m.note, one_line(&err, 150));
            }
            m
        };
        let done = task_done(&task, &m, &host_dir, &dist, &ctx.path_prefix);
        let raw_name = match extract_json(&out) {
            Some((j, _)) => {
                let n = format!("{task}-{tag}-{run}.json");
                std::fs::write(raw_dir.join(&n), j).unwrap();
                n
            }
            None => {
                let n = format!("{task}-{tag}-{run}.txt");
                std::fs::write(raw_dir.join(&n), format!("{out}\n--- stderr ---\n{err}")).unwrap();
                n
            }
        };
        println!(
            "[bench] {task} {tag} #{run}: exit {exit}, {} ms, error={}, done={}, denials {}, in {} out {} cc {} cr {} cost {:.4} turns {} {}",
            wall_ms,
            m.is_error,
            done,
            m.denials,
            m.input,
            m.output,
            m.cache_creation,
            m.cache_read,
            m.cost,
            m.turns,
            m.note
        );
        recs.push(Rec { task, side, arm: arm_label, rg_arm: rg_label, run, exit, wall_ms, m, task_done: done, raw_file: format!("raw\\{stamp}\\{raw_name}") });
        std::fs::write(&results_path, results_json(&recs, &stamp)).unwrap();
    }

    let teardown = sess.take().map(|(mut s, st, before)| {
        let outcomes = s.teardown();
        drop(s);
        (outcomes, st, before)
    });
    println!("\n{}", summary_table(&recs));
    println!("[bench] results: {}", results_path.display());
    drop(subst);
    if let Some((outcomes, st, before)) = teardown {
        assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
        compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
    }
}

/// Direct timing of our `tools\bin\rg.exe` inside the sandbox on the search fixture (no tokens). The CLI's bundled
/// rg is embedded in `claude.exe` (the package ships no separate rg.exe), so it is not timed here.
/// `cargo test --lib host_bench_rg_timing -- --ignored --nocapture`
#[test]
#[ignore = "host: rg timing inside the sandbox"]
fn host_bench_rg_timing() {
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::env_host_tests::{debug_exe, project_tmp};
    use crate::session::{Session, SessionOptions, teardown_problems};

    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let dist = project_tmp("m009-accept");
    let rg = dist.join(r"tools\bin\rg.exe");
    assert!(rg.is_file(), "no {}", rg.display());
    let host_dir = dist.join("workspace").join("bench-runs").join("rg-timing");
    write_search_fixture(&host_dir);
    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(debug_exe());
    let mut s = Session::start(&opts).expect("session");
    let cwd = PathBuf::from(format!(r"{}bench-runs\rg-timing", s.drive_root));
    for (label, pat) in [("fn", TARGET_FN), ("flag", TARGET_FLAG)] {
        let cl = format!("rg.exe -n --hidden --max-columns 500 {pat} .");
        let mut ms: Vec<u128> = Vec::new();
        let mut shape = String::new();
        for _ in 0..5 {
            let t0 = Instant::now();
            let r = s.run_command_in(&rg, &cl, &cwd, 120, &[]);
            ms.push(t0.elapsed().as_millis());
            if let Ok((c, o)) = r {
                shape = format!("exit {c}, {} bytes, {} lines", o.len(), o.lines().count());
            }
        }
        ms.sort_unstable();
        println!("[rg-timing] ours {label}: runs {ms:?} ms, median {} ms, {shape}", ms[2]);
    }
    let outcomes = s.teardown();
    drop(s);
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
}

// ------------------------------------------------------------------ IDE permission-mode check

/// What one run of the IDE-style stream-json protocol saw.
#[derive(Default, Debug)]
struct IdeRun {
    /// One line per `can_use_tool` request: tool, path or command, the other request fields.
    requests: Vec<String>,
    /// Errored `tool_result` blocks (text cut short).
    tool_errors: Vec<String>,
    result_subtype: String,
    is_error: bool,
    denials: String,
    turns: String,
    cost: String,
    result_text: String,
    stderr_tail: String,
    note: String,
}

/// Drive one claude.exe the way the IDE extension does and answer every `can_use_tool` with allow.
fn ide_drive(proc: &mut crate::session::StdioProcess, prompt: &str, log: &Path, secs: u64) -> IdeRun {
    use std::io::{BufRead, Write};
    use std::sync::mpsc;
    let mut run = IdeRun::default();
    let (tx, rx) = mpsc::channel::<String>();
    let out = proc.stdout.take().unwrap();
    std::thread::spawn(move || {
        for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let err_text = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let (sink, errp) = (err_text.clone(), proc.stderr.take().unwrap());
    std::thread::spawn(move || {
        for l in std::io::BufReader::new(errp).lines().map_while(Result::ok) {
            sink.lock().unwrap().push_str(&format!("{l}\n"));
        }
    });
    let mut stdin = proc.stdin.take().unwrap();
    let mut logf = std::fs::File::create(log).unwrap();
    let mut send = |logf: &mut std::fs::File, line: String| {
        let _ = writeln!(logf, ">> {line}");
        let _ = stdin.write_all(line.as_bytes()).and_then(|_| stdin.write_all(b"\n")).and_then(|_| stdin.flush());
    };
    if std::env::var("CODE_SBX_IDE_INIT").as_deref() == Ok("1") {
        send(&mut logf, r#"{"type":"control_request","request_id":"init-1","request":{"subtype":"initialize"}}"#.into());
    }
    send(
        &mut logf,
        format!(r#"{{"type":"user","message":{{"role":"user","content":[{{"type":"text","text":{}}}]}}}}"#, crate::jsonc::format_json_string(prompt)),
    );
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if Instant::now() > deadline {
            run.note = format!("timeout after {secs} s");
            break;
        }
        let line = match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(l) => l,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                run.note = "stdout closed before a result".into();
                break;
            }
        };
        let _ = writeln!(logf, "<< {line}");
        let Ok(j) = Json::parse(&line) else { continue };
        match j.get("type").and_then(Json::as_str) {
            Some("control_request") => {
                let (Some(id), Some(req)) = (j.get("request_id"), j.get("request")) else { continue };
                if req.get("subtype").and_then(Json::as_str) != Some("can_use_tool") {
                    continue;
                }
                let input = req.get("input");
                let path = ["file_path", "path", "command", "pattern"]
                    .iter()
                    .find_map(|k| input.and_then(|i| i.get(k)).and_then(Json::as_str))
                    .unwrap_or("");
                let mut others = String::new();
                if let Json::Obj(m) = req {
                    for (k, v) in m {
                        if !matches!(k.as_str(), "subtype" | "input" | "tool_name" | "tool_use_id") {
                            others.push_str(&format!(" {k}={}", one_line(&v.to_raw(), 300)));
                        }
                    }
                }
                run.requests.push(format!("{} {}{others}", req.get("tool_name").and_then(Json::as_str).unwrap_or("?"), one_line(path, 120)));
                let updated = input.map(Json::to_raw).unwrap_or_else(|| "{}".into());
                send(
                    &mut logf,
                    format!(
                        r#"{{"type":"control_response","response":{{"subtype":"success","request_id":{},"response":{{"behavior":"allow","updatedInput":{updated}}}}}}}"#,
                        id.to_raw()
                    ),
                );
            }
            Some("user") => {
                let blocks = j.get("message").and_then(|m| m.get("content")).and_then(Json::as_array).unwrap_or(&[]);
                for b in blocks {
                    if b.get("type").and_then(Json::as_str) == Some("tool_result") && matches!(b.get("is_error"), Some(Json::Bool(true))) {
                        let t = match b.get("content") {
                            Some(Json::Str(s)) => s.clone(),
                            Some(c) => c.to_raw(),
                            None => String::new(),
                        };
                        run.tool_errors.push(one_line(&t, 300));
                    }
                }
            }
            Some("result") => {
                run.result_subtype = j.get("subtype").and_then(Json::as_str).unwrap_or("").into();
                run.is_error = matches!(j.get("is_error"), Some(Json::Bool(true)));
                run.denials = j.get("permission_denials").map(Json::to_raw).unwrap_or_default();
                run.turns = j.get("num_turns").map(Json::to_raw).unwrap_or_default();
                run.cost = j.get("total_cost_usd").map(Json::to_raw).unwrap_or_default();
                run.result_text = one_line(j.get("result").and_then(Json::as_str).unwrap_or(""), 300);
                break;
            }
            _ => {}
        }
    }
    drop(stdin);
    std::thread::sleep(Duration::from_millis(300));
    run.stderr_tail = one_line(&err_text.lock().unwrap(), 600);
    run
}

/// IDE permission check: claude.exe in the sandbox with the extension's stream-json flags, one run per
/// mode, every permission prompt answered with allow. Raw logs go to `.tmp\bench\ide-check\`.
/// `cargo test --lib host_ide_permission_modes -- --ignored --nocapture`
/// (CODE_SBX_IDE_MODES=default,acceptEdits,auto selects the modes.)
#[test]
#[ignore = "host: IDE permission-mode check, needs the logged-in sandbox Claude and uses real usage"]
fn host_ide_permission_modes() {
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::env_host_tests::{debug_exe, project_tmp};
    use crate::session::{Session, SessionOptions, teardown_problems};

    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let dist = project_tmp("m009-accept");
    let bench = project_tmp("bench");
    let cli_rel = r".bench\cli\node_modules\@anthropic-ai\claude-code-win32-x64\claude.exe";
    assert!(dist.join("workspace").join(cli_rel).is_file(), "install the CLI first (npm install @anthropic-ai/claude-code@{CLI_VERSION})");
    let modes: Vec<String> = std::env::var("CODE_SBX_IDE_MODES")
        .unwrap_or_else(|_| "default,acceptEdits,auto".into())
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    let template = bench.join("fixture");
    write_fixture(&template);
    let stamp = stamp_now();
    let log_dir = bench.join("ide-check").join(&stamp);
    std::fs::create_dir_all(&log_dir).unwrap();
    let in_runs = dist.join("workspace").join("bench-runs");
    std::fs::create_dir_all(&in_runs).unwrap();
    let path_prefix = [r"tools\python", r"tools\node", r"tools\npm-bin"].map(|p| dist.join(p).display().to_string()).join(";");

    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(debug_exe());
    let mut s = Session::start(&opts).expect("session");
    let x = s.drive_root.clone();
    println!("[ide] session started, drive {x}, log dir {}", log_dir.display());

    let prompt = TASKS.iter().find(|t| t.id == "b").unwrap().prompt;
    let mut report = String::new();
    for mode in &modes {
        let id = format!("ide-{stamp}-{mode}");
        let host_dir = in_runs.join(&id);
        fresh_run_folder(&template, &host_dir);
        let exe = PathBuf::from(format!("{x}{cli_rel}"));
        let cwd = PathBuf::from(format!(r"{x}bench-runs\{id}"));
        let cl = format!(
            "claude.exe --output-format stream-json --input-format stream-json --verbose --permission-prompt-tool stdio --model {MODEL} --permission-mode {mode}"
        );
        let t0 = Instant::now();
        let mut proc = s.spawn_stdio_env(&exe, &cl, &cwd, &[("DISABLE_AUTOUPDATER", "1")]).expect("spawn claude");
        let r = ide_drive(&mut proc, prompt, &log_dir.join(format!("{mode}.log")), RUN_TIMEOUT_SECS);
        unsafe { windows_sys::Win32::System::Threading::TerminateProcess(proc.process.as_raw(), 1) };
        let done = host_tool(&dist.join(r"tools\python\python.exe"), &["-m", "unittest"], &host_dir, &path_prefix).0;
        let text = format!(
            "mode {mode}\n  requests ({}):\n{}\n  tool_errors ({}): {}\n  permission_denials: {}\n  task_done: {done}\n  result: subtype={} is_error={} turns={} cost={} wall={}s\n  result_text: {}\n  note: {}\n  stderr: {}\n",
            r.requests.len(),
            r.requests.iter().map(|q| format!("    - {q}")).collect::<Vec<_>>().join("\n"),
            r.tool_errors.len(),
            r.tool_errors.join(" | "),
            r.denials,
            r.result_subtype,
            r.is_error,
            r.turns,
            r.cost,
            t0.elapsed().as_secs(),
            r.result_text,
            r.note,
            r.stderr_tail
        );
        println!("[ide] {text}");
        report.push_str(&text);
        std::fs::write(log_dir.join("summary.txt"), &report).unwrap();
    }
    let outcomes = s.teardown();
    drop(s);
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
}

/// Names (not contents) of everything under `dir`, relative, depth-limited.
fn list_names(dir: &Path, depth: usize) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, depth: usize, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            out.push(p.strip_prefix(base).unwrap_or(&p).display().to_string());
            if depth > 0 && p.is_dir() {
                walk(base, &p, depth - 1, out);
            }
        }
    }
    let mut v = Vec::new();
    walk(dir, dir, depth, &mut v);
    v.sort();
    v
}

/// Zero-API check: does CLAUDE_CODE_TMPDIR=X:\bench-tmp make claude.exe create `claude\` there on `initialize`?
/// Without the variable, which names appear under the session TEMP? (names only, no user message sent)
/// `cargo test --lib host_claude_tmpdir_init -- --ignored --nocapture`
#[test]
#[ignore = "host: needs the sandbox session and the bench CLI install; sends no prompt"]
fn host_claude_tmpdir_init() {
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::env_host_tests::{debug_exe, project_tmp};
    use crate::session::{Session, SessionOptions, teardown_problems};
    use std::io::{BufRead, Write};

    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let dist = project_tmp("m009-accept");
    let cli_rel = r".bench\cli\node_modules\@anthropic-ai\claude-code-win32-x64\claude.exe";
    assert!(dist.join("workspace").join(cli_rel).is_file(), "install the CLI first");
    let ws = dist.join("workspace");
    let host_tmp = ws.join("bench-tmp");
    let _ = std::fs::remove_dir_all(&host_tmp);
    std::fs::create_dir_all(ws.join("bench-runs").join("tmpdir-check")).unwrap();
    let mut sandbox_tmp = crate::env_block::sandbox_home_dir(&dist).join("tmp");

    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(debug_exe());
    let mut s = Session::start(&opts).expect("session");
    let x = s.drive_root.clone();
    let exe = PathBuf::from(format!("{x}{cli_rel}"));
    let cwd = PathBuf::from(format!(r"{x}bench-runs\tmpdir-check"));
    let cmd_exe = PathBuf::from(r"C:\Windows\System32\cmd.exe");
    let echo = s.run_command_in(&cmd_exe, "cmd.exe /c echo TEMP=%TEMP%", &cwd, 30, &[]);
    println!("[tmpdir] session TEMP as seen inside: {echo:?}");
    if let Ok((_, o)) = &echo {
        if let Some(p) = o.trim().strip_prefix("TEMP=") {
            sandbox_tmp = PathBuf::from(p);
        }
    }
    let ws_tmp = format!("{x}bench-tmp");
    let init_once = |extra: &[(&str, &str)]| {
        let mut e = vec![("DISABLE_AUTOUPDATER", "1")];
        e.extend_from_slice(extra);
        let mut proc = s.spawn_stdio_env(&exe, "claude.exe --output-format stream-json --input-format stream-json --verbose", &cwd, &e).expect("spawn claude");
        let out = proc.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let mut stdin = proc.stdin.take().unwrap();
        let init = r#"{"type":"control_request","request_id":"init-1","request":{"subtype":"initialize"}}"#;
        stdin.write_all(init.as_bytes()).and_then(|_| stdin.write_all(b"\n")).and_then(|_| stdin.flush()).unwrap();
        let mut got = false;
        let deadline = Instant::now() + Duration::from_secs(40);
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(l) if l.contains("\"request_id\":\"init-1\"") && l.contains("control_response") => {
                    got = true;
                    break;
                }
                Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => break,
            }
        }
        std::thread::sleep(Duration::from_secs(2));
        drop(stdin);
        std::thread::sleep(Duration::from_millis(300));
        unsafe { windows_sys::Win32::System::Threading::TerminateProcess(proc.process.as_raw(), 1) };
        got
    };
    let b0 = list_names(&sandbox_tmp, 0);
    let g1 = init_once(&[("CLAUDE_CODE_TMPDIR", ws_tmp.as_str())]);
    println!("[tmpdir] with CLAUDE_CODE_TMPDIR={ws_tmp}: init answered={g1}");
    println!("[tmpdir] X:\\bench-tmp now exists={}, names (depth 3): {:?}", host_tmp.is_dir(), list_names(&host_tmp, 3));
    let b1 = list_names(&sandbox_tmp, 0);
    println!("[tmpdir] sandbox TEMP names changed by the with-var run: {:?}", b1.iter().filter(|n| !b0.contains(n)).collect::<Vec<_>>());
    let g2 = init_once(&[]);
    let b2 = list_names(&sandbox_tmp, 0);
    println!("[tmpdir] without var: init answered={g2}; new names under sandbox TEMP (top level): {:?}", b2.iter().filter(|n| !b1.contains(n)).collect::<Vec<_>>());
    println!("[tmpdir] sandbox TEMP top-level names (all): {b2:?}");
    let outcomes = s.teardown();
    drop(s);
    let _ = std::fs::remove_dir_all(&host_tmp);
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK_JSON: &str = r#"{"type":"result","subtype":"success","is_error":false,"duration_ms":4321,"num_turns":3,"result":"done","total_cost_usd":0.0412,"usage":{"input_tokens":12,"cache_creation_input_tokens":3000,"cache_read_input_tokens":45000,"output_tokens":250}}"#;
    const LOGIN_JSON: &str = r#"{"type":"result","subtype":"success","is_error":true,"duration_ms":120,"num_turns":1,"result":"Not logged in Â· Please run /login","total_cost_usd":0,"usage":{"input_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":0}}"#;

    fn rec(task: &str, side: Side, run: usize, m: Metrics) -> Rec {
        let task_done = !m.is_error;
        let arm = if side == Side::In { "current" } else { "-" }.to_string();
        let rg_arm = if side == Side::In { "ours" } else { "-" }.to_string();
        Rec { task: task.into(), side, arm, rg_arm, run, exit: 0, wall_ms: 1, m, task_done, raw_file: String::new() }
    }

    #[test]
    fn plan_defaults_and_switches() {
        let p = parse_plan(None, None, None, None, None).unwrap();
        assert_eq!(
            p,
            Plan { sides: vec![Side::In, Side::Out], runs: 3, tasks: vec!["a".into(), "b".into(), "c".into()], arms: vec![Arm::Current], rg: vec![RgArm::Ours] }
        );
        let p = parse_plan(Some("out"), Some("1"), Some("c, a,a"), None, None).unwrap();
        assert_eq!(
            p,
            Plan { sides: vec![Side::Out], runs: 1, tasks: vec!["c".into(), "a".into()], arms: vec![Arm::Current], rg: vec![RgArm::Ours] }
        );
        assert!(parse_plan(Some("x"), None, None, None, None).is_err());
        assert!(parse_plan(None, Some("0"), None, None, None).is_err());
        assert!(parse_plan(None, None, Some("a,z"), None, None).is_err());
        assert!(parse_plan(None, None, Some("d,e,f,g,h,i"), None, None).is_ok());
        assert!(parse_plan(None, None, None, Some("current,x"), None).is_err());
        let p = parse_plan(None, None, None, Some("none, step2,none"), None).unwrap();
        assert_eq!(p.arms, vec![Arm::None, Arm::Step2]);
        let p = parse_plan(None, None, None, None, Some("builtin, ours,builtin")).unwrap();
        assert_eq!(p.rg, vec![RgArm::Builtin, RgArm::Ours]);
        assert!(parse_plan(None, None, None, None, Some("ours,x")).is_err());
    }

    #[test]
    fn schedule_interleaves_the_sides() {
        let p = parse_plan(None, Some("2"), Some("a,b"), None, None).unwrap();
        let s: Vec<String> = schedule(&p).iter().map(|(t, r, s, _, _)| format!("{t}{r}{}", s.name())).collect();
        assert_eq!(s, ["a1in", "a1out", "a2in", "a2out", "b1in", "b1out", "b2in", "b2out"]);
        let p = parse_plan(Some("both"), Some("1"), Some("d"), Some("current,step2,none"), None).unwrap();
        let s: Vec<String> = schedule(&p).iter().map(|(t, r, s, a, _)| format!("{t}{r}{}{}", s.name(), a.name())).collect();
        assert_eq!(s, ["d1incurrent", "d1instep2", "d1innone", "d1outcurrent"]);
        let p = parse_plan(Some("in"), Some("2"), Some("h"), None, Some("ours,builtin")).unwrap();
        let s: Vec<String> = schedule(&p).iter().map(|(t, r, s, _, g)| format!("{t}{r}{}{}", s.name(), g.name())).collect();
        assert_eq!(s, ["h1inours", "h1inbuiltin", "h2inours", "h2inbuiltin"]);
    }

    #[test]
    fn rules_arms_and_shell_task_checks() {
        let cur = "# rules\n- one\n";
        assert_eq!(Arm::Current.rules(cur).as_deref(), Some(cur));
        let s = Arm::Step2.rules(cur).unwrap();
        assert!(s.starts_with(cur) && s.contains("not `&&`") && s.contains("`curl.exe`") && s.contains("`--hidden`") && s.ends_with('\n'));
        assert!(Arm::None.rules(cur).is_none());
        let m = |r: &str| Metrics { result: r.into(), result_nonempty: true, ..Metrics::default() };
        let d = Path::new(".");
        assert!(task_done("d", &m("FAIL: test_average, expected 4"), d, d, ""));
        assert!(!task_done("d", &m("all passed"), d, d, ""));
        assert!(task_done("e", &m("The title is Example Domain"), d, d, ""));
        assert!(!task_done("e", &Metrics { is_error: true, ..m("Example Domain") }, d, d, ""));
        assert!(!task_done("g", &m("true"), Path::new(r"Z:\nonexistent-bench-dir"), d, ""));
    }

    #[test]
    fn parse_a_successful_run() {
        let m = parse_run(OK_JSON);
        assert!(!m.is_error);
        assert_eq!((m.input, m.output, m.cache_creation, m.cache_read), (12.0, 250.0, 3000.0, 45000.0));
        assert_eq!((m.turns, m.duration_ms), (3.0, 4321.0));
        assert!((m.cost - 0.0412).abs() < 1e-9);
    }

    #[test]
    fn parse_a_not_logged_in_run_and_noise() {
        let m = parse_run(LOGIN_JSON);
        assert!(m.is_error && m.note.contains("Not logged in"), "{m:?}");
        // stderr merged in front of the JSON line
        let m = parse_run(&format!("warning: something\r\n{OK_JSON}\r\n"));
        assert!(!m.is_error && m.output == 250.0);
        // no JSON at all
        let m = parse_run("Error: boom\nsecond line");
        assert!(m.is_error && m.note.contains("no JSON result: Error: boom second line"), "{m:?}");
        // an error subtype is an error even when is_error is false
        let m = parse_run(r#"{"type":"result","subtype":"error_max_turns","is_error":false,"usage":{}}"#);
        assert!(m.is_error && m.note.contains("error_max_turns"));
    }

    #[test]
    fn summary_means_skip_error_runs_and_show_the_difference() {
        let mk = |i: f64, c: f64, err: bool| Metrics { input: i, output: 10.0, cost: c, turns: 2.0, duration_ms: 2000.0, is_error: err, ..Metrics::default() };
        let recs = vec![
            rec("a", Side::In, 1, mk(10.0, 0.10, false)),
            rec("a", Side::In, 2, mk(20.0, 0.30, false)),
            rec("a", Side::In, 3, mk(999.0, 9.0, true)),
            rec("a", Side::Out, 1, mk(5.0, 0.05, false)),
            rec("b", Side::Out, 1, mk(1.0, 0.01, true)),
        ];
        let (ok, all, m) = means(&recs, "a", Side::In, "current", "ours");
        assert_eq!((ok, all), (2, 3));
        let m = m.unwrap();
        assert_eq!(m[0], 15.0);
        assert!((m[4] - 0.20).abs() < 1e-9);
        let t = summary_table(&recs);
        assert!(t.contains(&format!("{:<5}{:<6}{:<12}{:<9}{:>6}", "a", "in", "current", "ours", "2/3")), "{t}");
        assert!(t.contains("in-out"), "{t}");
        assert!(t.contains("+10"), "{t}");
        assert!(t.contains(&format!("{:<5}{:<6}{:<12}{:<9}{:>6}  (no successful run)", "b", "out", "-", "-", "0/1")), "{t}");
        assert!(t.contains("error run a-in-current-ours-3"), "{t}");
    }

    #[test]
    fn results_file_is_valid_json_with_every_run() {
        let recs = vec![rec("a", Side::Out, 1, parse_run(LOGIN_JSON)), rec("b", Side::In, 2, parse_run(OK_JSON))];
        let j = Json::parse(&results_json(&recs, "123")).expect("valid JSON");
        assert_eq!(j.get("cli_version").and_then(Json::as_str), Some(CLI_VERSION));
        let runs = j.get("runs").and_then(Json::as_array).unwrap();
        assert_eq!(runs.len(), 2);
        assert!(matches!(runs[0].get("is_error"), Some(Json::Bool(true))));
        assert_eq!(runs[1].get("cache_read_input_tokens").map(|v| num(Some(v))), Some(45000.0));
        assert_eq!(runs[1].get("side").and_then(Json::as_str), Some("in"));
        assert_eq!(runs[1].get("rules_arm").and_then(Json::as_str), Some("current"));
        assert_eq!(runs[0].get("rules_arm").and_then(Json::as_str), Some("-"));
        assert_eq!(runs[1].get("rg_arm").and_then(Json::as_str), Some("ours"));
        assert_eq!(runs[0].get("rg_arm").and_then(Json::as_str), Some("-"));
    }

    #[test]
    fn search_fixture_expectations_match_the_generated_files() {
        let fx = search_fixture();
        assert_eq!(fx.files.iter().filter(|(p, _)| p.starts_with("src/")).count(), 300);
        assert_eq!(fx.fn_places.len(), 6);
        assert_eq!(fx.flag_files.len(), 7);
        for (p, l) in &fx.fn_places {
            let c = &fx.files.iter().find(|(q, _)| q == p).unwrap().1;
            assert!(c.lines().nth(l - 1).unwrap().contains(TARGET_FN), "{p}:{l}");
            assert_eq!(c.matches(TARGET_FN).count(), 1);
        }
        let flagged = fx.files.iter().filter(|(p, c)| !p.starts_with("node_modules") && c.contains(TARGET_FLAG)).count();
        assert_eq!(flagged, 6);
        let m = minified_js();
        assert!(m.len() > 2_000_000 && m.lines().count() == 1);
        assert_eq!((m.matches(TARGET_FN).count(), m.matches(TARGET_FLAG).count()), (3, 2));
        assert!(fx.files.iter().any(|(p, c)| p == "node_modules/dep0/index.js" && c.contains(TARGET_FN)));
        let (p, l) = &fx.fn_places[0];
        assert!(done_search_h(&fx.fn_places.iter().map(|(p, l)| format!("{p}:{l}")).collect::<Vec<_>>().join("\n")));
        assert!(!done_search_h(&format!("{p}:{}", l + 1)));
        let names: Vec<String> = fx.flag_files.iter().map(|f| f.rsplit('/').next().unwrap().to_string()).collect();
        assert!(done_search_i(&format!("7 files: {}", names.join(", "))));
        assert!(!done_search_i(&format!("6 files: {}", names.join(", "))));
    }

    #[test]
    fn the_fixture_has_the_bug_and_the_tasks_are_as_agreed() {
        assert!(CALC_PY.contains("len(values) + 1"));
        assert!(TEST_CALC_PY.contains("calc.average([2, 4, 6]), 4"));
        let ids: Vec<&str> = TASKS.iter().map(|t| t.id).collect();
        assert_eq!(ids, ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]);
        let a = claude_args("hi");
        assert_eq!(a[..4], ["-p", "hi", "--output-format", "json"]);
        assert!(a.contains(&"sonnet".to_string()) && !a.iter().any(|s| s.contains("bypass")));
    }
}

/// Start-up delay trace (v0.1.7 step 3), no API: per-process start and Claude Code's own start-up, host vs inside.
/// `cargo test --lib host_startup_trace -- --ignored --nocapture`; `CODE_SBX_STARTUP_N` runs (default 5);
/// `CODE_SBX_STARTUP_ENV=K=V,K=V` extra variables for the inside claude runs only (bisect).
#[test]
#[ignore = "host: needs the sandbox session and the bench CLI install; sends no prompt"]
fn host_startup_trace() {
    use crate::desktop::{Station, compare_snapshots, host_test_lock};
    use crate::env_host_tests::{debug_exe, project_tmp};
    use crate::session::{Session, SessionOptions, teardown_problems};
    use std::io::{BufRead, Write};

    type Parts = (Box<dyn Write>, Box<dyn Read + Send>, Box<dyn FnMut()>);
    fn med(v: &mut [u128]) -> u128 {
        v.sort_unstable();
        v[v.len() / 2]
    }
    let n: usize = std::env::var("CODE_SBX_STARTUP_N").ok().and_then(|s| s.parse().ok()).unwrap_or(5);
    let extra_env: Vec<(String, String)> = std::env::var("CODE_SBX_STARTUP_ENV")
        .unwrap_or_default()
        .split(',')
        .filter_map(|kv| kv.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())))
        .collect();
    let _h = host_test_lock();
    let _p = crate::profile_test_lock();
    let dist = project_tmp("m009-accept");
    let bench = project_tmp("bench");
    let cli_rel = r".bench\cli\node_modules\@anthropic-ai\claude-code-win32-x64\claude.exe";
    let cli_host = bench.join("cli-host").join("claude.exe");
    assert!(cli_host.is_file(), "run host_bench_claude_tokens once first (copies the CLI)");
    let prefix = [r"tools\python", r"tools\node", r"tools\git\cmd"].map(|p| dist.join(p).display().to_string()).join(";");
    let host_path = format!("{prefix};{}", std::env::var("PATH").unwrap_or_default());
    let host_cwd = bench.join("runs");
    std::fs::create_dir_all(&host_cwd).unwrap();
    let cmd_exe = PathBuf::from(r"C:\Windows\System32\cmd.exe");

    let st = Station::open_session().unwrap();
    let before = st.snapshot().unwrap();
    let mut opts = SessionOptions::new(&dist);
    opts.accept_host_changes = true;
    opts.probe_exe = Some(debug_exe());
    let mut s = Session::start(&opts).expect("session");
    let x = s.drive_root.clone();
    let plog = bench.join("startup-proc.log");
    let _ = std::fs::remove_file(&plog);
    s.job.start_process_log(crate::netutil::NetLog::new(Some(&plog)));
    std::fs::create_dir_all(dist.join("workspace").join("bench-runs").join("startup")).unwrap();
    let cwd = PathBuf::from(format!(r"{x}bench-runs\startup"));
    let claude_in = PathBuf::from(format!("{x}{cli_rel}"));

    let cmds: [(&str, &str); 6] = [
        ("where git", "cmd.exe /c where git"),
        ("cmd /c exit", "cmd.exe /c exit"),
        ("git --version", "cmd.exe /c git --version"),
        ("python -c 0", "cmd.exe /c python -c 0"),
        ("node -e 0", "cmd.exe /c node -e 0"),
        ("claude --version", ""),
    ];
    let xargs = std::env::var("CODE_SBX_STARTUP_ARGS").unwrap_or_default();
    let skip_cmds = std::env::var("CODE_SBX_STARTUP_INIT_ONLY").is_ok();
    for (label, line) in cmds.into_iter().take(if skip_cmds { 0 } else { 6 }) {
        let (mut hv, mut iv) = (Vec::new(), Vec::new());
        for _ in 0..n {
            let t = Instant::now();
            if label == "claude --version" {
                let _ = Command::new(&cli_host)
                    .arg("--version")
                    .current_dir(&host_cwd)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .env("DISABLE_AUTOUPDATER", "1")
                    .status();
            } else {
                let _ = Command::new(&cmd_exe)
                    .args(line.split(' ').skip(1))
                    .current_dir(&host_cwd)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .env("PATH", &host_path)
                    .status();
            }
            hv.push(t.elapsed().as_millis());
            let t = Instant::now();
            let r = if label == "claude --version" {
                s.run_command_in(&claude_in, "claude.exe --version", &cwd, 60, &[("DISABLE_AUTOUPDATER", "1")])
            } else {
                s.run_command_in(&cmd_exe, line, &cwd, 60, &[])
            };
            iv.push(t.elapsed().as_millis());
            if let Err(e) = r {
                println!("[startup] inside {label}: {e}");
            }
        }
        println!("[startup] {label}: host {hv:?} med {} ms | inside {iv:?} med {} ms", med(&mut hv.clone()), med(&mut iv.clone()));
    }

    // CODE_SBX_STARTUP_JS=file: run that node script host vs inside, print its output (per-call timing probe).
    if let Ok(js) = std::env::var("CODE_SBX_STARTUP_JS") {
        let rundir = dist.join("workspace").join("bench-runs").join("startup");
        std::fs::copy(&js, rundir.join("probe.js")).unwrap();
        let node_in = dist.join(r"tools\node\node.exe");
        let node_host = node_in.clone();
        for _ in 0..n {
            let h = Command::new(&node_host).arg(rundir.join("probe.js")).current_dir(&host_cwd).env("PATH", &host_path).output().unwrap();
            println!("[probe] host\n{}", String::from_utf8_lossy(&h.stdout));
            let r = s.run_command_in(&node_in, &format!(r"node.exe {x}bench-runs\startup\probe.js"), &cwd, 60, &[]);
            println!("[probe] inside\n{r:?}");
        }
    }

    // Claude Code's own start-up without API: stream-json `initialize` round trip.
    let (mut hv, mut iv) = (Vec::new(), Vec::new());
    let mut in_env: Vec<(&str, &str)> = vec![("DISABLE_AUTOUPDATER", "1")];
    std::fs::create_dir_all(dist.join("workspace").join("bench-cfg-empty")).unwrap();
    let mut extra_env: Vec<(String, String)> = extra_env.into_iter().map(|(k, v)| (k, v.replace("{X}", &x))).collect();
    // PATHDROP=a|b: the session PATH without the entries containing a or b (case-insensitive)
    for (k, v) in extra_env.iter_mut() {
        if k == "PATHDROP" {
            let drops: Vec<String> = v.split('|').map(str::to_ascii_lowercase).collect();
            let sr = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let kept: Vec<String> = crate::env_block::sandbox_path_entries(&dist, &sr, true)
                .into_iter()
                .filter(|e| !drops.iter().any(|d| e.to_ascii_lowercase().contains(d.as_str())))
                .collect();
            *k = "PATH".into();
            *v = kept.join(";");
        }
    }
    // PATHKEEP=n: the session PATH reduced to its first n entries (prefix growth)
    for (k, v) in extra_env.iter_mut() {
        if k == "PATHKEEP" {
            let sr = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let all = crate::env_block::sandbox_path_entries(&dist, &sr, true);
            println!("[startup] PATH entries: {all:?}");
            // "n" keeps the first n entries, "=i" keeps only entry i, "-i" drops entry i
            *v = match v.split_at(v.starts_with(['=', '-']) as usize) {
                ("=", i) => all[i.parse::<usize>().unwrap()].clone(),
                ("-", i) => all.iter().enumerate().filter(|(j, _)| j.to_string() != i).map(|(_, e)| e.as_str()).collect::<Vec<_>>().join(";"),
                (_, n) => all[..n.parse::<usize>().unwrap().min(all.len())].join(";"),
            };
            *k = "PATH".into();
        }
    }
    for (k, v) in &extra_env {
        in_env.push((k.as_str(), v.as_str()));
    }
    for _ in 0..n {
        for inside in [false, true] {
            let t = Instant::now();
            let init = r#"{"type":"control_request","request_id":"init-1","request":{"subtype":"initialize"}}"#;
            let (mut stdin, out, mut kill): Parts = if inside {
                let mut proc = s
                    .spawn_stdio_env(&claude_in, &format!("claude.exe --output-format stream-json --input-format stream-json --verbose {}", xargs.replace("{DBG}", &format!(r"{x}bench-runs\startup\dbg-in.txt"))), &cwd, &in_env)
                    .expect("spawn claude");
                let raw = proc.process.as_raw() as usize;
                let (i, o) = (proc.stdin.take().unwrap(), proc.stdout.take().unwrap());
                std::mem::forget(proc);
                (Box::new(i), Box::new(o), Box::new(move || unsafe {
                    windows_sys::Win32::System::Threading::TerminateProcess(raw as _, 1);
                }))
            } else {
                let mut c = Command::new(&cli_host)
                    .args(["--output-format", "stream-json", "--input-format", "stream-json", "--verbose"])
                    .args(xargs.replace("{DBG}", &host_cwd.join("dbg-host.txt").display().to_string()).split(' ').filter(|a| !a.is_empty()))
                    .current_dir(&host_cwd)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .env("CLAUDE_CONFIG_DIR", bench.join("cfg-host"))
                    .env("DISABLE_AUTOUPDATER", "1")
                    .env("PATH", &host_path)
                    .spawn()
                    .expect("spawn host claude");
                let (i, o) = (c.stdin.take().unwrap(), c.stdout.take().unwrap());
                let job = KillJob::adopt(&c);
                (Box::new(i), Box::new(o), Box::new(move || {
                    match &job {
                        Some(j) => j.kill(),
                        None => {
                            let _ = c.kill();
                        }
                    }
                    let _ = c.wait();
                }))
            };
            let (tx, rx) = std::sync::mpsc::channel::<String>();
            std::thread::spawn(move || {
                for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
            });
            stdin.write_all(init.as_bytes()).and_then(|_| stdin.write_all(b"\n")).and_then(|_| stdin.flush()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut got = false;
            while Instant::now() < deadline {
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(l) if l.contains("\"request_id\":\"init-1\"") && l.contains("control_response") => {
                        got = true;
                        break;
                    }
                    Ok(_) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(_) => break,
                }
            }
            let ms = t.elapsed().as_millis();
            kill();
            drop(stdin);
            println!("[startup] claude init {} answered={got} {ms} ms", if inside { "inside" } else { "host" });
            if inside { iv.push(ms) } else { hv.push(ms) }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    println!("[startup] claude init: host {hv:?} med {} ms | inside {iv:?} med {} ms (inside env extra {extra_env:?})", med(&mut hv.clone()), med(&mut iv.clone()));

    let outcomes = s.teardown();
    drop(s);
    assert!(teardown_problems(&outcomes).is_empty(), "{outcomes:?}");
    compare_snapshots(&before, &st.snapshot().unwrap()).unwrap();
}
