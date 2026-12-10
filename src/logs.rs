//! `code-sbx log` (M011 Step 4): where the logs are, their sizes, what they hold and never hold, and the
//! end of `data\security.log` (`--all`: the whole file).
//!
//! Read-only: only the file sizes (without following links) and `security.log` itself are read. Nothing is
//! written, locked or deleted, and no credential file is opened. Works with or without a running session
//! (the log writers allow shared reading).

use std::fs;
use std::path::{Path, PathBuf};

use crate::watcher::SECURITY_LOG_FILE;

/// Lines of `security.log` printed without `--all`.
pub const TAIL_LINES: usize = 40;

/// One log file of a dist folder and what it is for.
pub struct LogEntry {
    pub path: PathBuf,
    pub about: &'static str,
}

/// Every log file code-sbx writes, in a fixed order (including the rolled `.1` parts).
pub fn log_files(dist_root: &Path) -> Vec<LogEntry> {
    let data = dist_root.join("data");
    let mcp = crate::mcp_shell::Logger::log_path(&crate::env_block::sandbox_home_dir(dist_root));
    let mut mcp_old = mcp.clone().into_os_string();
    mcp_old.push(".1");
    let e = |path: PathBuf, about| LogEntry { path, about };
    vec![
        e(data.join(SECURITY_LOG_FILE), "security events, resource use and limits"),
        e(data.join(format!("{SECURITY_LOG_FILE}.1")), "older part of security.log"),
        e(data.join(crate::open::NET_LOG_FILE), "IDE window, bridge and tunnel decisions (this launch; written only in diagnose mode)"),
        e(data.join(format!("{}.1", crate::open::NET_LOG_FILE)), "ide-net.log of the previous launch (or an older part)"),
        e(data.join(format!("{}.2", crate::open::NET_LOG_FILE)), "ide-net.log of the launch before that"),
        e(crate::host::host_changes_log_path(dist_root), "changes to Windows that cleanup-host can undo"),
        e(data.join("boundary-audit.log"), "agent boundary hook events (also shown by `code-sbx audit`)"),
        e(dist_root.join("sandbox-data").join("boundary-audit.log"), "agent boundary hook events"),
        e(mcp, "commands Antigravity's agent ran through sbx-shell"),
        e(PathBuf::from(mcp_old), "older part of mcp-shell.log"),
    ]
}

/// The size column: `not present`, `link, not followed`, bytes, KiB or MiB.
pub fn size_text(path: &Path) -> String {
    match fs::symlink_metadata(path) {
        Err(_) => "not present".to_string(),
        Ok(m) if m.file_type().is_symlink() => "link, not followed".to_string(),
        Ok(m) if !m.is_file() => "not a file".to_string(),
        Ok(m) => format_size(m.len()),
    }
}

pub fn format_size(n: u64) -> String {
    if n < 1024 {
        format!("{n} bytes")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", n as f64 / (1024.0 * 1024.0))
    }
}

/// The last `n` lines of `text` (all of them when there are fewer).
pub fn last_lines(text: &str, n: usize) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

const HOLDS: &[&str] = &[
    "security.log: watcher start and stop; system message boxes on your desktop (time, and for a box blamed on a",
    "  sandbox program its name, process ID and up to 200 characters of the box text); hidden windows closed on",
    "  the sandbox desktop (program name, process ID, window class, never the title); repeat-offender actions;",
    "  the [limits] settings, limit warnings and a usage line every 5 minutes (memory, process counts, CPU time,",
    "  no program names).",
    "Network logs are written only in diagnose mode; a normal run writes none (an old ide-net.log is left as it is).",
    "ide-net.log: requests of the IDE window, bridge and tunnel (method, host, port, path without its query, the",
    "  decision and the transferred byte counts), link and paste requests (host name only), refused clipboard reads (the",
    "  way, the kind of frame and timing, never the clipboard content).",
    "host-changes.log: the AppContainer profile, window-station access entry and drive letter code-sbx set up.",
    "boundary-audit.log: paths the agent boundary hook refused or warned about.",
    "data\\diagnose\\<time>\\: the extra logs of `code-sbx diagnose` (launch step timings, process start and exit with",
    "  image name and exit code but no command line, copies of security.log and ide-net.log lines, and net-broker.log:",
    "  one line per network broker decision with time, ALLOW/REFUSE/ERROR, host and port, never paths or addresses) and its",
    "  redacted report.txt. At most 3 folders are kept, none older than 7 days. `code-sbx report` writes data\\report-<time>.txt.",
    "mcp-shell.log: each command Antigravity's agent ran through sbx-shell (command text and folder, each cut",
    "  at 300 characters, exit code, duration, output sizes; never the output). It is in the sandbox home, so",
    "  programs inside code-sbx can change it.",
];

const NEVER: &[&str] = &[
    "The logs never hold file contents, command output, passwords, sign-in tokens, cookies, URL queries or",
    "request bodies. Exception: mcp-shell.log keeps a command as the agent wrote it, so a secret typed into a",
    "command line ends up there.",
];

/// The whole report as text (`all`: the whole security.log instead of its last [`TAIL_LINES`] lines).
pub fn render(dist_root: &Path, all: bool) -> String {
    let root = crate::strip_verbatim_prefix(dist_root);
    let mut out = String::new();
    out.push_str(&format!("code-sbx log: data folder {}\n\n", root.join("data").display()));
    out.push_str("Log files:\n");
    for e in log_files(&root) {
        out.push_str(&format!("  {}\n      {} - {}\n", e.path.display(), size_text(&e.path), e.about));
    }
    out.push_str("\nWhat they hold:\n");
    for l in HOLDS {
        out.push_str(&format!("  {l}\n"));
    }
    out.push('\n');
    for l in NEVER {
        out.push_str(&format!("{l}\n"));
    }
    out.push_str("You can delete these files while code-sbx is closed.\n\n");

    let sec = root.join("data").join(SECURITY_LOG_FILE);
    let is_file = fs::symlink_metadata(&sec).is_ok_and(|m| m.is_file());
    match is_file.then(|| fs::read(&sec)) {
        None => out.push_str(&format!("{} does not exist yet (it is written while a session runs).\n", sec.display())),
        Some(Err(e)) => out.push_str(&format!("{} could not be read: {e}\n", sec.display())),
        Some(Ok(bytes)) => {
            let text = String::from_utf8_lossy(&bytes);
            if all {
                out.push_str(&format!("---- {} (whole file)\n", sec.display()));
                for l in text.lines() {
                    out.push_str(&format!("{}\n", crate::console_safe(l)));
                }
            } else {
                out.push_str(&format!(
                    "---- last {TAIL_LINES} lines of {} (`code-sbx log --all` prints the whole file)\n",
                    sec.display()
                ));
                for l in last_lines(&text, TAIL_LINES) {
                    out.push_str(&format!("{}\n", crate::console_safe(l)));
                }
            }
            out.push_str("----\n");
        }
    }
    out
}

/// Entry point for `code-sbx.exe log [--all]`.
pub fn run_log_command(dist_root: &Path, all: bool) -> i32 {
    print!("{}", render(dist_root, all));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_lines_keeps_the_end_and_short_files_whole() {
        let text: String = (1..=50).map(|i| format!("line {i}\n")).collect();
        let tail = last_lines(&text, TAIL_LINES);
        assert_eq!(tail.len(), 40);
        assert_eq!(tail[0], "line 11");
        assert_eq!(tail[39], "line 50");
        assert_eq!(last_lines("a\nb\n", 40), vec!["a", "b"]);
        assert!(last_lines("", 40).is_empty());
    }

    #[test]
    fn sizes_are_readable() {
        assert_eq!(format_size(0), "0 bytes");
        assert_eq!(format_size(1023), "1023 bytes");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(8 * 1024 * 1024), "8.0 MiB");
    }

    #[test]
    fn the_report_lists_every_log_and_prints_the_tail_or_all_of_security_log() {
        let dir = crate::env_host_tests::project_tmp(&format!("logcmd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _g = crate::env_host_tests::TmpGuard(dir.clone());
        let data = dir.join("data");
        fs::create_dir_all(&data).unwrap();

        // no security.log yet: still a full report, nothing created
        let r = render(&dir, false);
        assert!(r.contains("does not exist yet"), "{r}");
        assert!(!data.join(SECURITY_LOG_FILE).exists());
        for name in ["security.log", "ide-net.log", "host-changes.log", "boundary-audit.log", "mcp-shell.log"] {
            assert!(r.contains(name), "{name}: {r}");
        }
        assert!(r.contains("never hold file contents") && r.contains("delete these files"), "{r}");

        let text: String = (1..=50).map(|i| format!("entry {i:02}\n")).collect();
        fs::write(data.join(SECURITY_LOG_FILE), &text).unwrap();
        fs::write(data.join("host-changes.log"), "x".repeat(1536)).unwrap();
        let before = fs::read(data.join(SECURITY_LOG_FILE)).unwrap();
        let r = render(&dir, false);
        assert!(r.contains("entry 11") && r.contains("entry 50"), "{r}");
        assert!(!r.contains("entry 10"), "{r}");
        assert!(r.contains("1.5 KiB") && r.contains("450 bytes"), "{r}");
        let all = render(&dir, true);
        assert!(all.contains("entry 01") && all.contains("entry 50") && all.contains("whole file"), "{all}");
        // read-only: the log is unchanged
        assert_eq!(fs::read(data.join(SECURITY_LOG_FILE)).unwrap(), before);
        // box text and program names come from the sandbox: escapes and bidi overrides are not printed raw
        fs::write(data.join(SECURITY_LOG_FILE), "box text=\"\u{1b}[31mred\u{202E}txt\"\n").unwrap();
        let r = render(&dir, false);
        assert!(r.contains("box text=\"?[31mred?txt\"") && !r.contains('\u{1b}') && !r.contains('\u{202E}'), "{r}");
    }
}
