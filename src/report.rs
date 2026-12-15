//! `code-sbx report [--isolation]` (M011 Step 8, 3a): one redacted text file in `data\` that a tester reads
//! and attaches to a GitHub issue.
//!
//! Content: code-sbx version and commit, Windows build, the class of the install path (not the path), the
//! host-free self-test items (and with `--isolation` the isolation self-test), and the ends of
//! `security.log`, `ide-net.log` (+ `.1`, `.2`) and `host-changes.log`. In diagnose mode the logs of the diagnose
//! folder are added. It never reads `mcp-shell.log`, sign-in or credential files, settings files or any
//! file content other than those logs. Read-only except the report file; works with or without a running
//! session (the log writers allow shared reading).
//!
//! The whole text goes through [`redact`] (a pure function): the user name, computer name, `DOMAIN\user`
//! account, install, sandbox-home, workspace and AppContainer package paths are replaced by placeholders,
//! URLs in the logs are cut down to scheme, host and port and e-mail addresses are replaced; host names and\n//! IP addresses stay. Paths match with doubled (JSON-escaped), mixed and URL-encoded separators and as 8.3 short names.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::netutil::local_stamp;

/// Lines of each log in the report.
pub const SECURITY_TAIL: usize = 150;
pub const NET_TAIL: usize = 200;
pub const NET_OLD_TAIL: usize = 100;
pub const HOST_CHANGES_TAIL: usize = 100;
pub const DIAGNOSE_TAIL: usize = 400;
/// Only this much of the end of a log file is read (the logs are capped at 8 MiB).
const READ_MAX: u64 = 1024 * 1024;

// ------------------------------------------------------------------ redaction (pure)

/// What to hide. Every part may be empty. `paths` are `(path, placeholder)`.
#[derive(Debug, Default, Clone)]
pub struct Identity {
    pub users: Vec<String>,
    pub computers: Vec<String>,
    /// `DOMAIN\user` accounts
    pub accounts: Vec<String>,
    pub paths: Vec<(String, &'static str)>,
}

impl Identity {
    /// Adds a path (`\\?\` prefix and trailing separators dropped; tiny values like `C:` are ignored).
    pub fn add_path(&mut self, path: &str, placeholder: &'static str) {
        let p = path.strip_prefix(r"\\?\").unwrap_or(path).trim_end_matches(['\\', '/']);
        if p.chars().count() >= 3 && !self.paths.iter().any(|(q, _)| q.eq_ignore_ascii_case(p)) {
            self.paths.push((p.to_string(), placeholder));
        }
    }

    fn add_unique(list: &mut Vec<String>, v: &str) {
        let v = v.trim();
        if !v.is_empty() && !list.iter().any(|x| x.eq_ignore_ascii_case(v)) {
            list.push(v.to_string());
        }
    }

    pub fn add_user(&mut self, v: &str) {
        Self::add_unique(&mut self.users, v);
    }

    pub fn add_computer(&mut self, v: &str) {
        Self::add_unique(&mut self.computers, v);
    }

    pub fn add_account(&mut self, v: &str) {
        Self::add_unique(&mut self.accounts, v);
    }

    /// The real values of this PC and this install folder.
    pub fn collect(dist_root: &Path) -> Self {
        let mut id = Identity::default();
        let (user, domain) = current_account().unwrap_or_default();
        let env = |n: &str| std::env::var(n).unwrap_or_default();
        let un = env("USERNAME");
        for u in [user.as_str(), un.as_str()] {
            id.add_user(u);
        }
        let profile = env("USERPROFILE");
        if let Some(leaf) = profile.trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next() {
            id.add_user(leaf);
        }
        id.add_computer(&env("COMPUTERNAME"));
        for d in [domain, env("USERDOMAIN")] {
            if !d.is_empty() {
                for u in id.users.clone() {
                    id.add_account(&format!("{d}\\{u}"));
                }
            }
        }
        let root = crate::strip_verbatim_prefix(dist_root);
        let canon = fs::canonicalize(dist_root).map(|p| crate::strip_verbatim_prefix(&p)).unwrap_or_else(|_| root.clone());
        for r in [&root, &canon] {
            for (p, ph) in [
                (r.clone(), "<install>"),
                (r.join("workspace"), "<workspace>"),
                (crate::env_block::sandbox_home_dir(r), "<home>"),
            ] {
                id.add_path(&p.to_string_lossy(), ph);
                // the 8.3 short form (when the volume has one) names the same place
                if let Some(short) = short_path(&p) {
                    id.add_path(&short, ph);
                }
            }
        }
        if let Some(short) = short_path(Path::new(&profile)) {
            if let Some(leaf) = short.trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next() {
                id.add_user(leaf);
            }
        }
        let local = env("LOCALAPPDATA");
        if !local.is_empty() {
            let pkg = Path::new(&local).join("Packages").join(crate::appcontainer::APPCONTAINER_NAME);
            id.add_path(&pkg.to_string_lossy(), "<package>");
        }
        id
    }
}

/// The 8.3 short form of an existing path (`GetShortPathNameW`); `None` when it has none or equals the input.
pub fn short_path(p: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    let w: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut buf = vec![0u16; 1024];
    let n = unsafe { GetShortPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..n]);
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
    (!s.eq_ignore_ascii_case(&p.to_string_lossy())).then_some(s)
}

/// `(user name, domain)` of the process token.
fn current_account() -> Option<(String, String)> {
    use windows_sys::Win32::Security::LookupAccountSidW;
    let sid = crate::acl::current_user_sid().ok()?;
    let mut name = [0u16; 256];
    let mut dom = [0u16; 256];
    let (mut nl, mut dl) = (256u32, 256u32);
    let mut ty = 0;
    let ok = unsafe {
        LookupAccountSidW(std::ptr::null(), sid.as_psid(), name.as_mut_ptr(), &raw mut nl, dom.as_mut_ptr(), &raw mut dl, &raw mut ty)
    };
    (ok != 0).then(|| (String::from_utf16_lossy(&name[..nl as usize]), String::from_utf16_lossy(&dom[..dl as usize])))
}

struct Rule {
    needle: Vec<char>,
    with: &'static str,
    /// the match must not touch a letter or digit on either side
    word: bool,
    /// `/` and `\` match each other
    slash: bool,
}

fn chars_match(a: char, b: char) -> bool {
    a == b || a.to_lowercase().eq(b.to_lowercase())
}

fn is_sep(c: char) -> bool {
    matches!(c, '/' | '\\')
}

/// The two hex digits (upper case) of a `%XX` escape at `t[j..]`.
fn pct_code(t: &[char], j: usize) -> Option<String> {
    if t.get(j) != Some(&'%') {
        return None;
    }
    let (h, l) = (t.get(j + 1)?, t.get(j + 2)?);
    (h.is_ascii_hexdigit() && l.is_ascii_hexdigit()).then(|| format!("{h}{l}").to_ascii_uppercase())
}

/// Where a rule's needle ends when it matches at `t[i..]`. In a `slash` rule a separator in the needle matches
/// one or more of `\`, `/`, `%5C`, `%2F` (so a JSON-escaped `\\`, a mix of both slashes and an URL-encoded
/// path all match), and `:` also `%3A`.
fn match_end(t: &[char], i: usize, r: &Rule) -> Option<usize> {
    let mut j = i;
    for &c in &r.needle {
        if r.slash && is_sep(c) {
            let start = j;
            loop {
                if j < t.len() && is_sep(t[j]) {
                    j += 1;
                } else if matches!(pct_code(t, j).as_deref(), Some("5C" | "2F")) {
                    j += 3;
                } else {
                    break;
                }
            }
            if j == start {
                return None;
            }
        } else if r.slash && c == ':' && pct_code(t, j).as_deref() == Some("3A") {
            j += 3;
        } else if j < t.len() && chars_match(t[j], c) {
            j += 1;
        } else {
            return None;
        }
    }
    Some(j)
}

/// True when `t[i]` starts a word: the char before is no letter or digit, or it ends a `%XX` escape.
fn word_start(t: &[char], i: usize) -> bool {
    i == 0 || !t[i - 1].is_alphanumeric() || (i >= 3 && pct_code(t, i - 3).is_some())
}

/// Replaces every e-mail address (`local@domain.tld`) by `<email>`.
pub fn redact_emails(text: &str) -> String {
    let t: Vec<char> = text.chars().collect();
    let local_ok = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-');
    let dom_ok = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-');
    let mut out: Vec<char> = Vec::with_capacity(t.len());
    let mut i = 0;
    while i < t.len() {
        if t[i] == '@' {
            let mut ls = out.len();
            while ls > 0 && local_ok(out[ls - 1]) {
                ls -= 1;
            }
            let mut e = i + 1;
            while e < t.len() && dom_ok(t[e]) {
                e += 1;
            }
            // trailing dots belong to the sentence
            while e > i + 1 && t[e - 1] == '.' {
                e -= 1;
            }
            let dom: String = t[i + 1..e].iter().collect();
            let tld = dom.rsplit('.').next().unwrap_or("");
            if ls < out.len() && dom.contains('.') && tld.len() >= 2 && tld.chars().all(char::is_alphabetic) && !dom.starts_with(['.', '-']) {
                out.truncate(ls);
                out.extend("<email>".chars());
                i = e;
                continue;
            }
        }
        out.push(t[i]);
        i += 1;
    }
    out.into_iter().collect()
}

/// Replaces every real value in `text` by its placeholder, in one pass over the text (a placeholder is never
/// searched again). Case-insensitive; paths match with `/`, `\`, doubled or mixed separators (JSON-escaped
/// paths) and `%5C`/`%2F`; user and computer names only as whole words (`Ann` in `Anne` or `Joanne` stays).
/// E-mail addresses become `<email>`. Host names and IP addresses are NOT redacted.
pub fn redact(text: &str, id: &Identity) -> String {
    let text = &redact_emails(text);
    let mut rules: Vec<Rule> = Vec::new();
    let mut paths = id.paths.clone();
    paths.sort_by_key(|(p, _)| std::cmp::Reverse(p.chars().count()));
    for (p, ph) in &paths {
        rules.push(Rule { needle: p.chars().collect(), with: ph, word: false, slash: true });
    }
    let mut accounts = id.accounts.clone();
    accounts.sort_by_key(|a| std::cmp::Reverse(a.chars().count()));
    for a in &accounts {
        rules.push(Rule { needle: a.chars().collect(), with: "<account>", word: true, slash: true });
    }
    for (list, with) in [(&id.users, "<user>"), (&id.computers, "<pc>")] {
        let mut l = list.clone();
        l.sort_by_key(|a| std::cmp::Reverse(a.chars().count()));
        for n in &l {
            rules.push(Rule { needle: n.chars().collect(), with, word: true, slash: false });
        }
    }
    rules.retain(|r| !r.needle.is_empty());
    let t: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    'scan: while i < t.len() {
        for r in &rules {
            let Some(end) = match_end(&t, i, r) else { continue };
            if r.word && (!word_start(&t, i) || (end < t.len() && t[end].is_alphanumeric())) {
                continue;
            }
            out.push_str(r.with);
            i = end;
            continue 'scan;
        }
        out.push(t[i]);
        i += 1;
    }
    out
}
/// Cuts every `scheme://host:port/path?query` in `text` down to `scheme://host:port` (user info, path, query
/// and fragment dropped).
pub fn reduce_urls(text: &str) -> String {
    let t: Vec<char> = text.chars().collect();
    let stop = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '>' | '<' | ',' | ';');
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < t.len() {
        let is_url = t[i] == ':' && i > 0 && t[i - 1].is_ascii_alphabetic() && t.get(i + 1) == Some(&'/') && t.get(i + 2) == Some(&'/');
        if !is_url {
            out.push(t[i]);
            i += 1;
            continue;
        }
        out.push_str("://");
        i += 3;
        let start = i;
        while i < t.len() && !stop(t[i]) && !matches!(t[i], '/' | '?' | '#') {
            i += 1;
        }
        let authority: String = t[start..i].iter().collect();
        out.push_str(authority.rsplit('@').next().unwrap_or(""));
        while i < t.len() && !stop(t[i]) {
            i += 1;
        }
    }
    out
}

// ------------------------------------------------------------------ the report

/// What goes into the report besides the always-present parts.
#[derive(Debug, Default, Clone)]
pub struct ReportOptions {
    /// run the isolation self-test (starts a short sandbox session)
    pub isolation: bool,
    pub accept_host_changes: bool,
    /// diagnose mode: the folder whose logs are added
    pub diagnose_dir: Option<PathBuf>,
    /// first line(s) of the file
    pub headline: Option<String>,
}

/// The logs of a report: label, file and number of lines. `mcp-shell.log` is never in this list.
pub fn log_sources(dist_root: &Path) -> Vec<(&'static str, PathBuf, usize)> {
    let data = dist_root.join("data");
    vec![
        ("security.log", data.join(crate::watcher::SECURITY_LOG_FILE), SECURITY_TAIL),
        ("ide-net.log", data.join(crate::open::NET_LOG_FILE), NET_TAIL),
        ("ide-net.log.1", data.join(format!("{}.1", crate::open::NET_LOG_FILE)), NET_OLD_TAIL),
        ("ide-net.log.2", data.join(format!("{}.2", crate::open::NET_LOG_FILE)), NET_OLD_TAIL),
        ("host-changes.log", crate::host::host_changes_log_path(dist_root), HOST_CHANGES_TAIL),
    ]
}

/// The log files of a diagnose folder (names only; the folder is ours).
pub const DIAGNOSE_FILES: [&str; 4] = ["diagnose.log", "security.log", "ide-net.log", crate::diagnose::BROKER_LOG];

/// The last `n` lines of a log file as text (control characters made visible). Never follows a link;
/// reads at most the last 1 MiB.
pub fn tail_of(path: &Path, n: usize) -> String {
    let meta = match fs::symlink_metadata(path) {
        Err(_) => return "(not present)\n".to_string(),
        Ok(m) => m,
    };
    if !meta.is_file() {
        return "(not a plain file, skipped)\n".to_string();
    }
    let read = || -> std::io::Result<(Vec<u8>, bool)> {
        let mut f = fs::File::open(path)?;
        let len = f.metadata()?.len();
        let cut = len > READ_MAX;
        if cut {
            f.seek(SeekFrom::Start(len - READ_MAX))?;
        }
        let mut buf = Vec::new();
        (&mut f).take(READ_MAX).read_to_end(&mut buf)?;
        Ok((buf, cut))
    };
    match read() {
        Err(e) => format!("(could not be read: {e})\n"),
        Ok((bytes, cut)) => {
            let text = String::from_utf8_lossy(&bytes);
            let mut lines: Vec<&str> = text.lines().collect();
            if cut && !lines.is_empty() {
                lines.remove(0); // a partial first line
            }
            let from = lines.len().saturating_sub(n);
            let mut out = String::new();
            for l in &lines[from..] {
                out.push_str(&crate::console_safe(l));
                out.push('\n');
            }
            if out.is_empty() {
                out.push_str("(empty)\n");
            }
            out
        }
    }
}

/// The report text, before redaction.
fn raw_report(dist_root: &Path, opts: &ReportOptions) -> String {
    let mut s = String::new();
    if let Some(h) = &opts.headline {
        s.push_str(h);
        s.push_str("\n\n");
    }
    s.push_str("code-sbx report\n");
    s.push_str(&format!("Created: {}\n", local_stamp()));
    s.push_str(&format!("code-sbx version: {} (commit {})\n", crate::APP_VERSION, env!("CODE_SBX_COMMIT")));
    s.push_str(&format!("Windows build: {}\n", crate::isolation::windows_build()));
    let (remote, sid) = crate::isolation::session_kind();
    s.push_str(&format!(
        "Session type: {}, session id {}\n",
        if remote { "remote desktop (RDP)" } else { "console" },
        sid.map_or_else(|| "?".to_string(), |i| i.to_string())
    ));
    s.push_str(&format!(
        "A code-sbx session is running: {}\n",
        if crate::session::session_lock_held() { "yes" } else { "no" }
    ));
    s.push_str("\nInstall location (the class, not the path):\n");
    for l in crate::install_loc::location_class(dist_root) {
        s.push_str(&format!("  {l}\n"));
    }
    s.push_str("\nSelf-test (the items that need no session; `code-sbx self-test` runs more):\n");
    for l in crate::selftest::host_free_summary() {
        s.push_str(&format!("  {l}\n"));
    }
    // the NUL device result of the last launch (from security.log; it can be older than the tail below)
    let sec = tail_of(&dist_root.join("data").join(crate::watcher::SECURITY_LOG_FILE), 5000);
    let nul = crate::nul_fallback::last_log_line(&sec).unwrap_or_else(|| "NUL device: not checked yet (no launch logged)".to_string());
    s.push_str(&format!("\n{nul}\n"));
    if opts.isolation {
        s.push('\n');
        s.push_str(&crate::isolation::build_isolation_report(dist_root, opts.accept_host_changes).render());
    }
    for (label, path, n) in log_sources(dist_root) {
        s.push_str(&format!("\n---- {label} (last {n} lines)\n"));
        s.push_str(&tail_of(&path, n));
    }
    if let Some(dir) = &opts.diagnose_dir {
        for name in DIAGNOSE_FILES {
            s.push_str(&format!("\n---- diagnose folder: {name} (last {DIAGNOSE_TAIL} lines)\n"));
            s.push_str(&tail_of(&dir.join(name), DIAGNOSE_TAIL));
        }
    }
    s.push_str(
        "\n----\nPlaceholders: <user> your Windows user name, <pc> the computer name, <account> DOMAIN\\user,\n\
         <install> the code-sbx folder, <home> its sandbox home, <workspace> its workspace folder,\n\
         <package> the AppContainer package folder, <email> an e-mail address. URLs are cut down to scheme, host and port.\n\
         This file was made on your PC and sent nowhere. Read it before you attach it to a GitHub issue:\n\
         host names and IP addresses (for example of a company network) are NOT removed.\n\
         It never holds mcp-shell.log, sign-in tokens, settings files or file contents.\n",
    );
    s
}

/// The redacted report text.
pub fn build_report(dist_root: &Path, opts: &ReportOptions) -> String {
    let id = Identity::collect(dist_root);
    redact(&reduce_urls(&raw_report(dist_root, opts)), &id)
}

/// `20261209-202353` from `2026-12-09 20:23:53.347 +07:00`.
pub fn file_stamp(stamp: &str) -> String {
    stamp.chars().take(19).filter(|c| *c != '-' && *c != ':').map(|c| if c == ' ' { '-' } else { c }).collect()
}

/// Writes `text` (UTF-8 with BOM, CRLF) to a NEW file; an existing file or link is never overwritten.
pub fn write_new(path: &Path, text: &str) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("cannot create `{}`: {e}", path.display()))?;
    let body = format!("\u{FEFF}{}", text.replace("\r\n", "\n").replace('\n', "\r\n"));
    f.write_all(body.as_bytes()).map_err(|e| format!("cannot write `{}`: {e}", path.display()))
}

/// Starts a host program (full path) detached, with `arg`. It is not part of the sandbox.
fn spawn_host(exe: &Path, arg: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    Command::new(exe)
        .arg(arg)
        .creation_flags(DETACHED_PROCESS)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("cannot start {}: {e}", exe.display()))
}

/// `<System32>\notepad.exe` by full path.
pub fn notepad_exe() -> PathBuf {
    crate::system32_dir().join("notepad.exe")
}

pub fn open_in_notepad(file: &Path) -> Result<(), String> {
    spawn_host(&notepad_exe(), file)
}

/// Report files kept in `data\` (the newest by name).
pub const REPORT_KEEP: usize = 5;

/// `report-YYYYMMDD-HHMMSS.txt` (the name [`run_report_command`] writes).
pub fn is_report_file_name(name: &str) -> bool {
    name.strip_prefix("report-")
        .and_then(|r| r.strip_suffix(".txt"))
        .is_some_and(crate::diagnose::is_diagnose_folder_name)
}

/// Which report files to remove: all but the newest `keep` of the matching names (they sort by time). Other names never.
pub fn select_report_removals(names: &[String], keep: usize) -> Vec<String> {
    let mut ours: Vec<&String> = names.iter().filter(|n| is_report_file_name(n)).collect();
    ours.sort_by(|a, b| b.cmp(a));
    ours.into_iter().skip(keep).cloned().collect()
}

/// Removes old `data\report-*.txt` (name pattern only; a link or folder with such a name is left alone,
/// and no link is followed). Returns how many were removed.
pub fn prune_reports(data: &Path) -> usize {
    let Ok(rd) = fs::read_dir(data) else { return 0 };
    let mut names = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let plain = fs::symlink_metadata(e.path()).is_ok_and(|m| {
            m.is_file() && !m.file_type().is_symlink() && std::os::windows::fs::MetadataExt::file_attributes(&m) & 0x400 == 0
        });
        if plain {
            names.push(name);
        }
    }
    select_report_removals(&names, REPORT_KEEP).into_iter().filter(|n| fs::remove_file(data.join(n)).is_ok()).count()
}

/// Arguments of `report`: `--isolation`, `--no-open` (tests), `--accept-host-changes`.
pub fn parse_report_args(args: &[String]) -> Result<(ReportOptions, bool), String> {
    let mut o = ReportOptions::default();
    let mut no_open = false;
    for a in args {
        match a.as_str() {
            "--isolation" => o.isolation = true,
            "--accept-host-changes" => o.accept_host_changes = true,
            "--no-open" => no_open = true,
            other => return Err(format!("unknown option `{other}` for `report`")),
        }
    }
    Ok((o, no_open))
}

/// `code-sbx.exe report [--isolation] [--no-open]`: writes `data\report-<time>.txt` and opens it in Notepad.
pub fn run_report_command(dist_root: &Path, args: &[String]) -> i32 {
    let (opts, no_open) = match parse_report_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("code-sbx report: {e} (see `code-sbx help`)");
            return 2;
        }
    };
    let text = build_report(dist_root, &opts);
    let data = dist_root.join("data");
    // `data\` is made by the first launch (it gets its permissions there); the report never creates it
    if !data.is_dir() {
        println!("{text}");
        eprintln!("code-sbx report: there is no `data` folder yet (nothing has been launched), so the report was printed here instead of written to a file.");
        return 0;
    }
    let pruned = prune_reports(&data);
    if pruned > 0 {
        println!("code-sbx report: removed {pruned} old report file(s) (the newest {REPORT_KEEP} are kept)");
    }
    let file = data.join(format!("report-{}.txt", file_stamp(&local_stamp())));
    if let Err(e) = write_new(&file, &text) {
        eprintln!("code-sbx report: {e}");
        return 1;
    }
    println!("code-sbx report: written to {}", crate::strip_verbatim_prefix(&file).display());
    println!("Read it before you attach it to a GitHub issue. Nothing was sent anywhere.");
    if !no_open {
        if let Err(e) = open_in_notepad(&file) {
            eprintln!("code-sbx report: {e}; open the file yourself");
        }
    }
    0
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> Identity {
        let mut i = Identity::default();
        i.add_user("Ann");
        i.add_computer("DESK-7");
        i.add_account("DESK-7\\Ann");
        i.add_path(r"D:\Dev\code-sbx", "<install>");
        i.add_path(r"D:\Dev\code-sbx\data\sandbox-home", "<home>");
        i.add_path(r"D:\Dev\code-sbx\workspace", "<workspace>");
        i.add_path(r"C:\Users\Ann\AppData\Local\Packages\CodeSbx.Cmd", "<package>");
        i
    }

    #[test]
    fn names_are_replaced_as_whole_words_only() {
        let i = id();
        assert_eq!(redact("user Ann and ANN, ann's file", &i), "user <user> and <user>, <user>'s file");
        // inside other words: stays
        assert_eq!(redact("Anne Joanne Annex Ann2 xAnn", &i), "Anne Joanne Annex Ann2 xAnn");
        assert_eq!(redact("host desk-7 and DESK-70 and mydesk-7", &i), "host <pc> and DESK-70 and mydesk-7");
        // next to punctuation and separators it is a word
        assert_eq!(redact(r"C:\Users\Ann\x Ann_ (Ann)", &i), r"C:\Users\<user>\x <user>_ (<user>)");
    }

    #[test]
    fn the_account_wins_over_the_two_names() {
        let i = id();
        assert_eq!(redact(r"owner DESK-7\Ann, desk-7/ann and DESK-7 Ann", &i), "owner <account>, <account> and <pc> <user>");
    }

    #[test]
    fn paths_match_in_both_slash_styles_and_any_case_and_the_longest_wins() {
        let i = id();
        assert_eq!(redact(r"d:\dev\CODE-SBX\data\x.log", &i), r"<install>\data\x.log");
        assert_eq!(redact("D:/Dev/code-sbx/data/x.log", &i), "<install>/data/x.log");
        assert_eq!(redact(r"D:\DEV\code-sbx\data\Sandbox-Home\AppData", &i), r"<home>\AppData");
        assert_eq!(redact("d:/dev/code-sbx/workspace/proj", &i), "<workspace>/proj");
        assert_eq!(redact(r"\\?\D:\Dev\code-sbx\tools", &i), r"\\?\<install>\tools");
        assert_eq!(
            redact(r"c:/users/ANN/appdata/local/packages/codesbx.cmd/AC/x", &i),
            "<package>/AC/x"
        );
        // a different folder with a similar start is not the install path... its start is, so it is cut (safe side)
        assert_eq!(redact(r"E:\Dev\code-sbx\data", &i), r"E:\Dev\code-sbx\data");
        assert_eq!(redact(r"X:\proj\file.txt", &i), r"X:\proj\file.txt");
    }

    #[test]
    fn json_escaped_mixed_and_url_encoded_paths_are_replaced() {
        let i = id();
        // JSON-escaped (doubled backslashes)
        assert_eq!(redact(r#"{"p":"D:\\Dev\\code-sbx\\data\\x.log"}"#, &i), r#"{"p":"<install>\\data\\x.log"}"#);
        assert_eq!(redact(r#"D:\\Dev\\code-sbx\\data\\sandbox-home\\a"#, &i), r#"<home>\\a"#);
        // slash mixes, including a JSON-escaped forward slash
        assert_eq!(redact(r"D:\Dev/code-sbx\workspace/p", &i), "<workspace>/p");
        assert_eq!(redact(r"D:\/Dev/\code-sbx\x", &i), r"<install>\x");
        // URL-encoded separators and colon, any case
        assert_eq!(redact("file=D%3A%5CDev%5Ccode-sbx%5Cdata", &i), "file=<install>%5Cdata");
        assert_eq!(redact("D:%2fdev%2FCODE-SBX%2Fworkspace%2Fp", &i), "<workspace>%2Fp");
        assert_eq!(redact("path=C%3a%5cUsers%5cAnn%5cx", &i), "path=C%3a%5cUsers%5c<user>%5cx");
        // a near miss stays
        assert_eq!(redact(r"D:\\Dev\\code-sbxx", &i), r"<install>x");
    }

    #[test]
    fn short_names_of_identity_paths_are_replaced() {
        let mut i = id();
        i.add_path(r"D:\Dev\CODE-S~1", "<install>");
        i.add_path(r"D:\Dev\CODE-S~1\data\SANDBO~1", "<home>");
        i.add_user("ANN~1");
        assert_eq!(redact(r"d:\dev\code-s~1\data\sandbo~1\x", &i), r"<home>\x");
        assert_eq!(redact(r"D:\\Dev\\CODE-S~1\\tools", &i), r"<install>\\tools");
        assert_eq!(redact(r"C:\Users\ANN~1\f", &i), r"C:\Users\<user>\f");
    }

    #[test]
    fn short_path_of_a_real_folder_is_a_plain_path_or_none() {
        let s32 = crate::system32_dir();
        if let Some(s) = short_path(&s32) {
            assert!(!s.starts_with(r"\\?\") && s.len() >= 3);
        }
        assert_eq!(short_path(Path::new(r"Z:\definitely\not\there")), None);
    }

    #[test]
    fn email_addresses_become_a_placeholder() {
        let i = id();
        assert_eq!(redact("mail jo.doe+x@Example.co.uk, next", &i), "mail <email>, next");
        assert_eq!(redact("(a_b-c@host.org). end", &i), "(<email>). end");
        assert_eq!(redact("ann@desk-7.corp", &i), "<email>");
        // not addresses
        assert_eq!(redact("@scope/pkg and node@24.22.3 and x@localhost and @ alone", &i), "@scope/pkg and node@24.22.3 and x@localhost and @ alone");
        // host names and IP addresses stay
        assert_eq!(redact("proxy 10.1.2.3:8080 build-srv.corp.example", &i), "proxy 10.1.2.3:8080 build-srv.corp.example");
    }

    #[test]
    fn a_placeholder_is_never_searched_again() {
        let mut i = Identity::default();
        i.add_user("user");
        i.add_computer("pc");
        assert_eq!(redact("user and pc", &i), "<user> and <pc>");
    }

    #[test]
    fn empty_and_tiny_inputs_replace_nothing() {
        let mut i = Identity::default();
        i.add_user("  ");
        i.add_path("C:", "<install>");
        i.add_path("", "<home>");
        assert!(i.users.is_empty() && i.paths.is_empty());
        assert_eq!(redact("C:\\x plain", &i), "C:\\x plain");
        assert_eq!(redact("", &id()), "");
        assert_eq!(redact("ünï Ann ✓", &id()), "ünï <user> ✓");
    }

    #[test]
    fn urls_keep_scheme_host_and_port_only() {
        assert_eq!(
            reduce_urls("bridge 0: allow GET http://127.0.0.1:47613/a/b?tkn=SECRET upgrade=false"),
            "bridge 0: allow GET http://127.0.0.1:47613 upgrade=false"
        );
        assert_eq!(reduce_urls("link https://user:pw@Example.com/p?q=1#f done"), "link https://Example.com done");
        assert_eq!(reduce_urls("(https://open-vsx.org/api/x)"), "(https://open-vsx.org)");
        assert_eq!(reduce_urls("no url: here, a:b and c://d"), "no url: here, a:b and c://d");
        assert_eq!(reduce_urls("wss://h.example:8443?x=1"), "wss://h.example:8443");
    }

    #[test]
    fn old_report_files_are_selected_by_name_pattern_only() {
        let names: Vec<String> = [
            "report-20261201-100000.txt",
            "report-20261202-100000.txt",
            "report-20261203-100000.txt",
            "report-20261204-100000.txt",
            "report-20261205-100000.txt",
            "report-20261206-100000.txt",
            "report-20261207-100000.txt",
            "report-final.txt",
            "report-20261201-100000.txt.bak",
            "security.log",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(select_report_removals(&names, 5), ["report-20261202-100000.txt", "report-20261201-100000.txt"]);
        assert!(select_report_removals(&names[..3], 5).is_empty());
    }

    #[test]
    fn prune_reports_never_follows_links_or_touches_other_names() {
        let dir = crate::env_host_tests::project_tmp(&format!("reportprune-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _g = crate::env_host_tests::TmpGuard(dir.clone());
        fs::create_dir_all(&dir).unwrap();
        for d in 1..=8 {
            fs::write(dir.join(format!("report-2026120{d}-100000.txt")), "x").unwrap();
        }
        fs::write(dir.join("security.log"), "x").unwrap();
        fs::write(dir.join("report-notes.txt"), "x").unwrap();
        // a folder with a matching name is skipped
        fs::create_dir(dir.join("report-20261100-100000.txt")).unwrap();
        assert_eq!(prune_reports(&dir), 3);
        assert!(dir.join("security.log").exists() && dir.join("report-notes.txt").exists());
        assert!(dir.join("report-20261100-100000.txt").is_dir());
        assert!(!dir.join("report-20261201-100000.txt").exists() && dir.join("report-20261208-100000.txt").exists());
        assert_eq!(prune_reports(&dir.join("missing")), 0);
    }

    #[test]
    fn the_file_stamp_is_a_file_name() {
        assert_eq!(file_stamp("2026-12-09 20:23:53.347 +07:00"), "20261209-202353");
    }

    #[test]
    fn mcp_shell_log_is_never_a_source() {
        let src = log_sources(Path::new(r"D:\x"));
        let names: Vec<&str> = src.iter().map(|s| s.0).collect();
        assert_eq!(names, ["security.log", "ide-net.log", "ide-net.log.1", "ide-net.log.2", "host-changes.log"]);
        for (_, p, _) in &src {
            let s = p.to_string_lossy().to_lowercase();
            assert!(!s.contains("mcp-shell") && !s.contains("sandbox-home") && !s.contains("token"), "{s}");
        }
        assert!(!DIAGNOSE_FILES.iter().any(|f| f.contains("mcp")));
    }

    #[test]
    fn tails_are_bounded_link_safe_and_made_visible() {
        let dir = crate::env_host_tests::project_tmp(&format!("report-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _g = crate::env_host_tests::TmpGuard(dir.clone());
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(tail_of(&dir.join("nope.log"), 5), "(not present)\n");
        assert!(tail_of(&dir, 5).contains("not a plain file"));
        let f = dir.join("a.log");
        fs::write(&f, (1..=10).map(|i| format!("line {i}\n")).collect::<String>()).unwrap();
        assert_eq!(tail_of(&f, 3), "line 8\nline 9\nline 10\n");
        fs::write(&f, "x\u{1b}[31m\u{202E}y\n").unwrap();
        assert_eq!(tail_of(&f, 3), "x?[31m?y\n");
        fs::write(&f, "").unwrap();
        assert_eq!(tail_of(&f, 3), "(empty)\n");
        // only the end of a big file is read; the cut first line is dropped
        let big: String = (0..200_000).map(|i| format!("entry {i:06}\n")).collect();
        fs::write(&f, &big).unwrap();
        let t = tail_of(&f, 2);
        assert_eq!(t, "entry 199998\nentry 199999\n");
    }

    #[test]
    fn the_report_file_is_new_only_and_redaction_covers_the_whole_text() {
        let dir = crate::env_host_tests::project_tmp(&format!("report-w-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _g = crate::env_host_tests::TmpGuard(dir.clone());
        fs::create_dir_all(dir.join("data")).unwrap();
        fs::write(dir.join("data").join("ide-net.log"), "bridge 0: allow GET http://127.0.0.1:1/p?tkn=ZZZ\n").unwrap();
        fs::write(dir.join("data").join("security.log"), format!("box text=\"{}\\x\"\n", dir.display())).unwrap();
        let text = build_report(&dir, &ReportOptions { headline: Some("HEAD".into()), ..Default::default() });
        assert!(text.starts_with("HEAD\n\ncode-sbx report\n"), "{text}");
        assert!(text.contains("http://127.0.0.1:1\n") && !text.contains("ZZZ"), "{text}");
        assert!(text.contains("<install>") && !text.to_lowercase().contains(&dir.to_string_lossy().to_lowercase()), "{text}");
        assert!(text.contains("---- host-changes.log") && !text.contains("---- mcp-shell"), "{text}");
        let out = dir.join("data").join("report-test.txt");
        write_new(&out, &text).unwrap();
        assert!(write_new(&out, "again").is_err(), "an existing file is never overwritten");
        let bytes = fs::read(&out).unwrap();
        assert!(bytes.starts_with(&[0xEF, 0xBB, 0xBF]) && bytes.windows(2).any(|w| w == b"\r\n"));
    }

    #[test]
    fn report_arguments() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let (o, n) = parse_report_args(&s(&["--isolation", "--no-open"])).unwrap();
        assert!(o.isolation && n);
        let (o, n) = parse_report_args(&[]).unwrap();
        assert!(!o.isolation && !n);
        assert!(parse_report_args(&s(&["--all"])).is_err());
    }

    #[test]
    fn notepad_is_started_by_full_path() {
        assert!(notepad_exe().is_absolute() && notepad_exe().ends_with("notepad.exe"));
    }
}
