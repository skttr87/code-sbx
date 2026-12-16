//! `code-sbx.exe update` (M017 Step 1): update code-sbx to the latest GitHub release when the user runs it.
//! Nothing here runs by itself. The network and the prompt sit behind [`UpdateEnv`] so the tests feed a
//! fake release from a local folder; no test contacts GitHub.
//!
//! Order: session lock, release info, version compare, one question, download of SHA256SUMS and the zip into
//! `.cache\update\<version>\`, SHA-256 check, entry-name check, extraction into a staging folder, check of the
//! staged file list, replacement of exactly the files the zip contains (old files are moved aside and moved
//! back on any failure), then the new exe's `setup`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::download::{download_file, extract_verified, sha256_file, verify_sha256};
use crate::minijson::Json;
use crate::session::{ALREADY_RUNNING, SessionLock};

pub const LATEST_URL: &str = "https://api.github.com/repos/skttr87/code-sbx/releases/latest";
const DOWNLOAD_PREFIX: &str = "https://github.com/skttr87/code-sbx/releases/download/";
const USER_AGENT: &str = "code-sbx-updater";
/// The running exe is renamed to this name while it is replaced; the next start deletes it.
pub const OLD_EXE: &str = "code-sbx.old.exe";
const ZIP_ROOT: &str = "code-sbx";
const MAX_JSON_BYTES: u64 = 1024 * 1024;
const NOTES_LINES: usize = 10;
const NOTES_WIDTH: usize = 100;

/// First path components a release zip may never carry (compared case-insensitive): the user's own data and the
/// updater's own leftover name.
pub const RESERVED: [&str; 6] = ["data", "workspace", "tools", ".cache", "sandbox.local.toml", OLD_EXE];
/// The zip must hold at least these files.
const REQUIRED: [&str; 2] = ["code-sbx.exe", "setup.bat"];

/// What scripts\package.py puts in the release zip today (test fixture; the updater does not gate on this list,
/// so a later release may carry more files).
#[cfg(test)]
pub const RELEASE_FILES: [&str; 13] = [
    "code-sbx.exe",
    "setup.bat",
    "diagnose.bat",
    "updater.bat",
    "sandbox.toml",
    "README.md",
    "SECURITY.md",
    "LICENSE",
    "NOTICE",
    "THIRD_PARTY_NOTICES.txt",
    "branding/brand.toml",
    "branding/icon.ico",
    "branding/icon.svg",
];

/// What the update needs from the outside world.
pub trait UpdateEnv {
    /// Download `url` into the file `dest` (`name` is for the progress line).
    fn fetch(&self, url: &str, dest: &Path, name: &str) -> Result<(), String>;
    /// Ask the user; true only for an explicit yes.
    fn confirm(&self, question: &str) -> bool;
    /// Run `setup` of the new code-sbx.exe in `dist_root` and show its result.
    fn run_setup(&self, dist_root: &Path) -> Result<(), String>;
}

pub struct UpdateOptions<'a> {
    pub current_version: &'a str,
    /// Test hook: fail with an injected error after this many files were replaced (None in the product).
    pub fail_after_files: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    UpToDate,
    Declined,
    Updated { setup_ok: bool },
}

struct Release {
    version: (u64, u64, u64),
    version_text: String,
    notes: String,
    zip_name: String,
    zip_url: String,
    zip_size: Option<u64>,
    sums_url: String,
}

/// `0.1.5` or `v0.1.5` as numbers; anything else (pre-release suffix, 4 parts, empty parts) is refused.
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.strip_prefix('v').unwrap_or(s);
    let mut it = s.split('.');
    let mut num = || {
        let p = it.next()?;
        (!p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit())).then(|| p.parse::<u64>().ok()).flatten()
    };
    let v = (num()?, num()?, num()?);
    it.next().is_none().then_some(v)
}

fn parse_release(text: &str) -> Result<Release, String> {
    let j = Json::parse(text).map_err(|e| format!("the release information from GitHub is not valid: {e}"))?;
    if !j.is_object() {
        return Err("the release information from GitHub is not valid".to_string());
    }
    let flag = |k: &str| matches!(j.get(k), Some(Json::Bool(true)));
    if flag("draft") || flag("prerelease") {
        return Err("the latest release is a draft or pre-release; not installing it".to_string());
    }
    let tag = j.get("tag_name").and_then(Json::as_str).ok_or("the release has no tag_name")?;
    let version = parse_version(tag).ok_or_else(|| format!("the release tag `{}` is not a plain version", crate::console_safe(tag)))?;
    let version_text = tag.strip_prefix('v').unwrap_or(tag).to_string();
    let zip_name = format!("code-sbx-v{version_text}-win64.zip");
    let assets = j.get("assets").and_then(Json::as_array).ok_or("the release has no assets")?;
    let find = |name: &str| -> Result<(String, Option<u64>), String> {
        let a = assets
            .iter()
            .find(|a| a.get("name").and_then(Json::as_str) == Some(name))
            .ok_or_else(|| format!("the release has no asset `{name}`"))?;
        let url = a.get("browser_download_url").and_then(Json::as_str).unwrap_or_default();
        if !url.starts_with(DOWNLOAD_PREFIX) || url.bytes().any(|b| b <= b' ' || b == b'"') {
            return Err(format!("the download address of `{name}` is not a code-sbx release address"));
        }
        let size = a.get("size").and_then(Json::as_i64).and_then(|n| u64::try_from(n).ok());
        Ok((url.to_string(), size))
    };
    let (zip_url, zip_size) = find(&zip_name)?;
    let (sums_url, _) = find("SHA256SUMS")?;
    let notes = j.get("body").and_then(Json::as_str).unwrap_or_default().to_string();
    Ok(Release { version, version_text, notes, zip_name, zip_url, zip_size, sums_url })
}

/// The hash listed for `zip_name` in a `SHA256SUMS` text (`<hash>  <name>` lines).
fn sums_hash(sums: &str, zip_name: &str) -> Result<String, String> {
    for line in sums.lines() {
        let mut it = line.split_whitespace();
        let (Some(hash), Some(name)) = (it.next(), it.next()) else { continue };
        if name.strip_prefix('*').unwrap_or(name) == zip_name {
            if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(hash.to_ascii_lowercase());
            }
            return Err("SHA256SUMS has a malformed hash for the zip".to_string());
        }
    }
    Err(format!("SHA256SUMS does not list `{zip_name}`"))
}

/// Check one zip entry name: only `code-sbx/<relative path>` (or the folder itself); no absolute path, drive
/// letter, `..`, `.`, stream, odd character or reserved first component. Returns the path below `code-sbx/`
/// (empty for the root folder).
pub fn check_entry_name(raw: &str) -> Result<String, String> {
    let bad = |why: &str| Err(format!("the zip has an unsafe entry `{}`: {why}", crate::console_safe(raw)));
    let name = raw.replace('\\', "/");
    if name.starts_with('/') {
        return bad("absolute path");
    }
    if name.contains(':') {
        return bad("drive letter or stream");
    }
    if name.chars().any(|c| c.is_control() || matches!(c, '*' | '?' | '<' | '>' | '|' | '"')) {
        return bad("character not allowed");
    }
    let trimmed = name.strip_suffix('/').unwrap_or(&name);
    let mut parts = trimmed.split('/');
    if parts.next() != Some(ZIP_ROOT) {
        return bad("not inside code-sbx/");
    }
    let rest: Vec<&str> = parts.collect();
    if rest.iter().any(|p| p.is_empty() || *p == "." || *p == ".." || p.ends_with('.') || p.ends_with(' ')) {
        return bad("path part not allowed");
    }
    let first = rest.first().map(|p| p.to_ascii_lowercase());
    if first.is_some_and(|f| RESERVED.contains(&f.as_str())) {
        return bad("reserved name");
    }
    Ok(rest.join("/"))
}

/// Names of all entries of a zip (`tar -tf`; bsdtar reads zip).
fn list_zip(zip: &Path) -> Result<Vec<String>, String> {
    let tar = crate::system32_dir().join("tar.exe");
    let out = std::process::Command::new(&tar)
        .arg("-tf")
        .arg(zip)
        .output()
        .map_err(|e| format!("failed to execute `{}`: {e}", tar.display()))?;
    if !out.status.success() {
        return Err(format!("the zip could not be read: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).lines().map(|l| l.trim_end_matches('\r').to_string()).filter(|l| !l.is_empty()).collect())
}

/// Every entry name must pass [`check_entry_name`].
fn check_zip_names(names: &[String]) -> Result<(), String> {
    names.iter().try_for_each(|raw| check_entry_name(raw).map(drop))
}

/// All files below `root` as `a/b` paths. Links, junctions and anything that is not a plain file or folder fail.
fn list_staged(root: &Path) -> Result<Vec<String>, String> {
    use std::os::windows::fs::MetadataExt;
    const REPARSE: u32 = 0x400;
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), String> {
        for e in fs::read_dir(dir).map_err(|e| format!("read_dir(`{}`) failed: {e}", dir.display()))? {
            let e = e.map_err(|e| format!("read_dir failed: {e}"))?;
            let p = e.path();
            let md = fs::symlink_metadata(&p).map_err(|e| format!("stat(`{}`) failed: {e}", p.display()))?;
            let rel = p.strip_prefix(base).map_err(|e| e.to_string())?.to_string_lossy().replace('\\', "/");
            if md.file_attributes() & REPARSE != 0 || md.file_type().is_symlink() {
                return Err(format!("the zip contains a link `{rel}`"));
            }
            if md.is_dir() {
                walk(base, &p, out)?;
            } else if md.is_file() {
                out.push(rel);
            } else {
                return Err(format!("the zip contains an unsupported item `{rel}`"));
            }
        }
        Ok(())
    }
    let mut v = Vec::new();
    walk(root, root, &mut v)?;
    v.sort();
    Ok(v)
}

fn check_staged_set(files: &[String]) -> Result<(), String> {
    for r in REQUIRED {
        if !files.iter().any(|f| f == r) {
            return Err(format!("the zip lacks the file `{r}`"));
        }
    }
    // the same name rules again on what was really extracted
    files.iter().try_for_each(|f| check_entry_name(&format!("{ZIP_ROOT}/{f}")).map(drop))
}

/// Move the old files aside and the new ones in; any failure puts everything back. The old exe becomes
/// `code-sbx.old.exe` (kept until the next start), the other old files go to `backup`. Old files that the zip
/// does not carry are left alone.
fn install_files(dist: &Path, staged_root: &Path, files: &[String], backup: &Path, fail_after: Option<usize>) -> Result<(), String> {
    let old_exe = dist.join(OLD_EXE);
    if old_exe.exists() {
        fs::remove_file(&old_exe).map_err(|e| format!("could not remove the earlier `{OLD_EXE}`: {e}"))?;
    }
    for rel in files {
        if dist.join(rel).is_dir() {
            return Err(format!("`{rel}` is a folder in the install folder; nothing was changed"));
        }
    }
    // (target, moved-aside old file)
    let mut done: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let mut made_dirs: Vec<PathBuf> = Vec::new();
    let step = |done: &mut Vec<(PathBuf, Option<PathBuf>)>, made: &mut Vec<PathBuf>, rel: &str| -> Result<(), String> {
        let target = dist.join(rel);
        if let Some(parent) = target.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent).map_err(|e| format!("create_dir_all(`{}`) failed: {e}", parent.display()))?;
                made.push(parent.to_path_buf());
            }
        }
        let mut old = None;
        if target.exists() {
            let aside = if rel == "code-sbx.exe" { old_exe.clone() } else { backup.join(rel) };
            if let Some(p) = aside.parent() {
                fs::create_dir_all(p).map_err(|e| format!("create_dir_all(`{}`) failed: {e}", p.display()))?;
            }
            fs::rename(&target, &aside).map_err(|e| format!("could not move the old `{rel}` aside: {e}"))?;
            old = Some(aside);
        }
        done.push((target.clone(), old));
        fs::rename(staged_root.join(rel), &target).map_err(|e| format!("could not put the new `{rel}` in place: {e}"))?;
        if fail_after == Some(done.len()) {
            return Err("injected failure (test)".to_string());
        }
        Ok(())
    };
    // everything except the exe first, the exe last
    let order = files.iter().filter(|r| *r != "code-sbx.exe").chain(files.iter().filter(|r| *r == "code-sbx.exe"));
    let mut failure = None;
    for rel in order {
        if let Err(e) = step(&mut done, &mut made_dirs, rel) {
            failure = Some(e);
            break;
        }
    }
    let Some(e) = failure else { return Ok(()) };
    let mut problems = Vec::new();
    for (target, old) in done.iter().rev() {
        if target.exists() {
            if let Err(e2) = fs::remove_file(target) {
                problems.push(format!("`{}`: {e2}", target.display()));
                continue;
            }
        }
        if let Some(o) = old {
            if let Err(e2) = fs::rename(o, target) {
                problems.push(format!("`{}`: {e2}", o.display()));
            }
        }
    }
    for d in made_dirs.iter().rev() {
        let _ = fs::remove_dir(d);
    }
    if problems.is_empty() {
        Err(format!("{e}. The old version is back in place."))
    } else {
        Err(format!(
            "{e}. Putting the old files back failed for: {}. The old files are in `{}` and `{OLD_EXE}`; run setup.bat after copying them back or unpack the previous release zip.",
            problems.join("; "),
            backup.display()
        ))
    }
}

fn notes_text(notes: &str) -> String {
    let safe = crate::console_safe(notes);
    let mut out = String::new();
    for line in safe.lines().map(str::trim_end).filter(|l| !l.is_empty()).take(NOTES_LINES) {
        let cut: String = line.chars().take(NOTES_WIDTH).collect();
        out.push_str(&format!("  {cut}\n"));
    }
    out
}

/// Removes the helper folder of this run when it is empty again (best effort).
struct Tidy(PathBuf);
impl Drop for Tidy {
    fn drop(&mut self) {
        let upd = self.0.join(".cache").join("update");
        let _ = fs::remove_file(upd.join("latest.json"));
        let _ = fs::remove_dir(&upd);
        let _ = fs::remove_dir(self.0.join(".cache"));
    }
}

fn read_json_file(p: &Path) -> Result<String, String> {
    let len = fs::metadata(p).map_err(|e| format!("stat(`{}`) failed: {e}", p.display()))?.len();
    if len > MAX_JSON_BYTES {
        return Err("the release information from GitHub is too large".to_string());
    }
    fs::read_to_string(p).map_err(|e| format!("read(`{}`) failed: {e}", p.display()))
}

pub fn run_update(dist_root: &Path, env: &dyn UpdateEnv, opts: &UpdateOptions) -> Result<Outcome, String> {
    let lock = SessionLock::acquire().map_err(|e| {
        if e == ALREADY_RUNNING {
            "code-sbx is running: close the code-sbx window first, then run the update again. Nothing was changed.".to_string()
        } else {
            e
        }
    })?;
    let current = parse_version(opts.current_version).ok_or("this code-sbx has no plain version number")?;
    let _tidy = Tidy(dist_root.to_path_buf());
    let upd = dist_root.join(".cache").join("update");
    fs::create_dir_all(&upd).map_err(|e| format!("create_dir_all(`{}`) failed: {e}", upd.display()))?;

    println!("Checking the latest code-sbx release on GitHub ...");
    let json_path = upd.join("latest.json");
    let _ = fs::remove_file(&json_path);
    env.fetch(LATEST_URL, &json_path, "release information")?;
    let release = parse_release(&read_json_file(&json_path)?)?;
    let _ = fs::remove_file(&json_path);

    if release.version <= current {
        println!("code-sbx is up to date (v{}).", opts.current_version);
        return Ok(Outcome::UpToDate);
    }

    let size = release.zip_size.map_or(String::new(), |s| format!(", download about {:.1} MiB", s as f64 / 1_048_576.0));
    println!("code-sbx v{} is installed. The latest release is v{}{size}.", opts.current_version, release.version_text);
    let notes = notes_text(&release.notes);
    if !notes.is_empty() {
        println!("Release notes (first lines):\n{notes}");
    }
    println!("Only the code-sbx program files are replaced. data, workspace, tools and sandbox.local.toml stay as they are.");
    if !env.confirm("Update code-sbx now? [y/N] ") {
        println!("Nothing was changed.");
        return Ok(Outcome::Declined);
    }

    let ver_dir = upd.join(&release.version_text);
    let result = download_and_install(dist_root, env, opts, &release, &ver_dir);
    if let Err(e) = result {
        // old files that could not be put back stay in `backup`; otherwise nothing of this run is kept
        if list_staged(&ver_dir.join("backup")).map_or(true, |f| f.is_empty()) {
            let _ = fs::remove_dir_all(&ver_dir);
        } else {
            let _ = fs::remove_dir_all(ver_dir.join("stage"));
        }
        return Err(e);
    }
    drop(lock); // setup takes the session lock itself
    let _ = fs::remove_dir_all(ver_dir.join("stage"));
    let _ = fs::remove_dir_all(ver_dir.join("backup"));
    println!("code-sbx v{} is installed. Running its setup ...", release.version_text);
    match env.run_setup(dist_root) {
        Ok(()) => {
            println!("Update finished. code-sbx v{} is ready. The old program file stays as {OLD_EXE} until the next start.", release.version_text);
            Ok(Outcome::Updated { setup_ok: true })
        }
        Err(e) => {
            eprintln!("setup did not finish: {e}");
            println!("code-sbx v{} is installed, but setup did not finish. Run setup.bat again.", release.version_text);
            Ok(Outcome::Updated { setup_ok: false })
        }
    }
}

fn download_and_install(dist: &Path, env: &dyn UpdateEnv, opts: &UpdateOptions, r: &Release, ver_dir: &Path) -> Result<(), String> {
    if ver_dir.exists() {
        fs::remove_dir_all(ver_dir).map_err(|e| format!("clean(`{}`) failed: {e}", ver_dir.display()))?;
    }
    fs::create_dir_all(ver_dir).map_err(|e| format!("create_dir_all(`{}`) failed: {e}", ver_dir.display()))?;
    let sums_path = ver_dir.join("SHA256SUMS");
    let zip_path = ver_dir.join(&r.zip_name);
    env.fetch(&r.sums_url, &sums_path, "SHA256SUMS")?;
    let want = sums_hash(&read_json_file(&sums_path)?, &r.zip_name)?;
    env.fetch(&r.zip_url, &zip_path, &r.zip_name)?;
    verify_sha256(&zip_path, &want).map_err(|_| {
        let got = sha256_file(&zip_path).unwrap_or_default();
        format!("the downloaded zip does not match SHA256SUMS (expected {want}, got {got}). Nothing was changed.")
    })?;
    check_zip_names(&list_zip(&zip_path)?)?;
    let stage = ver_dir.join("stage");
    extract_verified(&zip_path, &want, &stage)?;
    let root = stage.join(ZIP_ROOT);
    if !root.is_dir() {
        return Err("the zip has no code-sbx folder".to_string());
    }
    let staged = list_staged(&stage)?;
    let inside: Vec<String> = staged.iter().filter_map(|f| f.strip_prefix("code-sbx/").map(str::to_string)).collect();
    if inside.len() != staged.len() {
        return Err("the zip has files outside code-sbx/".to_string());
    }
    check_staged_set(&inside)?;
    println!("Download checked (SHA-256 ok). Replacing the program files ...");
    install_files(dist, &root, &inside, &ver_dir.join("backup"), opts.fail_after_files)
}

/// Delete `code-sbx.old.exe` left by an update (early in every start; errors ignored: it can still be the
/// running image of the update that just replaced it).
pub fn remove_old_exe(dist_root: &Path) {
    let p = dist_root.join(OLD_EXE);
    if p.exists() {
        let _ = fs::remove_file(p);
    }
}

pub struct RealEnv;

impl UpdateEnv for RealEnv {
    fn fetch(&self, url: &str, dest: &Path, name: &str) -> Result<(), String> {
        download_file(url, dest, name, USER_AGENT)
    }

    fn confirm(&self, question: &str) -> bool {
        use std::io::{BufRead, Write};
        print!("{question}");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line).is_err() {
            return false;
        }
        matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    }

    fn run_setup(&self, dist_root: &Path) -> Result<(), String> {
        let exe = dist_root.join("code-sbx.exe");
        let st = std::process::Command::new(&exe)
            .arg("setup")
            .current_dir(dist_root)
            .status()
            .map_err(|e| format!("could not start `{}`: {e}", exe.display()))?;
        if st.success() { Ok(()) } else { Err(format!("setup exited with code {}", st.code().map_or("?".to_string(), |c| c.to_string()))) }
    }
}

/// `code-sbx.exe update`: the exit code (0 up to date, declined or updated; 1 on any failure).
pub fn run_update_command(dist_root: &Path) -> i32 {
    let is_installed = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case("code-sbx.exe")))
        .unwrap_or(false);
    if !is_installed {
        eprintln!("update failed: run the update with the code-sbx.exe in the install folder (updater.bat does this).");
        return 1;
    }
    let opts = UpdateOptions { current_version: crate::APP_VERSION, fail_after_files: None };
    match run_update(dist_root, &RealEnv, &opts) {
        Ok(Outcome::Updated { setup_ok: false }) => 1,
        Ok(_) => 0,
        Err(e) => {
            eprintln!("update failed: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    fn crc32(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            }
        }
        !c
    }

    /// A zip with stored (uncompressed) entries, names written as given.
    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let off = out.len() as u32;
            let crc = crc32(data);
            let n = name.as_bytes();
            let mut common = Vec::new();
            common.extend_from_slice(&20u16.to_le_bytes());
            common.extend_from_slice(&0u16.to_le_bytes()); // flags
            common.extend_from_slice(&0u16.to_le_bytes()); // stored
            common.extend_from_slice(&0u16.to_le_bytes()); // time
            common.extend_from_slice(&0x21u16.to_le_bytes()); // date
            common.extend_from_slice(&crc.to_le_bytes());
            common.extend_from_slice(&(data.len() as u32).to_le_bytes());
            common.extend_from_slice(&(data.len() as u32).to_le_bytes());
            common.extend_from_slice(&(n.len() as u16).to_le_bytes());
            common.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&common);
            out.extend_from_slice(n);
            out.extend_from_slice(data);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&common);
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(n);
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn release_entries(exe: &[u8], tag: &str) -> Vec<(String, Vec<u8>)> {
        RELEASE_FILES
            .iter()
            .map(|f| {
                let data = if *f == "code-sbx.exe" { exe.to_vec() } else { format!("NEW {f} {tag}").into_bytes() };
                (format!("code-sbx/{f}"), data)
            })
            .collect()
    }

    fn sha_of(bytes: &[u8], tmp: &Path) -> String {
        fs::create_dir_all(tmp).unwrap();
        let p = tmp.join(format!("hash-{}.bin", crc32(bytes)));
        fs::write(&p, bytes).unwrap();
        let h = sha256_file(&p).unwrap();
        let _ = fs::remove_file(&p);
        h
    }

    struct Fake {
        latest: String,
        files: BTreeMap<String, Vec<u8>>,
        answer: bool,
        setup_ok: bool,
        fetched: RefCell<Vec<String>>,
        questions: RefCell<Vec<String>>,
        setup_calls: Cell<u32>,
    }

    impl UpdateEnv for Fake {
        fn fetch(&self, url: &str, dest: &Path, _name: &str) -> Result<(), String> {
            self.fetched.borrow_mut().push(url.to_string());
            if url == LATEST_URL {
                return fs::write(dest, &self.latest).map_err(|e| e.to_string());
            }
            let leaf = url.rsplit('/').next().unwrap();
            let data = self.files.get(leaf).ok_or_else(|| format!("fake: no file {leaf}"))?;
            fs::write(dest, data).map_err(|e| e.to_string())
        }
        fn confirm(&self, q: &str) -> bool {
            self.questions.borrow_mut().push(q.to_string());
            self.answer
        }
        fn run_setup(&self, _dist: &Path) -> Result<(), String> {
            self.setup_calls.set(self.setup_calls.get() + 1);
            if self.setup_ok { Ok(()) } else { Err("fake setup failure".to_string()) }
        }
    }

    fn fake_release(tag: &str, zip: Vec<u8>, sums_hash_override: Option<String>, tmp: &Path) -> Fake {
        let name = format!("code-sbx-v{tag}-win64.zip");
        let hash = sums_hash_override.unwrap_or_else(|| sha_of(&zip, tmp));
        let base = format!("{DOWNLOAD_PREFIX}v{tag}");
        let latest = format!(
            "{{\"tag_name\":\"v{tag}\",\"draft\":false,\"prerelease\":false,\"body\":\"First note\\nSecond note\",\"assets\":[\
             {{\"name\":\"{name}\",\"size\":{},\"browser_download_url\":\"{base}/{name}\"}},\
             {{\"name\":\"SHA256SUMS\",\"size\":90,\"browser_download_url\":\"{base}/SHA256SUMS\"}}]}}",
            zip.len()
        );
        let mut files = BTreeMap::new();
        files.insert("SHA256SUMS".to_string(), format!("{hash}  {name}\n").into_bytes());
        files.insert(name, zip);
        Fake {
            latest,
            files,
            answer: true,
            setup_ok: true,
            fetched: RefCell::new(Vec::new()),
            questions: RefCell::new(Vec::new()),
            setup_calls: Cell::new(0),
        }
    }

    fn good_zip(tag: &str) -> Vec<u8> {
        let ents = release_entries(format!("NEW EXE {tag}").as_bytes(), tag);
        let refs: Vec<(&str, &[u8])> = ents.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect();
        make_zip(&refs)
    }

    /// A test dist with old release files and the user's own folders.
    fn make_dist(tag: &str) -> (PathBuf, crate::env_host_tests::TmpGuard) {
        let d = crate::env_host_tests::project_tmp(&format!("m017-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let guard = crate::env_host_tests::TmpGuard(d.clone());
        for f in RELEASE_FILES {
            if f == "updater.bat" {
                continue; // a v0.1.x install has no updater.bat yet
            }
            let p = d.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, if f == "code-sbx.exe" { "OLD EXE".to_string() } else { format!("OLD {f}") }).unwrap();
        }
        for (f, c) in [
            ("data/keep/state.txt", "data"),
            ("workspace/proj/a.txt", "work"),
            ("tools/node/node.exe", "node"),
            ("sandbox.local.toml", "local"),
            (".cache/keep.bin", "cache"),
        ] {
            let p = d.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, c).unwrap();
        }
        (d, guard)
    }

    fn snapshot(dist: &Path, skip_cache_update: bool) -> BTreeMap<String, Vec<u8>> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                if p.is_dir() {
                    out.insert(format!("{rel}/"), Vec::new());
                    walk(base, &p, out);
                } else {
                    out.insert(rel, fs::read(&p).unwrap());
                }
            }
        }
        let mut m = BTreeMap::new();
        walk(dist, dist, &mut m);
        if skip_cache_update {
            m.retain(|k, _| !k.starts_with(".cache/update"));
        }
        m
    }

    fn opts(v: &str) -> UpdateOptions<'_> {
        UpdateOptions { current_version: v, fail_after_files: None }
    }

    #[test]
    fn versions_compare_like_semver_and_odd_tags_are_refused() {
        assert_eq!(parse_version("v0.1.5"), Some((0, 1, 5)));
        assert_eq!(parse_version("0.10.0"), Some((0, 10, 0)));
        assert!(parse_version("0.10.0") > parse_version("0.9.9"));
        for bad in ["", "v1", "1.2", "1.2.3.4", "1.2.3-rc1", "1..3", "a.b.c", "v-1.0.0"] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    #[test]
    fn zip_entry_names_are_checked() {
        assert_eq!(check_entry_name("code-sbx/branding/icon.ico").unwrap(), "branding/icon.ico");
        assert_eq!(check_entry_name("code-sbx/").unwrap(), "");
        for bad in [
            "../evil.txt",
            "code-sbx/../evil.txt",
            "code-sbx/a/../../x",
            "/abs.txt",
            "C:/x.txt",
            "code-sbx/C:/x.txt",
            "code-sbx/a.txt:stream",
            "other/file.txt",
            "code-sbx",
            "code-sbx//x",
            "code-sbx/./x",
            "code-sbx\\..\\x",
            "code-sbx/x*.txt",
            "code-sbx/x.",
        ] {
            let r = check_entry_name(bad);
            // `code-sbx` alone is the root folder itself and is fine; everything else must fail
            if bad == "code-sbx" {
                assert_eq!(r.as_deref(), Ok(""));
            } else {
                assert!(r.is_err(), "{bad} -> {r:?}");
            }
        }
    }

    #[test]
    fn sums_lines_are_read() {
        let h = "a".repeat(64);
        assert_eq!(sums_hash(&format!("{h}  z.zip\n"), "z.zip").unwrap(), h);
        assert_eq!(sums_hash(&format!("{}  *z.zip\r\n", h.to_uppercase()), "z.zip").unwrap(), h);
        assert!(sums_hash(&format!("{h}  other.zip\n"), "z.zip").is_err());
        assert!(sums_hash("abc  z.zip\n", "z.zip").is_err());
    }

    #[test]
    fn a_draft_or_foreign_download_address_is_refused() {
        let ok = fake_release("9.9.9", good_zip("9.9.9"), None, &crate::env_host_tests::project_tmp("m017-hash"));
        assert!(parse_release(&ok.latest).is_ok());
        assert!(parse_release(&ok.latest.replace("\"draft\":false", "\"draft\":true")).is_err());
        assert!(parse_release(&ok.latest.replace("\"prerelease\":false", "\"prerelease\":true")).is_err());
        assert!(parse_release(&ok.latest.replace("https://github.com/skttr87/", "https://example.com/x/")).is_err());
        assert!(parse_release(&ok.latest.replace("v9.9.9\",\"draft", "v9.9.9-rc1\",\"draft")).is_err());
    }

    #[test]
    fn up_to_date_prints_so_and_changes_nothing() {
        let _g = crate::session::session_lock_test_guard();
        let (dist, _t) = make_dist("uptodate");
        let before = snapshot(&dist, false);
        for (tag, cur) in [("0.1.5", "0.1.5"), ("0.1.4", "0.1.5")] {
            let env = fake_release(tag, good_zip(tag), None, &dist);
            let out = run_update(&dist, &env, &opts(cur)).unwrap();
            assert_eq!(out, Outcome::UpToDate);
            assert!(env.questions.borrow().is_empty());
            assert_eq!(env.fetched.borrow().len(), 1, "only the release information was fetched");
            assert_eq!(env.setup_calls.get(), 0);
        }
        // the hash helper wrote and removed a scratch file; nothing else differs
        assert_eq!(snapshot(&dist, false), before);
    }

    #[test]
    fn an_update_replaces_only_the_release_files_and_runs_setup() {
        let _g = crate::session::session_lock_test_guard();
        let (dist, _t) = make_dist("replace");
        let before = snapshot(&dist, false);
        let env = fake_release("0.9.0", good_zip("0.9.0"), None, &dist);
        let out = run_update(&dist, &env, &opts("0.1.5")).unwrap();
        assert_eq!(out, Outcome::Updated { setup_ok: true });
        assert_eq!(env.setup_calls.get(), 1);
        let q = env.questions.borrow().join("");
        assert!(q.contains("[y/N]"), "{q}");
        for f in RELEASE_FILES {
            let new = fs::read(dist.join(f)).unwrap();
            assert!(String::from_utf8_lossy(&new).starts_with("NEW"), "{f}");
        }
        assert_eq!(fs::read_to_string(dist.join(OLD_EXE)).unwrap(), "OLD EXE");
        let after = snapshot(&dist, true);
        for (k, v) in &before {
            if k.starts_with("data/") || k.starts_with("workspace/") || k.starts_with("tools/") || k.starts_with(".cache/") || k == "sandbox.local.toml" {
                assert_eq!(after.get(k), Some(v), "{k} must stay untouched");
            }
        }
        assert!(!after.keys().any(|k| k.contains("backup") || k.contains("stage")), "no leftovers outside .cache\\update");
        // the next start removes the old exe
        remove_old_exe(&dist);
        assert!(!dist.join(OLD_EXE).exists());
    }

    #[test]
    fn a_declined_question_and_a_failed_setup_are_handled() {
        let _g = crate::session::session_lock_test_guard();
        let (dist, _t) = make_dist("declined");
        let before = snapshot(&dist, false);
        let mut env = fake_release("0.9.0", good_zip("0.9.0"), None, &dist);
        env.answer = false;
        assert_eq!(run_update(&dist, &env, &opts("0.1.5")).unwrap(), Outcome::Declined);
        assert_eq!(env.fetched.borrow().len(), 1, "no zip was downloaded");
        assert_eq!(snapshot(&dist, false), before);

        env.answer = true;
        env.setup_ok = false;
        assert_eq!(run_update(&dist, &env, &opts("0.1.5")).unwrap(), Outcome::Updated { setup_ok: false });
        assert!(fs::read_to_string(dist.join("code-sbx.exe")).unwrap().starts_with("NEW EXE"), "new version is kept");
    }

    #[test]
    fn a_tampered_zip_stops_and_nothing_changes() {
        let _g = crate::session::session_lock_test_guard();
        let (dist, _t) = make_dist("tamper");
        let before = snapshot(&dist, false);
        // SHA256SUMS lists the hash of a different zip
        let wrong = sha_of(&good_zip("0.8.0"), &dist);
        let env = fake_release("0.9.0", good_zip("0.9.0"), Some(wrong), &dist);
        let err = run_update(&dist, &env, &opts("0.1.5")).unwrap_err();
        assert!(err.contains("does not match SHA256SUMS") && err.contains("Nothing was changed"), "{err}");
        assert_eq!(env.setup_calls.get(), 0);
        assert_eq!(snapshot(&dist, false), before, "even the download folder is cleaned up");
    }

    #[test]
    fn unsafe_or_wrong_zip_contents_are_refused() {
        let _g = crate::session::session_lock_test_guard();
        let (dist, _t) = make_dist("slip");
        let before = snapshot(&dist, false);
        let good = release_entries(b"EXE", "0.9.0");
        let base: Vec<(&str, &[u8])> = good.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect();
        type Entries<'a> = Vec<(&'a str, &'a [u8])>;
        let mut cases: Vec<(&str, Entries)> = Vec::new();
        let mut evils: Vec<String> = ["code-sbx/../evil.txt", "../evil.txt", "/evil.txt", "C:/evil.txt", "other/evil.txt"].map(String::from).to_vec();
        for r in RESERVED {
            evils.push(format!("code-sbx/{r}"));
            evils.push(format!("code-sbx/{}/x.txt", r.to_ascii_uppercase()));
        }
        for evil in &evils {
            let mut v = base.clone();
            v.push((evil.as_str(), &b"x"[..]));
            cases.push((evil.as_str(), v));
        }
        cases.push(("missing code-sbx.exe", base[1..].to_vec()));
        cases.push(("missing setup.bat", base.iter().copied().filter(|(n, _)| !n.ends_with("/setup.bat")).collect()));
        for (label, ents) in cases {
            let env = fake_release("0.9.0", make_zip(&ents), None, &dist);
            let err = run_update(&dist, &env, &opts("0.1.5")).unwrap_err();
            assert!(err.contains("unsafe entry") || err.contains("lacks the file"), "{label}: {err}");
            assert_eq!(env.setup_calls.get(), 0, "{label}");
            assert_eq!(snapshot(&dist, false), before, "{label}");
        }
        assert!(!dist.parent().unwrap().join("evil.txt").exists());
    }

    #[test]
    fn an_extra_harmless_file_is_installed_and_old_only_files_stay() {
        let _g = crate::session::session_lock_test_guard();
        let (dist, _t) = make_dist("extra");
        fs::write(dist.join("old-only.txt"), "keep").unwrap();
        let good = release_entries(b"EXE", "0.9.0");
        let mut ents: Vec<(&str, &[u8])> = good.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect();
        ents.push(("code-sbx/docs/new-in-future.txt", &b"future"[..]));
        let env = fake_release("0.9.0", make_zip(&ents), None, &dist);
        assert_eq!(run_update(&dist, &env, &opts("0.1.5")).unwrap(), Outcome::Updated { setup_ok: true });
        assert_eq!(fs::read_to_string(dist.join("docs").join("new-in-future.txt")).unwrap(), "future");
        assert_eq!(fs::read_to_string(dist.join("old-only.txt")).unwrap(), "keep");
    }

    #[test]
    fn the_package_script_list_is_accepted() {
        // every file scripts\package.py puts in the zip passes the entry checks and the required set
        let py = include_str!("../scripts/package.py");
        for f in RELEASE_FILES {
            assert!(py.contains(&format!("\"{f}\"")), "{f} is not in package.py");
            check_entry_name(&format!("code-sbx/{f}")).unwrap();
        }
        let files: Vec<String> = RELEASE_FILES.iter().map(|s| s.to_string()).collect();
        check_staged_set(&files).unwrap();
    }

    #[test]
    fn a_running_session_refuses_the_update() {
        let _g = crate::session::session_lock_test_guard();
        let (dist, _t) = make_dist("running");
        let before = snapshot(&dist, false);
        let env = fake_release("0.9.0", good_zip("0.9.0"), None, &dist);
        let held = SessionLock::acquire().expect("lock");
        let err = run_update(&dist, &env, &opts("0.1.5")).unwrap_err();
        assert!(err.contains("close the code-sbx window first") && err.contains("Nothing was changed"), "{err}");
        assert!(env.fetched.borrow().is_empty(), "nothing was even downloaded");
        drop(held);
        assert_eq!(snapshot(&dist, false), before);
    }

    #[test]
    fn a_failure_in_the_middle_of_the_replacement_is_rolled_back() {
        let _g = crate::session::session_lock_test_guard();
        for n in [1usize, 5, 12, 13] {
            let (dist, _t) = make_dist(&format!("rollback{n}"));
            let before = snapshot(&dist, false);
            let env = fake_release("0.9.0", good_zip("0.9.0"), None, &dist);
            let o = UpdateOptions { current_version: "0.1.5", fail_after_files: Some(n) };
            let err = run_update(&dist, &env, &o).unwrap_err();
            assert!(err.contains("injected failure") && err.contains("old version is back"), "{n}: {err}");
            assert_eq!(env.setup_calls.get(), 0);
            assert_eq!(fs::read_to_string(dist.join("code-sbx.exe")).unwrap(), "OLD EXE", "{n}");
            assert!(!dist.join(OLD_EXE).exists(), "{n}");
            assert!(!dist.join("updater.bat").exists(), "{n}: the new file was removed again");
            assert_eq!(snapshot(&dist, false), before, "{n}");
        }
    }

    /// Host test (needs `cargo build`): a fake release zip made from the current build and the repo files is
    /// installed over a copy of an old dist; setup is stubbed (the real setup registers the AppContainer and
    /// needs consent), but the new exe is started from the dist to prove it is whole.
    #[test]
    #[ignore = "host test: needs the built target\\debug\\code-sbx.exe"]
    fn host_fake_release_over_a_dist_copy() {
        let _g = crate::session::session_lock_test_guard();
        let (dist, _t) = make_dist("host");
        let before = snapshot(&dist, false);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let exe = fs::read(crate::env_host_tests::debug_exe()).unwrap();
        let mut ents: Vec<(String, Vec<u8>)> = Vec::new();
        for f in RELEASE_FILES {
            let src = match f {
                "code-sbx.exe" => None,
                "setup.bat" | "diagnose.bat" | "updater.bat" | "sandbox.toml" | "README.md" => Some(root.join("assets").join(f)),
                _ => Some(root.join(f)),
            };
            let data = match src {
                None => exe.clone(),
                Some(p) => fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
            };
            ents.push((format!("code-sbx/{f}"), data));
        }
        let refs: Vec<(&str, &[u8])> = ents.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect();
        let env = fake_release("9.9.9", make_zip(&refs), None, &dist);
        let out = run_update(&dist, &env, &opts(crate::APP_VERSION)).unwrap();
        assert_eq!(out, Outcome::Updated { setup_ok: true });
        assert_eq!(env.setup_calls.get(), 1);
        assert_eq!(fs::read(dist.join("code-sbx.exe")).unwrap(), exe);
        assert_eq!(fs::read(dist.join("updater.bat")).unwrap(), fs::read(root.join("assets").join("updater.bat")).unwrap());
        let after = snapshot(&dist, true);
        for (k, v) in &before {
            if k.starts_with("data/") || k.starts_with("workspace/") || k.starts_with("tools/") || k.starts_with(".cache/") || k == "sandbox.local.toml" {
                assert_eq!(after.get(k), Some(v), "{k} must stay untouched");
            }
        }
        let out = std::process::Command::new(dist.join("code-sbx.exe")).arg("--version").output().unwrap();
        assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("code-sbx v"));
    }
}
