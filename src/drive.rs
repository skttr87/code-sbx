//! Workspace drive letter and Explorer label.
//!
//! Maps a drive letter to the workspace with `DefineDosDeviceW`, labels it in Explorer via
//! `HKCU\...\Explorer\DriveIcons\<L>`, and removes both again (RAII guard + launch recovery).
//! Only mappings whose target is exactly our workspace and label values that are exactly ours
//! are ever removed.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::{
    DefineDosDeviceW, GetLogicalDrives, QueryDosDeviceW, DDD_EXACT_MATCH_ON_REMOVE,
    DDD_REMOVE_DEFINITION,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW, RegQueryInfoKeyW,
    RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_UPDATEITEM, SHCNF_PATHW};

use crate::host::append_host_change;
use crate::{from_wide, last_win32_error, strip_verbatim_prefix, to_wide};

pub const LABEL_TEXT: &str = "code-sbx";
const LAST_USED_FILE: &str = "drive-last-used.txt";
const DRIVE_ICONS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons";

// ---------------------------------------------------------------- pure logic

/// Normalise a letter string ("x", "X:", "X:\") to an upper-case letter usable for a workspace
/// drive (D..Z). Returns `None` for A/B/C or anything else.
pub fn parse_letter(s: &str) -> Option<char> {
    let t = s.trim().trim_end_matches(['\\', ':']);
    let mut it = t.chars();
    let c = it.next()?.to_ascii_uppercase();
    if it.next().is_some() || !('D'..='Z').contains(&c) {
        return None;
    }
    Some(c)
}

/// Pick the workspace drive letter: last-used (if free) -> preferred (if free) -> Z: down to D:.
/// A:, B: and C: are never chosen, nor is any letter in `in_use`.
pub fn choose_letter(
    last_used: Option<char>,
    preferred: Option<char>,
    in_use: &BTreeSet<char>,
) -> Result<char, String> {
    let free = |c: char| {
        let c = c.to_ascii_uppercase();
        ('D'..='Z').contains(&c) && !in_use.contains(&c)
    };
    for c in [last_used, preferred].into_iter().flatten() {
        if free(c) {
            return Ok(c.to_ascii_uppercase());
        }
    }
    ('D'..='Z')
        .rev()
        .find(|&c| free(c))
        .ok_or_else(|| "no free drive letter between D: and Z:".to_string())
}

/// The target string `QueryDosDeviceW` reports for a mapping of `workspace`.
pub fn expected_target(workspace: &Path) -> String {
    format!(r"\??\{}", workspace.to_string_lossy())
}

/// Exact comparison of a queried target with `expected` (both `\??\X:\path` form): trailing
/// backslashes are ignored and the drive letter is case-insensitive; everything else must match.
pub fn target_matches(queried: &str, expected: &str) -> bool {
    fn norm(s: &str) -> String {
        let t = s.trim_end_matches('\\');
        let mut out = t.to_string();
        if let Some(rest) = t.strip_prefix(r"\??\") {
            let b = rest.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                out = format!(r"\??\{}{}", (b[0] as char).to_ascii_uppercase(), &rest[1..]);
            }
        }
        out
    }
    !queried.is_empty() && norm(queried) == norm(expected)
}

// ---------------------------------------------------------------- Win32 helpers

fn dev_name(letter: char) -> Vec<u16> {
    to_wide(&format!("{}:", letter.to_ascii_uppercase()))
}

/// First target `QueryDosDeviceW` returns for `X:`, or `None` when the letter is not defined.
pub fn query_target(letter: char) -> Option<String> {
    let dev = dev_name(letter);
    let mut buf = vec![0u16; 4096];
    let n = unsafe { QueryDosDeviceW(dev.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return None;
    }
    let s = from_wide(&buf);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Letters in use: `GetLogicalDrives` bits plus any letter `QueryDosDeviceW` resolves.
pub fn letters_in_use() -> BTreeSet<char> {
    let mask = unsafe { GetLogicalDrives() };
    ('A'..='Z')
        .enumerate()
        .filter(|(i, c)| mask & (1u32 << i) != 0 || query_target(*c).is_some())
        .map(|(_, c)| c)
        .collect()
}

fn define(letter: char, target: &str) -> Result<(), String> {
    let dev = dev_name(letter);
    let t = to_wide(target);
    if unsafe { DefineDosDeviceW(0, dev.as_ptr(), t.as_ptr()) } == 0 {
        return Err(format!("DefineDosDeviceW map {letter}: failed: {}", last_win32_error()));
    }
    Ok(())
}

fn undefine(letter: char, target: &str) -> bool {
    let dev = dev_name(letter);
    let t = to_wide(target);
    unsafe {
        DefineDosDeviceW(
            DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE,
            dev.as_ptr(),
            t.as_ptr(),
        ) != 0
    }
}

/// Remove the mapping of `letter` (exact match on remove) and confirm the letter is free.
fn unmap_exact(letter: char, workspace: &Path) -> Result<(), String> {
    unmap_target(letter, &expected_target(workspace))
}

/// Like [`unmap_exact`], for a target in `\??\X:\path` form (as recorded in a state file).
fn unmap_target(letter: char, raw: &str) -> Result<(), String> {
    let plain = raw.strip_prefix(r"\??\").unwrap_or(raw).to_string();
    if !undefine(letter, &plain) && !undefine(letter, raw) {
        return Err(format!("DefineDosDeviceW unmap {letter}: failed: {}", last_win32_error()));
    }
    if query_target(letter).is_some() {
        return Err(format!("letter {letter}: still defined after unmap"));
    }
    Ok(())
}

// ---------------------------------------------------------------- registry helpers

fn label_key(letter: char) -> String {
    format!(r"{DRIVE_ICONS_KEY}\{}", letter.to_ascii_uppercase())
}

/// Whether an HKCU DriveIcons entry exists for `letter` (any owner).
pub fn label_present(letter: char) -> bool {
    reg_key_exists(&label_key(letter))
}

fn open_key(path: &str, write: bool) -> Option<HKEY> {
    let p = to_wide(path);
    let mut h: HKEY = null_mut();
    let sam = if write { KEY_READ | KEY_WRITE } else { KEY_READ };
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, p.as_ptr(), 0, sam, &mut h) };
    (rc == ERROR_SUCCESS).then_some(h)
}

/// Read the default (unnamed) REG_SZ value of `HKCU\<path>`.
fn reg_get_default(path: &str) -> Option<String> {
    let h = open_key(path, false)?;
    let mut ty = 0u32;
    let mut len = 0u32;
    let mut out = None;
    unsafe {
        if RegQueryValueExW(h, null(), null(), &mut ty, null_mut(), &mut len) == ERROR_SUCCESS
            && ty == REG_SZ
        {
            let mut buf = vec![0u16; (len as usize / 2) + 2];
            let mut len2 = (buf.len() * 2) as u32;
            if RegQueryValueExW(h, null(), null(), &mut ty, buf.as_mut_ptr() as *mut u8, &mut len2)
                == ERROR_SUCCESS
            {
                out = Some(from_wide(&buf));
            }
        }
        RegCloseKey(h);
    }
    out
}

/// Create `HKCU\<path>` and set its default value.
fn reg_set_default(path: &str, value: &str) -> Result<(), String> {
    let p = to_wide(path);
    let mut h: HKEY = null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            p.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WRITE,
            null(),
            &mut h,
            null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW `{path}` failed: {rc}"));
    }
    let v = to_wide(value);
    let rc = unsafe {
        let r = RegSetValueExW(h, null(), 0, REG_SZ, v.as_ptr() as *const u8, (v.len() * 2) as u32);
        RegCloseKey(h);
        r
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW `{path}` failed: {rc}"));
    }
    Ok(())
}

fn reg_delete_key(path: &str) -> bool {
    let p = to_wide(path);
    unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, p.as_ptr()) == ERROR_SUCCESS }
}

/// True when `HKCU\<path>` exists and has neither subkeys nor values.
fn reg_key_is_empty(path: &str) -> bool {
    let Some(h) = open_key(path, false) else {
        return false;
    };
    let (mut subs, mut vals) = (0u32, 0u32);
    let rc = unsafe {
        let r = RegQueryInfoKeyW(
            h, null_mut(), null_mut(), null(), &mut subs, null_mut(), null_mut(), &mut vals,
            null_mut(), null_mut(), null_mut(), null_mut(),
        );
        RegCloseKey(h);
        r
    };
    rc == ERROR_SUCCESS && subs == 0 && vals == 0
}

fn reg_key_exists(path: &str) -> bool {
    match open_key(path, false) {
        Some(h) => {
            unsafe { RegCloseKey(h) };
            true
        }
        None => false,
    }
}

fn notify_explorer(letter: char) {
    let p = to_wide(&format!("{}:\\", letter.to_ascii_uppercase()));
    unsafe { SHChangeNotify(SHCNE_UPDATEITEM as i32, SHCNF_PATHW, p.as_ptr() as *const _, null()) };
}

fn our_icon_value() -> String {
    let exe = std::env::current_exe().unwrap_or_default();
    format!("{},0", strip_verbatim_prefix(&exe).to_string_lossy())
}

/// Create the drive label values for `letter`. A value that already exists with different
/// content is left untouched (and reported as skipped).
fn label_add(letter: char) -> Result<Vec<&'static str>, String> {
    let base = label_key(letter);
    let mut added = Vec::new();
    for (sub, val) in [("DefaultLabel", LABEL_TEXT.to_string()), ("DefaultIcon", our_icon_value())] {
        let path = format!(r"{base}\{sub}");
        match reg_get_default(&path) {
            Some(cur) if cur == val => {}
            Some(_) => continue,
            None => {
                reg_set_default(&path, &val)?;
                added.push(sub);
            }
        }
    }
    notify_explorer(letter);
    Ok(added)
}

/// Remove the drive-label values for `letter` only if they are exactly ours; delete the `<L>` key only
/// if it is then empty. Returns true if anything was removed.
fn label_remove(letter: char) -> bool {
    label_remove_values(letter, LABEL_TEXT, &our_icon_value())
}

/// [`label_remove`] for exact `label` / `icon` values (from a state file of an earlier run).
fn label_remove_values(letter: char, label: &str, icon: &str) -> bool {
    let base = label_key(letter);
    let mut removed = false;
    for (sub, val) in [("DefaultLabel", label.to_string()), ("DefaultIcon", icon.to_string())] {
        let path = format!(r"{base}\{sub}");
        if reg_get_default(&path).as_deref() == Some(val.as_str())
            && reg_key_is_empty_but_default(&path)
            && reg_delete_key(&path)
        {
            removed = true;
        }
    }
    if reg_key_is_empty(&base) {
        reg_delete_key(&base);
    }
    if removed {
        notify_explorer(letter);
    }
    removed
}

/// The sub-key holds only a default value (no subkeys, no named values), so deleting it loses
/// nothing but our value.
fn reg_key_is_empty_but_default(path: &str) -> bool {
    let Some(h) = open_key(path, false) else {
        return false;
    };
    let (mut subs, mut vals) = (0u32, 0u32);
    let rc = unsafe {
        let r = RegQueryInfoKeyW(
            h, null_mut(), null_mut(), null(), &mut subs, null_mut(), null_mut(), &mut vals,
            null_mut(), null_mut(), null_mut(), null_mut(),
        );
        RegCloseKey(h);
        r
    };
    rc == ERROR_SUCCESS && subs == 0 && vals <= 1
}

// ---------------------------------------------------------------- state files

/// What one session recorded about its mapping, so recovery and `cleanup-host` know the exact
/// target and label values even when the workspace was not the default one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveState {
    /// `\??\X:\path` as `QueryDosDeviceW` reports it.
    pub target: String,
    pub label: String,
    pub icon: String,
}

impl DriveState {
    pub fn render(&self) -> String {
        format!("target={}\nlabel={}\nicon={}\n", self.target, self.label, self.icon)
    }

    /// `None` unless all three keys are present with a non-empty value and the target is in
    /// `\??\` form.
    pub fn parse(text: &str) -> Option<Self> {
        let (mut target, mut label, mut icon) = (None, None, None);
        for line in text.lines() {
            let (k, v) = line.split_once('=')?;
            let slot = match k {
                "target" => &mut target,
                "label" => &mut label,
                "icon" => &mut icon,
                _ => return None,
            };
            if slot.replace(v.trim_end_matches('\r').to_string()).is_some() {
                return None;
            }
        }
        let (target, label, icon) = (target?, label?, icon?);
        if label.is_empty() || icon.is_empty() || !target.starts_with(r"\??\") {
            return None;
        }
        Some(Self { target, label, icon })
    }
}

fn state_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("host-state")
}

/// `drive-<letter>.txt` in `data\host-state`.
pub fn state_file(data_dir: &Path, letter: char) -> PathBuf {
    state_dir(data_dir).join(format!("drive-{}.txt", letter.to_ascii_uppercase()))
}

/// The letter of a state file name (`drive-X.txt`, one letter D..Z), else `None`.
pub fn state_file_letter(name: &str) -> Option<char> {
    let mid = name.strip_prefix("drive-")?.strip_suffix(".txt")?;
    let mut it = mid.chars();
    let c = it.next()?;
    (it.next().is_none() && c.is_ascii_uppercase() && ('D'..='Z').contains(&c)).then_some(c)
}

fn write_state(data_dir: &Path, letter: char, st: &DriveState) -> Result<(), String> {
    let dir = state_dir(data_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let f = state_file(data_dir, letter);
    std::fs::write(&f, st.render()).map_err(|e| format!("write {}: {e}", f.display()))
}

/// Every parsable state file, by letter. Unparsable files are ignored (never trusted).
fn read_states(data_dir: &Path) -> std::collections::BTreeMap<char, DriveState> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(rd) = std::fs::read_dir(state_dir(data_dir)) else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(letter) = state_file_letter(&name) else { continue };
        if let Some(st) = std::fs::read_to_string(e.path()).ok().and_then(|t| DriveState::parse(&t)) {
            out.insert(letter, st);
        }
    }
    out
}

fn remove_state(data_dir: &Path, letter: char) {
    let _ = std::fs::remove_file(state_file(data_dir, letter));
}

/// The targets that count as ours for `letter`: the default workspace and the recorded one.
fn our_targets(default: Option<&str>, state: Option<&DriveState>) -> Vec<String> {
    default.map(str::to_string).into_iter().chain(state.map(|s| s.target.clone())).collect()
}

// ---------------------------------------------------------------- persistence + logging

fn read_last_used(data_dir: &Path) -> Option<char> {
    parse_letter(&std::fs::read_to_string(data_dir.join(LAST_USED_FILE)).ok()?)
}

fn write_last_used(data_dir: &Path, letter: char) {
    let _ = std::fs::create_dir_all(data_dir);
    let _ = std::fs::write(data_dir.join(LAST_USED_FILE), letter.to_string());
}

fn log(data_dir: &Path, kind: &str, letter: char, detail: &str) {
    let _ = append_host_change(&data_dir.join("host-changes.log"), kind, &format!("{letter}:"), detail);
}

fn normalize_workspace(workspace: &Path) -> Result<PathBuf, String> {
    let c = std::fs::canonicalize(workspace)
        .map_err(|e| format!("workspace `{}`: {e}", workspace.display()))?;
    Ok(strip_verbatim_prefix(&c))
}

// ---------------------------------------------------------------- guard

/// Mapped workspace drive + Explorer label. Both are removed on drop (error path; a panic aborts, the next launch or `cleanup-host` repairs).
#[derive(Debug)]
pub struct DriveGuard {
    letter: char,
    workspace: PathBuf,
    data_dir: PathBuf,
    active: bool,
}

impl DriveGuard {
    /// Map a free drive letter to `workspace`. `data_dir` is the dist `data` directory
    /// (holds the last-used file and `host-changes.log`).
    pub fn map(workspace: &Path, data_dir: &Path, preferred: &str) -> Result<Self, String> {
        let ws = normalize_workspace(workspace)?;
        let letter = choose_letter(read_last_used(data_dir), parse_letter(preferred), &letters_in_use())?;
        // Re-check right before defining: DefineDosDeviceW would stack on an existing definition.
        if query_target(letter).is_some() {
            return Err(format!("letter {letter}: became in use before mapping"));
        }
        define(letter, &ws.to_string_lossy())?;
        let target = expected_target(&ws);
        let ok = query_target(letter).is_some_and(|t| target_matches(&t, &target));
        if !ok {
            let _ = unmap_exact(letter, &ws);
            return Err(format!("letter {letter}: mapping target is not the workspace after define"));
        }
        let state = DriveState { target: target.clone(), label: LABEL_TEXT.to_string(), icon: our_icon_value() };
        if let Err(e) = write_state(data_dir, letter, &state) {
            let _ = unmap_exact(letter, &ws);
            return Err(e);
        }
        log(data_dir, "H16_MAP", letter, &target);
        write_last_used(data_dir, letter);
        let mut guard = Self {
            letter,
            workspace: ws,
            data_dir: data_dir.to_path_buf(),
            active: true,
        };
        match label_add(letter) {
            Ok(added) if !added.is_empty() => {
                log(data_dir, "H20_LABEL_ADD", letter, &added.join(","));
            }
            Ok(_) => {}
            Err(e) => {
                guard.teardown();
                return Err(e);
            }
        }
        Ok(guard)
    }

    pub fn letter(&self) -> char {
        self.letter
    }

    /// `X:\`
    pub fn root(&self) -> String {
        format!("{}:\\", self.letter)
    }

    /// Remove label and mapping now. Idempotent. Returns error text if the unmap failed.
    pub fn teardown(&mut self) -> Option<String> {
        if !self.active {
            return None;
        }
        self.active = false;
        if label_remove(self.letter) {
            log(&self.data_dir, "H20_LABEL_REMOVE", self.letter, LABEL_TEXT);
        }
        match unmap_exact(self.letter, &self.workspace) {
            Ok(()) => {
                // only after the verified unmap
                remove_state(&self.data_dir, self.letter);
                log(&self.data_dir, "H16_UNMAP", self.letter, &expected_target(&self.workspace));
                None
            }
            Err(e) => Some(e),
        }
    }
}

impl Drop for DriveGuard {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

// ---------------------------------------------------------------- recovery

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub unmapped: Vec<char>,
    pub labels_removed: Vec<char>,
    pub errors: Vec<String>,
}

/// The letters currently mapped to one of our targets (default workspace, or the target a state
/// file recorded for that very letter).
fn ours_mapped(
    default: Option<&str>,
    states: &std::collections::BTreeMap<char, DriveState>,
) -> Vec<(char, String)> {
    let mut out = Vec::new();
    for letter in 'A'..='Z' {
        let Some(t) = query_target(letter) else { continue };
        let cands = our_targets(default, states.get(&letter));
        if let Some(c) = cands.iter().find(|c| target_matches(&t, c)) {
            out.push((letter, c.clone()));
        }
    }
    out
}

fn default_target(workspace: &Path) -> Option<String> {
    normalize_workspace(workspace).ok().map(|w| expected_target(&w))
}

/// Launch-time recovery (call only when no session lives): remove mappings whose target is
/// exactly `workspace` or exactly the target a state file recorded for that letter, and drive-label
/// entries whose values are exactly ours (the state file's values, or the current ones). State
/// files are deleted after the verified removal. Nothing else is touched.
pub fn recover_stale(workspace: &Path, data_dir: &Path) -> RecoveryReport {
    let mut rep = RecoveryReport::default();
    let default = default_target(workspace);
    let states = read_states(data_dir);
    for (letter, target) in ours_mapped(default.as_deref(), &states) {
        match unmap_target(letter, &target) {
            Ok(()) => {
                log(data_dir, "H16_UNMAP", letter, &format!("recovery {target}"));
                rep.unmapped.push(letter);
            }
            Err(e) => rep.errors.push(e),
        }
    }
    let still = ours_mapped(default.as_deref(), &states);
    for letter in 'A'..='Z' {
        if !reg_key_exists(&label_key(letter)) {
            continue;
        }
        // Letters still mapped to our workspace (unmap failed) keep their label.
        if still.iter().any(|(l, _)| *l == letter) {
            continue;
        }
        let removed = match states.get(&letter) {
            Some(s) => label_remove_values(letter, &s.label, &s.icon) || label_remove(letter),
            None => label_remove(letter),
        };
        if removed {
            log(data_dir, "H20_LABEL_REMOVE", letter, "recovery");
            rep.labels_removed.push(letter);
        }
    }
    // a state file is stale once its letter no longer maps to the recorded target and its label
    // is gone; a letter that still maps elsewhere or still carries our label keeps the file
    for (letter, st) in &states {
        let mapped = query_target(*letter).is_some_and(|t| target_matches(&t, &st.target));
        if !mapped && !label_is_ours_values(*letter, &st.label, &st.icon) {
            remove_state(data_dir, *letter);
        }
    }
    rep
}

/// Whether the drive-label values of `letter` are exactly ours (what `label_remove` would delete).
fn label_is_ours(letter: char) -> bool {
    label_is_ours_values(letter, LABEL_TEXT, &our_icon_value())
}

fn label_is_ours_values(letter: char, label: &str, icon: &str) -> bool {
    let base = label_key(letter);
    [("DefaultLabel", label), ("DefaultIcon", icon)].iter().any(|(sub, val)| {
        let path = format!(r"{base}\{sub}");
        reg_get_default(&path).as_deref() == Some(*val) && reg_key_is_empty_but_default(&path)
    })
}

/// Read-only twin of [`recover_stale`] (for `cleanup-host --dry-run`): the letters that are mapped
/// to one of our targets, and the letters whose drive label values are exactly ours.
pub fn find_stale(workspace: &Path, data_dir: &Path) -> (Vec<char>, Vec<char>) {
    let states = read_states(data_dir);
    let maps = ours_mapped(default_target(workspace).as_deref(), &states)
        .into_iter()
        .map(|(l, _)| l)
        .collect();
    let labels = ('A'..='Z')
        .filter(|l| {
            label_present(*l)
                && (label_is_ours(*l)
                    || states.get(l).is_some_and(|s| label_is_ours_values(*l, &s.label, &s.icon)))
        })
        .collect();
    (maps, labels)
}
// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::host_test_lock;

    fn set(cs: &str) -> BTreeSet<char> {
        cs.chars().collect()
    }

    #[test]
    fn choose_last_used_preferred_and_fallback() {
        let none = set("");
        assert_eq!(choose_letter(Some('M'), Some('X'), &none), Ok('M'));
        assert_eq!(choose_letter(Some('M'), Some('X'), &set("M")), Ok('X'));
        assert_eq!(choose_letter(None, Some('X'), &none), Ok('X'));
        assert_eq!(choose_letter(Some('M'), Some('X'), &set("MX")), Ok('Z'));
        assert_eq!(choose_letter(None, None, &set("ZYX")), Ok('W'));
        assert_eq!(choose_letter(None, None, &set("ZYXWVUTSRQPONMLKJIHGFE")), Ok('D'));
        assert!(choose_letter(Some('D'), Some('E'), &set("DEFGHIJKLMNOPQRSTUVWXYZ")).is_err());
    }

    #[test]
    fn choose_never_a_b_c() {
        let all_d_z = set("DEFGHIJKLMNOPQRSTUVWXYZ");
        assert!(choose_letter(Some('A'), Some('C'), &all_d_z).is_err());
        assert_eq!(choose_letter(Some('B'), Some('C'), &set("")), Ok('Z'));
        assert_eq!(parse_letter("c"), None);
        assert_eq!(parse_letter("x:"), Some('X'));
        assert_eq!(parse_letter("XY"), None);
    }

    #[test]
    fn target_match_is_exact() {
        let exp = r"\??\D:\dev\ws";
        assert!(target_matches(r"\??\D:\dev\ws", exp));
        assert!(target_matches(r"\??\d:\dev\ws", exp));
        assert!(target_matches(r"\??\D:\dev\ws\", exp));
        assert!(!target_matches(r"\??\D:\dev\ws2", exp));
        assert!(!target_matches(r"\??\D:\dev", exp));
        assert!(!target_matches(r"\??\D:\dev\ws\sub", exp));
        assert!(!target_matches(r"\??\E:\dev\ws", exp));
        assert!(!target_matches(r"\Device\Harddisk0\Partition1", exp));
        assert!(!target_matches("", exp));
    }

    // ---- host tests

    /// The test folder; removed again on drop, also when the test panics.
    struct TestRoot(PathBuf);

    impl std::ops::Deref for TestRoot {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn test_root() -> TestRoot {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(".tmp").join("m008-drive-test");
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TestRoot(p)
    }

    #[test]
    fn state_file_round_trip_and_rejection() {
        let st = DriveState {
            target: r"\??\D:\dev\ws\sub dir".into(),
            label: "code-sbx".into(),
            icon: r"C:\x\code-sbx.exe,0".into(),
        };
        assert_eq!(st.render(), "target=\\??\\D:\\dev\\ws\\sub dir\nlabel=code-sbx\nicon=C:\\x\\code-sbx.exe,0\n");
        assert_eq!(DriveState::parse(&st.render()), Some(st.clone()));
        assert_eq!(DriveState::parse(&st.render().replace('\n', "\r\n")), Some(st.clone()));
        // missing key, unknown key, duplicate key, empty value, target not in \??\ form
        assert_eq!(DriveState::parse("target=\\??\\D:\\a\nlabel=x\n"), None);
        assert_eq!(DriveState::parse(&format!("{}extra=1\n", st.render())), None);
        assert_eq!(DriveState::parse(&format!("{}label=y\n", st.render())), None);
        assert_eq!(DriveState::parse("target=\\??\\D:\\a\nlabel=\nicon=i\n"), None);
        assert_eq!(DriveState::parse("target=D:\\a\nlabel=x\nicon=i\n"), None);
        assert_eq!(DriveState::parse("garbage"), None);
        assert_eq!(DriveState::parse(""), None);
    }

    #[test]
    fn state_file_names_and_letters() {
        let data = Path::new(r"C:\x\data");
        assert_eq!(state_file(data, 'x'), Path::new(r"C:\x\data\host-state\drive-X.txt"));
        assert_eq!(state_file_letter("drive-X.txt"), Some('X'));
        assert_eq!(state_file_letter("drive-x.txt"), None);
        assert_eq!(state_file_letter("drive-C.txt"), None);
        assert_eq!(state_file_letter("drive-XY.txt"), None);
        assert_eq!(state_file_letter("drive-last-used.txt"), None);
        assert_eq!(state_file_letter("h19-X.txt"), None);
    }

    #[test]
    fn state_files_are_read_back_and_bad_ones_ignored() {
        let root = std::env::temp_dir().join(format!("code-sbx-drive-state-{}", std::process::id()));
        let _g = TestRoot(root.clone());
        let _ = std::fs::remove_dir_all(&root);
        let st = DriveState { target: r"\??\D:\w".into(), label: "l".into(), icon: "i".into() };
        write_state(&root, 'Q', &st).unwrap();
        std::fs::write(state_file(&root, 'R'), "nonsense").unwrap();
        let got = read_states(&root);
        assert_eq!(got.len(), 1);
        assert_eq!(got.get(&'Q'), Some(&st));
        assert_eq!(our_targets(Some(r"\??\D:\d"), got.get(&'Q')), [r"\??\D:\d".to_string(), r"\??\D:\w".to_string()]);
        assert_eq!(our_targets(None, None), Vec::<String>::new());
        remove_state(&root, 'Q');
        assert!(read_states(&root).is_empty());
    }

    fn free_letters(n: usize) -> Vec<char> {
        let used = letters_in_use();
        ('D'..='Z').rev().filter(|c| !used.contains(c)).take(n).collect()
    }

    #[test]
    #[ignore = "host: H16/H20"]
    fn host_map_unmap_round_trip_and_label() {
        let _l = host_test_lock();
        let root = test_root();
        let ws = root.join("ws-a");
        let data = root.join("data-a");
        std::fs::create_dir_all(&ws).unwrap();
        let free = free_letters(2);
        let (letter, other) = (free[0], free[1]);
        assert!(query_target(letter).is_none());

        // Foreign entry for a different letter, with different values.
        let foreign = label_key(other);
        reg_set_default(&format!(r"{foreign}\DefaultLabel"), "someone-else").unwrap();
        reg_set_default(&format!(r"{foreign}\DefaultIcon"), r"C:\other.ico,0").unwrap();
        struct ForeignKeys(String);
        impl Drop for ForeignKeys {
            fn drop(&mut self) {
                reg_delete_key(&format!(r"{}\DefaultLabel", self.0));
                reg_delete_key(&format!(r"{}\DefaultIcon", self.0));
                reg_delete_key(&self.0);
            }
        }
        let foreign_guard = ForeignKeys(foreign.clone());

        let mut g = DriveGuard::map(&ws, &data, &letter.to_string()).unwrap();
        assert_eq!(g.letter(), letter);
        let ws_n = normalize_workspace(&ws).unwrap();
        let before = query_target(letter).unwrap();
        println!("letter {letter} other {other}: mapped target {before}");
        assert!(target_matches(&before, &expected_target(&ws_n)));
        assert!(ws.join("x.txt").parent().unwrap().exists());
        std::fs::write(ws.join("probe.txt"), "p").unwrap();
        assert!(Path::new(&format!("{letter}:\\probe.txt")).exists());
        let lbl = label_key(letter);
        assert_eq!(reg_get_default(&format!(r"{lbl}\DefaultLabel")).as_deref(), Some("code-sbx"));
        assert_eq!(reg_get_default(&format!(r"{lbl}\DefaultIcon")), Some(our_icon_value()));
        assert_eq!(read_last_used(&data), Some(letter));
        let recorded = read_states(&data);
        assert_eq!(recorded.get(&letter).map(|s| s.target.clone()), Some(expected_target(&ws_n)));

        assert!(g.teardown().is_none());
        assert!(!state_file(&data, letter).exists(), "state file deleted after the verified unmap");
        println!("after unmap: target {:?}", query_target(letter));
        assert!(query_target(letter).is_none());
        assert!(!reg_key_exists(&lbl));

        // Foreign entry untouched by remove and by recovery.
        assert_eq!(reg_get_default(&format!(r"{foreign}\DefaultLabel")).as_deref(), Some("someone-else"));
        let rep = recover_stale(&ws, &data);
        println!("recovery report {rep:?}");
        assert_eq!(reg_get_default(&format!(r"{foreign}\DefaultLabel")).as_deref(), Some("someone-else"));
        assert_eq!(reg_get_default(&format!(r"{foreign}\DefaultIcon")).as_deref(), Some(r"C:\other.ico,0"));
        assert!(!rep.labels_removed.contains(&other));

        // Test cleans up its own foreign entry.
        drop(foreign_guard);
        assert!(!reg_key_exists(&foreign));

        let logtxt = std::fs::read_to_string(data.join("host-changes.log")).unwrap();
        for k in ["H16_MAP", "H16_UNMAP", "H20_LABEL_ADD", "H20_LABEL_REMOVE"] {
            assert!(logtxt.contains(k), "log lacks {k}");
        }
    }

    #[test]
    #[ignore = "host: H16/H20"]
    fn host_stale_recovery_and_drop() {
        let _l = host_test_lock();
        let root = test_root();
        let ws = root.join("ws-c");
        let data = root.join("data-c");
        std::fs::create_dir_all(&ws).unwrap();
        let letter = free_letters(1)[0];

        // Drop without explicit teardown cleans up.
        drop(DriveGuard::map(&ws, &data, &letter.to_string()).unwrap());
        assert!(query_target(letter).is_none());
        assert!(!reg_key_exists(&label_key(letter)));

        // Leak the guard: stale mapping + label remain until recovery.
        let g = DriveGuard::map(&ws, &data, &letter.to_string()).unwrap();
        std::mem::forget(g);
        assert!(query_target(letter).is_some());
        assert!(reg_key_exists(&label_key(letter)));
        let rep = recover_stale(&ws, &data);
        println!("letter {letter}: recovery report {rep:?}");
        assert!(rep.unmapped.contains(&letter));
        assert!(rep.labels_removed.contains(&letter));
        assert!(!state_file(&data, letter).exists(), "state file deleted by recovery");
        assert!(query_target(letter).is_none());
        assert!(!reg_key_exists(&label_key(letter)));
    }

    #[test]
    #[ignore = "host: H16/H20"]
    fn host_foreign_mapping_never_removed() {
        let _l = host_test_lock();
        let root = test_root();
        let ws = root.join("ws-d");
        let other_dir = root.join("ws-d-other");
        let data = root.join("data-d");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();
        let letter = free_letters(1)[0];
        let other_n = normalize_workspace(&other_dir).unwrap();
        define(letter, &other_n.to_string_lossy()).unwrap();
        let t = query_target(letter).unwrap();
        println!("letter {letter}: foreign target {t}");

        let rep = recover_stale(&ws, &data);
        assert!(rep.unmapped.is_empty());
        assert_eq!(query_target(letter).as_deref(), Some(t.as_str()));
        // A guard targeting another workspace must not remove it either.
        assert!(unmap_exact(letter, &ws).is_err());
        assert_eq!(query_target(letter).as_deref(), Some(t.as_str()));

        // Test cleans up its own mapping.
        unmap_exact(letter, &other_n).unwrap();
        assert!(query_target(letter).is_none());
    }
}
