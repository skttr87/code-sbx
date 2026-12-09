//! M011 Step 5: where the code-sbx folder lives. Refuses network locations and system folders, warns for
//! OneDrive-synced folders and very long paths. The decision is a pure function over strings so it is
//! tested without a real network drive.

use std::path::Path;

use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

/// GetDriveTypeW result for a network drive.
const DRIVE_REMOTE: u32 = 4;

use crate::to_wide;

/// Root paths longer than this get a warning (long paths are untested).
pub const LONG_PATH_WARN_CHARS: usize = 120;

#[derive(Debug, PartialEq, Eq)]
pub struct LocationVerdict {
    pub refuse: Option<String>,
    pub warnings: Vec<String>,
}

fn plain(p: &str) -> String {
    let s = p.replace('/', "\\");
    let s = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s
    };
    s.trim_end_matches('\\').to_string()
}

fn is_inside(path_lc: &str, base: &str) -> bool {
    let base_lc = plain(base).to_lowercase();
    !base_lc.is_empty()
        && (path_lc == base_lc || path_lc.starts_with(&format!("{base_lc}\\")))
}

/// UNC path (`\\server\share`, also the `\\?\UNC\` form) or a drive that reports DRIVE_REMOTE.
pub fn is_network_path(path: &str, drive_is_remote: bool) -> bool {
    drive_is_remote || plain(path).starts_with(r"\\")
}

/// Decide for the canonical root `path`. `system_dirs` are Program Files, Program Files (x86) and the
/// Windows folder; `onedrive_dirs` the OneDrive roots. Case-insensitive.
pub fn evaluate_location(
    path: &str,
    drive_is_remote: bool,
    system_dirs: &[String],
    onedrive_dirs: &[String],
) -> LocationVerdict {
    let shown = plain(path);
    let lc = shown.to_lowercase();
    let mut warnings = Vec::new();
    let mut refuse = None;
    if is_network_path(path, drive_is_remote) {
        refuse = Some(
            "code-sbx must run from a local drive; move the folder to e.g. D:\\code-sbx".to_string(),
        );
    } else if system_dirs.iter().any(|d| is_inside(&lc, d)) {
        refuse = Some(
            "code-sbx must not run from Program Files or the Windows folder; move the folder to e.g. D:\\code-sbx"
                .to_string(),
        );
    }
    if onedrive_dirs.iter().any(|d| is_inside(&lc, d)) {
        warnings.push(
            "this folder is inside a OneDrive-synced folder: sign-in tokens would sync to the cloud; move the folder"
                .to_string(),
        );
    }
    if shown.chars().count() > LONG_PATH_WARN_CHARS {
        warnings.push(format!(
            "the folder path is longer than {LONG_PATH_WARN_CHARS} characters; long paths are untested, a shorter path is safer"
        ));
    }
    LocationVerdict { refuse, warnings }
}

fn env_dirs(names: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for n in names {
        if let Some(val) = std::env::var_os(n) {
            let s = val.to_string_lossy().to_string();
            if !s.trim().is_empty() && !v.contains(&s) {
                v.push(s);
            }
        }
    }
    v
}

fn drive_is_remote(canon: &str) -> bool {
    let s = plain(canon);
    let b = s.as_bytes();
    if b.len() < 2 || b[1] != b':' {
        return false;
    }
    let root = to_wide(&format!("{}:\\", b[0] as char));
    unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_REMOTE }
}

/// Check the real folder. `Err` = refuse (one line); `Ok(warnings)` = start, print the warnings.
pub fn check_install_location(dist_root: &Path) -> Result<Vec<String>, String> {
    let canon = std::fs::canonicalize(dist_root)
        .map_err(|e| format!("cannot resolve the code-sbx folder `{}` ({e})", dist_root.display()))?;
    let canon = canon.to_string_lossy().to_string();
    let system = env_dirs(&["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot", "windir"]);
    let onedrive = env_dirs(&["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]);
    let verdict = evaluate_location(&canon, drive_is_remote(&canon), &system, &onedrive);
    match verdict.refuse {
        Some(msg) => Err(msg),
        None => Ok(verdict.warnings),
    }
}

/// The class of an install path for a bug report, without the path itself: length class, OneDrive, drive
/// type (`GetDriveTypeW` value), spaces and non-ASCII characters. Pure.
pub fn describe_location(path: &str, drive_type: u32, onedrive_dirs: &[String]) -> Vec<String> {
    let shown = plain(path);
    let lc = shown.to_lowercase();
    let len = shown.chars().count();
    let drive = match drive_type {
        3 => "local fixed disk",
        2 => "removable drive",
        4 => "network drive",
        5 => "CD/DVD drive",
        6 => "RAM disk",
        _ => "unknown drive type",
    };
    let yn = |b: bool| if b { "yes" } else { "no" };
    vec![
        format!("path length: {} ({} characters; warning above {LONG_PATH_WARN_CHARS})", if len > LONG_PATH_WARN_CHARS { "long" } else { "short" }, len),
        format!("inside a OneDrive folder: {}", yn(onedrive_dirs.iter().any(|d| is_inside(&lc, d)))),
        format!("drive: {drive}{}", if shown.starts_with(r"\\") { " (UNC path)" } else { "" }),
        format!("path has spaces: {}", yn(shown.contains(' '))),
        format!("path has non-ASCII characters: {}", yn(!shown.is_ascii())),
    ]
}

/// [`describe_location`] for the real install folder.
pub fn location_class(dist_root: &Path) -> Vec<String> {
    let canon = std::fs::canonicalize(dist_root).unwrap_or_else(|_| dist_root.to_path_buf());
    let canon = canon.to_string_lossy().to_string();
    let p = plain(&canon);
    let b = p.as_bytes();
    let drive_type = if b.len() >= 2 && b[1] == b':' {
        let root = to_wide(&format!("{}:\\", b[0] as char));
        unsafe { GetDriveTypeW(root.as_ptr()) }
    } else {
        0
    };
    describe_location(&canon, drive_type, &env_dirs(&["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]))
}

/// Check and print the warnings to stderr; `Err` refuses the start.
pub fn enforce_install_location(dist_root: &Path) -> Result<(), String> {
    for w in check_install_location(dist_root)? {
        eprintln!("warning: {w}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys() -> Vec<String> {
        vec![r"C:\Program Files".into(), r"C:\Program Files (x86)".into(), r"C:\Windows".into()]
    }
    fn od() -> Vec<String> {
        vec![r"C:\Users\Ann\OneDrive".into()]
    }

    #[test]
    fn the_location_class_names_no_path() {
        let v = describe_location(r"\\?\D:\code-sbx", 3, &od()).join("\n");
        assert!(v.contains("short") && v.contains("OneDrive folder: no") && v.contains("local fixed disk"), "{v}");
        assert!(!v.contains("code-sbx") && !v.contains("D:"), "{v}");
        let v = describe_location(r"C:\Users\Ann\OneDrive\Mein Ordner\ü", 4, &od()).join("\n");
        assert!(v.contains("OneDrive folder: yes") && v.contains("network drive") && v.contains("spaces: yes") && v.contains("non-ASCII characters: yes"), "{v}");
        assert!(!v.contains("Ann"), "{v}");
        let long = format!(r"D:\{}", "a".repeat(130));
        assert!(describe_location(&long, 3, &[]).join("\n").contains("long"));
    }

    #[test]
    fn network_locations_are_refused() {
        for p in [r"\\srv\share\code-sbx", r"\\?\UNC\srv\share\code-sbx"] {
            let v = evaluate_location(p, false, &sys(), &od());
            assert!(v.refuse.unwrap().contains("local drive"), "{p}");
        }
        let v = evaluate_location(r"Z:\code-sbx", true, &sys(), &od());
        assert!(v.refuse.unwrap().contains("move the folder to e.g. D:\\code-sbx"));
        assert!(evaluate_location(r"D:\code-sbx", false, &sys(), &od()).refuse.is_none());
    }

    #[test]
    fn system_folders_are_refused_case_insensitively() {
        for p in [r"C:\Program Files\code-sbx", r"\\?\c:\program files (x86)\a\b", r"C:\WINDOWS\x", r"C:\Windows"] {
            let v = evaluate_location(p, false, &sys(), &od());
            assert!(v.refuse.unwrap().contains("Program Files or the Windows folder"), "{p}");
        }
        // a sibling with the same prefix is fine
        assert!(evaluate_location(r"C:\Program Files Tools\x", false, &sys(), &od()).refuse.is_none());
        assert!(evaluate_location(r"C:\Windows.old\x", false, &sys(), &od()).refuse.is_none());
    }

    #[test]
    fn onedrive_warns_but_does_not_refuse() {
        let v = evaluate_location(r"\\?\C:\Users\ann\ONEDRIVE\code-sbx", false, &sys(), &od());
        assert!(v.refuse.is_none());
        assert_eq!(v.warnings.len(), 1);
        assert!(v.warnings[0].contains("sign-in tokens would sync to the cloud; move the folder"));
        assert!(evaluate_location(r"C:\Users\Ann\OneDrive2\x", false, &sys(), &od()).warnings.is_empty());
        assert!(evaluate_location(r"C:\x", false, &sys(), &[]).warnings.is_empty());
    }

    #[test]
    fn long_paths_warn_at_121_characters() {
        let ok = format!(r"D:\{}", "a".repeat(117)); // 120 chars
        assert_eq!(ok.len(), 120);
        assert!(evaluate_location(&ok, false, &sys(), &od()).warnings.is_empty());
        let long = format!(r"D:\{}", "a".repeat(118));
        let v = evaluate_location(&long, false, &sys(), &od());
        assert!(v.refuse.is_none());
        assert!(v.warnings[0].contains("longer than 120"));
    }

    #[test]
    fn a_normal_local_folder_is_fine() {
        let v = evaluate_location(r"D:\code-sbx", false, &sys(), &od());
        assert_eq!(v, LocationVerdict { refuse: None, warnings: vec![] });
    }

    #[test]
    fn the_real_project_folder_passes_the_system_check() {
        // runs from the project folder on a local drive (not a system folder)
        let here = std::env::current_dir().unwrap();
        let r = check_install_location(&here);
        assert!(r.is_ok(), "{r:?}");
    }
}
