use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::System::Console::GetConsoleProcessList;
use windows_sys::Win32::UI::WindowsAndMessaging::{IDYES, MB_ICONINFORMATION, MB_YESNO, MessageBoxW};

use crate::appcontainer::{
    APPCONTAINER_NAME, OwnedSid, delete_appcontainer_profile, ensure_appcontainer_profile,
};
use crate::to_wide;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentMode {
    Interactive,
    AcceptHostChanges,
}

pub fn host_changes_log_path(dist_root: &Path) -> PathBuf {
    dist_root.join("data").join("host-changes.log")
}

fn is_explorer_launched() -> bool {
    let mut pids = [0u32; 2];
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    count <= 1
}

fn prompt_user_consent() -> Result<bool, String> {
    let msg = "code-sbx needs to register a per-user Windows AppContainer profile \
               ('CodeSbx.Cmd') in HKCU (no Administrator rights required) and record it in \
               data\\host-changes.log in the code-sbx folder.\n\n\
               You can remove it anytime with: code-sbx.exe cleanup-host --profile\n\n\
               Allow this host registration?";

    if is_explorer_launched() {
        let title_w = to_wide("code-sbx — Host Change Consent");
        let msg_w = to_wide(msg);
        let res = unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                msg_w.as_ptr(),
                title_w.as_ptr(),
                MB_YESNO | MB_ICONINFORMATION,
            )
        };
        return Ok(res == IDYES);
    }

    println!("{msg}");
    print!("Proceed? [y/N]: ");
    io::stdout()
        .flush()
        .map_err(|e| format!("stdout flush failed: {e}"))?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| format!("stdin read failed: {e}"))?;
    let ans = input.trim().to_ascii_lowercase();
    Ok(ans == "y" || ans == "yes")
}

fn log_contains_profile(log_path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(log_path) else {
        return false;
    };
    text.lines()
        .any(|line| line.starts_with(&format!("APPCONTAINER_PROFILE|{APPCONTAINER_NAME}|")))
}

pub(crate) fn append_host_change(log_path: &Path, kind: &str, target: &str, detail: &str) -> Result<(), String> {
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", parent.display()))?;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| format!("open(`{}`) failed: {e}", log_path.display()))?;
    writeln!(f, "{kind}|{target}|{detail}|{ts}")
        .map_err(|e| format!("write(`{}`) failed: {e}", log_path.display()))?;
    Ok(())
}

/// Ensure first-run consent has been granted, register `CodeSbx.Cmd` in `HKCU`,
/// and log the reversible change to `dist\data\host-changes.log`.
pub fn ensure_host_consent_and_register(
    dist_root: &Path,
    consent: ConsentMode,
) -> Result<OwnedSid, String> {
    let log_path = host_changes_log_path(dist_root);
    let already_logged = log_contains_profile(&log_path);

    if !already_logged && consent == ConsentMode::Interactive {
        let allowed = prompt_user_consent()?;
        if !allowed {
            return Err("Host AppContainer registration declined by user.".to_string());
        }
    }

    let (sid, _created_now) = ensure_appcontainer_profile()?;
    if !already_logged {
        let sid_str = sid.to_string_sid()?;
        append_host_change(&log_path, "APPCONTAINER_PROFILE", APPCONTAINER_NAME, &sid_str)?;
    }
    Ok(sid)
}

/// Replay `dist\data\host-changes.log` in reverse and remove `CodeSbx.Cmd` from `HKCU`.
pub fn cleanup_host(dist_root: &Path) -> Result<Vec<String>, String> {
    let log_path = host_changes_log_path(dist_root);
    let mut actions = Vec::new();
    let mut deleted_profile = false;

    if log_path.exists() {
        let content = fs::read_to_string(&log_path)
            .map_err(|e| format!("read(`{}`) failed: {e}", log_path.display()))?;
        for line in content.lines().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split('|').collect();
            if parts.len() >= 2 && parts[0] == "APPCONTAINER_PROFILE" && parts[1] == APPCONTAINER_NAME {
                let removed = delete_appcontainer_profile()?;
                deleted_profile = true;
                if removed {
                    actions.push(format!("Deleted AppContainer profile `{APPCONTAINER_NAME}`"));
                } else {
                    actions.push(format!("AppContainer profile `{APPCONTAINER_NAME}` already absent"));
                }
            }
        }
        fs::remove_file(&log_path)
            .map_err(|e| format!("remove(`{}`) failed: {e}", log_path.display()))?;
        actions.push(format!("Removed `{}`", log_path.display()));
    }

    if !deleted_profile {
        let removed = delete_appcontainer_profile()?;
        if removed {
            actions.push(format!("Deleted AppContainer profile `{APPCONTAINER_NAME}`"));
        }
    }

    Ok(actions)
}
