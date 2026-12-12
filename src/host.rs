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

/// Number of processes attached to this process's console (0 = no console at all).
pub fn console_process_count() -> u32 {
    let mut pids = [0u32; 2];
    unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) }
}

fn is_explorer_launched() -> bool {
    console_process_count() <= 1
}

/// Hidden argument of the detached re-launch (M011 6b). Added last, stripped in `main`.
pub const DETACHED_ARG: &str = "--code-sbx-detached";

/// Removes the detached marker from `args` (program name included); returns whether it was there.
pub fn strip_detached_marker(args: &mut Vec<String>) -> bool {
    let before = args.len();
    args.retain(|a| a != DETACHED_ARG);
    args.len() != before
}

/// Decision: an `open` start whose console belongs to code-sbx alone (double-click, shortcut) is
/// re-launched without a console. `console_count` is the GetConsoleProcessList result; 0 means there
/// is no console already, 2 or more means a terminal. `args` are the arguments after the program name.
pub fn should_detach(console_count: u32, already_detached: bool, args: &[String]) -> bool {
    console_count == 1 && !already_detached && crate::open::is_open_command(args)
}

/// Arguments of the re-launch: the original ones (program name excluded) plus the marker.
pub fn detached_relaunch_args(args: &[String]) -> Vec<String> {
    let mut v = args.to_vec();
    v.push(DETACHED_ARG.to_string());
    v
}

/// Starts this exe again with DETACHED_PROCESS (no console; std handles NUL), same arguments, same
/// working directory and environment. Returns true when the new process runs and this one should exit;
/// false on any failure (the caller then simply goes on with its console).
pub fn relaunch_detached(args: &[String]) -> bool {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    let Ok(exe) = std::env::current_exe() else { return false };
    match Command::new(exe)
        .args(detached_relaunch_args(args))
        .creation_flags(DETACHED_PROCESS)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => {
            // the new process may bring its window to the front
            unsafe { AllowSetForegroundWindow(child.id()) };
            true
        }
        Err(_) => false,
    }
}

/// An error for the user: stderr, and a message box when there is no console to show it
/// (the detached start, M011 6b).
pub fn notify_error(text: &str) {
    eprintln!("{text}");
    if console_process_count() == 0 {
        let t = to_wide(text);
        let title = to_wide("code-sbx");
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
                std::ptr::null_mut(),
                t.as_ptr(),
                title.as_ptr(),
                windows_sys::Win32::UI::WindowsAndMessaging::MB_OK
                    | windows_sys::Win32::UI::WindowsAndMessaging::MB_ICONERROR
                    | windows_sys::Win32::UI::WindowsAndMessaging::MB_SETFOREGROUND,
            );
        }
    }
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

/// What the consent step does (M015 Step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentAction {
    /// `host-changes.log` already records the profile: nothing to ask or write.
    AlreadyRecorded,
    /// The log has no profile line but the profile is registered (it was consented to earlier, the log was lost):
    /// write the line again, silently.
    RecordSilently,
    /// First run (or after `cleanup-host --profile`): the one-time question.
    Ask,
}

/// The decision from the two facts: the log has the profile line, the `CodeSbx.Cmd` profile exists in HKCU.
pub fn consent_decision(log_has_profile_line: bool, profile_exists: bool) -> ConsentAction {
    match (log_has_profile_line, profile_exists) {
        (true, _) => ConsentAction::AlreadyRecorded,
        (false, true) => ConsentAction::RecordSilently,
        (false, false) => ConsentAction::Ask,
    }
}

/// Ensure first-run consent has been granted, register `CodeSbx.Cmd` in `HKCU`,
/// and log the reversible change to `dist\data\host-changes.log`.
pub fn ensure_host_consent_and_register(
    dist_root: &Path,
    consent: ConsentMode,
) -> Result<OwnedSid, String> {
    let log_path = host_changes_log_path(dist_root);
    let already_logged = log_contains_profile(&log_path);
    let action = consent_decision(already_logged, crate::cleanup::appcontainer_profile_exists());

    if action == ConsentAction::Ask && consent == ConsentMode::Interactive {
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
            // several matching lines delete the profile once
            if !deleted_profile && parts.len() >= 2 && parts[0] == "APPCONTAINER_PROFILE" && parts[1] == APPCONTAINER_NAME {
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

#[cfg(test)]
mod consent_tests {
    use super::*;

    #[test]
    fn a_lost_log_with_an_existing_profile_is_recorded_silently_and_only_a_missing_profile_asks() {
        assert_eq!(consent_decision(true, true), ConsentAction::AlreadyRecorded);
        assert_eq!(consent_decision(true, false), ConsentAction::AlreadyRecorded);
        assert_eq!(consent_decision(false, true), ConsentAction::RecordSilently);
        // first run, or after `cleanup-host --profile`: the one-time question, as before
        assert_eq!(consent_decision(false, false), ConsentAction::Ask);
    }
}

#[cfg(test)]
mod detach_tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn only_open_with_a_console_of_its_own_is_detached() {
        // double-click: no arguments, or open
        assert!(should_detach(1, false, &s(&[])));
        assert!(should_detach(1, false, &s(&["open", "proj"])));
        assert!(should_detach(1, false, &s(&["diagnose"])));
        assert!(!should_detach(2, false, &s(&["diagnose"])));
        assert!(!should_detach(1, true, &s(&["diagnose"])));
        assert!(should_detach(1, false, &s(&["--accept-host-changes"])));
        // terminal (shared console), no console at all, or already the detached instance
        assert!(!should_detach(2, false, &s(&[])));
        assert!(!should_detach(3, false, &s(&["open"])));
        assert!(!should_detach(0, false, &s(&[])));
        assert!(!should_detach(1, true, &s(&[])));
        // CLI commands are never detached
        for c in ["setup", "shell", "log", "self-test", "cleanup-host", "logout", "about", "help", "--version", "report"] {
            assert!(!should_detach(1, false, &s(&[c])), "{c}");
        }
    }

    #[test]
    fn the_marker_is_added_on_relaunch_and_stripped_again() {
        let orig = s(&["code-sbx.exe", "open", "my proj"]);
        let rel = detached_relaunch_args(&orig[1..]);
        assert_eq!(rel, s(&["open", "my proj", DETACHED_ARG]));
        let mut args = vec![orig[0].clone()];
        args.extend(rel);
        assert!(strip_detached_marker(&mut args));
        assert_eq!(args, orig);
        assert!(!strip_detached_marker(&mut args));
        // stripped, the argument list is a valid open command again
        assert!(crate::open::is_open_command(&args[1..]));
    }
}
