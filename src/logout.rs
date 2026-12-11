use std::fs;
use std::path::{Path, PathBuf};

/// Delete a file below `base` (the sandbox can plant links there): a link on the path means the
/// file is skipped with a warning, never followed or deleted.
fn remove_if_exists(base: &Path, path: &Path, removed: &mut Vec<PathBuf>) -> Result<(), String> {
    if let Err(e) = crate::safefs::check_no_links(base, path) {
        eprintln!("code-sbx: WARNING `{}` not deleted: {e}", path.display());
        return Ok(());
    }
    if path.is_file() {
        fs::remove_file(path)
            .map_err(|e| format!("failed to remove `{}`: {e}", path.display()))?;
        removed.push(path.to_path_buf());
    }
    Ok(())
}

/// Remove sandbox-scoped credentials strictly inside `dist_root\data\` without touching the host OS.
/// Covers the profile of the IDE session (`data\sandbox-home`, server data in
/// `sandbox-home\ide-server\user-data`) and the older `data\home` / `data\user-data` locations.
pub fn logout_sandbox_data(dist_root: &Path) -> Result<Vec<PathBuf>, String> {
    let data_dir = dist_root.join("data");
    let mut removed = Vec::new();

    for home in [data_dir.join("sandbox-home"), data_dir.join("home")] {
        remove_if_exists(&data_dir, &home.join(".claude").join(".credentials.json"), &mut removed)?;
        remove_if_exists(&data_dir, &home.join(".gemini").join("oauth_creds.json"), &mut removed)?;
        remove_antigravity_tokens(&data_dir, &home.join(".gemini"), &mut removed)?;
    }

    for user_data in [
        data_dir.join("sandbox-home").join("ide-server").join("user-data"),
        data_dir.join("user-data"),
    ] {
        remove_global_storage_state(&data_dir, &user_data, &mut removed)?;
    }

    Ok(removed)
}

/// Antigravity sign-in files below `.gemini` (knowledge section 3): the hub's `jetski-standalone-oauth-token`
/// and the CLI login's `<store>\antigravity-oauth-token` of every store folder (`antigravity`,
/// `antigravity-cli`, ...). Only the files are deleted, link-safe; their contents are never read.
fn remove_antigravity_tokens(base: &Path, gemini: &Path, removed: &mut Vec<PathBuf>) -> Result<(), String> {
    remove_if_exists(base, &gemini.join("jetski-standalone-oauth-token"), removed)?;
    if crate::safefs::check_no_links(base, gemini).is_err() || !gemini.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(gemini).map_err(|e| format!("read_dir(`{}`) failed: {e}", gemini.display()))?;
    let mut stores: Vec<PathBuf> =
        entries.filter_map(|e| e.ok()).filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
    stores.sort();
    for store in stores {
        remove_if_exists(base, &store.join("antigravity-oauth-token"), removed)?;
    }
    Ok(())
}

fn remove_global_storage_state(base: &Path, user_data: &Path, removed: &mut Vec<PathBuf>) -> Result<(), String> {
    let global_storage = user_data.join("User").join("globalStorage");
    if let Err(e) = crate::safefs::check_no_links(base, &global_storage) {
        eprintln!("code-sbx: WARNING `{}` not cleaned: {e}", global_storage.display());
        return Ok(());
    }
    if global_storage.is_dir() {
        let entries = fs::read_dir(&global_storage)
            .map_err(|e| format!("read_dir(`{}`) failed: {e}", global_storage.display()))?;
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("state.vscdb") || name.contains("secret") {
                remove_if_exists(base, &path, removed)?;
            }
        }
    }
    Ok(())
}

/// Run `code-sbx.exe logout`.
pub fn run_logout(dist_root: &Path) -> Result<(), String> {
    // L4: never delete sign-in files under a running session; the lock is held until logout is done
    let _lock = crate::session::SessionLock::acquire().map_err(|e| {
        if e == crate::session::ALREADY_RUNNING {
            "code-sbx is running: close the code-sbx window first, then run logout again".to_string()
        } else {
            e
        }
    })?;
    let removed = logout_sandbox_data(dist_root)?;
    if removed.is_empty() {
        println!("logout: no sandbox credentials found in `{}`.", dist_root.join("data").display());
    } else {
        for p in &removed {
            println!("logout: removed `{}`", p.display());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn logout_refuses_while_a_session_holds_the_lock() {
        let _g = crate::session::session_lock_test_guard();
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dist = std::env::current_dir().unwrap().join(".tmp").join(format!("logout-lock-{nanos}"));
        let cred = dist.join("data").join("sandbox-home").join(".claude").join(".credentials.json");
        fs::create_dir_all(cred.parent().unwrap()).unwrap();
        fs::write(&cred, "{}").unwrap();
        let held = crate::session::SessionLock::acquire().expect("lock");
        let err = run_logout(&dist).unwrap_err();
        assert!(err.contains("close the code-sbx window first"), "{err}");
        assert!(cred.exists(), "nothing deleted while a session runs");
        drop(held);
        run_logout(&dist).unwrap();
        assert!(!cred.exists());
        let _ = fs::remove_dir_all(&dist);
    }

    #[test]
    fn logout_sandbox_data_only_touches_dist_data() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dist = std::env::current_dir()
            .unwrap()
            .join(".tmp")
            .join(format!("logout-test-{nanos}"));

        let claude = dist.join("data").join("home").join(".claude").join(".credentials.json");
        let gemini = dist.join("data").join("home").join(".gemini").join("oauth_creds.json");
        let gs = dist
            .join("data")
            .join("user-data")
            .join("User")
            .join("globalStorage");
        let vscdb = gs.join("state.vscdb");
        let vscdb_bak = gs.join("state.vscdb.backup");
        let keep_settings = dist
            .join("data")
            .join("user-data")
            .join("User")
            .join("settings.json");

        fs::create_dir_all(claude.parent().unwrap()).unwrap();
        fs::create_dir_all(gemini.parent().unwrap()).unwrap();
        fs::create_dir_all(&gs).unwrap();
        fs::write(&claude, "{}").unwrap();
        fs::write(&gemini, "{}").unwrap();
        fs::write(&vscdb, "db").unwrap();
        fs::write(&vscdb_bak, "bak").unwrap();
        fs::write(&keep_settings, "{}").unwrap();
        let gem = dist.join("data").join("home").join(".gemini");
        let agy_tokens = [
            gem.join("jetski-standalone-oauth-token"),
            gem.join("antigravity").join("antigravity-oauth-token"),
            gem.join("antigravity-cli").join("antigravity-oauth-token"),
        ];
        let keep_agy = [gem.join("settings.json"), gem.join("antigravity").join("antigravity_state.pbtxt")];
        for p in agy_tokens.iter().chain(keep_agy.iter()) {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }

        let removed = logout_sandbox_data(&dist).expect("logout");
        assert_eq!(removed.len(), 7);
        for p in &agy_tokens {
            assert!(!p.exists(), "{}", p.display());
        }
        for p in &keep_agy {
            assert!(p.exists(), "other .gemini files stay: {}", p.display());
        }
        assert!(!claude.exists());
        assert!(!gemini.exists());
        assert!(!vscdb.exists());
        assert!(!vscdb_bak.exists());
        assert!(keep_settings.exists());

        let _ = fs::remove_dir_all(&dist);
    }

    #[test]
    fn a_store_folder_that_is_a_link_is_skipped_not_followed() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let top = std::env::current_dir().unwrap().join(".tmp").join(format!("logout-link-{nanos}"));
        let outside = top.join("outside");
        let gem = top.join("dist").join("data").join("sandbox-home").join(".gemini");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&gem).unwrap();
        let victim = outside.join("antigravity-oauth-token");
        fs::write(&victim, "host file").unwrap();
        if !crate::safefs::test_support::junction(&gem.join("antigravity"), &outside) {
            eprintln!("SKIPPED: cannot create a junction here");
            let _ = fs::remove_dir_all(&top);
            return;
        }
        let removed = logout_sandbox_data(&top.join("dist")).expect("logout");
        assert!(removed.is_empty(), "{removed:?}");
        assert!(victim.exists(), "a file behind a planted junction is never deleted");
        let _ = fs::remove_dir(gem.join("antigravity"));
        let _ = fs::remove_dir_all(&top);
    }
}
