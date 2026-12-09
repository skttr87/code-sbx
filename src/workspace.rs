//! Workspace path rules shared by `open`, `shell` and `cleanup-host`: a workspace is `dist\workspace`
//! itself or a folder inside it, with no reparse point that escapes it.

use std::fs;
use std::path::{Path, PathBuf};

use crate::acl::validate_no_escaping_reparse_points;

fn canonical_norm(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = resolved.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

/// Validate that `requested` resolves inside `dist_root\workspace\` with no escaping reparse points.
pub fn validate_workspace_path(dist_root: &Path, requested: &Path) -> Result<PathBuf, String> {
    let ws_root = dist_root.join("workspace");
    if !ws_root.exists() {
        return Err(format!("workspace root `{}` does not exist", ws_root.display()));
    }
    validate_no_escaping_reparse_points(requested, &ws_root)?;
    let canon_ws = canonical_norm(&ws_root);
    let canon_req = fs::canonicalize(requested)
        .map_err(|e| format!("failed to canonicalize `{}`: {e}", requested.display()))?;
    let req_norm = {
        let s = canon_req.to_string_lossy();
        s.strip_prefix(r"\\?\").unwrap_or(&s).trim_end_matches('\\').to_ascii_lowercase()
    };
    if req_norm != canon_ws && !req_norm.starts_with(&format!("{canon_ws}\\")) {
        return Err(format!(
            "workspace path `{}` escapes `{}`",
            requested.display(),
            ws_root.display()
        ));
    }
    Ok(crate::strip_verbatim_prefix(&canon_req))
}

/// `None` = `dist\workspace`; a bare name (no path separator, not absolute) is `dist\workspace\<name>`
/// first, never the current directory first; other relative paths are looked up inside `dist\workspace`
/// when they do not exist as given. The result is always validated by [`validate_workspace_path`].
pub fn resolve_target_workspace(dist_root: &Path, arg: Option<&str>) -> Result<PathBuf, String> {
    let ws_root = dist_root.join("workspace");
    if !ws_root.exists() {
        fs::create_dir_all(&ws_root)
            .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", ws_root.display()))?;
    }

    let candidate = match arg {
        None => ws_root.clone(),
        Some(raw) => {
            let p = PathBuf::from(raw);
            let bare = !p.is_absolute() && !raw.contains(['\\', '/']) && !raw.contains(':');
            if bare {
                ws_root.join(raw)
            } else if p.is_absolute() || p.exists() {
                p
            } else {
                let in_ws = ws_root.join(raw);
                if in_ws.exists() { in_ws } else { p }
            }
        }
    };

    validate_workspace_path(dist_root, &candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_name_is_the_workspace_folder_never_the_current_directory() {
        let dist = crate::env_host_tests::project_tmp(&format!("ws-bare-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dist);
        let _g = crate::env_host_tests::TmpGuard(dist.clone());
        // `src` also exists in the current directory (the project root while tests run)
        assert!(Path::new("src").is_dir());
        fs::create_dir_all(dist.join("workspace").join("src")).unwrap();
        let got = resolve_target_workspace(&dist, Some("src")).unwrap();
        let want = crate::strip_verbatim_prefix(&fs::canonicalize(dist.join("workspace").join("src")).unwrap());
        assert_eq!(got, want);
        // a bare name that is not in the workspace is refused, even though it exists here
        assert!(resolve_target_workspace(&dist, Some("tests")).is_err());
        // an absolute path inside the workspace still works; one outside is refused
        assert_eq!(resolve_target_workspace(&dist, Some(&dist.join("workspace").join("src").to_string_lossy())).unwrap(), want);
        assert!(resolve_target_workspace(&dist, Some(&std::env::current_dir().unwrap().join("src").to_string_lossy())).is_err());
    }
}
