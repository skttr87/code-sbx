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

/// `None` = `dist\workspace`; a relative name is looked up inside `dist\workspace` when it does not
/// exist as given. The result is always validated by [`validate_workspace_path`].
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
            if p.is_absolute() || p.exists() {
                p
            } else {
                let in_ws = ws_root.join(raw);
                if in_ws.exists() { in_ws } else { p }
            }
        }
    };

    validate_workspace_path(dist_root, &candidate)
}
