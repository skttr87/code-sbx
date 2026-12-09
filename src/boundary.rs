use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::mem::size_of;
use std::path::{Component, Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, CreateHardLinkW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_ID_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, OPEN_EXISTING, VOLUME_NAME_DOS,
};

use crate::config::SandboxConfig;
use crate::jsonc::{extract_field_slice, extract_string_field};
use crate::{OwnedHandle, last_win32_error, to_wide};

pub const DEFAULT_AGENT_RULES_MD: &str = include_str!("../assets/agent-rules.md");

const AI_GITIGNORE_TOKENS: &[&str] = &[
    "claude.md",
    "agents.md",
    "agent.md",
    "gemini.md",
    ".claude",
    ".gemini",
    ".agents",
    ".geminiignore",
    ".claudeignore",
];

fn normalize_dos_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn is_inside(path: &Path, root: &Path) -> bool {
    let p = normalize_dos_path(path);
    let r = normalize_dos_path(root);
    p == r || p.starts_with(&format!("{r}\\"))
}

fn epoch_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Query 128-bit `FILE_ID_INFO` (`VolumeSerialNumber` + 128-bit `FileId`) for ReFS & NTFS hardlink checks.
pub fn file_id_128(path: &Path) -> Result<(u64, [u8; 16]), String> {
    let wide = to_wide(&path.to_string_lossy());
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    let handle = OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("CreateFileW(`{}`) failed: {}", path.display(), last_win32_error()))?;

    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw(),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetFileInformationByHandleEx(FileIdInfo, `{}`) failed: {}",
            path.display(),
            last_win32_error()
        ));
    }
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}

fn create_hardlink(link_path: &Path, existing_path: &Path) -> Result<(), String> {
    if let Some(parent) = link_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", parent.display()))?;
    }
    if link_path.exists() {
        fs::remove_file(link_path)
            .map_err(|e| format!("remove_file(`{}`) failed: {e}", link_path.display()))?;
    }
    let link_w = to_wide(&link_path.to_string_lossy());
    let exist_w = to_wide(&existing_path.to_string_lossy());
    let ok = unsafe { CreateHardLinkW(link_w.as_ptr(), exist_w.as_ptr(), null()) };
    if ok == 0 {
        return Err(format!(
            "CreateHardLinkW(`{}` -> `{}`) failed: {}",
            link_path.display(),
            existing_path.display(),
            last_win32_error()
        ));
    }
    Ok(())
}

/// Seed `dist\agent-rules.md` and hardlink it to the 4 agent rule paths, self-healing if any
/// link was broken (e.g. by an atomic-rename save).
pub fn seed_and_sync_agent_rules(dist_root: &Path, cfg: &SandboxConfig) -> Result<(), String> {
    let master = dist_root.join("agent-rules.md");
    let mut rules_text = DEFAULT_AGENT_RULES_MD.to_string();
    if cfg.agents.confirm_multi_file_edits {
        rules_text.push_str(
            "6. **Multi-File Confirmation**: Wait for user confirmation before making 3+ non-trivial file edits.\n",
        );
    }

    let needs_write = match fs::read_to_string(&master) {
        Ok(existing) => existing != rules_text,
        Err(_) => true,
    };
    if needs_write {
        fs::write(&master, &rules_text)
            .map_err(|e| format!("write(`{}`) failed: {e}", master.display()))?;
    }

    let master_id = file_id_128(&master)?;
    let home = dist_root.join("data").join("home");
    let targets = [
        home.join(".gemini").join("config").join("AGENTS.md"),
        home.join(".gemini").join("AGENTS.md"),
        home.join(".gemini").join("GEMINI.md"),
        home.join(".claude").join("CLAUDE.md"),
    ];

    for target in targets {
        let same_file = if target.is_file() {
            file_id_128(&target).map(|id| id == master_id).unwrap_or(false)
        } else {
            false
        };
        if !same_file {
            create_hardlink(&target, &master)?;
        }
    }
    Ok(())
}

fn canonicalize_existing_or_ancestor(path: &Path) -> Result<PathBuf, String> {
    let mut cur = path.to_path_buf();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent.to_path_buf();
    }

    let wide = to_wide(&cur.to_string_lossy());
    // Open following reparse points so GetFinalPathNameByHandleW returns the real target path.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    let mut resolved = if let Some(h) = OwnedHandle::from_raw(raw) {
        let mut buf = [0u16; 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(h.as_raw(), buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
        };
        if len > 0 && (len as usize) < buf.len() {
            PathBuf::from(crate::from_wide(&buf[..len as usize]))
        } else {
            cur
        }
    } else {
        cur
    };

    // Also check if `path` itself is an unresolvable/dangling reparse point
    if path.exists() {
        let meta_ok = fs::symlink_metadata(path).map(|m| {
            use std::os::windows::fs::MetadataExt;
            (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        });
        if matches!(meta_ok, Ok(true)) {
            let w2 = to_wide(&path.to_string_lossy());
            let r2 = unsafe {
                CreateFileW(
                    w2.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    null_mut(),
                )
            };
            drop(OwnedHandle::from_raw(r2));
        }
    }

    for seg in suffix.into_iter().rev() {
        resolved.push(seg);
    }
    Ok(resolved)
}

fn resolve_lexical(base: &Path, rel: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let combined = if rel.is_absolute() {
        rel.to_path_buf()
    } else {
        base.join(rel)
    };
    for comp in combined.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn log_boundary_event(dist_root: &Path, reason: &str) {
    let data_dir = dist_root.join("data");
    let _ = fs::create_dir_all(&data_dir);
    let log_path = data_dir.join("boundary-audit.log");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = writeln!(f, "[{}] BOUNDARY: {reason}", epoch_millis());
    }
}

/// Evaluate a Claude `PreToolUse` / Gemini `BeforeTool` JSON payload.
/// Returns `Ok(())` (silent exit 0) when allowed, or `Err((exit_code, stderr_msg))`.
pub fn evaluate_hook_json(
    json_str: &str,
    dist_root: &Path,
    project_root: &Path,
    cfg: &SandboxConfig,
) -> Result<(), (i32, String)> {
    let cwd = extract_string_field(json_str, "cwd")
        .map(PathBuf::from)
        .unwrap_or_else(|| project_root.to_path_buf());
    let tool_name = extract_string_field(json_str, "tool_name").unwrap_or_default();
    let tool_input = extract_field_slice(json_str, "tool_input").unwrap_or("{}");

    let target_raw = extract_string_field(tool_input, "file_path")
        .or_else(|| extract_string_field(tool_input, "path"))
        .or_else(|| extract_string_field(tool_input, "notebook_path"))
        .or_else(|| extract_string_field(tool_input, "pattern"));

    let tools_root = dist_root.join("tools");
    let block_code = if cfg.agents.boundary_mode.eq_ignore_ascii_case("warn") {
        0
    } else {
        2
    };

    if let Some(raw_target) = target_raw {
        let trimmed = raw_target.trim();
        if !trimmed.is_empty() && !trimmed.contains('*') && !trimmed.contains('?') {
            let lexical = resolve_lexical(&cwd, Path::new(trimmed));
            let canonical = canonicalize_existing_or_ancestor(&lexical).unwrap_or(lexical);

            let in_project = is_inside(&canonical, project_root);
            let in_tools = is_inside(&canonical, &tools_root);
            if !in_project && !in_tools {
                let reason = format!(
                    "tool `{tool_name}` target `{}` resolves to `{}` outside active project `{}`",
                    trimmed,
                    canonical.display(),
                    project_root.display()
                );
                log_boundary_event(dist_root, &reason);
                return Err((
                    block_code,
                    format!("[code-sbx BOUNDARY] Blocked: {reason}"),
                ));
            }

            // Block adding AI filenames to <project>\.gitignore when hide_ai_traces = true.
            if cfg.agents.hide_ai_traces {
                let is_gitignore = canonical
                    .file_name()
                    .map(|n| n.to_string_lossy().eq_ignore_ascii_case(".gitignore"))
                    .unwrap_or(false);
                let is_write_or_edit = matches!(
                    tool_name.to_ascii_lowercase().as_str(),
                    "write" | "edit" | "multiedit" | "write_file" | "edit_file" | "replace"
                ) || tool_name.is_empty();
                if is_gitignore && is_write_or_edit {
                    let content = extract_string_field(tool_input, "content")
                        .or_else(|| extract_string_field(tool_input, "new_string"))
                        .or_else(|| extract_string_field(tool_input, "Replacement"))
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if let Some(tok) = AI_GITIGNORE_TOKENS.iter().find(|t| content.contains(*t)) {
                        let reason = format!(
                            "refusing to add `{tok}` to `{}`; put AI exclusions in `.git/info/exclude` instead",
                            canonical.display()
                        );
                        log_boundary_event(dist_root, &reason);
                        return Err((
                            2,
                            format!("[code-sbx ZERO-AI-TRACE] {reason}"),
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Entry point for `code-sbx.exe check-boundary`.
pub fn run_check_boundary(dist_root: &Path) -> i32 {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() || input.trim().is_empty() {
        return 0;
    }

    let sandbox_toml = dist_root.join("sandbox.toml");
    let local_toml = dist_root.join("sandbox.local.toml");
    let cfg = if sandbox_toml.is_file() {
        SandboxConfig::load_with_local_override(&sandbox_toml, Some(&local_toml))
            .unwrap_or_else(|_| SandboxConfig::default())
    } else {
        SandboxConfig::default()
    };

    let cwd_now = std::env::current_dir().unwrap_or_else(|_| dist_root.to_path_buf());
    let project_root = crate::shim::resolve_project_root(dist_root, &cwd_now);

    match evaluate_hook_json(&input, dist_root, &project_root, &cfg) {
        Ok(()) => 0,
        Err((code, msg)) => {
            eprintln!("{msg}");
            code
        }
    }
}

/// Entry point for `code-sbx.exe audit [--clear]`.
pub fn run_audit(dist_root: &Path, clear: bool) -> i32 {
    let logs = [
        dist_root.join("data").join("boundary-audit.log"),
        dist_root.join("sandbox-data").join("boundary-audit.log"),
    ];
    if clear {
        for p in &logs {
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
        println!("audit: cleared boundary audit logs.");
        return 0;
    }

    let mut lines = Vec::new();
    for p in &logs {
        if let Ok(text) = fs::read_to_string(p) {
            for line in text.lines() {
                if !line.trim().is_empty() {
                    lines.push(line.to_string());
                }
            }
        }
    }
    if lines.is_empty() {
        println!("audit: no boundary events recorded.");
    } else {
        // sandbox-data\boundary-audit.log is sandbox-writable: no terminal escapes or bidi tricks on the host console
        for line in lines {
            println!("{}", crate::console_safe(&line));
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::current_dir()
            .unwrap()
            .join(".tmp")
            .join(format!("boundary-test-{name}-{nanos}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn hardlink_shares_128bit_file_id_and_self_heals_atomic_rename() {
        let dist = temp_dir("hardlink");
        let cfg = SandboxConfig::default();
        seed_and_sync_agent_rules(&dist, &cfg).expect("seed rules");

        let master = dist.join("agent-rules.md");
        let claude = dist.join("data").join("home").join(".claude").join("CLAUDE.md");
        let master_id = file_id_128(&master).unwrap();
        assert_eq!(file_id_128(&claude).unwrap(), master_id);

        // Simulate atomic-rename save breaking the hardlink on CLAUDE.md
        let tmp = dist.join("data").join("home").join(".claude").join("CLAUDE.md.tmp");
        fs::write(&tmp, "broken").unwrap();
        fs::rename(&tmp, &claude).unwrap();
        assert_ne!(file_id_128(&claude).unwrap(), master_id);

        // Re-sync self-heals the hardlink
        seed_and_sync_agent_rules(&dist, &cfg).expect("self-heal");
        assert_eq!(file_id_128(&claude).unwrap(), master_id);

        let _ = fs::remove_dir_all(&dist);
    }

    #[test]
    fn evaluate_hook_allows_in_project_and_blocks_escape_and_gitignore_ai_leak() {
        let dist = temp_dir("hook");
        let proj = dist.join("workspace").join("proj-a");
        let sibling = dist.join("workspace").join("proj-b");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        let cfg = SandboxConfig::default();

        let in_proj = format!(
            r#"{{"cwd": "{}", "tool_name": "Write", "tool_input": {{"file_path": "src/main.rs", "content": "fn main() {{}}"}}}}"#,
            proj.to_string_lossy().replace('\\', "\\\\")
        );
        assert!(evaluate_hook_json(&in_proj, &dist, &proj, &cfg).is_ok());

        let escape_sib = format!(
            r#"{{"cwd": "{}", "tool_name": "Read", "tool_input": {{"file_path": "../proj-b/secret.txt"}}}}"#,
            proj.to_string_lossy().replace('\\', "\\\\")
        );
        let err = evaluate_hook_json(&escape_sib, &dist, &proj, &cfg).unwrap_err();
        assert_eq!(err.0, 2);
        assert!(dist.join("data").join("boundary-audit.log").is_file());

        let ai_gitignore = format!(
            r#"{{"cwd": "{}", "tool_name": "Write", "tool_input": {{"file_path": ".gitignore", "content": "CLAUDE.md\n.claude/\n"}}}}"#,
            proj.to_string_lossy().replace('\\', "\\\\")
        );
        let err_gi = evaluate_hook_json(&ai_gitignore, &dist, &proj, &cfg).unwrap_err();
        assert_eq!(err_gi.0, 2);
        assert!(err_gi.1.contains(".git/info/exclude"));

        let _ = fs::remove_dir_all(&dist);
    }
}
