use std::fs;
use std::path::Path;
use std::process::Command;

/// Relocate all `.venv` directories under `dist_root\workspace\*\.venv`.
/// Rewrites `pyvenv.cfg` (`home`, `executable`, `command`) and safely updates `#!...python.exe`
/// shebangs in `Scripts\*.exe` launchers, or marks `.venv\.codesbx_needs_recreate` (`NEEDS_RECREATE`)
/// if any launcher fails validation.
pub fn relocate_workspace_venvs(dist_root: &Path) -> Result<Vec<String>, String> {
    let ws_root = dist_root.join("workspace");
    if !ws_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut notes = Vec::new();
    let Ok(entries) = fs::read_dir(&ws_root) else {
        return Ok(notes);
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let proj = entry.path();
        if !proj.is_dir() {
            continue;
        }
        let venv_dir = proj.join(".venv");
        let cfg_path = venv_dir.join("pyvenv.cfg");
        if cfg_path.is_file() {
            if let Some(msg) = relocate_single_venv(&venv_dir, &cfg_path, dist_root)? {
                notes.push(msg);
            }
        }
    }
    Ok(notes)
}

/// Relocate a single `.venv` directory using `tools_python_dir` (defaults to `dist_root\tools\python`
/// if present, otherwise keeps existing `home` if it exists).
pub fn relocate_single_venv(
    venv_dir: &Path,
    cfg_path: &Path,
    dist_root: &Path,
) -> Result<Option<String>, String> {
    let text = fs::read_to_string(cfg_path)
        .map_err(|e| format!("read(`{}`) failed: {e}", cfg_path.display()))?;

    let tools_py_dir = dist_root.join("tools").join("python");
    let target_home = if tools_py_dir.join("python.exe").is_file() {
        Some(tools_py_dir)
    } else {
        None
    };

    let expected_venv_py = venv_dir.join("Scripts").join("python.exe");
    let expected_venv_py_str = expected_venv_py.to_string_lossy().to_string();

    let mut changed = false;
    let mut new_lines = Vec::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "home" {
                if let Some(ref th) = target_home {
                    let th_str = th.to_string_lossy();
                    if !val.eq_ignore_ascii_case(&th_str) {
                        new_lines.push(format!("home = {th_str}"));
                        changed = true;
                        continue;
                    }
                }
            } else if key == "executable" {
                if let Some(ref th) = target_home {
                    let th_exe = th.join("python.exe");
                    let th_exe_str = th_exe.to_string_lossy();
                    if !val.eq_ignore_ascii_case(&th_exe_str) {
                        new_lines.push(format!("executable = {th_exe_str}"));
                        changed = true;
                        continue;
                    }
                }
            } else if key == "command" {
                if let Some(ref th) = target_home {
                    let th_exe = th.join("python.exe");
                    let expected_cmd = format!("{} -m venv {}", th_exe.display(), venv_dir.display());
                    if !val.eq_ignore_ascii_case(&expected_cmd) {
                        new_lines.push(format!("command = {expected_cmd}"));
                        changed = true;
                        continue;
                    }
                }
            }
        }
        new_lines.push(line.to_string());
    }

    if changed {
        let mut out = new_lines.join("\n");
        out.push('\n');
        fs::write(cfg_path, out)
            .map_err(|e| format!("write(`{}`) failed: {e}", cfg_path.display()))?;
    }

    let scripts_dir = venv_dir.join("Scripts");
    if !scripts_dir.is_dir() {
        return Ok(None);
    }
    let venv_py3 = scripts_dir.join("python3.exe");
    if expected_venv_py.is_file() && !venv_py3.is_file() {
        let _ = fs::copy(&expected_venv_py, &venv_py3);
    }

    let mut needs_recreate = false;
    let mut launchers_checked = 0usize;
    if let Ok(entries) = fs::read_dir(&scripts_dir) {
        for entry in entries.filter_map(|e| e.ok()) {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !name_lower.ends_with(".exe")
                || name_lower == "python.exe"
                || name_lower == "python3.exe"
                || name_lower == "pythonw.exe"
            {
                continue;
            }
            match rewrite_launcher_shebang(&p, &expected_venv_py_str) {
                Ok(rewritten) => {
                    if rewritten {
                        launchers_checked += 1;
                    }
                    if !validate_zip_eocd(&p) {
                        needs_recreate = true;
                        break;
                    }
                }
                Err(_) => {
                    // Not a shebang launcher or corrupted; if it had a stale path, mark recreate.
                    if let Ok(bytes) = fs::read(&p) {
                        if find_shebang_span(&bytes).is_some() {
                            needs_recreate = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    // Smoke-test pip.exe --version if present and launchers were rewritten
    let pip_exe = scripts_dir.join("pip.exe");
    if !needs_recreate && launchers_checked > 0 && pip_exe.is_file() {
        let ok = Command::new(&pip_exe)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            needs_recreate = true;
        }
    }

    let marker = venv_dir.join(".codesbx_needs_recreate");
    if needs_recreate {
        let _ = fs::write(&marker, "NEEDS_RECREATE\n");
        let msg = format!(
            "[code-sbx venv] NEEDS_RECREATE `{}`: run `python -m venv --clear \"{}\"`",
            venv_dir.display(),
            venv_dir.display()
        );
        eprintln!("{msg}");
        Ok(Some(msg))
    } else {
        if marker.is_file() {
            let _ = fs::remove_file(&marker);
        }
        Ok(None)
    }
}

fn find_shebang_span(data: &[u8]) -> Option<(usize, usize, bool)> {
    // Locate the appended ZIP local file header `PK\x03\x04`
    let pk_pos = data.windows(4).rposition(|w| w == b"PK\x03\x04")?;
    // Scan backwards up to 1024 bytes before PK\x03\x04 for `#!`
    let search_start = pk_pos.saturating_sub(1024);
    let slice = &data[search_start..pk_pos];
    let rel_sb = slice.windows(2).rposition(|w| w == b"#!")?;
    let sb_start = search_start + rel_sb;
    let crlf = pk_pos >= 2 && data[pk_pos - 2] == b'\r' && data[pk_pos - 1] == b'\n';
    let lf = pk_pos >= 1 && data[pk_pos - 1] == b'\n';
    if !lf {
        return None;
    }
    let line_end = if crlf { pk_pos - 2 } else { pk_pos - 1 };
    Some((sb_start, line_end, crlf))
}

fn rewrite_launcher_shebang(exe_path: &Path, new_python_exe: &str) -> Result<bool, String> {
    let bytes = fs::read(exe_path)
        .map_err(|e| format!("read(`{}`) failed: {e}", exe_path.display()))?;
    let Some((sb_start, line_end, _crlf)) = find_shebang_span(&bytes) else {
        return Ok(false);
    };
    let current_shebang = std::str::from_utf8(&bytes[sb_start..line_end]).unwrap_or("");
    let desired = if new_python_exe.contains(' ') {
        format!("#!\"{new_python_exe}\"")
    } else {
        format!("#!{new_python_exe}")
    };
    if current_shebang.eq_ignore_ascii_case(&desired) {
        return Ok(false);
    }

    let mut out = Vec::with_capacity(bytes.len() + desired.len());
    out.extend_from_slice(&bytes[..sb_start]);
    out.extend_from_slice(desired.as_bytes());
    out.extend_from_slice(&bytes[line_end..]);
    fs::write(exe_path, out)
        .map_err(|e| format!("write(`{}`) failed: {e}", exe_path.display()))?;
    Ok(true)
}

fn validate_zip_eocd(exe_path: &Path) -> bool {
    let Ok(bytes) = fs::read(exe_path) else {
        return false;
    };
    let tail_start = bytes.len().saturating_sub(65_557);
    bytes[tail_start..].windows(4).any(|w| w == b"PK\x05\x06")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::current_dir()
            .unwrap()
            .join(".tmp")
            .join(format!("venv-test-{name}-{nanos}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn real_venv_relocates_from_short_to_long_path_with_spaces() {
        let project_venv = std::env::current_dir().unwrap().join(".venv");
        let venv_py = project_venv.join("Scripts").join("python.exe");
        let venv_pip = project_venv.join("Scripts").join("pip.exe");
        let venv_cfg = project_venv.join("pyvenv.cfg");
        assert!(venv_py.is_file() && venv_pip.is_file() && venv_cfg.is_file());

        let root = temp_dir("reloc");
        let short_venv = root.join("a").join(".venv");
        fs::create_dir_all(short_venv.join("Scripts")).unwrap();
        fs::create_dir_all(short_venv.join("Lib").join("site-packages")).unwrap();

        // Seed a realistic short-path .venv using project-local .venv launcher + pyvenv.cfg
        let short_py = short_venv.join("Scripts").join("python.exe");
        let short_pip = short_venv.join("Scripts").join("pip.exe");
        fs::copy(&venv_py, &short_py).unwrap();
        fs::copy(&venv_pip, &short_pip).unwrap();
        let orig_cfg = fs::read_to_string(&venv_cfg).unwrap();
        fs::write(short_venv.join("pyvenv.cfg"), &orig_cfg).unwrap();
        rewrite_launcher_shebang(&short_pip, &short_py.to_string_lossy()).unwrap();

        // Move dist + workspace project to a long path containing spaces
        let long_dist = root.join("moved dist root");
        let fake_tools_py = long_dist.join("tools").join("python");
        fs::create_dir_all(&fake_tools_py).unwrap();
        fs::copy(&venv_py, fake_tools_py.join("python.exe")).unwrap();

        let long_proj = long_dist.join("workspace").join("my project with spaces");
        fs::create_dir_all(&long_proj).unwrap();
        let long_venv = long_proj.join(".venv");
        fs::rename(&short_venv, &long_venv).expect("move venv");

        let notes = relocate_workspace_venvs(&long_dist).expect("relocate");
        let updated_cfg = fs::read_to_string(long_venv.join("pyvenv.cfg")).unwrap();
        assert!(
            updated_cfg.contains(&fake_tools_py.to_string_lossy().to_string()),
            "pyvenv.cfg home must relocate to moved tools\\python: {updated_cfg}"
        );

        let marker = long_venv.join(".codesbx_needs_recreate");
        let moved_pip = long_venv.join("Scripts").join("pip.exe");
        assert!(validate_zip_eocd(&moved_pip), "rewritten launcher PKZIP EOCD must stay intact");
        let pip_bytes = fs::read(&moved_pip).unwrap();
        let expected_shebang = format!(
            "#!\"{}\"",
            long_venv.join("Scripts").join("python.exe").display()
        );
        assert!(
            pip_bytes
                .windows(expected_shebang.len())
                .any(|w| w.eq_ignore_ascii_case(expected_shebang.as_bytes())),
            "moved pip.exe must contain quoted new shebang"
        );
        // Either pip.exe runs (when stdlib is present) or NEEDS_RECREATE marker was cleanly set
        let pip_ok = Command::new(&moved_pip)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(
            pip_ok || marker.is_file(),
            "expected pip.exe --version to succeed or NEEDS_RECREATE marker; notes={notes:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
