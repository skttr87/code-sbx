//! Seeding of the `sbx-shell` MCP server for Antigravity (M009 Step 6b), done at every launch
//! before the IDE server starts:
//!
//! * `sandbox-home\.gemini\config\mcp_config.json`: only `mcpServers.sbx-shell` is added or
//!   replaced; every other server and key stays as it is. A file that is absent or empty gets a
//!   new document. A file that is not a JSON object (or whose `mcpServers` is not an object) is
//!   left untouched and a warning is returned. Antigravity's `config.json` is never touched.
//! * `sandbox-home\.gemini\GEMINI.md`: the global rule text inside a marked block; only that block
//!   is replaced, user text around it stays. Antigravity reads `~/.gemini/GEMINI.md` as a global
//!   rule (vendor changelog inside agy.exe, see knowledge §3). Since M010 Step 7b the block is the
//!   combined `code-sbx` block of `agent_env` (sbx-shell rule first, environment facts when switched
//!   on); the old `code-sbx:sbx-shell` block is migrated in place. The Claude Code facts file is
//!   seeded in the same call.
//!
//! The files are written atomically (temp file + rename) and only when the content changes.
//! Seeding happens whether or not Antigravity is installed yet: the files are inert without it,
//! and the first session after the extension installs agy then already has the tool.

use std::path::{Path, PathBuf};

use crate::jsonc::{extract_field_slice, format_json_string, upsert_top_level_key};
use crate::minijson::Json;

pub const SERVER_NAME: &str = "sbx-shell";
/// The rule text (also the start of the tool descriptions).
pub const RULE_TEXT: &str = "If an `sbx-shell` tool is available, run every shell command with its `run` tool (PowerShell) \
or `run_cmd` (cmd) instead of the built-in command runner, which cannot work inside this code-sbx sandbox. \
Pass cwd as the project folder.";
/// The same idea for the tool descriptions (the tool is, by definition, available there).
pub const TOOL_NOTE: &str = "Run every shell command with this tool (`run` = PowerShell, `run_cmd` = cmd) instead of the \
built-in command runner, which cannot work inside this code-sbx sandbox. Pass cwd as the project folder.";
/// Markers of the separate sbx-shell block written up to M010 Step 7a (migrated by `agent_env`).
pub const BLOCK_BEGIN: &str = "<!-- code-sbx:sbx-shell begin -->";
pub const BLOCK_END: &str = "<!-- code-sbx:sbx-shell end -->";

/// Text of the `sbx-shell` entry (as nested inside `mcpServers`).
pub fn server_entry_json(exe: &Path, drive: &str) -> String {
    format!(
        "{{\n      \"command\": {},\n      \"args\": [\"{}\", \"--drive\", {}]\n    }}",
        format_json_string(&exe.to_string_lossy()),
        crate::mcp_shell::MCP_SHELL_ARG,
        format_json_string(drive)
    )
}

fn member_index(j: &Json) -> std::collections::HashMap<&str, &Json> {
    match j {
        Json::Obj(m) => m.iter().map(|(k, v)| (k.as_str(), v)).collect(),
        _ => std::collections::HashMap::new(),
    }
}

/// Merge the entry into the text of `mcp_config.json`. `Ok(None)` = already as wanted,
/// `Ok(Some(text))` = new content, `Err(why)` = leave the file untouched.
pub fn merge_mcp_config(existing: &str, entry: &str) -> Result<Option<String>, String> {
    let blank = existing.trim().is_empty();
    let old = if blank {
        Json::Obj(Vec::new())
    } else {
        let v = Json::parse(existing).map_err(|e| format!("not valid JSON ({e})"))?;
        if !v.is_object() {
            return Err("the top level is not a JSON object".into());
        }
        v
    };
    if let Some(m) = old.get("mcpServers") {
        if !m.is_object() {
            return Err("`mcpServers` is not a JSON object".into());
        }
    }
    let servers = match extract_field_slice(existing, "mcpServers") {
        Some(slice) => upsert_top_level_key(slice, SERVER_NAME, entry)?,
        None => format!("{{\n    {}: {entry}\n  }}", format_json_string(SERVER_NAME)),
    };
    let merged = upsert_top_level_key(existing, "mcpServers", &servers)?;

    // verify: still valid, our entry is exactly what we wrote, nothing else changed
    let new = Json::parse(&merged).map_err(|e| format!("merge check failed ({e})"))?;
    let want = Json::parse(entry)?;
    let new_servers = new.get("mcpServers");
    if new_servers.and_then(|s| s.get(SERVER_NAME)) != Some(&want) {
        return Err("merge check failed (the sbx-shell entry is not as written)".into());
    }
    // linear: index each member list once (last duplicate wins, as `Json::get` does)
    let (old_top, new_top) = (member_index(&old), member_index(&new));
    for (k, v) in &old_top {
        if *k != "mcpServers" && new_top.get(k) != Some(v) {
            return Err(format!("merge check failed (key `{k}` changed)"));
        }
    }
    if let (Some(os), Some(ns)) = (old_top.get("mcpServers"), new_top.get("mcpServers")) {
        let (old_srv, new_srv) = (member_index(os), member_index(ns));
        for (k, v) in &old_srv {
            if *k != SERVER_NAME && new_srv.get(k) != Some(v) {
                return Err(format!("merge check failed (server `{k}` changed)"));
            }
        }
    }
    Ok((merged != existing).then_some(merged))
}

/// Value seeded as Claude Code's starting permission mode (Manual). Auto mode cannot edit files inside
/// the sandbox yet (anthropics/claude-code#106245).
pub const CLAUDE_START_MODE: &str = "default";

pub fn claude_settings_path(sandbox_home: &Path) -> PathBuf {
    sandbox_home.join(".claude").join("settings.json")
}

/// Merge `permissions.defaultMode` into the text of `sandbox-home\.claude\settings.json`, only when it is
/// not set. `Ok(None)` = nothing to do, `Ok(Some(text))` = new content, `Err(why)` = leave the file alone.
pub fn merge_claude_start_mode(existing: &str) -> Result<Option<String>, String> {
    let mode = format_json_string(CLAUDE_START_MODE);
    if existing.trim().is_empty() {
        return Ok(Some(format!("{{\n  \"permissions\": {{\n    \"defaultMode\": {mode}\n  }}\n}}\n")));
    }
    let old = Json::parse(existing).map_err(|e| format!("not valid JSON ({e})"))?;
    if !old.is_object() {
        return Err("the top level is not a JSON object".into());
    }
    let merged = match old.get("permissions") {
        Some(p) if !p.is_object() => return Err("`permissions` is not a JSON object".into()),
        Some(p) if p.get("defaultMode").is_some() => return Ok(None),
        Some(_) => {
            let slice = extract_field_slice(existing, "permissions").ok_or("cannot locate `permissions`")?;
            let inner = upsert_top_level_key(slice, "defaultMode", &mode)?;
            upsert_top_level_key(existing, "permissions", &inner)?
        }
        None => upsert_top_level_key(existing, "permissions", &format!("{{\n    \"defaultMode\": {mode}\n  }}"))?,
    };
    let new = Json::parse(&merged).map_err(|e| format!("merge check failed ({e})"))?;
    if new.get("permissions").and_then(|p| p.get("defaultMode")).and_then(Json::as_str) != Some(CLAUDE_START_MODE) {
        return Err("merge check failed (defaultMode is not as written)".into());
    }
    let (old_top, new_top) = (member_index(&old), member_index(&new));
    for (k, v) in &old_top {
        if *k != "permissions" && new_top.get(k) != Some(v) {
            return Err(format!("merge check failed (key `{k}` changed)"));
        }
    }
    Ok((merged != existing).then_some(merged))
}

/// Seed Claude Code's starting permission mode (one line for the console/log, `WARNING ...` for problems).
pub fn seed_claude_start_mode(sandbox_home: &Path) -> String {
    let mut out = Vec::new();
    seed_file(
        sandbox_home,
        &claude_settings_path(sandbox_home),
        "Claude Code start mode (Manual)",
        merge_claude_start_mode,
        &mut out,
    );
    out.pop().unwrap_or_default()
}

fn seed_file(
    base: &Path,
    path: &Path,
    what: &str,
    merge: impl Fn(&str) -> Result<Option<String>, String>,
    out: &mut Vec<String>,
) {
    let result = crate::safefs::read_capped(base, path)
        .and_then(|old| match merge(old.as_deref().unwrap_or(""))? {
            None => Ok("already up to date".to_string()),
            Some(new) => crate::safefs::write_atomic(base, path, &new).map(|()| "written".to_string()),
        });
    match result {
        Ok(m) => out.push(format!("{what}: {m} ({})", path.display())),
        Err(e) => out.push(format!("WARNING {what}: left untouched, {e} ({})", path.display())),
    }
}
pub fn mcp_config_path(sandbox_home: &Path) -> PathBuf {
    sandbox_home.join(".gemini").join("config").join("mcp_config.json")
}

pub fn global_rule_path(sandbox_home: &Path) -> PathBuf {
    sandbox_home.join(".gemini").join("GEMINI.md")
}

/// Seed the MCP config, the GEMINI.md block, the Claude Code and the Cline facts files (in this order, one line
/// each). Never fails the launch: the returned lines (`WARNING ...` for problems) are for the console
/// and the log.
pub fn seed_sbx_shell(sandbox_home: &Path, exe: &Path, drive_root: &str, facts: crate::agent_env::Facts) -> Vec<String> {
    let drive = drive_root.trim_end_matches(['\\', '/']);
    let entry = server_entry_json(exe, drive);
    let mut out = Vec::new();
    seed_file(
        sandbox_home,
        &mcp_config_path(sandbox_home),
        "sbx-shell MCP config",
        |old| merge_mcp_config(old, &entry),
        &mut out,
    );
    match crate::agent_env::drive_letter(drive_root) {
        Ok(letter) => {
            let body = crate::agent_env::gemini_body(letter, facts);
            seed_file(
                sandbox_home,
                &global_rule_path(sandbox_home),
                "sbx-shell global rule",
                |old| crate::agent_env::merge_gemini_block(old, &body),
                &mut out,
            );
            out.push(crate::agent_env::seed_claude_rules(sandbox_home, letter, facts));
            out.push(crate::agent_env::seed_cline_rules(sandbox_home, letter, facts));
        }
        Err(e) => out.push(format!("WARNING agent rules: left untouched, {e}")),
    }
    out.push(seed_claude_start_mode(sandbox_home));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: crate::agent_env::Facts = crate::agent_env::Facts { enabled: true, canary: false };

    fn entry() -> String {
        server_entry_json(Path::new(r"D:\dist\tools\code-sbx-probe.exe"), "X:")
    }

    fn parsed(s: &str) -> Json {
        Json::parse(s).unwrap_or_else(|e| panic!("{e}: {s}"))
    }

    fn server(doc: &str, name: &str) -> Option<Json> {
        parsed(doc).get("mcpServers")?.get(name).cloned()
    }

    #[test]
    fn entry_is_the_exe_with_the_hidden_subcommand_and_the_drive() {
        let v = parsed(&entry());
        assert_eq!(v.get("command").unwrap().as_str(), Some(r"D:\dist\tools\code-sbx-probe.exe"));
        let a: Vec<_> = v.get("args").unwrap().as_array().unwrap().iter().filter_map(Json::as_str).collect();
        assert_eq!(a, ["__mcp-shell", "--drive", "X:"]);
    }

    #[test]
    fn config_absent_or_zero_bytes_gets_a_new_document() {
        for existing in ["", "  \r\n"] {
            let out = merge_mcp_config(existing, &entry()).unwrap().expect("written");
            assert!(server(&out, "sbx-shell").is_some(), "{out}");
            assert!(parsed(&out).get("mcpServers").unwrap().is_object());
        }
    }

    #[test]
    fn other_servers_and_keys_are_kept_and_formatting_stays() {
        let existing = "{\n  \"theme\": {\"a\": [1, 2]},\n  \"mcpServers\": {\n    \"other\": {\"command\": \"x\", \"args\": []},\n    \"sbx-shell\": {\"command\": \"old\"}\n  },\n  \"z\": null\n}\n";
        let out = merge_mcp_config(existing, &entry()).unwrap().expect("changed");
        assert_eq!(server(&out, "other"), server(existing, "other"));
        assert_eq!(parsed(&out).get("theme"), parsed(existing).get("theme"));
        assert_eq!(parsed(&out).get("z"), Some(&Json::Null));
        assert_eq!(server(&out, "sbx-shell"), Some(parsed(&entry())));
        assert!(out.contains("\"theme\": {\"a\": [1, 2]}"), "user formatting kept: {out}");
        // a file without mcpServers gets the key, other keys stay
        let out2 = merge_mcp_config("{\"x\": 1}", &entry()).unwrap().unwrap();
        assert_eq!(parsed(&out2).get("x"), parsed("{\"x\":1}").get("x"));
        assert!(server(&out2, "sbx-shell").is_some());
        // empty mcpServers
        let out3 = merge_mcp_config("{\"mcpServers\": {}}", &entry()).unwrap().unwrap();
        assert!(server(&out3, "sbx-shell").is_some());
    }

    #[test]
    fn merge_is_idempotent_and_updates_a_changed_drive() {
        let first = merge_mcp_config("", &entry()).unwrap().unwrap();
        assert_eq!(merge_mcp_config(&first, &entry()).unwrap(), None, "second run changes nothing");
        let other_drive = server_entry_json(Path::new(r"D:\dist\tools\code-sbx-probe.exe"), "Z:");
        let second = merge_mcp_config(&first, &other_drive).unwrap().expect("drive changed");
        assert_eq!(server(&second, "sbx-shell"), Some(parsed(&other_drive)));
        assert_eq!(merge_mcp_config(&second, &other_drive).unwrap(), None);
    }

    #[test]
    fn a_malformed_or_unexpected_file_is_left_untouched() {
        for bad in [
            "not json",
            "[]",
            "\"x\"",
            "null",
            "{\"mcpServers\": ",
            "{\"mcpServers\": []}",
            "{\"mcpServers\": \"x\"}",
            "{\"a\":1,}",
            "{\"mcpServers\":{\"sbx-shell\":{}}} trailing",
            "\u{feff}{}",
        ] {
            assert!(merge_mcp_config(bad, &entry()).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn a_huge_object_is_merged_in_linear_time() {
        // 100k keys (about 1.4 MB): the merge and its check must not be quadratic
        let mut doc = String::from("{\"mcpServers\":{");
        for i in 0..100_000 {
            doc.push_str(&format!("\"s{i}\":{{\"c\":{i}}},"));
        }
        doc.push_str("\"last\":{}},");
        for i in 0..100_000 {
            doc.push_str(&format!("\"k{i}\":{i},"));
        }
        doc.push_str("\"end\":1}");
        let t0 = std::time::Instant::now();
        let out = merge_mcp_config(&doc, &entry()).unwrap().expect("changed");
        let took = t0.elapsed();
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
        assert!(server(&out, "sbx-shell").is_some() && server(&out, "s99999").is_some());
    }

    #[test]
    fn an_oversized_or_linked_file_is_left_untouched_and_reported() {
        let home = std::env::current_dir().unwrap().join(".tmp").join(format!("mcp-seed-big-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let cfg = mcp_config_path(&home);
        std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        let big = format!("{{\"pad\":\"{}\"}}", "x".repeat(300 * 1024));
        std::fs::write(&cfg, &big).unwrap();
        let exe = Path::new(r"D:\dist\tools\code-sbx-probe.exe");
        let out = seed_sbx_shell(&home, exe, r"X:\", Default::default());
        assert!(out[0].starts_with("WARNING") && out[0].contains("larger than 256 KiB"), "{out:?}");
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), big);
        assert!(out[1].contains("written"), "the second file is still seeded: {out:?}");

        // the rule file is a junction to a folder outside the home: refused, nothing written there
        let outside = home.parent().unwrap().join(format!("mcp-seed-out-{}", std::process::id()));
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::remove_file(global_rule_path(&home)).unwrap();
        let gem = home.join(".gemini");
        std::fs::remove_dir_all(&gem).unwrap();
        assert!(crate::safefs::test_support::junction(&gem, &outside));
        let out = seed_sbx_shell(&home, exe, r"X:\", Default::default());
        assert!(out[..2].iter().all(|l| l.starts_with("WARNING") && l.contains("link")), "{out:?}");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "nothing written through the link");
        let _ = std::fs::remove_dir(&gem);
        let _ = std::fs::remove_dir_all(&outside);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn seeding_writes_both_files_keeps_the_rest_and_is_idempotent() {
        let home = std::env::current_dir().unwrap().join(".tmp").join(format!("mcp-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let cfg = mcp_config_path(&home);
        std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        std::fs::write(&cfg, b"").unwrap(); // agy leaves a 0-byte file
        std::fs::write(cfg.parent().unwrap().join("config.json"), b"{\"keep\":1}").unwrap();
        let exe = Path::new(r"D:\dist\tools\code-sbx-probe.exe");

        let first = seed_sbx_shell(&home, exe, r"X:\", ON);
        assert!(first.iter().all(|l| !l.contains("WARNING")), "{first:?}");
        let (c1, g1) = (std::fs::read(&cfg).unwrap(), std::fs::read(global_rule_path(&home)).unwrap());
        assert!(!c1.starts_with(&[0xEF, 0xBB, 0xBF]) && !g1.starts_with(&[0xEF, 0xBB, 0xBF]), "no BOM");
        assert!(server(std::str::from_utf8(&c1).unwrap(), "sbx-shell").is_some());
        let second = seed_sbx_shell(&home, exe, r"X:\", ON);
        assert!(second.iter().all(|l| l.contains("already up to date")), "{second:?}");
        assert_eq!((std::fs::read(&cfg).unwrap(), std::fs::read(global_rule_path(&home)).unwrap()), (c1, g1));
        assert_eq!(std::fs::read(cfg.parent().unwrap().join("config.json")).unwrap(), b"{\"keep\":1}");

        // a malformed file stays byte-identical and is reported
        std::fs::write(&cfg, b"[1,2").unwrap();
        let third = seed_sbx_shell(&home, exe, r"X:\", ON);
        assert!(third[0].starts_with("WARNING"), "{third:?}");
        assert_eq!(std::fs::read(&cfg).unwrap(), b"[1,2");
        let _ = std::fs::remove_dir_all(&home);
    }

    fn mode_of(doc: &str) -> Option<String> {
        parsed(doc).get("permissions")?.get("defaultMode")?.as_str().map(String::from)
    }

    #[test]
    fn claude_start_mode_missing_or_blank_file_gets_a_minimal_file() {
        for existing in ["", " \r\n"] {
            let out = merge_claude_start_mode(existing).unwrap().expect("written");
            assert_eq!(mode_of(&out).as_deref(), Some("default"), "{out}");
        }
    }

    #[test]
    fn claude_start_mode_empty_object_and_other_keys() {
        let out = merge_claude_start_mode("{}").unwrap().unwrap();
        assert_eq!(mode_of(&out).as_deref(), Some("default"));
        let existing = "{\n  \"theme\": {\"a\": [1, 2]},\n  \"permissions\": {\n    \"allow\": [\"Bash(ls)\"]\n  },\n  \"z\": null\n}\n";
        let out = merge_claude_start_mode(existing).unwrap().expect("changed");
        assert_eq!(mode_of(&out).as_deref(), Some("default"));
        assert_eq!(parsed(&out).get("theme"), parsed(existing).get("theme"));
        assert_eq!(parsed(&out).get("z"), Some(&Json::Null));
        assert_eq!(
            parsed(&out).get("permissions").unwrap().get("allow"),
            parsed(existing).get("permissions").unwrap().get("allow")
        );
        assert!(out.contains("\"theme\": {\"a\": [1, 2]}"), "formatting kept: {out}");
        // idempotent
        assert_eq!(merge_claude_start_mode(&out).unwrap(), None);
    }

    #[test]
    fn claude_start_mode_an_existing_value_is_kept() {
        for v in ["\"acceptEdits\"", "\"auto\"", "\"plan\"", "\"default\"", "null"] {
            let existing = format!("{{\"permissions\": {{\"defaultMode\": {v}}}}}");
            assert_eq!(merge_claude_start_mode(&existing).unwrap(), None, "{v}");
        }
    }

    #[test]
    fn claude_start_mode_unexpected_files_are_left_alone() {
        for bad in ["not json", "[]", "\"x\"", "null", "{\"permissions\": ", "{\"permissions\": []}", "{\"permissions\": \"x\"}"] {
            assert!(merge_claude_start_mode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn claude_start_mode_seed_writes_once_and_reports_bad_files() {
        let home = std::env::current_dir().unwrap().join(".tmp").join(format!("mcp-seed-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let p = claude_settings_path(&home);
        let l1 = seed_claude_start_mode(&home);
        assert!(l1.contains("written"), "{l1}");
        assert_eq!(mode_of(&std::fs::read_to_string(&p).unwrap()).as_deref(), Some("default"));
        assert!(seed_claude_start_mode(&home).contains("already up to date"));
        std::fs::write(&p, b"[1,2").unwrap();
        assert!(seed_claude_start_mode(&home).starts_with("WARNING"));
        assert_eq!(std::fs::read(&p).unwrap(), b"[1,2");
        let _ = std::fs::remove_dir_all(&home);
    }
}
