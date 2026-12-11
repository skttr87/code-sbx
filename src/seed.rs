use std::fs;
use std::path::Path;

use crate::boundary::seed_and_sync_agent_rules;
use crate::config::SandboxConfig;
use crate::jsonc::{format_json_string, remove_top_level_string_if, upsert_top_level};

fn to_forward_slashes(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.replace('\\', "/")
}

/// The key Step 2 used to seed with the drive root. It is no longer set: a terminal then starts in the
/// folder the IDE has open (VS Code's default), not at `X:\`.
const LEGACY_TERMINAL_CWD_KEY: &str = "terminal.integrated.cwd";

/// Whether `v` is exactly what Step 2 seeded for THIS session: the root of the current drive (`drive_root`,
/// e.g. `X:\`, any letter case). A value the user set (`C:\dev`, `X:\prj`, `${workspaceFolder}`, another
/// drive root such as `D:\`, ...) is different and stays.
fn is_seeded_drive_root(v: &str, drive_root: &str) -> bool {
    let b = v.as_bytes();
    b.len() == 3 && b[0].is_ascii_alphabetic() && &b[1..] == b":\\" && v.eq_ignore_ascii_case(drive_root)
}

/// Our managed keys in the IDE server's User and Machine settings (M009 Step 2). Every other key
/// and every comment of an existing file is kept. `terminal.integrated.env.windows` is not set:
/// the server (and with it the pty host) already runs with the sandbox environment.
/// A `terminal.integrated.cwd` that still holds the root of the current drive (what we seeded) is removed (a value the
/// user set stays); the key is not seeded any more.
///
/// Terminal clipboard: VS Code's own right-click paste calls the blocked `clipboard.readText`, so
/// `rightClickBehavior` is `"nothing"` (the host-mediated paste of the window does the paste) and
/// `copyOnSelection` makes select + right-click behave like Windows Terminal.
pub fn merge_ide_settings(existing: &str, drive_root: &str) -> Result<String, String> {
    let (existing, _) = remove_top_level_string_if(existing, LEGACY_TERMINAL_CWD_KEY, |v| is_seeded_drive_root(v, drive_root))?;
    let existing = existing.as_str();
    let root = format_json_string(drive_root);
    let off = format_json_string("off");
    let none = format_json_string("none");
    let nothing = format_json_string("nothing");
    let merged = upsert_top_level(
        existing,
        &[
            ("terminal.integrated.windowsUseConptyDll", "true"),
            ("terminal.integrated.rightClickBehavior", &nothing),
            ("terminal.integrated.copyOnSelection", "true"),
            ("update.mode", &none),
            ("extensions.autoUpdate", "false"),
            ("extensions.autoCheckUpdates", "false"),
            ("telemetry.telemetryLevel", &off),
            ("files.dialog.defaultPath", &root),
        ],
    )?;
    // M012 Step 1C: a PowerShell terminal profile that applies the session proxy. Seeded only while the user
    // has neither a profile list nor a default profile of their own (their choice stays).
    let has = |k| crate::jsonc::extract_field_slice(&merged, k).is_some();
    if has(PROFILES_KEY) || has(DEFAULT_PROFILE_KEY) {
        return upgrade_old_ps_profile(merged, OLD_PS_TERMINAL_COMMANDS);
    }
    upsert_top_level(
        &merged,
        &[(PROFILES_KEY, &ps_terminal_profiles_json()), (DEFAULT_PROFILE_KEY, &format_json_string(PS_PROFILE_NAME))],
    )
}

const PROFILES_KEY: &str = "terminal.integrated.profiles.windows";
const DEFAULT_PROFILE_KEY: &str = "terminal.integrated.defaultProfile.windows";
const PS_PROFILE_NAME: &str = "PowerShell (code-sbx)";
/// Session environment variable that holds the full path of the IDE server's own PowerShell shell-integration
/// script (set when the server starts, see `ide_server`).
pub const PS_INTEGRATION_ENV: &str = "CODESBX_PS_INTEGRATION";

/// Windows PowerShell 5.1 has no per-user profile in the sandbox, so the IDE terminal gets the default proxy
/// (`netcheck::PS_PROXY_PRELUDE`, a no-op without HTTP_PROXY) from the command line. VS Code injects its shell
/// integration only for a PowerShell started without custom arguments, so the same command line loads the
/// server's own script. The script text is run with Invoke-Expression, not dot-sourced: the sandbox has no
/// per-user policy, so Windows PowerShell's default execution policy (Restricted) refuses script files and
/// the policy is left alone. Without the injected nonce the terminal marks command lines as untrusted; prompt and
/// command marks still work.
pub fn ps_terminal_command() -> String {
    format!(
        "{}try{{if($env:{PS_INTEGRATION_ENV}){{Invoke-Expression ([IO.File]::ReadAllText($env:{PS_INTEGRATION_ENV}))}}}}catch{{}}",
        crate::netcheck::PS_PROXY_PRELUDE
    )
}

/// `{"PowerShell (code-sbx)": {path, args, icon}}` (the value of [`PROFILES_KEY`]).
fn ps_terminal_profiles_json() -> String {
    ps_terminal_profiles_json_for(&ps_terminal_command())
}

fn ps_terminal_profiles_json_for(command: &str) -> String {
    format!(
        "{{\n    {}: {{\n      \"path\": {},\n      \"args\": [\"-NoLogo\", \"-NoExit\", \"-Command\", {}],\n      \"icon\": \"terminal-powershell\"\n    }}\n  }}",
        format_json_string(PS_PROFILE_NAME),
        format_json_string(&crate::system_powershell().to_string_lossy()),
        format_json_string(command),
    )
}

/// Earlier values of [`ps_terminal_command`] that code-sbx seeded (add the old text here whenever the command
/// changes). A profile list that is exactly one of those seeds is replaced by the current one; anything the
/// user edited stays. (Empty: the command has not changed since it was first seeded.)
const OLD_PS_TERMINAL_COMMANDS: &[&str] = &[];

fn upgrade_old_ps_profile(merged: String, old_commands: &[&str]) -> Result<String, String> {
    let current = ps_terminal_profiles_json();
    let is_old = crate::jsonc::extract_field_slice(&merged, PROFILES_KEY)
        .is_some_and(|s| s != current && old_commands.iter().any(|c| s == ps_terminal_profiles_json_for(c)));
    if !is_old {
        return Ok(merged);
    }
    upsert_top_level(&merged, &[(PROFILES_KEY, &current)])
}

/// Defaults handed to the web workbench as `configurationDefaults` (key, JSON value). Measured in the served
/// workbench (VSCodium 1.143): User settings live in the browser (IndexedDB, `vscode-userdata`), and the
/// server's Machine settings only count for machine, window and resource scope, so APPLICATION-scope keys
/// (`update.mode`, `extensions.autoUpdate`, `extensions.autoCheckUpdates`, `window.menuBarVisibility`) written
/// to the files above are ignored. A default is honoured at any scope and a change the user makes persists.
/// The first four stay off at every start unless the user turns them on in the workbench; the rest are
/// only starting values. `search.exclude` replaces the workspace `.ignore` we used to write (the workbench
/// MERGES an object default with the built-in one, so `**/node_modules`, `**/bower_components` and
/// `**/*.code-search` stay; measured in the served workbench, 1.143).
pub const WEB_DEFAULTS: &[(&str, &str)] = &[
    ("update.mode", "\"none\""),
    ("extensions.autoUpdate", "\"off\""),
    ("extensions.autoCheckUpdates", "false"),
    ("telemetry.telemetryLevel", "\"off\""),
    ("window.menuBarVisibility", "\"classic\""),
    ("workbench.colorTheme", "\"Dark 2026\""),
    (
        "search.exclude",
        "{\"**/.venv\":true,\"**/__pycache__\":true,\"**/*.pyc\":true,\"**/target\":true,\"**/dist\":true}",
    ),
];

/// `{"key":value,...}` of [`WEB_DEFAULTS`] (valid JSON and valid JavaScript).
pub fn web_defaults_json() -> String {
    let items: Vec<String> = WEB_DEFAULTS.iter().map(|(k, v)| format!("{}:{v}", format_json_string(k))).collect();
    format!("{{{}}}", items.join(","))
}

const WEB_DEFAULTS_JS: &str = r#"
;(function () {
'use strict';
try {
  if (location.origin !== '__IDE_ORIGIN__' || window.top !== window) { return; }
  var defaults = __DEFAULTS__;
  var proto = Element.prototype;
  var orig = proto.getAttribute;
  var reported = false;
  // one data-free report to the host (fixed shape, see parse_defaults_message)
  function report(applied, reason) {
    if (reported) { return; }
    reported = true;
    try {
      var m = { type: 'codesbx-defaults', applied: applied };
      if (!applied) { m.reason = reason; }
      window.chrome.webview.postMessage(m);
    } catch (e) {}
  }
  // the workbench reads its construction options once from this element; add our defaults to them
  proto.getAttribute = function (name) {
    var v = orig.apply(this, arguments);
    try {
      if (name === 'data-settings' && this.id === 'vscode-workbench-web-configuration' && typeof v === 'string') {
        proto.getAttribute = orig;
        try {
          var cfg = JSON.parse(v);
          var d = cfg.configurationDefaults || {};
          for (var k in defaults) { if (!(k in d)) { d[k] = defaults[k]; } }
          cfg.configurationDefaults = d;
          var out = JSON.stringify(cfg);
          report(true);
          return out;
        } catch (e) { report(false, 'parse'); }
      }
    } catch (e) { proto.getAttribute = orig; }
    return v;
  };
  // the element was never read in time: say so
  document.addEventListener('DOMContentLoaded', function () {
    setTimeout(function () { if (!reported) { proto.getAttribute = orig; report(false, 'timeout'); } }, __TIMEOUT_MS__);
  });
} catch (e) {}
})();
"#;

/// Milliseconds after DOMContentLoaded without a read of the configuration element before "not applied" is reported.
const WEB_DEFAULTS_TIMEOUT_MS: u32 = 8000;

/// What the defaults script reported (the only shapes the host accepts, in this exact form).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultsOutcome {
    Applied,
    /// reason class: `timeout` (element never read) or `parse` (its JSON did not parse)
    NotApplied(&'static str),
}

/// Parse the exact message the defaults script posts; anything else (extra keys, other order, other reason) is `None`.
pub fn parse_defaults_message(json: &str) -> Option<DefaultsOutcome> {
    const HEAD: &str = "{\"type\":\"codesbx-defaults\",\"applied\":";
    let rest = json.strip_prefix(HEAD)?;
    if rest == "true}" {
        return Some(DefaultsOutcome::Applied);
    }
    match rest {
        "false,\"reason\":\"timeout\"}" => Some(DefaultsOutcome::NotApplied("timeout")),
        "false,\"reason\":\"parse\"}" => Some(DefaultsOutcome::NotApplied("parse")),
        _ => None,
    }
}

/// True when `json` starts like a defaults report (routes it to the strict parser, never to the page-message record).
pub fn is_defaults_candidate(json: &str) -> bool {
    json.starts_with("{\"type\":\"codesbx-defaults\"")
}
/// The script added with the other document scripts: in the top-level IDE document only, it adds
/// [`WEB_DEFAULTS`] to the workbench's `configurationDefaults` (one read of the configuration element).
pub fn web_defaults_script(ide_origin: &str) -> String {
    WEB_DEFAULTS_JS
        .replace("__IDE_ORIGIN__", ide_origin.trim_end_matches('/'))
        .replace("__DEFAULTS__", &web_defaults_json())
        .replace("__TIMEOUT_MS__", &WEB_DEFAULTS_TIMEOUT_MS.to_string())
}

/// Read ``file`` (below ``base``, link-safe, size-capped), apply ``merge``, write it back atomically.
/// An absent file starts as `{}`. A file that cannot be read safely (link, too big, not UTF-8,
/// locked) or merged is left untouched and a warning is printed; the launch goes on.
fn merge_json_file(
    base: &Path,
    file: &Path,
    what: &str,
    merge: impl FnOnce(&str) -> Result<String, String>,
) {
    let result = crate::safefs::read_capped(base, file).and_then(|old| {
        let merged = merge(old.as_deref().unwrap_or("{\n}\n"))?;
        crate::safefs::write_atomic(base, file, &merged)
    });
    if let Err(e) = result {
        eprintln!("code-sbx: WARNING {what}: left untouched, {e} ({})", file.display());
    }
}

/// Write the managed keys into `<user_data_dir>\User\settings.json` and `...\Machine\settings.json`
/// (both below `base`, the sandbox home).
pub fn seed_ide_settings(base: &Path, user_data_dir: &Path, drive_root: &str) -> Result<(), String> {
    for sub in ["User", "Machine"] {
        let dir = user_data_dir.join(sub);
        crate::safefs::ensure_dir(base, &dir)?;
        merge_json_file(base, &dir.join("settings.json"), "IDE settings", |old| {
            merge_ide_settings(old, drive_root)
        });
    }
    Ok(())
}

/// `base` is the folder that holds `home_dir` (`data` or `sandbox-data`); the sandbox can write below it,
/// so every folder and file the host writes there is link-safe (no reparse point on the path, atomic write).
fn seed_git_config_for_home(
    dist_root: &Path,
    base: &Path,
    home_dir: &Path,
    cfg: &SandboxConfig,
) -> Result<(), String> {
    let git_ignore_dir = home_dir.join(".config").join("git");
    crate::safefs::ensure_dir(base, &git_ignore_dir)?;

    let ignore_path = git_ignore_dir.join("ignore");
    let mut ignore_lines = vec![
        ".venv/",
        "__pycache__/",
        "node_modules/",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "uv.lock",
        "poetry.lock",
        "Cargo.lock",
    ];
    if cfg.agents.hide_ai_traces {
        ignore_lines.extend([
            "AGENTS.md",
            "agent.md",
            "CLAUDE.md",
            "GEMINI.md",
            ".claude/",
            ".gemini/",
            ".agents/",
            ".agent/",
            ".claudeignore",
            ".geminiignore",
            ".ignore",
        ]);
    }
    let mut ignore_body = ignore_lines.join("\n");
    ignore_body.push('\n');
    crate::safefs::write_atomic(base, &ignore_path, &ignore_body)?;

    let hooks_empty = dist_root.join("tools").join("git-hooks-empty");
    fs::create_dir_all(&hooks_empty)
        .map_err(|e| format!("create_dir_all(`{}`) failed: {e}", hooks_empty.display()))?;

    let safe_dir = format!("{}/workspace/*", to_forward_slashes(dist_root));
    let excludes_fwd = to_forward_slashes(&ignore_path);
    let hooks_fwd = to_forward_slashes(&hooks_empty);

    let mut gitcfg = String::new();
    if !cfg.identity.git_name.trim().is_empty() || !cfg.identity.git_email.trim().is_empty() {
        gitcfg.push_str("[user]\n");
        if !cfg.identity.git_name.trim().is_empty() {
            gitcfg.push_str(&format!("\tname = {}\n", cfg.identity.git_name.trim()));
        }
        if !cfg.identity.git_email.trim().is_empty() {
            gitcfg.push_str(&format!("\temail = {}\n", cfg.identity.git_email.trim()));
        }
    }
    gitcfg.push_str("[core]\n");
    gitcfg.push_str(&format!("\texcludesFile = {excludes_fwd}\n"));
    gitcfg.push_str("\tsymlinks = false\n");
    gitcfg.push_str(&format!("\thooksPath = {hooks_fwd}\n"));
    gitcfg.push_str("[safe]\n");
    gitcfg.push_str(&format!("\tdirectory = {safe_dir}\n"));

    let gitconfig_path = home_dir.join(".gitconfig");
    crate::safefs::write_atomic(base, &gitconfig_path, &gitcfg)
}

/// What earlier versions wrote to `workspace\.ignore` (the only content ever written, M004 on).
const OLD_WORKSPACE_IGNORE: &str = ".venv/\n__pycache__/\nnode_modules/\n*.pyc\ntarget/\ndist/\n";

/// The search excludes are IDE defaults now ([`WEB_DEFAULTS`]). A `workspace\.ignore` that is exactly what
/// we wrote is removed (link-safe, best effort); any other content, or a link, is the user's and stays.
/// Called at every launch (host side, before the sandbox starts a process). Returns a line for
/// `security.log` when the file was removed or could not be handled; `None` when there was nothing to do.
pub fn remove_old_workspace_ignore(dist_root: &Path) -> Option<String> {
    let ws_dir = dist_root.join("workspace");
    if !ws_dir.is_dir() {
        return None;
    }
    let ignore_path = ws_dir.join(".ignore");
    match crate::safefs::remove_if_owned(&ws_dir, &ignore_path, |t| t == OLD_WORKSPACE_IGNORE) {
        Ok(Some(true)) => Some(format!("removed the old workspace .ignore written by earlier code-sbx versions ({}); search excludes are IDE defaults now", ignore_path.display())),
        Ok(_) => None,
        Err(e) => Some(format!("workspace .ignore left untouched, {e} ({})", ignore_path.display())),
    }
}
fn seed_agent_hooks(dist_root: &Path, cfg: &SandboxConfig) -> Result<(), String> {
    let exe_path = dist_root.join("code-sbx.exe");
    let hook_cmd = format!(
        "{} check-boundary",
        format_json_string(&exe_path.to_string_lossy())
            .trim_matches('"')
    );
    let hook_cmd_quoted = format!("\"{}\" check-boundary", exe_path.to_string_lossy().replace('\\', "\\\\"));
    let _ = hook_cmd;

    // Claude Code: dist\data\home\.claude\settings.json
    let base = dist_root.join("data").join("home");
    let claude_dir = base.join(".claude");
    crate::safefs::ensure_dir(&base, &claude_dir)?;
    let claude_settings = claude_dir.join("settings.json");
    let claude_hooks = format!(
        "{{\n    \"PreToolUse\": [\n      {{\n        \"matcher\": \"*\",\n        \"hooks\": [\n          {{\n            \"type\": \"command\",\n            \"command\": \"{hook_cmd_quoted}\"\n          }}\n        ]\n      }}\n    ]\n  }}"
    );
    let claude_attr = "{\n    \"commit\": \"\",\n    \"pr\": \"\"\n  }";
    let effort_val = format_json_string("medium");
    let mut claude_entries: Vec<(&str, &str)> = vec![
        ("effortLevel", &effort_val),
        ("hooks", &claude_hooks),
    ];
    if cfg.agents.hide_ai_traces {
        claude_entries.push(("includeCoAuthoredBy", "false"));
        claude_entries.push(("attribution", claude_attr));
    }
    merge_json_file(&base, &claude_settings, "Claude Code settings", |old| upsert_top_level(old, &claude_entries));

    // Gemini CLI: dist\data\home\.gemini\settings.json
    let gemini_dir = base.join(".gemini");
    crate::safefs::ensure_dir(&base, &gemini_dir)?;
    let gemini_settings = gemini_dir.join("settings.json");
    let gemini_hooks = format!(
        "{{\n    \"BeforeTool\": [\n      {{\n        \"matcher\": \"*\",\n        \"hooks\": [\n          {{\n            \"type\": \"command\",\n            \"command\": \"{hook_cmd_quoted}\"\n          }}\n        ]\n      }}\n    ]\n  }}"
    );
    merge_json_file(&base, &gemini_settings, "Gemini CLI settings", |old| {
        upsert_top_level(old, &[("hooks", &gemini_hooks)])
    });
    Ok(())
}

/// Seed all hardened configuration files inside `dist_root`.
/// Never modifies VSCodium's `product.json` or any `<project>\.gitignore`.
pub fn seed_all(dist_root: &Path, cfg: &SandboxConfig) -> Result<(), String> {
    // `data` and `sandbox-data` (legacy Tier-2 scratch, still used for the boundary audit log) have
    // sandbox-writable parts: every folder and file below them is created link-safe.
    for base in [dist_root.join("data"), dist_root.join("sandbox-data")] {
        for rel in [
            Path::new("tmp"),
            Path::new("appdata").join("Roaming").as_path(),
            Path::new("appdata").join("Local").as_path(),
        ] {
            crate::safefs::ensure_dir(&base, &base.join(rel))?;
        }
    }
    let sandbox_data = dist_root.join("sandbox-data");
    for cache in ["pip-cache", "npm-cache"] {
        crate::safefs::ensure_dir(&sandbox_data, &sandbox_data.join(cache))?;
    }

    let data = dist_root.join("data");
    seed_git_config_for_home(dist_root, &data, &data.join("home"), cfg)?;
    seed_git_config_for_home(dist_root, &sandbox_data, &sandbox_data.join("home"), cfg)?;
    seed_agent_hooks(dist_root, cfg)?;
    seed_and_sync_agent_rules(dist_root, cfg)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn defaults_message_accepts_only_the_exact_shapes() {
        use super::{parse_defaults_message as p, DefaultsOutcome as O};
        assert_eq!(p("{\"type\":\"codesbx-defaults\",\"applied\":true}"), Some(O::Applied));
        assert_eq!(
            p("{\"type\":\"codesbx-defaults\",\"applied\":false,\"reason\":\"timeout\"}"),
            Some(O::NotApplied("timeout"))
        );
        assert_eq!(
            p("{\"type\":\"codesbx-defaults\",\"applied\":false,\"reason\":\"parse\"}"),
            Some(O::NotApplied("parse"))
        );
        for bad in [
            "",
            "{\"type\":\"codesbx-defaults\"}",
            "{\"type\":\"codesbx-defaults\",\"applied\":true,\"x\":1}",
            "{\"type\":\"codesbx-defaults\",\"applied\":false}",
            "{\"type\":\"codesbx-defaults\",\"applied\":false,\"reason\":\"<script>\"}",
            "{\"applied\":true,\"type\":\"codesbx-defaults\"}",
            "{\"type\":\"codesbx-defaults\",\"applied\":true} ",
            "{\"type\":\"codesbx-defaults\",\"applied\":\"true\"}",
        ] {
            assert_eq!(p(bad), None, "{bad}");
        }
        assert!(super::is_defaults_candidate("{\"type\":\"codesbx-defaults\",\"x\":1}"));
        assert!(!super::is_defaults_candidate("{\"type\":\"codesbx-theme\"}"));
    }

    #[test]
    fn defaults_script_reports_and_has_a_timeout() {
        let s = super::web_defaults_script("https://127.0.0.1:1/");
        assert!(s.contains("codesbx-defaults") && s.contains("DOMContentLoaded") && s.contains("8000"));
        assert!(!s.contains("__IDE_ORIGIN__") && !s.contains("__DEFAULTS__") && !s.contains("__TIMEOUT_MS__"));
    }

    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::current_dir()
            .unwrap()
            .join(".tmp")
            .join(format!("seed-test-{name}-{nanos}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    use std::path::PathBuf;

    #[test]
    fn ide_settings_set_managed_keys_and_keep_the_rest() {
        let existing = "{\n  // mine\n  \"editor.tabSize\": 4,\n  \"update.mode\": \"start\",\n  \"files.dialog.defaultPath\": \"C:\\\\x\"\n}\n";
        let m = merge_ide_settings(existing, "X:\\").unwrap();
        assert!(m.contains("// mine") && m.contains("\"editor.tabSize\": 4"), "{m}");
        for want in [
            "\"terminal.integrated.windowsUseConptyDll\": true",
            "\"terminal.integrated.rightClickBehavior\": \"nothing\"",
            "\"terminal.integrated.copyOnSelection\": true",
            "\"update.mode\": \"none\"",
            "\"extensions.autoUpdate\": false",
            "\"extensions.autoCheckUpdates\": false",
            "\"telemetry.telemetryLevel\": \"off\"",
            "\"files.dialog.defaultPath\": \"X:\\\\\"",
        ] {
            assert!(m.contains(want), "missing {want} in {m}");
        }
        assert!(!m.contains("\"start\"") && !m.contains("C:\\\\x"), "{m}");
        assert!(!m.contains("terminal.integrated.env.windows"));
        // idempotent
        assert_eq!(merge_ide_settings(&m, "X:\\").unwrap(), m);
    }

    #[test]
    fn the_powershell_terminal_profile_is_seeded_once_and_never_replaces_the_users_choice() {
        let m = merge_ide_settings("", "X:\\").unwrap();
        assert!(m.contains("\"terminal.integrated.defaultProfile.windows\": \"PowerShell (code-sbx)\""), "{m}");
        let slice = crate::jsonc::extract_field_slice(&m, "terminal.integrated.profiles.windows").expect("profiles");
        assert!(crate::minijson::Json::parse(slice).is_ok(), "{slice}");
        assert!(slice.contains("\"-NoExit\", \"-Command\""), "{slice}");
        assert!(slice.contains("WebProxy") && slice.contains("ReadAllText($env:CODESBX_PS_INTEGRATION)"), "{slice}");
        assert!(slice.contains("powershell.exe"), "{slice}");
        // idempotent: a second merge leaves the file as it is
        assert_eq!(merge_ide_settings(&m, "X:\\").unwrap(), m);
        // a user profile list or default profile: nothing is added
        for mine in ["\"terminal.integrated.defaultProfile.windows\": \"Command Prompt\"", "\"terminal.integrated.profiles.windows\": {}"] {
            let m = merge_ide_settings(&format!("{{\n  {mine}\n}}\n"), "X:\\").unwrap();
            assert!(m.contains(mine), "{m}");
            assert!(!m.contains("PowerShell (code-sbx)"), "{m}");
        }
    }

    #[test]
    fn an_old_seeded_powershell_profile_is_upgraded_and_an_edited_one_stays() {
        let fresh = merge_ide_settings("", "X:\\").unwrap();
        // pretend the seed written earlier used another command
        let old_cmd = format!("try{{$x=1}}catch{{}};{}", ps_terminal_command());
        let old = fresh.replace(&format_json_string(&ps_terminal_command()), &format_json_string(&old_cmd));
        assert_ne!(old, fresh);
        let up = upgrade_old_ps_profile(old.clone(), &[&old_cmd]).unwrap();
        assert_eq!(up, fresh, "an exact old seed is replaced");
        // not in the list of old seeds: untouched
        assert_eq!(upgrade_old_ps_profile(old.clone(), &[]).unwrap(), old);
        // edited by the user: untouched
        let edited = old.replace("-NoLogo", "-NoProfile");
        assert_eq!(upgrade_old_ps_profile(edited.clone(), &[&old_cmd]).unwrap(), edited);
    }

    #[test]
    fn web_defaults_are_valid_json_and_only_start_values_are_not_forced() {
        let j = web_defaults_json();
        for want in [
            "\"update.mode\":\"none\"",
            "\"extensions.autoUpdate\":\"off\"",
            "\"extensions.autoCheckUpdates\":false",
            "\"telemetry.telemetryLevel\":\"off\"",
            "\"window.menuBarVisibility\":\"classic\"",
            "\"workbench.colorTheme\":\"Dark 2026\"",
            "\"search.exclude\":{\"**/.venv\":true,",
        ] {
            assert!(j.contains(want), "{want} in {j}");
        }
        assert!(crate::minijson::Json::parse(&j).is_ok(), "{j}");
        // the two start values are defaults only: the settings files never force them
        let m = merge_ide_settings("", "X:\\").unwrap();
        assert!(!m.contains("menuBarVisibility") && !m.contains("colorTheme"), "{m}");
        // while the four forced keys are in both places
        for k in ["update.mode", "extensions.autoUpdate", "extensions.autoCheckUpdates", "telemetry.telemetryLevel"] {
            assert!(m.contains(k) && j.contains(k), "{k}");
        }
    }

    #[test]
    fn the_old_workspace_ignore_is_removed_only_when_it_is_exactly_ours() {
        let d = temp_dir("ws-ignore");
        let ws = d.join("workspace");
        fs::create_dir_all(&ws).unwrap();
        let ig = ws.join(".ignore");
        fs::write(&ig, OLD_WORKSPACE_IGNORE).unwrap();
        let msg = remove_old_workspace_ignore(&d);
        assert!(msg.is_some_and(|m| m.starts_with("removed")));
        assert_eq!(remove_old_workspace_ignore(&d), None, "second launch: nothing to do");
        assert!(!ig.exists(), "ours: removed");
        // edited by the user: stays
        for mine in [format!("{OLD_WORKSPACE_IGNORE}my/\n"), "build/\n".to_string(), OLD_WORKSPACE_IGNORE.replace('\n', "\r\n")] {
            fs::write(&ig, &mine).unwrap();
            assert!(remove_old_workspace_ignore(&d).is_none_or(|m| !m.contains("untouched")));
            assert_eq!(fs::read_to_string(&ig).unwrap(), mine);
        }
        // absent: fine, and nothing is written
        fs::remove_file(&ig).unwrap();
        assert!(remove_old_workspace_ignore(&d).is_none_or(|m| !m.contains("untouched")));
        assert!(!ig.exists());
        // its patterns are IDE defaults now
        let j = web_defaults_json();
        for p in [".venv", "__pycache__", "*.pyc", "target", "dist"] {
            assert!(j.contains(&format!("\"**/{p}\":true")), "{p}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn web_defaults_script_is_scoped_and_filled() {
        let s = web_defaults_script("http://127.0.0.1:47613/");
        assert!(s.contains("location.origin !== 'http://127.0.0.1:47613'") && s.contains("window.top !== window"));
        assert!(s.contains("vscode-workbench-web-configuration") && s.contains("data-settings"));
        assert!(!s.contains("__IDE_ORIGIN__") && !s.contains("__DEFAULTS__"));
        assert!(s.contains("\"workbench.colorTheme\":\"Dark 2026\""));
        // a default the page already has is not replaced
        assert!(s.contains("if (!(k in d))"));
    }

    #[test]
    fn the_terminal_cwd_is_not_seeded_and_only_our_old_value_is_removed() {
        // not seeded: a new file gets no such key
        let fresh = merge_ide_settings("", "X:\\").unwrap();
        assert!(!fresh.contains("terminal.integrated.cwd"), "{fresh}");
        // what Step 2 wrote for the current drive (X:, any letter case) goes, the rest stays byte for byte
        for old in ["X:\\\\", "x:\\\\"] {
            let existing = format!("{{\n  // mine\n  \"editor.tabSize\": 4,\n  \"terminal.integrated.cwd\": \"{old}\",\n  \"update.mode\": \"none\"\n}}\n");
            let m = merge_ide_settings(&existing, "X:\\").unwrap();
            assert!(!m.contains("terminal.integrated.cwd"), "{old}: {m}");
            assert!(m.contains("// mine") && m.contains("\"editor.tabSize\": 4"), "{old}: {m}");
            assert_eq!(merge_ide_settings(&m, "X:\\").unwrap(), m, "idempotent");
        }
        // a value the user set stays
        // (including the root of another drive: the user's own value)
        for mine in ["Z:\\\\", "d:\\\\", "D:\\\\", "C:\\\\dev", "X:\\\\prj1", "X:/", "${workspaceFolder}", "C:\\\\", "A:\\\\", "XX:\\\\", ""] {
            let existing = format!("{{\n  \"terminal.integrated.cwd\": \"{mine}\"\n}}\n");
            let m = merge_ide_settings(&existing, "X:\\").unwrap();
            assert!(m.contains(&format!("\"terminal.integrated.cwd\": \"{mine}\"")), "{mine}: {m}");
        }
        // a non-string value stays
        let m = merge_ide_settings("{\n  \"terminal.integrated.cwd\": null\n}\n", "X:\\").unwrap();
        assert!(m.contains("\"terminal.integrated.cwd\": null"), "{m}");
    }

    #[test]
    fn the_old_cwd_is_removed_from_user_and_machine_files() {
        let d = temp_dir("cwd-migrate");
        for sub in ["User", "Machine"] {
            let dir = d.join("ud").join(sub);
            fs::create_dir_all(&dir).unwrap();
            let mine = if sub == "Machine" { "\"C:\\\\dev\"" } else { "\"X:\\\\\"" };
            fs::write(dir.join("settings.json"), format!("{{\n  \"terminal.integrated.cwd\": {mine}\n}}\n")).unwrap();
        }
        seed_ide_settings(&d, &d.join("ud"), "X:\\").unwrap();
        let user = fs::read_to_string(d.join("ud").join("User").join("settings.json")).unwrap();
        let machine = fs::read_to_string(d.join("ud").join("Machine").join("settings.json")).unwrap();
        assert!(!user.contains("terminal.integrated.cwd"), "{user}");
        assert!(machine.contains("\"terminal.integrated.cwd\": \"C:\\\\dev\""), "a user value stays: {machine}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn ide_settings_are_written_to_user_and_machine() {
        let d = temp_dir("ide");
        seed_ide_settings(&d, &d.join("ud"), "Q:\\").unwrap();
        for sub in ["User", "Machine"] {
            let t = fs::read_to_string(d.join("ud").join(sub).join("settings.json")).unwrap();
            assert!(!t.contains("terminal.integrated.cwd"), "{sub}: the terminal cwd is not seeded: {t}");
            assert!(t.contains("\"files.dialog.defaultPath\": \"Q:\\\\\""), "{sub}: {t}");
            assert!(t.contains("\"terminal.integrated.rightClickBehavior\": \"nothing\""), "{sub}: {t}");
            assert!(t.contains("\"terminal.integrated.copyOnSelection\": true"), "{sub}: {t}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_unreadable_settings_file_is_never_overwritten() {
        let d = temp_dir("ide-bad");
        let user = d.join("ud").join("User");
        fs::create_dir_all(&user).unwrap();
        let (big, bin) = (user.join("settings.json"), d.join("ud").join("Machine"));
        fs::write(&big, vec![b'a'; 300 * 1024]).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("settings.json"), [0xFF, 0xFE, 0x00]).unwrap();
        seed_ide_settings(&d, &d.join("ud"), "Q:\\").unwrap();
        assert_eq!(fs::read(&big).unwrap().len(), 300 * 1024, "oversized file untouched");
        assert_eq!(fs::read(bin.join("settings.json")).unwrap(), [0xFF, 0xFE, 0x00], "non-UTF-8 file untouched");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn seed_all_preserves_product_json_and_user_comments() {
        let dist = temp_dir("all");
        let vsc_res = dist.join("vscodium").join("resources").join("app");
        fs::create_dir_all(&vsc_res).unwrap();
        let prod_json = vsc_res.join("product.json");
        let stock_bytes = b"{\"nameShort\": \"VSCodium\", \"extensionsGallery\": {\"serviceUrl\": \"https://open-vsx.org/vscode/gallery\"}}\n";
        fs::write(&prod_json, stock_bytes).unwrap();

        let user_settings = dist.join("data").join("user-data").join("User").join("settings.json");
        fs::create_dir_all(user_settings.parent().unwrap()).unwrap();
        fs::write(
            &user_settings,
            "{\n  // keep my comment\n  \"editor.tabSize\": 4,\n}\n",
        )
        .unwrap();

        let cfg = SandboxConfig::default();
        seed_all(&dist, &cfg).expect("seed_all");

        // product.json must be byte-identical
        assert_eq!(fs::read(&prod_json).unwrap(), stock_bytes);

        // the desktop user settings are no longer touched (the desktop VSCodium path is gone)
        assert_eq!(
            fs::read_to_string(&user_settings).unwrap(),
            "{\n  // keep my comment\n  \"editor.tabSize\": 4,\n}\n"
        );
        assert!(!dist.join("data").join("user-data").join("argv.json").exists());

        // .gitconfig uses forward slashes in safe.directory & hooksPath
        let gitcfg = fs::read_to_string(dist.join("data").join("home").join(".gitconfig")).unwrap();
        assert!(gitcfg.contains("hooksPath = "));
        assert!(gitcfg.contains("/workspace/*"));
        assert!(!gitcfg.contains("\\workspace\\*"));

        let _ = fs::remove_dir_all(&dist);
    }

    #[test]
    fn seeding_into_sandbox_data_never_follows_a_junction_the_sandbox_planted() {
        let dist = temp_dir("junction");
        let outside = temp_dir("junction-outside");
        let sd = dist.join("sandbox-data");
        fs::create_dir_all(&sd).unwrap();
        // the sandbox replaced `sandbox-data\home` with a junction to a host folder
        if !crate::safefs::test_support::junction(&sd.join("home"), &outside) {
            eprintln!("SKIPPED: cannot create a junction here");
            let _ = fs::remove_dir_all(&dist);
            let _ = fs::remove_dir_all(&outside);
            return;
        }
        let r = seed_all(&dist, &SandboxConfig::default());
        assert!(r.is_err(), "a link below sandbox-data must stop the seeding");
        assert!(r.unwrap_err().contains("link"), "the error names the link");
        assert!(fs::read_dir(&outside).unwrap().next().is_none(), "nothing was written through the junction");
        let _ = fs::remove_dir(sd.join("home"));
        let _ = fs::remove_dir_all(&dist);
        let _ = fs::remove_dir_all(&outside);
    }
}
