use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::SandboxConfig;

fn insert_ci(map: &mut BTreeMap<String, (String, String)>, key: &str, val: &str) {
    map.insert(key.to_ascii_uppercase(), (key.to_string(), val.to_string()));
}

/// Serialize an environment map into a double-NUL-terminated UTF-16 block for `CreateProcessW`.
pub fn encode_utf16_env_block(map: &BTreeMap<String, (String, String)>) -> Vec<u16> {
    let mut block = Vec::new();
    for (k, v) in map.values() {
        let entry = format!("{k}={v}");
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

// ---------------------------------------------------------------- M008 sandbox environment

/// System variables Windows programs need, copied from the launching process when present.
const SANDBOX_HOST_VARS: &[&str] = &[
    "SystemRoot",
    "windir",
    "ComSpec",
    "PATHEXT",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "OS",
];

/// Quiet settings for common tools (no progress bars, update notices or banners).
const QUIET_ENV: &[(&str, &str)] = &[
    ("PIP_PROGRESS_BAR", "off"),
    ("PIP_DISABLE_PIP_VERSION_CHECK", "1"),
    ("NPM_CONFIG_PROGRESS", "false"),
    ("NPM_CONFIG_FUND", "false"),
    ("NPM_CONFIG_UPDATE_NOTIFIER", "false"),
    ("CARGO_TERM_PROGRESS_WHEN", "never"),
    ("DOTNET_NOLOGO", "1"),
];

/// Folder of the sandbox profile: TEMP, APPDATA, LOCALAPPDATA, HOME, USERPROFILE live here.
pub fn sandbox_home_dir(dist_root: &Path) -> PathBuf {
    dist_root.join("data").join("sandbox-home")
}

/// PowerShell 5.1 module analysis cache file (`PSModuleAnalysisCachePath`). Inside the AppContainer the default
/// location under LOCALAPPDATA does not resolve and PowerShell wrote `Microsoft\Windows\PowerShell` into the
/// current folder (the user's project).
pub fn ps_module_analysis_cache_path(dist_root: &Path) -> PathBuf {
    sandbox_home_dir(dist_root).join("AppData").join("Local").join("Microsoft").join("Windows").join("PowerShell").join("ModuleAnalysisCache")
}

/// Our git config file (GIT_CONFIG_GLOBAL).
pub fn sandbox_git_config_path(dist_root: &Path) -> PathBuf {
    sandbox_home_dir(dist_root).join(".gitconfig")
}

/// Content written when the git config does not exist yet. `core.fscache` is the Git for Windows
/// default that our `GIT_CONFIG_NOSYSTEM=1` drops; measured in a session (M010 Step 6) it takes
/// `git status` on 4,000 files from ~57 ms to ~42 ms. `core.preloadIndex` is already on by default;
/// `core.untrackedCache` and `feature.manyFiles` measured no gain and are not seeded.
/// `http.schannelCheckRevoke = best-effort`: MinGit's schannel checks certificate revocation (CRL/OCSP)
/// with direct connects that ignore the proxy and are blocked in the sandbox (CRYPT_E_REVOCATION_OFFLINE);
/// best-effort still rejects a certificate known to be revoked but accepts an unreachable answer. Seeded
/// in the file (not GIT_CONFIG_* env, which is command scope and beats every user file) so a user's
/// own global or repository setting still wins. `http.sslBackend = schannel` (the MinGit default backend,
/// measured) is needed too: git applies schannelCheckRevoke only when a backend is named, and the
/// system config that names it is dropped by GIT_CONFIG_NOSYSTEM (measured: without it the key has no effect).
///
/// `[user]` is a default commit identity so a first commit does not fail with "Author identity unknown".
/// It lives in this global file because GIT_CONFIG_GLOBAL replaces both `~/.gitconfig` and the XDG file
/// (no lower file layer is read) and GIT_CONFIG_NOSYSTEM drops the system file. A user's `git config --global`
/// edits this same file and replaces the values; a repository's `.git/config` and `GIT_AUTHOR_*` beat it.
/// An existing file only gets a missing name/email added ([`with_default_identity`]), never a replaced one.
pub const SANDBOX_GIT_CONFIG: &str =
    "[safe]\n\tdirectory = *\n[init]\n\tdefaultRefFormat = reftable\n[core]\n\tfscache = true\n[http]\n\tsslBackend = schannel\n\tschannelCheckRevoke = best-effort\n[advice]\n\tdefaultBranchName = false\n[user]\n\tname = user\n\temail = user@code-sbx\n";

/// Default commit identity (see [`SANDBOX_GIT_CONFIG`]).
pub const DEFAULT_GIT_NAME: &str = "user";
pub const DEFAULT_GIT_EMAIL: &str = "user@code-sbx";

/// The contents earlier versions wrote. A config that still equals one byte for byte was never edited
/// and is upgraded to [`SANDBOX_GIT_CONFIG`]; any other content only gets the identity merged in.
const SANDBOX_GIT_CONFIG_V1: &str = "[safe]\n\tdirectory = *\n[init]\n\tdefaultRefFormat = reftable\n";
const SANDBOX_GIT_CONFIG_V2: &str = "[safe]\n\tdirectory = *\n[init]\n\tdefaultRefFormat = reftable\n[core]\n\tfscache = true\n";
const SANDBOX_GIT_CONFIG_V3: &str =
    "[safe]\n\tdirectory = *\n[init]\n\tdefaultRefFormat = reftable\n[core]\n\tfscache = true\n[http]\n\tsslBackend = schannel\n\tschannelCheckRevoke = best-effort\n";
const SANDBOX_GIT_CONFIG_V4: &str =
    "[safe]\n\tdirectory = *\n[init]\n\tdefaultRefFormat = reftable\n[core]\n\tfscache = true\n[http]\n\tsslBackend = schannel\n\tschannelCheckRevoke = best-effort\n[user]\n\tname = user\n\temail = user@code-sbx\n";

/// `existing` with the default identity added where the user has none: a missing `user.name` and/or
/// `user.email` gets the default, a present one (any value, also empty) is never touched. `None` when
/// nothing needs to be added. Only plain `[user]` sections are looked at (case-insensitive).
pub fn with_default_identity(existing: &str) -> Option<String> {
    let (mut in_user, mut has_name, mut has_email) = (false, false, false);
    for line in existing.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            let head = t.split(']').next().unwrap_or("").trim_start_matches('[').trim();
            in_user = head.eq_ignore_ascii_case("user");
            // `[user] name = x` on one line
            if in_user {
                let rest = t.split_once(']').map_or("", |x| x.1.trim());
                let key = rest.split(['=', ' ', '\t']).next().unwrap_or("");
                has_name |= key.eq_ignore_ascii_case("name");
                has_email |= key.eq_ignore_ascii_case("email");
            }
        } else if in_user {
            let key = t.split(['=', ' ', '\t']).next().unwrap_or("");
            has_name |= key.eq_ignore_ascii_case("name");
            has_email |= key.eq_ignore_ascii_case("email");
        }
    }
    if has_name && has_email {
        return None;
    }
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("[user]\n");
    if !has_name {
        out.push_str(&format!("\tname = {DEFAULT_GIT_NAME}\n"));
    }
    if !has_email {
        out.push_str(&format!("\temail = {DEFAULT_GIT_EMAIL}\n"));
    }
    Some(out)
}

/// curl's per-user config (curl reads `%HOME%\.curlrc`; HOME is the sandbox home). Same reason as the git
/// setting: System32 curl.exe uses schannel and its revocation check ignores the proxy.
pub fn sandbox_curlrc_path(dist_root: &Path) -> PathBuf {
    sandbox_home_dir(dist_root).join(".curlrc")
}
pub const SANDBOX_CURLRC: &str = "ssl-revoke-best-effort\n";

/// Create the sandbox profile folders and, if missing, the git config. An existing config is
/// never overwritten.
pub fn prepare_sandbox_home(dist_root: &Path) -> Result<(), String> {
    let home = sandbox_home_dir(dist_root);
    // the sandbox may have planted links below the home: never follow one (safefs); a link is
    // reported and left alone, any other problem is an error
    let judge = |what: &Path, r: Result<(), String>| match r {
        Err(e) if e.contains("reparse point") => {
            eprintln!("code-sbx: WARNING sandbox home: `{}` left untouched, {e}", what.display());
            Ok(())
        }
        other => other.map_err(|e| format!("prepare `{}` failed: {e}", what.display())),
    };
    for sub in [
        PathBuf::from("tmp"),
        PathBuf::from("AppData").join("Roaming"),
        PathBuf::from("AppData").join("Local"),
        PathBuf::from("AppData").join("Local").join("Microsoft").join("Windows").join("PowerShell"),
    ] {
        let p = home.join(sub);
        judge(&p, crate::safefs::ensure_dir(&home, &p))?;
    }
    let cfg = sandbox_git_config_path(dist_root);
    // only a missing file is created (an existing one, even a link, is never rewritten here)
    // ... or an older product-written version is brought up to date
    let missing = fs::symlink_metadata(&cfg).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if missing {
        judge(&cfg, crate::safefs::write_atomic(&home, &cfg, SANDBOX_GIT_CONFIG))?;
    } else if let Ok(Some(old)) = crate::safefs::read_capped(&home, &cfg) {
        let o = old.replace("\r\n", "\n");
        if [SANDBOX_GIT_CONFIG_V1, SANDBOX_GIT_CONFIG_V2, SANDBOX_GIT_CONFIG_V3, SANDBOX_GIT_CONFIG_V4].contains(&o.as_str()) {
            judge(&cfg, crate::safefs::write_atomic(&home, &cfg, SANDBOX_GIT_CONFIG))?;
        } else if let Some(merged) = with_default_identity(&old) {
            // an edited file keeps everything; only a missing name/email is added
            judge(&cfg, crate::safefs::write_atomic(&home, &cfg, &merged))?;
        }
    }
    let rc = sandbox_curlrc_path(dist_root);
    if fs::symlink_metadata(&rc).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        judge(&rc, crate::safefs::write_atomic(&home, &rc, SANDBOX_CURLRC))?;
    }
    Ok(())
}

/// The CA bundle inside the pinned Python install (pip's vendored certifi), when it is there.
pub fn python_ca_bundle(dist_root: &Path) -> Option<PathBuf> {
    let p = dist_root.join(r"tools\python\Lib\site-packages\pip\_vendor\certifi\cacert.pem");
    p.is_file().then_some(p)
}

/// PATH of the sandbox: staged tools first (the cmd shim, then the `git` console launcher `tools\gitshim`, which starts
/// the real git by full path), then System32, Windows, PowerShell 5.1. The real
/// `git.exe` (`ucrt64\bin`) comes BEFORE the `cmd\git.exe` launcher: the launcher starts the real
/// binary as a second process, which cost ~16-25 ms per git call inside the sandbox (M010 Step 6).
/// With `cmd_shim` the `tools\cmdshim` folder comes first (M010 Step 8: a bare `cmd`/`cmd.exe` found by a PATH
/// search, as libuv does, is the shim).
pub fn sandbox_path_entries(dist_root: &Path, system_root: &str, cmd_shim: bool) -> Vec<String> {
    let git = dist_root.join("tools").join("git");
    let py = dist_root.join("tools").join("python");
    let s = |p: PathBuf| p.to_string_lossy().to_string();
    let shim = cmd_shim.then(|| s(crate::cmdshim::cmdshim_dir(dist_root)));
    // M022 1b: our node, then the npm/npx launchers (each only when setup has put its files there)
    let node = dist_root.join("tools").join("node");
    let node = node.join("node.exe").is_file().then(|| s(node));
    let npm_bin = crate::npmshim::npm_installed(dist_root).then(|| s(crate::npmshim::npm_bin_dir(dist_root)));
    let git_shim = s(crate::gitshim::gitshim_dir(dist_root));
    let rest = [
        // v0.1.6: the `git` console launcher (git-for-windows/git#6618 workaround), ahead of `ucrt64\bin`
        Some(git_shim),
        // H22: the bare-name rundll32 shim must come before System32
        Some(s(crate::link::link_tools_dir(dist_root))),
        Some(s(git.join("ucrt64").join("bin"))),
        Some(s(git.join("cmd"))),
        Some(s(py.clone())),
        Some(s(py.join("Scripts"))),
        node,
        npm_bin,
        Some(format!(r"{system_root}\System32")),
        Some(system_root.to_string()),
        Some(format!(r"{system_root}\System32\WindowsPowerShell\v1.0")),
        // ripgrep (`rg.exe`, the only file setup puts there); last so it never shadows anything above
        Some(s(dist_root.join("tools").join("bin"))),
    ];
    shim.into_iter().chain(rest.into_iter().flatten()).collect()
}

/// Build the sandbox environment from scratch. Only the system variables in `SANDBOX_HOST_VARS`
/// are taken from `host`; nothing of the host profile is passed on.
///
/// TEMP/TMP, APPDATA, LOCALAPPDATA, HOME and USERPROFILE must point at folders the sandbox SID
/// can write: with the host values (inaccessible to the AppContainer) PowerShell 5.1 starts in
/// ConstrainedLanguage (M008 Step 5, Part A).
pub fn build_sandbox_env_map(
    dist_root: &Path,
    cfg: &SandboxConfig,
    host: &dyn Fn(&str) -> Option<String>,
) -> BTreeMap<String, (String, String)> {
    let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
    for name in SANDBOX_HOST_VARS {
        if let Some(v) = host(name) {
            if !v.is_empty() {
                insert_ci(&mut map, name, &v);
            }
        }
    }
    let system_root = map
        .get("SYSTEMROOT")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    if !map.contains_key("SYSTEMROOT") {
        insert_ci(&mut map, "SystemRoot", &system_root);
    }
    if !map.contains_key("WINDIR") {
        insert_ci(&mut map, "windir", &system_root);
    }
    if !map.contains_key("COMSPEC") {
        insert_ci(&mut map, "ComSpec", &format!(r"{system_root}\System32\cmd.exe"));
    }
    if !map.contains_key("PATHEXT") {
        insert_ci(&mut map, "PATHEXT", ".COM;.EXE;.BAT;.CMD");
    }
    insert_ci(&mut map, "SystemDrive", "C:");

    let home = sandbox_home_dir(dist_root);
    let tmp = home.join("tmp");
    let lossy = |p: &Path| p.to_string_lossy().to_string();
    insert_ci(&mut map, "HOME", &lossy(&home));
    insert_ci(&mut map, "USERPROFILE", &lossy(&home));
    insert_ci(&mut map, "APPDATA", &lossy(&home.join("AppData").join("Roaming")));
    insert_ci(&mut map, "LOCALAPPDATA", &lossy(&home.join("AppData").join("Local")));
    insert_ci(&mut map, "TEMP", &lossy(&tmp));
    insert_ci(&mut map, "TMP", &lossy(&tmp));
    insert_ci(&mut map, "PSModuleAnalysisCachePath", &lossy(&ps_module_analysis_cache_path(dist_root)));

    insert_ci(&mut map, "PATH", &sandbox_path_entries(dist_root, &system_root, cfg.compat.cmd_shim).join(";"));
    if cfg.compat.cmd_shim {
        // Node `exec`/`shell: true` and Python `shell=True` start COMSPEC (M010 Step 8)
        insert_ci(&mut map, "ComSpec", &lossy(&crate::cmdshim::cmdshim_exe(dist_root)));
    }

    insert_ci(&mut map, "GIT_CONFIG_GLOBAL", &lossy(&sandbox_git_config_path(dist_root)));
    insert_ci(&mut map, "GIT_CONFIG_NOSYSTEM", "1");
    insert_ci(&mut map, "GIT_TERMINAL_PROMPT", "0");
    // The bundled MinGit has no `less`; git treats PAGER=cat as "no pager". GIT_PAGER and core.pager still win.
    insert_ci(&mut map, "PAGER", "cat");
    insert_ci(&mut map, "CLAUDE_CODE_USE_POWERSHELL_TOOL", "1");
    // Claude Code (2.1.337) starts its PowerShell commands through `cmd.exe /d /s /c "... > <output file> 2>&1"` with
    // stdin/stdout/stderr = NUL. In the sandbox cmd.exe then ends with 0xC0000005 whatever the command did
    // (Claude shows "Exit code 5"). The extension's own opt-out switch makes it start PowerShell directly instead.
    insert_ci(&mut map, "CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER", "1");
    // Claude Code searches with the shared, hash-pinned `tools\bin\rg.exe` instead of its bundled copy
    // (the user can switch back with `"USE_BUILTIN_RIPGREP": "1"` in Claude's settings `env`)
    if dist_root.join("tools").join("bin").join("rg.exe").is_file() {
        insert_ci(&mut map, "USE_BUILTIN_RIPGREP", "0");
    }
    insert_ci(&mut map, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1");
    // Less output noise for agents (progress bars, update notices, banners); also affects the user's terminal
    for (k, v) in QUIET_ENV {
        insert_ci(&mut map, k, v);
    }
    // H22: Python's webbrowser (and other BROWSER users) call the staged helper
    insert_ci(&mut map, "BROWSER", &crate::link::browser_env_value(dist_root));
    // 6c: the bundled Python's ssl verifies against the Windows stores, which Windows fills lazily (a fresh PC
    // has few roots), so https://example.com failed with CERTIFICATE_VERIFY_FAILED. Python loads the Windows
    // stores AND this file (pip's vendored certifi bundle inside the pinned install); only set when it exists
    if let Some(ca) = python_ca_bundle(dist_root) {
        insert_ci(&mut map, "SSL_CERT_FILE", &lossy(&ca));
    }

    if !cfg.identity.git_name.trim().is_empty() {
        insert_ci(&mut map, "GIT_AUTHOR_NAME", cfg.identity.git_name.trim());
        insert_ci(&mut map, "GIT_COMMITTER_NAME", cfg.identity.git_name.trim());
    }
    if !cfg.identity.git_email.trim().is_empty() {
        insert_ci(&mut map, "GIT_AUTHOR_EMAIL", cfg.identity.git_email.trim());
        insert_ci(&mut map, "GIT_COMMITTER_EMAIL", cfg.identity.git_email.trim());
    }
    map
}

/// `GIT_CEILING_DIRECTORIES` value for a sandbox whose workspace root is `workspace`: git resolves
/// the workspace drive to this real host path and, in a folder that is not a repository, walks up
/// into folders the sandbox cannot stat ("failed to stat ...: Permission denied", exit 128). Git
/// never enters a ceiling directory, so the ceiling is the PARENT of the workspace root: a
/// repository at the workspace root is still found from its subfolders. Forward slashes, no `\\?\`
/// prefix; a drive-root parent keeps its trailing slash (`D:/`). `None` when there is no parent.
///
/// The value starts with `;` (an empty first entry): git then does NOT resolve the entries that
/// follow. Without it git runs a realpath on the ceiling and dies with "failed to stat <dist>:
/// Permission denied", because the sandbox cannot stat that folder (measured: the same ceiling
/// without the leading `;` still fails; the workspace root itself as ceiling works but would hide
/// a repository at the root).
pub fn git_ceiling_for(workspace: &Path) -> Option<String> {
    let parent = workspace.parent()?;
    let s = parent.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s).replace('\\', "/");
    let t = if s.len() > 3 { s.trim_end_matches('/') } else { s.as_str() };
    (!t.is_empty()).then(|| format!(";{t}"))
}

/// The value of `name` (case-insensitive) in an environment block.
pub fn env_value(block: &[u16], name: &str) -> Option<String> {
    block.split(|c| *c == 0).filter(|e| !e.is_empty()).find_map(|e| {
        let s = String::from_utf16_lossy(e);
        let i = s.get(1..)?.find('=')? + 1;
        s[..i].eq_ignore_ascii_case(name).then(|| s[i + 1..].to_string())
    })
}

/// `block` with `extra` variables added (an existing name is replaced, case-insensitive).
pub fn with_extra_vars(block: &[u16], extra: &[(&str, &str)]) -> Vec<u16> {
    if extra.is_empty() {
        return block.to_vec();
    }
    let mut map = BTreeMap::new();
    for entry in block.split(|c| *c == 0).filter(|e| !e.is_empty()) {
        let s = String::from_utf16_lossy(entry);
        // a leading '=' belongs to the name (e.g. "=C:=C:\x"); split after it
        if let Some(i) = s.get(1..).and_then(|t| t.find('=')).map(|i| i + 1) {
            map.insert(s[..i].to_uppercase(), (s[..i].to_string(), s[i + 1..].to_string()));
        }
    }
    for (k, v) in extra {
        map.insert(k.to_uppercase(), (k.to_string(), v.to_string()));
    }
    encode_utf16_env_block(&map)
}

/// Create the profile folders and return the UTF-16 environment block for the sandbox.
pub fn build_sandbox_env_block(dist_root: &Path, cfg: &SandboxConfig) -> Result<Vec<u16>, String> {
    prepare_sandbox_home(dist_root)?;
    let host = |k: &str| std::env::var(k).ok();
    Ok(encode_utf16_env_block(&build_sandbox_env_map(dist_root, cfg, &host)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn sandbox_env_has_no_host_profile_and_all_required_vars() {
        let dist = temp_dir("sbx-env");
        let mut cfg = SandboxConfig::default();
        cfg.identity.git_name = "T".into();
        cfg.identity.git_email = "t@example.invalid".into();
        let fake: std::collections::HashMap<&str, &str> = [
            ("SystemRoot", r"C:\WINDOWS"),
            ("windir", r"C:\WINDOWS"),
            ("ComSpec", r"C:\WINDOWS\system32\cmd.exe"),
            ("PATHEXT", ".COM;.EXE;.BAT;.CMD;.VBS"),
            ("NUMBER_OF_PROCESSORS", "16"),
            ("PROCESSOR_ARCHITECTURE", "AMD64"),
            ("OS", "Windows_NT"),
            ("USERPROFILE", r"C:\Users\Someone"),
            ("APPDATA", r"C:\Users\Someone\AppData\Roaming"),
            ("TEMP", r"C:\Users\Someone\AppData\Local\Temp"),
            ("PATH", r"C:\Users\Someone\bin"),
            ("PSModulePath", r"C:\Users\Someone\Documents\WindowsPowerShell\Modules"),
            ("OneDrive", r"C:\Users\Someone\OneDrive"),
        ]
        .into_iter()
        .collect();
        let host = |k: &str| fake.get(k).map(|v| v.to_string());
        let map = build_sandbox_env_map(&dist, &cfg, &host);
        for (k, (_, v)) in &map {
            assert!(
                !v.to_ascii_lowercase().contains(r"c:\users\"),
                "{k} leaks a host profile path: {v}"
            );
        }
        let get = |k: &str| map.get(&k.to_ascii_uppercase()).map(|(_, v)| v.clone());
        let home = sandbox_home_dir(&dist);
        let hs = home.to_string_lossy().to_string();
        assert_eq!(get("HOME").as_deref(), Some(hs.as_str()));
        assert_eq!(get("USERPROFILE").as_deref(), Some(hs.as_str()));
        for k in ["TEMP", "TMP", "APPDATA", "LOCALAPPDATA"] {
            assert!(get(k).unwrap().starts_with(&hs), "{k} must be under sandbox-home");
        }
        assert_eq!(get("PSModuleAnalysisCachePath").as_deref(), Some(ps_module_analysis_cache_path(&dist).to_string_lossy().as_ref()));
        assert!(get("PSModuleAnalysisCachePath").unwrap().starts_with(&hs));
        assert_eq!(get("SystemDrive").as_deref(), Some("C:"));
        assert_eq!(get("SystemRoot").as_deref(), Some(r"C:\WINDOWS"));
        assert_eq!(get("PATHEXT").as_deref(), Some(".COM;.EXE;.BAT;.CMD;.VBS"));
        assert_eq!(get("NUMBER_OF_PROCESSORS").as_deref(), Some("16"));
        assert_eq!(get("PROCESSOR_ARCHITECTURE").as_deref(), Some("AMD64"));
        assert_eq!(get("OS").as_deref(), Some("Windows_NT"));
        assert!(get("PSModulePath").is_none() && get("OneDrive").is_none());
        assert_eq!(
            get("GIT_CONFIG_GLOBAL").as_deref(),
            Some(sandbox_git_config_path(&dist).to_string_lossy().as_ref())
        );
        assert_eq!(get("GIT_CONFIG_NOSYSTEM").as_deref(), Some("1"));
        assert_eq!(get("GIT_TERMINAL_PROMPT").as_deref(), Some("0"));
        assert_eq!(get("PAGER").as_deref(), Some("cat"));
        assert_eq!(get("CLAUDE_CODE_USE_POWERSHELL_TOOL").as_deref(), Some("1"));
        assert_eq!(get("CLAUDE_CODE_DISABLE_WINDOWS_SHELL_LAUNCHER").as_deref(), Some("1"));
        assert_eq!(get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE").as_deref(), Some("1"));
        // no shared rg.exe yet: Claude Code keeps its own; with it: the shared one
        assert!(get("USE_BUILTIN_RIPGREP").is_none());
        let bin = dist.join("tools").join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("rg.exe"), b"x").unwrap();
        let with_rg = build_sandbox_env_map(&dist, &cfg, &host);
        assert_eq!(with_rg.get("USE_BUILTIN_RIPGREP").map(|(_, v)| v.as_str()), Some("0"));
        for (k, v) in [
            ("PIP_PROGRESS_BAR", "off"),
            ("PIP_DISABLE_PIP_VERSION_CHECK", "1"),
            ("NPM_CONFIG_PROGRESS", "false"),
            ("NPM_CONFIG_FUND", "false"),
            ("NPM_CONFIG_UPDATE_NOTIFIER", "false"),
            ("CARGO_TERM_PROGRESS_WHEN", "never"),
            ("DOTNET_NOLOGO", "1"),
        ] {
            assert_eq!(get(k).as_deref(), Some(v), "{k}");
        }
        assert_eq!(get("GIT_AUTHOR_NAME").as_deref(), Some("T"));

        assert_eq!(
            get("BROWSER").as_deref(),
            Some(dist.join("tools").join("link").join("code-sbx-open.exe").to_string_lossy().as_ref())
        );

        // PATH order: cmd shim, git launcher, link tools (rundll32 shim), git ucrt64\bin (real git.exe), git cmd (launcher), python, python\Scripts, System32, Windows, PS 5.1, tools\bin (rg, last)
        let path = get("PATH").unwrap();
        let parts: Vec<&str> = path.split(';').collect();
        let git = dist.join("tools").join("git");
        let py = dist.join("tools").join("python");
        let shim_exe = dist.join("tools").join("cmdshim").join("cmd.exe");
        assert_eq!(get("ComSpec").as_deref(), Some(shim_exe.to_string_lossy().as_ref()), "COMSPEC = the cmd shim");
        let want = [
            dist.join("tools").join("cmdshim").to_string_lossy().to_string(),
            dist.join("tools").join("gitshim").to_string_lossy().to_string(),
            dist.join("tools").join("link").to_string_lossy().to_string(),
            git.join("ucrt64").join("bin").to_string_lossy().to_string(),
            git.join("cmd").to_string_lossy().to_string(),
            py.to_string_lossy().to_string(),
            py.join("Scripts").to_string_lossy().to_string(),
            r"C:\WINDOWS\System32".to_string(),
            r"C:\WINDOWS".to_string(),
            r"C:\WINDOWS\System32\WindowsPowerShell\v1.0".to_string(),
            dist.join("tools").join("bin").to_string_lossy().to_string(),
        ];
        assert_eq!(parts, want.iter().map(String::as_str).collect::<Vec<_>>());

        // [compat] cmd_shim = false: the host COMSPEC and no shim folder on PATH (as before M010 Step 8)
        let mut off = cfg.clone();
        off.compat.cmd_shim = false;
        let m2 = build_sandbox_env_map(&dist, &off, &host);
        let get2 = |k: &str| m2.get(&k.to_ascii_uppercase()).map(|(_, v)| v.clone());
        assert_eq!(get2("ComSpec").as_deref(), Some(r"C:\WINDOWS\system32\cmd.exe"));
        let p2 = get2("PATH").unwrap();
        assert_eq!(p2.split(';').collect::<Vec<_>>(), want[1..].iter().map(String::as_str).collect::<Vec<_>>());

        // no host variable outside the allow-list reaches the block
        let block = encode_utf16_env_block(&map);
        assert!(block.ends_with(&[0, 0]));
        let _ = fs::remove_dir_all(&dist);
    }

    #[test]
    fn node_and_npm_bin_join_the_path_only_when_their_files_exist() {
        let dist = temp_dir("sbx-npm-path");
        let tools = dist.join("tools");
        let names = |d: &Path| sandbox_path_entries(d, r"C:\WINDOWS", true);
        let pos = |v: &[String], p: &Path| v.iter().position(|e| e == &p.to_string_lossy());
        let before = names(&dist);
        assert!(pos(&before, &tools.join("node")).is_none() && pos(&before, &tools.join("npm-bin")).is_none());
        fs::create_dir_all(tools.join("node")).unwrap();
        fs::write(tools.join("node").join("node.exe"), b"x").unwrap();
        let with_node = names(&dist);
        assert!(pos(&with_node, &tools.join("node")).is_some() && pos(&with_node, &tools.join("npm-bin")).is_none());
        fs::create_dir_all(tools.join("npm").join("bin")).unwrap();
        fs::write(tools.join("npm").join("bin").join("npm-cli.js"), b"//").unwrap();
        let v = names(&dist);
        let (n, b) = (pos(&v, &tools.join("node")).unwrap(), pos(&v, &tools.join("npm-bin")).unwrap());
        let scripts = pos(&v, &tools.join("python").join("Scripts")).unwrap();
        let sys32 = v.iter().position(|e| e == r"C:\WINDOWS\System32").unwrap();
        assert!(scripts < n && n + 1 == b && b < sys32, "{v:?}");
        let _ = fs::remove_dir_all(&dist);
    }

    #[test]
    fn env_value_reads_a_block_case_insensitively() {
        let block = encode_utf16_env_block(&BTreeMap::from([
            ("PATH".to_string(), ("Path".to_string(), r"C:\a;C:\b".to_string())),
            ("=C:".to_string(), ("=C:".to_string(), r"C:\x".to_string())),
        ]));
        assert_eq!(env_value(&block, "PATH").as_deref(), Some(r"C:\a;C:\b"));
        assert_eq!(env_value(&block, "=C:").as_deref(), Some(r"C:\x"));
        assert_eq!(env_value(&block, "NOPE"), None);
    }

    #[test]
    fn git_ceiling_is_the_parent_of_the_workspace_root() {
        assert_eq!(git_ceiling_for(Path::new(r"D:\dev\x\dist\workspace")).as_deref(), Some(";D:/dev/x/dist"));
        assert_eq!(git_ceiling_for(Path::new(r"\\?\D:\dev\x\dist\workspace\p1")).as_deref(), Some(";D:/dev/x/dist/workspace"));
        assert_eq!(git_ceiling_for(Path::new(r"D:\ws")).as_deref(), Some(";D:/"));
        assert_eq!(git_ceiling_for(Path::new(r"D:\")), None);
        let block = encode_utf16_env_block(&BTreeMap::from([("A".to_string(), ("a".to_string(), "1".to_string()))]));
        let out = with_extra_vars(&block, &[("GIT_CEILING_DIRECTORIES", ";D:/x"), ("a", "2")]);
        let s = String::from_utf16_lossy(&out);
        assert!(s.contains("GIT_CEILING_DIRECTORIES=;D:/x") && s.contains("a=2") && !s.contains("A=1"), "{s}");
    }

    #[test]
    fn sandbox_home_and_git_config_created_once() {
        let dist = temp_dir("sbx-home");
        prepare_sandbox_home(&dist).unwrap();
        let home = sandbox_home_dir(&dist);
        for sub in ["tmp", r"AppData\Roaming", r"AppData\Local", r"AppData\Local\Microsoft\Windows\PowerShell"] {
            assert!(home.join(sub).is_dir(), "{sub}");
        }
        let cfg = sandbox_git_config_path(&dist);
        let text = fs::read_to_string(&cfg).unwrap();
        assert!(text.contains("defaultRefFormat = reftable"), "{text}");
        assert!(text.contains("[init]"));
        assert!(text.contains("fscache = true"), "{text}");
        assert!(text.contains("schannelCheckRevoke = best-effort"), "{text}");
        assert_eq!(fs::read_to_string(sandbox_curlrc_path(&dist)).unwrap(), SANDBOX_CURLRC);
        fs::write(&cfg, SANDBOX_GIT_CONFIG_V2).unwrap();
        prepare_sandbox_home(&dist).unwrap();
        assert_eq!(fs::read_to_string(&cfg).unwrap(), SANDBOX_GIT_CONFIG);
        // an untouched config of an earlier version is upgraded, an edited one is kept
        fs::write(&cfg, SANDBOX_GIT_CONFIG_V1).unwrap();
        prepare_sandbox_home(&dist).unwrap();
        assert_eq!(fs::read_to_string(&cfg).unwrap(), SANDBOX_GIT_CONFIG);
        fs::write(&cfg, format!("{SANDBOX_GIT_CONFIG_V1}[user]\n\tname = Mine\n")).unwrap();
        prepare_sandbox_home(&dist).unwrap();
        assert!(!fs::read_to_string(&cfg).unwrap().contains("fscache"));
        // an existing (edited) config is kept
        fs::write(&cfg, "[user]\n\tname = Kept\n").unwrap();
        prepare_sandbox_home(&dist).unwrap();
        assert!(fs::read_to_string(&cfg).unwrap().contains("Kept"));
        let _ = fs::remove_dir_all(&dist);
    }

    #[test]
    fn default_identity_is_added_only_where_missing() {
        assert!(SANDBOX_GIT_CONFIG.ends_with("[user]\n\tname = user\n\temail = user@code-sbx\n"));
        assert_eq!(with_default_identity(SANDBOX_GIT_CONFIG), None);
        // nothing there: both added, newline fixed
        assert_eq!(with_default_identity("[core]\n\tx = 1").unwrap(), "[core]\n\tx = 1\n[user]\n\tname = user\n\temail = user@code-sbx\n");
        assert_eq!(with_default_identity("").unwrap(), "[user]\n\tname = user\n\temail = user@code-sbx\n");
        // a user's value (any case, spacing, empty) is never replaced; only the missing one is added
        let only_name = with_default_identity("[user]\n\tname = Mine\n").unwrap();
        assert!(only_name.contains("name = Mine") && !only_name.contains("name = user") && only_name.contains("email = user@code-sbx"), "{only_name}");
        let only_email = with_default_identity("[USER]\r\n\tEmail=me@x\r\n").unwrap();
        assert!(only_email.contains("Email=me@x") && only_email.contains("name = user") && !only_email.contains("email = user@"), "{only_email}");
        assert_eq!(with_default_identity("[user]\n\tname =\n\temail = a@b\n"), None);
        assert_eq!(with_default_identity("[user]\n\tname = a\n[core]\n\tx=1\n[user]\n\temail = a@b\n"), None);
        // keys of other sections do not count
        assert!(with_default_identity("[alias]\n\tname = x\n\temail = y\n").is_some());
        assert!(with_default_identity("[user \"sub\"]\n\tname = x\n\temail = y\n").is_some());
        // a one-line section form
        assert_eq!(with_default_identity("[user] name = a\n[user]\n\temail = a@b\n"), None);
    }

    #[test]
    fn existing_git_config_gets_only_a_missing_identity() {
        let dist = temp_dir("sbx-ident");
        prepare_sandbox_home(&dist).unwrap();
        let cfg = sandbox_git_config_path(&dist);
        assert!(fs::read_to_string(&cfg).unwrap().contains("email = user@code-sbx"));
        // an unedited V3 file is upgraded; an edited file without identity gets it appended once
        fs::write(&cfg, SANDBOX_GIT_CONFIG_V3).unwrap();
        prepare_sandbox_home(&dist).unwrap();
        assert_eq!(fs::read_to_string(&cfg).unwrap(), SANDBOX_GIT_CONFIG);
        fs::write(&cfg, SANDBOX_GIT_CONFIG_V4).unwrap();
        prepare_sandbox_home(&dist).unwrap();
        let v4 = fs::read_to_string(&cfg).unwrap();
        assert_eq!(v4, SANDBOX_GIT_CONFIG);
        assert!(v4.contains("[advice]\n\tdefaultBranchName = false\n"));
        // an edited file does not get [advice]
        fs::write(&cfg, "[core]\n\teditor = vim\n").unwrap();
        prepare_sandbox_home(&dist).unwrap();
        let once = fs::read_to_string(&cfg).unwrap();
        assert_eq!(once, "[core]\n\teditor = vim\n[user]\n\tname = user\n\temail = user@code-sbx\n");
        prepare_sandbox_home(&dist).unwrap();
        assert_eq!(fs::read_to_string(&cfg).unwrap(), once);
        // the user's own identity is kept byte for byte
        let mine = "[user]\n\tname = Me\n\temail = me@x\n";
        fs::write(&cfg, mine).unwrap();
        prepare_sandbox_home(&dist).unwrap();
        assert_eq!(fs::read_to_string(&cfg).unwrap(), mine);
        let _ = fs::remove_dir_all(&dist);
    }

    #[test]
    fn ssl_cert_file_points_at_the_bundled_ca_file_only_when_it_exists() {
        let dist = temp_dir("sbx-ca");
        let host = |_: &str| None;
        let cfg = SandboxConfig::default();
        assert!(!build_sandbox_env_map(&dist, &cfg, &host).contains_key("SSL_CERT_FILE"));
        let ca = dist.join(r"tools\python\Lib\site-packages\pip\_vendor\certifi\cacert.pem");
        fs::create_dir_all(ca.parent().unwrap()).unwrap();
        fs::write(&ca, "-----BEGIN CERTIFICATE-----\n").unwrap();
        let m = build_sandbox_env_map(&dist, &cfg, &host);
        assert_eq!(m.get("SSL_CERT_FILE").map(|(k, v)| (k.as_str(), v.as_str())), Some(("SSL_CERT_FILE", ca.to_string_lossy().as_ref())));
        // nothing else that tools read for their CA choice is set (curl, git and node keep their own)
        for k in ["SSL_CERT_DIR", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE"] {
            assert!(!m.contains_key(k), "{k}");
        }
        let _ = fs::remove_dir_all(&dist);
    }

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::current_dir()
            .unwrap()
            .join(".tmp")
            .join(format!("env-test-{name}-{nanos}"));
        fs::create_dir_all(&p).unwrap();
        p
    }
}
